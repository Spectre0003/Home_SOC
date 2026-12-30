"""
Loading collected log files into the database.

Collectors write files, parsers turn text into Events, and this module
is the step between: find collected files that have not been read yet,
parse each one, and store the result.

Two layers keep repeated runs from double counting. ``collected_files``
records which files are done, so they are not parsed again. Beneath
that, the UNIQUE content hash on events and observations means that even
a file that *is* read again, or one that overlaps others almost
completely (every ``auth_*.log`` does), adds only what is new.

Each file is one transaction. An interrupted run leaves whole files done
or not done, never half of one.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator, List, NamedTuple
from xml.etree import ElementTree as ET

from homesoc.common import patterns
from homesoc.common.log import get_logger
from homesoc.db import events as event_store
from homesoc.db import open_database, state, timefmt, transaction
from homesoc.db.events import (
    OBSERVED_PRIVILEGED_LOGON,
    OBSERVED_SUDO_COMMAND,
    Observation,
)
from homesoc.parse import linux as linux_parser
from homesoc.parse import windows as windows_parser
from homesoc.parse.event import PLATFORM_LINUX, PLATFORM_WINDOWS, Event

logger = get_logger(__name__)


# Exactly this pipeline's own naming, so leftovers such as the v1.0
# windows_security_*.log files are never picked up.

_COLLECTED_NAME = re.compile(
    r"^(?P<kind>auth|windows)_"
    r"(?P<stamp>\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\.log$"
)

_PLATFORM_BY_KIND = {"auth": PLATFORM_LINUX, "windows": PLATFORM_WINDOWS}


class CollectedFile(NamedTuple):
    """A log file written by one of the collectors."""

    path: Path
    platform: str
    collected_at: datetime


class IngestResult(NamedTuple):
    """What one ingest run did."""

    files: int
    events_new: int
    failed: int


# =============================================
# DISCOVERY
# =============================================


def find_collected_files(log_dir: Path) -> List[CollectedFile]:
    """Every collected log file, oldest collection first."""

    found: List[CollectedFile] = []

    for path in log_dir.iterdir():

        match = _COLLECTED_NAME.match(path.name)

        if match is None or not path.is_file():
            continue

        try:
            stamp = datetime.strptime(
                match.group("stamp"), "%Y-%m-%d_%H-%M-%S"
            )

        except ValueError:
            logger.warning("Ignoring %s: impossible date in name", path.name)
            continue

        # Collectors name files in this host's local time.

        found.append(
            CollectedFile(
                path=path,
                platform=_PLATFORM_BY_KIND[match.group("kind")],
                collected_at=stamp.astimezone(),
            )
        )

    found.sort(key=lambda item: (item.collected_at, item.path.name))

    return found


def _pending(
    conn: sqlite3.Connection, files: List[CollectedFile]
) -> List[CollectedFile]:
    """
    Files not ingested yet, or whose size has changed since.

    A size change means the file was still being written when it was
    read. Reading it again is safe, for the reason given in the module
    docstring.
    """

    done = {
        row["name"]: row["size_bytes"]
        for row in conn.execute("SELECT name, size_bytes FROM collected_files")
    }

    return [
        item
        for item in files
        if done.get(item.path.name) != item.path.stat().st_size
    ]


# =============================================
# PARSING
# =============================================


def _complete_lines(text: str) -> str:
    """
    *text* without a final line that has no newline.

    auth.log is copied while sshd may be writing to it, so a copy can
    end mid-line. Stored as is, that fragment would hash differently
    from the finished line in the next copy and count as a second event.
    The next copy contains the whole line, so nothing is lost.
    """

    end = text.rfind("\n")

    return text[: end + 1]


def _linux_events(text: str, collected_at: datetime) -> List[Event]:
    """
    Parse auth.log text, giving year-less syslog lines the right year.

    A traditional syslog line carries no year. Read in January, a line
    from late December would otherwise be dated eleven months in the
    future, and now that events are stored that mistake would be
    permanent. A line cannot be newer than the file it was copied into,
    so anything that appears to be belongs to the previous year.
    """

    year = collected_at.year

    parsed = linux_parser.parse_auth_log(text, assume_year=year)

    limit = collected_at + timedelta(days=1)

    if all(event.timestamp <= limit for event in parsed):
        return parsed

    previous = {
        event.event_id: event
        for event in linux_parser.parse_auth_log(text, assume_year=year - 1)
    }

    return [
        event
        if event.timestamp <= limit
        else previous.get(event.event_id, event)
        for event in parsed
    ]


def _sudo_commands(text: str, collected_at: datetime) -> List[Observation]:

    found: List[Observation] = []

    limit = collected_at + timedelta(days=1)

    for line in text.split("\n"):

        line = line.strip()

        if not linux_parser.is_sudo_command(line):
            continue

        stamp = patterns.parse_linux_timestamp(
            line, assume_year=collected_at.year
        )

        if stamp is not None and stamp > limit:
            stamp = patterns.parse_linux_timestamp(
                line, assume_year=collected_at.year - 1
            )

        # A count should not lose an entry over an unreadable time.

        found.append(
            Observation(
                timestamp=stamp or collected_at,
                platform=PLATFORM_LINUX,
                kind=OBSERVED_SUDO_COMMAND,
                raw=line,
            )
        )

    return found


_SYSTEM_TIME = re.compile(r"""SystemTime=['"](?P<time>[^'"]+)['"]""")


def _privileged_logons(text: str, collected_at: datetime) -> List[Observation]:

    found: List[Observation] = []

    for line in text.split("\n"):

        line = line.strip()

        if not windows_parser.count_privileged_logons(line):
            continue

        # Files collected before the v1.2 delimiter fix contain event
        # fragments. A fragment is not a record, and would hash
        # differently from the intact copy.

        try:
            ET.fromstring(line)

        except ET.ParseError:
            continue

        match = _SYSTEM_TIME.search(line)

        stamp = (
            windows_parser.parse_system_time(match.group("time"))
            if match
            else None
        )

        found.append(
            Observation(
                timestamp=stamp or collected_at,
                platform=PLATFORM_WINDOWS,
                kind=OBSERVED_PRIVILEGED_LOGON,
                raw=line,
            )
        )

    return found


# =============================================
# INGEST
# =============================================


def ingest_file(conn: sqlite3.Connection, item: CollectedFile) -> int:
    """
    Load one collected file. Returns the number of new events.

    Raises OSError if the file cannot be read, before anything is
    recorded, so it stays pending for the next run.
    """

    content = item.path.read_bytes()

    text = content.decode("utf-8", errors="ignore")

    if item.platform == PLATFORM_LINUX:

        text = _complete_lines(text)

        events = _linux_events(text, item.collected_at)

        observations = _sudo_commands(text, item.collected_at)

    else:

        events = windows_parser.parse_windows_security(text)

        observations = _privileged_logons(text, item.collected_at)

    # Whatever retention has deleted must not come back from a log that
    # still contains it.

    horizon = state.get_event_horizon(conn)

    if horizon is not None:

        events = [item for item in events if item.timestamp >= horizon]

        observations = [
            item for item in observations if item.timestamp >= horizon
        ]

    with transaction(conn):

        new = event_store.insert_events(conn, events)

        event_store.insert_observations(conn, observations)

        conn.execute(
            "INSERT INTO collected_files "
            "(name, platform, size_bytes, events_found, events_new, "
            "ingested_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (name) DO UPDATE SET "
            "size_bytes = excluded.size_bytes, "
            "events_found = excluded.events_found, "
            "events_new = events_new + excluded.events_new, "
            "ingested_at = excluded.ingested_at",
            (
                item.path.name,
                item.platform,
                len(content),
                len(events),
                new,
                timefmt.utc_now_db(),
            ),
        )

    logger.debug(
        "Ingested %s: %d event(s), %d new", item.path.name, len(events), new
    )

    return new


def ingest(config, conn: sqlite3.Connection) -> IngestResult:
    """Load every collected file that has not been ingested yet."""

    pending = _pending(conn, find_collected_files(config.log_dir))

    files = events_new = failed = 0

    for item in pending:

        try:
            events_new += ingest_file(conn, item)
            files += 1

        except OSError as error:
            logger.error("Could not read %s: %s", item.path.name, error)
            failed += 1

    if files:
        logger.info(
            "Ingested %d file(s): %d new event(s)", files, events_new
        )

    else:
        logger.debug("No new files to ingest")

    return IngestResult(files=files, events_new=events_new, failed=failed)


@contextmanager
def current_database(config) -> Iterator[sqlite3.Connection]:
    """
    The database, migrated and with all collected files loaded.

    What a detector opens. It makes ``homesoc collect`` followed by
    ``homesoc analyze`` work without a separate ingest step to forget.
    """

    conn = open_database(config)

    try:
        ingest(config, conn)

        yield conn

    finally:
        conn.close()
