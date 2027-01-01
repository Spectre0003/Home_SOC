"""
Linux log collection.

Port of ``collect_linux_logs.sh``. Behaviour is unchanged: the auth log
is copied to a timestamped file and the journal is dumped alongside it.

Two things the shell version did not do, both of which cost a run's
worth of confusion when they happen:

  * ``cp`` failing on a permission error printed to stderr and the
    script carried on to report "Collection complete". Here a failed
    copy is an error and the caller is told the collection produced
    nothing.
  * ``journalctl`` not being present, or exiting non-zero, was invisible
    because its output was redirected into the target file regardless,
    leaving a zero-byte log that looked like a successful collection of
    an empty journal.

The *entire* auth log is copied on every run, so consecutive copies
overlap. That is harmless: ingest stores each distinct line once.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from homesoc.collect import CollectionError
from homesoc.common.log import get_logger

logger = get_logger(__name__)


JOURNAL_TIMEOUT_SECONDS = 120


def timestamp_suffix(now: Optional[datetime] = None) -> str:
    """Filename suffix matching the v1.0 naming scheme."""

    return (now or datetime.now()).strftime("%Y-%m-%d_%H-%M-%S")


def collect_auth_log(config, suffix: str) -> Path:
    """
    Copy the authentication log into the SOC log directory.

    Returns the copy. Raises :class:`CollectionError` if there is none.
    """

    source = config.linux_auth_log

    destination = config.log_dir / f"auth_{suffix}.log"

    try:
        shutil.copy2(source, destination)

    except FileNotFoundError as error:
        raise CollectionError(
            f"{source} not found; set collection.linux.auth_log in config.yaml "
            "(a system that only uses journald has no auth.log)"
        ) from error

    except PermissionError as error:
        raise CollectionError(
            f"Permission denied reading {source}; add your user to the 'adm' group"
        ) from error

    except OSError as error:
        raise CollectionError(f"Could not copy {source}: {error}") from error

    size = destination.stat().st_size

    logger.info(
        "Collected auth log: %s (%s bytes)", destination.name, f"{size:,}"
    )

    if size == 0:
        logger.warning(
            "%s is empty — nothing will be detected from this collection",
            destination.name,
        )

    return destination


def collect_journal(config, suffix: str) -> Optional[Path]:
    """
    Dump the systemd journal into the SOC log directory.

    Note: nothing in the pipeline currently reads these files. They are
    collected because v1.0 collected them, and they are useful to have
    when investigating by hand — but they are the largest thing in the
    log directory and no detection depends on them. Disable with
    ``collection.linux.collect_journal: false`` if space matters.
    """

    destination = config.log_dir / f"journal_{suffix}.log"

    try:
        with open(destination, "w", encoding="utf-8") as handle:

            result = subprocess.run(
                ["journalctl", "--no-pager"],
                stdout=handle,
                stderr=subprocess.PIPE,
                timeout=JOURNAL_TIMEOUT_SECONDS,
                check=False,
            )

    except FileNotFoundError:
        logger.warning("journalctl not found — skipping journal collection")
        destination.unlink(missing_ok=True)
        return None

    except subprocess.TimeoutExpired:
        logger.warning(
            "journalctl timed out after %d seconds — skipping",
            JOURNAL_TIMEOUT_SECONDS,
        )
        destination.unlink(missing_ok=True)
        return None

    except PermissionError:
        logger.error("Permission denied writing %s", destination)
        return None

    if result.returncode != 0:

        message = result.stderr.decode("utf-8", errors="ignore").strip()

        logger.warning(
            "journalctl exited %d: %s", result.returncode, message or "no detail"
        )

        destination.unlink(missing_ok=True)
        return None

    size = destination.stat().st_size

    logger.info(
        "Collected journal: %s (%s bytes)", destination.name, f"{size:,}"
    )

    return destination


def check_not_silent(config) -> None:
    """
    Raise :class:`CollectionError` if nothing is written to the log.

    Reading a file that no longer grows works every time. Cron alone
    logs a session every hour on a normal server, so a day without a
    line means that logging itself stopped.
    """

    limit = config.get("collection.linux.max_quiet_hours")

    if limit is None:
        return

    hours = (time.time() - config.linux_auth_log.stat().st_mtime) / 3600

    if hours > limit:
        raise CollectionError(
            f"Nothing was written to {config.linux_auth_log} for {hours:.0f} "
            "hours; is rsyslog running?"
        )


def collect(config) -> List[Path]:
    """
    Run Linux collection. Returns the files collected.

    Raises :class:`CollectionError` if the authentication log could not
    be collected, or has stopped growing. In the second case its copy is
    kept and will still be ingested.
    """

    config.ensure_directories()

    suffix = timestamp_suffix()

    logger.info("Collecting Linux logs into %s", config.log_dir)

    collected = [collect_auth_log(config, suffix)]

    if config.get("collection.linux.collect_journal"):

        journal = collect_journal(config, suffix)

        if journal:
            collected.append(journal)

    else:
        logger.debug("Journal collection disabled in config")

    check_not_silent(config)

    logger.info("Collection complete: %d file(s)", len(collected))

    return collected
