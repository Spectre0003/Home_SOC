"""
Files: reading what is new in a growing log, and storing what was collected.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, NamedTuple, Optional

from homesoc.collect import CollectionError

# =============================================
# STORING
# =============================================


def store(config, kind: str, data: bytes) -> Path:
    """
    Write *data* to a new file named after *kind* and the time.

    Never to an existing one: each file holds lines that are in no other.
    If two are made in the same second, the later gets the next second.
    """

    config.ensure_directories()

    stamp = datetime.now()

    while True:

        path = config.log_dir / f"{kind}_{stamp:%Y-%m-%d_%H-%M-%S}.log"

        try:
            handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break

        except FileExistsError:
            stamp += timedelta(seconds=1)

        except OSError as error:
            raise CollectionError(f"Could not create {path}: {error}") from error

    try:
        with open(handle, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

    except OSError as error:
        path.unlink(missing_ok=True)
        raise CollectionError(f"Could not write {path}: {error}") from error

    return path


# =============================================
# READING
# =============================================

HEAD_BYTES = 256


class Position(NamedTuple):
    """How far a log has been read, and what its beginning looked like."""

    read_to: int
    head: str


class NewLines(NamedTuple):
    """What was added to a log since a position."""

    data: bytes
    position: Position
    gap: bool   # whether lines may be missing before these


def _head(data: bytes, read_to: int) -> str:
    return hashlib.sha256(data[: min(read_to, HEAD_BYTES)]).hexdigest()


def _continues(data: bytes, position: Position) -> bool:
    """Whether *data* is the file that was read up to *position*."""

    return (
        len(data) >= position.read_to
        and _head(data, position.read_to) == position.head
    )


def _rotated(log: Path) -> List[Path]:
    """Older versions of *log* that are not compressed, oldest first."""

    found = [
        path
        for path in log.parent.glob(f"{log.name}[.-]*")
        if path.is_file() and path.suffix not in (".gz", ".xz", ".bz2", ".zst")
    ]

    return sorted(found, key=lambda path: path.stat().st_mtime)


def _whole_lines(data: bytes) -> bytes:
    """
    *data* without a last line that is still being written.

    Stored as it is, the fragment would count as a second event once the
    line is complete.
    """

    return data[: data.rfind(b"\n") + 1]


def read_new(log: Path, position: Optional[Position]) -> NewLines:
    """
    What was added to *log* since *position*, also if it was rotated.

    Without a position, everything in it.
    """

    # Read before looking for rotated files. If logrotate runs in between,
    # this is then the old file, complete, and the next run finds the rest.

    current = log.read_bytes()

    gap = False

    parts: List[bytes] = []

    begin = 0

    if position is not None and position.read_to == 0:

        # It was empty the last time, so there is nothing to recognise it
        # by. It may have been filled and rotated since. Lines that were
        # read before are ignored when they are stored.

        if _whole_lines(current):
            parts = [path.read_bytes() for path in _rotated(log)[-1:]]

    elif position is not None and _continues(current, position):
        begin = position.read_to

    elif position is not None:

        older = [path.read_bytes() for path in _rotated(log)]

        for index, data in enumerate(older):

            if _continues(data, position):
                parts = [data[position.read_to:], *older[index + 1:]]
                break

        else:
            gap = True
            parts = older[-1:]

    whole = _whole_lines(current)

    new = b"".join(
        part if part.endswith(b"\n") else part + b"\n" for part in parts if part
    )

    return NewLines(
        data=new + whole[begin:],
        position=Position(len(whole), _head(whole, len(whole))),
        gap=gap,
    )
