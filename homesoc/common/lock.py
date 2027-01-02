"""
One pipeline at a time.

A run from the timer and one started by hand could otherwise both notify
about the same incident. The lock belongs to the process, so nothing is
left behind if it is killed.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator


class AlreadyRunning(Exception):
    """Another run has not finished."""


@contextmanager
def only_run(config) -> Iterator[None]:
    """Hold the lock, or raise :class:`AlreadyRunning`."""

    try:
        import fcntl

    except ImportError:   # Windows, where nothing runs it on a timer
        yield
        return

    config.ensure_directories()

    path = config.database_path.with_suffix(".lock")

    with open(path, "w", encoding="utf-8") as handle:

        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)

        except BlockingIOError as error:
            raise AlreadyRunning(
                "Another run is in progress; try again in a moment"
            ) from error

        yield
