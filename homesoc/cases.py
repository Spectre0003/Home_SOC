"""
Working on an incident: investigating, taking notes, closing, reopening.

    open  ->  investigating  ->  closed
      |                            ^  |
      +----------------------------+  |
      ^                               |
      +------------- reopened --------+

Each change needs a reason and goes into the incident's history, which
the database does not allow to be edited or deleted.
"""

from __future__ import annotations

import sqlite3

from homesoc.db import incidents as incident_store
from homesoc.db import transaction
from homesoc.enrich import scoring
from homesoc.enrich.context import Context

CONFIRMED = "confirmed"
TEST = "test"
FALSE_POSITIVE = "false_positive"

RESOLUTIONS = (CONFIRMED, TEST, FALSE_POSITIVE)

MAX_NOTE = 2000


class CaseError(Exception):
    """The change is not possible."""


def _find(conn: sqlite3.Connection, reference: str) -> sqlite3.Row:

    number = incident_store.parse_ref(reference)

    row = None if number is None else incident_store.get(conn, number)

    if row is None:
        raise CaseError(f"No incident {reference}")

    return row


def _text(note: str) -> str:

    note = " ".join(note.split())

    if not note:
        raise CaseError("The note is empty")

    if len(note) > MAX_NOTE:
        raise CaseError(f"The note is longer than {MAX_NOTE} characters")

    return note


def add_note(
    conn: sqlite3.Connection, reference: str, note: str, actor: str
) -> None:
    """Add a note, in any status."""

    text = _text(note)

    with transaction(conn):
        row = _find(conn, reference)
        incident_store.add_history(conn, row["id"], actor, "note", text)


def start(
    conn: sqlite3.Connection, reference: str, note: str, actor: str
) -> None:
    """Mark an open incident as being investigated."""

    text = _text(note) if note else ""

    with transaction(conn):

        row = _find(conn, reference)

        if row["status"] != "open":
            raise CaseError(f"{reference} is already {row['status']}")

        incident_store.set_status(conn, row["id"], "investigating")
        incident_store.add_history(conn, row["id"], actor, "started", text)


def close(
    conn: sqlite3.Connection,
    reference: str,
    resolution: str,
    note: str,
    actor: str,
    context: Context,
) -> None:
    """
    Close an incident, saying what it was.

    Scores are updated at once: a false positive no longer counts as an
    earlier attack by its source.
    """

    text = _text(note)

    if resolution not in RESOLUTIONS:
        raise CaseError(f"{resolution!r} is not a resolution")

    with transaction(conn):

        row = _find(conn, reference)

        if row["status"] == "closed":
            raise CaseError(f"{reference} is already closed; reopen it first")

        incident_store.set_status(
            conn, row["id"], "closed", resolution, row["last_activity"]
        )

        incident_store.add_history(
            conn,
            row["id"],
            actor,
            "closed",
            f"{resolution.replace('_', ' ')}: {text}",
        )

        scoring.update_all(conn, context)


def reopen(
    conn: sqlite3.Connection,
    reference: str,
    note: str,
    actor: str,
    context: Context,
) -> None:
    """Open a closed incident again."""

    text = _text(note)

    with transaction(conn):

        row = _find(conn, reference)

        if row["status"] != "closed":
            raise CaseError(f"{reference} is not closed")

        incident_store.set_status(conn, row["id"], "open")
        incident_store.add_history(conn, row["id"], actor, "reopened", text)

        scoring.update_all(conn, context)
