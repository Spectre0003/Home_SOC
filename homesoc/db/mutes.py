"""
Muting known activity for a while.

A muted alert is still raised, stored and scored. It just doesn't open an
incident or get announced. Three things keep a mute from hiding more than
it was meant to:

* It has an end, at most :data:`MAX_LENGTH` away.
* It covers only what happens after it was made, going by the time in the
  logs. What came before was not expected by anyone.
* An alert must fall inside it completely. If the activity started
  earlier or goes on longer, the alert counts as usual.

As in :mod:`homesoc.db.events`, nothing here commits; the caller owns
the transaction.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import List, Mapping, Optional

from homesoc.db import timefmt

MAX_LENGTH = timedelta(days=30)


def add(
    conn: sqlite3.Connection,
    *,
    source_ip: Optional[str],
    user_name: Optional[str],
    rule_id: Optional[str],
    length: timedelta,
    actor: str,
    reason: str,
    now: Optional[datetime] = None,
) -> int:
    """Start a mute now. Returns its id."""

    start = now or datetime.now(timezone.utc)

    return conn.execute(
        "INSERT INTO mutes (source_ip, user_name, rule_id, starts_at, until, "
        "actor, reason) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            source_ip,
            user_name,
            rule_id,
            timefmt.to_db(start),
            timefmt.to_db(start + length),
            actor,
            reason,
        ),
    ).lastrowid


def end(conn: sqlite3.Connection, mute_id: int) -> bool:
    """End a mute now. False if there is no such mute in effect."""

    now = timefmt.utc_now_db()

    return (
        conn.execute(
            "UPDATE mutes SET ended_at = ? "
            "WHERE id = ? AND ended_at IS NULL AND until > ?",
            (now, mute_id, now),
        ).rowcount
        == 1
    )


def all_mutes(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    """Every mute, newest first, with ``ends_at``: when it stopped or will."""

    return conn.execute(
        "SELECT *, COALESCE(ended_at, until) AS ends_at FROM mutes "
        "ORDER BY id DESC"
    ).fetchall()


def active(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    """The mutes in effect now."""

    now = timefmt.utc_now_db()

    return [mute for mute in all_mutes(conn) if mute["ends_at"] > now]


def covers(mute: Mapping, alert: Mapping) -> bool:
    """Whether *alert*, with times as stored, falls under *mute*."""

    if not (
        mute["starts_at"] <= alert["window_start"]
        and alert["last_event_at"] <= mute["ends_at"]
    ):
        return False

    if mute["source_ip"] is not None and mute["source_ip"] != (
        alert["source_ip"] or alert["likely_source"]
    ):
        return False

    if (
        mute["user_name"] is not None
        and mute["user_name"].lower() != (alert["user_name"] or "").lower()
    ):
        return False

    return mute["rule_id"] in (None, alert["rule_id"])


def is_muted(mutes: List[sqlite3.Row], alert: Mapping) -> bool:
    return any(covers(mute, alert) for mute in mutes)


def describe(mute: Mapping) -> str:
    """What a mute covers: ``192.0.2.1, account bob, rule linux-...``."""

    parts = [
        mute["source_ip"],
        mute["user_name"] and f"account {mute['user_name']}",
        mute["rule_id"] and f"rule {mute['rule_id']}",
    ]

    return ", ".join(part for part in parts if part)
