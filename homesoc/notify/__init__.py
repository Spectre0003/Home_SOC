"""
Telling someone about incidents, and about sources that are not being
collected (Stage 8, ADR 0009).

Everything that needs a message goes into a single one, so a run sends at
most one however much has happened. An incident is marked as sent only
after it was delivered: if that fails, the next run tries again. Being
told twice, after a crash at the wrong moment, is better than not at all.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import timedelta
from typing import List, NamedTuple

from homesoc.collect import runner
from homesoc.common.log import get_logger
from homesoc.db import health, notifications, open_database, transaction
from homesoc.db import incidents as incident_store
from homesoc.notify import discord

logger = get_logger(__name__)


class _Found(NamedTuple):

    incidents: List[notifications.Pending]
    sources: List[sqlite3.Row]


def _find(config, conn) -> _Found:

    return _Found(
        notifications.pending(conn, config.get("notify.min_risk")),
        health.pending(
            conn,
            runner.watched(config),
            timedelta(minutes=config.get("notify.collection_failing_minutes")),
        ),
    )


def message(config) -> dict:
    """The Discord message that would be sent now, or {} for none."""

    with closing(open_database(config)) as conn:

        found = _find(config, conn)

        return discord.build(conn, *found, config.context) if any(found) else {}


def send_pending(config) -> List[str]:
    """
    Send what is pending. Returns what it was about.

    Raises :class:`homesoc.notify.discord.NotifyError` if it could not be
    delivered.
    """

    url = discord.check_url(config.discord_webhook)

    with closing(open_database(config)) as conn:

        found = _find(config, conn)

        if not any(found):
            return []

        # No transaction is open while waiting for Discord.

        discord.post(url, discord.build(conn, *found, config.context))

        with transaction(conn):
            notifications.record(conn, found.incidents)
            health.mark_told(conn, found.sources)

    return [
        *(incident_store.incident_ref(item.incident["id"]) for item in found.incidents),
        *(
            "detection"
            if row["collector"] == health.DETECTION.collector
            else f"collecting from {row['source']}"
            for row in found.sources
        ),
    ]
