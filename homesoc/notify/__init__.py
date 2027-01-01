"""
Telling someone about incidents (Stage 8, ADR 0009).

Everything that needs a message goes into a single one, so a run sends at
most one however much has happened. An incident is marked as sent only
after it was delivered: if that fails, the next run tries again. Being
told twice, after a crash at the wrong moment, is better than not at all.
"""

from __future__ import annotations

from contextlib import closing
from typing import List

from homesoc.common.log import get_logger
from homesoc.db import incidents as incident_store
from homesoc.db import notifications, open_database, transaction
from homesoc.notify import discord

logger = get_logger(__name__)


def message(config) -> dict:
    """The Discord message that would be sent now, or {} for none."""

    with closing(open_database(config)) as conn:
        found = notifications.pending(conn, config.get("notify.min_risk"))
        return discord.build(conn, found, config.context) if found else {}


def send_pending(config) -> List[str]:
    """
    Send what is pending. Returns the incidents it was about.

    Raises :class:`homesoc.notify.discord.NotifyError` if it could not be
    delivered.
    """

    url = discord.check_url(config.discord_webhook)

    with closing(open_database(config)) as conn:

        found = notifications.pending(conn, config.get("notify.min_risk"))

        if not found:
            return []

        # No transaction is open while waiting for Discord.

        discord.post(url, discord.build(conn, found, config.context))

        with transaction(conn):
            notifications.record(conn, found)

    return [incident_store.incident_ref(item.incident["id"]) for item in found]
