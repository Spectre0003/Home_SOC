"""
Messages to a Discord channel, through a webhook.

Two things need care. The address of a webhook is a password: whoever has
it can post to the channel, so it never appears in a log or an error. And
parts of a message are chosen by the attacker, such as account names, so
they are shown as code, where Discord makes nothing of links, formatting
or mentions.
"""

from __future__ import annotations

import http.client
import json
import re
import sqlite3
import urllib.error
import urllib.request
from typing import List, Optional

from homesoc import __version__
from homesoc.db import health, timefmt
from homesoc.db import incidents as incident_store
from homesoc.db.notifications import NEW, REOPENED, WORSE, Pending
from homesoc.enrich.context import Context
from homesoc.enrich.scoring import explain, factors_of

TIMEOUT = 10

# Discord allows 10 embeds and 6,000 characters in all of them together.
MAX_SHOWN = 5
MAX_TITLE = 200
MAX_DESCRIPTION = 950
MAX_ALERTS = 3
MAX_TEXT = 180

# Discord refuses requests that do not say what they are, in this form.
USER_AGENT = f"DiscordBot (https://github.com/Spectre0003/home_soc, {__version__})"

COLOURS = {
    "CRITICAL": 0xB3261E,
    "HIGH": 0xE8710A,
    "MEDIUM": 0xF2B705,
    "LOW": 0x3B82C4,
}

LABELS = {NEW: "New", REOPENED: "Reopened", WORSE: "More severe"}

_WEBHOOK = re.compile(
    r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com"
    r"/api(?:/v[0-9]+)?/webhooks/[0-9]+/[A-Za-z0-9_-]+"
)


class NotifyError(Exception):
    """A message could not be sent. Never contains the webhook address."""


# =============================================
# SENDING
# =============================================


def check_url(url: Optional[str]) -> str:
    """*url* if it is the address of a Discord webhook."""

    url = (url or "").strip()

    if not _WEBHOOK.fullmatch(url):
        raise NotifyError(
            "The webhook address is not one from Discord; it should look like "
            "https://discord.com/api/webhooks/<number>/<token>"
        )

    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The message and the address are meant for Discord, nobody else."""

    def redirect_request(self, *args, **kwargs):
        return None


def post(url: str, message: dict) -> None:
    """Send *message*, or raise :class:`NotifyError`."""

    request = urllib.request.Request(
        # Without wait, Discord does not say if the message was not saved.
        url + "?wait=true",
        data=json.dumps(message).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )

    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=TIMEOUT):
            return

    except urllib.error.HTTPError as error:

        error.close()

        if error.code in (401, 403, 404):
            problem = f"Discord refused the webhook (HTTP {error.code}); was it deleted?"

        elif error.code == 429:
            problem = "Discord is limiting how much is sent"

        else:
            problem = f"Discord answered with HTTP {error.code}"

    except urllib.error.URLError as error:
        problem = f"Could not reach Discord: {error.reason}"

    except (OSError, http.client.HTTPException) as error:
        problem = f"Could not reach Discord: {type(error).__name__}"

    # Raised here, not above, so that no traceback has the request in it.

    raise NotifyError(problem)


# =============================================
# CONTENT
# =============================================


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def code(text: str) -> str:
    """*text* as inline code, which Discord shows exactly as it is."""

    # Invisible characters could reorder or hide what follows them.

    visible = "".join(c if c.isprintable() else " " for c in text)
    visible = " ".join(visible.replace("`", "'").split())

    return f"`{_shorten(visible or '?', MAX_TEXT)}`"


def _embed(conn: sqlite3.Connection, item: Pending, context: Context) -> dict:

    row = item.incident

    ref = incident_store.incident_ref(row["id"])

    source = "an unknown source"

    if row["source_ip"]:

        asset = context.asset_for_address(row["source_ip"])

        source = code(row["source_ip"]) + (f" ({code(asset.label)})" if asset else "")

    lines = [
        f"**{row['severity']}, risk {row['risk']}**",
        f"From {source} to {code(row['host'] or 'unknown')}",
        "",
    ]

    alerts = sorted(
        incident_store.alerts_of(conn, row["id"]), key=lambda a: -a["risk"]
    )

    lines += [f"- {code(alert['message'])}" for alert in alerts[:MAX_ALERTS]]

    if len(alerts) > MAX_ALERTS:
        lines.append(f"- and {len(alerts) - MAX_ALERTS} more")

    techniques = sorted({a["technique"] for a in alerts if a["technique"]})

    if techniques:
        lines += ["", f"ATT&CK: {', '.join(techniques[:5])}"]

    # Last, because it is the part that can be cut off.

    lines.append(f"Risk: {code(explain(factors_of(row)))}")

    return {
        "title": _shorten(f"{LABELS[item.reason]}: {row['title']}", MAX_TITLE),
        "description": _shorten("\n".join(lines), MAX_DESCRIPTION),
        "color": COLOURS.get(row["severity"], 0x808080),
        # Discord shows this in the reader's own time zone.
        "timestamp": row["last_activity"],
        "footer": {"text": f"{ref}, last activity"},
    }


def _time(stamp: str) -> str:
    """A time that Discord shows in the reader's own time zone."""

    return f"<t:{int(timefmt.from_db(stamp).timestamp())}:f>"


def _health_line(row: sqlite3.Row) -> str:

    since = _time(row["failing_since"])

    if row["collector"] == health.DETECTION.collector:
        effect = "No attack is being detected."
        works, fails = "Detection works", "Detection is not working"

    else:
        name = code(row["source"])
        effect = "Attacks there are not being detected."
        works, fails = f"Collecting from {name} works", f"Not collecting from {name}"

    if row["recovered_at"]:
        return (
            f"**{works} again.** It had failed from "
            f"{since} to {_time(row['recovered_at'])}."
        )

    return (
        f"**{fails}** since {since}. {effect}\n{code(row['problem'])}"
    )


def _incident_lines(found: List[Pending]) -> List[str]:

    if not found:
        return []

    number = len(found)

    content = f"**{number} incident{'s' if number > 1 else ''} to look at**"

    rest = found[MAX_SHOWN:]

    if rest:

        refs = [incident_store.incident_ref(item.incident["id"]) for item in rest]

        content += f"\nNot shown, with lower risk: {', '.join(refs[:20])}"

        if len(refs) > 20:
            content += f" and {len(refs) - 20} more"

    return [content]


def build(
    conn: sqlite3.Connection,
    found: List[Pending],
    sources: List[sqlite3.Row],
    context: Context,
) -> dict:
    """
    One message about the incidents in *found*, highest risk first, and
    the *sources* that stopped or started working.
    """

    lines = [_health_line(row) for row in sources] + _incident_lines(found)

    return {
        "username": "Home SOC",
        "content": "\n\n".join(lines),
        "embeds": [_embed(conn, item, context) for item in found[:MAX_SHOWN]],
        # Nobody is ever notified by name, whatever the text contains.
        "allowed_mentions": {"parse": []},
    }


def test_message() -> dict:
    """A message to see whether it arrives."""

    return {
        "username": "Home SOC",
        "content": "Test message. Notifications from Home SOC reach this channel.",
        "allowed_mentions": {"parse": []},
    }
