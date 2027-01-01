"""
Windows Security event collection.

Pulls new events from the Windows endpoint's Security log over WinRM,
rather than v1.0's model of a script run by hand on the endpoint that
``scp``s its own output to the SOC server (ADR 0002). The SOC server
initiates every collection; the endpoint holds no credential for the
SOC and keeps no state of its own — the watermark lives here, in the
database (``homesoc.db.state``).

A persisted watermark (the highest EventRecordID collected so far)
means each run asks Windows for only what's new since last time. That
is the actual fix for roadmap defect D10 — v1.0's collector always
pulled the latest 500 events regardless of what had already been
collected, guaranteeing overlap on every run.

Output lands under the same ``windows_*.log`` naming and one-XML-event-
per-line shape ``homesoc.parse.windows`` already expects (built in pass
2c), so nothing downstream of collection changed for this pass.

The policy decisions — bootstrap vs. incremental, and detecting a
cleared Security log — are deliberately plain Python functions with no
network call inside them (:func:`decide_watermark`, :func:`build_xpath`).
Only the mechanical "run this script against this endpoint" part
touches the network, so the decisions themselves can be tested without
a Windows box or any WinRM library at all.

Transport is ``pypsrp``, not ``pywinrm``. The first working version of
this module used pywinrm, whose ``run_ps`` doesn't speak true
PowerShell Remoting Protocol — it base64-encodes the script and
captures output through the older WinRS raw-command-shell transport,
which has to split large responses across multiple internal fragments
and reassemble them itself. Against a real endpoint, a bootstrap pull
of 500 events (roughly 500KB-1MB of XML) came back with most lines
corrupted at fragment boundaries — not duplicated, actually malformed,
confirmed by parsing every returned line and finding the overwhelming
majority unparseable. pypsrp implements true PSRP, the protocol
``Invoke-Command`` itself uses, with message-level framing built for
exactly this kind of bulk structured output. Only the functions in the
COLLECTION section below changed; everything above them is unaffected,
since none of it ever imported pywinrm to begin with.
"""

from __future__ import annotations

import re
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from homesoc.collect import CollectionError
from homesoc.common.log import get_logger
from homesoc.db import open_database, state

logger = get_logger(__name__)


LOG_NAME = "Security"

_RECORD_ID = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")


# =============================================
# POLICY (pure — no I/O, no network)
# =============================================


def decide_watermark(
    stored_watermark: Optional[int], head_id: Optional[int]
) -> Optional[int]:
    """
    Whether this collection is incremental or a bootstrap.

    Returns the watermark to filter from, or None to mean "bootstrap:
    take the most recent events, there is nothing to resume from".

    A *head_id* lower than *stored_watermark* means the Security log's
    current newest record is behind where we last left off — the log
    was cleared or replaced since the last collection. There is nothing
    to recover from that; the right response is to resume monitoring
    from a bounded recent window, not to keep filtering for a record ID
    that will never appear again.

    *head_id* being None (the endpoint's answer was not a number) is not
    treated as a clear: that would discard a perfectly good watermark.
    """

    if stored_watermark is None:
        return None

    if head_id is not None and head_id < stored_watermark:
        return None

    return stored_watermark


def build_xpath(event_ids: List[int], watermark: Optional[int]) -> str:
    """
    The event-log XPath filter for the given event IDs and watermark.

    No watermark means no lower bound at all — every matching event
    within whatever ``-MaxEvents`` cap the caller applies.
    """

    id_filter = " or ".join(f"EventID={event_id}" for event_id in event_ids)

    if watermark is not None:
        return f"*[System[({id_filter}) and (EventRecordID > {watermark})]]"

    return f"*[System[({id_filter})]]"


# =============================================
# POWERSHELL SCRIPT BUILDERS (pure — string in, string out)
# =============================================
#
# Placeholders use tokens that can't collide with PowerShell's own
# syntax (unlike str.format(), which would need every literal brace in
# the script escaped). Values placed into these come only from our own
# config and our own previously-stored state — never from anything an
# attacker could shape — so no injection concern applies here.
# =============================================

# Get-WinEvent treats "no events match" and "you may not read this log" as
# the same kind of error, and neither reaches pypsrp: it only reports an
# error that ends the script. So the script looks at the errors itself and
# returns any that matters as text. Errors about single events do not
# matter if there were events.

_ERROR_MARK = "HOMESOC-ERROR:"

_QUERY = """
$events = $null
$problems = @()
try {
    $events = Get-WinEvent __QUERY__ -ErrorAction SilentlyContinue -ErrorVariable problems
} catch {
    $problems = @($_)
}
$problems = @($problems | Where-Object {
    $_ -is [System.Management.Automation.ErrorRecord] -and
    $_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'
})
if (-not $events -and $problems.Count -gt 0) {
    '__ERROR_MARK__' + $problems[0].Exception.Message
}
""".replace("__ERROR_MARK__", _ERROR_MARK)

_HEAD_SCRIPT = (
    _QUERY.replace("__QUERY__", "-LogName '__LOG_NAME__' -MaxEvents 1")
    + "elseif ($events) { $events.RecordId } else { 0 }\n"
)

# 0x1E (ASCII Record Separator) rather than a newline. PowerShell's
# default output formatter word-wraps long strings to whatever console
# width the (headless, non-interactive) remote session reports —
# commonly around 80 columns — chopping every multi-hundred-character
# ToXml() document into several fragments before it ever leaves the
# Windows box, regardless of which Python library receives it. This
# was confirmed against a real endpoint: switching the transport
# library entirely (pywinrm to pypsrp) reproduced the exact same
# corrupted line count, which only makes sense if the damage happens
# on the PowerShell side before either library sees the bytes.
#
# 0x1E is not a workaround guess — the XML 1.0 Char production
# explicitly excludes it, so it cannot appear in well-formed event XML
# and is guaranteed, not just unlikely, not to collide with real
# content. Reconstruction on the Python side strips whatever incidental
# newlines the formatter inserted (our content never legitimately
# contains one) and splits on this delimiter instead of trusting
# newlines to mean anything during transit.
_RECORD_SEPARATOR = "\x1e"

_FETCH_SCRIPT = (
    _QUERY.replace(
        "__QUERY__",
        "-LogName '__LOG_NAME__' -FilterXPath '__XPATH__' "
        "-MaxEvents __MAX_EVENTS__ __OLDEST_FLAG__",
    )
    + """elseif ($events) {
    ($events | Sort-Object RecordId | ForEach-Object { $_.ToXml() }) -join [char]0x1E
}
"""
)


def build_head_script(log_name: str = LOG_NAME) -> str:
    """Script to find the log's current newest record ID."""

    return _HEAD_SCRIPT.replace("__LOG_NAME__", log_name)


def build_fetch_script(
    xpath: str, max_events: int, oldest: bool, log_name: str = LOG_NAME
) -> str:
    """
    Script to fetch matching events as one delimiter-joined string.

    *oldest* controls traversal direction, and the choice matters for
    correctness, not just style. Incremental collection (a watermark is
    set) uses ``-Oldest`` so a backlog bigger than *max_events* drains
    in order across successive runs — without it, ``-MaxEvents`` takes
    the *newest* N matches, which for a large backlog would skip every
    older-but-still-unseen event in between and silently lose them.
    Bootstrap collection (no watermark) wants exactly the opposite: the
    most recent events are the useful starting point, not whatever the
    log happens to have retained from years ago.

    The events are joined with ``-join [char]0x1E`` into a single
    returned string rather than left as separate pipeline objects — see
    the module-level comment on ``_RECORD_SEPARATOR`` for why newlines
    in the returned text can't be trusted to mark event boundaries.
    """

    script = _FETCH_SCRIPT

    script = script.replace("__XPATH__", xpath.replace("'", "''"))
    script = script.replace("__LOG_NAME__", log_name)
    script = script.replace("__MAX_EVENTS__", str(int(max_events)))
    script = script.replace("__OLDEST_FLAG__", "-Oldest" if oldest else "")

    return script


def reconstruct_events(raw: Optional[str]) -> List[str]:
    """
    Recover individual event XML documents from the script's raw output.

    Strips every ``\\r`` and ``\\n`` unconditionally before splitting on
    the record separator — safe specifically because our own emitted
    content never legitimately contains a real newline (``ToXml()`` is
    single-line by construction), so any newline present only exists
    because PowerShell's formatter inserted it while wrapping the
    string for a display width nothing is actually using.
    """

    if not raw:
        return []

    collapsed = raw.replace("\r", "").replace("\n", "")

    return [chunk for chunk in collapsed.split(_RECORD_SEPARATOR) if chunk.strip()]


def reported_error(raw: Optional[str]) -> Optional[str]:
    """The error a script returned as text, if it returned one."""

    text = " ".join((raw or "").split())

    return text[len(_ERROR_MARK):] if text.startswith(_ERROR_MARK) else None


def parse_record_ids(output: str) -> List[int]:
    """Every EventRecordID present in collected XML output."""

    return [int(match) for match in _RECORD_ID.findall(output)]


def _parse_single_int(raw: Optional[str]) -> Optional[int]:

    if not raw:
        return None

    try:
        return int(raw.strip())

    except ValueError:
        return None


# =============================================
# COLLECTION (the only part that touches the network)
# =============================================


def _run(client, script: str, host: str, username: str) -> str:
    """Run *script* on the endpoint and return its output."""

    try:
        output, streams, had_errors = client.execute_ps(script)

    except Exception as error:

        # pypsrp raises different exceptions for a refused connection, a
        # timeout, a wrong password and so on. All of them mean that
        # nothing was collected.

        raise CollectionError(f"Could not reach {host} over WinRM: {error}") from error

    problem = reported_error(output)

    if problem is None and had_errors:
        problem = "; ".join(str(e) for e in streams.error) or "no detail"

    if problem is not None:
        raise CollectionError(
            f"PowerShell on {host} reported: {problem} (if this is about "
            f"permissions, check that {username} is in 'Event Log Readers')"
        )

    return output or ""


def collect(config) -> List[Path]:
    """
    Pull new Windows Security events since the last collection.

    Returns the files written: one, or none if nothing was new. Raises
    :class:`CollectionError` if it could not find out.
    """

    host = config.windows_host

    username = config.get("collection.windows.username")

    password = config.windows_winrm_password

    if not username or not password:
        raise CollectionError(
            "No Windows credentials: set collection.windows.username in "
            "config.yaml and the HOMESOC_WINRM_PASSWORD environment variable"
        )

    try:
        from pypsrp.client import Client

    except ImportError as error:
        raise CollectionError(
            "pypsrp is not installed; run: pip install pypsrp"
        ) from error

    port = config.get("collection.windows.winrm_port")

    use_ssl = config.get("collection.windows.use_ssl")

    auth = config.get("collection.windows.auth")

    timeout = config.get("collection.windows.timeout_seconds")

    event_ids = config.get("collection.windows.event_ids")

    max_events = config.get("collection.windows.max_events")

    # The connection is not held open across the network calls below: a
    # slow endpoint has no business keeping the database busy.

    with closing(open_database(config)) as conn:

        stored_watermark = state.import_legacy_watermark(
            conn,
            config.windows_watermark_state,
            state.COLLECTOR_WINDOWS,
            host,
        )

    try:
        client = Client(
            server=host,
            username=username,
            password=password,
            ssl=use_ssl,
            auth=auth,
            port=port,
            connection_timeout=timeout,
        )

    except Exception as error:
        raise CollectionError(f"Could not connect to {host}: {error}") from error

    head_id = _parse_single_int(_run(client, build_head_script(), host, username))

    effective_watermark = decide_watermark(stored_watermark, head_id)

    if stored_watermark is not None and effective_watermark is None:

        logger.warning(
            "%s's Security log head (record %s) is behind the stored "
            "watermark (%s) — the log appears to have been cleared or "
            "replaced. Resuming from a bounded recent window; events "
            "between the old watermark and now may have been missed.",
            host,
            head_id,
            stored_watermark,
        )

    xpath = build_xpath(event_ids, effective_watermark)

    script = build_fetch_script(
        xpath, max_events, oldest=effective_watermark is not None
    )

    logger.info(
        "Collecting Windows events from %s (%s)",
        host,
        f"watermark={effective_watermark}"
        if effective_watermark is not None
        else "bootstrapping",
    )

    output = _run(client, script, host, username).strip("\ufeff \r\n")

    if not output:
        logger.info("No new Windows events since the last collection")
        return []

    events_xml = reconstruct_events(output)

    if not events_xml:
        raise CollectionError(f"{host} returned output without any events in it")

    # Regexing for EventRecordID only after reconstruction — the raw
    # output may have had a stray formatter-inserted newline landing
    # inside a short tag like this one; the reconstructed, delimiter-
    # split text doesn't have that problem, since every fake newline
    # has already been removed.

    joined = "\n".join(events_xml)

    record_ids = parse_record_ids(joined)

    if not record_ids:
        raise CollectionError(f"{host} returned events without record IDs")

    new_watermark = max(record_ids)

    config.ensure_directories()

    suffix = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    destination = config.log_dir / f"windows_{suffix}.log"

    # Written from the reconstructed list, one document per line — the
    # on-disk contract homesoc.parse.windows expects, restored exactly
    # regardless of whatever the formatter did to the text in transit.

    destination.write_text(joined + "\n", encoding="utf-8")

    # Only advance the watermark once the file is safely on disk — a
    # failure between the PSRP call and this write must not lose
    # events, the same principle homesoc.collect.linux follows for the
    # auth log copy. Ingest is separate: if it fails, the file is still
    # there and stays pending.

    with closing(open_database(config)) as conn:
        state.set_watermark(
            conn, state.COLLECTOR_WINDOWS, host, new_watermark
        )

    logger.info(
        "Collected %d new Windows event(s) into %s (watermark now %d)",
        len(events_xml),
        destination.name,
        new_watermark,
    )

    return [destination]
