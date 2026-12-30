"""
Linux authentication log parsing.

Turns ``auth.log`` text into normalized :class:`Event` objects. Pure
functions: no files, no thresholds, no idea of what counts as an alert.

Two authentication actions are recognised:

    ssh_login   sshd accepting or refusing a login
    sudo_auth   sudo refusing a password

A command run through sudo is not an Event. It records something being
done, not an attempt that succeeded or failed; ingest counts those
separately, with :func:`is_sudo_command`.

Account names come from whoever is connecting and can contain nearly
anything, including text that looks like a log message. See
:mod:`homesoc.common.patterns` for how that is kept from being believed.
"""

from __future__ import annotations

import re
from typing import List, Optional

from homesoc.common import patterns
from homesoc.common.log import get_logger
from homesoc.common.patterns import LinuxLine
from homesoc.parse.event import (
    ACTION_SSH_LOGIN,
    ACTION_SUDO_AUTH,
    CATEGORY_AUTHENTICATION,
    OUTCOME_FAILURE,
    OUTCOME_SUCCESS,
    PLATFORM_LINUX,
    Event,
)

logger = get_logger(__name__)


# =============================================
# SSH
# =============================================
#
# The account is matched greedily, so the address is the last one in the
# message: the one sshd wrote, not one inside the account name.
#
# Refused public keys are left out. sshd logs them only at a raised log
# level, and a client normally offers several keys before one works.
# =============================================

_SSH = re.compile(
    r"(?:"
    r"Failed (?:password|keyboard-interactive/pam)"
    r"|(?P<accepted>Accepted) \S+"
    r") for (?:invalid user )?(?P<account>.*)"
    r" from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?"
)


def _is_sshd(line: LinuxLine) -> bool:

    # OpenSSH 9.8 split the part that handles logins into sshd-session.

    return line.process in ("sshd", "sshd-session")


# =============================================
# SUDO
# =============================================
#
# A refused password is logged by PAM roughly as:
#
#   sudo: pam_unix(sudo:auth): authentication failure; logname=
#   uid=1000 euid=0 tty=/dev/pts/0 ruser= rhost=  user=alice
#
# Field order varies and some are commonly blank, so the fields are read
# as key=value pairs.
#
# For a local session, the account that typed the password may not be in
# the message at all: ruser and logname are filled in only sometimes, and
# user= is not reliably the person typing. None is the honest answer then.
# =============================================

_SUDO_FAILURE = re.compile(r"pam_\w+\(sudo:auth\): authentication failure;?(.*)")

_KEY_VALUE = re.compile(r"(\w+)=(\S*)")


def is_sudo_command(raw: str) -> bool:
    """Whether a log line records a command run through sudo."""

    line = patterns.parse_linux_line(raw)

    return (
        line is not None
        and line.process == "sudo"
        and " ; COMMAND=" in line.message
    )


# =============================================
# PARSER
# =============================================


def _fields(line: LinuxLine) -> Optional[dict]:
    """The event described by *line*, as Event.create arguments, or None."""

    if _is_sshd(line):

        match = _SSH.fullmatch(line.message)

        if match is None:
            return None

        return {
            "action": ACTION_SSH_LOGIN,
            "outcome": OUTCOME_SUCCESS if match["accepted"] else OUTCOME_FAILURE,
            "user": match["account"] or None,
            "source_ip": patterns.valid_ip(match["ip"]),
        }

    if line.process == "sudo":

        match = _SUDO_FAILURE.fullmatch(line.message)

        if match is None:
            return None

        pairs = dict(_KEY_VALUE.findall(match[1]))

        return {
            "action": ACTION_SUDO_AUTH,
            "outcome": OUTCOME_FAILURE,
            "user": pairs.get("ruser") or pairs.get("logname") or None,
            "source_ip": patterns.valid_ip(pairs.get("rhost")),
        }

    return None


def parse_auth_log(
    text: str, assume_year: Optional[int] = None
) -> List[Event]:
    """
    Parse ``auth.log`` text into authentication Events.

    A message logged several times, but shortened by rsyslog to one
    line, gives that many events. *assume_year* is for traditional
    syslog lines, which have no year of their own.
    """

    events: List[Event] = []

    skipped = 0

    # Not splitlines(): that also splits on characters such as form feed,
    # which would let an account name start a new "line".

    for raw in text.split("\n"):

        raw = raw.strip()

        line = patterns.parse_linux_line(raw)

        fields = None if line is None else _fields(line)

        if fields is None:
            continue

        timestamp = patterns.parse_linux_timestamp(raw, assume_year=assume_year)

        if timestamp is None:
            logger.debug("Impossible timestamp, skipping: %s", raw[:100])
            skipped += 1
            continue

        events.extend(
            Event.create(
                timestamp=timestamp,
                platform=PLATFORM_LINUX,
                category=CATEGORY_AUTHENTICATION,
                raw=raw,
                host=line.host,
                repeat=number,
                **fields,
            )
            for number in range(1, line.times + 1)
        )

    if skipped:
        logger.warning(
            "%d authentication line(s) had an impossible timestamp and "
            "were skipped",
            skipped,
        )

    return events
