"""
A detection rule, after validation.

There are two types:

``threshold``
    At least N matching events for one entity, with no pause between
    them longer than ``gap`` (ADR 0005). With ``distinct``, it is N
    different values of that field that are needed, not N events. With
    ``lasting``, the burst must also have gone on for that long, which
    is how a rule for slow attacks leaves fast ones to other rules.

``sequence``
    At least N events matching ``first``, followed within a set time by
    one matching ``then``.

Conditions are kept deliberately small (ADR 0001): a field equals a
value, is one of several, or is not. A rule needing more than that
belongs in code.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import FrozenSet, Optional, Tuple

from homesoc.common.patterns import scope_of
from homesoc.common.severity import Severity
from homesoc.parse.event import Event

TYPE_THRESHOLD = "threshold"
TYPE_SEQUENCE = "sequence"

# What a rule can call for. All of them are only simulated.

ACTION_BLOCK_IP = "block_ip"
ACTION_TICKET = "ticket"

ACTIONS = (ACTION_BLOCK_IP, ACTION_TICKET)

# Rule field name -> how to read it from an Event. A rule may refer to
# these and nothing else.

FIELDS = {
    "platform": lambda event: event.platform,
    "host": lambda event: event.host,
    "event.category": lambda event: event.event.category,
    "event.action": lambda event: event.event.action,
    "event.outcome": lambda event: event.event.outcome,
    "user.name": lambda event: event.user.name,
    "source.ip": lambda event: event.source.ip,
    "source.scope": lambda event: scope_of(event.source.ip),
    "logon_type": lambda event: event.logon_type,
    "status": lambda event: event.status,
    "sub_status": lambda event: event.sub_status,
}


@dataclass(frozen=True)
class Condition:
    """One field compared with one or more values."""

    field: str
    values: FrozenSet
    negated: bool = False

    def matches(self, event: Event) -> bool:
        return (FIELDS[self.field](event) in self.values) != self.negated


@dataclass(frozen=True)
class Match:
    """Conditions that must all hold."""

    conditions: Tuple[Condition, ...]

    def matches(self, event: Event) -> bool:
        return all(item.matches(event) for item in self.conditions)


@dataclass(frozen=True)
class Rule:
    """
    One detection rule.

    For a threshold rule, ``match``, ``threshold``, ``gap`` and possibly
    ``distinct`` and ``lasting`` are set. For a sequence rule, ``match`` and
    ``threshold`` describe the first part, and ``then`` and ``within``
    the rest.
    """

    rule_id: str
    title: str
    description: str
    type: str
    platform: Optional[str]
    severity: Severity
    technique: str
    group_by: Tuple[str, ...]
    match: Match
    threshold: int
    message: str
    gap: Optional[timedelta] = None
    distinct: Optional[str] = None
    lasting: Optional[timedelta] = None
    then: Optional[Match] = None
    within: Optional[timedelta] = None
    enabled: bool = True
    response: Tuple[str, ...] = ()
    false_positives: Tuple[str, ...] = ()
    references: Tuple[str, ...] = ()
