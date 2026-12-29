"""
Severity levels.

Until v1.3 this module also worked out an alert's severity, platform and
reason by searching its message text. Alerts now carry those as fields,
set by the rule that raised them (:mod:`homesoc.detect.rules`), so
rewording a message can no longer change its severity.
"""

from __future__ import annotations

from enum import IntEnum


class Severity(IntEnum):
    """
    Ordered severity levels, so ``severity >= Severity.HIGH`` works.

    ``.name`` is the form stored and displayed. Values are spaced so a
    level can be added between two others.
    """

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    def __str__(self) -> str:
        return self.name
