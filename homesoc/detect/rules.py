"""
The detection rules' identities.

Every alert names the rule that raised it. The logic still lives in the
detector modules and thresholds in config; Stage 4 moves both into YAML
files keyed by these same IDs. So an ID, once released, must not change:
stored alerts refer to it.

``technique`` is the MITRE ATT&CK technique, the vocabulary shared with
the separate detection-as-code repository (ADR 0001).
"""

from __future__ import annotations

from typing import NamedTuple

from homesoc.common.classification import Severity


class Rule(NamedTuple):
    """Identity and fixed metadata of one detection rule."""

    rule_id: str
    severity: Severity
    platform: str
    technique: str


LINUX_FAILED_LOGINS = Rule(
    "linux-failed-logins", Severity.MEDIUM, "Linux", "T1110"
)

LINUX_BRUTE_FORCE_SOURCE = Rule(
    "linux-brute-force-source", Severity.HIGH, "Linux", "T1110.001"
)

LINUX_SUDO_FAILURE = Rule(
    "linux-sudo-failure", Severity.MEDIUM, "Linux", "T1548.003"
)

WINDOWS_FAILED_LOGONS = Rule(
    "windows-failed-logons", Severity.MEDIUM, "Windows", "T1110"
)

WINDOWS_FAILED_ACCOUNT = Rule(
    "windows-failed-logons-account", Severity.MEDIUM, "Windows", "T1110.001"
)

CORRELATED_COMPROMISE = Rule(
    "correlated-failures-then-success", Severity.CRITICAL, "Correlated", "T1110"
)

ALL_RULES = (
    LINUX_FAILED_LOGINS,
    LINUX_BRUTE_FORCE_SOURCE,
    LINUX_SUDO_FAILURE,
    WINDOWS_FAILED_LOGONS,
    WINDOWS_FAILED_ACCOUNT,
    CORRELATED_COMPROMISE,
)
