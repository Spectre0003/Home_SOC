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

from homesoc.common.severity import Severity


class Rule(NamedTuple):
    """Identity and fixed metadata of one detection rule."""

    rule_id: str
    severity: Severity
    platform: str
    technique: str
    reason: str


LINUX_FAILED_LOGINS = Rule(
    rule_id="linux-failed-logins",
    severity=Severity.MEDIUM,
    platform="Linux",
    technique="T1110",
    reason="Multiple failed Linux login attempts",
)

LINUX_BRUTE_FORCE_SOURCE = Rule(
    rule_id="linux-brute-force-source",
    severity=Severity.HIGH,
    platform="Linux",
    technique="T1110.001",
    reason="Brute-force login activity from a single source IP",
)

LINUX_SUDO_FAILURE = Rule(
    rule_id="linux-sudo-failure",
    severity=Severity.MEDIUM,
    platform="Linux",
    technique="T1548.003",
    reason="Sudo authentication failure",
)

WINDOWS_FAILED_LOGONS = Rule(
    rule_id="windows-failed-logons",
    severity=Severity.MEDIUM,
    platform="Windows",
    technique="T1110",
    reason="Multiple failed Windows login attempts",
)

WINDOWS_FAILED_ACCOUNT = Rule(
    rule_id="windows-failed-logons-account",
    severity=Severity.MEDIUM,
    platform="Windows",
    technique="T1110.001",
    reason="Repeated failed Windows logins against a single account",
)

CORRELATED_COMPROMISE = Rule(
    rule_id="correlated-failures-then-success",
    severity=Severity.CRITICAL,
    platform="Correlated",
    technique="T1110",
    reason="Failed logins followed by a successful login",
)

ALL_RULES = (
    LINUX_FAILED_LOGINS,
    LINUX_BRUTE_FORCE_SOURCE,
    LINUX_SUDO_FAILURE,
    WINDOWS_FAILED_LOGONS,
    WINDOWS_FAILED_ACCOUNT,
    CORRELATED_COMPROMISE,
)

_REASONS = {rule.rule_id: rule.reason for rule in ALL_RULES}


def reason_for(rule_id: str) -> str:
    """Why a rule fires. An alert may outlive its rule; then, the ID."""

    return _REASONS.get(rule_id, rule_id)
