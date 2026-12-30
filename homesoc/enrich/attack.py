"""
ATT&CK coverage: which techniques the enabled rules look for.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

from homesoc.rules.model import Rule

# Only what the built-in rules use. A rule of your own may name any
# technique; without a name here, its ID is shown alone. Tactics are left
# out on purpose: MITRE regroups techniques between versions, and
# Navigator already knows the current grouping.

TECHNIQUE_NAMES = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1133": "External Remote Services",
    "T1548.003": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
}


class Coverage(NamedTuple):
    """One technique, and the rules that look for it."""

    technique: str
    rules: Tuple[Rule, ...]

    @property
    def name(self) -> Optional[str]:
        return TECHNIQUE_NAMES.get(self.technique)


def coverage(rules: Iterable[Rule]) -> List[Coverage]:
    """Techniques covered by the enabled rules, in order of ID."""

    grouped: Dict[str, List[Rule]] = {}

    for rule in rules:
        if rule.enabled:
            grouped.setdefault(rule.technique, []).append(rule)

    return [
        Coverage(technique, tuple(grouped[technique]))
        for technique in sorted(grouped)
    ]


def navigator_layer(covered: List[Coverage]) -> dict:
    """
    Coverage as a layer for MITRE's ATT&CK Navigator (format 4.5).

    A technique's score is the number of rules for it. The ATT&CK version
    is not stated, so Navigator uses its current one.
    """

    entries = {
        item.technique: {
            "techniqueID": item.technique,
            "score": len(item.rules),
            "comment": "\n".join(rule.title for rule in item.rules),
        }
        for item in covered
    }

    # Without this, a covered sub-technique stays folded away.

    for technique in list(entries):

        parent, dot, _ = technique.partition(".")

        if dot:
            entries.setdefault(parent, {"techniqueID": parent})
            entries[parent]["showSubtechniques"] = True

    most = max((len(item.rules) for item in covered), default=1)

    return {
        "name": "Home SOC detection coverage",
        "versions": {"navigator": "5.0.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques covered by the enabled Home SOC rules. "
        "The score is the number of rules.",
        "gradient": {
            "colors": ["#cfe8ff", "#1f6feb"],
            "minValue": 0,
            "maxValue": most,
        },
        "techniques": [entries[technique] for technique in sorted(entries)],
    }
