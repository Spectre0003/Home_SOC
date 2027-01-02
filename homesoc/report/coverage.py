"""
A detection-coverage report (Stage 10).

For each ATT&CK technique the enabled rules claim, it shows the rules and
whether a replay scenario exercises it and still passes. Committed on each
release, it makes detection coverage legible at a glance and its
progression visible in git history.

Live detection latency (from Atomic Red Team runs against the lab) is the
one column this cannot fill on its own, because it needs the lab; the
README's validation section covers that.
"""

from __future__ import annotations

from typing import Iterable, List, NamedTuple

from homesoc.enrich.attack import Coverage
from homesoc.rules.model import Rule

NONE = "\u2014"


class ScenarioOutcome(NamedTuple):
    """A replayed scenario: its name, the rules it asserts, and whether it passed."""

    name: str
    rules: frozenset
    ok: bool


class Row(NamedTuple):
    """One technique's line in the report."""

    technique: str
    name: str
    rules: str
    scenarios: str
    result: str


def rows(
    covered: List[Coverage],
    outcomes: Iterable[ScenarioOutcome],
    all_rules: Iterable[Rule],
) -> List[Row]:
    """Build one row per covered technique."""

    technique_of = {rule.rule_id: rule.technique for rule in all_rules}

    # Which techniques each scenario exercises, via the rules it asserts.
    per_scenario = [
        (
            outcome,
            {technique_of[rule] for rule in outcome.rules if rule in technique_of},
        )
        for outcome in outcomes
    ]

    result = []

    for item in covered:

        touching = [outcome for outcome, techs in per_scenario if item.technique in techs]

        if not touching:
            scenarios, verdict = NONE, "no scenario"

        elif all(outcome.ok for outcome in touching):
            scenarios = ", ".join(outcome.name for outcome in touching)
            verdict = "pass"

        else:
            failed = [outcome.name for outcome in touching if not outcome.ok]
            scenarios = ", ".join(outcome.name for outcome in touching)
            verdict = f"FAIL ({', '.join(failed)})"

        result.append(
            Row(
                technique=item.technique,
                name=item.name or "",
                rules=", ".join(rule.rule_id for rule in item.rules),
                scenarios=scenarios,
                result=verdict,
            )
        )

    return result


def as_markdown(report_rows: List[Row], when: str) -> str:
    """The report as a Markdown document."""

    tested = sum(1 for row in report_rows if row.result == "pass")

    lines = [
        "# Detection coverage",
        "",
        f"Generated {when}. One row per ATT&CK technique the enabled rules cover,",
        "with the replay scenario that exercises it. Regenerate with",
        "`homesoc coverage --report docs/coverage.md`.",
        "",
        f"{tested} of {len(report_rows)} technique(s) have a passing scenario.",
        "",
        "| Technique | Name | Rules | Scenario | Result |",
        "|---|---|---|---|---|",
    ]

    for row in report_rows:
        lines.append(
            f"| {row.technique} | {row.name} | {row.rules} | {row.scenarios} | {row.result} |"
        )

    lines += [
        "",
        "Live detection latency per technique comes from the lab validation runs "
        "described in the README, not from this report.",
        "",
    ]

    return "\n".join(lines)
