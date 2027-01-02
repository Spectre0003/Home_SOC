"""
Replaying a captured log corpus against the rules (Stage 10).

A *scenario* is a directory holding one or more collected log files (named
like real collections, ``auth_*.log`` / ``windows_*.log``) and an
``expected.yaml`` saying which rules should fire and which must not.
:func:`run` ingests the corpus into a throwaway database, runs detection,
and checks the outcome. Each scenario is a regression test, so detection
coverage cannot quietly rot: if a rule stops firing, CI goes red.

Nothing here touches the real database or the network -- it builds an
ephemeral home in a temporary directory, with default settings, so a
scenario's result depends only on its logs and the rules, not on the
machine it runs on.
"""

from __future__ import annotations

import shutil
import tempfile
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import yaml

from homesoc.common.config import Config
from homesoc.common.log import get_logger
from homesoc.db import alerts as alert_store
from homesoc.db import open_database
from homesoc.detect import engine
from homesoc.report import incidents

logger = get_logger(__name__)

EXPECTED = "expected.yaml"


class ScenarioError(Exception):
    """A scenario could not be loaded or replayed."""


# =============================================
# A SCENARIO
# =============================================


@dataclass(frozen=True)
class Expect:
    """One alert a scenario requires, with optional specifics."""

    rule: str
    severity: Optional[str] = None
    source: Optional[str] = None
    account: Optional[str] = None

    def matches(self, row) -> bool:
        return (
            row["rule_id"] == self.rule
            and (self.severity is None or row["severity"] == self.severity.upper())
            and (self.source is None or row["source_ip"] == self.source)
            and (self.account is None or row["user_name"] == self.account)
        )

    def __str__(self) -> str:
        extra = [
            f"{name}={value}"
            for name, value in (
                ("severity", self.severity),
                ("source", self.source),
                ("account", self.account),
            )
            if value is not None
        ]
        return self.rule + (f" ({', '.join(extra)})" if extra else "")


@dataclass
class Scenario:
    """A named corpus and what it should detect."""

    name: str
    directory: Path
    description: str
    expect: List[Expect]
    forbid: List[str]
    no_other_alerts: bool
    incidents: Optional[int]


@dataclass
class Check:
    """One expectation, and whether it held."""

    ok: bool
    detail: str


@dataclass
class ReplayResult:
    """How one scenario replayed."""

    scenario: str
    checks: List[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)


# =============================================
# LOADING
# =============================================

_KNOWN_KEYS = {"name", "description", "expect", "forbid", "no_other_alerts", "incidents"}
_EXPECT_KEYS = {"rule", "severity", "source", "account"}


def load_scenario(directory: Path) -> Scenario:
    """Read the ``expected.yaml`` in *directory*."""

    directory = Path(directory)
    path = directory / EXPECTED

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

    except FileNotFoundError as error:
        raise ScenarioError(f"No {EXPECTED} in {directory}") from error

    except yaml.YAMLError as error:
        raise ScenarioError(f"Could not parse {path}: {error}") from error

    if not isinstance(data, dict):
        raise ScenarioError(f"{path} must be a mapping")

    unknown = set(data) - _KNOWN_KEYS

    if unknown:
        raise ScenarioError(f"{path}: unknown key(s): {', '.join(sorted(unknown))}")

    expect = []

    for item in data.get("expect") or []:

        if isinstance(item, str):
            item = {"rule": item}

        if not isinstance(item, dict) or "rule" not in item:
            raise ScenarioError(f"{path}: each 'expect' needs a 'rule'")

        bad = set(item) - _EXPECT_KEYS

        if bad:
            raise ScenarioError(f"{path}: unknown 'expect' key(s): {', '.join(sorted(bad))}")

        expect.append(Expect(**item))

    if not any(directory.glob("*.log")):
        raise ScenarioError(f"{directory} has no .log files to replay")

    return Scenario(
        name=data.get("name") or directory.name,
        directory=directory,
        description=data.get("description", ""),
        expect=expect,
        forbid=list(data.get("forbid") or []),
        no_other_alerts=bool(data.get("no_other_alerts", False)),
        incidents=data.get("incidents"),
    )


def discover(path: Path) -> List[Path]:
    """
    Scenario directories at *path*: itself if it is one, else its children.
    """

    path = Path(path)

    if not path.exists():
        raise ScenarioError(f"No such path: {path}")

    if (path / EXPECTED).is_file():
        return [path]

    found = sorted(
        child for child in path.iterdir() if (child / EXPECTED).is_file()
    )

    if not found:
        raise ScenarioError(f"No scenarios found under {path}")

    return found


# =============================================
# RUNNING
# =============================================


def _ephemeral_config(home: Path) -> Config:
    """A Config rooted at *home*, with default settings."""

    (home / "config.yaml").write_text(f"paths:\n  home: {home}\n", encoding="utf-8")

    return Config.load(home / "config.yaml")


def run(scenario: Scenario) -> ReplayResult:
    """Ingest the scenario's logs into a throwaway database and check it."""

    result = ReplayResult(scenario.name)

    with tempfile.TemporaryDirectory(prefix="homesoc-replay-") as tmp:

        config = _ephemeral_config(Path(tmp))
        config.ensure_directories()

        logs = list(scenario.directory.glob("*.log"))

        for log in logs:
            shutil.copy2(log, config.log_dir / log.name)

        # engine.run ingests and detects; then group into incidents.
        engine.run(config)
        total_incidents = incidents.generate(config).total

        with closing(open_database(config)) as conn:
            alerts = alert_store.all_alerts(conn)

    fired = {row["rule_id"] for row in alerts}

    # 1. Everything expected is present.
    for want in scenario.expect:

        hit = any(want.matches(row) for row in alerts)
        result.checks.append(
            Check(hit, f"expected {want}" + ("" if hit else " -- NOT fired"))
        )

    # 2. Nothing forbidden fired.
    for rule in scenario.forbid:

        clean = rule not in fired
        result.checks.append(
            Check(clean, f"forbade {rule}" + ("" if clean else " -- it fired"))
        )

    # 3. Optionally, nothing beyond the expected rules fired.
    if scenario.no_other_alerts:

        allowed = {want.rule for want in scenario.expect}
        extra = sorted(fired - allowed)
        result.checks.append(
            Check(
                not extra,
                "no other alerts"
                + ("" if not extra else f" -- also fired: {', '.join(extra)}"),
            )
        )

    # 4. Optionally, the incident count.
    if scenario.incidents is not None:

        same = total_incidents == scenario.incidents
        result.checks.append(
            Check(
                same,
                f"expected {scenario.incidents} incident(s), got {total_incidents}",
            )
        )

    return result
