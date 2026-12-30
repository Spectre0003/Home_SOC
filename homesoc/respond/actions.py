"""
Automated response: simulated only.

Each rule names the actions its alerts call for (``response`` in the rule
file). For every incident that is not closed, each action named by any of
its alerts is recorded once. Nothing is enforced: no firewall rule, no
``hosts.deny`` entry, no ticket in any other system. The database accepts
no status other than ``simulated``.
"""

from __future__ import annotations

from contextlib import closing
from typing import List, NamedTuple, Optional

from homesoc.common.log import get_logger
from homesoc.db import incidents as incident_store
from homesoc.db import open_database, transaction
from homesoc.rules import loader
from homesoc.rules.model import ACTION_BLOCK_IP

logger = get_logger(__name__)


class ResponseResult(NamedTuple):
    """What one response run did."""

    actions: List[str]
    no_response: int  # incidents whose rules call for nothing
    no_target: int


def _target(action: str, ref: str, alerts: list) -> Optional[str]:
    """What *action* applies to, given the alerts that call for it."""

    if action != ACTION_BLOCK_IP:
        return ref

    # Only an address the rule itself named. The likely source of an
    # alert about a whole host is not certain enough to block.

    return next((a["source_ip"] for a in alerts if a["source_ip"]), None)


def respond(config) -> ResponseResult:
    """Record the simulated actions each incident calls for."""

    rules = {rule.rule_id: rule for rule in loader.load(config)}

    recorded = []

    no_target: List[str] = []

    no_response = 0

    with closing(open_database(config)) as conn, transaction(conn):

        for row in incident_store.active(conn):

            ref = incident_store.incident_ref(row["id"])

            wanted: dict = {}

            for alert in incident_store.alerts_of(conn, row["id"]):

                rule = rules.get(alert["rule_id"])

                for action in rule.response if rule else ():
                    wanted.setdefault(action, []).append(alert)

            if not wanted:
                no_response += 1

            done = {
                action["action_type"]
                for action in incident_store.actions_of(conn, row["id"])
            }

            for action, alerts in wanted.items():

                if action in done:
                    continue

                target = _target(action, ref, alerts)

                if target is None:
                    no_target.append(ref)
                    continue

                action_id = incident_store.add_action(
                    conn, row["id"], action, target
                )

                recorded.append(
                    (incident_store.action_ref(action_id), action, target, ref)
                )

    if recorded:
        logger.info("New response actions generated: %d", len(recorded))

    for action_ref, action, target, ref in recorded:
        logger.info(
            "  [SIMULATED] %s - %s %s (incident %s)", action_ref, action, target, ref
        )

    if not recorded:
        logger.info("No new response actions")

    if no_target:
        logger.warning(
            "Nothing to block, no source address: %s", ", ".join(no_target)
        )

    if no_response:
        logger.info("Incidents that call for no action: %d", no_response)

    return ResponseResult(
        actions=[action_ref for action_ref, _, _, _ in recorded],
        no_response=no_response,
        no_target=len(no_target),
    )
