"""
What the ``enrichment`` section of config.yaml says about this network.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

from homesoc.common.patterns import valid_ip

LOW = "low"
NORMAL = "normal"
HIGH = "high"

CRITICALITIES = (LOW, NORMAL, HIGH)

_ASSET_KEYS = {"hosts", "addresses", "role", "criticality"}


class ContextError(Exception):
    """The enrichment settings are invalid."""


class Asset(NamedTuple):
    """One of your machines."""

    name: str
    role: str
    criticality: str

    @property
    def label(self) -> str:
        return f"{self.name}, {self.role}" if self.role else self.name


class Context:
    """Answers questions about hosts, addresses and accounts."""

    def __init__(
        self,
        hosts: Dict[str, Asset],
        addresses: Dict[str, Asset],
        privileged: frozenset,
        blocked: List[Tuple[object, str]],
    ):
        self._hosts = hosts
        self._addresses = addresses
        self._privileged = privileged
        self._blocked = blocked

    def asset_for_host(self, host: Optional[str]) -> Optional[Asset]:
        """
        The machine called *host* in a log.

        Windows may log its full domain name, so ``win-lab.home.lan`` is
        also found under ``win-lab``.
        """

        name = (host or "").lower()

        return self._hosts.get(name) or self._hosts.get(name.split(".")[0])

    def asset_for_address(self, address: Optional[str]) -> Optional[Asset]:
        return self._addresses.get(address or "")

    def is_privileged(self, account: Optional[str]) -> bool:
        return (account or "").lower() in self._privileged

    def blocked_reason(self, address: Optional[str]) -> Optional[str]:
        """Why *address* is on the blocklist, or None if it is not."""

        if valid_ip(address) is None:
            return None

        parsed = ipaddress.ip_address(address)

        for network, reason in self._blocked:
            if parsed in network:
                return reason

        return None


# =============================================
# READING
# =============================================


def _texts(value, where: str) -> List[str]:

    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        raise ContextError(f"{where} must be a list of text")

    return value


def _read_assets(settings) -> Tuple[Dict[str, Asset], Dict[str, Asset]]:

    where = "enrichment.assets"

    if not isinstance(settings, dict):
        raise ContextError(f"{where} must be a set of machines, or {{}}")

    hosts: Dict[str, Asset] = {}
    addresses: Dict[str, Asset] = {}

    for name, values in settings.items():

        here = f"{where}.{name}"

        values = values or {}

        if not isinstance(values, dict):
            raise ContextError(f"{here} must be a set of settings")

        unknown = sorted(set(values) - _ASSET_KEYS)

        if unknown:
            raise ContextError(
                f"{here}.{unknown[0]} is not a setting; "
                f"valid: {', '.join(sorted(_ASSET_KEYS))}"
            )

        criticality = values.get("criticality", NORMAL)

        if criticality not in CRITICALITIES:
            raise ContextError(
                f"{here}.criticality must be low, normal or high, "
                f"got {criticality!r}"
            )

        role = values.get("role") or ""

        if not isinstance(role, str):
            raise ContextError(f"{here}.role must be text")

        asset = Asset(str(name), role, criticality)

        for host in [str(name), *_texts(values.get("hosts", []), f"{here}.hosts")]:

            if hosts.setdefault(host.lower(), asset) is not asset:
                raise ContextError(f"{here}: host {host!r} is listed twice")

        for text in _texts(values.get("addresses", []), f"{here}.addresses"):

            address = valid_ip(text)

            if address is None:
                raise ContextError(f"{here}.addresses: {text!r} is not an address")

            if addresses.setdefault(address, asset) is not asset:
                raise ContextError(f"{here}: {address} is listed twice")

    return hosts, addresses


def _read_blocklist(path: Optional[str]) -> List[Tuple[object, str]]:
    """
    Addresses or networks, one per line, with a reason after ``#``.

        203.0.113.0/24   # scanning network, seen 2026-12-01
    """

    if path is None:
        return []

    if not isinstance(path, str):
        raise ContextError("enrichment.blocklist must be a path or null")

    try:
        text = Path(path).expanduser().read_text(encoding="utf-8")

    except (OSError, UnicodeDecodeError) as error:
        raise ContextError(f"enrichment.blocklist: {error}") from error

    found = []

    for number, line in enumerate(text.splitlines(), start=1):

        entry, _, reason = line.partition("#")

        if not entry.strip():
            continue

        try:
            network = ipaddress.ip_network(entry.strip(), strict=False)

        except ValueError as error:
            raise ContextError(
                f"enrichment.blocklist, line {number}: {error}"
            ) from error

        found.append((network, reason.strip()))

    return found


def read(settings: dict) -> Context:
    """Build the context from the ``enrichment`` settings, or raise."""

    hosts, addresses = _read_assets(settings["assets"])

    privileged = _texts(
        settings["privileged_accounts"], "enrichment.privileged_accounts"
    )

    return Context(
        hosts=hosts,
        addresses=addresses,
        privileged=frozenset(name.lower() for name in privileged),
        blocked=_read_blocklist(settings["blocklist"]),
    )
