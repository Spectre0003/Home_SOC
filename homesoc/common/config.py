"""
Configuration loading for Home SOC.

Every path, threshold, and timezone that was previously hardcoded in the
v1.0 scripts lives here. Nothing else in the codebase should contain an
absolute path or a magic number.

Resolution order (first match wins):

    1. an explicit path passed to Config.load()
    2. $HOMESOC_CONFIG
    3. ./config.yaml
    4. ~/.config/homesoc/config.yaml
    5. built-in defaults only

A user config is deep-merged over the defaults below, so a partial file
containing only the keys you want to change is valid.
"""

from __future__ import annotations

import copy
import os
from datetime import timedelta
from pathlib import Path
from typing import Any, Optional

import yaml

from homesoc.enrich import context

# =============================================
# ERRORS
# =============================================


class ConfigError(Exception):
    """Raised when a config file is missing, malformed, or invalid."""


# =============================================
# DEFAULTS
# =============================================
#
# A run with no config file uses exactly these. What to detect, and the
# thresholds, are not here but in the rule files (homesoc/rules).
# =============================================

DEFAULTS: dict = {
    "paths": {
        "home": "~/homesoc",
        "logs": "{home}/logs",
        "dashboard": "{home}/dashboard.html",
        # Stage 3: the SQLite datastore (ADR 0004). It holds raw log
        # lines, usernames and source addresses, so it is created
        # owner-only and must never be committed -- see .gitignore.
        "database": "{home}/homesoc.db",
        "backups": "{home}/backups",
    },
    "database": {
        # How long a writer waits on a locked database before giving
        # up. Only matters once collection and analysis can overlap
        # (cron, Stage 8); a single interactive run never contends.
        "busy_timeout_ms": 5000,
        # Automatic pre-migration backups kept, newest first. Manual
        # `homesoc db backup` files are never pruned.
        "backup_keep": 5,
    },
    "collection": {
        "linux": {
            "auth_log": "/var/log/auth.log",
            # A log without a new line for this long means logging
            # stopped. Null turns the check off.
            "max_quiet_hours": 24,
        },
        "windows": {
            # Populated in Stage 2 pass 2e, which inverts collection to
            # a pull over WinRM (ADR 0002). Windows Event XML's own
            # TimeCreated is always UTC, so there is no timezone
            # setting here any more — Stage 1's config.windows.timezone
            # existed only because the old rendered-text collector gave
            # local time with no offset attached.
            "host": None,
            "username": None,
            # Never required to live here — HOMESOC_WINRM_PASSWORD is
            # checked first. This key exists purely as a documented
            # fallback for a lab where that's more convenient.
            "password": None,
            "winrm_port": 5985,
            "use_ssl": False,
            "auth": "ntlm",
            "timeout_seconds": 30,
            "event_ids": [4624, 4625, 4672],
            "max_events": 500,
        },
    },
    "rules": {
        # A folder of your own rule files, used alongside the built-in
        # ones.
        "directory": None,
        # Changes to individual rules, by rule ID.
        "overrides": {},
    },
    "enrichment": {
        # Your machines, by name.
        "assets": {},
        "privileged_accounts": ["root", "administrator"],
        # A file of addresses to treat as hostile.
        "blocklist": None,
    },
    "incidents": {
        # Alerts from one source belong to the same incident unless they
        # are further apart than this.
        "gap_minutes": 60,
    },
    "notify": {
        # Incidents with a lower risk score are not worth a message.
        "min_risk": 60,
        # A source must have been failing this long to be worth a message.
        "collection_failing_minutes": 30,
        "discord": {
            # Null turns notifications off. HOMESOC_DISCORD_WEBHOOK comes
            # first.
            "webhook_url": None,
        },
    },
    "reporting": {
        "recent_limit": 10,
    },
    "retention": {
        # Alerts and incidents are always kept.
        "events_days": 90,
        "files_days": 14,
        # Once a day, as part of `homesoc run`.
        "automatic": True,
    },
    "schedule": {
        # For `homesoc schedule install`.
        "every_minutes": 5,
    },
    "web": {
        # `homesoc web`. Localhost only by default: see the README before
        # changing the host.
        "host": "127.0.0.1",
        "port": 8787,
    },
    "logging": {
        "level": "INFO",
        "to_file": True,
        "filename": "homesoc.log",
    },
}


VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}

# pypsrp's supported auth mechanisms. "ntlm" is the practical default
# for a workgroup lab with no domain — Kerberos needs one, "basic"
# sends credentials with essentially no protection, and "credssp" needs
# CredSSP enabled on the endpoint for no benefit here. Unlike pywinrm,
# pypsrp treats encryption and authentication as separate settings —
# there is no "plaintext"/"ssl" entry here because that's what
# collection.windows.use_ssl controls instead.
VALID_WINRM_AUTH = {
    "negotiate", "kerberos", "ntlm", "credssp", "basic", "certificate",
}


# =============================================
# HELPERS
# =============================================


_UNSET = object()


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge *override* into a copy of *base*."""

    result = copy.deepcopy(base)

    for key, value in override.items():

        if (
            key in result
            and isinstance(result[key], dict)
            and isinstance(value, dict)
        ):
            result[key] = _deep_merge(result[key], value)

        else:
            result[key] = value

    return result


def _collect_unknown_keys(
    defaults: dict, user: dict, prefix: str = ""
) -> list:
    """
    Return dotted key names present in *user* but not in *defaults*.

    Typos in a config file are otherwise silent — the value is loaded,
    nothing reads it, and the setting appears to have no effect.
    """

    unknown = []

    for key, value in user.items():

        dotted = f"{prefix}{key}"

        if key not in defaults:
            unknown.append(dotted)
            continue

        # Names chosen by the user, not settings. They are checked by the
        # code that reads them.

        if dotted in ("rules.overrides", "enrichment.assets"):
            continue

        if isinstance(value, dict) and isinstance(defaults[key], dict):
            unknown.extend(
                _collect_unknown_keys(defaults[key], value, f"{dotted}.")
            )

    return unknown


# Settings up to v1.3 that are now part of a rule:
# old key -> (v1.3 default, setting, unit, rules)

_BURST_RULES = (
    "linux-failed-logins",
    "linux-brute-force-source",
    "linux-sudo-failure",
    "windows-failed-logons",
    "windows-failed-logons-account",
)

_SEQUENCE_RULES = ("correlated-failures-then-success",)

_MOVED = {
    "detection.burst_gap_minutes": (60, "gap", "m", _BURST_RULES),
    "detection.linux.failed_login_threshold": (
        5, "threshold", "", _BURST_RULES[0:1]
    ),
    "detection.linux.bruteforce_per_ip_threshold": (
        5, "threshold", "", _BURST_RULES[1:2]
    ),
    "detection.windows.failed_login_threshold": (
        5, "threshold", "", _BURST_RULES[3:4]
    ),
    "detection.windows.failed_per_account_threshold": (
        3, "threshold", "", _BURST_RULES[4:5]
    ),
    "correlation.window_minutes": (5, "within", "m", _SEQUENCE_RULES),
    "correlation.min_failures": (3, "threshold", "", _SEQUENCE_RULES),
}


def _move_old_settings(user: dict) -> list:
    """
    Turn v1.3 detection settings in *user* into rule overrides.

    A threshold someone chose must not go back to the default because
    the setting has a new home. Values still at the old default need no
    override. Returns messages for the user.
    """

    notices = []

    for dotted, (default, setting, unit, rule_ids) in _MOVED.items():

        *parents, last = dotted.split(".")

        node = user

        for part in parents:
            node = node.get(part) if isinstance(node, dict) else None

        if not isinstance(node, dict) or last not in node:
            continue

        value = node.pop(last)

        if value == default:
            continue

        rules = user.get("rules") or {}
        overrides = rules.get("overrides") or {}

        for rule_id in rule_ids:

            chosen = overrides.setdefault(rule_id, {})
            chosen.setdefault(setting, f"{value}{unit}" if unit else value)

            notices.append(
                f"{dotted} is now rules.overrides.{rule_id}.{setting}; "
                f"using {chosen[setting]}"
            )

        user["rules"] = {**rules, "overrides": overrides}

    # Which actions to simulate is up to each rule now. Unlike a
    # threshold, the old setting cannot be translated without reading the
    # rules.

    response = user.pop("response", None)

    if response is not None:

        changed = response not in (
            {"severities": ["CRITICAL"], "action_type": "block_ip"}, {}
        )

        notices.append(
            "the 'response' section is no longer used and can be deleted; "
            "each rule has its own response"
            + (
                ". Yours differed from the default: set rules.overrides."
                "<rule>.response instead"
                if changed
                else ""
            )
        )

    # Nothing ever read the copies of the journal.

    linux = user.get("collection")
    linux = linux.get("linux") if isinstance(linux, dict) else None

    if isinstance(linux, dict) and linux.pop("collect_journal", False):
        notices.append(
            "collection.linux.collect_journal is no longer used and can be "
            "deleted; use journalctl to look at the journal"
        )

    # Whatever is left in these sections was never a setting, and is
    # reported as unknown. Empty ones were just the old example file.

    for section in ("detection", "correlation"):

        if section not in user:
            continue

        if isinstance(user[section], dict):
            for name in ("linux", "windows"):
                if user[section].get(name) == {}:
                    del user[section][name]

        if not user[section]:
            del user[section]
            notices.append(
                f"the '{section}' section is no longer used and can be "
                "deleted; thresholds are now in the rules"
            )

    return notices


def _default_search_paths() -> list:
    """Config locations tried in order when no path is given."""

    paths = []

    env_path = os.environ.get("HOMESOC_CONFIG")

    if env_path:
        paths.append(Path(env_path))

    paths.append(Path.cwd() / "config.yaml")
    paths.append(Path.home() / ".config" / "homesoc" / "config.yaml")

    return paths


# =============================================
# CONFIG
# =============================================


class Config:
    """
    Loaded, validated Home SOC configuration.

    Access nested values with dotted keys:

        config.get("retention.events_days")

    Paths and typed values are exposed as properties, so callers never
    build paths by string concatenation.
    """

    # Filenames are derived from the log directory rather than being
    # configurable individually — one directory to point at, not nine.

    WINDOWS_WATERMARK = "windows_watermark.json"

    def __init__(
        self,
        data: dict,
        source: Optional[Path] = None,
        unknown_keys: Optional[list] = None,
        notices: Optional[list] = None,
    ):
        self._data = data
        self.source = source
        self.unknown_keys = unknown_keys or []
        self.notices = notices or []

        self._paths = self._resolve_paths(data["paths"])

        self._validate()

    # -----------------------------------------
    # Loading
    # -----------------------------------------

    @classmethod
    def load(cls, path=None) -> "Config":
        """
        Load configuration from *path*, or from the default search
        locations. Falls back to built-in defaults if nothing is found.
        """

        candidates = (
            [Path(path)] if path is not None else _default_search_paths()
        )

        for candidate in candidates:

            candidate = candidate.expanduser()

            if not candidate.is_file():
                continue

            try:
                with open(candidate, "r", encoding="utf-8") as handle:
                    user_data = yaml.safe_load(handle) or {}

            except yaml.YAMLError as exc:
                raise ConfigError(
                    f"Could not parse {candidate}: {exc}"
                ) from exc

            except PermissionError as exc:
                raise ConfigError(
                    f"Permission denied reading {candidate}"
                ) from exc

            if not isinstance(user_data, dict):
                raise ConfigError(
                    f"{candidate} must contain a YAML mapping at the top level"
                )

            notices = _move_old_settings(user_data)

            return cls(
                notices=notices,
                data=_deep_merge(DEFAULTS, user_data),
                source=candidate,
                unknown_keys=_collect_unknown_keys(DEFAULTS, user_data),
            )

        # An explicit path that does not exist is an error; falling back
        # to defaults silently would hide a typo in --config.

        if path is not None:
            raise ConfigError(f"Config file not found: {path}")

        return cls(data=copy.deepcopy(DEFAULTS), source=None)

    # -----------------------------------------
    # Path resolution
    # -----------------------------------------

    @staticmethod
    def _resolve_paths(raw: dict) -> dict:
        """
        Expand ~ and the {home} / {logs} tokens, and make every path
        absolute. Tokens are substituted iteratively so that entries may
        reference each other in any order.
        """

        resolved = {}

        for key, value in raw.items():

            if not isinstance(value, str):
                raise ConfigError(f"paths.{key} must be a string")

            resolved[key] = value

        for _ in range(5):

            changed = False

            for key, value in resolved.items():

                if "{" not in value:
                    continue

                new_value = value.format(**resolved)

                if new_value != value:
                    resolved[key] = new_value
                    changed = True

            if not changed:
                break

        else:
            raise ConfigError(
                "Circular reference in paths: could not resolve "
                "{...} tokens after 5 passes"
            )

        return {
            key: Path(value).expanduser().resolve()
            for key, value in resolved.items()
        }

    # -----------------------------------------
    # Validation
    # -----------------------------------------

    def _validate(self) -> None:

        positive_ints = [
            "collection.windows.max_events",
            "collection.windows.winrm_port",
            "collection.windows.timeout_seconds",
            "reporting.recent_limit",
            "database.busy_timeout_ms",
            "database.backup_keep",
            "retention.events_days",
            "incidents.gap_minutes",
            "retention.files_days",
            "notify.collection_failing_minutes",
        ]

        if self.get("collection.linux.max_quiet_hours") is not None:
            positive_ints.append("collection.linux.max_quiet_hours")

        for key in positive_ints:

            value = self.get(key)

            if not isinstance(value, int) or isinstance(value, bool):
                raise ConfigError(f"{key} must be an integer, got {value!r}")

            if value < 1:
                raise ConfigError(f"{key} must be at least 1, got {value}")

        min_risk = self.get("notify.min_risk")

        if (
            not isinstance(min_risk, int)
            or isinstance(min_risk, bool)
            or not 0 <= min_risk <= 100
        ):
            raise ConfigError(
                f"notify.min_risk must be from 0 to 100, got {min_risk!r}"
            )

        # The value is a secret, so the message does not repeat it.

        if not isinstance(self.get("notify.discord.webhook_url"), (str, type(None))):
            raise ConfigError("notify.discord.webhook_url must be text or null")

        every = self.get("schedule.every_minutes")

        # Anything else would leave an uneven pause at the full hour.

        if not isinstance(every, int) or isinstance(every, bool) or not (
            1 <= every <= 30 and 60 % every == 0
        ):
            raise ConfigError(
                "schedule.every_minutes must divide an hour evenly, such as "
                f"1, 5, 10, 15 or 30; got {every!r}"
            )

        if not isinstance(self.get("retention.automatic"), bool):
            raise ConfigError("retention.automatic must be true or false")

        if not isinstance(self.get("web.host"), str):
            raise ConfigError("web.host must be text, such as 127.0.0.1")

        web_port = self.get("web.port")

        if not isinstance(web_port, int) or isinstance(web_port, bool) or not (
            1 <= web_port <= 65535
        ):
            raise ConfigError(f"web.port must be a valid port (1-65535), got {web_port!r}")

        directory = self.get("rules.directory")

        if directory is not None and not isinstance(directory, str):
            raise ConfigError(
                f"rules.directory must be a path or null, got {directory!r}"
            )

        if not isinstance(self.get("rules.overrides"), dict):
            raise ConfigError(
                "rules.overrides must be a set of rule IDs, or {} for none"
            )

        try:
            self.context = context.read(self.get("enrichment"))

        except context.ContextError as error:
            raise ConfigError(str(error)) from error

        winrm_port = self.get("collection.windows.winrm_port")

        if not (1 <= winrm_port <= 65535):
            raise ConfigError(
                f"collection.windows.winrm_port must be a valid port "
                f"(1-65535), got {winrm_port}"
            )

        auth = self.get("collection.windows.auth")

        if auth not in VALID_WINRM_AUTH:
            raise ConfigError(
                f"Unknown collection.windows.auth {auth!r}. "
                f"Valid values: {', '.join(sorted(VALID_WINRM_AUTH))}"
            )

        use_ssl = self.get("collection.windows.use_ssl")

        if not isinstance(use_ssl, bool):
            raise ConfigError(
                f"collection.windows.use_ssl must be true or false, "
                f"got {use_ssl!r}"
            )

        level = self.get("logging.level")

        if level not in VALID_LOG_LEVELS:
            raise ConfigError(
                f"Unknown logging.level {level!r}. "
                f"Valid values: {', '.join(sorted(VALID_LOG_LEVELS))}"
            )

        event_ids = self.get("collection.windows.event_ids")

        if not isinstance(event_ids, list) or not event_ids:
            raise ConfigError(
                "collection.windows.event_ids must be a non-empty list"
            )

        for event_id in event_ids:

            if not isinstance(event_id, int) or isinstance(event_id, bool):
                raise ConfigError(
                    f"collection.windows.event_ids entries must be integers, "
                    f"got {event_id!r}"
                )

    # -----------------------------------------
    # Generic access
    # -----------------------------------------

    def get(self, dotted_key: str, default: Any = _UNSET) -> Any:
        """Look up a nested value by dotted key."""

        node: Any = self._data

        for part in dotted_key.split("."):

            if not isinstance(node, dict) or part not in node:

                if default is _UNSET:
                    raise ConfigError(f"Unknown config key: {dotted_key}")

                return default

            node = node[part]

        return node

    def as_dict(self) -> dict:
        """A deep copy of the merged configuration."""

        return copy.deepcopy(self._data)

    # -----------------------------------------
    # Paths
    # -----------------------------------------

    @property
    def home(self) -> Path:
        return self._paths["home"]

    @property
    def log_dir(self) -> Path:
        return self._paths["logs"]

    @property
    def dashboard_file(self) -> Path:
        return self._paths["dashboard"]

    @property
    def windows_watermark_state(self) -> Path:
        """The v1.2 watermark file; read once to import it, never written."""

        return self.log_dir / self.WINDOWS_WATERMARK

    @property
    def database_path(self) -> Path:
        return self._paths["database"]

    @property
    def backup_dir(self) -> Path:
        return self._paths["backups"]

    @property
    def run_log(self) -> Path:
        return self.log_dir / self.get("logging.filename")

    @property
    def rules_directory(self) -> Optional[Path]:
        """Folder of the user's own rules, if configured."""

        value = self.get("rules.directory")

        return Path(value).expanduser() if value else None

    @property
    def linux_auth_log(self) -> Path:
        return Path(
            self.get("collection.linux.auth_log")
        ).expanduser()

    @property
    def windows_host(self) -> Optional[str]:
        return self.get("collection.windows.host")

    @property
    def windows_winrm_password(self) -> Optional[str]:
        """
        The WinRM password, preferring the environment over the file.

        HOMESOC_WINRM_PASSWORD is checked first, so the password never
        has to live on disk as part of this project's own files at all
        — config.yaml being gitignored is not the same guarantee as it
        never touching disk. collection.windows.password exists purely
        as a documented fallback for a lab where that trade-off is
        acceptable.
        """

        env_value = os.environ.get("HOMESOC_WINRM_PASSWORD")

        if env_value:
            return env_value

        return self.get("collection.windows.password")

    @property
    def discord_webhook(self) -> Optional[str]:
        """
        Where to send notifications, or None if they are off.

        HOMESOC_DISCORD_WEBHOOK comes before the config file. The address
        is a secret: anyone who has it can post to the channel.
        """

        return (
            os.environ.get("HOMESOC_DISCORD_WEBHOOK")
            or self.get("notify.discord.webhook_url")
            or None
        )

    @property
    def secrets_exposed(self) -> bool:
        """Whether other users can read secrets in the config file."""

        if self.source is None or os.name != "posix":
            return False

        has_secret = self.get("notify.discord.webhook_url") or self.get(
            "collection.windows.password"
        )

        return bool(has_secret and self.source.stat().st_mode & 0o077)

    def ensure_directories(self) -> None:
        """Create the directories the pipeline writes into."""

        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)

    # -----------------------------------------
    # Typed values
    # -----------------------------------------

    @property
    def incident_gap(self) -> timedelta:
        return timedelta(minutes=self.get("incidents.gap_minutes"))

    def __repr__(self) -> str:
        origin = self.source or "built-in defaults"
        return f"<Config source={origin} home={self.home}>"
