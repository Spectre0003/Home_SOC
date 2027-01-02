"""
Running the pipeline by itself, with a systemd timer (ADR 0010).

The units are made from the configuration, so their paths are right
wherever the project is installed. The service runs as the user who
installs it, not as root, and can write only where the pipeline has to.
"""

from __future__ import annotations

import getpass
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List

from homesoc.common.log import get_logger

logger = get_logger(__name__)

SERVICE = "homesoc.service"
TIMER = "homesoc.timer"
WEB_SERVICE = "homesoc-web.service"

UNIT_DIRECTORY = Path("/etc/systemd/system")

# Optional: HOMESOC_WINRM_PASSWORD and HOMESOC_DISCORD_WEBHOOK, for those
# who do not want them in config.yaml. The timer knows nothing of what is
# set in a terminal.

SECRETS = Path("~/.config/homesoc/secrets.env")

_SERVICE = """\
# Made by `homesoc schedule install`. Changes are lost when it runs again.

[Unit]
Description=Home SOC: collect, detect and notify
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User={user}
WorkingDirectory={home}
EnvironmentFile=-{secrets}
ExecStart={command}
TimeoutStartSec=15min
Nice=10

# Reads whatever the user can, writes only to these.
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={writable}
PrivateTmp=yes
NoNewPrivileges=yes
"""

_TIMER = """\
# Made by `homesoc schedule install`. Changes are lost when it runs again.

[Unit]
Description=Home SOC every {minutes} minute(s)

[Timer]
OnCalendar=*:0/{minutes}
AccuracySec=10s

[Install]
WantedBy=timers.target
"""

_WEB_SERVICE = """\
# Made by `homesoc schedule install`. Changes are lost when it runs again.

[Unit]
Description=Home SOC: read-only dashboard
After=network.target

[Service]
Type=simple
User={user}
WorkingDirectory={home}
ExecStart={command}
Restart=on-failure
RestartSec=5
Nice=10

# It opens the database mode=ro, so it cannot change any data. The only
# writable path is the database directory, which SQLite needs to manage
# the -wal and -shm files even for a read-only WAL reader; everything else
# on the filesystem is read-only to it (ADR 0011).
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={db_writable}
PrivateTmp=yes
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
"""


class ScheduleError(Exception):
    """The timer could not be changed."""


def _plain(value) -> str:
    """*value* for a setting that takes a single path or name."""

    return str(value).replace("%", "%%")


def _quoted(value) -> str:
    """*value* as one item of a list or a command."""

    text = _plain(value).replace("\\", "\\\\").replace('"', '\\"')

    return f'"{text}"'


def _command(config, subcommand: str) -> str:
    """The ExecStart line for running *subcommand*."""

    parts = [sys.executable, "-m", "homesoc.cli", "--quiet"]

    if config.source is not None:
        parts += ["--config", str(config.source.resolve())]

    parts.append(subcommand)

    # A dollar sign in an argument would otherwise start a variable.
    return " ".join(_quoted(part).replace("$", "$$") for part in parts)


def units(config) -> Dict[str, str]:
    """The unit files, by name."""

    writable: List[Path] = []

    for path in (
        config.home,
        config.log_dir,
        config.database_path.parent,
        config.backup_dir.parent,
        config.dashboard_file.parent,
    ):
        if not any(parent == path or parent in path.parents for parent in writable):
            writable.append(path)

    user = _plain(getpass.getuser())
    home = _plain(config.home)

    return {
        SERVICE: _SERVICE.format(
            user=user,
            home=home,
            secrets=_plain(SECRETS.expanduser()),
            command=_command(config, "run"),
            writable=" ".join(_quoted(path) for path in writable),
        ),
        TIMER: _TIMER.format(minutes=config.get("schedule.every_minutes")),
        WEB_SERVICE: _WEB_SERVICE.format(
            user=user,
            home=home,
            command=_command(config, "web"),
            # SQLite writes -wal/-shm next to the database even for a
            # read-only WAL reader, so this one directory must be writable.
            db_writable=_quoted(config.database_path.parent),
        ),
    }


# =============================================
# CHANGING THE SYSTEM
# =============================================


def _check_possible() -> None:

    if not shutil.which("systemctl"):
        raise ScheduleError("This needs systemd, which was not found")

    if os.geteuid() == 0:
        raise ScheduleError(
            "Run this as your own user, without sudo; it asks for your "
            "password where it needs to"
        )


def _sudo(*command) -> None:

    try:
        subprocess.run(["sudo", *map(str, command)], check=True)

    except (OSError, subprocess.CalledProcessError) as error:
        raise ScheduleError(f"Failed: sudo {' '.join(map(str, command))}") from error


def install(config) -> None:
    """Create or replace the units, and start the timer."""

    _check_possible()

    config.ensure_directories()

    with tempfile.TemporaryDirectory() as directory:

        for name, text in units(config).items():

            path = Path(directory) / name
            path.write_text(text, encoding="utf-8")

            _sudo("install", "-m", "644", "-o", "root", "-g", "root", path, UNIT_DIRECTORY / name)

    _sudo("systemctl", "daemon-reload")

    # Not "enable --now" for the timer: one already running would keep its
    # old interval. The web service is safe to (re)start immediately.
    _sudo("systemctl", "enable", TIMER)
    _sudo("systemctl", "restart", TIMER)
    _sudo("systemctl", "enable", WEB_SERVICE)
    _sudo("systemctl", "restart", WEB_SERVICE)


def remove() -> None:
    """Stop and delete the timer, the pipeline service and the web service."""

    _check_possible()

    _sudo("systemctl", "disable", "--now", TIMER, WEB_SERVICE)
    _sudo(
        "rm", "-f",
        UNIT_DIRECTORY / TIMER,
        UNIT_DIRECTORY / SERVICE,
        UNIT_DIRECTORY / WEB_SERVICE,
    )
    _sudo("systemctl", "daemon-reload")


def status() -> bool:
    """Show how the timer and the dashboard are doing. False if both are off."""

    if not shutil.which("systemctl"):
        raise ScheduleError("This needs systemd, which was not found")

    def active(unit):
        return (
            subprocess.run(
                ["systemctl", "is-active", "--quiet", unit], check=False
            ).returncode
            == 0
        )

    timer_on = active(TIMER)
    web_on = active(WEB_SERVICE)

    if timer_on or web_on:

        sys.stdout.flush()

        for command in (
            ["list-timers", "--no-pager", TIMER],
            ["status", "--no-pager", "--lines=5", SERVICE],
            ["status", "--no-pager", "--lines=5", WEB_SERVICE],
        ):
            subprocess.run(["systemctl", *command], check=False)

    return timer_on or web_on
