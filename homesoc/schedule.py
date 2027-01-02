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


class ScheduleError(Exception):
    """The timer could not be changed."""


def _plain(value) -> str:
    """*value* for a setting that takes a single path or name."""

    return str(value).replace("%", "%%")


def _quoted(value) -> str:
    """*value* as one item of a list or a command."""

    text = _plain(value).replace("\\", "\\\\").replace('"', '\\"')

    return f'"{text}"'


def units(config) -> Dict[str, str]:
    """The unit files, by name."""

    command = [sys.executable, "-m", "homesoc.cli", "--quiet"]

    if config.source is not None:
        command += ["--config", str(config.source.resolve())]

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

    return {
        SERVICE: _SERVICE.format(
            user=_plain(getpass.getuser()),
            home=_plain(config.home),
            secrets=_plain(SECRETS.expanduser()),
            # A dollar sign in an argument would start a variable.
            command=" ".join(
                [_quoted(command[0])]
                + [_quoted(part).replace("$", "$$") for part in [*command[1:], "run"]]
            ),
            writable=" ".join(_quoted(path) for path in writable),
        ),
        TIMER: _TIMER.format(minutes=config.get("schedule.every_minutes")),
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
    _sudo("systemctl", "enable", TIMER)

    # Not "enable --now": a timer that is already running would go on with
    # its old interval.

    _sudo("systemctl", "restart", TIMER)


def remove() -> None:
    """Stop the timer and delete the units."""

    _check_possible()

    _sudo("systemctl", "disable", "--now", TIMER)
    _sudo("rm", "-f", UNIT_DIRECTORY / TIMER, UNIT_DIRECTORY / SERVICE)
    _sudo("systemctl", "daemon-reload")


def status() -> bool:
    """Show when it runs, and how the last run went. False if it is off."""

    if not shutil.which("systemctl"):
        raise ScheduleError("This needs systemd, which was not found")

    on = (
        subprocess.run(
            ["systemctl", "is-active", "--quiet", TIMER], check=False
        ).returncode
        == 0
    )

    if on:

        sys.stdout.flush()

        for command in (
            ["list-timers", "--no-pager", TIMER],
            ["status", "--no-pager", "--lines=10", SERVICE],
        ):
            subprocess.run(["systemctl", *command], check=False)

    return on
