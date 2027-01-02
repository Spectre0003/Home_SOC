"""
Command-line interface.

Replaces the nine standalone scripts and ``run_soc.sh`` with one entry
point:

    homesoc collect
    homesoc run --verbose
    homesoc config --check

Stages are registered in COMMANDS and imported lazily inside their
handler, so a stage that fails to import — a syntax error while you are
editing it, a missing dependency — breaks that command rather than the
whole CLI. During a refactor this matters: you want ``homesoc config``
to keep working while ``homesoc analyze`` is half-rewritten.

Exit codes:

    0  success
    1  the stage ran and reported a problem
    2  usage or configuration error
    130 interrupted
"""

from __future__ import annotations

import argparse
import os
import sys

from homesoc import __version__
from homesoc.common.config import Config, ConfigError
from homesoc.common.log import get_logger, setup_logging

logger = get_logger(__name__)


EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130


# =============================================
# COMMANDS
# =============================================


def cmd_config(config, args) -> int:
    """Show the resolved configuration."""

    print(f"Source: {config.source or 'built-in defaults'}")
    print(f"Version: {__version__}")

    if config.unknown_keys:

        print("\nUnrecognised keys (typos?):")

        for key in config.unknown_keys:
            print(f"  {key}")

    print("\nPaths:")
    print(f"  home                {config.home}")
    print(f"  logs                {config.log_dir}")
    print(f"  dashboard           {config.dashboard_file}")
    print(f"  database            {config.database_path}")
    print(f"  backups             {config.backup_dir}")
    print(f"  run log             {config.run_log}")
    print(f"  linux auth log      {config.linux_auth_log}")

    print("\nRules:")
    print(f"  own rules           {config.rules_directory or '(none)'}")
    print(
        f"  overrides           "
        f"{', '.join(config.get('rules.overrides')) or '(none)'}"
    )

    print("\nWindows collection:")
    print(f"  host                {config.windows_host or '(disabled)'}")

    print("\nNotifications:")
    print(f"  Discord             {'on' if config.discord_webhook else '(off)'}")
    print(f"  from risk           {config.get('notify.min_risk')}")

    if args.check:

        problems = []

        if config.discord_webhook:

            from homesoc.notify import discord

            try:
                discord.check_url(config.discord_webhook)

            except discord.NotifyError as error:
                problems.append(str(error))

        if config.secrets_exposed:
            problems.append(
                f"other users can read the secrets in {config.source}; "
                f"run: chmod 600 {config.source}"
            )

        # The log directory is created by logging setup before this
        # runs, so checking that it exists proves nothing. Whether it
        # can actually be written to is the useful question.

        if not os.access(config.log_dir, os.W_OK):
            problems.append(f"log directory is not writable: {config.log_dir}")

        if not config.linux_auth_log.exists():
            problems.append(
                f"auth log not found: {config.linux_auth_log}"
            )

        elif not os.access(config.linux_auth_log, os.R_OK):
            problems.append(
                f"auth log is not readable: {config.linux_auth_log} "
                "(add your user to the 'adm' group, or use sudo)"
            )

        # The database is created on first use, so its absence is fine;
        # what matters is that it can be created or, if it exists,
        # written to.

        if config.database_path.exists():

            if not os.access(config.database_path, os.W_OK):
                problems.append(
                    f"database is not writable: {config.database_path}"
                )

        elif not os.access(config.database_path.parent, os.W_OK):
            problems.append(
                f"cannot create the database in: {config.database_path.parent}"
            )

        from homesoc.rules import loader

        try:
            loader.load(config)

        except loader.RuleError as error:
            problems.extend(error.problems)

        if config.unknown_keys:
            problems.append(
                f"{len(config.unknown_keys)} unrecognised config key(s)"
            )

        print()

        if problems:

            for problem in problems:
                logger.warning(problem)

            return EXIT_FAILED

        logger.info("Configuration checks passed")

    return EXIT_OK


def cmd_collect(config, args) -> int:
    """Collect logs from configured sources."""

    from homesoc.collect import runner

    result = runner.collect_all(config)

    # A source being unreachable is not a pipeline failure: it is recorded
    # in the health table and, after a while, sent as a notification -- the
    # considered channel for "a source stopped". Failing the run as well
    # would turn the systemd service red whenever the Windows VM is off,
    # and a status that is always red is one you stop reading. A genuine
    # error (a bug, a broken database) still raises and fails the run.

    if result.failed:
        logger.warning(
            "Could not collect from: %s (see 'homesoc health')",
            ", ".join(result.failed),
        )

    return EXIT_OK


def cmd_health(config, args) -> int:
    """Show whether logs are being collected from every source."""

    from contextlib import closing

    from homesoc.collect import runner
    from homesoc.db import health, open_database

    def when(stamp):
        return f"{stamp[:16].replace('T', ' ')} UTC" if stamp else "never"

    healthy = True

    with closing(open_database(config)) as conn:

        for source in runner.watched(config):

            row = health.get(conn, source)

            if row is None:
                state = "not tried yet"
            elif health.is_failing(row):
                state = "FAILING"
            else:
                state = "ok"

            healthy = healthy and state == "ok"

            last = when(row["last_success_at"] if row else None)

            if source == health.DETECTION:
                print(f"  Detection: {state}")
                print(f"      last worked     {last}")

            else:
                print(f"  {source.name} ({source.collector}): {state}")
                print(f"      last collected  {last}")
                print(f"      newest event    {when(health.newest_event(conn, source))}")

            if state == "FAILING":
                print(f"      failing since   {when(row['failing_since'])}")
                print(f"      problem         {row['problem']}")

            print()

    return EXIT_OK if healthy else EXIT_FAILED


def cmd_ingest(config, args) -> int:
    """Load collected log files into the database."""

    from contextlib import closing

    from homesoc import ingest
    from homesoc.db import open_database

    with closing(open_database(config)) as conn:
        result = ingest.ingest(config, conn)

    if not result.files and not result.failed:
        logger.info("Nothing new to ingest")

    return EXIT_FAILED if result.failed else EXIT_OK


def cmd_analyze(config, args) -> int:
    """Run the detection rules over the stored events."""

    from contextlib import closing

    from homesoc.db import health, open_database, transaction
    from homesoc.detect import engine

    platform = getattr(args, "platform", "all")

    if platform != "all":
        engine.run(config, platform)
        return EXIT_OK

    # Whether it worked is recorded: rules that cannot run find nothing,
    # which must not look like there being nothing to find.

    try:
        engine.run(config)

    except Exception as error:

        problem = "; ".join(getattr(error, "problems", [])) or (
            f"{type(error).__name__}: {error}"
        )

        with closing(open_database(config)) as conn, transaction(conn):
            health.record_failure(conn, health.DETECTION, problem[:500])

        raise

    with closing(open_database(config)) as conn, transaction(conn):
        health.record_success(conn, health.DETECTION)

    return EXIT_OK


def cmd_alerts(config, args) -> int:
    """List the most recently active alerts."""

    from contextlib import closing

    from homesoc.db import alerts, mutes, open_database
    from homesoc.enrich import scoring

    limit = args.limit or config.get("reporting.recent_limit")

    with closing(open_database(config)) as conn:
        rows = alerts.recent(conn, limit, by_risk=args.by_risk)
        muted = mutes.all_mutes(conn)
        total = alerts.count(conn)

    if not rows:
        print("No alerts recorded")
        return EXIT_OK

    order = "highest risk" if args.by_risk else "latest activity"

    print(f"{len(rows)} of {total} alert(s), {order} first (UTC):\n")

    for row in rows:

        start = row["window_start"][:19].replace("T", " ")
        last = row["last_event_at"][:19].replace("T", " ")

        print(
            f"  #{row['id']:<5}{row['severity']:<9}"
            f"risk {row['risk']:<4}{row['rule_id']}"
            f"{'  (muted)' if mutes.is_muted(muted, row) else ''}"
        )
        print(f"        {start}  ->  {last}")
        print(f"        {row['message']}")

        source = config.context.asset_for_address(row["source_ip"])

        if source:
            print(f"        {row['source_ip']} is {source.label}")

        print(f"        Risk: {scoring.explain(scoring.factors_of(row))}\n")

    return EXIT_OK


def cmd_summary(config, args) -> int:
    """Summarise the stored alerts."""

    from homesoc.report import summary

    summary.summarize(config)

    return EXIT_OK


def cmd_incidents(config, args) -> int:
    """Group new alerts into incidents."""

    from homesoc.report import incidents

    incidents.generate(config)

    return EXIT_OK


def _current_user() -> str:
    """
    Who is logged in, for the records.

    It helps an honest user remember. It proves nothing: anyone who can
    run this can also edit the database.
    """

    import getpass

    try:
        return getpass.getuser()

    except (OSError, KeyError, ImportError):
        return "unknown"


def cmd_mute(config, args) -> int:
    """Mute known activity for a while, list mutes, or end one."""

    from contextlib import closing

    from homesoc.common.patterns import valid_ip
    from homesoc.db import mutes, open_database, transaction
    from homesoc.rules import loader

    with closing(open_database(config)) as conn:

        if args.mute_command == "list":

            rows = mutes.all_mutes(conn) if args.all else mutes.active(conn)

            if not rows:
                print("No mutes" if args.all else "Nothing is muted")

            for row in rows:
                print(f"  #{row['id']:<4}{mutes.describe(row)}")
                print(
                    f"       {row['starts_at'][:16].replace('T', ' ')}  ->  "
                    f"{row['ends_at'][:16].replace('T', ' ')} (UTC)"
                )
                print(f"       {row['actor']}: {row['reason']}\n")

            return EXIT_OK

        if args.mute_command == "end":

            with transaction(conn):
                ended = mutes.end(conn, args.mute)

            if not ended:
                logger.error("No mute #%d in effect", args.mute)
                return EXIT_FAILED

            logger.info("Mute #%d ended", args.mute)
            return EXIT_OK

        length = loader.parse_duration(args.length)

        problem = None

        if not (args.source or args.account or args.rule):
            problem = "Say what to mute: --source, --account or --rule"

        elif args.source and valid_ip(args.source) is None:
            problem = f"{args.source!r} is not an address"

        elif args.rule and args.rule not in {
            rule.rule_id for rule in loader.load(config)
        }:
            problem = f"No rule {args.rule!r}; see 'homesoc rules list'"

        elif length is None:
            problem = f"{args.length!r} should look like 30m, 2h or 7d"

        elif length > mutes.MAX_LENGTH:
            problem = f"A mute can last at most {mutes.MAX_LENGTH.days} days"

        elif not args.reason.strip():
            problem = "The reason is empty"

        if problem:
            logger.error("%s", problem)
            return EXIT_USAGE

        with transaction(conn):

            number = mutes.add(
                conn,
                source_ip=valid_ip(args.source),
                user_name=args.account,
                rule_id=args.rule,
                length=length,
                actor=_current_user(),
                reason=" ".join(args.reason.split()),
            )

        row = mutes.all_mutes(conn)[0]

        logger.info(
            "Mute #%d: %s, from now until %s UTC",
            number,
            mutes.describe(row),
            row["ends_at"][:16].replace("T", " "),
        )

    return EXIT_OK


def _change_incident(config, args, conn) -> None:

    from homesoc import cases
    from homesoc.db import incidents

    actor = _current_user()

    action = args.incident_command

    for reference in args.incident:

        if action == "note":
            cases.add_note(conn, reference, args.note, actor)

        elif action == "start":
            cases.start(conn, reference, args.note, actor)

        elif action == "close":
            cases.close(
                conn,
                reference,
                args.resolution.replace("-", "_"),
                args.note,
                actor,
                config.context,
            )

        elif action == "reopen":
            cases.reopen(conn, reference, args.note, actor, config.context)

        row = incidents.get(conn, incidents.parse_ref(reference))

        logger.info(
            "%s: %s. Status: %s",
            incidents.incident_ref(row["id"]),
            {
                "note": "note added",
                "start": "investigation started",
                "close": "closed",
                "reopen": "reopened",
            }[action],
            row["status"],
        )


def cmd_incident(config, args) -> int:
    """List incidents, show one, or work on one."""

    from contextlib import closing

    from homesoc import cases
    from homesoc.db import incidents, open_database
    from homesoc.report import incidents as report

    with closing(open_database(config)) as conn:

        if args.incident_command not in ("list", "show"):

            try:
                _change_incident(config, args, conn)

            except cases.CaseError as error:
                logger.error("%s", error)
                return EXIT_FAILED

            return EXIT_OK

        if args.incident_command == "list":

            statuses = {
                "active": ("open", "investigating"),
                "all": ("open", "investigating", "closed"),
            }.get(args.status, (args.status,))

            limit = args.limit or config.get("reporting.recent_limit")

            rows = incidents.listed(conn, limit, statuses, args.min_risk)

            if not rows:
                print("No matching incidents")
                return EXIT_OK

            print(f"{len(rows)} incident(s), highest risk first (UTC):\n")
            print(report.describe_list(rows, config.context))

            return EXIT_OK

        number = incidents.parse_ref(args.incident)

        row = None if number is None else incidents.get(conn, number)

        if row is None:
            logger.error("No incident %s", args.incident)
            return EXIT_FAILED

        print(report.describe(conn, row, config.context))

    return EXIT_OK


def cmd_respond(config, args) -> int:
    """Generate simulated response actions for qualifying incidents."""

    from homesoc.respond import actions

    actions.respond(config)

    return EXIT_OK


def cmd_dashboard(config, args) -> int:
    """Regenerate the static HTML dashboard."""

    from homesoc.report import dashboard

    dashboard.generate(config)

    return EXIT_OK


def cmd_notify(config, args) -> int:
    """Send a message about incidents that need attention."""

    import json

    from homesoc import notify
    from homesoc.notify import discord

    if getattr(args, "dry_run", False):

        message = notify.message(config)

        print(
            json.dumps(message, indent=2, ensure_ascii=False)
            if message
            else "Nothing to send"
        )

        return EXIT_OK

    if not config.discord_webhook:

        if getattr(args, "test", False):
            logger.error("Notifications are off: no webhook address is set")
            return EXIT_FAILED

        logger.info("Notifications are off")
        return EXIT_OK

    try:

        if getattr(args, "test", False):

            discord.post(
                discord.check_url(config.discord_webhook), discord.test_message()
            )

            logger.info("Test message sent")
            return EXIT_OK

        sent = notify.send_pending(config)

    except discord.NotifyError as error:
        logger.error("%s", error)
        return EXIT_FAILED

    if sent:
        logger.info("Notified about: %s", ", ".join(sent))
    else:
        logger.info("Nothing to notify about")

    return EXIT_OK


def _rule_activity(config) -> dict:
    """Alerts per rule, or nothing if there is no usable database yet."""

    from contextlib import closing

    from homesoc import db
    from homesoc.db import alerts

    if not config.database_path.exists():
        return {}

    try:
        with closing(db.open_database(config, auto_migrate=False)) as conn:
            return alerts.activity_by_rule(conn)

    except db.DatabaseError as error:
        logger.debug("No alert counts: %s", error)
        return {}


def cmd_rules(config, args) -> int:
    """List the detection rules, or check rule files."""

    from pathlib import Path

    from homesoc.rules import loader

    paths = [Path(name) for name in getattr(args, "files", [])]

    rules = loader.load_files(paths) if paths else loader.load(config)

    if args.rules_command == "check":
        print(f"{len(rules)} rule(s) valid")
        return EXIT_OK

    activity = _rule_activity(config)

    for rule in rules:

        state = "" if rule.enabled else "  (disabled)"

        print(
            f"  {rule.rule_id:<34}{rule.severity.name:<10}"
            f"{rule.platform or 'any':<9}{rule.technique:<11}{state}".rstrip()
        )
        print(f"      {rule.title}")

        if rule.rule_id in activity:

            total, last = activity[rule.rule_id]

            print(f"      {total} alert(s), last activity {last[:10]}")

    techniques = {rule.technique for rule in rules if rule.enabled}

    print(
        f"\n{len(rules)} rule(s), covering "
        f"{len(techniques)} ATT&CK technique(s)"
    )

    return EXIT_OK


def cmd_coverage(config, args) -> int:
    """Show which ATT&CK techniques the enabled rules look for."""

    import json
    from pathlib import Path

    from homesoc.enrich import attack
    from homesoc.rules import loader

    rules = loader.load(config)
    covered = attack.coverage(rules)

    if args.layer:

        layer = json.dumps(attack.navigator_layer(covered), indent=2)

        Path(args.layer).write_text(layer + "\n", encoding="utf-8")

        print(f"Layer written to {args.layer}")
        print("Open it at https://mitre-attack.github.io/attack-navigator/")
        print("with Open Existing Layer, Upload from local.")

        return EXIT_OK

    if args.report is not None:

        from datetime import date

        from homesoc import replay
        from homesoc.report import coverage as coverage_report

        scenarios = Path(getattr(args, "scenarios", None) or "tests/scenarios")

        outcomes = []

        if scenarios.exists():

            for directory in replay.discover(scenarios):

                scenario = replay.load_scenario(directory)
                result = replay.run(scenario)

                outcomes.append(
                    coverage_report.ScenarioOutcome(
                        name=scenario.name,
                        rules=frozenset(item.rule for item in scenario.expect),
                        ok=result.ok,
                    )
                )

        else:
            logger.warning("No scenarios at %s; the report will list none", scenarios)

        report = coverage_report.as_markdown(
            coverage_report.rows(covered, outcomes, rules), date.today().isoformat()
        )

        Path(args.report).write_text(report, encoding="utf-8")

        print(f"Coverage report written to {args.report}")

        return EXIT_OK

    activity = _rule_activity(config)

    for item in covered:

        print(f"  {item.technique:<11}{item.name or ''}".rstrip())

        for rule in item.rules:

            total = activity.get(rule.rule_id, (0, ""))[0]

            print(f"      {rule.rule_id:<34}{total:>5} alert(s)")

    print(f"\n{len(covered)} ATT&CK technique(s) covered")

    return EXIT_OK


def cmd_replay(config, args) -> int:
    """Replay captured scenarios against the rules."""

    from pathlib import Path

    from homesoc import replay

    try:
        directories = []
        for path in args.paths:
            directories += replay.discover(Path(path))

    except replay.ScenarioError as error:
        logger.error("%s", error)
        return EXIT_USAGE

    passed = True

    for directory in directories:

        try:
            result = replay.run(replay.load_scenario(directory))

        except replay.ScenarioError as error:
            logger.error("%s", error)
            passed = False
            continue

        print(f"{'PASS' if result.ok else 'FAIL'}  {result.scenario}")

        for check in result.checks:
            print(f"    {'ok' if check.ok else 'XX'}  {check.detail}")

        passed = passed and result.ok

    if not passed:
        logger.warning("Some scenarios failed")
        return EXIT_FAILED

    logger.info("%d scenario(s) passed", len(directories))
    return EXIT_OK


def _format_bytes(size: int) -> str:

    if size < 1024:
        return f"{size} B"

    value = size / 1024

    for unit in ("KiB", "MiB"):

        if value < 1024:
            return f"{value:.1f} {unit}"

        value /= 1024

    return f"{value:.1f} GiB"


def cmd_db(config, args) -> int:
    """Database management: migrate, status, stats, backup, prune."""

    from homesoc import db
    from homesoc.db import migrate, stats

    action = args.db_command

    try:

        if action == "status":
            return _db_status(config, db, migrate)

        if action == "migrate":
            return _db_migrate(config, db, migrate)

        if action == "stats":
            return _db_stats(config, db, stats)

        if action == "backup":
            return _db_backup(config, db, migrate)

        if action == "prune":
            return _db_prune(config, args)

    except db.DatabaseNotFound as error:
        logger.error("%s -- run 'homesoc db migrate' to create it", error)
        return EXIT_FAILED

    except db.DatabaseError as error:
        logger.error("%s", error)
        return EXIT_FAILED

    return EXIT_USAGE


def _db_status(config, db, migrate) -> int:

    migrations = migrate.load_migrations()

    if not config.database_path.exists():

        print(f"Database: {config.database_path} (does not exist yet)")
        print()

        for migration in migrations:
            print(f"  {migration.version:04d}  {migration.name:<24} pending")

        return EXIT_OK

    conn = db.connect(
        config.database_path,
        busy_timeout_ms=config.get("database.busy_timeout_ms"),
        create=False,
    )

    try:
        rows = migrate.status(conn, migrations)

    finally:
        conn.close()

    print(f"Database: {config.database_path}")
    print()

    for row in rows:

        when = f"  {row.applied_at}" if row.applied_at else ""

        print(f"  {row.version:04d}  {row.name:<24} {row.state}{when}")

    broken = [
        row for row in rows
        if row.state in (migrate.STATE_MODIFIED, migrate.STATE_MISSING)
    ]

    if broken:
        logger.error(
            "%d migration(s) disagree with the database history",
            len(broken),
        )
        return EXIT_FAILED

    return EXIT_OK


def _db_migrate(config, db, migrate) -> int:

    config.ensure_directories()

    conn = db.connect(
        config.database_path,
        busy_timeout_ms=config.get("database.busy_timeout_ms"),
    )

    try:
        result = migrate.migrate(
            conn,
            backup_dir=config.backup_dir,
            keep_backups=config.get("database.backup_keep"),
        )

    finally:
        conn.close()

    if not result.applied:
        logger.info("Database is already up to date")
        return EXIT_OK

    # Each applied migration was already logged by the runner.

    if result.backup:
        logger.info("Pre-migration backup: %s", result.backup)

    return EXIT_OK


def _db_stats(config, db, stats) -> int:

    conn = db.connect(
        config.database_path,
        busy_timeout_ms=config.get("database.busy_timeout_ms"),
        create=False,
    )

    try:
        info = stats.collect(conn, config.database_path)

    finally:
        conn.close()

    print(f"Database        {info.path}")
    print(f"Size            {_format_bytes(info.size_bytes)}"
          f" (+ {_format_bytes(info.wal_bytes)} WAL)")
    print(f"SQLite          {info.sqlite_version}  journal={info.journal_mode}")
    print(f"Schema version  {info.schema_version}")

    if info.events_first:
        print(f"Events span     {info.events_first}  ->  {info.events_last}")

    print("\nRows:")

    for name, count in info.tables.items():
        print(f"  {name:<22} {count:>10,}")

    return EXIT_OK


def _db_backup(config, db, migrate) -> int:

    conn = db.connect(
        config.database_path,
        busy_timeout_ms=config.get("database.busy_timeout_ms"),
        create=False,
    )

    try:
        path = migrate.backup_database(conn, config.backup_dir)

    finally:
        conn.close()

    print(path)

    return EXIT_OK


def _db_prune(config, args) -> int:

    from homesoc import retention

    result = retention.prune(config, dry_run=args.dry_run)

    print("Would delete:" if args.dry_run else "Deleted:")
    print(
        f"  events        {result.events:>8,}   "
        f"older than {config.get('retention.events_days')} days"
    )
    print(f"  observations  {result.observations:>8,}")
    print(
        f"  log files     {result.files:>8,}   "
        f"older than {config.get('retention.files_days')} days, "
        f"{_format_bytes(result.file_bytes)}"
    )

    if result.not_ingested:
        logger.warning(
            "Kept %d old log file(s) not ingested yet; "
            "run 'homesoc ingest' first",
            result.not_ingested,
        )

    return EXIT_OK


def cmd_web(config, args) -> int:
    """Serve the read-only dashboard over localhost."""

    try:
        from homesoc.web import create_app

    except ImportError:
        logger.error("Flask is not installed; run: pip install flask")
        return EXIT_FAILED

    host = getattr(args, "host", None) or config.get("web.host")
    port = getattr(args, "port", None) or config.get("web.port")

    app = create_app(config)

    logger.info("Read-only dashboard on http://%s:%d  (Ctrl-C to stop)", host, port)

    if host in ("127.0.0.1", "localhost", "::1"):
        logger.info(
            "Over VS Code Remote-SSH the port is forwarded to your browser."
        )
    else:
        logger.warning(
            "Listening on %s, not just localhost. Read the README on exposing it.",
            host,
        )

    try:
        app.run(host=host, port=port, threaded=True)

    except OSError as error:
        logger.error("Could not start the web server: %s", error)
        return EXIT_FAILED

    return EXIT_OK


def cmd_schedule(config, args) -> int:
    """Run the pipeline by itself: install, remove or show the timer."""

    from homesoc import schedule

    action = args.schedule_command

    try:

        if action == "show":

            for name, text in schedule.units(config).items():
                print(f"# ===== {schedule.UNIT_DIRECTORY / name}\n{text}")

        elif action == "install":

            schedule.install(config)

            logger.info(
                "Running every %d minute(s); see 'homesoc schedule status'",
                config.get("schedule.every_minutes"),
            )

        elif action == "remove":
            schedule.remove()
            logger.info("The timer is removed")

        elif not schedule.status():
            print("Not running by itself; see 'homesoc schedule install'")
            return EXIT_FAILED

    except schedule.ScheduleError as error:
        logger.error("%s", error)
        return EXIT_FAILED

    return EXIT_OK


def _stage_retention(config, args) -> int:
    """Delete old data, once a day."""

    from homesoc import retention

    if not config.get("retention.automatic"):
        logger.info("Automatic deletion is off")
        return EXIT_OK

    result = retention.prune_daily(config)

    if result is None:
        logger.info("Done less than a day ago")

    else:
        logger.info(
            "Deleted %d old event(s) and %d log file(s)",
            result.events,
            result.files,
        )

    return EXIT_OK


def cmd_run(config, args) -> int:
    """Run the full pipeline."""

    from homesoc.common.lock import AlreadyRunning, only_run

    try:
        with only_run(config):
            return _run_stages(config, args)

    except AlreadyRunning as error:
        logger.warning("%s", error)
        return EXIT_FAILED


def _run_stages(config, args) -> int:

    stages = [
        ("collect", cmd_collect),
        ("ingest", cmd_ingest),
        ("analyze", cmd_analyze),
        ("summary", cmd_summary),
        ("incidents", cmd_incidents),
        ("respond", cmd_respond),
        ("retention", _stage_retention),
        ("dashboard", cmd_dashboard),
        # Last: a problem at Discord must not hold up anything else.
        ("notify", cmd_notify),
    ]

    failures = 0

    for name, handler in stages:

        logger.info("=== %s ===", name)

        # A stage that breaks must not keep the last one from telling
        # someone about it.

        try:
            result = handler(config, args)

        except Exception as error:
            result = _explain(error, name)

        if result != EXIT_OK:
            logger.warning("Stage '%s' reported a problem", name)
            failures += 1

    if failures:
        logger.warning("Pipeline finished with %d failed stage(s)", failures)
        return EXIT_FAILED

    logger.info("Pipeline complete")

    return EXIT_OK


COMMANDS = {
    "config": (cmd_config, "Show and check the resolved configuration"),
    "collect": (cmd_collect, "Collect logs from configured sources"),
    "health": (cmd_health, "Show whether logs are being collected"),
    "ingest": (cmd_ingest, "Load collected logs into the database"),
    "analyze": (cmd_analyze, "Run the detection rules over stored events"),
    "alerts": (cmd_alerts, "List the most recent alerts"),
    "summary": (cmd_summary, "Summarise the stored alerts"),
    "incidents": (cmd_incidents, "Group new alerts into incidents"),
    "incident": (cmd_incident, "List, show and work on incidents"),
    "mute": (cmd_mute, "Mute known activity for a while"),
    "respond": (cmd_respond, "Generate simulated response actions"),
    "dashboard": (cmd_dashboard, "Regenerate the static HTML dashboard"),
    "web": (cmd_web, "Serve the read-only dashboard over localhost"),
    "notify": (cmd_notify, "Send a message about new incidents"),
    "rules": (cmd_rules, "List or check the detection rules"),
    "coverage": (cmd_coverage, "Show which ATT&CK techniques are detected"),
    "replay": (cmd_replay, "Replay captured scenarios against the rules"),
    "db": (cmd_db, "Manage the SQLite datastore (migrate, stats, prune, ...)"),
    "run": (cmd_run, "Run the full pipeline"),
    "schedule": (cmd_schedule, "Run the pipeline by itself, with a timer"),
}


# =============================================
# PARSER
# =============================================


def build_parser() -> argparse.ArgumentParser:

    # Shared options are attached to both the top-level parser and every
    # subparser, so `homesoc -v collect` and `homesoc collect -v` both
    # work. Without this, argparse only accepts global flags before the
    # subcommand — which is the correct-but-surprising behaviour that
    # makes people think a flag is unsupported.
    #
    # SUPPRESS keeps unspecified options out of the namespace entirely,
    # so a subparser's default cannot overwrite a value given globally.

    common = argparse.ArgumentParser(add_help=False)

    common.add_argument(
        "-c",
        "--config",
        metavar="PATH",
        default=argparse.SUPPRESS,
        help="Path to config.yaml (default: search standard locations)",
    )

    verbosity = common.add_mutually_exclusive_group()

    verbosity.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Show debug output",
    )

    verbosity.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Show warnings and errors only",
    )

    parser = argparse.ArgumentParser(
        prog="homesoc",
        parents=[common],
        description="Home SOC — log collection, detection, and reporting",
    )

    parser.add_argument(
        "--version", action="version", version=f"homesoc {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    for name, (_, help_text) in COMMANDS.items():

        subparser = subparsers.add_parser(
            name, parents=[common], help=help_text
        )

        if name == "config":
            subparser.add_argument(
                "--check",
                action="store_true",
                help="Verify that configured paths exist and are usable",
            )

        if name == "analyze":
            subparser.add_argument(
                "--platform",
                choices=("all", "linux", "windows", "any"),
                default="all",
                help="Run only the rules for this platform; 'any' means the "
                "rules that span platforms (default: all)",
            )

        if name == "alerts":
            subparser.add_argument(
                "--limit",
                type=int,
                metavar="N",
                help="How many to show (default: reporting.recent_limit)",
            )

            subparser.add_argument(
                "--by-risk",
                action="store_true",
                help="Highest risk first, instead of latest",
            )

        if name == "incident":

            incident_sub = subparser.add_subparsers(
                dest="incident_command", metavar="ACTION", required=True
            )

            listing = incident_sub.add_parser(
                "list", parents=[common], help="Incidents, highest risk first"
            )

            listing.add_argument(
                "--status",
                choices=("active", "open", "investigating", "closed", "all"),
                default="active",
                help="Which to list (default: active, meaning not closed)",
            )

            listing.add_argument(
                "--min-risk", type=int, default=0, metavar="N",
                help="Only with at least this risk score",
            )

            listing.add_argument(
                "--limit", type=int, metavar="N",
                help="How many to list (default: reporting.recent_limit)",
            )

            incident_sub.add_parser(
                "show", parents=[common], help="Everything about one incident"
            ).add_argument("incident", metavar="INC-00001")

            for action, text, note in (
                ("note", "Add a note", "The note"),
                ("start", "Start investigating", "What you are looking into"),
                ("close", "Close, saying what it was", "How you know"),
                ("reopen", "Open a closed incident again", "Why"),
            ):

                changing = incident_sub.add_parser(
                    action, parents=[common], help=text
                )

                changing.add_argument("incident", nargs="+", metavar="INC-00001")

                changing.add_argument(
                    "--note",
                    required=action != "start",
                    default="",
                    metavar="TEXT",
                    help=note,
                )

                if action == "close":
                    changing.add_argument(
                        "--as",
                        dest="resolution",
                        required=True,
                        choices=("confirmed", "test", "false-positive"),
                        help="confirmed: a real attack. test: your own. "
                        "false-positive: harmless activity",
                    )

        if name == "mute":

            mute_sub = subparser.add_subparsers(
                dest="mute_command", metavar="ACTION", required=True
            )

            adding = mute_sub.add_parser(
                "add", parents=[common], help="Mute activity from now on"
            )

            adding.add_argument("--source", metavar="IP", help="From this address")
            adding.add_argument("--account", metavar="NAME", help="For this account")
            adding.add_argument("--rule", metavar="ID", help="Found by this rule")

            adding.add_argument(
                "--for", dest="length", required=True, metavar="TIME",
                help="How long, such as 30m, 2h or 7d (at most 30d)",
            )

            adding.add_argument(
                "--reason", required=True, metavar="TEXT", help="Why"
            )

            mute_sub.add_parser(
                "list", parents=[common], help="Show what is muted"
            ).add_argument(
                "--all", action="store_true", help="Include mutes that have ended"
            )

            mute_sub.add_parser(
                "end", parents=[common], help="End a mute early"
            ).add_argument("mute", type=int, metavar="NUMBER")

        if name == "notify":

            instead = subparser.add_mutually_exclusive_group()

            instead.add_argument(
                "--test", action="store_true", help="Send a test message instead"
            )

            instead.add_argument(
                "--dry-run",
                action="store_true",
                help="Show what would be sent without sending it",
            )

        if name == "coverage":
            subparser.add_argument(
                "--layer",
                metavar="FILE",
                help="Write a layer file for MITRE's ATT&CK Navigator",
            )
            subparser.add_argument(
                "--report",
                metavar="FILE",
                help="Write a Markdown coverage report (rules and scenarios per technique)",
            )
            subparser.add_argument(
                "--scenarios",
                metavar="DIR",
                help="Scenario directory for --report (default: tests/scenarios)",
            )

        if name == "replay":
            subparser.add_argument(
                "paths",
                nargs="+",
                metavar="DIR",
                help="A scenario directory, or a directory of scenarios",
            )

        if name == "rules":

            rules_sub = subparser.add_subparsers(
                dest="rules_command", metavar="ACTION", required=True
            )

            rules_sub.add_parser(
                "list", parents=[common], help="Show every rule"
            )

            rules_sub.add_parser(
                "check",
                parents=[common],
                help="Validate rule files (default: every rule in use)",
            ).add_argument("files", nargs="*", metavar="FILE")

        if name == "web":
            subparser.add_argument(
                "--host", metavar="ADDR", help="Address to listen on (default: web.host)"
            )
            subparser.add_argument(
                "--port", type=int, metavar="PORT", help="Port (default: web.port)"
            )

        if name == "schedule":

            schedule_sub = subparser.add_subparsers(
                dest="schedule_command", metavar="ACTION", required=True
            )

            for action, text in (
                ("install", "Set up the timer, or update it (asks for sudo)"),
                ("remove", "Remove the timer (asks for sudo)"),
                ("status", "When it runs, and how the last run went"),
                ("show", "Print the systemd units without installing them"),
            ):
                schedule_sub.add_parser(action, parents=[common], help=text)

        if name == "db":

            db_sub = subparser.add_subparsers(
                dest="db_command", metavar="ACTION", required=True
            )

            # Same shared options on every nested level, so
            # `homesoc db migrate -v` works as well as `homesoc -v db migrate`.

            for action, text in (
                ("migrate", "Apply pending schema migrations"),
                ("status", "Show applied and pending migrations"),
                ("stats", "Show database size and row counts"),
                ("backup", "Write a consistent backup copy now"),
            ):
                db_sub.add_parser(action, parents=[common], help=text)

            db_sub.add_parser(
                "prune",
                parents=[common],
                help="Delete events and log files past their retention",
            ).add_argument(
                "--dry-run",
                action="store_true",
                help="Show what would be deleted without deleting it",
            )

    return parser


# =============================================
# ENTRY POINT
# =============================================


def _explain(error: Exception, name: str) -> int:
    """Report an error that ended command or stage *name*."""

    from homesoc.db import DatabaseError
    from homesoc.rules.loader import RuleError

    if isinstance(error, PermissionError):
        logger.error("Permission denied: %s", error)

    elif isinstance(error, DatabaseError):

        # Locked, damaged, or newer than this code. It carries its own
        # explanation; a traceback adds nothing.

        logger.error("%s", error)

    elif isinstance(error, RuleError):

        for problem in error.problems:
            logger.error("%s", problem)

        logger.error("%d problem(s) in the detection rules", len(error.problems))

    else:
        logger.error("Unhandled error in '%s'", name, exc_info=error)

    return EXIT_FAILED


def main(argv=None) -> int:

    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return EXIT_USAGE

    # SUPPRESS means these are absent unless the user gave them.

    config_path = getattr(args, "config", None)
    verbose = getattr(args, "verbose", False)
    quiet = getattr(args, "quiet", False)

    # The mutually-exclusive group is enforced within each parser, so
    # `homesoc -v collect -q` slips past it.

    if verbose and quiet:
        print(
            "[!] --verbose and --quiet cannot be used together",
            file=sys.stderr,
        )
        return EXIT_USAGE

    try:
        config = Config.load(config_path)

    except ConfigError as error:
        # Logging is not configured yet, so write directly.
        print(f"[!] Configuration error: {error}", file=sys.stderr)
        return EXIT_USAGE

    setup_logging(config, verbose=verbose, quiet=quiet)

    if config.unknown_keys and args.command != "config":

        for key in config.unknown_keys:
            logger.warning("Unrecognised config key: %s", key)

    for notice in config.notices:
        logger.warning("Config: %s", notice)

    handler, _ = COMMANDS[args.command]

    try:
        return handler(config, args)

    except KeyboardInterrupt:
        logger.warning("Interrupted")
        return EXIT_INTERRUPTED

    except Exception as error:
        return _explain(error, args.command)


if __name__ == "__main__":
    sys.exit(main())
