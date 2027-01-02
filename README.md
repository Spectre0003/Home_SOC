# Home SOC

[![CI](https://github.com/Spectre0003/Home_SOC/actions/workflows/ci.yml/badge.svg)](https://github.com/Spectre0003/Home_SOC/actions/workflows/ci.yml)

A small, custom Security Operations Center (SOC) lab built to learn and demonstrate practical security monitoring, log analysis, detection, event correlation, alerting, and incident reporting.

## Quick start

**See it running, no lab needed.** With Docker:

```bash
docker compose up demo          # then open http://localhost:8787
```

Or with Python (3.9+) and make:

```bash
make demo                       # builds a populated demo, opens the dashboard
```

Either one builds a realistic SOC from a bundled synthetic corpus — several
incidents across severities, the metrics page, ATT&CK coverage — in a couple of
minutes. Detection coverage is summarised in [`docs/coverage.md`](docs/coverage.md).

For a real deployment against your own logs, see Installation below.

## Current Progress

v1.0 completed the core SOC detection and reporting pipeline. v1.1 restructured that pipeline into an installable, configurable Python package. v1.2 replaced regex-scraped log lines with a normalized event schema and real parsers, and replaced the manual Windows collection script with an automated WinRM pull — verified against real Linux and Windows data, including a live diagnosis and fix of a genuine data-corruption bug. v1.3 moved everything the pipeline remembers into a SQLite database, so each finding is recorded once however often the pipeline runs. v1.4 moved the detections out of Python into rule files, so adding a detection means adding a file. v1.5 runs every check automatically on each push, and closed a hole that let an attacker forge log entries through the username they tried. v1.6 gives every alert a risk score, based on what is known about the machine, account and source, and shows how the score came about. v1.7 turns alerts into cases: one for each attack, which can be investigated, closed with a verdict, and reopened. v1.8 makes it run by itself every few minutes, send a message when something happens, and notice when it can no longer see. v1.9 adds a read-only web dashboard, with filtering, metrics and charts. v2.0 makes detection provable — every rule has a replay scenario that runs in CI — and runnable by anyone, with a one-command Docker demo and a generated coverage report.

- Linux log collection
- Linux authentication and sudo analysis
- Windows Security log collection — now an automated WinRM pull, not a script run by hand
- Windows Security event analysis — now via structured event fields, not rendered text
- Detection rules
- Cross-event authentication correlation
- One alert per finding, updated as the activity continues
- Alert summary reporting
- Structured incident/case reporting
- Automated response (log-only simulated actions)
- Dashboard/visualization
- Attack scenario testing (validated end-to-end against both Linux and Windows targets)
- Installable package with external configuration and a single CLI (v1.1)
- Normalized event schema, real parsers, and automated Windows collection (v1.2)
- SQLite datastore with migrations, backups and retention (v1.3)
- Detections as YAML rules, mapped to MITRE ATT&CK (v1.4)
- Test suite with log samples, run by CI on every push (v1.5)
- Risk scores with reasons, and an ATT&CK coverage map (v1.6)
- Incidents as cases, with verdicts, a permanent history and muting (v1.7)
- Unattended operation, Discord notifications and health checks (v1.8)
- Read-only web dashboard, with metrics and charts (v1.9)
- **Detection validation harness, coverage report, Docker demo (v2.0)**

**Current stage:** v2.0 — the ten-stage roadmap is complete. See `ROADMAP.md`.

## Installation

Requires Python 3.9 or later.

```bash
git clone <repository-url> homesoc
cd homesoc

python3 -m venv .venv
source .venv/bin/activate

pip install -e .

cp config.example.yaml config.yaml
```

If `python3 -m venv` fails with an `ensurepip` error, install the venv package first (`sudo apt install python3-venv`).

Verify the installation:

```bash
homesoc config --check
```

The database is created on the first run. It holds raw log lines, account names and addresses, so keep it out of git:

```text
*.db
*.db-wal
*.db-shm
*.lock
backups/
```

## Configuration

Paths and settings live in `config.yaml`; what to detect, and at what threshold, lives in the rule files.

`config.yaml` is gitignored; `config.example.yaml` is committed and documents every key. Configuration is deep-merged over built-in defaults, so a file naming only the two or three values you want to change is valid — and the pipeline runs correctly with no config file at all.

Resolution order (first match wins):

```text
1. --config PATH
2. $HOMESOC_CONFIG
3. ./config.yaml
4. ~/.config/homesoc/config.yaml
5. built-in defaults
```

Configuration is validated at load. A threshold below 1, an unknown severity name, an out-of-range port, or a circular path reference fails immediately with a specific message rather than partway through a run. Unrecognised keys are reported as probable typos rather than silently ignored.

Key settings:

| Key | Purpose |
|---|---|
| `paths.home` | Root for runtime data (database, logs, dashboard) |
| `paths.database`, `paths.backups` | Database file and its backups |
| `collection.linux.auth_log` | Source authentication log |
| `collection.windows.host` | Windows endpoint to pull events from; `null` disables Windows collection |
| `collection.windows.username` | Dedicated low-privilege account — see Windows Collection Setup below |
| `collection.windows.max_events` | Bootstrap window and per-call incremental safety cap |
| `rules.directory` | A folder of your own rules, used as well as the built-in ones |
| `enrichment.*` | Your machines, privileged accounts and blocklist — see Risk Scores below |
| `rules.overrides` | Changes to individual rules — see Detection Rules below |
| `incidents.gap_minutes` | Alerts from one source further apart than this are separate incidents (default 60) |
| `retention.events_days` | Age at which events are deleted (default 90) |
| `retention.files_days` | Age at which collected log files are deleted (default 14) |
| `retention.automatic` | Delete them once a day, as part of `homesoc run` (default true) |
| `schedule.every_minutes` | How often the timer runs (default 5) |
| `notify.discord.webhook_url` | Where to send messages; `null` means off |
| `notify.min_risk` | Only for incidents with at least this risk (default 60) |
| `notify.collection_failing_minutes` | How long something must fail to be worth a message (default 30) |
| `collection.linux.max_quiet_hours` | No new line in `auth_log` for this long counts as failing (default 24) |

There can be two secrets: the Windows password (`HOMESOC_WINRM_PASSWORD` or `collection.windows.password`) and the webhook address (`HOMESOC_DISCORD_WEBHOOK` or `notify.discord.webhook_url`). The environment variable comes first. In `config.yaml` they are stored as plain text, so run `chmod 600 config.yaml`; `homesoc config --check` warns if others can read it.

The timer does not see variables set in a terminal. To keep the secrets out of `config.yaml`, put them into `~/.config/homesoc/secrets.env` as lines of `NAME='value'`, also with mode 600.

## Windows Collection Setup

The SOC server pulls Security events from the Windows endpoint over WinRM (ADR 0002); nothing runs on the endpoint on a schedule, and no script needs to live there at all.

**On the Windows endpoint**, in an elevated PowerShell prompt:

1. `Enable-PSRemoting -Force`. On a freshly-created lab network, this commonly fails to add the firewall exception with a message about the network being "Public" — a NAT or host-only adapter usually gets that category by default. Fix with `Set-NetConnectionProfile -InterfaceAlias "<your adapter>" -NetworkCategory Private` (find the alias via `Get-NetConnectionProfile`), then re-run `Enable-PSRemoting -Force`.
2. Confirm the firewall rule is actually enabled, not just present: `Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP" | Select-Object Enabled`. If it shows `False` — which can happen if the first `Enable-PSRemoting` ran before the network category was fixed — enable it directly: `Enable-NetFirewallRule -Name "WINRM-HTTP-In-TCP"`.
3. Create a dedicated account and grant exactly two group memberships, no more:
   ```powershell
   $password = Read-Host -AsSecureString -Prompt "Password"
   New-LocalUser -Name "socmonitor" -Password $password -PasswordNeverExpires -AccountNeverExpires
   Add-LocalGroupMember -Group "Event Log Readers" -Member "socmonitor"
   Add-LocalGroupMember -Group "Remote Management Users" -Member "socmonitor"
   ```
   The first grants read access to the Security log specifically (it has stricter ACLs than other logs); the second is what lets a non-administrator authenticate over WinRM at all.

**On the SOC server**, set `collection.windows.host` and `collection.windows.username` in `config.yaml`, then:

```bash
export HOMESOC_WINRM_PASSWORD="..."
homesoc -v collect
```

A successful run logs `Collected N new Windows event(s) into windows_...log`. An "Access is denied" style error after the setup above usually means a typo in the account name rather than a missing permission — both required group memberships are checked for by name in that error path.

## Running by Itself

```bash
homesoc schedule install        # every 5 minutes, from now on and after a reboot
homesoc schedule status         # when it runs next, and how the last run went
homesoc schedule show           # the systemd units, without installing them
homesoc schedule remove
```

Run these as your own user, without `sudo`; it asks for your password where needed. The service runs as you, not as root, and can write only to the project's folders. After changing `schedule.every_minutes`, or moving the project, run `install` again. Other changes to `config.yaml` and the rules apply from the next run.

To see what the runs had to say, use `journalctl -u homesoc.service`. A run that found a problem, such as the Windows machine being off, is shown there as failed. The next one still starts on time.

### Notifications

1. In a **private** Discord channel's settings, go to **Integrations**, **Webhooks**, and copy the address of a new webhook.
2. Put it into `config.yaml`:
   ```yaml
   notify:
     min_risk: 60
     discord:
       webhook_url: "https://discord.com/api/webhooks/..."
   ```
3. Run `chmod 600 config.yaml`, then `homesoc notify --test`.

You get a message when an incident is new, when it reopens because the attack went on, and when it becomes more severe, but not for every further attempt. Everything from one run is in one message. If it can't be delivered, the next run tries again. `homesoc notify --dry-run` shows what would be sent now.

This is the only thing that leaves your network: addresses, account names and host names go to Discord (ADR 0009). Anyone who has the address of the webhook can post to the channel. If it gets out, delete the webhook in Discord.

### Health

A source that stopped working looks the same as a quiet one, unless something checks:

```text
$ homesoc health
  this server (linux): ok
      last collected  2027-01-01 14:55 UTC
      newest event    2027-01-01 14:53 UTC

  192.168.8.130 (windows): FAILING
      last collected  2027-01-01 13:10 UTC
      newest event    2027-01-01 13:09 UTC
      failing since   2027-01-01 13:15 UTC
      problem         Could not connect to 192.168.8.130: ...

  Detection: ok
      last worked     2027-01-01 14:55 UTC
```

If something fails for 30 minutes, you get a message, and another when it works again. The dashboard shows it too. Logs are read on from where collection stopped, so a gap is filled afterwards as long as the source still has its logs.

## Dashboard

A read-only web view of the data, for filtering and metrics. It serves on
`127.0.0.1` only; over VS Code Remote-SSH that port is forwarded to your browser.

```bash
homesoc web                     # http://127.0.0.1:8787, Ctrl-C to stop
```

Installed as a service, it stays up and restarts on failure:

```bash
homesoc schedule install        # sets up the pipeline timer AND the dashboard
homesoc schedule status
```

**Pages**

- **Incidents** (`/`): the queue, with filters for status, severity, risk, platform,
  account, source and a time window, and sortable columns. This is where you answer
  "what happened on the Windows host between 14:00 and 15:00, and which were false
  positives" in one view.
- **Incident** (`/incident/N`): the risk breakdown, every alert, the event timeline, the
  simulated response, and the full history.
- **Metrics** (`/metrics`): mean time to detect and to resolve; alerts per day;
  incidents per day by severity; rule efficacy (per rule, how its incidents were judged);
  and the most-targeted accounts.
- **Sources** (`/sources`): every source address, riskiest first, each linking to its
  incidents.

**Read-only, and meant for localhost.** The dashboard opens the database in SQLite's
`mode=ro`, so it cannot change any data, and its systemd unit keeps the filesystem
read-only to it except the database directory — SQLite must write its `-wal`/`-shm` files
there even to read a WAL database. Changing an incident is done with `homesoc incident`, not the web UI —
the page shows you the command. Charts use a vendored copy of Chart.js, so the page needs
no network. Mean time to detect is a *latency* — from an attack's first event to the
alert being recorded — so it is shaped by the polling interval; data loaded long after
the fact reads as inflated, which is expected.

**Exposing it beyond localhost** is possible by changing `web.host`, but do not without
adding authentication and TLS first: it shows everything and, though it cannot write,
it should not be open on a network. The static export below is the safe way to share a
snapshot.

`homesoc dashboard` still writes the self-contained `dashboard.html` for a screenshot or
an offline copy; the web app is the interface, the file is an export.

## Architecture

```text
Kali / Testing
      |
      | attack / test activity
      v
Windows Endpoint                Linux (SOC server)
      |                               |
      | WinRM pull,                   | auth.log
      | SOC-initiated (ADR 0002)      |
      +---------------+---------------+
                      |
                      v
                  Collect          log files, one per collection
                      |
                      v
              Ingest and parse     each file read once
                      |
                      v
      +-------------------------------+
      |          homesoc.db           |
      |                               |
      |   events                      |
      |     |  rule engine            |
      |     v                         |
      |   alerts                      |
      |     |  context, risk score    |
      |     |  grouped by attack      |
      |     v                         |
      |   incidents                   |
      |     |  each rule's response   |
      |     v                         |
      |   response actions            |
      |   (simulated)                 |
      +---------------+---------------+
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
       homesoc    dashboard    Discord
       commands     .html      (optional)
          |           |           |
          +-----------+-----------+
                      |
                      v
                   Analyst
```

## Project Structure

```text
homesoc/
|
+-- homesoc/                     # the installable package
|   +-- cli.py                   # single entry point, subcommand dispatch
|   +-- ingest.py                # collected files -> database (v1.3)
|   +-- cases.py                 # working on an incident (v1.7)
|   +-- retention.py             # deletes old events and log files (v1.3)
|   +-- replay.py                # replay scenarios against the rules (v2.0)
|   +-- schedule.py              # the systemd timer (v1.8)
|   |
|   +-- common/                  # shared across every stage
|   |   +-- config.py            # configuration loading and validation
|   |   +-- severity.py          # severity levels
|   |   +-- patterns.py          # Linux log regexes and field extraction
|   |   +-- log.py               # logging setup
|   |   +-- lock.py              # one run at a time
|   |
|   +-- db/                      # the SQLite datastore (v1.3)
|   |   +-- connection.py        # opening the database, transactions
|   |   +-- migrate.py           # migrations, checksums, backups
|   |   +-- migrations/*.sql     # the schema, as numbered files
|   |   +-- events.py            # events and observations
|   |   +-- alerts.py            # alerts
|   |   +-- incidents.py         # incidents, their history, response actions
|   |   +-- mutes.py             # muted activity
|   |   +-- health.py            # whether each source is being collected
|   |   +-- notifications.py     # what someone was told about
|   |   +-- state.py             # collector watermarks, retention horizon
|   |   +-- stats.py             # `homesoc db stats`
|   |   +-- timefmt.py           # the one timestamp format
|   |
|   +-- parse/                   # raw text/XML -> normalized Event
|   |   +-- event.py
|   |   +-- linux.py
|   |   +-- windows.py
|   |
|   +-- collect/
|   |   +-- runner.py            # every source, and how it went
|   |   +-- files.py             # reading on in a log, also once rotated
|   |   +-- linux.py
|   |   +-- windows.py           # WinRM pull over pypsrp, incremental
|   |
|   +-- rules/                   # detections as data (v1.4)
|   |   +-- definitions/*.yml    # one file per detection
|   |   +-- model.py             # what a rule can say
|   |   +-- loader.py            # reading and validating rules
|   |
|   +-- detect/
|   |   +-- engine.py            # runs the rules over stored events
|   |
|   +-- enrich/                  # context and risk scores (v1.6)
|   |   +-- context.py           # your machines, accounts, blocklist
|   |   +-- scoring.py           # the risk score
|   |   +-- attack.py            # ATT&CK coverage
|   |
|   +-- report/
|   |   +-- summary.py
|   |   +-- incidents.py
|   |   +-- dashboard.py
|   |   +-- metrics.py            # operational metrics (v1.9)
|   |   +-- coverage.py           # the coverage report (v2.0)
|   |
|   +-- respond/
|   |   +-- actions.py
|   |
|   +-- notify/                  # messages to Discord (v1.8)
|   |   +-- discord.py
|   |
|   +-- web/                     # read-only dashboard (v1.9)
|       +-- __init__.py           # the Flask app, routes, read-only DB
|       +-- templates/            # queue, incident, metrics, sources
|       +-- static/               # CSS, vendored Chart.js
|
+-- tests/                       # unit and end-to-end tests
|   +-- fixtures/                # log samples and the expected result
|   +-- scenarios/               # replay scenarios, one per technique (v2.0)
+-- scripts/
|   +-- check.sh                 # every check CI runs
|   +-- run_soc.sh               # wrapper around `homesoc run`
|   +-- demo.py                  # builds the demo database (v2.0)
+-- .github/workflows/ci.yml
+-- docs/decisions/              # architecture decision records
+-- config.example.yaml
+-- pyproject.toml
+-- Dockerfile                   # (v2.0)
+-- docker-compose.yml           # demo and real-deployment services (v2.0)
+-- Makefile                     # make help lists the tasks (v2.0)
+-- demo/corpus/                 # synthetic logs for `make demo` (v2.0)
+-- docs/coverage.md             # generated detection-coverage report (v2.0)
+-- ROADMAP.md
+-- CHANGELOG.md
|
+-- homesoc.db                   # generated; never commit
+-- backups/                     # generated; never commit
+-- dashboard.html               # generated
+-- logs/                        # generated
    +-- auth_*.log
    +-- windows_*.log
    +-- homesoc.log              # run log, rotated
```

## Database

Everything the pipeline remembers is in one SQLite file (ADR 0004).

| Table | One row is | Kept unique by |
|---|---|---|
| `events` | An authentication event | `event_id`, a hash of the raw log entry |
| `observations` | A sudo command or a Windows 4672 record, counted but not an event | The same kind of hash |
| `alerts` | A finding | Rule, entity and start of the activity |
| `incidents` | An attack, as a case to work on | Its number |
| `incident_alerts` | An alert's place in an incident | `alert_id` |
| `incident_history` | Something that happened to an incident; cannot be changed | Its number |
| `mutes` | Known activity, muted for a while | Its number |
| `response_actions` | A simulated response | Incident and action type |
| `collected_files` | A log file already ingested | File name |
| `collector_state` | A collector's position, or the retention horizon | Collector and source |
| `log_positions` | How far a log file on this server was read | Path |
| `collector_health` | Whether a source, or detection, is working | Collector and source |
| `notifications` | A delivered message about an incident | Its number |
| `schema_migrations` | An applied migration | Version |

Because uniqueness is enforced by the database, running the pipeline ten times over the same logs gives the same result as running it once.

```bash
homesoc db status               # applied and pending migrations
homesoc db stats                # size, row counts, period covered
homesoc db migrate              # apply pending migrations now
homesoc db backup               # write a backup now
homesoc db prune --dry-run      # show what retention would delete
homesoc db prune                # delete it
```

**Migrations** apply automatically when the pipeline opens the database, after a backup if it already has history. The newest five automatic backups are kept; ones made with `homesoc db backup` are never deleted.

**Retention** is applied once a day by `homesoc run`, and by `homesoc db prune`. It deletes old events and old collected log files. Alerts, incidents and response actions are always kept, and a log file that has not been ingested is not deleted. Pruned events are not loaded again if a log still contains them. Existing backups still contain them until you delete those backups.

All stored and displayed times are UTC.

## Detection Rules

| Rule | Severity | Technique | Fires on |
|---|---|---|---|
| `linux-failed-logins` | MEDIUM | T1110 | 5 failed SSH logins on one host |
| `linux-brute-force-source` | HIGH | T1110.001 | 5 failed SSH logins from one address |
| `linux-password-spray` | HIGH | T1110.003 | 5 different accounts tried from one address |
| `linux-slow-brute-force` | MEDIUM | T1110.001 | 10 failures from one address, going on for 12 hours |
| `linux-sudo-failure` | MEDIUM | T1548.003 | 1 failed sudo password |
| `windows-failed-logons` | MEDIUM | T1110 | 5 failed logons on one host |
| `windows-failed-logons-account` | MEDIUM | T1110.001 | 3 failed logons for one account |
| `windows-password-spray` | HIGH | T1110.003 | 5 different accounts tried from one address |
| `windows-slow-brute-force` | MEDIUM | T1110.001 | 10 failures for one account, going on for 12 hours |
| `windows-rdp-public-source` | HIGH | T1133 | 1 remote desktop logon from an internet address |
| `correlated-failures-then-success` | CRITICAL | T1110 | 3 failures, then a success within 5 minutes |

```bash
homesoc rules list              # every rule, with how often it has fired
homesoc rules check             # validate the rules in use
homesoc rules check my-rule.yml # validate a file you are writing
```

### Tuning a rule

Set `enabled`, `severity`, `threshold`, `response`, `gap` or `lasting` (`within` instead of the last two for a sequence rule) in `config.yaml`. The rule file stays as it is, so updates to it don't conflict with your changes.

```yaml
rules:
  overrides:
    linux-failed-logins:
      threshold: 10
    linux-sudo-failure:
      enabled: false
```

### Writing a rule

Create a file named after the rule's ID in the folder `rules.directory` points to. This one reports any failed SSH login as root:

```yaml
id: linux-root-login-attempt
title: SSH login attempt as root
description: Nobody should log in as root here, so one attempt is enough.
type: threshold
platform: linux              # linux, windows or any
severity: high               # info, low, medium, high or critical
technique: T1110             # MITRE ATT&CK technique

match:                       # every condition must hold
  event.action: ssh_login
  event.outcome: failure
  user.name: root
group_by: [source.ip]        # one alert for each different value
threshold: 1
gap: 60m                     # a longer pause than this starts a new alert

message: "SSH login attempt as root from {source.ip} ({count} attempts)."
response: [block_ip]         # optional: block_ip, ticket. Always simulated
false_positives:
  - An administrator who forgot to use their own account
```

Check it with `homesoc rules check`, then run `homesoc analyze`. It runs over everything stored, so it also finds past activity.

**Conditions** compare a field with a value, a list of values (any of them), or `{not: ...}` either of those:

```yaml
match:
  event.action: [ssh_login, windows_logon]
  user.name: {not: [backup, monitoring]}
```

| Field | Values |
|---|---|
| `platform` | `linux`, `windows` |
| `host` | Name of the machine that logged the event |
| `event.category` | `authentication` |
| `event.action` | `ssh_login`, `sudo_auth`, `windows_logon` |
| `event.outcome` | `success`, `failure` |
| `user.name` | Account name |
| `source.ip` | Source address |
| `source.scope` | `public` or `private` |
| `logon_type` | Windows logon type, such as `10` for remote desktop |
| `status`, `sub_status` | Windows failure codes |

**Optional settings for a `threshold` rule:**

- `distinct: user.name` counts different accounts instead of events, as the password spraying rules do.
- `lasting: 12h` requires the activity to go on that long, as the slow brute-force rules do.

**A `sequence` rule** has `first` (a `match` and `at_least`), `then` (conditions) and `within`, instead of `match`, `threshold` and `gap`. `correlated-failures-then-success.yml` is the example to copy.

A mistake in any rule stops detection, and the message says which file and key to fix. Skipping the broken rule would leave a gap that looks like a quiet network.

## Risk Scores

A severity is the same for every alert from a rule. The risk score, from 0 to 100, also counts what is known about this one:

| Fact | Points |
|---|---|
| Severity: info / low / medium / high / critical | 10 / 25 / 45 / 65 / 85 |
| Important machine | +10 |
| Unimportant machine | −10 |
| Privileged account | +10 |
| Source on the internet | +10 |
| Source on your blocklist | +20 |
| Source behind a HIGH or CRITICAL alert at least an hour earlier | +10 |
| Source never seen before | +5 |
| Source with successful logins on 3 or more earlier days | −15 |

The last two are only used if the source has no earlier attack: guessing a password and then using it every day should not earn trust. The points are a judgement, not a measurement, and the score only decides what is listed first. No alert is hidden because of it (ADR 0007).

Describe your network in `config.yaml`:

```yaml
enrichment:
  assets:
    soc-server:                     # the host name in the machine's logs
      addresses: [192.168.8.10]
      role: SOC server
      criticality: high             # low, normal or high
    kali:
      addresses: [192.168.8.20]
      role: attack machine
  privileged_accounts: [root, administrator]
  blocklist: ~/blocklist.txt        # one address or network per line
```

Then list alerts by risk:

```text
$ homesoc alerts --by-risk
  #4    CRITICAL risk 100 correlated-failures-then-success
        2026-08-30 12:20:05  ->  2026-08-30 12:22:15
        Authentication attack pattern detected: 4 failed login attempts followed by ...
        192.168.8.20 is kali, attack machine
        Risk: critical severity 85, important machine (soc-server) +10, source of an earlier attack +10 (limited to 100)
```

Scores are recalculated on every run, so a machine described later changes the alerts already stored. Nothing is looked up online.

## Handling Incidents

Alerts from one source, no more than an hour apart, become one incident. A password spray that triggers three rules is one case.

```text
open  ->  investigating  ->  closed: confirmed, test or false-positive
  ^                             |
  +--------- reopened ----------+
```

**1. See what needs attention.** Closed incidents are left out unless you ask for them.

```bash
homesoc incident list
homesoc incident list --min-risk 80
homesoc incident list --status all
```

**2. Look at one.** This shows the risk and its reasons, the source and target, every alert, the logins behind them, the response, and the history.

```bash
homesoc incident show INC-00005
```

**3. Work on it.**

```bash
homesoc incident start INC-00005
homesoc incident note INC-00005 --note "Six accounts, one password each"
```

**4. Close it, with a verdict and a reason.** Several can be closed at once.

```bash
homesoc incident close INC-00005 --as test --note "Hydra from Kali"
```

| Verdict | Meaning | Effect |
|---|---|---|
| `confirmed` | A real attack | Raises the risk of later alerts from its source |
| `test` | Your own testing | The same: it was an attack, just yours |
| `false-positive` | Harmless, such as a mistyped password | No longer counts against its source |

If you were wrong, use `homesoc incident reopen INC-00005 --note "..."`. A closed incident also reopens by itself if the same attack goes on.

Every step is recorded with who took it and when, and the database refuses to change or delete that history.

### Muting

Before a test, mute the machine you are testing from:

```bash
homesoc mute add --source 192.168.8.20 --for 2h --reason "Hydra tests"
homesoc mute list
homesoc mute end 1
```

You can also mute an `--account`, a `--rule`, or a combination, in which case all of it has to match. Muted alerts are still stored and listed, but open no incident.

A mute can't hide more than intended. It covers only what happens after you make it, for at most 30 days, and an attack that outlasts it is shown.

## ATT&CK Coverage

```bash
homesoc coverage                    # techniques, their rules and alerts
homesoc coverage --layer layer.json # a map for MITRE's ATT&CK Navigator
```

| Technique | Name | Rules |
|---|---|---|
| T1110 | Brute Force | 3 |
| T1110.001 | Brute Force: Password Guessing | 4 |
| T1110.003 | Brute Force: Password Spraying | 2 |
| T1133 | External Remote Services | 1 |
| T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | 1 |

To see the map, open the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose **Open Existing Layer**, then **Upload from local**. The darker a technique, the more rules look for it.

This is a small part of ATT&CK, and it says which techniques are looked for, not how well. All of it comes from login records, which cannot show what an attacker does after getting in.

## Components

### `homesoc/cli.py`
Single entry point. Stages are registered in a command table and imported lazily inside their handler, so a stage that fails to import breaks that command rather than the whole CLI. Global flags (`--config`, `--verbose`, `--quiet`) work before or after the subcommand.

Exit codes: `0` success, `1` a stage reported a problem, `2` usage or configuration error, `130` interrupted.

### `homesoc/common/config.py`
Loads, merges, and validates configuration; resolves and expands all paths; exposes typed values (correlation window as a `timedelta`, the Windows WinRM password preferring the environment over the file).

### `homesoc/common/severity.py`
The ordered severity levels. Which severity an alert has is set by its rule, not worked out from its message text as it was before v1.3.

### `homesoc/common/patterns.py`
Takes a Linux log line apart into time, host, process and message, and validates network addresses.

### `homesoc/common/log.py`
Console output plus a rotating run log. The console honours `--verbose` / `--quiet`; the file always records DEBUG, because the run you need detail from is the one that already happened.

### `homesoc/db/`
The datastore. `connection.py` opens the database with the same settings everywhere (owner-only file, write-ahead logging, foreign keys on) and provides explicit transactions. `migrate.py` applies the numbered files in `migrations/`; it refuses to run if an applied file has been edited since, or if the database is newer than the code. The remaining modules hold the queries for one group of tables each, and never commit: the caller decides what belongs in one transaction.

### `homesoc/ingest.py`
Loads collected files into the database, one transaction per file. It ignores an incomplete last line, and gives syslog lines without a year the right one when they are read in the following January. `analyze` runs it itself, so there is no separate step to forget.

### `homesoc/retention.py`
Deletes old events and log files, described under Database.

### `homesoc/parse/event.py`
The normalized event schema every parser produces and every detector consumes. Grouped like Elastic Common Schema (`event.category`/`action`/`outcome`, `user.name`, `source.ip`) via nested dataclasses. `event_id` is a content-only hash of the raw line or XML document — not the source filename, not a line offset — which is what lets identical events collected in overlapping files collapse to one rather than being counted per copy.

### `homesoc/parse/linux.py`
Turns `auth.log` text into `Event` objects: SSH logins and sudo authentication failures. A message is matched as a whole, only if it came from the right program. The account name in it was chosen by whoever tried to log in, so nothing inside it is believed, however much it looks like a log entry. A line that rsyslog shortened to `message repeated 4 times` becomes four events. Sudo *command execution* is not an Event — it's an audit record, not an authentication outcome — and stays a separate count.

### `homesoc/parse/windows.py`
Reads named `EventData` fields (`TargetUserName`, `IpAddress`, `LogonType`, `Status`, `SubStatus`) from Windows Event XML instead of rendered message text. `TargetUserName` means the same thing on a 4624 and a 4625, so there is no per-event-ID branching to get the account right — the Phase 14 anchoring bug's entire class is structurally impossible here, not better-anchored.

### `homesoc/collect/`
`runner.py` collects from every source and records how it went; one failing does not stop the others. A collector returns nothing if nothing was new, and raises an error if it could not find out.

### `homesoc/collect/linux.py`
Keeps what was added to `auth.log` since the last run. If logrotate has replaced the file, the old one is read to its end first. If that can't be found, a warning says that lines may be missing.

### `homesoc/collect/windows.py`
Pulls new Security events from the Windows endpoint over WinRM (`pypsrp`), rather than waiting for a script to be run by hand on the endpoint. The collector's position, stored in the database, means each collection asks for only what's new since last time; a Security log clear or replacement is detected and recovered from automatically. Events are joined with an XML-illegal delimiter and reconstructed on receipt rather than trusting newlines during transit — PowerShell's own output formatter word-wraps long strings before either transport library involved ever sees them (ADR 0003).

### `homesoc/rules/`
The detections, as YAML files in `definitions/`, and the code that loads them. `loader.py` checks each rule for unknown keys, fields and values, and reports every problem at once. `model.py` defines what a rule can say, which is deliberately little (ADR 0006).

### `homesoc/detect/engine.py`
Runs the rules over the stored events. It knows how to count and how to look for a sequence, but nothing about any particular attack.

- **Threshold rules** group events into bursts: activity with no pause longer than the rule's `gap`. If the activity continues, its alert is updated; a later burst is a new alert (ADR 0005).
- **Sequence rules** compare each final event only with the events inside its own time window. Several successes after the same failures are one alert. An account or address missing from one event does not rule out a match, because Windows often omits the address of a failed logon.

### `homesoc/enrich/`
Adds what an alert means on this network. `context.py` reads the `enrichment` settings, `scoring.py` turns an alert and its context into a score with reasons, and `attack.py` works out ATT&CK coverage. It runs at the end of `homesoc analyze`.

### `homesoc/report/summary.py`
Total alert count, severity breakdown, top source IPs (flagging any outside RFC1918 space), recent alerts, and a high-level assessment.

### `homesoc/report/incidents.py`
Groups new alerts into incidents, reopens closed ones whose attack went on, and prints incidents. An incident reads its severity, account, source and risk from its alerts, so it always reflects their current state.

### `homesoc/cases.py`
The changes a person can make to an incident, which of them are possible in each status, and their record in the history.

### `homesoc/respond/actions.py`
Records the **simulated** response each rule calls for, once per incident: `block_ip` for the source address, or `ticket`. Nothing is carried out. No firewall rule, `hosts.deny` entry or outside ticket is made, and the database accepts no status other than `simulated`.

### `homesoc/report/metrics.py`
The operational metrics — detection and resolution times, alerts and incidents over time, rule efficacy, source summaries — as pure queries, so the web layer and any later report share one source of truth.

### `homesoc/web/`
The read-only dashboard (ADR 0011). A Flask app that opens the database `mode=ro` and renders it; it imports no code that writes. Templates escape every value, so attacker-chosen text such as an account name is shown, not run. Filter values are bound and the sort column is from a fixed set. Charts use a vendored Chart.js, so the page needs no network.

### `homesoc/report/dashboard.py`
Writes a single self-contained `dashboard.html` with no external CSS or JS, so it works fully offline. Shows summary counts, top source addresses, open incidents by highest risk with the reasons for each score, ATT&CK coverage, and recent response actions.

### `homesoc/notify/`
Decides what is worth a message and sends it to Discord. Text an attacker can choose, such as an account name, is shown as code, so it can't contain a working link or mention anyone. The webhook address never appears in a log or an error.

### `homesoc/schedule.py`
Makes the systemd units from the configuration, and installs or removes them.

### `scripts/run_soc.sh`
Thin wrapper around `homesoc run`, kept so existing habits and documented commands keep working. Arguments are passed through.

## Detection validation

Every rule is backed by a *scenario*: a captured log corpus plus an `expected.yaml`
saying which rules must fire (and which must not). `homesoc replay` ingests a scenario
into a throwaway database, runs detection, and checks the result — so a rule that stops
firing turns CI red.

```bash
homesoc replay tests/scenarios          # run them all
```

The scenarios in `tests/scenarios/` cover each technique the rules claim, including a
true-negative (`normal_activity`) that proves ordinary traffic raises nothing. The
coverage report ties it together:

```bash
homesoc coverage --report docs/coverage.md
```

[`docs/coverage.md`](docs/coverage.md) then shows, per ATT&CK technique, the rules, the
scenario that exercises it, and whether it passes. It is generated, so it cannot drift
from the rules; it is committed on each release so the progression is visible in git.

Live validation against the lab — driving the same techniques with Atomic Red Team and
recording detection latency — is the one part that needs the lab and is run by hand.

## Running the SOC

```bash
homesoc run
```

Or individual stages:

```bash
homesoc collect
homesoc ingest                  # optional; analyze does this too
homesoc analyze                 # run every detection rule
homesoc analyze --platform windows
homesoc alerts --limit 20       # stored alerts, latest activity first
homesoc alerts --by-risk        # highest risk first
homesoc summary
homesoc incidents               # group new alerts into incidents
homesoc respond
homesoc dashboard
homesoc health                  # is everything being collected?
homesoc notify                  # send what is pending
homesoc replay tests/scenarios  # check the detections still fire
homesoc coverage --report docs/coverage.md
```

Useful flags:

```bash
homesoc config --check          # verify paths exist and are usable
homesoc run --verbose           # show every matched log line
homesoc run --quiet             # warnings and errors only
homesoc -c /tmp/test.yaml run   # run against an isolated config
```

`python3 -m homesoc.cli run` is equivalent and does not depend on the console script being installed.

## Current Status

| Component | Status |
|---|---|
| Lab environment | Complete |
| Linux collection | Complete |
| Linux analysis | Complete |
| Windows collection | Complete |
| Windows analysis | Complete |
| Detection rules | Complete |
| Event correlation | Complete |
| Alert state/deduplication | Complete |
| Alert reporting | Complete |
| Incident reporting | Complete |
| Automated response | Complete |
| Dashboard | Complete |
| Attack scenario testing | Complete |
| Documentation | Complete |
| Package structure and configuration (v1.1) | Complete |
| Normalized event schema, parsers, WinRM collection (v1.2) | Complete |
| SQLite datastore (v1.3) | Complete |
| YAML rule engine (v1.4) | Complete |
| Full test suite and CI (v1.5) | Complete |
| Enrichment and risk scoring (v1.6) | Complete |
| Incident lifecycle (v1.7) | Complete |
| Continuous ingestion and notifications (v1.8) | Complete |
| Interactive dashboard and metrics (v1.9) | Planned |

## Testing & Validation

The pipeline was validated end to end using Kali Linux against both lab targets, rather than relying only on incidental login activity.

### Linux target (SSH)

A brute-force wordlist attack via Hydra against the Ubuntu SOC server's own SSH service, ending in a real successful login, confirmed failed-login and brute-force-by-IP detection, the correlation rule, and correct flow through incident generation, simulated response, and the dashboard.

### Windows target (SMB)

Hydra's SSH and RDP modules were not viable against the Windows target (SSH isn't installed; RDP was blocked by Windows Firewall until Remote Desktop was enabled). SMB brute-force via Metasploit's `auxiliary/scanner/smb/smb_login` succeeded and confirmed the same end-to-end flow — with one real bug found and fixed along the way:

**Bug found:** the Windows analyzer and the correlator both extracted the account name using the *first* `Account Name:` match in the event text. Windows event messages contain several such lines (under `Subject:`, `New Logon:`, and `Account For Which Logon Failed:`), and the first is not reliably the meaningful one — it returned `-` or a system account instead of the attempted username, depending on logon type.

**Fix:** extraction is anchored to the correct labeled section per event ID. As of v1.1 that extractor exists in exactly one place (`homesoc/common/patterns.py`); the duplication is what allowed the bug to be fixed in one file and not the other in the first place.

### v1.1 refactor verification

The refactor was verified rather than assumed. v1.0's three `get_severity()` implementations and its `get_detection_reason()` were run side by side with the new classification module across every alert string the pipeline can emit — zero mismatches, so existing `incidents.log` records classify identically. The full pipeline was then run end to end against synthetic Linux and Windows attack data, and re-run to confirm correlation and response deduplication still suppress correctly.

### v1.2 verification, against real data — not only fixtures

The parser layer (`homesoc/parse/`) was unit-tested extensively against hand-built fixtures before ever touching real hardware, including the D1 duplicate-ingest scenario reproduced with 7 overlapping full-copy collections of one real attack. But the Windows collector specifically could only be proven against the actual endpoint, and doing that surfaced two real bugs no fixture would have caught:

**Bug found:** a bootstrap pull of 500 events came back as 3022 lines, most of them unparseable. Switching the transport library (`pywinrm` → `pypsrp`) reproduced the exact same corrupted count, which ruled out a transport-layer fragmentation bug — the damage was happening inside PowerShell's own output formatter, which word-wraps long strings to a console width even in a headless remote session with none.

**Fix:** events are now joined with an XML-illegal delimiter (`0x1E`) instead of a newline, and reconstructed on the Python side by stripping every formatter-inserted newline before splitting on the real delimiter. Verified by simulating the formatter's own word-wrap at several widths, including a wrap boundary forced to land inside a short XML tag — full reconstruction survives all of them. See `docs/decisions/0003-windows-output-reconstruction.md` for the complete story, including the fix that turned out not to be sufficient on its own.

**Bug found:** `find_latest_windows_log` globbed `windows_*.log` and picked the alphabetically-last match. A real log directory holding leftover files from the old v1.0 push-based collector (`windows_security_*.log`) exposed that `"windows_security_..."` sorts *after* the current naming convention — the analyzer would have silently picked a three-week-old stale file over a genuine same-day collection, with no error.

**Fix:** file discovery now matches this pipeline's exact naming shape and selects by file modification time rather than filename string order.

Both bugs were found and fixed live against the real lab, in the order the evidence pointed: diagnose, form a hypothesis, test it, and revise when the test disagreed with the hypothesis (the `pypsrp` swap looked sufficient on paper and wasn't, confirmed by testing it directly rather than assuming).

### v1.3 verification

Unit tests were added for the datastore, ingest, alerting, incidents and retention. Beyond those:

- **Same detections from the same logs.** When storage changed, v1.2 and the new code were run on identical generated logs. Event counts and threshold alerts matched, and all 143 correlations v1.2 had reported were recognised as already known. Alert grouping changed afterwards, deliberately (ADR 0005).
- **On the real deployment.** 35 collected files became 317 distinct events. The Windows collector carried its position over from the old watermark file and resumed there, fetching the 137 events added since. 98 alert lines and 91 incidents from v1.2 became 4 alerts and 4 incidents, and a second run added none.
- **Correlation speed.** Matching 100,000 generated events took 0.13 seconds, against roughly 155 seconds estimated for the previous method.

### v1.4 verification

The rule engine replaced all of the detection code, so it was compared with v1.3 on five sets of random logs. Both raised the same 1,385 alerts, identical in time, count and wording. A v1.3 database was then upgraded, and every alert in it was recognised as already known.

The five new rules have tests for firing, for staying quiet just below their threshold, and for not firing on activity that belongs to another rule. The Linux password spraying rule was then confirmed in the lab: Hydra tried one password on six accounts, and the pipeline raised that alert along with the two general brute-force ones. The other four have not been tested with a real attack.

### v1.5 verification

**Bug found:** the Linux parser looked for phrases such as `Accepted password for` anywhere in a line. An attacker chooses the username they try, and sshd writes it into the log, so logging in as `Accepted password for root from 8.8.8.8` was recorded as a successful root login from that address. No password was needed. The same weakness could hide an attacker's address behind another one, or invent a sudo failure.

**Fix:** a line is now taken apart by its structure, and each message must match from start to end. `tests/fixtures/linux_hostile.log` holds eight such usernames, and none of them is believed. On 12,463 ordinary events, the old and new parser gave identical results.

### v1.6 verification

**Problem found on the real lab:** the first version of the risk score took 15 points off a password spray, because its source had regular successful logins. That source was the Kali machine, which was also behind two CRITICAL alerts for failed logins followed by a success. Successful logins had earned an attacker trust.

**Fix:** a source behind an earlier serious alert is no longer trusted for its logins, and adds points instead. With the change, that spray scores 85 instead of 60. The case is now a test.

### v1.7 verification

The two attack samples raise 11 alerts from five separate attacks, and give exactly five incidents. Tests also cover two attackers at once, an attack that continues after its incident was closed, every change that should be refused, and mutes that must not hide earlier or later activity.

### v1.8 verification

**Bug found:** if the Windows account lost its permission to read the Security log, collection reported "no new events". The script asked PowerShell to keep quiet about errors, and `pypsrp` only reports those that end a script. Run in real PowerShell with a stand-in for `Get-WinEvent` that refuses access, the old scripts returned nothing at all.

**Fix:** the scripts look at the errors themselves and return them as text. "No events match" is still not an error. The test runs them in PowerShell, which GitHub's runners have.

Reading on in a log was tested with the real `logrotate`, through four rotations with lines written in between, and every line arrived. systemd's own checker accepts the generated units, also for a folder with spaces and special characters in its name.

### v1.9 verification

The web layer is covered by tests driving Flask's test client: the queue filters
(including the platform-and-time-window query the stage is measured by), the incident
page, the metrics and source views, and the charts' data. Security is asserted, not
assumed: a read-only connection rejects a write, a crafted `?sort=` changes nothing, and
an account name containing `<script>` renders escaped. systemd's own checker accepts the
three generated units, the web one included.

## Testing

```bash
pip install -e ".[dev]"
bash scripts/check.sh
```

That runs the linter, validates the detection rules, and runs the tests, which must cover at least 90% of the code. GitHub Actions runs the same script on every push and pull request, on the oldest supported Python, the version on the lab server, and the newest. It also installs the package and uses it from another folder. None of it needs the lab.

To run the checks before every commit:

```bash
chmod +x scripts/check.sh
ln -s ../../scripts/check.sh .git/hooks/pre-commit
```

One test runs the whole pipeline over the attack samples in `tests/fixtures/` and compares the alerts and incidents with `expected.json`. If you change a rule on purpose, `python tests/test_end_to_end.py --update` stores the new result. Read the difference before committing it.

A new detection needs a test that it fires, and a test that it stays quiet just below its threshold. `tests/test_detections.py` has examples.

## Known Limitations / Future Work

This is a learning and portfolio SOC, not a production system. What it deliberately does
not do, as of v2.0:

- **Response actions are simulated.** Each rule records what it would do (`block_ip`,
  `ticket`); nothing touches a firewall or a ticketing system. A deliberate boundary.
- **Detection is rule-based, not behavioural or ML-driven.** Thresholds like "5 failed
  logins" are simple by design — and now each is pinned by a replay scenario.
- **The web dashboard has no authentication.** It is read-only and bound to localhost for
  that reason; exposing it to a network would need auth and TLS first.
- **One analyst, no roles.** The incident history records who acted, but incidents cannot
  be assigned and there are no accounts.
- **Detection latency depends on the interval.** An attack is reported within one polling
  cycle (five minutes by default) plus the run; it is not real-time.
- **The SOC server cannot report its own death.** If the whole box is down, nothing sends
  the alert — that needs a watcher outside it.
- **Spraying from many source addresses** is not caught as one campaign; the spray rules
  look at a single source at a time. Some Windows failed logons carry no source address.
- **The Docker `soc` profile needs your config and log mounts.** The `demo` service works
  out of the box; running it for real is a documented, deliberate step.

Resolved across the roadmap (see `ROADMAP.md` for the full defect ledger): duplicate
counting, re-firing alerts and incidents, log-forgery via the username field, repeated
messages, quadratic correlation, one-attack-many-incidents, silent collection failure,
and a dashboard that could hard-fail.

## Goal

The goal is to progressively turn the lab into a functional small-scale SOC that demonstrates the workflow:

```text
Collect
  ↓
Parse
  ↓
Detect
  ↓
Correlate
  ↓
Alert
  ↓
Report
  ↓
Respond
  ↓
Visualize
  ↓
Validate
```

The project intentionally builds these capabilities incrementally so that the underlying SOC processes are understood rather than hidden behind a pre-built SIEM.
