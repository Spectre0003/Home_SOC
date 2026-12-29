# Home SOC — Architecture

## 1. Current Status

The Home SOC has completed its full pipeline — collection, analysis, detection, correlation, alerting, incident reporting, automated response, dashboard, and end-to-end attack scenario testing against both Linux and Windows targets.

v1.1 restructured that pipeline into an installable Python package with external configuration, shared libraries, structured logging, and a single CLI. v1.2 replaced regex-scraped log lines with a normalized event schema and real parsers for both platforms, and replaced the manual, push-based Windows collector with an automated WinRM pull. Both were verified against real Linux and Windows data — the Windows side required a live diagnosis and fix of a genuine output-corruption bug, documented in ADR 0003. v1.3 replaced the flat files that held alerts, incidents, actions and state with a SQLite database.

**Current phase:** v1.3 complete. Stage 4 (YAML rule engine) is next. See `ROADMAP.md`.

## 2. Architecture

### 2.1 Data flow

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
      |     |  detect, correlate      |
      |     v                         |
      |   alerts                      |
      |     |  one incident per alert |
      |     v                         |
      |   incidents                   |
      |     |  severity gate          |
      |     v                         |
      |   response actions            |
      |   (simulated)                 |
      +---------------+---------------+
                      |
          +-----------+-----------+
          |                       |
          v                       v
   homesoc alerts,          dashboard.html
   homesoc summary                |
          |                       |
          +-----------+-----------+
                      |
                      v
                   Analyst
```

The Windows endpoint runs no agent and holds no credential for the SOC. The account used to read it, and the position reached in its log, exist only on the SOC server.

### 2.2 Software layers (v1.3)

```text
                          homesoc.cli
                               |
             one stage per subcommand, in a fixed order
                               |
   +---------+---------+-------+-------+----------+---------+
   |         |         |               |          |         |
   v         v         v               v          v         v
collect   ingest    detect          report     respond   retention
   |         |         |               |          |         |
   |         v         |               |          |         |
   |       parse       |               |          |         |
   |         |         |               |          |         |
   +---------+---------+-------+-------+----------+---------+
                               |
                               v
                          homesoc.db
                               |
                               v
                        homesoc.common
```

Stages pass data to each other through the database and never call each other, with one exception: the detectors run ingest first, so that analysis always sees everything collected. Reports also take the readable reason for an alert from `detect/rules.py`.

SQL appears only in `homesoc.db`, `ingest.py` and `retention.py`.

### 2.3 Datastore

| Table | One row is | Kept unique by |
|---|---|---|
| `events` | An authentication event | `event_id`, a hash of the raw log entry |
| `observations` | A sudo command or a Windows 4672 record, counted but not an event | The same kind of hash |
| `alerts` | A finding | Rule, entity and start of the activity |
| `incidents` | The case opened for an alert | `alert_id` |
| `response_actions` | A simulated response | Incident and action type |
| `collected_files` | A log file already ingested | File name |
| `collector_state` | A collector's position, or the retention horizon | Collector and source |
| `schema_migrations` | An applied migration | Version |

**What stays on disk as files:** collected logs, until retention deletes them; the run log; and the generated dashboard. Collection writes a file before anything touches the database, so a failure during ingest loses nothing: the file stays pending and is read on the next run.

**Transactions.** Each collected file, each batch of alerts, and each migration is one transaction. An interruption leaves it done or not done.

**Time.** Timestamps are UTC text of one fixed width, so sorting them as text sorts them by time. The schema rejects any other shape.

## 3. Project Files

```text
homesoc/
|
+-- homesoc/                     # the installable package
|   +-- cli.py                   # single entry point, subcommand dispatch
|   +-- ingest.py                # collected files -> database (v1.3)
|   +-- retention.py             # deletes old events and log files (v1.3)
|   |
|   +-- common/                  # shared across every stage
|   |   +-- config.py            # configuration loading and validation
|   |   +-- severity.py          # severity levels
|   |   +-- patterns.py          # Linux log regexes and field extraction
|   |   +-- log.py               # logging setup
|   |
|   +-- db/                      # the SQLite datastore (v1.3)
|   |   +-- connection.py        # opening the database, transactions
|   |   +-- migrate.py           # migrations, checksums, backups
|   |   +-- migrations/*.sql     # the schema, as numbered files
|   |   +-- events.py            # events and observations
|   |   +-- alerts.py            # alerts
|   |   +-- incidents.py         # incidents and response actions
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
|   |   +-- linux.py
|   |   +-- windows.py           # WinRM pull over pypsrp, incremental
|   |
|   +-- detect/
|   |   +-- rules.py             # rule IDs, severity, ATT&CK technique
|   |   +-- alerting.py          # bursts, thresholds, recording alerts
|   |   +-- linux.py
|   |   +-- windows.py
|   |   +-- correlate.py
|   |
|   +-- report/
|   |   +-- summary.py
|   |   +-- incidents.py
|   |   +-- dashboard.py
|   |
|   +-- respond/
|       +-- actions.py
|
+-- tests/
+-- scripts/run_soc.sh           # wrapper around `homesoc run`
+-- docs/decisions/              # architecture decision records
+-- config.example.yaml
+-- pyproject.toml
+-- ROADMAP.md
+-- CHANGELOG.md
|
+-- homesoc.db                   # generated; never commit
+-- backups/                     # generated; never commit
+-- dashboard.html               # generated
+-- logs/                        # generated
    +-- auth_*.log
    +-- journal_*.log
    +-- windows_*.log
    +-- homesoc.log              # run log, rotated
```

## 4. Configuration

Configuration is external and validated at load. Built-in defaults reproduce v1.0 behaviour exactly, so the pipeline runs correctly with no config file present; a user file is deep-merged over them.

```text
--config PATH
      |
$HOMESOC_CONFIG
      |
./config.yaml
      |
~/.config/homesoc/config.yaml
      |
built-in defaults
      |
      v
  deep merge
      |
      v
  validation ----> ConfigError (exit 2, specific message)
      |
      v
 path resolution   ~ expansion, {home}/{logs} tokens, absolute
      |
      v
   Config object   typed accessors: timedelta, WinRM password preferring env over file
```

Validation covers threshold ranges, severity names, WinRM port range and auth mechanism, event ID types, and circular path references. Unrecognised keys are reported rather than ignored, so a typo does not become a setting that silently has no effect.

`collection.windows.timezone` existed through v1.1 and is gone as of v1.2 — Windows Event XML's own `TimeCreated` is always UTC, so there was nothing left to configure once collection moved to structured XML rather than rendered text.

## 5. Pipeline

### Collection
- `collect/linux.py` collects Linux authentication logs and system journal data. A failed copy or a non-zero `journalctl` exit is reported and the stage returns failure, rather than reporting success over an empty file.
- `collect/windows.py` pulls Security events from the Windows endpoint over WinRM (`pypsrp`), SOC-initiated (ADR 0002). A watermark in `collector_state`, one row per host, makes each pull incremental; a Security log clear or replacement is detected by comparing the log's current head record against the stored watermark and recovered from automatically. Events are joined with an XML-illegal delimiter (`0x1E`) and reconstructed from the raw response rather than trusting newlines in transit — PowerShell's own output formatter word-wraps long strings before either transport library involved ever sees them, confirmed live against the real endpoint (ADR 0003).

### Ingest
- `ingest.py` finds collected files not yet in `collected_files`, parses them, and stores the events. Files are matched by this pipeline's exact naming.
- Overlapping copies of `auth.log` are harmless: an event already stored is ignored, because its hash is its identity (D1).
- An incomplete last line is left for the next copy, and events older than the retention horizon are not loaded.

### Parsing
- `parse/event.py` defines the normalized `Event` schema (ECS-style grouping) every parser produces, the database stores, and every detector consumes.
- `parse/linux.py` turns `auth.log` text into Events: SSH logins and sudo authentication failures. Sudo command execution stays a raw count, not an Event — it has no success/failure outcome to model.
- `parse/windows.py` reads named `EventData` fields from Windows Event XML. `TargetUserName` means the same thing on a 4624 and a 4625, so there is no per-event-ID branch in the account-extraction path — the v1.0/v1.1 anchoring bug's entire class doesn't exist here.

### Analysis
- `detect/linux.py` and `detect/windows.py` read events from the database; neither touches a raw log line.
- Thresholds apply to a burst: activity with no pause longer than `detection.burst_gap_minutes` (ADR 0005).
- Thresholds come from configuration. Matched events are logged at DEBUG, so findings are visible at default verbosity and evidence is available with `--verbose`.

### Correlation
- `detect/correlate.py` finds successful logins preceded by enough failures within the window, on either platform.
- Failures are in time order, so each success's window is found by binary search and only the failures inside it are compared (D11).
- Matches for one account and source whose time spans overlap become one alert.

### Alerting
- `detect/alerting.py` records alerts from every detector. An alert overlapping a stored one with the same rule and entity updates it; otherwise it is new (D3).
- Updates only widen an alert, so deleting old events never changes what was reported.
- `homesoc alerts` and `report/summary.py` present them.

### Incident Reporting
- `report/incidents.py` opens one incident per alert, enforced by a UNIQUE constraint (D4).
- An incident holds its status; everything else is read from its alert.

### Automated Response
- `respond/actions.py` evaluates incidents against a configurable severity gate and the presence of a source IP.
- Qualifying incidents produce a **simulated** action, one per incident, in `response_actions` — no firewall, `hosts.deny`, or other system change.
- An incident that meets the severity gate but has no source IP is reported by ID rather than silently counted as non-qualifying.
- A CHECK constraint refuses any status but `simulated`.

### Dashboard
- `report/dashboard.py` writes a self-contained `dashboard.html` with no external dependencies.
- Regenerated on every run from the same queries the summary uses, so their totals agree.

### Retention
- `retention.py` deletes events and collected files past their configured age, only through `homesoc db prune`.
- The cutoff is stored, and ingest honours it, so a log that still contains old lines cannot bring them back.

### Orchestration
- `homesoc run` executes the stages in sequence. `scripts/run_soc.sh` is a wrapper that passes its arguments through.

## 6. Current Detection Coverage

### Linux
- Multiple failed login attempts
- Brute-force activity by source IP
- Successful SSH/login activity
- Sudo authentication failures
- Sudo command execution

### Windows
- Successful logons — Event ID 4624
- Failed logons — Event ID 4625
- Privileged logons — Event ID 4672
- Repeated failed logins by account

### Correlation
- Multiple authentication failures followed by a successful login
- One alert per account, source and period of activity

### Incident Reporting
- Structured, analyst-readable case records generated from alerts
- One incident per alert

### Automated Response
- Simulated, log-only actions for incidents at or above the configured severity with a known source IP
- One action per incident

### Dashboard
- Static HTML summary of alerts, incidents, and response actions

## 7. Current Project Progress

| Phase | Status |
|---|---|
| Lab setup | Complete |
| Connectivity and attack generation | Complete |
| Linux log collection | Complete |
| Linux log analysis | Complete |
| Windows log collection | Complete |
| Windows log analysis | Complete |
| Detection rules | Complete |
| Event correlation | Complete |
| Alert deduplication/state tracking | Complete |
| Alert reporting | Complete |
| Incident/case reporting | Complete |
| Automated response | Complete |
| Dashboard/visualization | Complete |
| Attack scenario testing | Complete |
| Documentation | Complete |
| Stage 1 — package, configuration, shared library (v1.1) | Complete |
| Stage 2 — event schema, parsers, Windows collection redesign (v1.2) | Complete |
| **Stage 3 — SQLite datastore (v1.3)** | **Complete** |
| Stage 4 — YAML rule engine | Planned |

## 8. Attack Scenario Testing Summary

The pipeline was validated end to end with deliberate attacks from Kali against both lab targets rather than relying on incidental traffic:

- **Linux (SSH):** Hydra brute-force against Ubuntu, ending in a real successful login. Confirmed detection, correlation, incident generation, simulated response, and dashboard reflection.
- **Windows (SMB):** Metasploit `smb_login` brute-force against the Windows target, after SSH (not installed) and RDP (blocked by firewall until Remote Desktop was enabled) proved non-viable. This testing surfaced a real account-extraction bug — both the analyzer and the correlator were taking the first `Account Name:` match in a Windows event rather than anchoring to the correct section per event type. v1.1 anchored the fix to one shared function; v1.2 removed the anchoring problem's entire cause by reading `TargetUserName` as a named XML field instead of prose.
- **v1.2, against the real endpoint directly (not a scripted attack):** a bootstrap collection surfaced genuine output corruption from PowerShell's own formatter, and a real log directory surfaced a file-selection bug from leftover files the old collector had produced. Both are documented in `docs/decisions/0003-windows-output-reconstruction.md` and the README's verification section — neither was found by, or reproducible from, a fixture.

## 9. Known Structural Issues

| ID | Issue | Resolved in |
|---|---|---|
| D14 | Alerts from different rules about one attack become separate incidents. The form first observed, several logins after the same failures, was resolved in v1.3 | Stage 7 |

Resolved in v1.1: D5 (syslog timestamp formats), D6 (hardcoded timezone), D7 (alert counting mismatch between summary and dashboard), D8 (duplicated severity logic), D9 (hardcoded absolute paths).

Resolved in v1.2: D1 (duplicate counting from overlapping collections, via line-level deduplication — verified against 7 overlapping copies of one real attack), D2 (correlation re-firing, resolved as a direct consequence of fixing D1 rather than needing its own change), D10 (Windows collector now incremental via a persisted watermark), D12 (account extraction reads named XML fields; the anchoring bug's entire class is structurally impossible now, not better-anchored), D13 (the Windows endpoint holds no credential for the SOC; collection is SOC-initiated per ADR 0002).

Resolved in v1.3: D3 (repeated alerts, via one stored alert per finding), D4 (repeated incidents, via one incident per alert), D11 (quadratic correlation, via a windowed search).
