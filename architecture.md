# Home SOC — Architecture

## 1. Current Status

The Home SOC has completed its full pipeline — collection, analysis, detection, correlation, alerting, incident reporting, automated response, dashboard, and end-to-end attack scenario testing against both Linux and Windows targets.

v1.1 restructured that pipeline into an installable Python package with external configuration, shared libraries, structured logging, and a single CLI. v1.2 replaced regex-scraped log lines with a normalized event schema and real parsers for both platforms, and replaced the manual, push-based Windows collector with an automated WinRM pull. Both were verified against real Linux and Windows data — the Windows side required a live diagnosis and fix of a genuine output-corruption bug, documented in ADR 0003. v1.3 replaced the flat files that held alerts, incidents, actions and state with a SQLite database. v1.4 replaced the hardcoded detectors with a rule engine and a set of YAML rules. v1.5 added continuous integration and a structural log parser. v1.6 added context and risk scores to alerts. v1.7 made incidents into cases, one for each attack. v1.8 runs the pipeline on a timer, sends notifications, and watches its own health. v1.9 adds a read-only web dashboard. v2.0 adds a replay harness that makes every detection a regression test, a generated coverage report, and Docker packaging with a one-command demo.

**Current phase:** v2.0 complete. The ten-stage roadmap is finished. See `ROADMAP.md`.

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

The Windows endpoint runs no agent and holds no credential for the SOC. The account used to read it, and the position reached in its log, exist only on the SOC server.

### 2.2 Software layers (v1.4)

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
   |         v         v               |          |         |
   |       parse     rules             |          |         |
   |         |         |               |          |         |
   +---------+---------+-------+-------+----------+---------+
                               |
                               v
                          homesoc.db
                               |
                               v
                        homesoc.common
```

Stages pass data to each other through the database and never call each other, with one exception: the rule engine runs ingest first, so that analysis always sees everything collected. A rule's title and technique are copied onto its alerts, so reports never need the rule files.

`notify` is the only part that sends anything out of the network.

SQL appears only in `homesoc.db`, `ingest.py`, `retention.py` and `collect/linux.py`.

### 2.3 Datastore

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
|   +-- cases.py                 # working on an incident (v1.7)
|   +-- retention.py             # deletes old events and log files (v1.3)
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
+-- scripts/
|   +-- check.sh                 # every check CI runs
|   +-- run_soc.sh               # wrapper around `homesoc run`
+-- .github/workflows/ci.yml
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
- `collect/runner.py` goes through every source. A collector returns no files if nothing was new, and raises an error if it could not find out. The result goes into `collector_health`.
- `collect/linux.py` keeps what was added to `auth.log` since the position in `log_positions`. A rotated log is recognised by a hash of its first bytes and read to its end. A log without a new line for a day counts as failing.
- `collect/windows.py` pulls Security events from the Windows endpoint over WinRM (`pypsrp`), SOC-initiated (ADR 0002). A watermark in `collector_state`, one row per host, makes each pull incremental; a Security log clear or replacement is detected by comparing the log's current head record against the stored watermark and recovered from automatically. Events are joined with an XML-illegal delimiter (`0x1E`) and reconstructed from the raw response rather than trusting newlines in transit — PowerShell's own output formatter word-wraps long strings before either transport library involved ever sees them, confirmed live against the real endpoint (ADR 0003). Errors are returned as text too, because `pypsrp` only sees those that end the script (D17).

### Ingest
- `ingest.py` finds collected files not yet in `collected_files`, parses them, and stores the events. Files are matched by this pipeline's exact naming.
- Reading the same lines twice is harmless: an event already stored is ignored, because its hash is its identity (D1).
- An incomplete last line is left for the next collection, and events older than the retention horizon are not loaded.

### Parsing
- `parse/event.py` defines the normalized `Event` schema (ECS-style grouping) every parser produces, the database stores, and every detector consumes.
- `parse/linux.py` turns `auth.log` text into Events: SSH logins and sudo authentication failures. Sudo command execution stays a count, not an Event.
- **Log content is untrusted.** The account name in a line comes from whoever is connecting. Lines are split by structure and messages matched whole, so an account name cannot pass as a different message, address or time (D15).
- `parse/windows.py` reads named `EventData` fields from Windows Event XML. `TargetUserName` means the same thing on a 4624 and a 4625, so there is no per-event-ID branch in the account-extraction path — the v1.0/v1.1 anchoring bug's entire class doesn't exist here.

### Detection
```text
 rules/definitions/*.yml        your rules (rules.directory)
            |                              |
            +--------------+---------------+
                           |
                           v
              Loader <---- rules.overrides (config.yaml)
              validates every rule, or stops
                           |
                           v
 stored events ----> Rule engine ----> alerts
                       threshold
                       sequence
```

- **The loader** (`rules/loader.py`) applies overrides and validates. If any rule is invalid, nothing runs.
- **The engine** (`detect/engine.py`) evaluates each rule over the stored events. Evaluation is a pure function of a rule and a list of events, so rules can be tested without a database.
- A **threshold** rule counts events, or different values of one field, within a burst: activity with no pause longer than the rule's gap (ADR 0005). It can also require the burst to last a minimum time.
- A **sequence** rule finds enough events of one kind followed by another within a time limit. The window is found by binary search, so only events inside it are compared (D11). Results for one entity that overlap in time become one alert.
- What a rule can say is limited on purpose (ADR 0001, ADR 0006).

### Alerting
- The engine records the alerts from every rule. An alert overlapping a stored one with the same rule and entity updates it; otherwise it is new (D3).
- Updates only widen an alert, so deleting old events never changes what was reported.
- `homesoc alerts` and `report/summary.py` present them.

### Enrichment
```text
 config.yaml                    stored events           earlier alerts
 machines, accounts,            was this source         was this source
 blocklist                      new or usual?           behind one?
       |                              |                       |
       +------------------------------+-----------------------+
                                      |
                                      v
                 severity  --->  risk score, with reasons
```

- `enrich/scoring.py` runs after the rules, over every stored alert. The score is a sum of points for known facts, and the list of facts is stored with it (ADR 0007).
- Whether a source was new or usual is stored when the alert is raised, because retention deletes the events that show it. The rest is recalculated each run.
- The score sets the order in `homesoc alerts --by-risk` and on the dashboard. It hides nothing.
- `enrich/attack.py` lists the techniques the enabled rules cover, and exports them for the ATT&CK Navigator.
- Nothing is looked up online.

### Incidents
```text
                          +---------------- reopened ---------------+
                          |        by a person, or because          |
                          v          the attack went on             |
 new alerts  --->        open  --->  investigating  --->  closed ---+
 grouped by source,       |                                 ^
 unless muted             +---------------------------------+
                                        confirmed, test or false positive
```

- `report/incidents.py` groups alerts from the same source that are no more than an hour apart. An alert without a source uses the address most of its events came from, or else its host. An alert belongs to one incident, enforced by its key (D4, D14).
- An incident holds its status and history. Everything else is read from its alerts, led by the one with the highest risk.
- `cases.py` makes the changes and refuses impossible ones. Each is recorded in `incident_history`, which triggers protect from being changed or deleted.
- A closed incident remembers the latest activity it covered, and reopens if there is more (ADR 0008).
- `db/mutes.py` decides whether an alert is muted, from the times in the logs. This is worked out when needed, not stored, so an alert that outgrows its mute is shown.

### Automated Response
- `respond/actions.py` records the actions each rule names in `response`, once per incident.
- `block_ip` is recorded only for an address the rule itself found, never a likely one. An incident with no such address is reported.
- Everything is **simulated**: no firewall, `hosts.deny`, or other system change. A CHECK constraint refuses any other status.

### Dashboard
- `report/dashboard.py` writes a self-contained `dashboard.html` with no external dependencies.
- Regenerated on every run from the same queries the summary uses, so their totals agree.

### Retention
- `retention.py` deletes events and collected files past their configured age, once a day or through `homesoc db prune`.
- The cutoff is stored, and ingest honours it, so a log that still contains old lines cannot bring them back.

### Notifications and health
```text
 incidents: new, reopened,                   collector_health:
 or more severe, and risk                    a source or detection failing
 at least notify.min_risk                    for 30 minutes, or working again
            |                                          |
            +--------------------+---------------------+
                                 |
                                 v
                        one message per run
                                 |
                                 v
                     Discord ---> recorded as sent
                                  only if delivered
```

- `db/notifications.py` and `db/health.py` decide what is pending; `notify/discord.py` words and sends it (ADR 0009).
- Text from logs is shown as code and mentions are off. The webhook address is a secret: it is never logged, only Discord's hosts are accepted, and redirects are not followed.
- Health is also shown by `homesoc health` and on the dashboard.

### The web dashboard
```text
 browser  --(localhost, forwarded by VS Code)-->  homesoc web
                                                     Flask, read-only
                                                     mode=ro connection
                                                        |
                                              reads the same homesoc.db
```

- `web/` renders the data and never writes it. The database is opened `mode=ro`, so no row can change; the systemd unit keeps the filesystem read-only to the service except the database directory, which SQLite needs writable for a WAL reader's `-wal`/`-shm` files (ADR 0011).
- `report/metrics.py` holds the metrics as pure queries. The web layer is a reader of the same logic the CLI uses; the incident state machine stays only in `cases.py`.
- Every value is escaped in the template, filter values are bound, and the sort column is whitelisted, because alerts carry attacker-chosen text.

### Orchestration
```text
 homesoc.timer  ---every 5 minutes--->  homesoc.service  --->  homesoc run
                                        one run, as an
                                        ordinary user
```

- `schedule.py` makes the units from the configuration. Only the project's folders are writable for the service (ADR 0010).
- A lock in `common/lock.py` keeps two runs from overlapping.
- A stage that breaks does not stop the later ones, so the last one can still send a message.
- An unreachable source no longer fails the run: it is reported through health, so the service does not go red whenever an endpoint is off.

### Validation (v2.0)
```text
 tests/scenarios/<name>/          replay: ephemeral DB
   *.log  +  expected.yaml   -->  ingest -> detect -> check  -->  pass / fail (CI)
                                         |
                                         v
                              coverage.md: technique -> rules -> scenario
```

- `replay.py` ingests a scenario's corpus into a throwaway database and checks the alerts and incidents against its `expected.yaml`. Each scenario is a CI regression test; a true-negative scenario proves benign traffic stays quiet.
- `report/coverage.py` joins the ATT&CK coverage with the scenario outcomes into `docs/coverage.md`, generated so it cannot drift.
- `scripts/demo.py` builds a populated database from a synthetic corpus, for `make demo` and the Docker `demo` service.
- `homesoc run` executes the stages in sequence. `scripts/run_soc.sh` is a wrapper that passes its arguments through.

## 6. Current Detection Coverage

### Rules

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

### Incident Reporting
- Structured, analyst-readable case records generated from alerts
- One incident for each attack, with a status, a verdict and a history

### Automated Response
- Simulated actions, as each rule calls for
- Each action once per incident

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
| Stage 3 — SQLite datastore (v1.3) | Complete |
| Stage 4 — YAML rule engine (v1.4) | Complete |
| Stage 5 — test suite and CI (v1.5) | Complete |
| Stage 6 — enrichment and risk scoring (v1.6) | Complete |
| Stage 7 — incident lifecycle (v1.7) | Complete |
| Stage 8 — continuous ingestion and notifications (v1.8) | Complete |
| Stage 9 — interactive dashboard and metrics (v1.9) | Complete |
| **Stage 10 — detection validation harness and v2.0 release (v2.0)** | **Complete** |
| Stage 9 — interactive dashboard and metrics | Planned |

## 8. Attack Scenario Testing Summary

The pipeline was validated end to end with deliberate attacks from Kali against both lab targets rather than relying on incidental traffic:

- **Linux (SSH):** Hydra brute-force against Ubuntu, ending in a real successful login. Confirmed detection, correlation, incident generation, simulated response, and dashboard reflection.
- **Windows (SMB):** Metasploit `smb_login` brute-force against the Windows target, after SSH (not installed) and RDP (blocked by firewall until Remote Desktop was enabled) proved non-viable. This testing surfaced a real account-extraction bug — both the analyzer and the correlator were taking the first `Account Name:` match in a Windows event rather than anchoring to the correct section per event type. v1.1 anchored the fix to one shared function; v1.2 removed the anchoring problem's entire cause by reading `TargetUserName` as a named XML field instead of prose.
- **v1.2, against the real endpoint directly (not a scripted attack):** a bootstrap collection surfaced genuine output corruption from PowerShell's own formatter, and a real log directory surfaced a file-selection bug from leftover files the old collector had produced. Both are documented in `docs/decisions/0003-windows-output-reconstruction.md` and the README's verification section — neither was found by, or reproducible from, a fixture.

## 9. Known Structural Issues

None open.

Resolved in v1.1: D5 (syslog timestamp formats), D6 (hardcoded timezone), D7 (alert counting mismatch between summary and dashboard), D8 (duplicated severity logic), D9 (hardcoded absolute paths).

Resolved in v1.2: D1 (duplicate counting from overlapping collections, via line-level deduplication — verified against 7 overlapping copies of one real attack), D2 (correlation re-firing, resolved as a direct consequence of fixing D1 rather than needing its own change), D10 (Windows collector now incremental via a persisted watermark), D12 (account extraction reads named XML fields; the anchoring bug's entire class is structurally impossible now, not better-anchored), D13 (the Windows endpoint holds no credential for the SOC; collection is SOC-initiated per ADR 0002).

Resolved in v1.3: D3 (repeated alerts, via one stored alert per finding), D4 (repeated incidents, via one incident per alert), D11 (quadratic correlation, via a windowed search).

Resolved in v1.5: D15 (forged log entries through the account name, via structural parsing), D16 (repeated messages counted once, via one event per repeat).

Resolved in v1.7: D14 (one attack as several incidents, via grouping by source).

Resolved in v1.8: D17 (lost access to the Windows log looked like a quiet one, via errors returned by the script itself).

## 10. Test Samples

Each file in `tests/fixtures/` exists to prove something:

| Sample | Proves |
|---|---|
| `linux_normal.log` | An ordinary day raises no alerts |
| `linux_attacks.log` | Brute force, password spraying and slow brute force are each found |
| `linux_syslog.log` | The older timestamp format is read, and an impossible date is skipped |
| `linux_repeated.log` | Shortened messages are counted in full |
| `linux_hostile.log` | Account names that imitate log entries are not believed |
| `windows_attacks.log` | The target account is read, not the subject; remote desktop from outside is found |
| `windows_damaged.log` | Damaged records are skipped without losing the good ones around them |
| `expected.json` | The complete result for both attack samples |

The samples are handwritten, with invented accounts and addresses.
