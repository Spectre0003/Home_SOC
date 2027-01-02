# Changelog

All notable changes to this project are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [2.0.0] - 2027-01-02

Stage 10, and the end of the roadmap. Detection is now provable and the whole thing is
runnable by anyone.

### Added
- `homesoc replay`: replay a captured log corpus against the rules and check the result.
  Six scenarios ship in `tests/scenarios/`, one per technique plus a true-negative, each
  a CI regression test.
- `homesoc coverage --report`: a generated Markdown coverage report (`docs/coverage.md`),
  technique by technique, with the rules and the scenario that exercises each.
- Demo mode: `scripts/demo.py` and a bundled synthetic corpus build a populated dashboard
  with no lab. `make demo` and `docker compose up demo` are the one-command paths.
- A `Dockerfile` and `docker-compose.yml` (a `demo` service and a real-deployment `soc`
  profile), and a `Makefile` of common tasks.

### Changed
- An unreachable collection source no longer fails the pipeline run; it is reported
  through the health and notification path instead, so the service stops going red when
  the Windows endpoint is off.

### Fixed
- The demo dashboard uses its own port (8788) so it never clashes with a running service.

## [1.9.1] - 2027-01-02

A fix to the v1.9 dashboard service.

### Fixed
- The dashboard returned 500 under its systemd service. SQLite writes the `-wal`/`-shm`
  files next to the database even for a read-only WAL reader, but the hardened unit made
  the whole filesystem read-only. The unit now permits writes to the database directory
  only; `mode=ro` still keeps the data itself unwritable.
- The web app renders a "try again" page on a transient database error, and a short error
  page on any unexpected one, instead of a blank 500.

## [1.9.0] - 2027-01-02

Stage 9 of the v2.0 roadmap: a read-only web dashboard, so the data can be filtered and
measured, not just listed.

### Added
- `homesoc web`: a Flask app on `127.0.0.1` with an incident queue (filter and sort), an
  incident page, a metrics page (mean time to detect and resolve, alerts and incidents
  over time, rule efficacy, top accounts) and a source-IP view
- `homesoc schedule install` now also installs `homesoc-web.service`, a hardened,
  read-only unit for the dashboard
- `web.host` and `web.port` settings
- A vendored Chart.js, so the charts render offline
- ADR 0011 (read-only web dashboard)

### Changed
- The read-only database connection now opens SQLite in `mode=ro`, so a reader needs no
  write permission and the web service can run with the filesystem read-only to it
- Flask is now a dependency

### Security
- The dashboard cannot write (OS-enforced `mode=ro` plus a read-only service), escapes
  all log-derived text, binds to localhost, and builds every query from bound parameters

## [1.8.0] - 2027-01-01

Stage 8 of the v2.0 roadmap: it runs by itself, says when something happens, and
notices when it can no longer see.

### Added
- `homesoc schedule install`, `remove`, `status` and `show`, for a systemd timer
- `homesoc notify`: messages to Discord about incidents, with `--test` and `--dry-run`
- `homesoc health`, and messages when a source or detection fails and recovers
- Collection counts as failing if `auth.log` has no new line for a day
- Old events and log files are deleted once a day
- `homesoc config --check` warns if other users can read secrets in `config.yaml`
- ADR 0009 (Discord notifications) and ADR 0010 (running continuously)

### Changed
- Linux collection keeps only what is new, and reads on in a log that was rotated
- A failed collection makes `homesoc run` report a problem
- A stage that breaks no longer stops the ones after it
- Only one `homesoc run` at a time
- `.gitignore` covers every `config*.yaml` except the example, and lock files

### Fixed
- **D17** — losing access to the Windows Security log was reported as "no new events"
- Two collections in the same second could overwrite each other's file

### Removed
- Copies of the system journal, which nothing read, and `collect_journal`
- `python -m homesoc.common.config`, which printed every setting, secrets included

### Migration
- **Events older than 90 days and log files older than 14 days are now deleted
  automatically.** To keep them, set `retention.automatic: false` before the first run
- Migrations 0010 to 0012 add tables and change no existing data

## [1.7.0] - 2026-12-30

Stage 7 of the v2.0 roadmap: incidents are cases. Each attack is one incident, which
can be investigated, closed with a verdict, and reopened.

### Added
- `homesoc incident list`, `show`, `start`, `note`, `close` and `reopen`
- A history of every change to an incident, which the database protects
- `homesoc mute add`, `list` and `end`, for known activity
- `response` in rules: `block_ip` and `ticket`, both simulated
- `incidents.gap_minutes`
- ADR 0008 (incident lifecycle)

### Changed
- Alerts from the same attack share an incident
- An incident is titled after its most serious, most specific alert
- A closed incident reopens if the attack goes on
- Incidents closed as false positives no longer raise the risk of later alerts from
  their source

### Fixed
- **D14** — alerts from different rules about one attack opened separate incidents

### Removed
- The `response` section of `config.yaml`. Each rule has its own response

### Migration
- Migration 0007 clears the old incidents and simulated actions. The next run groups
  the existing alerts into new incidents, with new numbers
- HIGH findings now call for a simulated block, not only CRITICAL ones. Change this with
  `rules.overrides.<rule>.response`

## [1.6.0] - 2026-12-30

Stage 6 of the v2.0 roadmap: alerts come with context and a risk score, so the most
important ones can be looked at first.

### Added
- A risk score from 0 to 100 on every alert, with the reasons that add up to it
- `enrichment` settings: your machines and how important they are, privileged
  accounts, and a blocklist file
- Source history: whether an address is new, has been seen, has regular logins, or
  was behind an earlier attack
- `homesoc alerts --by-risk`
- `homesoc coverage`, and `--layer` to export a map for the ATT&CK Navigator
- The machine that was attacked is stored with each alert
- ADR 0007 (risk score)

### Changed
- The dashboard lists open incidents by highest risk, names your machines, and shows
  ATT&CK coverage

### Migration
- Migration 0006 adds the new fields. Existing alerts are scored on the first run

## [1.5.0] - 2026-12-30

Stage 5 of the v2.0 roadmap: every check runs on every push. Writing the tests also
uncovered a way to forge log entries.

### Security
- **D15** — text in the username of a login attempt was read as part of the log.
  Without a password, an attacker could record a successful login for any account
  and address, hide their own address, or invent a sudo failure

### Added
- GitHub Actions: linting, rule validation and tests on Python 3.9, 3.12 and 3.14,
  and a check of the installed package
- `scripts/check.sh`, which runs the same checks locally
- Log samples in `tests/fixtures/`, and a test of the whole pipeline against a stored
  result
- Tests for the parsers, Linux collection, the command line and configuration
- SSH logins by keyboard-interactive, and IPv6 source addresses

### Fixed
- **D16** — `message repeated 4 times` counted as one failure
- An unusual line-break character in a Windows account name hid the event
- Text in a sudo command could count as a sudo failure
- Fractions of a second in some Linux timestamps were not readable before Python 3.11

### Changed
- `python -m unittest` replaces the unused pytest and black dependencies

### Migration
- Nothing to do. Events already stored are not parsed again, so any that were read
  wrongly stay as they are

## [1.4.0] - 2026-12-30

Stage 4 of the v2.0 roadmap: detections are data. Each one is a YAML file, and one
engine runs them all.

### Added
- `homesoc/rules/` — the rule format, a loader that validates every rule, and the
  rules themselves
- `homesoc/detect/engine.py` — runs `threshold` and `sequence` rules
- Five detections: password spraying (Linux and Windows), slow brute force (Linux
  and Windows), and remote desktop logon from a public address
- `homesoc rules list`, showing how often each rule has fired, and
  `homesoc rules check`
- `rules.directory` for your own rules and `rules.overrides` for tuning
- `source.scope`, telling public addresses from private ones
- ADR 0006 (rule engine)

### Changed
- `homesoc analyze` runs every rule, including the correlation. `--platform any`
  runs only the rules that span platforms
- An invalid rule stops detection instead of being skipped
- Alerts store their rule's title and ATT&CK technique

### Removed
- `homesoc correlate`
- `detect/linux.py`, `detect/windows.py`, `detect/correlate.py`
- The `detection` and `correlation` sections of `config.yaml`

### Migration
- Migration 0005 fills in the title and technique of existing alerts
- Old detection settings that differ from the default are applied as overrides, with
  a message naming the new setting. The old sections can then be deleted
- The new rules also run over stored events, so they may raise alerts for past
  activity on the first run

## [1.3.0] - 2026-12-29

Stage 3 of the v2.0 roadmap: a SQLite datastore replaces the flat files that held
alerts, incidents, actions and state. Each finding is recorded once, however often
the pipeline runs.

### Added
- `homesoc/db/` — connection handling, a migration runner with checksums and
  automatic backups, and the queries for each table
- `homesoc/ingest.py` and `homesoc ingest` — loads each collected file once
- `homesoc/detect/rules.py` — an ID, severity and ATT&CK technique for every rule
- `homesoc/retention.py` and `homesoc db prune`, with `--dry-run`
- `homesoc alerts` — stored alerts, latest activity first
- `homesoc db migrate | status | stats | backup`
- Configuration: `paths.database`, `paths.backups`, `database.*`, `retention.*`,
  `detection.burst_gap_minutes`
- 78 unit tests
- ADR 0004 (SQLite) and ADR 0005 (alerts as bursts)

### Changed
- Thresholds apply to one burst of activity instead of to all retained history.
  Failures more than 60 minutes apart no longer add up
- Several logins by one account and source after the same failures are one alert
- Windows analysis covers every collection, not only the newest file. Failures
  split across two pulls were previously never added together
- An alert's severity comes from its rule, not from searching its message
- Incident and action IDs are sequential: `INC-00001`, `ACT-00001`
- The dashboard shows the finding and event count, and uses UTC

### Fixed
- **D3** — the analyzers repeated every alert on every run
- **D4** — each repeated alert opened a new incident
- **D11** — correlation compared every success with every failure
- **D14**, in part — reconnects after one attack each raised an alert
- A line `auth.log` was still writing when copied counted as a separate event
- Syslog lines without a year, written in December and read in January, were dated
  a year ahead
- `homesoc config` crashed on a setting removed in v1.2

### Removed
- `common/store.py`, `common/classification.py`, `detect/events.py`
- `alerts.log`, `incidents.log`, `actions.log` and the state files are no longer
  read or written

### Migration
- The database is created and migrated on the first run. Nothing needs converting
- The Windows position is read once from `windows_watermark.json`, so collection
  continues where v1.2 stopped
- Old alerts and incidents are not imported. Findings still present in collected
  logs are detected again, once each. The old files are left in place
- Add `*.db`, `*.db-wal`, `*.db-shm` and `backups/` to `.gitignore`

## [1.2.0] - 2026-09-20

Stage 2 of the v2.0 roadmap: a normalized event schema, real parsers for both
platforms, and a Windows collector that pulls over WinRM instead of waiting for
a script to be run by hand. Verified against real Linux and Windows data, not
only fixtures — twice, including a live diagnosis and fix of a genuine data
corruption bug (see ADR 0003).

### Added
- `homesoc/parse/event.py` — the normalized `Event` schema (ECS-style grouping:
  `event.*`, `user.*`, `source.*`), with a content-addressed `event_id` computed
  from raw line content alone, not filename or position
- `homesoc/parse/linux.py` — pure-function parser for `auth.log`, replacing the
  regex matching `homesoc.detect.linux` carried since Stage 1
- `homesoc/parse/windows.py` — parser reading named Windows Event XML fields
  (`TargetUserName`, `IpAddress`, `LogonType`, `Status`, `SubStatus`) instead of
  rendered message text
- `homesoc/collect/windows.py` — SOC-initiated WinRM pull over `pypsrp`, with a
  persisted watermark (`windows_watermark.json`) for incremental collection and
  automatic recovery if the Security log is cleared or replaced
- `homesoc.common.store.read_watermark` / `write_watermark` — small JSON-backed
  state, one file, keyed by host, so a second endpoint later needs no schema change
- `docs/decisions/0003-windows-output-reconstruction.md` — the pypsrp swap and
  the delimiter-based reconstruction that actually fixed the corruption, with the
  live evidence for each step

### Changed
- `homesoc/detect/linux.py`, `homesoc/detect/windows.py`, `homesoc/detect/correlate.py`
  rewired to consume `Event` lists from the parsers; no detector touches a raw
  log line directly any more
- Correlation fingerprint rebuilt from `event_id` pairs instead of a hand-formatted
  `ip|account|timestamp|count` string — see Migration note below
- `homesoc/detect/events.py`'s `AuthEvent`/`UNKNOWN` stopgap retired, as flagged
  when it was introduced in Stage 1; replaced everywhere by `Event`
- `find_linux_logs` / `find_latest_windows_log` now match this pipeline's exact
  filename shape (`auth_YYYY-MM-DD_HH-MM-SS.log`, `windows_YYYY-MM-DD_HH-MM-SS.log`)
  and select by file modification time, not filename string order
- Windows event transport: `pypsrp` instead of `pywinrm` (ADR 0003)
- `config.yaml` schema: `collection.windows.timezone` removed — Windows Event XML's
  own `TimeCreated` is always UTC, so there is nothing left to configure. Added
  `username`, `password` (env var preferred), `winrm_port`, `use_ssl`, `auth`,
  `timeout_seconds`. `transport` (pywinrm's conflated encryption+auth string) is
  gone; replaced by `auth` and `use_ssl` as separate settings
- `common/patterns.py`'s entire rendered-text Windows section removed
  (`windows_account`, `parse_windows_timestamp`, the anchoring regexes) — confirmed
  via full-codebase search to have zero remaining callers before deletion

### Fixed
- **D1** — collection re-copying the whole auth log on every run inflated every
  count proportionally to how many overlapping copies had accumulated. Fixed by
  `homesoc.detect.events.gather_linux_text`, which deduplicates identical lines
  across every currently-retained `auth_*.log` before anything counts a thing.
  Verified against 7 overlapping copies of one real attack: true count (8) reported,
  not the naive 56
- **D2** — correlation re-firing on an already-suppressed attack because the
  fingerprint embedded an inflated match count. This was a direct symptom of D1,
  not a separate bug; fixing D1 made the count stable and the existing suppression
  mechanism started working correctly on its own
- **D5** — traditional syslog timestamps (`Sep  7 04:11:02`, no year, no offset)
  parse correctly through the same code path RFC3339 uses
- **D10** — Windows collector pulled the latest N events regardless of what had
  already been collected, guaranteeing overlap on every run. Fixed by the
  persisted watermark; a backlog larger than `max_events` drains in order across
  successive runs via `-Oldest` rather than silently skipping a gap
- **D12** — the account-anchoring bug class (reading the first `Account Name:`
  line in rendered prose, which sits under a different heading depending on
  event type) is structurally impossible now, not better-anchored: `TargetUserName`
  means the same thing on every logon event, so there is no per-event-ID branch
  in the account-extraction path at all — verified by asserting zero such
  branches exist in `parse_event_xml`
- **D13** — the Windows endpoint no longer holds a credential for the SOC server;
  the SOC initiates every collection (ADR 0002)
- Windows output corruption: PowerShell's own output formatter was word-wrapping
  large strings before either transport library ever saw them, corrupting roughly
  80% of a 500-event bootstrap pull. Fixed by joining events with an XML-illegal
  delimiter and reconstructing on the Python side rather than trusting newlines in
  transit (ADR 0003) — the `pypsrp` swap alone did not fix this, confirmed live
- `find_latest_windows_log` could silently select a stale file left by the old
  v1.0 push-based collector (`windows_security_*.log`) over the genuinely newest
  collection, because that filename sorts *after* the current naming convention
  lexicographically. Found from real leftover files in a real log directory, not
  a fixture

### Known issues
Carried forward deliberately; see `architecture.md` section 9 and `ROADMAP.md`.

- **D3, D4** (repeated alerts becoming duplicate incidents) — still Stage 3
- **D11** (correlation complexity) — still Stage 3
- **D14** (new) — the correlator evaluates every qualifying successful login
  independently; several successes from one real session (e.g. a few quick SSH
  reconnects) each raise their own, textually near-identical alert instead of
  being recognised as one entity. Observed live: three alerts for one evening's
  logins from one address. Alert-to-incident grouping is Stage 7's job

### Migration note
The correlation fingerprint scheme changed (see Changed, above). Any correlation
still present in a deployment's retained logs will re-alert **once** on the first
`homesoc correlate` run after upgrading, then suppress correctly on every run after
that. This is a one-time, bounded cost of the old state having been built on data
D1/D2 were inflating in the first place — confirmed live: a deployment with 14
entries in `correlation_state.txt` saw exactly one re-alert batch, then returned to
normal.

## [1.1.0] - 2026-09-08

Stage 1 of the v2.0 roadmap: the pipeline becomes an installable package
with external configuration. Detection behaviour is unchanged and was
verified equivalent to v1.0.

### Added
- Installable `homesoc` package with `pyproject.toml` and a `homesoc` console command
- External `config.yaml` with deep-merged defaults, path token expansion, and load-time validation
- `homesoc config --check` to verify configured paths exist and are usable
- Shared `common/` modules: configuration, alert classification, log patterns, logging, and file I/O
- Rotating run log at `logs/homesoc.log`, recording DEBUG regardless of console verbosity
- `--verbose` / `--quiet`, usable before or after the subcommand
- `--platform` filter on `homesoc analyze`
- `ROADMAP.md`, `CHANGELOG.md`, and `docs/decisions/` architecture decision records
- `.gitattributes` normalising line endings across the Windows/Linux split

### Changed
- Nine standalone scripts replaced by package modules; `run_soc.sh` is now a wrapper around `homesoc run`
- Detection thresholds, correlation window, response severity gate, and endpoint timezone moved from source literals to configuration
- Matched log lines moved from stdout to DEBUG, so findings are visible at default verbosity
- Windows event timestamps tried against several locale formats instead of one
- `windows_source_ip` returns `None` rather than the string `"unknown"` when absent

### Fixed
- Alert summary counted every non-empty line in `alerts.log` as an alert while the dashboard filtered on `[ALERT]`, so the two disagreed on the same file (D7)
- Severity classification existed in three files with differing fallthrough branches (D8)
- Linux timestamps in traditional syslog format were silently unparseable, emptying correlation on any host not using RFC3339 (D5)
- IPv4 pattern matched invalid addresses such as `999.999.999.999`
- Endpoint timezone was hardcoded to `+05:30` (D6)
- Absolute paths to `/home/socadmin` were hardcoded throughout (D9)
- A failed `cp` or `journalctl` during collection reported success over an empty file
- A CRITICAL incident with no source IP was silently counted as non-qualifying for response

### Known issues
Carried forward deliberately; see `architecture.md` section 9 and `ROADMAP.md`.
D1, D2 (duplicate ingest and correlation re-firing), D3, D4 (repeated alerts
becoming duplicate incidents), D10, D12, D13 (Windows collection), D11
(correlation complexity).

## [1.0.0] - 2026-09-04

Initial complete pipeline: collection, analysis, detection, correlation,
alerting, incident reporting, simulated response, dashboard, and end-to-end
attack scenario testing against Linux and Windows targets.
