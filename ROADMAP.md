# Home SOC — Enhancement Roadmap (v1.0 → v2.0)

Ten stages, each a step change over the previous one, ordered by dependency rather than
by visibility. Every stage ends with a version bump, a `README.md` update, an
`architecture.md` update, and a `CHANGELOG.md` entry.

| Stage | Version | Theme | Status |
|---|---|---|---|
| 1 | v1.1 | Package, config, shared library | Complete |
| 2 | v1.2 | Event schema, parser layer, Windows collection redesign | Complete |
| 3 | v1.3 | SQLite datastore | Complete |
| 4 | v1.4 | Detections as data (YAML rule engine) | Complete |
| 5 | v1.5 | Test suite + CI | Complete |
| 6 | v1.6 | Enrichment, ATT&CK mapping, risk scoring | Complete |
| 7 | v1.7 | Incident lifecycle + analyst CLI | Complete |
| 8 | v1.8 | Continuous ingestion + notifications | Complete |
| 9 | v1.9 | Interactive web dashboard + metrics | Complete |
| 10 | v2.0 | Detection validation harness + packaged release | Complete |

---

## Carried-forward defects

These are real bugs in v1.0, not style issues. Each is assigned to the stage that
structurally eliminates it, so none of them get lost in the refactor.

| # | Defect | Status |
|---|---|---|
| D1 | `collect_linux_logs.sh` re-copies all of `auth.log` each run; `correlate_events.py` globs every `auth_*.log`, so each event is counted once per run | **Fixed — Stage 2**, via line-level deduplication across every retained copy before anything counts a thing |
| D2 | Correlation fingerprint includes the match count, so an inflated count re-fires an already-seen correlation | **Fixed — Stage 2**, as a direct consequence of fixing D1 rather than a separate change |
| D3 | `analyze_linux_logs.py` / `analyze_windows_logs.py` have no alert state file; they re-append identical alerts every run | **Fixed — Stage 3**, via one stored alert per finding |
| D4 | `generate_incidents.py` fingerprints the full alert line *including its timestamp*, so re-appended alerts become new incidents indefinitely | **Fixed — Stage 3**, via one incident per alert, enforced by the database |
| D5 | Linux timestamp regex hardcodes RFC3339 `+00:00`; traditional syslog (`Mar  3 10:22:01`) silently parses to zero events | **Fixed — Stage 1**, carried through the Stage 2 parser rewrite |
| D6 | `WINDOWS_TIMEZONE` is hardcoded to `+05:30` in `correlate_events.py` | **Fixed — Stage 1**; moot as of Stage 2 — Windows Event XML's own `TimeCreated` is always UTC |
| D7 | `alert_summary.py` treats every non-empty line as an alert; it does not filter on `[ALERT]` the way the dashboard does | **Fixed — Stage 1** |
| D8 | `get_severity()` is reimplemented in three files with three slightly different fallthroughs | **Fixed — Stage 1** |
| D9 | `LOG_DIR`, `OUTPUT_FILE`, and the SOC server IP in `collect_windows_logs.ps1` are hardcoded absolute paths tied to one host | **Fixed — Stage 1**; moot as of Stage 2 — that script is retired |
| D10 | Windows collector always pulls the latest 500 events regardless of what was already collected, guaranteeing overlap | **Fixed — Stage 2**, via a persisted watermark |
| D11 | Correlation is O(failures × successes) with no windowed index; fine at lab scale, breaks past ~10⁵ events | **Fixed — Stage 3**, via a binary search for each window |
| D12 | Windows parsing regexes the *rendered English message text*. It breaks on any non-English system locale, and it depends on `Message :` block boundaries that the event's own content can imitate | **Fixed — Stage 2**, by reading named XML fields; the anchoring bug's entire class no longer exists, not just better-anchored |
| D13 | The Windows endpoint holds an SSH key with shell-capable access to the SOC server, so compromising the monitored host gets you the monitoring host | **Fixed — Stage 2** — collection is SOC-initiated over WinRM; the endpoint holds no credential for the SOC |
| D14 | *(found live during Stage 2 verification, not anticipated)* The correlator evaluates every qualifying successful login independently; several successes from one real session (e.g. quick SSH reconnects) each raise their own near-identical alert instead of being recognised as one entity | **Fixed — Stage 7**, by grouping alerts into one incident per attack. Stage 3 had already made logins after the same failures one alert |
| D15 | *(found while writing the Stage 5 tests)* The Linux parser matched phrases anywhere in a line, including in the username an attacker chose, so log entries could be forged | **Fixed — Stage 5**, by parsing lines structurally |
| D16 | *(found while testing the spray rule)* rsyslog's `message repeated N times` counted as one event | **Fixed — Stage 5**, with one event per repeat |
| D17 | *(found while adding health checks)* The Windows scripts silenced errors, and the transport reports only fatal ones, so losing access to the Security log looked like having no new events | **Fixed — Stage 8**, by returning errors as text |

---

## Stage 1 — Package, configuration, shared library

**Goal:** stop being a folder of scripts and become an installable project.

**Why first:** every later stage touches all nine scripts. Doing them in the current
copy-paste layout multiplies the work by nine.

**Changes**
- Restructure to `homesoc/` as a Python package: `homesoc/collect/`, `homesoc/parse/`,
  `homesoc/detect/`, `homesoc/report/`, `homesoc/common/`.
- `config.yaml` (+ `config.example.yaml` committed, real config gitignored) holding
  log paths, output paths, time window, thresholds, timezone, Windows collector target.
  Resolve `~` at runtime; no absolute paths in source. Fixes D6, D9.
- `homesoc/common/severity.py` — one severity table, one `get_severity()`. Fixes D8.
- `homesoc/common/patterns.py` — the IP regex, the Windows `Account Name:` anchored
  extractor (currently duplicated in `analyze_windows_logs.py` and `correlate_events.py`),
  the sudo/SSH matchers.
- Replace `print()` with the `logging` module: `--verbose`, `--quiet`, and a run log file.
- Single entrypoint `homesoc` (argparse or Typer) with subcommands `collect`, `analyze`,
  `correlate`, `report`, `run`. `run_soc.sh` becomes a thin wrapper for `homesoc run`.
- `pyproject.toml`, pinned `requirements.txt`, `make setup`.

**Done when:** the project runs from any user account on any path with only
`config.yaml` changed, and no string literal `/home/socadmin` remains in the codebase.

**Docs:** README gets Installation and Configuration sections; architecture.md gets a
module-layout diagram replacing the flat `scripts/` tree.

---

## Stage 2 — Event schema, parser layer, and Windows collection redesign

**Goal:** separate *parsing* from *detecting*. Introduce one canonical event record that
every downstream stage consumes, and stop collecting Windows events as rendered text.

**Why now:** this is the change that removes regex-parsing-your-own-output from the
pipeline and makes every rule platform-agnostic. The Windows collection rework belongs
here rather than in Stage 8 because changing *what* the collector emits and changing
*how* it is parsed are the same piece of work.

**Changes**
- Define a normalized event, loosely following Elastic Common Schema so the vocabulary
  is transferable:
  ```
  {
    "event_id":     "sha256 of raw content only — not the source filename or offset",
    "timestamp":    "2026-09-07T04:11:02+00:00",   # always UTC
    "host":         "ubuntu-soc",
    "platform":     "linux|windows",
    "event.category": "authentication",
    "event.action":   "ssh_login|sudo_auth|windows_logon",
    "event.outcome":  "success|failure",
    "user.name":    "socadmin",
    "source.ip":    "192.168.8.140",
    "logon_type":   3,
    "raw":          "<original line or event block>"
  }
  ```
- Parsers become pure functions with no I/O and no detection logic:
  `parse_auth_log(text) -> list[Event]`, `parse_windows_security(text) -> list[Event]`.
  Multi-format timestamp support — RFC3339, traditional syslog with year inference, and
  Windows locale formats. Fixes D5.
- Content-addressed `event_id` — a hash of the raw line text alone, not the source
  filename or a line offset — deduplicates events across overlapping collections, so
  re-copying `auth.log` is harmless. Hashing the filename in as originally sketched here
  would not have worked: two overlapping `auth_*.log` copies have different names, so the
  same physical line would still hash differently in each and D1 would survive untouched.
  Content-only hashing is what actually makes the same line collapse to one ID regardless
  of which copy it was read from. Fixes D1.
- Correlation fingerprint changes to `(source_ip, account, first_failure_event_id,
  success_event_id)` — stable regardless of how many failures got counted. Fixes D2.
**Windows collection redesign**

- **Structured capture, not rendered text.** Collect `$event.ToXml()` (or
  `Select-Object *  | ConvertTo-Json -Depth 6`) instead of `$event.Message`. Read
  `EventData` entries by their `Name` attribute — `TargetUserName`, `TargetDomainName`,
  `IpAddress`, `IpPort`, `LogonType`, `SubjectUserName`, `Status`, `SubStatus`,
  `WorkstationName`. This deletes the entire `Account Name:` anchoring problem you fixed
  in v1.0: there is no ambiguity about which account a field refers to when the field is
  literally named `TargetUserName`. It is also locale-independent and cannot be confused
  by content inside a username. Fixes D12.
- Parse `LogonType` (3 network vs 10 RemoteInteractive vs 2 interactive) and
  `Status`/`SubStatus` (0xC000006A wrong password vs 0xC0000064 no such user vs
  0xC0000234 account locked out). Password-spray against valid accounts and username
  enumeration look identical without those codes.
- **Invert the transport to a pull.** The SOC server initiates collection; the Windows
  endpoint holds no credential for the SOC and stores no state. Two viable transports:
  - *WinRM* (`pywinrm` from the Ubuntu box) — agentless, no script needs to live on the
    endpoint at all, the SOC invokes `Get-WinEvent` remotely. Use a dedicated account in
    **Event Log Readers** + **Remote Management Users**, not an administrator.
  - *OpenSSH Server on Windows* + key-based pull — stays in the SSH toolchain you already
    know, but requires installing the OpenSSH Server feature (the same one that was
    missing during your Phase 14 testing) and keeping a collector script on the endpoint.
  Either way, the credential moves to the SOC side. Fixes D13.
- **Watermarking moves to the SOC.** Persist the highest collected `RecordId` per host
  and filter with `-FilterXPath "*[System[EventRecordID > N]]"`. The endpoint becomes
  stateless, and each collection returns only new events. Fixes D10. A flat state file is
  fine here; it migrates into the `collector_state` table in Stage 3.

**Trade-off to record as an ADR:** pull is not unconditionally safer. It gives the SOC
server an authenticated path *into* the monitored endpoint, so a compromised SOC now
reaches the host it monitors — the exact reason many production deployments prefer push.
The middle option, if you want to keep the push direction, is a forced command in the
endpoint's `authorized_keys`
(`command="internal-sftp",restricted,no-pty,no-agent-forwarding`) against a dedicated
unprivileged SOC account with a chrooted, append-only drop directory: the endpoint can
then deliver a file and nothing else. Pull still wins here on the architectural argument
rather than the security one — stateless endpoint, watermark in one place, no per-host
scheduling — which is why it is the recommended path. Write the reasoning down either way.

**Done when:** a parser runs standalone against a fixture file and emits newline-delimited
JSON events; detection logic no longer touches raw log text; the Windows endpoint holds
no key to the SOC server; and two consecutive collections five minutes apart return zero
overlapping events.

**Docs:** README gains an Event Schema section with a field table and a rewritten Windows
collection section covering the pull setup and the required account privileges;
architecture.md splits the pipeline into Collect → Parse/Normalize → Detect and reverses
the arrow between the Windows endpoint and the SOC server.

---

## Stage 3 — SQLite datastore

**Goal:** replace six flat files (`alerts.log`, `incidents.log`, `actions.log`, three
`*_state.txt`) with one queryable database.

**Changes**
- `homesoc.db` with tables `events`, `alerts`, `incidents`, `actions`, `rules`,
  `suppressions`. `UNIQUE` constraint on `events.event_id` makes ingest idempotent.
- Alert dedup by `(rule_id, entity_key, window_start)` instead of full-line hashing —
  kills D3 and D4 together.
- Incidents gain a real primary key and mutable columns (`status`, `assignee`,
  `first_seen`, `last_seen`, `updated_at`), which is what makes Stage 7 possible.
- Indexes on `events(timestamp)`, `events(source_ip)`, `events(user_name)`. Correlation
  becomes a windowed SQL query instead of a nested Python loop. Fixes D11.
- Raw log files stay on disk as the immutable archive; the DB is the working set.
- `homesoc db migrate` with numbered migration files, `homesoc db stats`, and a
  retention command that prunes events older than N days while keeping incidents.
- `alert_summary.py` becomes a query, not a text scraper. Fixes D7.

**Done when:** `run_soc.sh` executed ten times in a row produces identical incident and
action counts to running it once against the same log data.

**Docs:** README documents the schema and retention policy; architecture.md replaces
the log-file boxes with a datastore layer and shows what remains file-based.

**As built:**
- There is no `rules` or `suppressions` table yet; rule IDs live in `detect/rules.py`
  until Stage 4 and suppression belongs to Stage 7. `assignee` waits for Stage 7 too.
- Correlation is a binary search in Python, not SQL. It keeps the exact rule for
  unknown accounts and addresses, and is fast enough.
- Collected log files are deleted after 14 days by `homesoc db prune`, not kept
  forever. See ADR 0004.
- Added along the way: burst-based alerts (ADR 0005), which leave slow attacks to a
  dedicated rule in Stage 4.

---

## Stage 4 — Detections as data: a YAML rule engine

**Goal:** adding a detection becomes adding a file, not editing Python.

**Changes**
- `rules/*.yml`, one rule per file:
  ```yaml
  id: LIN-BRUTEFORCE-001
  title: SSH brute force from single source
  description: Five or more failed SSH authentications from one IP within 5 minutes.
  platform: linux
  severity: high
  attack:
    tactic: TA0006
    technique: T1110.001
  match:
    event.category: authentication
    event.action: ssh_login
    event.outcome: failure
  group_by: [source.ip]
  threshold: 5
  window: 5m
  references: []
  false_positives:
    - Password rotation on a shared automation account
  ```
- Rule types: `threshold`, `sequence` (failure-run then success — this is your existing
  correlation rule expressed as data), `absence`, `allowlist_violation`.
- JSON Schema validation of every rule at load; `homesoc rules validate` and
  `homesoc rules list` showing coverage by platform and technique.
- Rule state (enabled/disabled, last fired, fire count) lives in the `rules` table so
  you can retire a noisy rule without deleting it.

**Decision (settled): native rule schema, no Sigma dependency.** The separate
detection-as-code project stays standalone and owns Sigma; HomeSOC keeps its own small
schema so neither repo needs the other to be useful. Practical consequences:

- The condition grammar stays deliberately minimal — field equality, `in`, and negation.
  Resist growing it toward Sigma's expressiveness; if a rule needs more than that, it is
  a sequence rule or it belongs in code.
- **ATT&CK technique IDs are the shared vocabulary between the two projects.** Both map
  detections to the same technique namespace, so you can talk about coverage across both
  in a resume or interview without either importing the other. That is relatedness
  without coupling.
- Optionally add a free-text `references:` entry pointing at an equivalent public Sigma
  rule where one exists. It is documentation, not a dependency — nothing loads it.
- Write the loader against your schema directly. Do not build a Sigma-shaped abstraction
  "in case" you switch later; that abstraction is the coupling, just deferred.

**Done when:** all six existing v1.0 detections are expressed as YAML, no detection
threshold appears as a Python literal, and a new rule requires zero code changes.

**Docs:** README gains a "Writing a detection rule" section with the schema and a worked
example; architecture.md shows the rule loader and evaluator as distinct components.

**As built:**
- The example above became `linux-brute-force-source.yml`. Rules use a `gap` between
  events (ADR 0005) instead of a fixed `window`, and `technique` without the tactic.
- Only `threshold` and `sequence` exist. `absence` and `allowlist_violation` wait for
  a detection that needs them.
- Validation is in Python instead of JSON Schema (ADR 0006). The command is
  `homesoc rules check`.
- There is no `rules` table. Rules are turned off in `config.yaml`, and how often one
  has fired is counted from its alerts.
- Five detections were added, including the slow brute force left open by Stage 3.

---

## Stage 5 — Test suite and CI

**Goal:** make the repo credible to anyone reading it as an engineering artifact.

**Why here:** stages 1–4 gave you pure functions and data-driven rules. Both are trivial
to test; the v1.0 layout was not.

**Changes**
- `tests/fixtures/` — sanitized real log samples: a clean `auth.log`, a Hydra brute-force
  run, a Windows 4625 burst from the SMB test, a 4624 with logon type 3, malformed and
  truncated lines, an empty file.
- `pytest` covering: parser correctness per format, timestamp/timezone conversion, the
  anchored Windows account extraction (the bug you already found — lock it in with a
  regression test), each rule firing and *not* firing at threshold boundaries, dedup
  idempotency, DB migrations.
- Golden-file end-to-end test: fixture corpus in, expected incidents JSON out.
- GitHub Actions: `ruff` lint, `black --check`, `pytest` with coverage, rule schema
  validation, on push and PR. Badge in the README.
- `pre-commit` hooks mirroring CI.

**Done when:** CI is green on a fresh clone with no lab environment present, and
coverage on `homesoc/parse/` and `homesoc/detect/` is above 80%.

**Docs:** README gains Testing and Contributing sections plus the CI badge;
architecture.md gains a short section on the fixture corpus and what each fixture proves.

**As built:**
- Tests use the standard library's `unittest`, so running them needs nothing extra.
- There is no `black` check. Ruff covers likely mistakes and import order.
- One script, `scripts/check.sh`, replaces pre-commit hooks and is what CI runs. It can
  be linked as a git hook.
- The log samples are handwritten, not sanitized real logs.

---

## Stage 6 — Enrichment, ATT&CK mapping, and risk scoring

**Goal:** move from "an alert fired" to "here is what it means and how much it matters."

**Changes**
- Enrichment pipeline between detection and incident creation:
  - **Asset context** — `assets.yml` inventory (hostname, role, criticality, owner,
    expected accounts). An alert on the SOC server itself scores higher than one on a
    disposable test VM.
  - **Identity context** — service vs human accounts, privileged account list, accounts
    that should never authenticate from outside the lab subnet.
  - **Network context** — RFC1918 vs external, known-good source ranges, first-seen
    tracking per (account, source IP) pair.
  - **GeoIP / ASN** — optional, offline MaxMind GeoLite2 DB, degrades cleanly when absent.
  - **Threat intel** — local IOC file (`intel/blocklist.txt`) with source and date fields,
    checked against source IPs.
- ATT&CK mapping surfaced from the rule metadata onto every alert and incident, with a
  `homesoc coverage` command exporting a Navigator-compatible layer JSON.
- Risk score (0–100) computed from base severity × asset criticality × identity privilege
  × novelty (first-seen) × intel hit, replacing the flat four-level severity for
  prioritization while keeping severity as a label.

**Done when:** two incidents from the same rule can be ranked differently, and the
reasoning is present in the incident record as an itemized score breakdown.

**Docs:** README gains Enrichment and ATT&CK Coverage sections with the coverage table;
architecture.md inserts the enrichment layer and its data sources into the pipeline.

**As built:**
- The score is a sum with reasons, not a product (ADR 0007).
- Machines are described in `config.yaml` instead of a separate `assets.yml`.
- GeoIP is left out: almost every address in the lab is private.
- Not built: service accounts, expected accounts per machine, and dates on blocklist
  entries, which can go in the reason.
- A source behind an earlier serious alert counts as a repeat attacker. Stage 7 should
  exempt incidents closed as false positives.

---

## Stage 7 — Incident lifecycle and analyst workflow

**Goal:** close the largest gap you named yourself — every incident is born `open` and
nothing ever changes it.

**Changes**
- State machine: `new → triaging → confirmed → contained → closed`, plus
  `closed_false_positive` and `suppressed`. Illegal transitions rejected.
- Alert-to-incident grouping: multiple alerts sharing an entity (same source IP + account
  within a window) merge into one incident with an alert timeline, instead of producing
  N parallel incidents. This is the difference between a case-management system and an
  alert firehose.
- `homesoc incident list --status open --min-risk 60`, `incident show INC-XXXX` with a
  rendered event timeline, `incident close INC-XXXX --reason "lab test" --note "..."`,
  `incident assign`.
- Analyst notes and a full audit trail — every state change recorded with timestamp,
  actor, and reason. Never destructive.
- Suppression rules: allowlist an (account, source IP, rule) tuple with an expiry date
  and mandatory justification. Expired suppressions auto-reactivate the detection.
- Response actions extended beyond CRITICAL: the severity gate becomes a per-rule
  `response:` block in the rule YAML, so `block_ip`, `notify`, and `ticket` can be chosen
  per detection. Actions stay simulated and log-only; the enforcement boundary stays a
  documented, deliberate choice.

**Done when:** you can take a synthetic incident from `new` to `closed_false_positive`
entirely through the CLI, and the audit trail reconstructs every step.

**Docs:** README gains an Analyst Workflow section with the state diagram and CLI
reference; architecture.md documents the state machine and grouping logic.

**As built:**
- Three statuses and three verdicts, instead of seven statuses (ADR 0008).
- Alerts are grouped by source, not by source and account: a spray has many accounts.
- Suppression is called muting. It lasts at most 30 days and cannot cover the past.
- `notify` is not a rule response. Notifications come in Stage 8, and will be real.
- There is no `assign`. This is a lab with one analyst.

---

## Stage 8 — Continuous ingestion and notifications

**Goal:** become a monitoring system rather than a report generator you run by hand.

**Changes**
- Linux: replace batch copying with a `journald` follower (`python-systemd` or
  `journalctl -f --output=json`) or a tail-with-offset reader that persists byte offsets
  per file and survives log rotation. Incremental by construction.
- Windows: the transport and watermarking were rebuilt in Stage 2, so this stage only has
  to schedule the SOC-side pull — a `homesoc-collect-windows.timer` on the Ubuntu box on
  a 5-minute trigger. Nothing needs to be scheduled on the endpoint at all, which is the
  practical payoff of inverting the direction. Add connection-failure handling: a
  transport error is a collection gap, and a collection gap must raise an alert rather
  than silently reduce the event count.
- `systemd` units and timers for the SOC server: `homesoc-collect.timer`,
  `homesoc-detect.timer`, with `Restart=on-failure` and journal integration.
- Notification layer with per-severity routing: webhook (Discord/Slack/Teams), SMTP,
  and stdout. Rate limiting and digest mode so a 200-attempt brute force sends one
  notification, not 200. Templated messages including risk score and ATT&CK technique.
- Pipeline health monitoring — alert when a collector has been silent longer than
  expected. A SOC that stops receiving logs and says nothing is worse than no SOC.

**Done when:** an SSH brute force against the lab produces a notification within one
polling interval with no manual command run, and the collector watermarks survive a
reboot and a `logrotate` cycle.

**Docs:** README gains Deployment (systemd/Scheduled Task) and Notifications sections;
architecture.md switches the collection layer from batch to streaming and adds the
health-monitoring path.

**As built:**
- One timer for the whole pipeline, not one each for collecting and detecting (ADR 0010).
- A position in `auth.log` that survives rotation, not a journald follower.
- Discord only. Routing by severity became one setting, `notify.min_risk`.
- One message per run, which makes rate limits and a digest unnecessary.
- Detection still covers every stored event; measuring showed no need to change that.

---

## Stage 9 — Interactive dashboard and operational metrics

**Goal:** replace the regenerated static HTML with something an analyst would actually
work from.

**Changes**
- FastAPI (or Flask) app on localhost reading the SQLite DB — no external services.
- Views: incident queue with filter/sort by status, severity, risk, platform, account,
  IP, date range; incident detail with event timeline and enrichment breakdown; rule
  management showing per-rule fire counts and false-positive rate; a source-IP view.
- Metrics page: alerts per day, incidents by severity over time, mean time to detect
  (attack first event → alert timestamp), top targeted accounts, top source IPs, rule
  efficacy (fired vs. confirmed vs. false positive). Charts via a vendored Chart.js so
  the offline guarantee holds.
- Status transitions and notes writable from the UI, sharing the Stage 7 state machine —
  the UI is a client of the same logic, never a second implementation.
- Keep `homesoc report --static` producing the self-contained HTML file for screenshots
  and offline review; it becomes an export, not the primary interface.
- Read-only by default, bound to `127.0.0.1`, with a documented auth story if you ever
  expose it. Say plainly in the docs that this is a lab-scoped interface.

**Done when:** you can answer "what happened on the Windows host between 14:00 and 15:00
last Tuesday, and which of those alerts were false positives" without touching a log file.

**Docs:** README gains a Dashboard section with screenshots and run instructions;
architecture.md adds the web layer and its read/write boundary against the datastore.

**As built:**
- Read-only, not read/write: status changes stay on the CLI, the one home of the state machine. Write-back can come later behind a guarded path.
- Flask, not FastAPI: synchronous and simple is right for a localhost, read-mostly viewer.
- Read-only is OS-enforced (SQLite `mode=ro` plus a locked-down systemd unit), not just a convention.
- Chart.js is vendored, so the offline guarantee holds (ADR 0011).
- One interface plus an export: `homesoc web` is the dashboard, `homesoc dashboard` still writes the static HTML.

---

## Stage 10 — Detection validation harness and packaged v2.0 release

**Goal:** prove the detections work, continuously — and make the whole thing runnable by
someone who does not have your lab.

**Changes**
- **Replay harness:** `homesoc replay tests/scenarios/ssh_bruteforce/` ingests a captured
  log corpus into an ephemeral DB and asserts the expected rules fired, at the expected
  severity, with the expected entities. Every scenario becomes a regression test in CI —
  detection coverage that cannot silently rot.
- **Live validation:** scripted lab scenarios driven by Atomic Red Team tests mapped to
  the same ATT&CK techniques your rules claim to cover, run against your own lab targets.
  Record detection latency and outcome per technique.
- **Coverage report:** generated artifact showing, per ATT&CK technique — rule exists,
  test exists, test passes, mean detection latency. Committed on each release so the
  progression is visible in git history. This is the single most persuasive artifact in
  the repo for a detection engineering role.
- **Demo mode:** ship a sanitized synthetic log corpus so `git clone && make demo`
  produces a populated dashboard on any machine. Most people evaluating the repo will
  never build the lab; give them the five-minute path.
- **Packaging:** Dockerfile + `docker-compose.yml` for the SOC server, a documented
  bare-metal install, `make` targets for every common task.
- **Release:** tag v2.0, write release notes covering the v1.0 → v2.0 arc, and rewrite
  the Known Limitations section honestly against the new state.

**Done when:** a stranger with Docker can clone the repo and see a working SOC with
realistic data in under ten minutes, and CI fails if any detection scenario stops firing.

**Docs:** README restructured around the v2.0 feature set with a Quick Start at the top
and the coverage report linked; architecture.md becomes the full v2.0 system document.

---

**As built:**
- Replay harness over `tests/scenarios/` with a declarative `expected.yaml`; each scenario is a CI regression test, including a true-negative.
- Coverage report generated to `docs/coverage.md`, tying each technique to its rules and a passing scenario.
- Demo mode (`make demo`, `docker compose up demo`) from a synthetic corpus — the five-minute path for anyone without the lab.
- Docker packaging: a `demo` service that works out of the box and a documented `soc` profile for a real deployment.
- Live Atomic Red Team validation is documented as a manual, lab-bound step rather than automated, since it needs the lab.
- Bonus fix: an unreachable source no longer fails the run (it is reported through health), so the service is not permanently red when an endpoint is off.

---

## Documentation protocol

Repeat at the end of every stage — treat it as part of the stage, not a follow-up.

**`README.md`**
- Update the Current Progress list and the Current Status table (add rows; never delete
  a completed one — the progression is the story).
- Update the ASCII architecture diagram and Project Structure tree.
- Add or rewrite the Components entry for anything added or materially changed.
- Update Known Limitations: strike what the stage fixed, add what it newly exposed.
- Update Running the SOC if commands changed.

**`architecture.md`**
- Update Current Status and Current Phase.
- Update the full architecture diagram and Project Files tree.
- Update the relevant Pipeline subsection and Detection Coverage.
- Update the Progress table.

**Additions worth making now**
- **`CHANGELOG.md`** — Keep a Changelog format, one entry per stage with version and
  date. Cheap, and it makes the ten-stage arc legible at a glance.
- **`docs/decisions/NNNN-title.md`** — short ADRs for choices with real trade-offs. Two
  are already decided and should be written up at Stage 1 while the reasoning is fresh:
  *native rule schema over Sigma* (keeping the detection-as-code repo standalone) and
  *pull-based Windows collection over push* (including why the forced-command push
  alternative was considered and what it costs). Later ones: SQLite over OpenSearch,
  structured XML capture over rendered message text, simulated over enforced response.
  Recording *why you did not* do something is what separates a considered design from an
  incomplete one, and it is what interviewers ask about.
- **Diagrams:** consider Mermaid alongside the ASCII art. It renders on GitHub, versions
  as text, and is far easier to edit than hand-aligned boxes.
- **Tag each stage** (`v1.1`, `v1.2`, …). The git history then shows deliberate iteration
  rather than one large commit.

---

## Sequencing alternatives

The order above is engineering-rigor-first: infrastructure before features, so nothing
gets built twice. Two defensible alternatives, depending on what the project is for.

**Portfolio-impact-first** — 1, 3, 9, 4, 6, 5, 7, 2, 8, 10. Gets the interactive dashboard
in front of people fastest, since it is the most screenshot-friendly artifact. Cost:
building the dashboard before the event schema means rebuilding parts of it at Stage 2.
Choose this if you are actively interviewing and need something to show within a month.

**Capability-first** — 1, 2, 4, 6, 8, 3, 7, 5, 9, 10. Prioritizes detection breadth and
real-time operation over data management. Cost: running on flat files through Stage 5
means the dedup defects (D3, D4) persist longer and every stage works around them.
Choose this only if the detection content matters more to you than the platform.

**A fourth option worth considering seriously:** stages 1–5 constitute a coherent v1.5
release on their own — a properly engineered, tested, rule-driven pipeline. If time is
constrained, shipping five stages well beats ten stages half-finished. A reviewer reads
depth on a smaller scope more favourably than breadth with no tests.
