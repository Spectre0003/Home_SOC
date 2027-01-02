# Home SOC v2.0

A home-lab Security Operations Center, built in ten deliberate stages from a set of
shell scripts into a tested, rule-driven, self-running pipeline with a web dashboard and
a detection validation harness.

## The arc, v1.0 to v2.0

- **v1.0** — the first working pipeline: collect logs, detect a few attacks, write alerts
  and a dashboard, proven end to end with Hydra and Metasploit against a Kali/Ubuntu/
  Windows lab.
- **v1.1** — turned the scripts into an installable Python package with external
  configuration, shared libraries, structured logging and a single CLI.
- **v1.2** — replaced regex-scraped log text with a normalized event schema and real
  parsers, and inverted Windows collection to a SOC-initiated WinRM pull. A live
  output-corruption bug was diagnosed and fixed against the real endpoint (ADR 0003).
- **v1.3** — moved everything the pipeline remembers into a SQLite datastore with
  migrations and backups, so each finding is recorded once however often it runs.
- **v1.4** — moved detections out of Python into YAML rules mapped to MITRE ATT&CK;
  adding a detection is now adding a file.
- **v1.5** — added CI across three Python versions, and closed a log-forgery hole where
  an attacker-chosen username could pass as a log message.
- **v1.6** — gave every alert a risk score from what is known about the machine, account
  and source, with the reasons stored alongside (ADR 0007).
- **v1.7** — turned alerts into incidents: one case per attack, with a status, a verdict,
  a permanent history, and muting (ADR 0008).
- **v1.8** — made it run itself on a systemd timer, send Discord notifications, and notice
  when collection or detection stops working (ADR 0009, ADR 0010).
- **v1.9** — added a read-only web dashboard with filtering, operational metrics and
  charts, served on localhost (ADR 0011).
- **v2.0** — made detection provable and the project runnable by anyone.

## New in v2.0

- **Detection validation harness.** `homesoc replay` runs a captured corpus through the
  real rules in a throwaway database and checks the outcome against a declared
  `expected.yaml`. Six scenarios ship, one per technique plus a true-negative, and each
  is a CI regression test — a detection that silently stops firing turns the build red.
- **Coverage report.** `homesoc coverage --report` generates `docs/coverage.md`: per
  ATT&CK technique, the rules, the scenario that exercises it, and pass/fail. Generated,
  so it cannot drift; committed, so the progression shows in git history.
- **Demo mode.** `make demo` or `docker compose up demo` builds a populated SOC from a
  synthetic corpus in a couple of minutes, with no lab — five incidents across
  severities, the metrics page, ATT&CK coverage.
- **Packaging.** A Dockerfile, a docker-compose with a ready-to-run `demo` service and a
  documented `soc` profile, and a Makefile of common tasks.
- **Operational fix.** An unreachable collection source no longer fails the run; it is
  reported through the health and notification path, so the service does not go red
  whenever the Windows endpoint is off.

## Running it

```bash
docker compose up demo      # or: make demo      -> http://localhost:8787 (8788 for make)
```

For a real deployment against your own logs, see the README's Installation and Dashboard
sections. Tested on Python 3.9, 3.12 and 3.14.

## What it deliberately is not

A learning and portfolio system, not a production SOC. Response is simulated, detection is
rule-based, the dashboard is localhost-only and unauthenticated, and there is one analyst.
The README's Known Limitations section is the honest list.
