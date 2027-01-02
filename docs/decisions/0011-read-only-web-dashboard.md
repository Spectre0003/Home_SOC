# 11. A read-only web dashboard, on localhost

Date: 2027-01-02
Status: Accepted, implemented in Stage 9

## Context

Until now the only way to look at the data was the CLI and a static HTML file
regenerated on each run. Answering "what happened on the Windows host between 14:00 and
15:00, and which of those were false positives" meant several commands. An analyst wants
to filter and sort.

## Decision

**A small Flask app, served on `127.0.0.1`.** The SOC server is reached over VS Code
Remote-SSH, which forwards a localhost port to the browser, so a local web app is the
least-friction way to look at the data, and it does not expose anything to the network.

**Read-only, enforced by the OS, not just the app.** The database is opened in SQLite's
`mode=ro`: the file handle cannot write, so the process needs no write permission at all.
The systemd unit then runs it with the whole filesystem read-only to it
(`ProtectSystem=strict`, `ProtectHome=read-only`, no writable paths). A bug or a crafted
request cannot change the data, because there is nowhere to write and no code that tries.
It still reads a live WAL database through the shared-memory file the pipeline maintains,
so it shows current data.

**Changing an incident stays on the CLI.** The state machine lives in one place
(`cases.py`). The web layer reads; it does not reimplement the rules. The roadmap had the
UI writing status changes; making the viewer read-only is smaller, safer, and keeps one
source of truth. Write-back could be added later behind a guarded path.

**Untrusted content is escaped.** An account name is whatever someone typed at a login
prompt. Templates escape every value, so a name like `<script>` is shown, not run -- the
same care the Discord messages take.

**Injection-safe queries.** Every filter value is a bound parameter; the sort column is
chosen from a fixed set and the direction is a bare word. A crafted `?sort=` does nothing.

**Charts are vendored.** Chart.js is committed under `static/`, with its licence, so the
page renders with no network. A security dashboard that fetches from a CDN is both a
privacy leak and a dependency on being online.

**The static HTML export stays.** `homesoc dashboard` still writes the self-contained
file, for a screenshot or an offline copy. The web app is the interface; the file is an
export.

## Consequences

The project gains its first web dependency (Flask) and a second long-running service.
Both are justified by how the data is actually looked at.

Exposing the dashboard beyond localhost is possible but deliberately not done: it would
need authentication and a transport story first. The docs say so plainly.

If the pipeline has never run since boot, the database's shared-memory file may not exist
yet; the dashboard then shows a "not ready" page rather than an error, and works once the
first run completes.
