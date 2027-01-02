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

**Read-only data, enforced by SQLite and the OS.** The database is opened in SQLite's
`mode=ro`, so the connection cannot change any row, and the app imports no code that
writes. The systemd unit keeps the whole filesystem read-only to the service
(`ProtectSystem=strict`, `ProtectHome=read-only`) except the one directory that holds the
database: SQLite must write the `-wal` and `-shm` coordination files next to the database
even for a read-only WAL reader, so that directory has to be writable or every query
fails. The guarantee is therefore "cannot alter the data, and cannot write anywhere
outside the database directory", not "cannot write at all" — `mode=ro` is what protects
the data itself. It reads a live WAL database through that shared-memory file, so it shows
current data.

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

A read-only WAL reader must be able to write the `-wal`/`-shm` files; that is why the
database directory cannot be fully read-only. Any database error at query time renders a
"try again" page, and any other unexpected error a short error page, so the dashboard
never answers with a blank 500.
