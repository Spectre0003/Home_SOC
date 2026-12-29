# 4. SQLite as the datastore

Date: 2026-12-29
Status: Accepted, implemented in Stage 3

## Context

Up to v1.2 the pipeline's memory was six flat files: `alerts.log`,
`incidents.log`, `actions.log` and three `*_state.txt` files, plus a JSON
watermark. Uniqueness was each stage's own responsibility, enforced by hashing
text and looking the hash up in a file. Two of the open defects came from that:

- The analyzers had no state file, so every run wrote the same alerts again (D3).
- Incidents were keyed on a hash of the alert line including its timestamp, so
  each repeated alert became a new incident (D4).

On the real deployment this had produced 98 alert lines and 91 incidents.

## Options

| Option | For | Against |
|---|---|---|
| Keep flat files, add more state files | No new concepts | Repeats the design that caused D3 and D4 |
| **SQLite** | In the standard library, one file, real constraints and transactions | One writer at a time; no full-text log search |
| PostgreSQL | Concurrent writers | A server to run and secure, for one host and a few hundred events |
| OpenSearch / Elasticsearch | What large SOCs use; search and dashboards built in | A separate, memory-hungry service for a small VM; no UNIQUE constraints or multi-document transactions, which is what this problem needs; hides the mechanics this project exists to learn |

## Decision

SQLite, in write-ahead-logging mode, with:

- **Uniqueness in the schema.** `events.event_id`, `(rule_id, entity_key,
  window_start)` on alerts, and `alert_id` on incidents are UNIQUE constraints.
- **Numbered SQL migrations**, checksummed, each applied in one transaction, with
  an automatic backup first when the database already has history.
- **STRICT tables and CHECK constraints**, so a malformed timestamp or an unknown
  severity is refused when written.
- **Automatic migration** when the pipeline opens the database, so upgrading the
  code cannot leave it failing on a missing table.
- **A clean start.** v1.2's alert and incident files were not imported. They were
  mostly repeats, and importing them would have carried the inflation over. The
  files are left on disk.

## Consequences

Running the pipeline any number of times over the same logs gives the same
alerts, incidents and actions as running it once. This is now a test.

Totals fell sharply on upgrade: the real deployment went from 98 alerts and 91
incidents to 4 of each. The lower number is the correct one.

The database holds raw log lines, account names and addresses in one file. It is
created readable only by its owner and must stay out of git. Backups contain the
same data, so pruned events survive in older backups until those are deleted.

Collected log files are no longer a permanent archive, as the roadmap first had
it. `homesoc db prune` deletes them once they are ingested and past
`retention.files_days`. A file that was never ingested is not deleted.

SQLite allows one writer at a time. Stage 8's continuous ingestion will have to
keep write transactions short; they already are, at one per collected file.
