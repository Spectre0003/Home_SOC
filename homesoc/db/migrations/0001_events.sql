-- 0001_events
--
-- The normalized Event stream (homesoc.parse.event.Event), one row per
-- distinct raw log entry.
--
-- event_id is the content-addressed SHA-256 the parsers already
-- compute, and it is UNIQUE: ingest is INSERT OR IGNORE, so
-- re-collecting overlapping log copies cannot create duplicates. That
-- constraint is what retires the line-level dedup in
-- detect/events.py (roadmap defect D1) -- the database enforces it, not
-- every reader.
--
-- Timestamps are the fixed-width UTC form in homesoc.db.timefmt
-- (27 characters, 'YYYY-MM-DDTHH:MM:SS.ffffffZ'), so text order equals
-- time order. The CHECK rejects any other shape at INSERT time instead
-- of letting it sort wrongly.
--
-- category / action / outcome are deliberately unconstrained: the event
-- vocabulary is documented, not enforced, until the Stage 4 rule schema
-- gives a wrong value somewhere meaningful to fail.

CREATE TABLE events (
    id           INTEGER PRIMARY KEY,
    event_id     TEXT    NOT NULL UNIQUE,
    timestamp    TEXT    NOT NULL
                 CHECK (length(timestamp) = 27
                        AND timestamp GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z'),
    platform     TEXT    NOT NULL,
    host         TEXT,
    category     TEXT    NOT NULL,
    action       TEXT    NOT NULL,
    outcome      TEXT    NOT NULL,
    user_name    TEXT,
    source_ip    TEXT,
    logon_type   INTEGER,
    status       TEXT,
    sub_status   TEXT,
    raw          TEXT    NOT NULL,
    ingested_at  TEXT    NOT NULL
                 CHECK (length(ingested_at) = 27)
) STRICT;

-- Time-range scans and retention pruning.
CREATE INDEX idx_events_timestamp
    ON events (timestamp);

-- Per-source and per-account lookups ("everything from this IP",
-- "everything for this account") ordered by time.
CREATE INDEX idx_events_source_ip
    ON events (source_ip, timestamp);

CREATE INDEX idx_events_user_name
    ON events (user_name, timestamp);

-- Detection and correlation always start from "failures" or
-- "successes" of one action within a time range.
CREATE INDEX idx_events_action_outcome
    ON events (action, outcome, timestamp);
