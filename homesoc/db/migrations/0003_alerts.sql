-- 0003_alerts
--
-- One row per finding, not per run. A finding is identified by which
-- rule fired, for whom (entity_key) and when the activity began
-- (window_start), so analysing the same events again updates the row
-- instead of adding another (roadmap defect D3).
--
-- window_start and last_event_at are event times, taken from the logs.
-- created_at and updated_at are when this pipeline wrote the row.
--
-- user_name and source_ip are stored as fields so nothing downstream
-- has to recover them from the message text.

CREATE TABLE alerts (
    id             INTEGER PRIMARY KEY,
    rule_id        TEXT    NOT NULL,
    entity_key     TEXT    NOT NULL,
    window_start   TEXT    NOT NULL CHECK (length(window_start) = 27),
    last_event_at  TEXT    NOT NULL CHECK (length(last_event_at) = 27),
    severity       TEXT    NOT NULL
                   CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    platform       TEXT    NOT NULL,
    user_name      TEXT,
    source_ip      TEXT,
    event_count    INTEGER NOT NULL CHECK (event_count > 0),
    message        TEXT    NOT NULL,
    created_at     TEXT    NOT NULL CHECK (length(created_at) = 27),
    updated_at     TEXT    NOT NULL CHECK (length(updated_at) = 27),
    CHECK (last_event_at >= window_start),
    UNIQUE (rule_id, entity_key, window_start)
) STRICT;

CREATE INDEX idx_alerts_last_event
    ON alerts (last_event_at);
