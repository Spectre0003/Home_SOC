-- 0002_ingest
--
-- What ingest needs besides the events themselves: which collected
-- files have been read, how far each incremental collector has got, and
-- the informational log entries that are deliberately not Events.

-- One row per collected file that has been fully ingested. A file is
-- committed in the same transaction as the rows it produced, so a name
-- in this table means "everything in it is in the database".
CREATE TABLE collected_files (
    id            INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL UNIQUE,
    platform      TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    events_found  INTEGER NOT NULL,
    events_new    INTEGER NOT NULL,
    ingested_at   TEXT    NOT NULL CHECK (length(ingested_at) = 27)
) STRICT;

CREATE INDEX idx_collected_files_platform
    ON collected_files (platform);

-- Position of each incremental collector, replacing
-- windows_watermark.json. Keyed by collector and source so a second
-- endpoint, or a second kind of collector, is just another row.
CREATE TABLE collector_state (
    collector   TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    watermark   INTEGER NOT NULL,
    updated_at  TEXT    NOT NULL CHECK (length(updated_at) = 27),
    PRIMARY KEY (collector, source)
) STRICT;

-- Sudo command executions and Windows 4672 records. Neither has a
-- success/failure outcome, so neither is an Event (see the parser
-- docstrings), but both are reported as counts. line_id is the same
-- content hash events use, so overlapping copies count once.
CREATE TABLE observations (
    id           INTEGER PRIMARY KEY,
    line_id      TEXT    NOT NULL UNIQUE,
    timestamp    TEXT    NOT NULL CHECK (length(timestamp) = 27),
    platform     TEXT    NOT NULL,
    kind         TEXT    NOT NULL,
    raw          TEXT    NOT NULL,
    ingested_at  TEXT    NOT NULL CHECK (length(ingested_at) = 27)
) STRICT;

CREATE INDEX idx_observations_kind
    ON observations (kind, timestamp);
