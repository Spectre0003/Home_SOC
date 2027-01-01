-- 0011_collector_health
--
-- Whether each source of logs is being collected. Without this, a source
-- that stopped working looks the same as one where nothing happens.
--
-- failing_since  first failure of the current period of failures
-- problem        the latest reason
-- told           whether a notification about this period was delivered
-- recovered_at   when it worked again, until that was notified too

CREATE TABLE collector_health (
    collector        TEXT    NOT NULL,
    source           TEXT    NOT NULL,
    last_success_at  TEXT             CHECK (length(last_success_at) = 27),
    failing_since    TEXT             CHECK (length(failing_since) = 27),
    problem          TEXT,
    told             INTEGER NOT NULL DEFAULT 0 CHECK (told IN (0, 1)),
    recovered_at     TEXT             CHECK (length(recovered_at) = 27),
    PRIMARY KEY (collector, source),
    CHECK ((failing_since IS NULL) = (problem IS NULL)),
    CHECK (told = 0 OR failing_since IS NOT NULL),
    CHECK (recovered_at IS NULL OR told = 1)
) STRICT;
