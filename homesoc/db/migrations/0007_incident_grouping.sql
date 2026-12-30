-- 0007_incident_grouping
--
-- An incident is now one attack, which may have raised several alerts.
--
-- Up to v1.6 there was one incident for each alert, and no way to work on
-- one, so nothing a person wrote is in these tables. They are rebuilt
-- empty, and the next run groups the existing alerts into new incidents
-- with new numbers. The automatic backup has the old ones.
--
-- likely_source   for an alert about a whole host or an account: the
--                 address most of its events came from
-- group_key       what the alerts of an incident have in common: 'source:'
--                 and an address, or 'host:' and a name if there is none

ALTER TABLE alerts ADD COLUMN likely_source TEXT;

DROP TABLE response_actions;

DROP TABLE incidents;

CREATE TABLE incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_key   TEXT    NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'investigating', 'closed')),
    resolution  TEXT
                CHECK (resolution IN ('confirmed', 'test', 'false_positive')),
    created_at  TEXT    NOT NULL CHECK (length(created_at) = 27),
    updated_at  TEXT    NOT NULL CHECK (length(updated_at) = 27),
    CHECK ((status = 'closed') = (resolution IS NOT NULL))
) STRICT;

CREATE INDEX idx_incidents_group
    ON incidents (group_key, status);

-- alert_id is the key: an alert belongs to one incident (roadmap D4).
CREATE TABLE incident_alerts (
    alert_id     INTEGER PRIMARY KEY REFERENCES alerts (id),
    incident_id  INTEGER NOT NULL REFERENCES incidents (id)
) STRICT;

CREATE INDEX idx_incident_alerts_incident
    ON incident_alerts (incident_id);

-- As before: simulated only, and the CHECK makes that a guarantee.
CREATE TABLE response_actions (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents (id),
    action_type  TEXT    NOT NULL,
    target       TEXT    NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'simulated'
                 CHECK (status = 'simulated'),
    created_at   TEXT    NOT NULL CHECK (length(created_at) = 27),
    UNIQUE (incident_id, action_type)
) STRICT;
