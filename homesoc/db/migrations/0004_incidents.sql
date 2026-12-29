-- 0004_incidents
--
-- An incident is the case opened for an alert. What happened (severity,
-- account, source, counts) stays on the alert and is joined in, so an
-- alert that grows is reflected in its incident without copying.
--
-- UNIQUE alert_id is what fixes roadmap defect D4: v1.2 hashed the alert
-- line including its timestamp, so a repeated alert opened a new
-- incident every run. Here a second incident for one alert cannot exist.

CREATE TABLE incidents (
    id          INTEGER PRIMARY KEY,
    alert_id    INTEGER NOT NULL UNIQUE REFERENCES alerts (id),
    status      TEXT    NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'closed')),
    created_at  TEXT    NOT NULL CHECK (length(created_at) = 27)
) STRICT;

-- Simulated only. The CHECK is a guard: recording an enforced action
-- would need a migration, and so a deliberate decision.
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
