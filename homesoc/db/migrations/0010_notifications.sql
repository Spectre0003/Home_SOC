-- 0010_notifications
--
-- Incidents someone was told about, once per message that was delivered.
--
-- severity    what the incident was when it was sent, to notice if it gets
--             worse
-- history_id  the newest history entry at that time, to notice if it is
--             reopened later

CREATE TABLE notifications (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents (id),
    sent_at      TEXT    NOT NULL CHECK (length(sent_at) = 27),
    reason       TEXT    NOT NULL
                 CHECK (reason IN ('new', 'reopened', 'worse')),
    severity     TEXT    NOT NULL,
    history_id   INTEGER NOT NULL REFERENCES incident_history (id)
) STRICT;

CREATE INDEX idx_notifications_incident ON notifications (incident_id, id);
