-- 0008_incident_history
--
-- What happened to an incident, and who did it.
--
-- seen_until   on a closed incident: the latest activity it covered when
--              it was closed. Anything later means the attack went on.

ALTER TABLE incidents ADD COLUMN seen_until TEXT;

CREATE TABLE incident_history (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents (id),
    at           TEXT    NOT NULL CHECK (length(at) = 27),
    actor        TEXT    NOT NULL,
    action       TEXT    NOT NULL
                 CHECK (action IN ('opened', 'alert added', 'started',
                                   'note', 'closed', 'reopened')),
    detail       TEXT    NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX idx_incident_history_incident
    ON incident_history (incident_id, id);

INSERT INTO incident_history (incident_id, at, actor, action)
    SELECT id, created_at, 'homesoc', 'opened' FROM incidents;

-- A history that can be changed afterwards proves nothing.
CREATE TRIGGER incident_history_no_update
    BEFORE UPDATE ON incident_history
BEGIN
    SELECT RAISE(ABORT, 'incident history cannot be changed');
END;

CREATE TRIGGER incident_history_no_delete
    BEFORE DELETE ON incident_history
BEGIN
    SELECT RAISE(ABORT, 'incident history cannot be deleted');
END;
