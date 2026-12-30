-- 0006_alert_risk
--
-- What is known about an alert beyond the rule that raised it.
--
-- host            the machine or machines attacked, comma separated
-- source_history  what was known about the source when the alert was
--                 raised: 'new', 'seen', 'usual' or 'unknown'. Worked
--                 out once and kept, because the events it comes from are
--                 deleted by retention. NULL means not worked out yet
-- risk            0 to 100. Recalculated on every run, so a change to
--                 the machines in config.yaml reaches old alerts too
-- risk_factors    how the number came about: a JSON list of
--                 [description, points]

ALTER TABLE alerts ADD COLUMN host TEXT;

ALTER TABLE alerts ADD COLUMN source_history TEXT
    CHECK (source_history IN ('new', 'seen', 'usual', 'unknown'));

ALTER TABLE alerts ADD COLUMN risk INTEGER NOT NULL DEFAULT 0
    CHECK (risk BETWEEN 0 AND 100);

ALTER TABLE alerts ADD COLUMN risk_factors TEXT NOT NULL DEFAULT '[]';

CREATE INDEX idx_alerts_risk
    ON alerts (risk);
