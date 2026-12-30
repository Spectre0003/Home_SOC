-- 0005_alert_rule_details
--
-- Rules are now files that can be edited or removed, so an alert keeps
-- its own copy of the title and technique that applied when it fired.
-- The existing rows can only come from the six rules v1.3 had.

ALTER TABLE alerts ADD COLUMN title TEXT NOT NULL DEFAULT '';

ALTER TABLE alerts ADD COLUMN technique TEXT NOT NULL DEFAULT '';

UPDATE alerts SET
    title = CASE rule_id
        WHEN 'linux-failed-logins' THEN 'Multiple failed Linux login attempts'
        WHEN 'linux-brute-force-source' THEN 'Brute-force login activity from a single source IP'
        WHEN 'linux-sudo-failure' THEN 'Sudo authentication failure'
        WHEN 'windows-failed-logons' THEN 'Multiple failed Windows login attempts'
        WHEN 'windows-failed-logons-account' THEN 'Repeated failed Windows logins against a single account'
        WHEN 'correlated-failures-then-success' THEN 'Failed logins followed by a successful login'
        ELSE rule_id
    END,
    technique = CASE rule_id
        WHEN 'linux-failed-logins' THEN 'T1110'
        WHEN 'linux-brute-force-source' THEN 'T1110.001'
        WHEN 'linux-sudo-failure' THEN 'T1548.003'
        WHEN 'windows-failed-logons' THEN 'T1110'
        WHEN 'windows-failed-logons-account' THEN 'T1110.001'
        WHEN 'correlated-failures-then-success' THEN 'T1110'
        ELSE ''
    END,
    platform = CASE platform
        WHEN 'Linux' THEN 'linux'
        WHEN 'Windows' THEN 'windows'
        ELSE 'any'
    END;
