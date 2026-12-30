-- 0009_mutes
--
-- Known activity that should not open incidents for a while. At least one
-- of source_ip, user_name and rule_id is set; those that are must all
-- match. A mute is ended, never deleted, so it stays clear why something
-- was not looked at.

CREATE TABLE mutes (
    id          INTEGER PRIMARY KEY,
    source_ip   TEXT,
    user_name   TEXT,
    rule_id     TEXT,
    starts_at   TEXT    NOT NULL CHECK (length(starts_at) = 27),
    until       TEXT    NOT NULL CHECK (length(until) = 27),
    ended_at    TEXT             CHECK (length(ended_at) = 27),
    actor       TEXT    NOT NULL,
    reason      TEXT    NOT NULL,
    CHECK (source_ip IS NOT NULL OR user_name IS NOT NULL OR rule_id IS NOT NULL),
    CHECK (until > starts_at)
) STRICT;
