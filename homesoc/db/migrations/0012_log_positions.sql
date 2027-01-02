-- 0012_log_positions
--
-- How far each log file on this server has been read.
--
-- head   hash of the first bytes before read_to. After logrotate has
--        renamed the file, this is how it is recognised. Its name has
--        changed by then, and its inode can belong to another file.

CREATE TABLE log_positions (
    path        TEXT    PRIMARY KEY,
    read_to     INTEGER NOT NULL CHECK (read_to >= 0),
    head        TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL CHECK (length(updated_at) = 27)
) STRICT;
