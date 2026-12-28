-- The tables of one writgate audit log. Run this as the owner of the
-- database, not as the login writgate uses:
--
--   writgate audit schema | psql "$OWNER_URL"
--
-- Then give writgate's login no more than it needs:
--
--   GRANT SELECT, INSERT ON writgate_log, writgate_checkpoints TO writgate;
--
-- Each writgate needs a log of its own. Several can share a database, each
-- with its own schema on the search_path of its login.

CREATE TABLE IF NOT EXISTS writgate_log (
    seq  bigint PRIMARY KEY CHECK (seq > 0),
    line text NOT NULL -- the record, exactly as it was hashed; line::json reads it
);

CREATE TABLE IF NOT EXISTS writgate_checkpoints (
    seq  bigint PRIMARY KEY CHECK (seq > 0),
    line text NOT NULL
);

-- Against mistakes. The owner can still remove these; the hash chain and the
-- checkpoints kept elsewhere show what was changed.
CREATE OR REPLACE FUNCTION writgate_only_adds() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the audit log can only be added to';
END $$;

CREATE OR REPLACE TRIGGER only_adds BEFORE UPDATE OR DELETE OR TRUNCATE ON writgate_log
    FOR EACH STATEMENT EXECUTE FUNCTION writgate_only_adds();
CREATE OR REPLACE TRIGGER only_adds BEFORE UPDATE OR DELETE OR TRUNCATE ON writgate_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION writgate_only_adds();
