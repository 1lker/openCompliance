-- The releases that have served this database. A release started on a database that a newer one
-- has migrated names that newer release when it refuses to start, and an operator can see which
-- releases a database has been through. One row per release; it holds no workspace data.

CREATE TABLE release_history (
    release text PRIMARY KEY CHECK (release ~ '^[A-Za-z0-9._+-]{1,64}$'),
    -- The newest migration the release knows, so a refusal can find the release that applied one.
    newest_migration bigint NOT NULL CHECK (newest_migration > 0),
    first_started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    last_started_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
