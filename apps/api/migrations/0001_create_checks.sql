CREATE TYPE check_status AS ENUM ('passed', 'failed', 'insufficient_evidence');

CREATE TABLE checks (
    id text PRIMARY KEY,
    title text NOT NULL,
    description text NOT NULL,
    repository text NOT NULL,
    checked_at timestamptz NOT NULL,
    status check_status NOT NULL,
    rule text NOT NULL
);

CREATE TABLE observations (
    id text PRIMARY KEY,
    check_id text NOT NULL REFERENCES checks (id) ON DELETE CASCADE,
    label text NOT NULL,
    detail text NOT NULL,
    recorded_at timestamptz NOT NULL,
    source text NOT NULL
);

CREATE INDEX observations_check_order ON observations (check_id, recorded_at, id);
