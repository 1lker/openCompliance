-- People state the settings of their own work computer (#2602), for a company without a device manager.
-- A statement is the person's own word: no test, device list or evidence reads these tables.

-- A row while the workspace asks its people. Removing it stops asking and keeps what was stated;
-- Activity keeps who started and who stopped.
CREATE TABLE device_statement_requests (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    requested_by_member_id text NOT NULL CHECK (btrim(requested_by_member_id) <> ''),
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- Since when each person can be asked without a break. Their time to answer counts from here, so nobody is
-- late on the day they get an account, come back, or lose the device manager that answered for them.
CREATE TABLE device_statement_askable (
    workspace_id text NOT NULL REFERENCES device_statement_requests (workspace_id) ON DELETE CASCADE,
    person_id bigint NOT NULL,
    askable_since timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, person_id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id) ON DELETE CASCADE
);

-- What a person stated, one row each time; their newest row counts. An erasure of the person's details deletes them.
CREATE TABLE device_statements (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL,
    person_id bigint NOT NULL,
    platform text NOT NULL CHECK (platform IN ('macos', 'windows', 'linux', 'chromeos', 'other')),
    disk_encryption text NOT NULL CHECK (disk_encryption IN ('yes', 'no', 'unsure')),
    screen_lock text NOT NULL CHECK (screen_lock IN ('yes', 'no', 'unsure')),
    updates text NOT NULL CHECK (updates IN ('yes', 'no', 'unsure')),
    malware_protection text NOT NULL CHECK (malware_protection IN ('yes', 'no', 'unsure')),
    stated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- The last day it stands; after it the person has to state the settings again.
    renew_on date NOT NULL CHECK (renew_on > (stated_at AT TIME ZONE 'UTC')::date),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id)
);
CREATE INDEX device_statements_person ON device_statements (workspace_id, person_id, id DESC);

-- Activity says who started and who stopped asking.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        installed, 'device_statements_requested', 'device_statements_stopped');
END $$;
