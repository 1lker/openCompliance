-- People state the settings of their own work computer (#2602), for a company without a device manager.
-- A statement is the person's own word: no test, device list or evidence reads these tables.

-- A row while the workspace asks its people. Removing it stops asking and keeps what was stated.
CREATE TABLE device_statement_requests (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    requested_by_member_id text NOT NULL CHECK (btrim(requested_by_member_id) <> ''),
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- What a person last stated. A renewal replaces it, and an erasure of the person's details deletes it.
CREATE TABLE device_statements (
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
    PRIMARY KEY (workspace_id, person_id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id)
);
