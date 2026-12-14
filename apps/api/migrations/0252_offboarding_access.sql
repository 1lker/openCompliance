-- Offboarding access evidence (IAN-107): for every person who left, when their access to each
-- in-scope system ended and whether that was within the time the access policy allows.
--
-- A leaver is a departure of the people directory (`policy_directory_person_departures`), which
-- keeps its end date across re-joins. Connected systems are the connector leaver rules that have
-- run in the workspace; their proof is derived when it is read, from the complete runs recorded
-- after the end date, so nothing here copies connector evidence. Systems without a connector, and
-- shared or service accounts whose credentials a leaver could use, are listed here by hand, and a
-- named person confirms each removal with a reference.

-- How many days after the end date access must be removed, mirroring the organisation's access
-- policy. No row means the default of 1 day: removed by the end of the day after the end date (UTC).
CREATE TABLE offboarding_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    removal_days integer NOT NULL CHECK (removal_days BETWEEN 0 AND 30),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL CHECK (btrim(updated_by_member_id) <> '')
);

-- Systems tracked by hand. `system` is an account the leaver had in a system without a connector;
-- `shared_account` is a shared or service account whose credentials must be rotated. An archived
-- system keeps its row and its confirmations, and stops applying to people who leave after it was
-- archived.
CREATE TABLE offboarding_systems (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    name text NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 160),
    kind text NOT NULL CHECK (kind IN ('system', 'shared_account')),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL CHECK (btrim(created_by_member_id) <> ''),
    archived_at timestamptz,
    archived_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    CHECK (num_nonnulls(archived_at, archived_by_member_id) IN (0, 2))
);

CREATE UNIQUE INDEX offboarding_systems_active_name
    ON offboarding_systems (workspace_id, lower(name))
    WHERE archived_at IS NULL;

-- A named member's confirmation that a leaver's access to one system was removed (or a shared
-- account's credentials rotated) on a day, with a ticket number, a link or another reference. It
-- names either a system tracked by hand or a connected system (`provider/rule/target`) the connector
-- could not prove. Confirmations are never changed; a wrong one is withdrawn with who withdrew it
-- and when. The leaver never confirms their own removal: the API refuses it.
CREATE TABLE offboarding_confirmations (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    departure_id bigint NOT NULL,
    system_id bigint,
    connector_key text CHECK (connector_key IS NULL OR length(connector_key) BETWEEN 3 AND 600),
    removed_on date NOT NULL CHECK (removed_on >= DATE '2000-01-01'),
    reference text NOT NULL CHECK (btrim(reference) <> '' AND length(reference) <= 300),
    confirmed_by_member_id text NOT NULL CHECK (btrim(confirmed_by_member_id) <> ''),
    confirmed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    withdrawn_at timestamptz,
    withdrawn_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, departure_id)
        REFERENCES policy_directory_person_departures (workspace_id, id),
    FOREIGN KEY (workspace_id, system_id) REFERENCES offboarding_systems (workspace_id, id),
    CHECK (num_nonnulls(system_id, connector_key) = 1),
    CHECK (removed_on <= (confirmed_at AT TIME ZONE 'UTC')::date),
    CHECK (num_nonnulls(withdrawn_at, withdrawn_by_member_id) IN (0, 2)),
    CHECK (withdrawn_at IS NULL OR withdrawn_at >= confirmed_at)
);

-- One standing confirmation per leaver and system.
CREATE UNIQUE INDEX offboarding_confirmations_active_system
    ON offboarding_confirmations (workspace_id, departure_id, system_id)
    WHERE system_id IS NOT NULL AND withdrawn_at IS NULL;

CREATE UNIQUE INDEX offboarding_confirmations_active_connector
    ON offboarding_confirmations (workspace_id, departure_id, connector_key)
    WHERE connector_key IS NOT NULL AND withdrawn_at IS NULL;

-- The leaver population of a period is read by end date.
CREATE INDEX policy_directory_person_departures_left_on
    ON policy_directory_person_departures (workspace_id, left_on DESC, id DESC);
