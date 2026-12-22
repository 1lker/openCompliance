-- Google Workspace, Okta or Microsoft Entra ID as the one source of people (#2007).
--
-- A workspace with no row here takes its people from its connected HR systems, as before. A row
-- names the identity provider that replaces them, so there is one source at any time.
CREATE TABLE people_sources (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    provider text NOT NULL CHECK (provider IN ('google_workspace', 'okta', 'entra')),
    chosen_by_member_id text NOT NULL,
    chosen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- The connection the last complete read used. A list read before a disconnect is not used.
    connection_generation bigint NOT NULL DEFAULT 0,
    -- When the directory was last read in full.
    read_at timestamptz,
    attempted_at timestamptz,
    -- Why the latest attempt read nothing; null after a complete read.
    failure text CHECK (failure IN ('refused', 'rate_limited', 'unavailable', 'not_connected')),
    -- When the read that was kept last began. One that began earlier and ends later is not kept.
    kept_read_began_at timestamptz,
    next_read_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK (failure IS NULL OR attempted_at IS NOT NULL)
);
CREATE INDEX people_sources_due ON people_sources (next_read_at);

-- Every account the chosen directory held at its last complete read, and those it held earlier
-- and no longer lists. No personal email, phone number, address or birth date is kept.
CREATE TABLE people_source_accounts (
    workspace_id text NOT NULL REFERENCES people_sources (workspace_id) ON DELETE CASCADE,
    provider text NOT NULL,
    account_id text NOT NULL CHECK (length(account_id) BETWEEN 1 AND 200),
    email text CHECK (length(email) BETWEEN 1 AND 254),
    display_name text CHECK (length(display_name) BETWEEN 1 AND 160),
    department text CHECK (length(department) BETWEEN 1 AND 160),
    title text CHECK (length(title) BETWEEN 1 AND 160),
    state text NOT NULL CHECK (state IN ('active', 'not_started', 'suspended', 'deleted')),
    -- The state as the provider names it.
    source_status text NOT NULL CHECK (length(source_status) BETWEEN 1 AND 160),
    guest boolean NOT NULL DEFAULT false,
    -- The hire date, where the directory holds one.
    start_date date,
    -- The day the account was created, which is not a hire date.
    created_on date,
    -- The day the account took its present state; null when nobody saw it change.
    state_since date,
    PRIMARY KEY (workspace_id, provider, account_id)
);

-- What an operator decided about an account. Rows are only added; the newest one counts. They name
-- the account by the provider's ID, so they outlive a change of source without a copy of the name.
CREATE TABLE people_source_decisions (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    provider text NOT NULL CHECK (provider IN ('google_workspace', 'okta', 'entra')),
    account_id text NOT NULL CHECK (length(account_id) BETWEEN 1 AND 200),
    -- here: works here. left: has left. left_out: not a person of this company.
    decision text NOT NULL CHECK (decision IN ('here', 'left', 'left_out')),
    left_on date,
    -- The state the account was in when it was decided. "Works here" covers only that state.
    account_state text NOT NULL
        CHECK (account_state IN ('active', 'not_started', 'suspended', 'deleted')),
    decided_by_member_id text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    CHECK (left_on IS NULL OR decision = 'left')
);
CREATE INDEX people_source_decisions_latest
    ON people_source_decisions (workspace_id, provider, account_id, id DESC);

-- The reference a person had when they left, kept once they are linked to another account or source,
-- so the proof that the earlier access was removed is still found. Null while it has not changed.
ALTER TABLE policy_directory_person_departures ADD COLUMN roster_ref text;

CREATE FUNCTION keep_departure_roster_ref() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE policy_directory_person_departures
    SET roster_ref = OLD.external_ref
    WHERE workspace_id = OLD.workspace_id AND person_id = OLD.id AND roster_ref IS NULL;
    RETURN NULL;
END $$;
CREATE TRIGGER policy_directory_people_keep_departure_roster_ref
    AFTER UPDATE OF external_ref ON policy_directory_people
    FOR EACH ROW
    WHEN (OLD.external_ref IS NOT NULL AND OLD.external_ref IS DISTINCT FROM NEW.external_ref)
    EXECUTE FUNCTION keep_departure_roster_ref();

DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check,
        'people_source_changed', 'people_source_decided'
    );
END $$;
