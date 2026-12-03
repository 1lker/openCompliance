CREATE TYPE program_scope_status AS ENUM ('pending', 'active', 'retiring', 'retired');

CREATE TABLE program_scope_periods (
    workspace_id text NOT NULL,
    scope_entry_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    in_scope_from date NOT NULL CHECK (in_scope_from BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    entered_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    entered_by_member_id text NOT NULL,
    entry_reason text CHECK (length(entry_reason) BETWEEN 1 AND 2000),
    entry_request_id text,
    retired_on date CHECK (retired_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    retired_at timestamptz,
    retired_by_member_id text,
    retirement_reason text CHECK (length(retirement_reason) BETWEEN 1 AND 2000),
    retirement_request_id text,
    PRIMARY KEY (workspace_id, scope_entry_id, id),
    UNIQUE (workspace_id, entered_by_member_id, entry_request_id),
    UNIQUE (workspace_id, retired_by_member_id, retirement_request_id),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id),
    CHECK (retired_on IS NULL OR retired_on >= in_scope_from),
    CHECK (
        (retired_on IS NULL AND retired_at IS NULL AND retired_by_member_id IS NULL
            AND retirement_reason IS NULL AND retirement_request_id IS NULL)
        OR (retired_on IS NOT NULL AND retired_at IS NOT NULL AND retired_by_member_id IS NOT NULL
            AND retirement_reason IS NOT NULL AND retirement_request_id IS NOT NULL)
    ),
    CHECK ((entry_reason IS NULL) = (entry_request_id IS NULL))
);

CREATE UNIQUE INDEX program_scope_periods_one_open
    ON program_scope_periods (workspace_id, scope_entry_id) WHERE retired_on IS NULL;

INSERT INTO program_scope_periods (workspace_id, scope_entry_id, in_scope_from, entered_at, entered_by_member_id)
SELECT workspace_id, id, (created_at AT TIME ZONE 'UTC')::date, created_at, created_by_member_id
FROM program_scope_entries;

-- Every entry starts with one in-scope period from its creation day, whatever path inserts it.
CREATE FUNCTION program_scope_entry_first_period() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO program_scope_periods (workspace_id, scope_entry_id, in_scope_from, entered_at, entered_by_member_id)
    VALUES (NEW.workspace_id, NEW.id, (NEW.created_at AT TIME ZONE 'UTC')::date, NEW.created_at, NEW.created_by_member_id);
    RETURN NULL;
END
$$;

CREATE TRIGGER program_scope_entry_first_period
    AFTER INSERT ON program_scope_entries
    FOR EACH ROW EXECUTE FUNCTION program_scope_entry_first_period();

-- The single rule for scope membership: an entry is in scope on day D when one of its
-- periods starts on or before D and is not retired on or before D. A period of days is
-- covered when any of its days is in scope. Both bounds are inclusive UTC days.
CREATE FUNCTION program_scope_entry_in_scope(
    target_workspace_id text, target_entry_id bigint, period_start date, period_end date
) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM program_scope_periods period
        WHERE period.workspace_id = target_workspace_id
          AND period.scope_entry_id = target_entry_id
          AND period.in_scope_from <= period_end
          AND (period.retired_on IS NULL OR period.retired_on > period_start)
    )
$$;

CREATE FUNCTION program_scope_today() RETURNS date
LANGUAGE sql STABLE AS $$
    SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date
$$;

CREATE FUNCTION program_scope_entry_active(target_workspace_id text, target_entry_id bigint)
RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT program_scope_entry_in_scope(
        target_workspace_id, target_entry_id, program_scope_today(), program_scope_today()
    )
$$;

CREATE TABLE program_scope_entry_revisions (
    workspace_id text NOT NULL,
    scope_entry_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 1),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 1000),
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    revised_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, scope_entry_id, revision),
    UNIQUE (workspace_id, scope_entry_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id)
);

CREATE VIEW program_scope_entry_snapshots AS
SELECT workspace_id, id AS scope_entry_id, 1 AS revision, name, description,
       created_at AS revised_at, created_by_member_id AS revised_by_member_id
FROM program_scope_entries
UNION ALL
SELECT workspace_id, scope_entry_id, revision, name, description, revised_at, revised_by_member_id
FROM program_scope_entry_revisions;

CREATE VIEW program_scope_current_entries AS
SELECT entry.workspace_id, entry.id, entry.kind, snapshot.name, snapshot.description,
       entry.created_at, entry.created_by_member_id,
       snapshot.revision, snapshot.revised_at, snapshot.revised_by_member_id
FROM program_scope_entries entry
CROSS JOIN LATERAL (
    SELECT name, description, revision, revised_at, revised_by_member_id
    FROM program_scope_entry_snapshots snapshot
    WHERE (snapshot.workspace_id, snapshot.scope_entry_id) = (entry.workspace_id, entry.id)
    ORDER BY snapshot.revision DESC LIMIT 1
) snapshot;
