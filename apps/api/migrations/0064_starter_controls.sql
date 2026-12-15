CREATE TYPE control_adoption_source AS ENUM ('starter_library', 'import');

-- One operator request that created controls from the starter library or from an imported list.
CREATE TABLE control_adoptions (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source control_adoption_source NOT NULL,
    library_version integer CHECK (library_version > 0),
    owner_member_id text NOT NULL,
    -- Digest of the normalized request, so a replayed request ID can be compared with the original.
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, recorded_by_member_id, request_id),
    CHECK ((source = 'starter_library') = (library_version IS NOT NULL))
);

-- Each library entry offered by an adoption, adopted or not, and each imported control.
-- A library entry without a control was deliberately not adopted.
CREATE TABLE control_adoption_entries (
    workspace_id text NOT NULL,
    adoption_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    position integer NOT NULL CHECK (position >= 0),
    library_entry_id text CHECK (
        length(library_entry_id) BETWEEN 1 AND 64 AND library_entry_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
    ),
    -- The library entry as it was offered, the baseline for later library versions.
    library_entry jsonb CHECK (jsonb_typeof(library_entry) = 'object'),
    control_id bigint,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, adoption_id, position),
    UNIQUE (workspace_id, control_id),
    FOREIGN KEY (workspace_id, adoption_id) REFERENCES control_adoptions (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    CHECK ((library_entry_id IS NULL) = (library_entry IS NULL)),
    CHECK (library_entry_id IS NOT NULL OR control_id IS NOT NULL)
);

-- A library entry is adopted at most once per workspace.
CREATE UNIQUE INDEX control_adoption_entries_adopted
    ON control_adoption_entries (workspace_id, library_entry_id)
    WHERE library_entry_id IS NOT NULL AND control_id IS NOT NULL;

-- Library updates an operator applied to an adopted control, from a newer library version or
-- from a framework activated after adoption; the newest is its baseline.
CREATE TABLE starter_control_updates (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    library_version integer NOT NULL CHECK (library_version > 0),
    library_entry jsonb NOT NULL CHECK (jsonb_typeof(library_entry) = 'object'),
    control_revision integer NOT NULL CHECK (control_revision >= 2),
    -- Offered requirement mappings the operator did not take; they are not offered again.
    declined_requirements jsonb NOT NULL CHECK (jsonb_typeof(declined_requirements) = 'array'),
    -- Digest of the chosen fields and requirements, so a replayed request ID can be compared.
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id, control_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision)
);

CREATE INDEX starter_control_updates_latest
    ON starter_control_updates (workspace_id, control_id, id DESC);
