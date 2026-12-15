CREATE TYPE framework_pack_origin AS ENUM ('shipped', 'custom');

-- A pack version recorded in one workspace. Shipped packs are copied from the catalogue on first
-- activation; custom packs are imported by an operator and are never presented as official editions.
CREATE TABLE framework_packs (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    origin framework_pack_origin NOT NULL,
    framework text NOT NULL CHECK (
        length(framework) BETWEEN 1 AND 64 AND framework ~ '^[a-z0-9]+([._-][a-z0-9]+)*$'
    ),
    edition text NOT NULL CHECK (
        length(edition) BETWEEN 1 AND 32 AND edition ~ '^[a-z0-9]+([._-][a-z0-9]+)*$'
    ),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
    source_note text NOT NULL CHECK (length(source_note) BETWEEN 1 AND 2000),
    licence_note text NOT NULL CHECK (length(licence_note) BETWEEN 1 AND 2000),
    -- Free-text citation framework whose references this pack can resolve.
    legacy_framework control_framework,
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, origin, framework, edition),
    UNIQUE (workspace_id, recorded_by_member_id, request_id)
);

CREATE TABLE framework_pack_requirements (
    workspace_id text NOT NULL,
    pack_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    position integer NOT NULL CHECK (position >= 0),
    identifier text NOT NULL CHECK (length(identifier) BETWEEN 1 AND 64),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    parent_identifier text CHECK (length(parent_identifier) BETWEEN 1 AND 64),
    description text CHECK (length(description) BETWEEN 1 AND 2000),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, pack_id, identifier),
    UNIQUE (workspace_id, pack_id, position),
    FOREIGN KEY (workspace_id, pack_id) REFERENCES framework_packs (workspace_id, id),
    FOREIGN KEY (workspace_id, pack_id, parent_identifier)
        REFERENCES framework_pack_requirements (workspace_id, pack_id, identifier)
        DEFERRABLE INITIALLY DEFERRED
);

-- Append-only activation history; the newest entry is the current state.
CREATE TABLE framework_pack_activations (
    workspace_id text NOT NULL,
    pack_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    active boolean NOT NULL,
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, pack_id) REFERENCES framework_packs (workspace_id, id)
);

CREATE INDEX framework_pack_activations_latest
    ON framework_pack_activations (workspace_id, pack_id, id DESC);

-- Mappings survive pack deactivation; they cite the control revision current when mapped.
CREATE TABLE framework_requirement_mappings (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    requirement_id bigint NOT NULL,
    control_id bigint NOT NULL,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    mapped_by_member_id text NOT NULL,
    mapped_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, requirement_id, control_id),
    UNIQUE (workspace_id, mapped_by_member_id, request_id),
    FOREIGN KEY (workspace_id, requirement_id) REFERENCES framework_pack_requirements (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);

CREATE INDEX framework_requirement_mappings_control
    ON framework_requirement_mappings (workspace_id, control_id);
