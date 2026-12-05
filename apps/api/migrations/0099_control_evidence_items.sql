-- The evidence a control asks for, item by item. An item attached from the shipped item set
-- keeps the shipped item's ID, the set version and the definition it was attached from, so a
-- newer set is offered as a difference and never changes the item by itself.
CREATE TABLE control_evidence_items (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_id bigint NOT NULL,
    library_item_id text,
    library_version integer CHECK (library_version > 0),
    library_definition jsonb,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, control_id, id),
    UNIQUE (workspace_id, control_id, library_item_id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    CHECK (num_nonnulls(library_item_id, library_version, library_definition) IN (0, 3))
);

-- Every change to an item is a new revision; the newest one is in force. An item is active,
-- not applicable (with the reason) or retired.
CREATE TABLE control_evidence_item_revisions (
    workspace_id text NOT NULL,
    item_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    definition jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'not_applicable', 'retired')),
    not_applicable_reason text,
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    -- The shipped item set version a library change was taken from; empty for the team's own edits.
    library_version integer CHECK (library_version > 0),
    PRIMARY KEY (workspace_id, item_id, revision),
    UNIQUE (workspace_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, item_id) REFERENCES control_evidence_items (workspace_id, id),
    CHECK ((status = 'not_applicable') = (not_applicable_reason IS NOT NULL))
);

-- A document version pinned to the control and linked to one of its items. The pin carries
-- the exact version, its digest and the date the document is evidence for.
CREATE TABLE control_evidence_item_documents (
    workspace_id text NOT NULL,
    item_id bigint NOT NULL,
    control_id bigint NOT NULL,
    pin_id bigint NOT NULL,
    document_id bigint NOT NULL,
    document_version integer NOT NULL,
    content_digest text NOT NULL,
    linked_by_member_id text NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, item_id, pin_id),
    FOREIGN KEY (workspace_id, control_id, item_id)
        REFERENCES control_evidence_items (workspace_id, control_id, id),
    FOREIGN KEY (workspace_id, control_id, pin_id, document_id, document_version, content_digest)
        REFERENCES control_document_pins (workspace_id, control_id, id, document_id, document_version, content_digest)
);

CREATE INDEX control_evidence_item_documents_pin ON control_evidence_item_documents (workspace_id, pin_id);
