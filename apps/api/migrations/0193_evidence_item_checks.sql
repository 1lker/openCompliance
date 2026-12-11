-- A pinned check revision on the control that is explicitly linked to one of its evidence items.
CREATE TABLE control_evidence_item_checks (
    workspace_id text NOT NULL,
    item_id bigint NOT NULL,
    control_id bigint NOT NULL,
    link_id bigint NOT NULL,
    linked_by_member_id text NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, item_id, link_id),
    UNIQUE (workspace_id, linked_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id, item_id)
        REFERENCES control_evidence_items (workspace_id, control_id, id),
    FOREIGN KEY (workspace_id, control_id, link_id)
        REFERENCES control_evidence_links (workspace_id, control_id, id)
);

CREATE INDEX control_evidence_item_checks_link
    ON control_evidence_item_checks (workspace_id, control_id, link_id);
