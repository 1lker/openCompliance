-- Handing a member's owned work to new owners (IAN-103). One handover is one request of an
-- administrator: it is kept with its answer so an exact retry replays the answer, and every item it
-- handed over keeps its own record (from, to, by, when, reason) beside the owner change the item's
-- register records.
CREATE TABLE member_handovers (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    request_id text NOT NULL,
    from_member_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    result jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, member_id, request_id)
);

CREATE TABLE member_handover_items (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    handed_over_by_member_id text NOT NULL,
    request_id text NOT NULL,
    item_kind text NOT NULL
        CHECK (item_kind IN ('control', 'risk', 'evidence_request', 'remediation_task')),
    item_id bigint NOT NULL,
    parent_id bigint,
    from_member_id text NOT NULL,
    to_member_id text NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    handed_over_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, handed_over_by_member_id, request_id, item_kind, item_id),
    FOREIGN KEY (workspace_id, handed_over_by_member_id, request_id)
        REFERENCES member_handovers (workspace_id, member_id, request_id),
    CHECK (from_member_id <> to_member_id),
    CHECK ((item_kind = 'evidence_request') = (parent_id IS NOT NULL))
);

CREATE INDEX member_handover_items_item
    ON member_handover_items (workspace_id, item_kind, item_id);
