-- Comments on records (IAN-233): a conversation on a control, policy, risk, evidence request or
-- vendor, readable by every member who may read the record. A comment can mention members who
-- may read the record; an open mention is work in the mentioned member's My work until they
-- reply on the record or mark it done, and it is sent to them through the notification channels.
CREATE TABLE record_comments (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    record_kind text NOT NULL CHECK (record_kind IN (
        'control', 'policy', 'risk', 'evidence_request', 'vendor'
    )),
    record_id bigint NOT NULL CHECK (record_id > 0),
    author_member_id text NOT NULL CHECK (btrim(author_member_id) <> ''),
    request_id text NOT NULL CHECK (btrim(request_id) <> ''),
    body text NOT NULL CHECK (btrim(body) <> '' AND char_length(body) <= 4000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, author_member_id, request_id)
);

CREATE INDEX record_comments_record
    ON record_comments (workspace_id, record_kind, record_id, id DESC);

CREATE TABLE record_comment_mentions (
    workspace_id text NOT NULL,
    comment_id bigint NOT NULL,
    member_id text NOT NULL,
    -- The order the comment names its mentions in.
    position smallint NOT NULL CHECK (position BETWEEN 0 AND 9),
    done_at timestamptz,
    PRIMARY KEY (workspace_id, comment_id, member_id),
    UNIQUE (workspace_id, comment_id, position),
    FOREIGN KEY (workspace_id, comment_id) REFERENCES record_comments (workspace_id, id),
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);

CREATE INDEX record_comment_mentions_open
    ON record_comment_mentions (workspace_id, member_id, comment_id)
    WHERE done_at IS NULL;

-- A mention is sent through the per-member channels like any other notification.
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_event_check;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_event_check
    CHECK (event IN (
        'work_digest', 'collection_incomplete', 'connector_attention', 'check_failed',
        'policy_acknowledgement_reminder', 'policy_approval_requested', 'assignment',
        'approval_requested', 'approval_decided', 'auditor_follow_up', 'auditor_reply',
        'auditor_resolved', 'engagement_access', 'test', 'mention'
    ));
