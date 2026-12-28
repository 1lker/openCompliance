-- The framework figure of an audit that is over, kept as it was at the moment the audit is judged
-- before: the end of its period, or its closing when that came first. Deleting evidence later does not
-- take it away. A row without a figure says that it could no longer be worked out when it was looked at.
-- An audit that is opened again, or whose period or framework changes, gets another moment or
-- framework: its row no longer matches and is written anew when it is over again.
--
-- No foreign key names the audit or the framework: checking one locks that row, and a figure is written
-- by a deletion that holds the evidence lifecycle locks, which adding evidence to an audit takes after
-- the audit's row. Neither row is ever deleted on its own.
CREATE TABLE audit_engagement_figures (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    engagement_id text NOT NULL,
    pack_id bigint NOT NULL,
    decided_before timestamptz NOT NULL,
    figure jsonb,
    parts jsonb,
    kept_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, engagement_id),
    CHECK ((figure IS NULL) = (parts IS NULL))
);
