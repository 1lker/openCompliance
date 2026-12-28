-- The assets a risk is about, chosen from the asset inventory. A row is a link that stands now; who
-- linked or unlinked an asset, and when, is an entry of the asset's own history, which the risk's history reads too. A link goes with
-- the asset when retention or an erasure deletes an account.
CREATE TABLE risk_assets (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    risk_id bigint NOT NULL,
    asset_id bigint NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    linked_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, risk_id, asset_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, asset_id) REFERENCES assets (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX risk_assets_by_asset ON risk_assets (workspace_id, asset_id, id);

ALTER TABLE asset_events DROP CONSTRAINT asset_events_event_check;
ALTER TABLE asset_events ADD CONSTRAINT asset_events_event_check CHECK (event IN (
    'appeared', 'renamed', 'changed', 'not_seen', 'removed', 'returned',
    'recorded', 'owner_assigned', 'scope_assigned', 'classified', 'described', 'review_scheduled',
    'retired', 'left_out_of_tests', 'tested_again', 'risk_linked', 'risk_unlinked'
));

CREATE INDEX asset_events_by_risk ON asset_events
    (workspace_id, (COALESCE(after->>'riskId', before->>'riskId')), id)
    WHERE event IN ('risk_linked', 'risk_unlinked');
