-- Program risk closure & reopen lifecycle, and treatment plan item cancellation (IAN-835).

-- A. Current closure state on program_risks. Closing or reopening a risk preserves its full
-- assessment history and records an immutable lifecycle event below.
ALTER TABLE program_risks
    ADD COLUMN closed_at timestamptz CHECK (closed_at IS NULL OR isfinite(closed_at)),
    ADD COLUMN closed_by_member_id text,
    ADD COLUMN closed_reason text CHECK (closed_reason IS NULL OR length(closed_reason) BETWEEN 1 AND 2000),
    ADD CONSTRAINT program_risks_closure_columns_check
        CHECK (num_nonnulls(closed_at, closed_by_member_id, closed_reason) IN (0, 3)),
    ADD CONSTRAINT program_risks_closed_after_created_check
        CHECK (closed_at IS NULL OR closed_at >= created_at);

-- B. Immutable history of risk close and reopen transitions so History shows every closure and
-- reopen alongside risk revisions.
CREATE TABLE program_risk_lifecycle_events (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    risk_revision integer NOT NULL CHECK (risk_revision > 0),
    -- Revision 1 is held by the risk's original record.
    later_risk_revision integer GENERATED ALWAYS AS (NULLIF(risk_revision, 1)) STORED,
    kind text NOT NULL CHECK (kind IN ('closed', 'reopened')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(recorded_at)),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id, later_risk_revision)
        REFERENCES program_risk_revisions (workspace_id, risk_id, revision)
);

CREATE INDEX program_risk_lifecycle_events_risk
    ON program_risk_lifecycle_events (workspace_id, risk_id, id DESC);

-- C. Soft cancellation of risk treatment plan items (keeps immutable history while removing
-- cancelled items from open/overdue counts and active treatment plan rows).
ALTER TABLE program_risk_treatment_items
    ADD COLUMN cancelled_at timestamptz CHECK (cancelled_at IS NULL OR isfinite(cancelled_at)),
    ADD COLUMN cancelled_by_member_id text,
    ADD COLUMN cancel_request_id text CHECK (cancel_request_id IS NULL OR length(cancel_request_id) BETWEEN 1 AND 64),
    ADD CONSTRAINT program_risk_treatment_items_cancel_actor_request_key
        UNIQUE (workspace_id, cancelled_by_member_id, cancel_request_id),
    ADD CONSTRAINT program_risk_treatment_items_cancel_columns_check
        CHECK (num_nonnulls(cancelled_at, cancelled_by_member_id, cancel_request_id) IN (0, 3)),
    ADD CONSTRAINT program_risk_treatment_items_cancelled_after_created_check
        CHECK (cancelled_at IS NULL OR cancelled_at >= created_at);
