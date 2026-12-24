-- Every risk can carry the day its next review is due, and a record of each review. A review is its own row, not a
-- revision of the risk: a revision would supersede the risk's acceptance although nothing about the risk changed.
-- The newest row holds the date in force, and NULL there means no review is planned. Rows are never changed.
CREATE TABLE program_risk_reviews (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    risk_revision integer NOT NULL CHECK (risk_revision > 0),
    -- Revision 1 is held by the risk's original record.
    later_risk_revision integer GENERATED ALWAYS AS (NULLIF(risk_revision, 1)) STORED,
    -- 'scheduled' sets the date without a review.
    kind text NOT NULL CHECK (kind IN ('reviewed', 'scheduled')),
    note text CHECK (length(note) BETWEEN 1 AND 2000),
    next_review_on date CHECK (next_review_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(recorded_at)),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    PRIMARY KEY (workspace_id, id),
    -- A risk or a revision saved with a review date records it under its own request ID, which is unique per risk.
    UNIQUE (workspace_id, risk_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id, later_risk_revision)
        REFERENCES program_risk_revisions (workspace_id, risk_id, revision)
);

CREATE INDEX program_risk_reviews_risk ON program_risk_reviews (workspace_id, risk_id, id DESC);

-- Activity names the risk for both entries. The installed rules are extended, never restated.
DO $$
DECLARE
    installed text;
    review_kinds text := 'kind IN (''risk_reviewed'', ''risk_review_date_changed'')';
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR %s)',
                   installed, review_kinds);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_risk_acceptance_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_risk_acceptance_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_risk_acceptance_target_check
                    CHECK (CASE WHEN %s
                           THEN risk_id IS NOT NULL AND risk_acceptance_id IS NULL AND risk_lifecycle_event_id IS NULL
                           ELSE (%s) END)', review_kinds, installed);
END $$;
