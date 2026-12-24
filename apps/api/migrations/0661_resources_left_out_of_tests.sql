-- A member may leave one cloud resource, such as a trial database, out of the tests, with a reason.
-- The decision is an entry of the resource's own history, so who decided, when and why stay there.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT conname INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'asset_events'::regclass AND contype = 'c'
      AND pg_get_expr(conbin, conrelid) LIKE '%review_scheduled%';
    EXECUTE format('ALTER TABLE asset_events DROP CONSTRAINT %I', installed);
END $$;
ALTER TABLE asset_events ADD CONSTRAINT asset_events_event_check CHECK (event IN (
    'appeared', 'renamed', 'changed', 'not_seen', 'removed', 'returned',
    'recorded', 'owner_assigned', 'scope_assigned', 'classified', 'described', 'review_scheduled',
    'retired', 'left_out_of_tests', 'tested_again'
));
ALTER TABLE asset_events ADD CONSTRAINT asset_events_left_out_reason CHECK (
    event <> 'left_out_of_tests'
    OR (member_id IS NOT NULL AND COALESCE(length(after->>'reason') BETWEEN 1 AND 2000, false))
);

-- The entry that leaves an asset out of the tests now; null while it is tested. It ends when a
-- member takes it back, and when the source lists the asset again after it was gone: what has the
-- same name then may be another resource.
CREATE FUNCTION asset_left_out_of_tests(p_workspace text, p_asset bigint)
RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN newest.event = 'left_out_of_tests' THEN newest.id END
    FROM (SELECT event.event, event.id FROM asset_events event
          WHERE (event.workspace_id, event.asset_id) = (p_workspace, p_asset)
            AND event.event IN ('left_out_of_tests', 'tested_again', 'returned')
          ORDER BY event.id DESC LIMIT 1) newest
$$;

-- The resources a run left out of one check, each with the decision it followed.
CREATE TABLE connector_check_left_out (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    asset_id bigint NOT NULL,
    event_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, check_id, asset_id),
    FOREIGN KEY (workspace_id, check_id)
        REFERENCES connector_check_records (workspace_id, check_id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, asset_id, event_id)
        REFERENCES asset_events (workspace_id, asset_id, id)
);
CREATE INDEX connector_check_left_out_event
    ON connector_check_left_out (workspace_id, asset_id, event_id);

-- Whether the run `later` left out a resource that the run `earlier` still tested.
CREATE FUNCTION connector_check_leaves_out_more(p_workspace text, p_later text, p_earlier text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_check_left_out later
        WHERE (later.workspace_id, later.check_id) = (p_workspace, p_later)
          AND NOT EXISTS (
              SELECT 1 FROM connector_check_left_out earlier
              WHERE (earlier.workspace_id, earlier.check_id, earlier.asset_id)
                  = (p_workspace, p_earlier, later.asset_id)))
$$;

-- As in 0600, and a run that no longer tested everything the failed run did proves nothing fixed:
-- the resource that failed may be the one left out.
CREATE OR REPLACE FUNCTION connector_check_fixed_by(workspace text, failure_check text)
RETURNS text LANGUAGE sql STABLE AS $$
    SELECT proof.id
    FROM connector_check_records failure_record
    JOIN checks failure
      ON (failure.workspace_id, failure.id) = (failure_record.workspace_id, failure_record.check_id)
    JOIN connector_check_records later
      ON (later.workspace_id, later.provider, later.rule_id, later.target_id)
       = (failure_record.workspace_id, failure_record.provider, failure_record.rule_id, failure_record.target_id)
    JOIN checks proof ON (proof.workspace_id, proof.id) = (later.workspace_id, later.check_id)
    WHERE failure_record.workspace_id = workspace AND failure_record.check_id = failure_check
      AND later.coverage = 'complete' AND proof.status = 'passed'
      AND proof.checked_at > failure.checked_at
      AND NOT connector_check_leaves_out_more(workspace, later.check_id, failure_check)
    ORDER BY proof.checked_at, proof.id
    LIMIT 1
$$;

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        installed, 'asset_left_out_of_tests', 'asset_tested_again'
    );
END $$;
