-- Policies on the public Trust Center. A row is one member's choice to show one policy to everyone;
-- without a row, or with a withdrawn one, nothing of the policy is public. The page shows only the
-- revision in force, read when the page is asked for, so a draft, a scheduled revision, a superseded
-- one and a retired policy are never there.
CREATE TABLE trust_center_policies (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    policy_id bigint NOT NULL,
    -- Names the policy in public addresses, so that they say nothing about the workspace's own numbering.
    id text NOT NULL CHECK (id ~ '^[a-z0-9_-]{1,64}$'),
    -- The revision the member had before them when they published. With automatic_updates false only
    -- this revision is shown.
    revision integer NOT NULL,
    -- Whether each later revision becomes public when it takes effect. No default: the member says it.
    automatic_updates boolean NOT NULL,
    public_summary text CHECK (length(public_summary) BETWEEN 1 AND 2000),
    published_by_member_id text NOT NULL,
    published_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    withdrawn_by_member_id text,
    withdrawn_at timestamptz,
    PRIMARY KEY (workspace_id, policy_id),
    UNIQUE (workspace_id, id),
    FOREIGN KEY (workspace_id, policy_id, revision)
        REFERENCES program_policy_publications (workspace_id, policy_id, revision),
    CHECK (num_nonnulls(withdrawn_by_member_id, withdrawn_at) IN (0, 2))
);

-- Keep the event kinds and target rules other migrations installed. The old target check requires
-- NULL policy fields for kinds it does not know, so branch before applying it.
DO $$
DECLARE
    previous_check text;
    previous_target text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_target
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_policy_target_check';

    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
         CHECK ((%s) OR kind IN (%L, %L, %L))',
        previous_check,
        'trust_center_policy_published', 'trust_center_policy_updated', 'trust_center_policy_withdrawn'
    );

    ALTER TABLE access_events DROP CONSTRAINT access_events_policy_target_check;
    EXECUTE format($target$
        ALTER TABLE access_events ADD CONSTRAINT access_events_policy_target_check CHECK (
            CASE WHEN kind IN (
                'trust_center_policy_published', 'trust_center_policy_updated', 'trust_center_policy_withdrawn'
            ) THEN policy_id IS NOT NULL AND policy_revision IS NOT NULL AND policy_revision > 0
                AND check_id IS NULL AND external_finding_id IS NULL
                AND audit_engagement_id IS NULL AND audit_item_id IS NULL
                AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
            ELSE (%s) END
        )
    $target$, previous_target);
END;
$$;
