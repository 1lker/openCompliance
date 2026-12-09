-- Policy distribution, audience directory, acknowledgement rounds, point-in-time rosters,
-- and frozen audit engagement policy evidence (IAN-63, IAN-110).
-- Preserves all existing policy_acknowledgements, policy_acknowledgement_assignments,
-- and policy_acknowledgement_grants rows untouched.

-- 1. Minimal audience directory (auto-linked 1:1 with workspace_members, also holds HR/non-member people).
CREATE TABLE policy_directory_people (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    member_id text,
    external_ref text CHECK (length(external_ref) BETWEEN 1 AND 256),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 160),
    email text CHECK (length(email) BETWEEN 1 AND 254),
    department text CHECK (length(department) BETWEEN 1 AND 160),
    active boolean NOT NULL DEFAULT true,
    joined_on date NOT NULL DEFAULT (statement_timestamp() AT TIME ZONE 'UTC')::date,
    left_on date,
    left_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    CHECK (active OR (left_on IS NOT NULL AND left_at IS NOT NULL)),
    CHECK (NOT active OR (left_on IS NULL AND left_at IS NULL))
);

CREATE UNIQUE INDEX policy_directory_people_member
    ON policy_directory_people (workspace_id, member_id)
    WHERE member_id IS NOT NULL;

CREATE UNIQUE INDEX policy_directory_people_external_ref
    ON policy_directory_people (workspace_id, external_ref)
    WHERE external_ref IS NOT NULL;

CREATE INDEX policy_directory_people_workspace_active
    ON policy_directory_people (workspace_id, active, display_name, id);

-- 1b. Historical departure intervals for directory people (retained across re-joins so dated
-- rosters and past digests stay immutable).
CREATE TABLE policy_directory_person_departures (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    person_id bigint NOT NULL,
    left_on date NOT NULL,
    left_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    recorded_by_member_id text,
    rejoined_on date,
    rejoined_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    CHECK (num_nonnulls(rejoined_on, rejoined_at) IN (0, 2)),
    CHECK (rejoined_at IS NULL OR rejoined_at >= left_at)
);

CREATE UNIQUE INDEX policy_directory_person_departures_open
    ON policy_directory_person_departures (workspace_id, person_id)
    WHERE rejoined_at IS NULL;

CREATE INDEX policy_directory_person_departures_person
    ON policy_directory_person_departures (workspace_id, person_id, left_on, id);

-- 2. Audience groups with history-preserving memberships.
CREATE TABLE policy_audience_groups (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
    description text CHECK (length(description) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    archived_at timestamptz,
    PRIMARY KEY (workspace_id, id)
);

CREATE UNIQUE INDEX policy_audience_groups_active_name
    ON policy_audience_groups (workspace_id, lower(name))
    WHERE archived_at IS NULL;

CREATE TABLE policy_audience_group_members (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    group_id bigint NOT NULL,
    person_id bigint NOT NULL,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    added_by_member_id text NOT NULL,
    removed_at timestamptz,
    removed_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, group_id) REFERENCES policy_audience_groups (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    CHECK (num_nonnulls(removed_at, removed_by_member_id) IN (0, 2)),
    CHECK (removed_at IS NULL OR removed_at >= added_at)
);

CREATE UNIQUE INDEX policy_audience_group_members_active
    ON policy_audience_group_members (workspace_id, group_id, person_id)
    WHERE removed_at IS NULL;

CREATE INDEX policy_audience_group_members_person
    ON policy_audience_group_members (workspace_id, person_id, group_id)
    WHERE removed_at IS NULL;

-- 3. Directory and policy-specific exclusions with recorded reason and point-in-time intervals.
CREATE TABLE policy_directory_exclusions (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    person_id bigint NOT NULL,
    policy_id bigint,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    excluded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    excluded_by_member_id text NOT NULL,
    ended_at timestamptz,
    ended_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    FOREIGN KEY (workspace_id, policy_id) REFERENCES program_policies (workspace_id, id),
    CHECK (num_nonnulls(ended_at, ended_by_member_id) IN (0, 2)),
    CHECK (ended_at IS NULL OR ended_at >= excluded_at)
);

CREATE UNIQUE INDEX policy_directory_exclusions_active_workspace
    ON policy_directory_exclusions (workspace_id, person_id)
    WHERE policy_id IS NULL AND ended_at IS NULL;

CREATE UNIQUE INDEX policy_directory_exclusions_active_policy
    ON policy_directory_exclusions (workspace_id, person_id, policy_id)
    WHERE policy_id IS NOT NULL AND ended_at IS NULL;

-- 4. Policy distribution settings (configurable due window and optional periodic renewal cadence).
CREATE TABLE policy_distribution_settings (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    due_days integer CHECK (due_days IS NULL OR due_days > 0),
    renewal_interval_months integer CHECK (
        renewal_interval_months IS NULL OR renewal_interval_months > 0
    ),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, policy_id),
    FOREIGN KEY (workspace_id, policy_id) REFERENCES program_policies (workspace_id, id)
);

-- 5. Target audience rules on a policy (direct people and/or groups).
CREATE TABLE policy_audience_rules (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    target_kind text NOT NULL CHECK (target_kind IN ('group', 'person')),
    group_id bigint,
    person_id bigint,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    added_by_member_id text NOT NULL,
    removed_at timestamptz,
    removed_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, policy_id) REFERENCES program_policies (workspace_id, id),
    FOREIGN KEY (workspace_id, group_id) REFERENCES policy_audience_groups (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    CHECK (
        (target_kind = 'group' AND group_id IS NOT NULL AND person_id IS NULL)
        OR (target_kind = 'person' AND person_id IS NOT NULL AND group_id IS NULL)
    ),
    CHECK (num_nonnulls(removed_at, removed_by_member_id) IN (0, 2)),
    CHECK (removed_at IS NULL OR removed_at >= added_at)
);

CREATE UNIQUE INDEX policy_audience_rules_active_group
    ON policy_audience_rules (workspace_id, policy_id, group_id)
    WHERE group_id IS NOT NULL AND removed_at IS NULL;

CREATE UNIQUE INDEX policy_audience_rules_active_person
    ON policy_audience_rules (workspace_id, policy_id, person_id)
    WHERE person_id IS NOT NULL AND removed_at IS NULL;

-- 6. Distribution rounds (initial, material_revision auto-reissue, renewal, reissue).
CREATE TABLE policy_distribution_rounds (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    round_number integer NOT NULL CHECK (round_number > 0),
    trigger text NOT NULL CHECK (trigger IN ('initial', 'material_revision', 'renewal', 'reissue')),
    revision_digest text NOT NULL CHECK (revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    due_days integer CHECK (due_days IS NULL OR due_days > 0),
    due_on date NOT NULL,
    next_renewal_on date,
    issued_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    issued_by_member_id text NOT NULL,
    request_id text NOT NULL,
    request_fingerprint text CHECK (
        request_fingerprint IS NULL OR request_fingerprint ~ '^sha256:[0-9a-f]{64}$'
    ),
    closed_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, policy_id, round_number),
    UNIQUE (workspace_id, policy_id, issued_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id, revision)
        REFERENCES program_policy_publications (workspace_id, policy_id, revision),
    CHECK (next_renewal_on IS NULL OR next_renewal_on > (issued_at AT TIME ZONE 'UTC')::date)
);

CREATE INDEX policy_distribution_rounds_policy_rev
    ON policy_distribution_rounds (workspace_id, policy_id, revision, round_number DESC);

-- Open distribution rounds currently active against the policy's in-force revision.
-- An open round follows minor revisions that take effect after `round.revision` (whether
-- immediate or future-dated) as long as no non-minor (material) revision took effect after it.
CREATE VIEW policy_distribution_active_rounds AS
SELECT rd.workspace_id,
       rd.id AS round_id,
       rd.policy_id,
       rd.revision AS round_revision,
       lifecycle.revision AS active_revision,
       rd.round_number
FROM policy_distribution_rounds rd
JOIN program_policies policy
  ON (policy.workspace_id, policy.id) = (rd.workspace_id, rd.policy_id)
JOIN program_policy_revision_lifecycle lifecycle
  ON (lifecycle.workspace_id, lifecycle.policy_id) = (rd.workspace_id, rd.policy_id)
 AND lifecycle.state = 'in_force'
JOIN program_policy_publications pub
  ON (pub.workspace_id, pub.policy_id, pub.revision)
     = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
WHERE rd.closed_at IS NULL
  AND policy.retired_at IS NULL
  AND pub.effective_from <= (statement_timestamp() AT TIME ZONE 'UTC')::date
  AND lifecycle.revision >= rd.revision
  AND NOT EXISTS (
      SELECT 1
      FROM program_policy_publications mp
      JOIN program_policy_revisions md
        ON (md.workspace_id, md.policy_id, md.revision)
           = (mp.workspace_id, mp.policy_id, mp.revision)
      WHERE mp.workspace_id = rd.workspace_id
        AND mp.policy_id = rd.policy_id
        AND mp.revision > rd.revision
        AND mp.revision <= lifecycle.revision
        AND mp.effective_from <= (statement_timestamp() AT TIME ZONE 'UTC')::date
        AND md.change_class IS DISTINCT FROM 'minor'
  );

-- 7. Additive nullable columns on existing 0042 tables (zero mutation of existing rows).
ALTER TABLE policy_acknowledgement_assignments
    ADD COLUMN round_id bigint,
    ADD COLUMN due_on date,
    ADD FOREIGN KEY (workspace_id, round_id)
        REFERENCES policy_distribution_rounds (workspace_id, id);

CREATE INDEX policy_acknowledgement_assignments_round
    ON policy_acknowledgement_assignments (workspace_id, round_id, id DESC)
    WHERE round_id IS NOT NULL;

ALTER TABLE policy_acknowledgement_grants
    ADD COLUMN round_id bigint,
    ADD FOREIGN KEY (workspace_id, round_id)
        REFERENCES policy_distribution_rounds (workspace_id, id);

-- Replace unconditional unique(workspace_id, recipient_member_id, policy_id, revision)
-- dynamically (PostgreSQL NAMEDATALEN=64 truncates auto-generated names at 63 chars)
-- with two partial unique indexes so legacy (round_id IS NULL) keeps exact behavior
-- and renewal rounds (round_id IS NOT NULL) can open fresh grants on the same revision
-- without altering prior recorded assignments or acknowledgements.
DO $$
DECLARE
    constraint_name text;
BEGIN
    SELECT conname INTO constraint_name
    FROM pg_constraint
    WHERE conrelid = 'policy_acknowledgement_grants'::regclass
      AND contype = 'u';
    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE policy_acknowledgement_grants DROP CONSTRAINT %I', constraint_name);
    END IF;
END $$;

CREATE UNIQUE INDEX policy_acknowledgement_grants_legacy_unique
    ON policy_acknowledgement_grants (workspace_id, recipient_member_id, policy_id, revision)
    WHERE round_id IS NULL;

CREATE UNIQUE INDEX policy_acknowledgement_grants_round_unique
    ON policy_acknowledgement_grants (workspace_id, recipient_member_id, round_id)
    WHERE round_id IS NOT NULL;

ALTER TABLE policy_acknowledgements
    ADD COLUMN acknowledged_revision integer CHECK (acknowledged_revision > 0),
    ADD COLUMN acknowledged_revision_digest text CHECK (
        acknowledged_revision_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    ADD CHECK ((acknowledged_revision IS NULL) = (acknowledged_revision_digest IS NULL));

-- 8. Immutable-history recipient rows in each distribution round.
CREATE TABLE policy_distribution_recipients (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    round_id bigint NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    person_id bigint NOT NULL,
    member_id text,
    person_display_name text NOT NULL CHECK (length(person_display_name) BETWEEN 1 AND 160),
    person_email text,
    source_kind text NOT NULL CHECK (source_kind IN ('group', 'direct')),
    source_group_id bigint,
    source_group_name text,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    added_reason text NOT NULL CHECK (added_reason IN ('initial_snapshot', 'joiner_added', 'manual_addition', 'reassignment')),
    due_on date NOT NULL,
    assignment_id bigint,
    acknowledged_at timestamptz,
    acknowledged_revision_digest text CHECK (acknowledged_revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    closed_state text CHECK (closed_state IN ('excluded', 'not_required')),
    closed_cause text CHECK (closed_cause IN ('excluded', 'leaver', 'reassigned')),
    closed_reason text CHECK (length(closed_reason) BETWEEN 1 AND 2000),
    closed_at timestamptz,
    closed_by_member_id text,
    last_reminded_at timestamptz,
    reminder_count integer NOT NULL DEFAULT 0 CHECK (reminder_count >= 0),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, round_id, person_id),
    FOREIGN KEY (workspace_id, round_id) REFERENCES policy_distribution_rounds (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    FOREIGN KEY (workspace_id, assignment_id) REFERENCES policy_acknowledgement_assignments (workspace_id, id),
    CHECK (
        (source_kind = 'group' AND source_group_id IS NOT NULL AND source_group_name IS NOT NULL)
        OR (source_kind = 'direct' AND source_group_id IS NULL AND source_group_name IS NULL)
    ),
    CHECK ((acknowledged_at IS NULL) = (acknowledged_revision_digest IS NULL)),
    CHECK (num_nonnulls(closed_state, closed_cause, closed_reason, closed_at) IN (0, 4)),
    CHECK (
        closed_state IS NULL
        OR (closed_state = 'excluded' AND closed_cause = 'excluded')
        OR (closed_state = 'not_required' AND closed_cause IN ('leaver', 'reassigned'))
    ),
    CHECK (NOT (acknowledged_at IS NOT NULL AND closed_state IS NOT NULL))
);

CREATE INDEX policy_distribution_recipients_round_due
    ON policy_distribution_recipients (workspace_id, round_id, due_on, id);

CREATE INDEX policy_distribution_recipients_open_overdue
    ON policy_distribution_recipients (workspace_id, due_on, policy_id, round_id)
    WHERE acknowledged_at IS NULL AND closed_state IS NULL;

CREATE INDEX policy_distribution_recipients_assignment
    ON policy_distribution_recipients (workspace_id, assignment_id)
    WHERE assignment_id IS NOT NULL;

-- 8b. Reopening history for previously closed (`not_required`) recipient rows re-enrolled into an
-- open round, preserving prior due dates and closure metadata for point-in-time roster queries.
CREATE TABLE policy_distribution_recipient_reopenings (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    recipient_id bigint NOT NULL,
    prior_due_on date NOT NULL,
    new_due_on date NOT NULL,
    prior_closed_state text NOT NULL CHECK (prior_closed_state IN ('not_required')),
    prior_closed_reason text NOT NULL CHECK (length(prior_closed_reason) BETWEEN 1 AND 2000),
    prior_closed_at timestamptz NOT NULL,
    reopened_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, recipient_id)
        REFERENCES policy_distribution_recipients (workspace_id, id)
);

CREATE INDEX policy_distribution_recipient_reopenings_recipient
    ON policy_distribution_recipient_reopenings (workspace_id, recipient_id, reopened_at, id);

-- 9. Snapshot and recipient audit log for each round.
CREATE TABLE policy_distribution_events (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    round_id bigint NOT NULL,
    recipient_id bigint,
    kind text NOT NULL CHECK (kind IN (
        'round_issued', 'joiner_added', 'leaver_closed', 'recipient_excluded',
        'exclusion_lifted', 'recipient_reassigned', 'recipient_reminded', 'recipient_acknowledged'
    )),
    detail text CHECK (length(detail) BETWEEN 1 AND 2000),
    actor_member_id text,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, round_id) REFERENCES policy_distribution_rounds (workspace_id, id),
    FOREIGN KEY (workspace_id, recipient_id) REFERENCES policy_distribution_recipients (workspace_id, id)
);

CREATE INDEX policy_distribution_events_round
    ON policy_distribution_events (workspace_id, round_id, id DESC);

-- 9b. Idempotency log for mutating audience and distribution POST actions.
CREATE TABLE policy_distribution_requests (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    actor_member_id text NOT NULL,
    scope_kind text NOT NULL CHECK (scope_kind IN (
        'reassign', 'remind',
        'create_person', 'create_group', 'add_group_members',
        'mark_person_left', 'create_exclusion', 'end_exclusion',
        'add_round_recipients'
    )),
    request_id text NOT NULL,
    request_fingerprint text NOT NULL CHECK (request_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    response_json jsonb NOT NULL CHECK (jsonb_typeof(response_json) = 'object'),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, actor_member_id, scope_kind, request_id)
);

-- 10. Trigger: when a workspace member is deactivated in identity, mark their directory person left
-- and close open-round unacknowledged recipients as not_required ("Person left the workspace")
-- without altering any already-recorded policy_acknowledgements.
CREATE FUNCTION policy_directory_close_leaver_on_deactivate() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    target_person_id bigint;
    effective_left_on date;
    effective_left_at timestamptz;
    left_day date := (NEW.deactivated_at AT TIME ZONE 'UTC')::date;
    rec record;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.deactivated_at IS NOT NULL THEN
        RETURN NEW;
    END IF;

    UPDATE policy_directory_people
    SET active = false,
        left_on = COALESCE(left_on, left_day),
        left_at = COALESCE(left_at, NEW.deactivated_at),
        updated_at = NEW.deactivated_at
    WHERE workspace_id = NEW.workspace_id
      AND member_id = NEW.member_id
      AND active = true
    RETURNING id, left_on, left_at
    INTO target_person_id, effective_left_on, effective_left_at;

    IF target_person_id IS NULL THEN
        SELECT id, left_on, left_at
        INTO target_person_id, effective_left_on, effective_left_at
        FROM policy_directory_people
        WHERE workspace_id = NEW.workspace_id
          AND member_id = NEW.member_id;
    END IF;

    IF target_person_id IS NULL THEN
        INSERT INTO policy_directory_people
            (workspace_id, member_id, display_name, email, active, joined_on,
             left_on, left_at, updated_at)
        VALUES (
            NEW.workspace_id,
            NEW.member_id,
            left(COALESCE(NULLIF(btrim(NEW.display_name), ''), NEW.member_id), 160),
            NEW.contact_email,
            false,
            COALESCE((NEW.created_at AT TIME ZONE 'UTC')::date, left_day),
            left_day,
            NEW.deactivated_at,
            NEW.deactivated_at
        )
        ON CONFLICT (workspace_id, member_id) WHERE member_id IS NOT NULL DO NOTHING
        RETURNING id, left_on, left_at
        INTO target_person_id, effective_left_on, effective_left_at;
    END IF;

    IF target_person_id IS NOT NULL THEN
        INSERT INTO policy_directory_person_departures
            (workspace_id, person_id, left_on, left_at, reason, recorded_by_member_id)
        VALUES (
            NEW.workspace_id,
            target_person_id,
            COALESCE(effective_left_on, left_day),
            COALESCE(effective_left_at, NEW.deactivated_at),
            'Person left the workspace',
            NEW.deactivated_by_member_id
        )
        ON CONFLICT (workspace_id, person_id) WHERE rejoined_at IS NULL DO NOTHING;

        FOR rec IN
            UPDATE policy_distribution_recipients r
            SET closed_state = 'not_required',
                closed_cause = 'leaver',
                closed_reason = 'Person left the workspace',
                closed_at = NEW.deactivated_at
            WHERE r.workspace_id = NEW.workspace_id
              AND r.person_id = target_person_id
              AND r.acknowledged_at IS NULL
              AND r.closed_state IS NULL
              AND EXISTS (
                  SELECT 1
                  FROM policy_distribution_rounds rd
                  WHERE (rd.workspace_id, rd.id) = (r.workspace_id, r.round_id)
                    AND rd.closed_at IS NULL
              )
            RETURNING r.id, r.round_id, r.assignment_id
        LOOP
            IF rec.assignment_id IS NOT NULL THEN
                DELETE FROM policy_acknowledgement_grants g
                WHERE g.workspace_id = NEW.workspace_id
                  AND g.assignment_id = rec.assignment_id
                  AND g.round_id IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM policy_acknowledgements ack
                      WHERE (ack.workspace_id, ack.assignment_id)
                            = (g.workspace_id, g.assignment_id)
                  );
            END IF;
            INSERT INTO policy_distribution_events
                (workspace_id, round_id, recipient_id, kind, detail, recorded_at)
            VALUES (
                NEW.workspace_id, rec.round_id, rec.id, 'leaver_closed',
                'Person left the workspace', NEW.deactivated_at
            );
        END LOOP;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER workspace_member_profiles_close_policy_leaver
    AFTER INSERT OR UPDATE OF deactivated_at ON workspace_member_profiles
    FOR EACH ROW
    WHEN (NEW.deactivated_at IS NOT NULL)
    EXECUTE FUNCTION policy_directory_close_leaver_on_deactivate();

-- 10b. Trigger: when a deactivated workspace member is reactivated in identity
-- (deactivated_at cleared from NOT NULL to NULL), immediately reactivate their
-- directory person and close their open departure interval so dated rosters,
-- active-people pickers, and newly issued rounds see the re-joiner at once while
-- leaving manual and HR leavers (whose deactivated_at was never set) untouched.
CREATE FUNCTION policy_directory_reactivate_on_member_restore() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    target_person_id bigint;
    effective_rejoined_at timestamptz;
BEGIN
    effective_rejoined_at := CASE
        WHEN NEW.created_at IS NOT NULL
         AND NEW.created_at IS DISTINCT FROM OLD.created_at
         AND NEW.created_at >= OLD.deactivated_at
        THEN NEW.created_at
        ELSE statement_timestamp()
    END;

    UPDATE policy_directory_people
    SET active = true,
        left_on = NULL,
        left_at = NULL,
        display_name = left(COALESCE(NULLIF(btrim(NEW.display_name), ''), NEW.member_id), 160),
        email = COALESCE(NEW.contact_email, email),
        updated_at = effective_rejoined_at
    WHERE workspace_id = NEW.workspace_id
      AND member_id = NEW.member_id
    RETURNING id
    INTO target_person_id;

    IF target_person_id IS NOT NULL THEN
        UPDATE policy_directory_person_departures
        SET rejoined_on = (GREATEST(left_at, effective_rejoined_at) AT TIME ZONE 'UTC')::date,
            rejoined_at = GREATEST(left_at, effective_rejoined_at)
        WHERE workspace_id = NEW.workspace_id
          AND person_id = target_person_id
          AND rejoined_at IS NULL;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER workspace_member_profiles_reactivate_policy_person
    AFTER UPDATE OF deactivated_at ON workspace_member_profiles
    FOR EACH ROW
    WHEN (OLD.deactivated_at IS NOT NULL AND NEW.deactivated_at IS NULL)
    EXECUTE FUNCTION policy_directory_reactivate_on_member_restore();

-- 11. Audit engagement explicit frozen-at-selection policy versions (IAN-110).
CREATE TABLE audit_engagement_policy_versions (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    revision_digest text NOT NULL CHECK (revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    title text NOT NULL,
    content text NOT NULL,
    effective_from date NOT NULL,
    superseded_on date,
    approval jsonb NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    selected_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, policy_id, revision),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, policy_id, revision)
        REFERENCES program_policy_publications (workspace_id, policy_id, revision)
);

-- 12. Audit engagement frozen-at-selection dated acknowledgement rosters (IAN-110).
CREATE TABLE audit_engagement_policy_rosters (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    round_id bigint,
    round_number integer CHECK (round_number > 0),
    as_of_on date NOT NULL,
    policy_title text NOT NULL,
    effective_from date NOT NULL,
    superseded_on date,
    revision_digest text NOT NULL CHECK (revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    roster_digest text NOT NULL CHECK (roster_digest ~ '^sha256:[0-9a-f]{64}$'),
    counts jsonb NOT NULL,
    rows jsonb NOT NULL CHECK (jsonb_typeof(rows) = 'array'),
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    selected_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, policy_id, revision)
        REFERENCES program_policy_publications (workspace_id, policy_id, revision),
    FOREIGN KEY (workspace_id, round_id) REFERENCES policy_distribution_rounds (workspace_id, id)
);

CREATE UNIQUE INDEX audit_engagement_policy_rosters_unique
    ON audit_engagement_policy_rosters (
        workspace_id, engagement_id, policy_id, revision, as_of_on, COALESCE(round_id, 0)
    );

-- 13. Extend audit_engagement_feedback for policy version and policy roster targets.
DO $$
DECLARE
    constraint_name text;
BEGIN
    SELECT conname INTO constraint_name
    FROM pg_constraint
    WHERE conrelid = 'audit_engagement_feedback'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%num_nonnulls(check_id, finding_id, manual_evidence_id)%';
    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE audit_engagement_feedback DROP CONSTRAINT %I', constraint_name);
    END IF;
END $$;

ALTER TABLE audit_engagement_feedback
    ADD COLUMN policy_id bigint,
    ADD COLUMN policy_revision integer CHECK (policy_revision > 0),
    ADD COLUMN policy_roster_id bigint,
    ADD CONSTRAINT audit_engagement_feedback_target_exactly_one CHECK (
        num_nonnulls(check_id, finding_id, manual_evidence_id, policy_id, policy_roster_id) = 1
    ),
    ADD CONSTRAINT audit_engagement_feedback_policy_pair CHECK (
        (policy_id IS NULL) = (policy_revision IS NULL)
    ),
    ADD FOREIGN KEY (workspace_id, policy_id, policy_revision)
        REFERENCES program_policy_publications (workspace_id, policy_id, revision),
    ADD FOREIGN KEY (workspace_id, engagement_id, policy_roster_id)
        REFERENCES audit_engagement_policy_rosters (workspace_id, engagement_id, id);

-- 14. Restate notification_deliveries_event_check (from 0068) with policy acknowledgement reminders.
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_event_check;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_event_check
    CHECK (event IN ('work_digest', 'collection_incomplete', 'test', 'policy_acknowledgement_reminder'));

-- 15. Restate access_events_kind_check (from 0164) with every kind on main plus policy distribution
-- and audit policy inspection events.
ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read',
    'evidence_exported', 'oidc_identity_linked', 'github_evidence_captured',
    'github_window_collected', 'github_schedule_configured', 'github_remediation_assigned',
    'github_remediation_verified', 'review_read', 'review_disposition_recorded',
    'review_follow_up_opened', 'review_follow_up_responded', 'review_follow_up_resolved',
    'external_finding_read', 'external_finding_created', 'external_report_recorded',
    'audit_engagement_read', 'audit_engagement_created', 'audit_engagement_revoked',
    'audit_check_read', 'audit_report_read', 'audit_feedback_read', 'audit_feedback_recorded',
    'audit_handoff_exported', 'audit_manual_evidence_read', 'control_created', 'control_revised',
    'control_evidence_attached', 'control_manual_evidence_recorded',
    'applicability_statement_exported', 'audit_applicability_statement_read',
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected',
    'check_exception_retest_linked', 'audit_github_window_sample_pinned',
    'control_evidence_requested', 'control_evidence_submitted',
    'control_evidence_submission_reviewed', 'control_evidence_request_reassigned',
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged', 'member_added',
    'member_role_changed', 'example_role_switched', 'document_uploaded', 'document_downloaded',
    'document_access_denied', 'check_draft_generated', 'check_draft_edited',
    'check_draft_approved', 'check_draft_dismissed', 'connector_scope_changed',
    'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened',
    'external_report_file_downloaded', 'audit_vendor_read', 'audit_vendor_revisions_read',
    'handoff_signing_key_created', 'handoff_signing_key_rotated', 'github_repository_selected',
    'github_repository_out_of_scope', 'google_workspace_consented', 'google_workspace_collected',
    'google_workspace_disconnected', 'google_schedule_configured', 'google_roster_changed',
    'google_cloud_schedule_configured', 'email_domain_added', 'email_domain_removed',
    'email_domain_schedule_changed', 'audit_engagement_assurance_set', 'azure_schedule_configured',
    'policy_control_linked', 'policy_control_unlinked', 'aws_schedule_configured',
    'entra_schedule_configured', 'okta_collected', 'okta_roster_changed',
    'okta_schedule_configured', 'api_token_created', 'api_token_revoked', 'api_token_refused',
    'api_token_status_read', 'rippling_collected', 'rippling_schedule_configured',
    'audit_engagement_evidence_added', 'control_evidence_request_due_date_changed',
    'custom_rule_created', 'api_token_result_pushed', 'test_setting_changed',
    'risk_acceptance_proposed', 'risk_acceptance_approved', 'risk_acceptance_rejected',
    'sign_in_throttled', 'oidc_policy_invalidated',
    'dsr_created', 'dsr_updated', 'dsr_identity_updated', 'dsr_clock_paused',
    'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed', 'dsr_anonymised',
    'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated', 'audit_dsr_read',
    'trust_center_document_published', 'trust_center_document_withdrawn',
    'trust_center_settings_updated',
    'audit_incident_read', 'incident_breach_updated', 'incident_closed',
    'incident_created', 'incident_engagement_pinned', 'incident_engagement_unpinned',
    'incident_state_changed', 'incident_timeline_recorded', 'incident_updated',
    'change_record_created', 'change_record_submitted', 'change_record_approved',
    'change_record_rejected', 'change_record_implemented', 'change_record_closed',
    'change_record_imported', 'change_record_settings_updated', 'api_token_change_recorded',
    'processing_activity_created', 'processing_activity_revised', 'processing_activity_reviewed',
    'processing_dpia_screened', 'processing_dpia_recorded', 'processing_register_exported',
    'audit_processing_export_selected', 'audit_processing_export_removed',
    'audit_processing_export_read',
    'vulnerability_created', 'vulnerability_updated', 'vulnerability_fixed',
    'vulnerability_reopened', 'vulnerability_acceptance_proposed',
    'vulnerability_acceptance_approved', 'vulnerability_acceptance_rejected',
    'vulnerability_false_positive_proposed', 'vulnerability_false_positive_confirmed',
    'vulnerability_false_positive_rejected', 'vulnerability_policy_updated',
    'vulnerability_imported', 'vulnerability_reviewer_selected',
    'vulnerability_reviewer_unselected',
    'audit_internal_audit_read', 'audit_management_review_read', 'audit_nonconformity_read',
    'governance_cadence_updated', 'internal_audit_created',
    'internal_audit_finding_recorded', 'internal_audit_revised',
    'management_review_completed', 'management_review_created', 'management_review_revised',
    'nonconformity_created', 'nonconformity_effectiveness_reviewed',
    'nonconformity_revised',
    'remediation_closed_without_proof',
    'installation_identity_confirmed', 'restore_drill_recorded',
    'jumpcloud_connected', 'jumpcloud_disconnected', 'jumpcloud_collected',
    'jumpcloud_schedule_configured',
    'supabase_collected', 'supabase_schedule_configured',
    'vercel_collected', 'vercel_schedule_configured',
    'cloudflare_collected', 'cloudflare_schedule_configured',
    'netlify_collected', 'netlify_schedule_configured',
    'heroku_connected', 'heroku_disconnected', 'heroku_collected', 'heroku_schedule_configured',
    'render_connected', 'render_disconnected', 'render_collected', 'render_schedule_configured',
    'digitalocean_connected', 'digitalocean_disconnected', 'digitalocean_collected',
    'digitalocean_schedule_configured',
    'mongodb_atlas_connected', 'mongodb_atlas_disconnected', 'mongodb_atlas_collected',
    'mongodb_atlas_schedule_configured',
    'intune_collected', 'intune_schedule_configured',
    'jamf_pro_collected', 'jamf_pro_schedule_configured',
    'azure_devops_connected', 'azure_devops_disconnected', 'azure_devops_collected',
    'azure_devops_schedule_configured', 'azure_devops_repository_decided',
    'azure_devops_retrospective_approved',
    'bitbucket_connected', 'bitbucket_disconnected', 'bitbucket_collected',
    'bitbucket_schedule_configured', 'bitbucket_repository_decided',
    'bitbucket_retrospective_approved', 'bitbucket_manual_evidence_recorded',
    'gitlab_connected', 'gitlab_disconnected', 'gitlab_collected',
    'gitlab_schedule_configured', 'gitlab_project_decided', 'gitlab_retrospective_approved',
    'prowler_scan_imported', 'prowler_import_settings_updated',
    'prowler_framework_suggestion_decided', 'prowler_scan_source_downloaded',
    'crowdstrike_falcon_collected', 'crowdstrike_falcon_schedule_configured',
    'microsoft_defender_endpoint_collected', 'microsoft_defender_endpoint_schedule_configured',
    'policy_distribution_settings_updated', 'policy_distribution_round_created',
    'policy_acknowledgement_reassigned', 'policy_acknowledgement_reminded',
    'policy_audience_group_updated', 'policy_directory_exclusion_recorded',
    'audit_policy_read', 'audit_policy_roster_read', 'audit_policy_access_denied'
));

-- 16. Tighten access_events_policy_target_check (from 0093) for new policy and audit policy events.
ALTER TABLE access_events DROP CONSTRAINT access_events_policy_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_policy_target_check CHECK (
    CASE WHEN kind IN (
        'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
        'policy_acknowledgement_assigned', 'policy_acknowledged',
        'policy_distribution_round_created', 'policy_acknowledgement_reassigned',
        'policy_acknowledgement_reminded'
    )
    THEN policy_id IS NOT NULL AND policy_revision > 0 AND policy_revision IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
    WHEN kind IN ('policy_distribution_settings_updated', 'policy_directory_exclusion_recorded')
    THEN policy_revision IS NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
    WHEN kind IN ('policy_control_linked', 'policy_control_unlinked')
    THEN policy_id IS NOT NULL AND policy_revision > 0 AND policy_revision IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
         AND applicability_statement_id IS NULL
    WHEN kind IN ('audit_policy_read', 'audit_policy_roster_read', 'audit_policy_access_denied')
    THEN audit_engagement_id IS NOT NULL AND check_id IS NULL AND external_finding_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND ((policy_id IS NULL AND policy_revision IS NULL)
              OR (policy_id IS NOT NULL AND policy_revision IS NOT NULL AND policy_revision > 0))
    ELSE policy_id IS NULL AND policy_revision IS NULL
    END
);
