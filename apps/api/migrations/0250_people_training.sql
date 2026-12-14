-- Security awareness and other trainings (IAN-108): a training an operator writes with a link or a
-- video to the material they host themselves, assigned to everyone in the people directory, to
-- groups or to single people, and the dated completion of each person, with who recorded it.
-- No training content is hosted here, and a completion stores a date and an optional reference
-- only.

CREATE TABLE trainings (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
    created_by_member_id text NOT NULL CHECK (btrim(created_by_member_id) <> ''),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    title text NOT NULL CHECK (btrim(title) <> '' AND length(title) <= 160),
    description text CHECK (
        description IS NULL OR (btrim(description) <> '' AND length(description) <= 2000)
    ),
    -- Where the material is: a page or a video the team hosts, opened in a new tab.
    material_kind text NOT NULL CHECK (material_kind IN ('link', 'video')),
    material_url text NOT NULL CHECK (
        material_url ~ '^https?://[^[:space:]]+$' AND length(material_url) <= 2048
    ),
    -- Days a newly assigned person has to complete it.
    due_days integer NOT NULL CHECK (due_days BETWEEN 1 AND 365),
    -- Months after a completion when it is due again; null when it is completed once.
    renewal_months integer CHECK (renewal_months IS NULL OR renewal_months BETWEEN 1 AND 60),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL CHECK (btrim(updated_by_member_id) <> ''),
    archived_at timestamptz,
    archived_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (num_nonnulls(archived_at, archived_by_member_id) IN (0, 2))
);

CREATE UNIQUE INDEX trainings_active_title
    ON trainings (workspace_id, lower(title))
    WHERE archived_at IS NULL;

-- Who a training is assigned to: everyone in the directory, a group, or one person. A removed
-- target keeps its row, so the history of an assignment stays readable.
CREATE TABLE training_audience (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    training_id bigint NOT NULL,
    target_kind text NOT NULL CHECK (target_kind IN ('everyone', 'group', 'person')),
    group_id bigint,
    person_id bigint,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    added_by_member_id text NOT NULL CHECK (btrim(added_by_member_id) <> ''),
    removed_at timestamptz,
    removed_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, training_id) REFERENCES trainings (workspace_id, id),
    FOREIGN KEY (workspace_id, group_id) REFERENCES policy_audience_groups (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    CHECK (
        (target_kind = 'everyone' AND group_id IS NULL AND person_id IS NULL)
        OR (target_kind = 'group' AND group_id IS NOT NULL AND person_id IS NULL)
        OR (target_kind = 'person' AND person_id IS NOT NULL AND group_id IS NULL)
    ),
    CHECK (num_nonnulls(removed_at, removed_by_member_id) IN (0, 2)),
    CHECK (removed_at IS NULL OR removed_at >= added_at)
);

CREATE UNIQUE INDEX training_audience_active_everyone
    ON training_audience (workspace_id, training_id)
    WHERE target_kind = 'everyone' AND removed_at IS NULL;

CREATE UNIQUE INDEX training_audience_active_group
    ON training_audience (workspace_id, training_id, group_id)
    WHERE group_id IS NOT NULL AND removed_at IS NULL;

CREATE UNIQUE INDEX training_audience_active_person
    ON training_audience (workspace_id, training_id, person_id)
    WHERE person_id IS NOT NULL AND removed_at IS NULL;

-- A person's dated completion of a training. The person records their own (self_attested), or a
-- program manager records it for them, for example from a certificate. Completions are never
-- changed; a wrong one is withdrawn with who withdrew it and when.
CREATE TABLE training_completions (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    training_id bigint NOT NULL,
    person_id bigint NOT NULL,
    completed_on date NOT NULL,
    reference text CHECK (reference IS NULL OR (btrim(reference) <> '' AND length(reference) <= 160)),
    self_attested boolean NOT NULL,
    recorded_by_member_id text NOT NULL CHECK (btrim(recorded_by_member_id) <> ''),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    withdrawn_at timestamptz,
    withdrawn_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, training_id) REFERENCES trainings (workspace_id, id),
    FOREIGN KEY (workspace_id, person_id) REFERENCES policy_directory_people (workspace_id, id),
    CHECK (completed_on <= (recorded_at AT TIME ZONE 'UTC')::date),
    CHECK (num_nonnulls(withdrawn_at, withdrawn_by_member_id) IN (0, 2))
);

-- One standing completion per person, training and day.
CREATE UNIQUE INDEX training_completions_active_day
    ON training_completions (workspace_id, training_id, person_id, completed_on)
    WHERE withdrawn_at IS NULL;

CREATE INDEX training_completions_person
    ON training_completions (workspace_id, person_id, training_id, completed_on DESC)
    WHERE withdrawn_at IS NULL;

-- "Everyone" is every active person of the directory except outside reviewers and testers, who
-- sign in to audit the program and are not part of the workforce.
--
-- Where each active person stands on each training assigned to them, today in UTC:
--   excluded   an active workspace-wide exclusion of the directory takes them out of every count;
--   complete   their latest completion has not lapsed (a training without renewal never lapses);
--   due        not completed, or lapsed, and the due date has not passed;
--   overdue    the due date has passed.
-- A person is assigned from the latest of the target's addition, their group membership and their
-- start date. A newly assigned person is due the training's due days later; a completion lapses on
-- its renewal date and is due again the same number of days after it. While a completion stands,
-- the due date is the renewal date.
CREATE VIEW training_person_status AS
WITH assigned AS (
    SELECT training.workspace_id,
           training.id AS training_id,
           person.id AS person_id,
           min(GREATEST(
               (target.added_at AT TIME ZONE 'UTC')::date,
               (membership.added_at AT TIME ZONE 'UTC')::date,
               person.joined_on
           )) AS assigned_on,
           bool_or(target.target_kind = 'everyone') AS via_everyone,
           bool_or(target.target_kind = 'person') AS via_person,
           array_remove(array_agg(DISTINCT target.group_id), NULL) AS via_group_ids
    FROM trainings training
    JOIN training_audience target
      ON (target.workspace_id, target.training_id) = (training.workspace_id, training.id)
     AND target.removed_at IS NULL
    JOIN policy_directory_people person
      ON person.workspace_id = training.workspace_id
     AND person.active
    LEFT JOIN workspace_members account
      ON (account.workspace_id, account.member_id) = (person.workspace_id, person.member_id)
    LEFT JOIN policy_audience_group_members membership
      ON target.target_kind = 'group'
     AND (membership.workspace_id, membership.group_id, membership.person_id)
         = (target.workspace_id, target.group_id, person.id)
     AND membership.removed_at IS NULL
    WHERE training.archived_at IS NULL
      AND (
          (target.target_kind = 'everyone'
           AND (account.role IS NULL OR account.role IN ('operator', 'participant')))
          OR (target.target_kind = 'person' AND target.person_id = person.id)
          OR (target.target_kind = 'group' AND membership.id IS NOT NULL)
      )
    GROUP BY training.workspace_id, training.id, person.id
),
timed AS (
    SELECT assigned.*,
           training.due_days,
           training.renewal_months,
           latest.completed_on,
           (latest.completed_on + make_interval(months => training.renewal_months))::date
               AS renews_on,
           EXISTS (
               SELECT 1 FROM policy_directory_exclusions exclusion
               WHERE (exclusion.workspace_id, exclusion.person_id)
                     = (assigned.workspace_id, assigned.person_id)
                 AND exclusion.policy_id IS NULL
                 AND exclusion.ended_at IS NULL
           ) AS excluded
    FROM assigned
    JOIN trainings training
      ON (training.workspace_id, training.id) = (assigned.workspace_id, assigned.training_id)
    LEFT JOIN LATERAL (
        SELECT max(completion.completed_on) AS completed_on
        FROM training_completions completion
        WHERE (completion.workspace_id, completion.training_id, completion.person_id)
              = (assigned.workspace_id, assigned.training_id, assigned.person_id)
          AND completion.withdrawn_at IS NULL
    ) latest ON true
),
dated AS (
    SELECT timed.*,
           (completed_on IS NOT NULL
            AND (renews_on IS NULL OR renews_on > (statement_timestamp() AT TIME ZONE 'UTC')::date))
               AS current_completion,
           CASE WHEN completed_on IS NULL THEN assigned_on + due_days
                ELSE renews_on + due_days END AS due_on
    FROM timed
)
SELECT workspace_id,
       training_id,
       person_id,
       assigned_on,
       via_everyone,
       via_person,
       via_group_ids,
       completed_on,
       CASE WHEN current_completion THEN renews_on ELSE due_on END AS due_on,
       CASE WHEN excluded THEN 'excluded'
            WHEN current_completion THEN 'complete'
            WHEN due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date THEN 'overdue'
            ELSE 'due' END AS state
FROM dated;
