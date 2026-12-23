-- A person whose earlier completion had already lapsed when the training was assigned to them gets the
-- assignment's full time, instead of being overdue on the day it is assigned. Only `due_on` changes.
CREATE OR REPLACE VIEW training_person_status AS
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
           CASE WHEN completed_on IS NOT NULL AND renews_on IS NULL THEN NULL
                ELSE GREATEST(assigned_on, renews_on) + due_days END AS due_on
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
