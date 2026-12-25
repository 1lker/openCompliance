WITH wanted AS (
    SELECT DISTINCT key, since FROM unnest($2::text[], $3::timestamptz[]) AS w(key, since)
),
runs AS (
    SELECT record.rule_id, record.target_id, record.check_id, run.checked_at,
           record.coverage = 'complete' AS complete
    FROM connector_check_records record
    JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
    WHERE record.workspace_id = $1
      AND record.rule_id = ANY($4)
      AND run.checked_at >= $5
),
legacy AS (
    SELECT runs.*, substring(fact.id FROM length(runs.check_id) + 2) AS key,
           fact.label, fact.detail
    FROM runs
    JOIN observations fact ON (fact.workspace_id, fact.check_id) = ($1, runs.check_id)
    WHERE runs.rule_id IN (
        'netlify-leavers-removed', 'vercel-leavers-removed', 'supabase-org-leavers-removed',
        'render-leavers-removed', 'mongodb-atlas-leavers-removed',
        'onepassword-enrolment-and-leavers'
    )
      AND (starts_with(fact.id, runs.check_id || ':leaver-')
        OR starts_with(fact.id, runs.check_id || ':ok-leaver-')
        OR starts_with(fact.id, runs.check_id || ':person-'))
),
-- Older keys are local to a rule. Only identified removals and active accounts
-- affect the timeline. An undecided observation proves neither.
normalized AS (
    SELECT rule_id, target_id, check_id, checked_at, complete,
        CASE
            WHEN rule_id IN ('netlify-leavers-removed', 'vercel-leavers-removed')
                AND starts_with(key, 'leaver-') THEN 'who-left-' || substr(key, 8)
            WHEN rule_id = 'supabase-org-leavers-removed' THEN
                regexp_replace(key, '^leaver-([0-3])-[0-9]+-', 'who-left-\1-')
            WHEN rule_id = 'render-leavers-removed' AND starts_with(key, 'leaver-') THEN
                CASE label
                    WHEN 'Leaver removed' THEN 'who-left-3-'
                    WHEN 'Leaver inactive' THEN 'who-left-3-'
                    WHEN 'Leaver not due yet' THEN 'who-left-2-'
                    WHEN 'Leaver still active after grace' THEN 'who-left-0-'
                    ELSE 'who-left-1-'
                END || substr(key, 8)
            -- Atlas lowercased and disambiguated key slugs. The detail retains the raw HR ID.
            WHEN rule_id = 'mongodb-atlas-leavers-removed' AND starts_with(key, 'leaver-') THEN
                CASE label
                    WHEN 'Leaver standing: NoAccount' THEN 'who-left-3-'
                    WHEN 'Leaver standing: NotDue' THEN 'who-left-2-'
                    WHEN 'Leaver standing: ActiveAfterGrace' THEN 'who-left-0-'
                    ELSE 'who-left-1-'
                END || COALESCE(
                    substring(detail FROM '^HR leaver ([^()]+) \([^()]+, end_date='),
                    -- A leaver without a work email address.
                    substring(detail FROM '^HR person ([^()]+) \('))
            WHEN rule_id = 'onepassword-enrolment-and-leavers' AND starts_with(key, 'person-')
                AND starts_with(detail, 'HR status Leaver; matched ') THEN
                CASE
                    WHEN detail = 'HR status Leaver; matched no matched 1Password account. Leaver has no 1Password vault account.'
                      OR detail ~ '^HR status Leaver; matched 1Password user [^ ]+ \(SUSPENDED\)\. Leaver''s 1Password vault account is SUSPENDED\. 120-day events:'
                    THEN 'who-left-3-'
                    WHEN detail ~ '^HR status Leaver; matched 1Password user [^ ]+ \(ACTIVE\)\. Leaver left on .* and still holds an ACTIVE 1Password account past '
                    THEN 'who-left-0-'
                    WHEN detail ~ '^HR status Leaver; matched 1Password user [^ ]+ \(ACTIVE\)\. Leaver( left on .* and is within the |''s HR end date )'
                    THEN 'who-left-2-'
                    ELSE 'who-left-1-'
                END || substr(key, 8)
        END AS shared_key
    FROM legacy
),
matched AS (
    -- Keep the primary-key lookup for shared observations.
    SELECT runs.*,
           CASE WHEN runs.rule_id = 'snowflake.leavers-disabled'
                    AND fact.label = 'Undecided leaver' AND starts_with(wanted.key, 'who-left-3-')
                -- Snowflake once wrote a person it could not judge under the key of a closed account.
                THEN 'who-left-1-' || substr(wanted.key, 12)
                ELSE wanted.key END AS key,
           wanted.since
    FROM wanted
    JOIN runs ON runs.checked_at >= wanted.since
    JOIN observations fact
      ON (fact.workspace_id, fact.id) = ($1, runs.check_id || ':' || wanted.key)
     AND fact.check_id = runs.check_id
    UNION ALL
    SELECT rule_id, target_id, check_id, checked_at, complete, wanted.key, wanted.since
    FROM wanted
    JOIN normalized ON shared_key = wanted.key AND checked_at >= wanted.since
),
-- An account that was active again after a removal has not been removed since: a removal counts
-- from the first run after the last one that found the same person's account active. Runs that did
-- not read everything are grouped apart: they never prove or overrule a removal.
timeline AS (
    SELECT matched.*,
           substr(key, 10, 1) IN ('0', '2') AS active,
           max(checked_at) FILTER (WHERE substr(key, 10, 1) IN ('0', '2'))
               OVER (PARTITION BY rule_id, target_id, substr(key, 12), since, complete)
               AS active_until
    FROM matched
)
SELECT rule_id, target_id, key, since, complete,
       min(checked_at) AS first_at,
       (array_agg(check_id ORDER BY checked_at, check_id))[1] AS first_check,
       max(checked_at) AS last_at
FROM timeline
WHERE active OR substr(key, 10, 1) = '1' OR active_until IS NULL OR checked_at > active_until
GROUP BY rule_id, target_id, key, since, complete
