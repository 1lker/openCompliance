WITH wanted AS (
    SELECT DISTINCT key, since FROM unnest($2::text[], $3::timestamptz[]) AS w(key, since)
),
runs AS (
    SELECT record.rule_id, record.target_id, record.check_id, run.checked_at
    FROM connector_check_records record
    JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
    WHERE record.workspace_id = $1
      AND record.rule_id = ANY($4)
      AND record.coverage = 'complete'
      AND run.checked_at >= $5
),
legacy AS (
    SELECT runs.*, substring(fact.id FROM length(runs.check_id) + 2) AS key,
           fact.label, fact.detail
    FROM runs
    JOIN observations fact ON (fact.workspace_id, fact.check_id) = ($1, runs.check_id)
    WHERE runs.rule_id IN (
        'netlify-leavers-removed', 'vercel-leavers-removed', 'supabase-org-leavers-removed',
        'heroku-leavers-removed', 'render-leavers-removed', 'mongodb-atlas-leavers-removed',
        'onepassword-enrolment-and-leavers'
    )
      AND (starts_with(fact.id, runs.check_id || ':leaver-')
        OR starts_with(fact.id, runs.check_id || ':ok-leaver-')
        OR starts_with(fact.id, runs.check_id || ':person-'))
),
-- Older keys are local to a rule. Only identified removals and active accounts
-- affect the timeline. An undecided observation proves neither.
normalized AS (
    SELECT rule_id, target_id, check_id, checked_at,
        CASE
            WHEN rule_id IN ('netlify-leavers-removed', 'vercel-leavers-removed')
                AND starts_with(key, 'leaver-') THEN 'who-left-' || substr(key, 8)
            WHEN rule_id = 'supabase-org-leavers-removed' THEN
                regexp_replace(key, '^leaver-([0-3])-[0-9]+-', 'who-left-\1-')
            WHEN rule_id = 'heroku-leavers-removed' THEN CASE
                WHEN starts_with(key, 'ok-leaver-removed-') THEN 'who-left-3-' || substr(key, length('ok-leaver-removed-') + 1)
                WHEN starts_with(key, 'ok-leaver-not-due-') THEN 'who-left-2-' || substr(key, length('ok-leaver-not-due-') + 1)
                WHEN starts_with(key, 'leaver-active-') THEN 'who-left-0-' || substr(key, length('leaver-active-') + 1)
            END
            WHEN rule_id = 'render-leavers-removed' AND starts_with(key, 'leaver-') THEN
                CASE label
                    WHEN 'Leaver removed' THEN 'who-left-3-'
                    WHEN 'Leaver inactive' THEN 'who-left-3-'
                    WHEN 'Leaver not due yet' THEN 'who-left-2-'
                    WHEN 'Leaver still active after grace' THEN 'who-left-0-'
                END || substr(key, 8)
            -- Atlas lowercased and disambiguated key slugs. The detail retains the raw HR ID.
            WHEN rule_id = 'mongodb-atlas-leavers-removed' AND starts_with(key, 'leaver-') THEN
                CASE label
                    WHEN 'Leaver standing: NoAccount' THEN 'who-left-3-'
                    WHEN 'Leaver standing: NotDue' THEN 'who-left-2-'
                    WHEN 'Leaver standing: ActiveAfterGrace' THEN 'who-left-0-'
                END || substring(detail FROM '^HR leaver ([^()]+) \([^()]+, end_date=')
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
                END || substr(key, 8)
        END AS shared_key
    FROM legacy
),
matched AS (
    -- Keep the primary-key lookup for shared observations.
    SELECT runs.*, wanted.key, wanted.since
    FROM wanted
    JOIN runs ON runs.checked_at >= wanted.since
    JOIN observations fact
      ON (fact.workspace_id, fact.id) = ($1, runs.check_id || ':' || wanted.key)
     AND fact.check_id = runs.check_id
    UNION ALL
    SELECT rule_id, target_id, check_id, checked_at, wanted.key, wanted.since
    FROM wanted
    JOIN normalized ON shared_key = wanted.key AND checked_at >= wanted.since
)
SELECT rule_id, target_id, key, since,
       min(checked_at) AS first_at,
       (array_agg(check_id ORDER BY checked_at, check_id))[1] AS first_check,
       max(checked_at) AS last_at
FROM matched
GROUP BY rule_id, target_id, key, since
