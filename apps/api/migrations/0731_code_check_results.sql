-- What `oc check plan` said about the pull requests of infrastructure code: a report for each plan
-- of a pull request, only the latest one. It is no evidence and no check: a check reads what runs.
CREATE TABLE code_check_reports (
    workspace_id text NOT NULL CHECK (workspace_id <> 'demo'),
    -- The address of the pull request, which names the host, the repository and the number.
    url text NOT NULL CHECK (url ~ '^https://[^/?#@[:space:]]+/[^/?#[:space:]]+/[^/?#[:space:]]+/pull/[1-9][0-9]{0,8}$'
        AND length(url) <= 500),
    -- Which of the plans, as with one plan for each environment.
    plan text NOT NULL CHECK (length(plan) BETWEEN 1 AND 64 AND btrim(plan) = plan),
    -- The number of the job's run. A run that started earlier never replaces a later one.
    run bigint NOT NULL CHECK (run > 0),
    api_token_id bigint NOT NULL,
    reported_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, url, plan),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id)
);
CREATE INDEX code_check_reports_newest ON code_check_reports (workspace_id, reported_at DESC);

CREATE TABLE code_check_results (
    workspace_id text NOT NULL,
    url text NOT NULL,
    plan text NOT NULL,
    test text NOT NULL CHECK (length(test) BETWEEN 1 AND 160),
    result text NOT NULL CHECK (result IN ('failed', 'insufficient_evidence', 'passed')),
    -- Whether the change brings the result or makes it worse. It was so before when false.
    is_new boolean NOT NULL,
    -- Whether an exception covers every resource that does not pass.
    is_excepted boolean NOT NULL,
    -- The first resources that do not pass, by their address in the plan, and how many there are.
    resources text[] NOT NULL CHECK (cardinality(resources) <= 3 AND array_position(resources, NULL) IS NULL),
    resource_count integer NOT NULL CHECK (resource_count >= cardinality(resources)),
    PRIMARY KEY (workspace_id, url, plan, test),
    FOREIGN KEY (workspace_id, url, plan) REFERENCES code_check_reports (workspace_id, url, plan) ON DELETE CASCADE,
    CHECK ((result = 'passed') = (resource_count = 0)),
    CHECK (result <> 'passed' OR NOT (is_new OR is_excepted))
);
CREATE INDEX code_check_results_test ON code_check_results (workspace_id, test);

-- A service account may hold the scope that sends them, and Activity names each report. NOT VALID:
-- the installed rules allowed less, so every stored row fits.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN SELECT conrelid::regclass AS on_table, conname, pg_get_expr(conbin, conrelid) AS installed
        FROM pg_constraint
        WHERE (conrelid = 'api_tokens'::regclass AND conname = 'service_account_scopes')
           OR (conrelid = 'access_events'::regclass
               AND conname IN ('access_events_kind_check', 'access_events_api_token_target_check'))
    LOOP
        IF c.conname = 'service_account_scopes'
           AND strpos(c.installed, $sql$'read_records'::text$sql$) = 0 THEN
            RAISE EXCEPTION 'service_account_scopes does not list read_records';
        END IF;
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK (%s) NOT VALID',
            c.on_table, c.conname, c.conname,
            CASE c.conname
                WHEN 'service_account_scopes' THEN
                    replace(c.installed, $sql$'read_records'::text$sql$,
                            $sql$'read_records'::text, 'push_code_check_results'::text$sql$)
                WHEN 'access_events_kind_check' THEN
                    format('(%s) OR kind = %L', c.installed, 'code_check_sent')
                ELSE format(
                    'CASE WHEN kind = %L THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                     ELSE %s END', 'code_check_sent', c.installed)
            END);
    END LOOP;
END $$;
