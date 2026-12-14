use chrono::NaiveDate;
use sqlx::PgPool;

pub(crate) async fn control(
    pool: &PgPool,
    workspace: &str,
    owner: &str,
    title: &str,
    next_review_on: NaiveDate,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
             created_by_member_id,request_id)
         VALUES ($1,$2,'Synthetic objective','Synthetic scope',$3,'applicable',$4,$3,$2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(owner)
    .bind(next_review_on)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A risk owned by `owner`, whose first revision is the one the register shows until it is revised.
pub(crate) async fn risk(pool: &PgPool, workspace: &str, owner: &str, title: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO program_risks
            (workspace_id,title,risk_statement,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,$2,'Synthetic statement',$3,$3,$2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(owner)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Revises a risk to a new owner at `revision`, as the register does when a risk is reassigned.
pub(super) async fn revise_risk(
    pool: &PgPool,
    workspace: &str,
    risk_id: i64,
    revision: i32,
    owner: &str,
) {
    sqlx::query(
        "INSERT INTO program_risk_revisions
            (workspace_id,risk_id,revision,title,risk_statement,owner_member_id,revised_by_member_id,request_id)
         SELECT workspace_id,id,$3,title,risk_statement,$4,$4,'revision'
         FROM program_risks WHERE workspace_id=$1 AND id=$2",
    )
    .bind(workspace)
    .bind(risk_id)
    .bind(revision)
    .bind(owner)
    .execute(pool)
    .await
    .unwrap();
}

pub(crate) async fn evidence_request(
    pool: &PgPool,
    workspace: &str,
    control_id: i64,
    assignee: &str,
    prompt: &str,
    due_on: NaiveDate,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO control_evidence_requests
            (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
         VALUES ($1,$2,1,$3,$4,$5,$3,$4)
         RETURNING id",
    )
    .bind(workspace)
    .bind(control_id)
    .bind(assignee)
    .bind(prompt)
    .bind(due_on)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Records the evidence that answers a request, as the assignee does when submitting.
pub(super) async fn submit_evidence(
    pool: &PgPool,
    workspace: &str,
    control_id: i64,
    request_id: i64,
    assignee: &str,
    evidence_on: NaiveDate,
) {
    let evidence: i64 = sqlx::query_scalar(
        "INSERT INTO control_manual_evidence
            (workspace_id,control_id,control_revision,title,document_reference,document_digest,evidence_on,
             submitted_by_member_id,request_id)
         VALUES ($1,$2,1,'Synthetic record','synthetic-record',$3,$4,$5,'submission')
         RETURNING id",
    )
    .bind(workspace)
    .bind(control_id)
    .bind(format!("sha256:{}", "a".repeat(64)))
    .bind(evidence_on)
    .bind(assignee)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_request_submissions
            (workspace_id,control_id,evidence_request_id,control_revision,manual_evidence_id,
             submitted_by_member_id,request_id,request_digest,title,document_reference,document_digest,evidence_on)
         SELECT $1,$2,$3,1,$4,$5,'submission',decode(repeat('b',64),'hex'),title,document_reference,document_digest,evidence_on
         FROM control_manual_evidence WHERE (workspace_id,control_id,id)=($1,$2,$4)",
    )
    .bind(workspace)
    .bind(control_id)
    .bind(request_id)
    .bind(evidence)
    .bind(assignee)
    .execute(pool)
    .await
    .unwrap();
}

/// A failed check with its scheduled run, so remediation and exception records can point at it.
pub(super) async fn failed_check(pool: &PgPool, workspace: &str, title: &str, run_id: i64) {
    sqlx::query(
        "INSERT INTO github_check_schedules
            (workspace_id,installation_id,repository_id,start_at,interval_hours,enabled,next_due_at)
         VALUES ($1,2,51,'2026-01-01T00:00:00Z',24,true,'2026-01-02T00:00:00Z')
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,$2,'Synthetic check','example/repository','2026-01-01T00:00:00Z','failed','rule')",
    )
    .bind(workspace)
    .bind(title)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
            (workspace_id,id,installation_id,repository_id,due_at,window_from,rule_version,outcome,complete)
         VALUES ($1,$2,2,51,'2026-01-01T00:00:00Z'::timestamptz+$2*interval '1 day','2026-01-01T00:00:00Z',
                 'github.change-approval@1','failed',true)",
    )
    .bind(workspace)
    .bind(run_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_run_checks (workspace_id,run_id,check_id) VALUES ($1,$2,$3)",
    )
    .bind(workspace)
    .bind(run_id)
    .bind(title)
    .execute(pool)
    .await
    .unwrap();
}

pub(super) async fn remediation(
    pool: &PgPool,
    workspace: &str,
    title: &str,
    run_id: i64,
    owner: &str,
) {
    failed_check(pool, workspace, title, run_id).await;
    sqlx::query(
        "INSERT INTO github_remediations
            (workspace_id,failure_run_id,failure_check_id,owner_member_id,opened_by,assigned_by)
         VALUES ($1,$2,$3,$4,$4,$4)",
    )
    .bind(workspace)
    .bind(run_id)
    .bind(title)
    .bind(owner)
    .execute(pool)
    .await
    .unwrap();
}

/// Records the failed check `check_id` as a connector check, which can carry an exception, and
/// returns the evidence revision digest of its current evidence: the one a decision is made on.
async fn connector_failure_digest(pool: &PgPool, workspace: &str, check_id: &str) -> String {
    connector_record(pool, workspace, check_id, "github", check_id).await;
    evidence_digest(pool, workspace, check_id).await
}

/// Records the check `check_id` as a run of `provider`'s rule on `target`.
async fn connector_record(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    provider: &str,
    target: &str,
) {
    sqlx::query(
        "INSERT INTO connector_check_records
            (workspace_id,check_id,provider,rule_id,rule_version,target_id,target_name,coverage,
             coverage_reasons,record)
         VALUES ($1,$2,$3,'rule','1',$4,$4,'complete','{}','{}')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(provider)
    .bind(target)
    .execute(pool)
    .await
    .unwrap();
}

/// A failed run of an AWS connector rule on `target`, checked at `checked_at`. Runs on one target
/// are one subject. Returns the digest of the run's current evidence.
pub(crate) async fn connector_run(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    target: &str,
    checked_at: &str,
) -> String {
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,$2,'Synthetic check','northwind-production',$3::timestamptz,'failed','rule')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();
    connector_record(pool, workspace, check_id, "aws", target).await;
    evidence_digest(pool, workspace, check_id).await
}

/// An exception proposed on the check `check_id` against the evidence revision `digest`, unexpired.
pub(super) async fn propose(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    digest: &str,
    owner: &str,
) -> i64 {
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
         VALUES ($1,$2,$3,jsonb_build_object('title',$2::text,'status','failed'))
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(digest)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
            (workspace_id,check_id,evidence_revision_digest,owner_member_id,reason,expires_at,proposed_at,
             proposed_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,'Synthetic reason',statement_timestamp()+interval '30 days',
                 statement_timestamp()-interval '1 day',$4,$2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(digest)
    .bind(owner)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The digest of the check's current evidence, as a decision reads it.
pub(super) async fn evidence_digest(pool: &PgPool, workspace: &str, check_id: &str) -> String {
    let mut connection = pool.acquire().await.unwrap();
    let check = crate::checks::read_for_operators(&mut connection, workspace, check_id)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let evidence = serde_json::to_value(check).unwrap();
    crate::check_review_store::revision_digest(workspace, &evidence, None).unwrap()
}

/// An exception proposal on a failed check, proposed by `owner`, who owns it. `proposed_ago` and
/// `expires_in` are PostgreSQL intervals such as `30 days` and `10 days`.
pub(super) async fn exception(
    pool: &PgPool,
    workspace: &str,
    title: &str,
    run_id: i64,
    owner: &str,
    proposed_ago: &str,
    expires_in: &str,
) -> i64 {
    failed_check(pool, workspace, title, run_id).await;
    let digest = connector_failure_digest(pool, workspace, title).await;
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
         VALUES ($1,$2,$3,jsonb_build_object('title',$2::text,'status','failed'))",
    )
    .bind(workspace)
    .bind(title)
    .bind(&digest)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
            (workspace_id,check_id,evidence_revision_digest,owner_member_id,reason,expires_at,proposed_at,
             proposed_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,'Synthetic reason',statement_timestamp()+$5::interval,
                 statement_timestamp()-$6::interval,$4,$2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(&digest)
    .bind(owner)
    .bind(expires_in)
    .bind(proposed_ago)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Records an approving decision on an exception proposal, as an approver does.
pub(super) async fn approve(pool: &PgPool, workspace: &str, exception_id: i64) {
    sqlx::query(
        "INSERT INTO check_exception_decisions
            (workspace_id,check_id,exception_id,decision,reason,decided_by_member_id,request_id)
         SELECT $1,p.check_id,p.id,'approved','Synthetic approval','decider',p.request_id
         FROM check_exception_proposals p WHERE p.workspace_id=$1 AND p.id=$2",
    )
    .bind(workspace)
    .bind(exception_id)
    .execute(pool)
    .await
    .unwrap();
}

pub(super) async fn grant_check(pool: &PgPool, workspace: &str, member: &str, check_id: &str) {
    sqlx::query("INSERT INTO review_grants (workspace_id,member_id,check_id) VALUES ($1,$2,$3)")
        .bind(workspace)
        .bind(member)
        .bind(check_id)
        .execute(pool)
        .await
        .unwrap();
}

pub(super) async fn engagement(
    pool: &PgPool,
    workspace: &str,
    reviewer: &str,
    title: &str,
) -> String {
    let id: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
            (workspace_id,title,period_from,period_until,reviewer_member_id,created_by_member_id,request_id,request_digest,
             released_at,released_by_member_id)
         VALUES ($1,$2,'2026-01-01','2026-12-31',$3,'engagement-owner',$2,decode(repeat('a',64),'hex'),
                 statement_timestamp(),'engagement-owner')
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(reviewer)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers (workspace_id,engagement_id,member_id) VALUES ($1,$2,$3)",
    )
    .bind(workspace)
    .bind(&id)
    .bind(reviewer)
    .execute(pool)
    .await
    .unwrap();
    id
}

pub(super) async fn finding(pool: &PgPool, workspace: &str, tester: &str, title: &str) -> String {
    let id: String = sqlx::query_scalar(
        "INSERT INTO external_findings
            (workspace_id,title,scope,created_by_member_id,tester_member_id,remediation_owner_member_id,request_id)
         VALUES ($1,$2,'Synthetic scope','finding-owner',$3,'remediation-owner',$2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(tester)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_finding_assignments (workspace_id,finding_id,member_id) VALUES ($1,$2,$3)",
    )
    .bind(workspace)
    .bind(&id)
    .bind(tester)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// Appends a report to a finding. The first report must confirm the finding.
pub(super) async fn report(
    pool: &PgPool,
    workspace: &str,
    finding_id: &str,
    revision: i32,
    tester: &str,
    outcome: &str,
) {
    sqlx::query(
        "INSERT INTO external_finding_reports
            (workspace_id,finding_id,revision_number,recorded_by_member_id,request_id,assessed_on,
             document_reference,document_digest,summary,outcome)
         VALUES ($1,$2,$3,$4,$5,'2026-02-01','report.pdf',$6,'Synthetic summary',$7::external_report_outcome)",
    )
    .bind(workspace)
    .bind(finding_id)
    .bind(revision)
    .bind(tester)
    .bind(format!("report-{revision}"))
    .bind(format!("sha256:{}", "d".repeat(64)))
    .bind(outcome)
    .execute(pool)
    .await
    .unwrap();
}

/// A published policy revision assigned to a participant. Returns the assignment ID.
pub(super) async fn acknowledgement(
    pool: &PgPool,
    workspace: &str,
    participant: &str,
    title: &str,
) -> i64 {
    let policy: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id,created_by_member_id,request_id,owner_member_id)
         VALUES ($1,'policy-owner',$2,'policy-owner') RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id)
         VALUES ($1,$2,1,$3,'Synthetic content','policy-owner')",
    )
    .bind(workspace)
    .bind(policy)
    .bind(title)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_reviews (workspace_id,policy_id,revision,decision,reason,reviewed_by_member_id,request_id)
         VALUES ($1,$2,1,'approved','Synthetic review','policy-reviewer','review')",
    )
    .bind(workspace)
    .bind(policy)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_publications
            (workspace_id,policy_id,revision,published_by_member_id,request_id,effective_from)
         VALUES ($1,$2,1,'policy-owner','publish',(statement_timestamp() AT TIME ZONE 'UTC')::date)",
    )
    .bind(workspace)
    .bind(policy)
    .execute(pool)
    .await
    .unwrap();
    let assignment: i64 = sqlx::query_scalar(
        "INSERT INTO policy_acknowledgement_assignments
            (workspace_id,policy_id,revision,recipient_member_id,revision_digest,assigned_by_member_id,request_id)
         VALUES ($1,$2,1,$3,$4,'policy-owner',$5) RETURNING id",
    )
    .bind(workspace)
    .bind(policy)
    .bind(participant)
    .bind(format!("sha256:{}", "e".repeat(64)))
    .bind(format!("{title}-{participant}"))
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO policy_acknowledgement_grants (workspace_id,assignment_id,policy_id,revision,recipient_member_id)
         VALUES ($1,$2,$3,1,$4)",
    )
    .bind(workspace)
    .bind(assignment)
    .bind(policy)
    .bind(participant)
    .execute(pool)
    .await
    .unwrap();
    assignment
}

pub(super) async fn acknowledge(pool: &PgPool, workspace: &str, assignment: i64) {
    sqlx::query(
        "INSERT INTO policy_acknowledgements (workspace_id,assignment_id,request_id) VALUES ($1,$2,'acknowledge')",
    )
    .bind(workspace)
    .bind(assignment)
    .execute(pool)
    .await
    .unwrap();
}
