use axum::http::StatusCode;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde_json::Value;
use sqlx::PgPool;

use super::*;
use crate::{access::Member, notifications::message::Message};

const DIGEST_BYTES_SQL: &str = "decode(repeat('a', 64), 'hex')";

fn items_of_kind(body: &Value, group: &str, kind: &str) -> Vec<Value> {
    body["groups"][group]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == kind)
        .cloned()
        .collect()
}

fn titles_of_kind(body: &Value, group: &str, kind: &str) -> Vec<String> {
    items_of_kind(body, group, kind)
        .into_iter()
        .map(|item| item["title"].as_str().unwrap().to_owned())
        .collect()
}

fn all_of_kind(body: &Value, kind: &str) -> Vec<(String, String)> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| {
        titles_of_kind(body, group, kind)
            .into_iter()
            .map(move |title| (group.to_owned(), title))
    })
    .collect()
}

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn sign_in_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    cookie
}

async fn seed_incident_settings(
    pool: &PgPool,
    workspace: &str,
    breach_due_soon_hours: Option<i32>,
    actor: &str,
) {
    sqlx::query(
        "INSERT INTO incident_workspace_settings (
             workspace_id, breach_due_soon_hours, severity_tiers, updated_by_member_id
         )
         VALUES ($1, $2, '[]'::jsonb, $3)",
    )
    .bind(workspace)
    .bind(breach_due_soon_hours)
    .bind(actor)
    .execute(pool)
    .await
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn seed_processing_activity(
    pool: &PgPool,
    workspace: &str,
    owner: &str,
    name: &str,
    status: &str,
    last_reviewed_on: Option<NaiveDate>,
    review_interval_days: i32,
    created_at: Option<DateTime<Utc>>,
    request_id: &str,
) -> i64 {
    let activity_id: i64 = sqlx::query_scalar(
        "INSERT INTO processing_activities (
             workspace_id, created_by_member_id, created_at, request_id
         )
         VALUES ($1, $2, COALESCE($3, statement_timestamp()), $4)
         RETURNING id",
    )
    .bind(workspace)
    .bind(owner)
    .bind(created_at)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap();

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO processing_activity_revisions (
             workspace_id, activity_id, revision, change, name, purpose, role, status,
             owner_member_id, review_interval_days, last_reviewed_on, revised_by_member_id,
             request_id, request_digest
         )
         VALUES (
             $1, $2, 1, 'created', $3, 'Synthetic processing purpose', 'controller',
             $4::processing_activity_status, $5, $6, $7, $5, $8, {DIGEST_BYTES_SQL}
         )"
    )))
    .bind(workspace)
    .bind(activity_id)
    .bind(name)
    .bind(status)
    .bind(owner)
    .bind(review_interval_days)
    .bind(last_reviewed_on)
    .bind(request_id)
    .execute(pool)
    .await
    .unwrap();

    activity_id
}

#[allow(clippy::too_many_arguments)]
async fn seed_dsr(
    pool: &PgPool,
    workspace: &str,
    owner: &str,
    requester_ref: &str,
    received_on: NaiveDate,
    initial_due_on: NaiveDate,
    summary: &str,
    closed_on: Option<NaiveDate>,
    request_id: &str,
) -> i64 {
    let (closed_at, outcome, responded_on, effective_due_at_close, closed_by, answered_late) =
        match closed_on {
            Some(day) => (
                Some(Utc::now()),
                Some("fulfilled"),
                Some(day),
                Some(initial_due_on),
                Some(owner),
                day > initial_due_on,
            ),
            None => (None, None, None, None, None, false),
        };

    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO data_subject_requests (
             workspace_id, requester_ref, received_on, intake_channel, processing_role,
             requester_type, request_types, summary, owner_member_id, initial_due_on,
             outcome, responded_on, effective_due_on_at_close, answered_late,
             closed_at, closed_by_member_id, created_by_member_id, updated_by_member_id,
             request_id, request_digest
         )
         VALUES (
             $1, $2, $3, 'email', 'controller', 'customer_user', ARRAY['erasure']::text[],
             $4, $5, $6, $7, $8, $9, $10, $11, $12, $5, $5, $13, {DIGEST_BYTES_SQL}
         )
         RETURNING id"
    )))
    .bind(workspace)
    .bind(requester_ref)
    .bind(received_on)
    .bind(summary)
    .bind(owner)
    .bind(initial_due_on)
    .bind(outcome)
    .bind(responded_on)
    .bind(effective_due_at_close)
    .bind(answered_late)
    .bind(closed_at)
    .bind(closed_by)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn seed_vulnerability(
    pool: &PgPool,
    workspace: &str,
    owner: &str,
    title: &str,
    status: &str,
    found_at: NaiveDate,
    due_date: NaiveDate,
    accepted_expires_on: Option<NaiveDate>,
    external_key: Option<&str>,
) -> i64 {
    let (closed_timeliness, closed_at, closed_by, closure_note) = match status {
        "fixed" => (
            Some("on_time"),
            Some(Utc::now()),
            Some(owner),
            Some("Patched in release"),
        ),
        "false_positive" => (None, Some(Utc::now()), Some(owner), None),
        _ => (None, None, None, None),
    };

    sqlx::query_scalar(
        "INSERT INTO vulnerabilities (
             workspace_id, source, title, severity, severity_scale, found_at, due_date,
             policy_days_at_recording, owner_member_id, status, closed_timeliness,
             closed_at, closed_by_member_id, closure_evidence_note, accepted_expires_on,
             external_key, created_by_member_id, updated_by_member_id
         )
         VALUES (
             $1, 'manual', $2, 'high', 'qualitative', $3, $4, 30, $5, $6,
             $7, $8, $9, $10, $11, $12, $5, $5
         )
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(found_at)
    .bind(due_date)
    .bind(owner)
    .bind(status)
    .bind(closed_timeliness)
    .bind(closed_at)
    .bind(closed_by)
    .bind(closure_note)
    .bind(accepted_expires_on)
    .bind(external_key)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn seed_emergency_change(
    pool: &PgPool,
    workspace: &str,
    requester: &str,
    title: &str,
    state: &str,
    implemented_at: Option<DateTime<Utc>>,
    emergency_due_at: Option<DateTime<Utc>>,
    approved_by: Option<&str>,
    rejected_by: Option<&str>,
) -> i64 {
    let window_hours = emergency_due_at.map(|_| 24_i32);
    let approved_at = approved_by.map(|_| Utc::now());
    let rejected_at = rejected_by.map(|_| Utc::now());
    let rejection_reason = rejected_by.map(|_| "Rolled back");
    let implemented_by = implemented_at.map(|_| requester);
    let closed_at = (state == "closed").then(Utc::now);
    let closed_by = (state == "closed").then_some(requester);
    let without_approval = state == "implemented_without_approval";

    sqlx::query_scalar(
        "INSERT INTO change_records (
             workspace_id, title, category, change_type, state, implemented_without_approval,
             requester_member_id, implemented_at, implemented_by_member_id,
             approved_at, approved_by_member_id, rejected_at, rejected_by_member_id,
             rejection_reason, closed_at, closed_by_member_id,
             emergency_approval_window_hours, emergency_approval_due_at
         )
         VALUES (
             $1, $2, 'cloud-console-and-iam', 'emergency', $3::change_record_state, $4,
             $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
         )
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(state)
    .bind(without_approval)
    .bind(requester)
    .bind(implemented_at)
    .bind(implemented_by)
    .bind(approved_at)
    .bind(approved_by)
    .bind(rejected_at)
    .bind(rejected_by)
    .bind(rejection_reason)
    .bind(closed_at)
    .bind(closed_by)
    .bind(window_hours)
    .bind(emergency_due_at)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn seed_incident(
    pool: &PgPool,
    workspace: &str,
    owner: &str,
    reference: &str,
    title: &str,
    description: &str,
    kind: &str,
    is_exercise: bool,
    state: &str,
    request_id: &str,
) -> i64 {
    let now = Utc::now();
    let closed_at = (state == "closed").then_some(now);
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO incidents (
             workspace_id, reference, kind, is_exercise, title, description, severity, state,
             detected_at, reported_at, closed_at, reporter_member_id, owner_member_id,
             created_by_member_id, updated_by_member_id, request_id, request_digest
         )
         VALUES (
             $1, $2, $3::incident_kind, $4, $5, $6, 'high', $7::incident_state,
             $8, $8, $9, $10, $10, $10, $10, $11, {DIGEST_BYTES_SQL}
         )
         RETURNING id"
    )))
    .bind(workspace)
    .bind(reference)
    .bind(kind)
    .bind(is_exercise)
    .bind(title)
    .bind(description)
    .bind(state)
    .bind(now)
    .bind(closed_at)
    .bind(owner)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn seed_breach_assessment(
    pool: &PgPool,
    workspace: &str,
    incident_id: i64,
    actor: &str,
    aware_at: DateTime<Utc>,
    authority_decision: &str,
    authority_notified_at: Option<DateTime<Utc>>,
    dpo_contact: Option<&str>,
) {
    let reasoning = (authority_decision != "pending").then_some("Assessment recorded");
    sqlx::query(
        "INSERT INTO incident_breach_assessments (
             workspace_id, incident_id, aware_at, dpo_contact,
             authority_notification_decision, authority_decision_reasoning,
             authority_notified_at, updated_by_member_id
         )
         VALUES (
             $1, $2, $3, $4, $5::breach_notification_decision, $6, $7, $8
         )",
    )
    .bind(workspace)
    .bind(incident_id)
    .bind(aware_at)
    .bind(dpo_contact)
    .bind(authority_decision)
    .bind(reasoning)
    .bind(authority_notified_at)
    .bind(actor)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_follow_up(
    pool: &PgPool,
    workspace: &str,
    incident_id: i64,
    owner: &str,
    title: &str,
    due_on: Option<NaiveDate>,
    completed: bool,
) -> i64 {
    let status = if completed { "completed" } else { "open" };
    let completed_at = completed.then(Utc::now);
    let completed_by = completed.then_some(owner);
    sqlx::query_scalar(
        "INSERT INTO incident_follow_ups (
             workspace_id, incident_id, title, owner_member_id, due_on, status,
             completed_at, completed_by_member_id, created_by_member_id
         )
         VALUES (
             $1, $2, $3, $4, $5, $6::incident_follow_up_status, $7, $8, $4
         )
         RETURNING id",
    )
    .bind(workspace)
    .bind(incident_id)
    .bind(title)
    .bind(owner)
    .bind(due_on)
    .bind(status)
    .bind(completed_at)
    .bind(completed_by)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vulnerabilities_due_soon_and_overdue_follow_effective_status_and_owner_isolation() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &ws, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &ws, "marcus-lee", Role::Operator).await;
    let _other_priya = sign_in(&pool, &app, &other_ws, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;

    let overdue_id = seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "OpenSSL heap overflow",
        "open",
        behind(today, 35),
        behind(today, 3),
        None,
        Some("CVE-2026-1001"),
    )
    .await;
    seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "Auth token scope bypass",
        "in_progress",
        behind(today, 25),
        ahead(today, 2),
        None,
        None,
    )
    .await;
    // Expired acceptance automatically returns to `open` via EFFECTIVE_STATUS_SQL.
    seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "Expired acceptance TLS cipher",
        "accepted",
        behind(today, 40),
        behind(today, 5),
        Some(behind(today, 1)),
        None,
    )
    .await;
    // Active acceptance, fixed, and false_positive must NOT appear.
    seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "Actively accepted finding",
        "accepted",
        behind(today, 40),
        behind(today, 5),
        Some(ahead(today, 30)),
        None,
    )
    .await;
    seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "Fixed dependency CVE",
        "fixed",
        behind(today, 40),
        behind(today, 5),
        None,
        None,
    )
    .await;
    seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "False positive scanner hit",
        "false_positive",
        behind(today, 40),
        behind(today, 5),
        None,
        None,
    )
    .await;
    seed_vulnerability(
        &pool,
        &ws,
        "marcus-lee",
        "Marcus owned vuln",
        "open",
        behind(today, 35),
        behind(today, 4),
        None,
        None,
    )
    .await;
    seed_vulnerability(
        &pool,
        &other_ws,
        "priya-shah",
        "Other workspace vuln",
        "open",
        behind(today, 35),
        behind(today, 4),
        None,
        None,
    )
    .await;

    let (status, priya_body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_body}");
    assert_eq!(
        all_of_kind(&priya_body, "vulnerability"),
        vec![
            ("overdue".into(), "Expired acceptance TLS cipher".into()),
            ("overdue".into(), "OpenSSL heap overflow".into()),
            ("dueSoon".into(), "Auth token scope bypass".into()),
        ]
    );
    let overdue_items = items_of_kind(&priya_body, "overdue", "vulnerability");
    let overdue_id_str = overdue_id.to_string();
    let cve_item = overdue_items
        .iter()
        .find(|item| item["id"].as_str() == Some(overdue_id_str.as_str()))
        .unwrap();
    assert_eq!(cve_item["primaryAction"], "open_vulnerability");
    assert_eq!(cve_item["detail"], "CVE-2026-1001");
    assert_eq!(cve_item["dueOn"], json!(behind(today, 3)));

    let (status, marcus_body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_body}");
    assert_eq!(
        all_of_kind(&marcus_body, "vulnerability"),
        vec![("overdue".into(), "Marcus owned vuln".into())]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn security_incidents_breach_clock_and_follow_ups_appear_for_owner_without_leaking_details() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &ws, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &ws, "marcus-lee", Role::Operator).await;
    let _other_priya = sign_in(&pool, &app, &other_ws, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;
    let now = db_now(&pool).await;

    // Configure workspace breach due-soon window = 24 hours.
    sqlx::query(
        "INSERT INTO incident_workspace_settings (
             workspace_id, breach_due_soon_hours, severity_tiers, updated_by_member_id
         )
         VALUES ($1, 24, '[]'::jsonb, 'priya-shah')",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Overdue breach (73h since awareness -> 1h past 72h statutory deadline).
    let overdue_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-001",
        "Export token exposure",
        "SENSITIVE-BREACH-NARRATIVE-99 affected Bob Contactperson",
        "personal_data_breach",
        false,
        "investigating",
        "inc-overdue",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        overdue_inc,
        "priya-shah",
        now - Duration::hours(73),
        "notify",
        None,
        Some("dpo-secret@example.test"),
    )
    .await;

    // 2. Due-soon breach (60h since awareness -> 12h left <= 24h breach_due_soon_hours).
    let due_soon_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-002",
        "Misconfigured backup bucket",
        "Internal details",
        "both",
        false,
        "contained",
        "inc-due-soon",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        due_soon_inc,
        "priya-shah",
        now - Duration::hours(60),
        "pending",
        None,
        None,
    )
    .await;

    // 3. Pending breach outside workspace 24h window (10h since awareness -> 62h left -> upcoming).
    let pending_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-003",
        "Early triage breach",
        "Internal details",
        "personal_data_breach",
        false,
        "open",
        "inc-pending",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        pending_inc,
        "priya-shah",
        now - Duration::hours(10),
        "pending",
        None,
        None,
    )
    .await;

    // Excluded breaches: exercise, notified, not_required, another owner, another workspace.
    let exercise_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-004",
        "Tabletop breach drill",
        "Drill",
        "personal_data_breach",
        true,
        "open",
        "inc-exercise",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        exercise_inc,
        "priya-shah",
        now - Duration::hours(80),
        "pending",
        None,
        None,
    )
    .await;

    let notified_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-005",
        "Already notified breach",
        "Notified",
        "personal_data_breach",
        false,
        "contained",
        "inc-notified",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        notified_inc,
        "priya-shah",
        now - Duration::hours(80),
        "notify",
        Some(now - Duration::hours(70)),
        None,
    )
    .await;

    let not_req_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-006",
        "Encrypted disk loss",
        "Not required",
        "personal_data_breach",
        false,
        "contained",
        "inc-not-req",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        not_req_inc,
        "priya-shah",
        now - Duration::hours(80),
        "not_required",
        None,
        None,
    )
    .await;

    let marcus_inc = seed_incident(
        &pool,
        &ws,
        "marcus-lee",
        "INC-2026-007",
        "Marcus breach",
        "Marcus breach details",
        "personal_data_breach",
        false,
        "open",
        "inc-marcus",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        marcus_inc,
        "marcus-lee",
        now - Duration::hours(80),
        "pending",
        None,
        None,
    )
    .await;

    let other_ws_inc = seed_incident(
        &pool,
        &other_ws,
        "priya-shah",
        "INC-2026-999",
        "Other workspace breach",
        "Other ws",
        "personal_data_breach",
        false,
        "open",
        "inc-other-ws",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &other_ws,
        other_ws_inc,
        "priya-shah",
        now - Duration::hours(80),
        "pending",
        None,
        None,
    )
    .await;

    // Closing follow-up items on a closed security incident.
    let closed_inc = seed_incident(
        &pool,
        &ws,
        "marcus-lee",
        "INC-2026-008",
        "Production outage review",
        "Closed incident",
        "security",
        false,
        "closed",
        "inc-closed",
    )
    .await;
    let overdue_fu = seed_follow_up(
        &pool,
        &ws,
        closed_inc,
        "priya-shah",
        "Rotate service keys",
        Some(behind(today, 2)),
        false,
    )
    .await;
    seed_follow_up(
        &pool,
        &ws,
        closed_inc,
        "priya-shah",
        "Add alerting runbook",
        Some(ahead(today, 2)),
        false,
    )
    .await;
    seed_follow_up(
        &pool,
        &ws,
        closed_inc,
        "priya-shah",
        "Schedule postmortem readout",
        None,
        false,
    )
    .await;
    seed_follow_up(
        &pool,
        &ws,
        closed_inc,
        "priya-shah",
        "Already finished action",
        Some(behind(today, 3)),
        true,
    )
    .await;
    seed_follow_up(
        &pool,
        &ws,
        closed_inc,
        "marcus-lee",
        "Marcus closing action",
        Some(behind(today, 2)),
        false,
    )
    .await;
    seed_follow_up(
        &pool,
        &other_ws,
        other_ws_inc,
        "priya-shah",
        "Other workspace follow-up",
        Some(behind(today, 2)),
        false,
    )
    .await;

    let (status, priya_body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_body}");
    assert_eq!(
        all_of_kind(&priya_body, "security_incident"),
        vec![
            (
                "overdue".into(),
                "INC-2026-001 · Export token exposure".into(),
            ),
            (
                "dueSoon".into(),
                "INC-2026-002 · Misconfigured backup bucket".into(),
            ),
            (
                "upcoming".into(),
                "INC-2026-003 · Early triage breach".into(),
            ),
        ]
    );
    let breach_item = &items_of_kind(&priya_body, "overdue", "security_incident")[0];
    assert_eq!(breach_item["id"], overdue_inc.to_string());
    assert_eq!(breach_item["primaryAction"], "open_incident");
    assert_eq!(breach_item["detail"], Value::Null);

    assert_eq!(
        all_of_kind(&priya_body, "incident_follow_up"),
        vec![
            (
                "overdue".into(),
                "INC-2026-008 · Rotate service keys".into(),
            ),
            (
                "dueSoon".into(),
                "INC-2026-008 · Add alerting runbook".into(),
            ),
            (
                "noDate".into(),
                "INC-2026-008 · Schedule postmortem readout".into(),
            ),
        ]
    );
    let fu_item = &items_of_kind(&priya_body, "overdue", "incident_follow_up")[0];
    assert_eq!(fu_item["id"], overdue_fu.to_string());
    assert_eq!(fu_item["parentId"], closed_inc.to_string());
    assert_eq!(fu_item["primaryAction"], "open_incident_follow_up");
    assert_eq!(fu_item["detail"], "Production outage review");

    // Privacy check: no narrative or contact details in My work payload.
    let serialized = priya_body.to_string();
    for forbidden in [
        "SENSITIVE-BREACH-NARRATIVE-99",
        "Bob Contactperson",
        "dpo-secret@example.test",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "Incident queue response leaked sensitive string {forbidden}: {serialized}"
        );
    }

    let (status, marcus_body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_body}");
    assert_eq!(
        all_of_kind(&marcus_body, "security_incident"),
        vec![("overdue".into(), "INC-2026-007 · Marcus breach".into())]
    );
    assert_eq!(
        all_of_kind(&marcus_body, "incident_follow_up"),
        vec![(
            "overdue".into(),
            "INC-2026-008 · Marcus closing action".into(),
        )]
    );

    // An incident whose owner can no longer open it asks the managers instead, a running clock once.
    seed_incident(
        &pool,
        &ws,
        "marcus-lee",
        "INC-2026-009",
        "Laptop left on a train",
        "Internal details",
        "security",
        false,
        "open",
        "inc-stuck",
    )
    .await;
    let (_, before) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(all_of_kind(&before, "security_incident").len(), 3);
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'marcus-lee'",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();
    let (_, after) = call(&app, MY_WORK, Some(&priya), None).await;
    let shown = all_of_kind(&after, "security_incident");
    assert_eq!(shown.len(), 5, "{after}");
    for (bucket, title) in [
        ("overdue", "INC-2026-007 · Marcus breach"),
        ("waiting", "INC-2026-009 · Laptop left on a train"),
    ] {
        assert!(shown.contains(&(bucket.into(), title.into())), "{after}");
    }
    let (_, contributor) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(all_of_kind(&contributor, "security_incident"), vec![]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn daily_digest_includes_all_five_registers_and_incident_follow_ups_without_pii() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let _priya = sign_in(&pool, &app, &ws, "priya-shah", Role::Operator).await;
    let _marcus = sign_in(&pool, &app, &ws, "marcus-lee", Role::Operator).await;
    let _other_priya = sign_in(&pool, &app, &other_ws, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;
    let now = db_now(&pool).await;

    // 1. Processing activity (due soon).
    seed_processing_activity(
        &pool,
        &ws,
        "priya-shah",
        "Billing analytics ROPA",
        "active",
        Some(behind(today, 28)),
        30,
        None,
        "dig-pa",
    )
    .await;

    // 2. Data subject request (overdue) with restricted PII row.
    let dsr_id = seed_dsr(
        &pool,
        &ws,
        "priya-shah",
        "DSR-2026-7777",
        behind(today, 35),
        behind(today, 1),
        "DIGEST-SECRET-SUMMARY",
        None,
        "dig-dsr",
    )
    .await;
    sqlx::query(
        "INSERT INTO data_subject_request_requesters (
             workspace_id, dsr_id, full_name, contact_email, updated_by_member_id
         )
         VALUES ($1, $2, 'Dana Digestsubject', 'dana.digest@example.test', 'priya-shah')",
    )
    .bind(&ws)
    .bind(dsr_id)
    .execute(&pool)
    .await
    .unwrap();

    // 3. Vulnerability (overdue).
    seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "JWT signature bypass",
        "open",
        behind(today, 35),
        behind(today, 2),
        None,
        None,
    )
    .await;

    // 4. Non-code emergency change (due soon).
    seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Emergency WAF rule bypass",
        "implemented",
        Some(now - Duration::hours(1)),
        Some(now + Duration::hours(36)),
        None,
        None,
    )
    .await;

    // 5. Personal data breach (due soon via explicit breach_due_soon_hours = 36 -> 24h left).
    seed_incident_settings(&pool, &ws, Some(36), "priya-shah").await;
    let breach_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-777",
        "Customer export leak",
        "DIGEST-BREACH-NARRATIVE-SECRET",
        "personal_data_breach",
        false,
        "investigating",
        "dig-inc",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        breach_inc,
        "priya-shah",
        now - Duration::hours(48),
        "pending",
        None,
        Some("digest-dpo@example.test"),
    )
    .await;

    // 6. Incident closing follow-up (overdue).
    seed_follow_up(
        &pool,
        &ws,
        breach_inc,
        "priya-shah",
        "Revoke stale export credentials",
        Some(behind(today, 1)),
        false,
    )
    .await;

    // Closed, retired, fixed, approved, notified, and completed items owned by Priya must stay out.
    seed_processing_activity(
        &pool,
        &ws,
        "priya-shah",
        "Retired digest ROPA",
        "retired",
        Some(behind(today, 60)),
        30,
        None,
        "dig-pa-retired",
    )
    .await;
    seed_dsr(
        &pool,
        &ws,
        "priya-shah",
        "DSR-2026-8888",
        behind(today, 40),
        behind(today, 5),
        "Closed DSR",
        Some(behind(today, 6)),
        "dig-dsr-closed",
    )
    .await;
    seed_vulnerability(
        &pool,
        &ws,
        "priya-shah",
        "Fixed digest vuln",
        "fixed",
        behind(today, 35),
        behind(today, 2),
        None,
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Closed digest emergency change",
        "closed",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        None,
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Approved digest emergency change",
        "implemented",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        Some("marcus-lee"),
        None,
    )
    .await;
    let notified_inc = seed_incident(
        &pool,
        &ws,
        "priya-shah",
        "INC-2026-778",
        "Notified digest breach",
        "Notified",
        "personal_data_breach",
        false,
        "contained",
        "dig-inc-notified",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        notified_inc,
        "priya-shah",
        now - Duration::hours(80),
        "notify",
        Some(now - Duration::hours(70)),
        None,
    )
    .await;
    seed_follow_up(
        &pool,
        &ws,
        breach_inc,
        "priya-shah",
        "Completed digest follow-up",
        Some(behind(today, 2)),
        true,
    )
    .await;

    // Items owned by another member and another workspace must stay out of Priya's digest.
    seed_vulnerability(
        &pool,
        &ws,
        "marcus-lee",
        "Marcus digest vuln",
        "open",
        behind(today, 35),
        behind(today, 2),
        None,
        None,
    )
    .await;
    seed_vulnerability(
        &pool,
        &other_ws,
        "priya-shah",
        "Other workspace digest vuln",
        "open",
        behind(today, 35),
        behind(today, 2),
        None,
        None,
    )
    .await;

    let member = Member::new(
        &ws,
        "priya-shah",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let mut conn = pool.acquire().await.unwrap();
    let work = due_work(&mut conn, &member, Some(7), None).await.unwrap();
    let message = Message::digest(work, Vec::new(), 0)
        .expect("Priya has due and overdue items across registers");
    let (subject, email_body) = message.email(ORIGIN, "en");
    let webhook_text =
        String::from_utf8(message.webhook(ORIGIN, &ws, 1, Some("priya-shah"))).unwrap();

    for expected in [
        "Billing analytics ROPA",
        "DSR-2026-7777",
        "JWT signature bypass",
        "Emergency WAF rule bypass",
        "INC-2026-777 · Customer export leak",
        "INC-2026-777 · Revoke stale export credentials",
    ] {
        assert!(
            email_body.contains(expected),
            "digest email missing {expected}:\n{subject}\n{email_body}"
        );
        assert!(
            webhook_text.contains(expected),
            "digest webhook missing {expected}:\n{webhook_text}"
        );
    }

    for excluded in [
        "Retired digest ROPA",
        "DSR-2026-8888",
        "Fixed digest vuln",
        "Closed digest emergency change",
        "Approved digest emergency change",
        "Notified digest breach",
        "Completed digest follow-up",
        "Marcus digest vuln",
        "Other workspace digest vuln",
        "Dana Digestsubject",
        "dana.digest@example.test",
        "DIGEST-SECRET-SUMMARY",
        "DIGEST-BREACH-NARRATIVE-SECRET",
        "digest-dpo@example.test",
    ] {
        assert!(
            !subject.contains(excluded)
                && !email_body.contains(excluded)
                && !webhook_text.contains(excluded),
            "digest leaked forbidden text {excluded}"
        );
    }

    // An unauthorized Contributor owning overdue items across all five registers + follow-up gets
    // an empty due_work queue and no digest message.
    let _contrib =
        sign_in_presets(&pool, &app, &ws, "contrib-digest", &[Preset::Contributor]).await;
    seed_processing_activity(
        &pool,
        &ws,
        "contrib-digest",
        "Contributor overdue ROPA",
        "active",
        Some(behind(today, 45)),
        30,
        None,
        "dig-contrib-pa",
    )
    .await;
    seed_dsr(
        &pool,
        &ws,
        "contrib-digest",
        "DSR-2026-CONTRIB",
        behind(today, 35),
        behind(today, 2),
        "Contributor overdue DSR",
        None,
        "dig-contrib-dsr",
    )
    .await;
    seed_vulnerability(
        &pool,
        &ws,
        "contrib-digest",
        "Contributor overdue vuln",
        "open",
        behind(today, 35),
        behind(today, 2),
        None,
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "contrib-digest",
        "Contributor overdue change",
        "implemented",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        None,
        None,
    )
    .await;
    let contrib_inc = seed_incident(
        &pool,
        &ws,
        "contrib-digest",
        "INC-2026-CONTRIB",
        "Contributor overdue breach",
        "Contributor breach",
        "personal_data_breach",
        false,
        "open",
        "dig-contrib-inc",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws,
        contrib_inc,
        "contrib-digest",
        now - Duration::hours(75),
        "pending",
        None,
        None,
    )
    .await;
    seed_follow_up(
        &pool,
        &ws,
        contrib_inc,
        "contrib-digest",
        "Contributor overdue follow-up",
        Some(behind(today, 2)),
        false,
    )
    .await;

    let contrib_member = Member::new(
        &ws,
        "contrib-digest",
        Role::Operator,
        &[Preset::Contributor],
    );
    let contrib_work = due_work(&mut conn, &contrib_member, Some(7), None)
        .await
        .unwrap();
    assert_eq!(
        contrib_work
            .items
            .iter()
            .map(|item| item.title.as_str())
            .collect::<Vec<_>>(),
        ["INC-2026-CONTRIB · Contributor overdue follow-up"],
        "Contributor must receive their own follow-up and no register item in due_work"
    );

    // A workspace with breach_due_soon_hours unset (NULL) keeps pre-deadline breaches out of the
    // digest even when due_soon_days = 7.
    let ws_unset = access::random_token().unwrap();
    let _unset_priya = sign_in(&pool, &app, &ws_unset, "priya-shah", Role::Operator).await;
    let unset_inc = seed_incident(
        &pool,
        &ws_unset,
        "priya-shah",
        "INC-2026-UNSET",
        "Unset window pre-deadline breach",
        "Internal details",
        "personal_data_breach",
        false,
        "investigating",
        "dig-unset-inc",
    )
    .await;
    seed_breach_assessment(
        &pool,
        &ws_unset,
        unset_inc,
        "priya-shah",
        now - Duration::hours(48),
        "pending",
        None,
        None,
    )
    .await;
    let unset_member = Member::new(
        &ws_unset,
        "priya-shah",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let unset_work = due_work(&mut conn, &unset_member, Some(7), None)
        .await
        .unwrap();
    assert!(
        unset_work.items.is_empty(),
        "Pre-deadline breach with unset breach_due_soon_hours must stay out of digest"
    );
    assert!(Message::digest(unset_work, Vec::new(), 0).is_none());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn members_lacking_register_view_permission_see_zero_register_items() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let ws = access::random_token().unwrap();
    let today = today(&pool).await;
    let now = db_now(&pool).await;

    let internal_cases: [(&str, Preset, &[&str]); 3] = [
        (
            "owner-only",
            Preset::ControlOwner,
            &[
                "processing_activity",
                "vulnerability",
                "change_record",
                "security_incident",
            ],
        ),
        (
            "admin-only",
            Preset::Administrator,
            &[
                "processing_activity",
                "vulnerability",
                "change_record",
                "security_incident",
            ],
        ),
        (
            "contrib-only",
            Preset::Contributor,
            &[
                "processing_activity",
                "data_subject_request",
                "vulnerability",
                "change_record",
                "security_incident",
            ],
        ),
    ];

    let mut conn = pool.acquire().await.unwrap();

    for (index, (member_id, preset, forbidden_kinds)) in internal_cases.iter().enumerate() {
        let cookie = sign_in_presets(&pool, &app, &ws, member_id, &[*preset]).await;

        seed_processing_activity(
            &pool,
            &ws,
            member_id,
            &format!("PA {member_id}"),
            "active",
            Some(behind(today, 45)),
            30,
            None,
            &format!("neg-pa-{index}"),
        )
        .await;
        if *preset == Preset::Contributor {
            seed_dsr(
                &pool,
                &ws,
                member_id,
                &format!("DSR-NEG-{index}"),
                behind(today, 35),
                behind(today, 2),
                "Contributor DSR",
                None,
                &format!("neg-dsr-{index}"),
            )
            .await;
        }
        seed_vulnerability(
            &pool,
            &ws,
            member_id,
            &format!("Vuln {member_id}"),
            "open",
            behind(today, 35),
            behind(today, 2),
            None,
            None,
        )
        .await;
        seed_emergency_change(
            &pool,
            &ws,
            member_id,
            &format!("Change {member_id}"),
            "implemented",
            Some(now - Duration::hours(26)),
            Some(now - Duration::hours(2)),
            None,
            None,
        )
        .await;
        let breach_inc = seed_incident(
            &pool,
            &ws,
            member_id,
            &format!("INC-NEG-B-{index}"),
            &format!("Breach {member_id}"),
            "Internal details",
            "personal_data_breach",
            false,
            "investigating",
            &format!("neg-inc-b-{index}"),
        )
        .await;
        seed_breach_assessment(
            &pool,
            &ws,
            breach_inc,
            member_id,
            now - Duration::hours(73),
            "pending",
            None,
            None,
        )
        .await;
        let closed_inc = seed_incident(
            &pool,
            &ws,
            member_id,
            &format!("INC-NEG-F-{index}"),
            &format!("Closed {member_id}"),
            "Closed incident",
            "security",
            false,
            "closed",
            &format!("neg-inc-f-{index}"),
        )
        .await;
        seed_follow_up(
            &pool,
            &ws,
            closed_inc,
            member_id,
            &format!("Follow-up {member_id}"),
            Some(behind(today, 2)),
            false,
        )
        .await;

        let (status, body) = call(&app, MY_WORK, Some(&cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{member_id}: {body}");
        for kind in *forbidden_kinds {
            assert!(
                all_of_kind(&body, kind).is_empty(),
                "{member_id} ({preset:?}) must see 0 {kind} items in /api/my-work: {body}"
            );
        }

        let member = Member::new(&ws, member_id, Role::Operator, &[*preset]);
        let work = due_work(&mut conn, &member, Some(7), None).await.unwrap();
        // The follow-up is theirs to finish, whatever they may read of the register it belongs to.
        assert_eq!(
            work.items
                .iter()
                .map(|item| item.title.as_str())
                .collect::<Vec<_>>(),
            [format!("INC-NEG-F-{index} · Follow-up {member_id}")],
            "{member_id} ({preset:?}) must receive only their own follow-up in due_work"
        );
    }

    // External Reviewer must see 0 change_record items in /api/my-work and due_work.
    let reviewer_cookie = sign_in(&pool, &app, &ws, "ext-reviewer", Role::Reviewer).await;
    seed_emergency_change(
        &pool,
        &ws,
        "ext-reviewer",
        "Reviewer requested emergency change",
        "implemented",
        Some(now - Duration::hours(26)),
        Some(now - Duration::hours(2)),
        None,
        None,
    )
    .await;
    let (status, reviewer_body) = call(&app, MY_WORK, Some(&reviewer_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{reviewer_body}");
    assert!(
        all_of_kind(&reviewer_body, "change_record").is_empty(),
        "Reviewer must see 0 change_record items: {reviewer_body}"
    );
    let reviewer_member = Member::new(&ws, "ext-reviewer", Role::Reviewer, &[]);
    let reviewer_work = due_work(&mut conn, &reviewer_member, Some(7), None)
        .await
        .unwrap();
    assert!(reviewer_work.items.is_empty());

    // Emergency changes notify ONLY the requester, never a second Operator.
    let requester_cookie = sign_in(&pool, &app, &ws, "req-operator", Role::Operator).await;
    let peer_cookie = sign_in(&pool, &app, &ws, "peer-operator", Role::Operator).await;
    seed_emergency_change(
        &pool,
        &ws,
        "req-operator",
        "Requester-only emergency change",
        "implemented",
        Some(now - Duration::hours(26)),
        Some(now - Duration::hours(2)),
        None,
        None,
    )
    .await;

    let (status, req_body) = call(&app, MY_WORK, Some(&requester_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{req_body}");
    assert_eq!(
        all_of_kind(&req_body, "change_record"),
        vec![("overdue".into(), "Requester-only emergency change".into())]
    );

    let (status, peer_body) = call(&app, MY_WORK, Some(&peer_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{peer_body}");
    assert!(
        all_of_kind(&peer_body, "change_record").is_empty(),
        "Non-requester operator must see 0 emergency change items: {peer_body}"
    );
    let peer_member = Member::new(
        &ws,
        "peer-operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let peer_work = due_work(&mut conn, &peer_member, Some(7), None)
        .await
        .unwrap();
    // The change still lacks its approval, which another member than the requester gives.
    let asked = peer_work
        .items
        .iter()
        .filter(|item| item.title == "Requester-only emergency change");
    assert_eq!(asked.count(), 1);

    // An approved change waits for its requester to record that it was carried out, and for every
    // program manager once the requester may not record it.
    for (requester, title) in [
        ("req-operator", "Approved and not carried out"),
        ("gone-member", "Approved for somebody who left"),
    ] {
        seed_emergency_change(
            &pool,
            &ws,
            requester,
            title,
            "approved",
            None,
            None,
            Some("peer-operator"),
            None,
        )
        .await;
    }
    let left = (
        "waiting".to_owned(),
        "Approved for somebody who left".to_owned(),
    );
    let (_, peer_body) = call(&app, MY_WORK, Some(&peer_cookie), None).await;
    assert_eq!(all_of_kind(&peer_body, "change_record"), [left]);
    // Several are one row and one line of the digest, apart from the emergency change of the same kind.
    sqlx::query(
        "UPDATE change_records SET planned_at = statement_timestamp() - interval '40 days'
         WHERE workspace_id = $1 AND state = 'approved'",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();
    let (_, req_body) = call(&app, MY_WORK, Some(&requester_cookie), None).await;
    let counts: Vec<_> = items_of_kind(&req_body, "overdue", "change_record")
        .iter()
        .map(|item| (item["primaryAction"].clone(), item["count"].clone()))
        .collect();
    assert_eq!(
        counts,
        [
            (json!("implement_change"), json!(2)),
            (json!("open_change_record"), json!(1))
        ]
    );
    // The register lists the ones each member's row counts.
    for (cookie, filter, total) in [
        (&requester_cookie, "work=mine&workState=overdue", 2),
        (&peer_cookie, "work=mine&workState=overdue", 1),
        (&peer_cookie, "work=no_owner", 1),
        (&peer_cookie, "work=everyone&workState=overdue", 2),
        (&peer_cookie, "work=everyone&workState=waiting", 0),
    ] {
        let (_, page) = call(&app, &format!("/api/changes?{filter}"), Some(cookie), None).await;
        assert_eq!(page["total"], total, "{filter}: {page}");
    }
    let requester = Member::new(
        &ws,
        "req-operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let work = due_work(&mut conn, &requester, Some(7), None)
        .await
        .unwrap();
    let (_, digest) = Message::digest(work, Vec::new(), 0)
        .unwrap()
        .email(ORIGIN, "en");
    assert_eq!(
        digest.matches("2 approved changes to record").count(),
        1,
        "{digest}"
    );
    assert!(!digest.contains("Approved and not carried out"), "{digest}");
}
