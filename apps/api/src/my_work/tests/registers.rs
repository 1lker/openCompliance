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
    ["overdue", "dueSoon", "upcoming", "waiting", "noDate"]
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

#[allow(clippy::too_many_arguments)]
async fn seed_processing_activity(
    pool: &PgPool,
    workspace: &str,
    owner: &str,
    name: &str,
    status: &str,
    last_reviewed_on: NaiveDate,
    review_interval_days: i32,
    request_id: &str,
) -> i64 {
    let activity_id: i64 = sqlx::query_scalar(
        "INSERT INTO processing_activities (workspace_id, created_by_member_id, request_id)
         VALUES ($1, $2, $3)
         RETURNING id",
    )
    .bind(workspace)
    .bind(owner)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap();

    sqlx::query(&format!(
        "INSERT INTO processing_activity_revisions (
             workspace_id, activity_id, revision, change, name, purpose, role, status,
             owner_member_id, review_interval_days, last_reviewed_on, revised_by_member_id,
             request_id, request_digest
         )
         VALUES (
             $1, $2, 1, 'created', $3, 'Synthetic processing purpose', 'controller',
             $4::processing_activity_status, $5, $6, $7, $5, $8, {DIGEST_BYTES_SQL}
         )"
    ))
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

    sqlx::query_scalar(&format!(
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
    ))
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
async fn seed_vulnerability(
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
    sqlx::query_scalar(&format!(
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
    ))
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
async fn processing_activities_due_soon_and_overdue_appear_only_for_owner_in_their_workspace() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &ws, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &ws, "marcus-lee", Role::Operator).await;
    let _other_priya = sign_in(&pool, &app, &other_ws, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;

    let overdue_id = seed_processing_activity(
        &pool,
        &ws,
        "priya-shah",
        "Customer billing ledger",
        "active",
        behind(today, 40),
        30,
        "pa-overdue",
    )
    .await;
    let due_soon_id = seed_processing_activity(
        &pool,
        &ws,
        "priya-shah",
        "Support ticket analytics",
        "active",
        behind(today, 28),
        30,
        "pa-due-soon",
    )
    .await;
    seed_processing_activity(
        &pool,
        &ws,
        "priya-shah",
        "Annual payroll archive",
        "active",
        today,
        90,
        "pa-upcoming",
    )
    .await;
    seed_processing_activity(
        &pool,
        &ws,
        "priya-shah",
        "Retired legacy CRM",
        "retired",
        behind(today, 60),
        30,
        "pa-retired",
    )
    .await;
    seed_processing_activity(
        &pool,
        &ws,
        "marcus-lee",
        "Marcus owned pipeline",
        "active",
        behind(today, 45),
        30,
        "pa-marcus",
    )
    .await;
    seed_processing_activity(
        &pool,
        &other_ws,
        "priya-shah",
        "Other workspace billing",
        "active",
        behind(today, 45),
        30,
        "pa-other-ws",
    )
    .await;

    let (status, priya_body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_body}");
    assert_eq!(
        all_of_kind(&priya_body, "processing_activity"),
        vec![
            ("overdue".into(), "Customer billing ledger".into()),
            ("dueSoon".into(), "Support ticket analytics".into()),
            ("upcoming".into(), "Annual payroll archive".into()),
        ]
    );
    let overdue_item = &items_of_kind(&priya_body, "overdue", "processing_activity")[0];
    assert_eq!(overdue_item["id"], overdue_id.to_string());
    assert_eq!(overdue_item["revision"], 1);
    assert_eq!(overdue_item["primaryAction"], "open_processing_activity");
    assert_eq!(overdue_item["dueOn"], json!(behind(today, 10)));

    let due_soon_item = &items_of_kind(&priya_body, "dueSoon", "processing_activity")[0];
    assert_eq!(due_soon_item["id"], due_soon_id.to_string());
    assert_eq!(due_soon_item["dueOn"], json!(ahead(today, 2)));

    let (status, marcus_body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_body}");
    assert_eq!(
        all_of_kind(&marcus_body, "processing_activity"),
        vec![("overdue".into(), "Marcus owned pipeline".into())]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn data_subject_requests_due_soon_and_overdue_respect_clock_and_hide_requester_pii() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &ws, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &ws, "marcus-lee", Role::Operator).await;
    let _other_priya = sign_in(&pool, &app, &other_ws, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;

    let overdue_id = seed_dsr(
        &pool,
        &ws,
        "priya-shah",
        "DSR-2026-0001",
        behind(today, 35),
        behind(today, 2),
        "SECRET-SUMMARY-EMAIL alice.secret@example.test",
        None,
        "dsr-overdue",
    )
    .await;
    sqlx::query(
        "INSERT INTO data_subject_request_requesters (
             workspace_id, dsr_id, full_name, contact_email, contact_details,
             identifying_notes, updated_by_member_id
         )
         VALUES (
             $1, $2, 'Alice Secretperson', 'alice.secret@example.test',
             '+1-555-0199-SECRET', 'Passport XYZ-SECRET', 'priya-shah'
         )",
    )
    .bind(&ws)
    .bind(overdue_id)
    .execute(&pool)
    .await
    .unwrap();

    seed_dsr(
        &pool,
        &ws,
        "priya-shah",
        "DSR-2026-0002",
        behind(today, 25),
        ahead(today, 3),
        "Standard erasure",
        None,
        "dsr-due-soon",
    )
    .await;

    // Active clock pause pushes initial_due_on (yesterday) out by 4 days to today + 3 (due soon).
    let paused_id = seed_dsr(
        &pool,
        &ws,
        "priya-shah",
        "DSR-2026-0003",
        behind(today, 32),
        behind(today, 1),
        "Paused for ID check",
        None,
        "dsr-paused",
    )
    .await;
    sqlx::query(
        "INSERT INTO dsr_clock_pauses (
             workspace_id, dsr_id, reason, paused_on, paused_by_member_id
         )
         VALUES ($1, $2, 'identity_verification_wait', $3, 'priya-shah')",
    )
    .bind(&ws)
    .bind(paused_id)
    .bind(behind(today, 4))
    .execute(&pool)
    .await
    .unwrap();

    seed_dsr(
        &pool,
        &ws,
        "priya-shah",
        "DSR-2026-0004",
        behind(today, 40),
        behind(today, 10),
        "Already closed",
        Some(behind(today, 11)),
        "dsr-closed",
    )
    .await;
    seed_dsr(
        &pool,
        &ws,
        "marcus-lee",
        "DSR-2026-0005",
        behind(today, 35),
        behind(today, 3),
        "Marcus request",
        None,
        "dsr-marcus",
    )
    .await;
    seed_dsr(
        &pool,
        &other_ws,
        "priya-shah",
        "DSR-2026-9999",
        behind(today, 35),
        behind(today, 3),
        "Other workspace request",
        None,
        "dsr-other-ws",
    )
    .await;

    let (status, priya_body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_body}");
    assert_eq!(
        all_of_kind(&priya_body, "data_subject_request"),
        vec![
            ("overdue".into(), "DSR-2026-0001".into()),
            ("dueSoon".into(), "DSR-2026-0002".into()),
            ("dueSoon".into(), "DSR-2026-0003".into()),
        ]
    );
    let overdue_item = &items_of_kind(&priya_body, "overdue", "data_subject_request")[0];
    assert_eq!(overdue_item["id"], overdue_id.to_string());
    assert_eq!(overdue_item["primaryAction"], "open_data_subject_request");
    assert_eq!(overdue_item["detail"], Value::Null);
    assert_eq!(overdue_item["dueOn"], json!(behind(today, 2)));

    // Strict privacy check: no data subject name, email, phone, notes, or free-text summary.
    let serialized = priya_body.to_string();
    for forbidden in [
        "Alice Secretperson",
        "alice.secret@example.test",
        "+1-555-0199-SECRET",
        "Passport XYZ-SECRET",
        "SECRET-SUMMARY-EMAIL",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "DSR queue response leaked sensitive string {forbidden}: {serialized}"
        );
    }

    let (status, marcus_body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_body}");
    assert_eq!(
        all_of_kind(&marcus_body, "data_subject_request"),
        vec![("overdue".into(), "DSR-2026-0005".into())]
    );

    // Control owners are admitted by DSR_OWNERS and see their own DSRs; contributors are not.
    let cara = sign_in(&pool, &app, &ws, "cara-diaz", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'cara-diaz'",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();
    seed_dsr(
        &pool,
        &ws,
        "cara-diaz",
        "DSR-2026-0006",
        behind(today, 35),
        behind(today, 1),
        "Control owner DSR",
        None,
        "dsr-cara",
    )
    .await;
    let (status, cara_body) = call(&app, MY_WORK, Some(&cara), None).await;
    assert_eq!(status, StatusCode::OK, "{cara_body}");
    assert_eq!(
        all_of_kind(&cara_body, "data_subject_request"),
        vec![("overdue".into(), "DSR-2026-0006".into())]
    );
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
async fn emergency_change_records_due_soon_and_sub_day_overdue_appear_for_requester() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &ws, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &ws, "marcus-lee", Role::Operator).await;
    let sofia = sign_in(&pool, &app, &ws, "sofia-rossi", Role::Participant).await;
    let _other_priya = sign_in(&pool, &app, &other_ws, "priya-shah", Role::Operator).await;
    let now = db_now(&pool).await;

    // Sub-day overdue: 2 hours past emergency_approval_due_at must already classify as overdue.
    let overdue_id = seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Emergency firewall rule hotfix",
        "implemented",
        Some(now - Duration::hours(26)),
        Some(now - Duration::hours(2)),
        None,
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Emergency IdP cert rotation",
        "implemented",
        Some(now - Duration::hours(1)),
        Some(now + Duration::hours(36)),
        None,
        None,
    )
    .await;
    // Approved, rejected, and unimplemented emergency changes must NOT appear.
    seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Approved emergency change",
        "implemented",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        Some("marcus-lee"),
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Rejected emergency change",
        "rejected",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        None,
        Some("marcus-lee"),
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "priya-shah",
        "Draft emergency change",
        "draft",
        None,
        None,
        None,
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "marcus-lee",
        "Marcus emergency DNS fix",
        "implemented",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        None,
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &ws,
        "sofia-rossi",
        "Participant emergency change",
        "implemented",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        None,
        None,
    )
    .await;
    seed_emergency_change(
        &pool,
        &other_ws,
        "priya-shah",
        "Other workspace emergency change",
        "implemented",
        Some(now - Duration::hours(30)),
        Some(now - Duration::hours(6)),
        None,
        None,
    )
    .await;

    let (status, priya_body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_body}");
    assert_eq!(
        all_of_kind(&priya_body, "change_record"),
        vec![
            ("overdue".into(), "Emergency firewall rule hotfix".into()),
            ("dueSoon".into(), "Emergency IdP cert rotation".into()),
        ]
    );
    let overdue_item = &items_of_kind(&priya_body, "overdue", "change_record")[0];
    assert_eq!(overdue_item["id"], overdue_id.to_string());
    assert_eq!(overdue_item["primaryAction"], "open_change_record");

    let (status, marcus_body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_body}");
    assert_eq!(
        all_of_kind(&marcus_body, "change_record"),
        vec![("overdue".into(), "Marcus emergency DNS fix".into())]
    );

    let (status, sofia_body) = call(&app, MY_WORK, Some(&sofia), None).await;
    assert_eq!(status, StatusCode::OK, "{sofia_body}");
    assert_eq!(
        all_of_kind(&sofia_body, "change_record"),
        vec![("overdue".into(), "Participant emergency change".into())]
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
        behind(today, 28),
        30,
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

    // 5. Personal data breach (due soon via fallback to due_soon_days when settings row is absent).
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
    let message = Message::digest(work).expect("Priya has due and overdue items across registers");
    let (subject, email_body) = message.email(ORIGIN);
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
}

#[test]
fn activity_labels_cover_all_six_registers_in_plain_words() {
    let six_register_events = [
        // Processing activities (9)
        "processing_activity_created",
        "processing_activity_revised",
        "processing_activity_reviewed",
        "processing_dpia_screened",
        "processing_dpia_recorded",
        "processing_register_exported",
        "audit_processing_export_selected",
        "audit_processing_export_removed",
        "audit_processing_export_read",
        // Data subject requests (13)
        "dsr_created",
        "dsr_updated",
        "dsr_identity_updated",
        "dsr_clock_paused",
        "dsr_clock_resumed",
        "dsr_deadline_extended",
        "dsr_closed",
        "dsr_anonymised",
        "dsr_retention_run",
        "dsr_exported",
        "dsr_settings_updated",
        "audit_dsr_read",
        "dsr_erasure_executed",
        // Vulnerabilities (14)
        "vulnerability_created",
        "vulnerability_updated",
        "vulnerability_fixed",
        "vulnerability_reopened",
        "vulnerability_acceptance_proposed",
        "vulnerability_acceptance_approved",
        "vulnerability_acceptance_rejected",
        "vulnerability_false_positive_proposed",
        "vulnerability_false_positive_confirmed",
        "vulnerability_false_positive_rejected",
        "vulnerability_policy_updated",
        "vulnerability_imported",
        "vulnerability_reviewer_selected",
        "vulnerability_reviewer_unselected",
        // Changes outside a code host (9)
        "change_record_created",
        "change_record_submitted",
        "change_record_approved",
        "change_record_rejected",
        "change_record_implemented",
        "change_record_closed",
        "change_record_imported",
        "change_record_settings_updated",
        "api_token_change_recorded",
        // Security incidents and personal data breaches (9)
        "incident_created",
        "incident_updated",
        "incident_state_changed",
        "incident_breach_updated",
        "incident_timeline_recorded",
        "incident_closed",
        "incident_engagement_pinned",
        "incident_engagement_unpinned",
        "audit_incident_read",
        // Governance: internal audits, management reviews, corrective actions (13)
        "governance_cadence_updated",
        "internal_audit_created",
        "internal_audit_revised",
        "internal_audit_finding_recorded",
        "audit_internal_audit_read",
        "management_review_created",
        "management_review_revised",
        "management_review_completed",
        "audit_management_review_read",
        "nonconformity_created",
        "nonconformity_revised",
        "nonconformity_effectiveness_reviewed",
        "audit_nonconformity_read",
    ];
    for kind in six_register_events {
        assert!(
            crate::workspace_activity::is_known_kind(kind),
            "register event {kind} is missing from EVENT_LABELS"
        );
        let label = crate::workspace_activity::event_label(kind);
        assert_ne!(
            label, "Recorded activity",
            "register event {kind} fell back to generic label"
        );
        assert!(
            !label.contains('_'),
            "register event {kind} label contains raw underscore: {label}"
        );
    }
}
