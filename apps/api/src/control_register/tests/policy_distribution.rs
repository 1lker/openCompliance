use std::{sync::Arc, time::Duration};

use axum::{Extension, http::Method};
use chrono::Days;
use open_compliance_views::notifications::config::{
    Config as NotificationConfig, Smtp, SmtpSecurity,
};

use super::*;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const POLICIES: &str = "/api/program/policies";
const AUDIENCE: &str = "/api/program/policy-audience";
const MINE: &str = "/api/policy-acknowledgements";
const NEEDS_ATTENTION: &str = "/api/workspace/readiness/needs-attention";
const MY_WORK: &str = "/api/my-work";

async fn send_method(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut builder = Request::builder().method(method.clone()).uri(path);
    if method != Method::GET {
        builder = builder.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn call_method(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = send_method(app, method, path, cookie, body).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn call_raw(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = send_method(app, Method::GET, path, cookie, None).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, headers, bytes.to_vec())
}

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    foreign_workspace: String,
    operator: String,
    foreign_operator: String,
}

struct RevisionSpec<'a> {
    policy_id: &'a str,
    expected_revision: i32,
    req: &'a str,
    title: &'a str,
    content: &'a str,
    change_class: &'a str,
    change_reason: Option<&'a str>,
    effective_from: Option<&'a str>,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_notifications(None).await
    }

    async fn with_notifications(notifications: Option<NotificationConfig>) -> Self {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        let foreign_workspace = access::random_token().unwrap();
        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let mut app = crate::app(state, Path::new("unused"));
        if let Some(config) = notifications {
            app = app.layer(Extension(Arc::new(config)));
        }
        let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
        let foreign_operator =
            sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
        Self {
            pool,
            app,
            workspace,
            foreign_workspace,
            operator,
            foreign_operator,
        }
    }

    async fn today_utc(&self) -> NaiveDate {
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn participant(&self, member_id: &str) -> String {
        sign_in(
            &self.pool,
            &self.app,
            &self.workspace,
            member_id,
            Role::Participant,
        )
        .await
    }

    async fn set_profile(&self, member_id: &str, display_name: &str, email: Option<&str>) {
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id, member_id)
             DO UPDATE SET display_name = EXCLUDED.display_name, contact_email = EXCLUDED.contact_email",
        )
        .bind(&self.workspace)
        .bind(member_id)
        .bind(display_name)
        .bind(email)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn create_directory_person(
        &self,
        req: &str,
        display_name: &str,
        email: Option<&str>,
    ) -> Value {
        let mut body = json!({
            "workspaceId": self.workspace,
            "memberId": "operator",
            "requestId": req,
            "displayName": display_name,
        });
        if let Some(email) = email {
            body["email"] = json!(email);
        }
        let (status, created) = call(
            &self.app,
            &format!("{AUDIENCE}/people"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["person"].clone()
    }

    async fn create_group(
        &self,
        req: &str,
        name: &str,
        person_ids: Vec<String>,
        member_ids: Vec<String>,
    ) -> Value {
        let (status, created) = call(
            &self.app,
            &format!("{AUDIENCE}/groups"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": req,
                "name": name,
                "personIds": person_ids,
                "memberIds": member_ids,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["group"].clone()
    }

    async fn publish_v1(&self, req: &str, title: &str, content: &str) -> (String, Value) {
        let (status, created) = call(
            &self.app,
            POLICIES,
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-create"),
                "title": title,
                "content": content,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
        let (status, reviewed) = call(
            &self.app,
            &format!("{POLICIES}/{id}/revisions/1/review"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-review"),
                "decision": "approved",
                "reason": "Approved for distribution.",
                "singleOperator": true,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{reviewed}");
        let (status, published) = call(
            &self.app,
            &format!("{POLICIES}/{id}/revisions/1/publish"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-publish"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{published}");
        (id, published["revision"].clone())
    }

    async fn publish_revision(&self, spec: RevisionSpec<'_>) -> Value {
        let mut draft = json!({
            "workspaceId": self.workspace,
            "memberId": "operator",
            "requestId": format!("{}-revise", spec.req),
            "expectedRevision": spec.expected_revision,
            "title": spec.title,
            "content": spec.content,
            "changeClass": spec.change_class,
        });
        if let Some(reason) = spec.change_reason {
            draft["changeReason"] = json!(reason);
        }
        let (status, revised) = call(
            &self.app,
            &format!("{POLICIES}/{}/revisions", spec.policy_id),
            Some(&self.operator),
            Some(draft),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
        let next_rev = revised["revision"]["revision"].as_i64().unwrap() as i32;
        assert_eq!(next_rev, spec.expected_revision + 1);

        let (status, reviewed) = call(
            &self.app,
            &format!("{POLICIES}/{}/revisions/{next_rev}/review", spec.policy_id),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{}-review", spec.req),
                "decision": "approved",
                "reason": "Approved updated policy revision.",
                "singleOperator": true,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{reviewed}");

        let mut publish = json!({
            "workspaceId": self.workspace,
            "memberId": "operator",
            "requestId": format!("{}-publish", spec.req),
        });
        if let Some(date) = spec.effective_from {
            publish["effectiveFrom"] = json!(date);
        }
        let (status, published) = call(
            &self.app,
            &format!("{POLICIES}/{}/revisions/{next_rev}/publish", spec.policy_id),
            Some(&self.operator),
            Some(publish),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{published}");
        published["revision"].clone()
    }

    async fn acknowledge_as(
        &self,
        cookie: &str,
        member_id: &str,
        assignment_id: &str,
        req: &str,
    ) -> Value {
        let (status, detail) = call(
            &self.app,
            &format!("{MINE}/{assignment_id}"),
            Some(cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        let digest = detail["policy"]["revisionDigest"]
            .as_str()
            .unwrap()
            .to_owned();
        let (status, acked) = call(
            &self.app,
            &format!("{MINE}/{assignment_id}/acknowledge"),
            Some(cookie),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": member_id,
                "requestId": req,
                "revisionDigest": digest,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{acked}");
        acked["assignment"].clone()
    }
}

fn find_recipient(detail: &Value, predicate: impl Fn(&Value) -> bool) -> &Value {
    detail["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| predicate(row))
        .expect("expected matching recipient row")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn group_assignment_snapshots_active_members_and_marks_exclusions() {
    let f = Fixture::new().await;
    let (policy_id, _) = f
        .publish_v1(
            "a1",
            "Information Security Policy",
            "All personnel must protect workspace credentials and customer data.",
        )
        .await;

    let mut member_ids = Vec::new();
    for idx in 1..=5 {
        let member_id = format!("part-{idx}");
        let _ = f.participant(&member_id).await;
        f.set_profile(
            &member_id,
            &format!("Participant {idx}"),
            Some(&format!("part{idx}@example.test")),
        )
        .await;
        member_ids.push(member_id);
    }
    let mut person_ids = Vec::new();
    for idx in 1..=7 {
        let person = f
            .create_directory_person(
                &format!("staff-{idx}"),
                &format!("Directory Staff {idx}"),
                Some(&format!("staff{idx}@example.test")),
            )
            .await;
        person_ids.push(person["id"].as_str().unwrap().to_owned());
    }

    let group = f
        .create_group("grp-eng", "Engineering", person_ids, member_ids)
        .await;
    assert_eq!(group["memberCount"], 12);
    let group_id = group["id"].as_str().unwrap().to_owned();

    // Exclude part-5 from this policy before issuing the round.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-p5",
            "targetMemberId": "part-5",
            "policyId": policy_id,
            "reason": "Extended parental leave",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    assert_eq!(excl["exclusion"]["reason"], "Extended parental leave");

    let round_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "round-initial",
        "trigger": "initial",
        "groupIds": [group_id],
        "dueDays": 14,
    });
    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["round"]["roundNumber"], 1);
    assert_eq!(created["round"]["trigger"], "initial");
    assert_eq!(
        created["counts"],
        json!({
            "total": 12,
            "requiredTotal": 11,
            "acknowledged": 0,
            "pending": 11,
            "overdue": 0,
            "excluded": 1,
            "notRequired": 0,
        })
    );

    let recipients = created["recipients"].as_array().unwrap();
    assert_eq!(recipients.len(), 12);
    for row in recipients {
        assert_eq!(row["sourceKind"], "group");
        assert_eq!(row["sourceGroupId"], group_id);
        assert_eq!(row["sourceGroupName"], "Engineering");
        assert_eq!(row["addedReason"], "initial_snapshot");
    }

    let excluded_row = find_recipient(&created, |r| r["memberId"] == "part-5");
    assert_eq!(excluded_row["state"], "excluded");
    assert_eq!(excluded_row["closedReason"], "Extended parental leave");
    assert!(excluded_row["assignmentId"].is_null());

    for idx in 1..=4 {
        let mid = format!("part-{idx}");
        let row = find_recipient(&created, |r| r["memberId"] == mid);
        assert_eq!(row["state"], "pending");
        assert!(row["assignmentId"].is_string());
    }
    for idx in 1..=7 {
        let name = format!("Directory Staff {idx}");
        let row = find_recipient(&created, |r| r["displayName"] == name);
        assert_eq!(row["state"], "pending");
        assert!(row["memberId"].is_null());
        assert!(row["assignmentId"].is_null());
    }

    // Backdating the excluded person's due_on past today must never count them as overdue.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(excluded_row["id"].as_str().unwrap().parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, reloaded) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reloaded}");
    assert_eq!(reloaded["counts"]["overdue"], 0);
    assert_eq!(reloaded["counts"]["excluded"], 1);
    assert_eq!(reloaded["counts"]["requiredTotal"], 11);

    // Exact replay returns 200 OK with the same round.
    let (status, replayed) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["round"]["id"], round_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn joiner_added_to_group_receives_fresh_due_date_and_snapshot_history() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "a2",
            "Access Control Policy",
            "Least privilege applies to every workspace and production system.",
        )
        .await;

    let _ = f.participant("initial-member").await;
    let joiner_cookie = f.participant("joiner-member").await;
    let joiner_staff = f
        .create_directory_person("joiner-staff", "Jordan Joiner", Some("jordan@example.test"))
        .await;
    let joiner_staff_id = joiner_staff["id"].as_str().unwrap().to_owned();

    let group = f
        .create_group(
            "grp-platform",
            "Platform",
            Vec::new(),
            vec!["initial-member".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-platform",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 10,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    let round_id_i64 = round_id.parse::<i64>().unwrap();

    // Shift initial round/recipient due_on earlier so the joiner's fresh due_on is strictly later.
    let earlier_due = today + Days::new(3);
    sqlx::query(
        "UPDATE policy_distribution_rounds SET due_on = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(earlier_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(earlier_due)
    .execute(&f.pool)
    .await
    .unwrap();

    // Add both joiners to the targeted group.
    let (status, added) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "add-joiners",
            "memberIds": ["joiner-member"],
            "personIds": [joiner_staff_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["addedCount"], 2);
    assert_eq!(added["propagatedRoundsCount"], 2);

    let (status, detail) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["counts"]["total"], 3);
    assert_eq!(detail["counts"]["requiredTotal"], 3);
    assert_eq!(detail["counts"]["pending"], 3);

    let expected_joiner_due = (today + Days::new(10)).format("%Y-%m-%d").to_string();
    let initial_row = find_recipient(&detail, |r| r["memberId"] == "initial-member");
    assert_eq!(
        initial_row["dueOn"],
        earlier_due.format("%Y-%m-%d").to_string()
    );

    let joiner_p = find_recipient(&detail, |r| r["memberId"] == "joiner-member");
    assert_eq!(joiner_p["state"], "pending");
    assert_eq!(joiner_p["addedReason"], "joiner_added");
    assert_eq!(joiner_p["sourceKind"], "group");
    assert_eq!(joiner_p["sourceGroupName"], "Platform");
    assert_eq!(joiner_p["dueOn"], expected_joiner_due);
    assert!(joiner_p["assignmentId"].is_string());

    let joiner_s = find_recipient(&detail, |r| r["displayName"] == "Jordan Joiner");
    assert_eq!(joiner_s["state"], "pending");
    assert_eq!(joiner_s["addedReason"], "joiner_added");
    assert_eq!(joiner_s["dueOn"], expected_joiner_due);
    assert!(joiner_s["assignmentId"].is_null());

    // Participant joiner immediately sees the assignment in /api/policy-acknowledgements.
    let (status, mine) = call(&f.app, MINE, Some(&joiner_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(mine["assignments"][0]["dueOn"], expected_joiner_due);

    let joiner_events: Vec<&Value> = detail["snapshotHistory"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "joiner_added")
        .collect();
    assert_eq!(joiner_events.len(), 2, "{detail}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn leaver_deactivation_and_directory_leave_close_pending_as_not_required_preserving_acks() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let yesterday = today - Days::new(1);
    let (policy_id, _) = f
        .publish_v1(
            "a6",
            "Data Handling Policy",
            "Customer data must remain encrypted in transit and at rest.",
        )
        .await;

    let p_ack_cookie = f.participant("p-ack").await;
    f.set_profile("p-ack", "Acknowledged Leaver", None).await;

    // p-insert-leaver deliberately has NO pre-existing workspace_member_profiles row so
    // POST /api/members/p-insert-leaver/deactivate exercises the INSERT branch of the trigger.
    let _ = f.participant("p-insert-leaver").await;
    let insert_profile_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = 'p-insert-leaver'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(insert_profile_count, 0);

    // p-update-leaver HAS a pre-existing workspace_member_profiles row (UPDATE trigger branch).
    let _ = f.participant("p-update-leaver").await;
    f.set_profile("p-update-leaver", "Updated Profile Leaver", None)
        .await;

    let p_excl_cookie = f.participant("p-excl").await;
    f.set_profile("p-excl", "Sabbatical Member", None).await;

    let d_leaver = f
        .create_directory_person("dir-leaver", "Contractor Leaver", None)
        .await;
    let d_leaver_id = d_leaver["id"].as_str().unwrap().to_owned();

    // Exclude p-excl before the round starts.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-sabbatical",
            "targetMemberId": "p-excl",
            "reason": "On sabbatical",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let exclusion_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-leavers",
            "trigger": "initial",
            "memberIds": ["p-ack", "p-insert-leaver", "p-update-leaver", "p-excl"],
            "personIds": [d_leaver_id],
            "dueDays": 7,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    let round_id_i64 = round_id.parse::<i64>().unwrap();

    // p-ack acknowledges before leaving.
    let p_ack_row = find_recipient(&created, |r| r["memberId"] == "p-ack");
    let p_ack_assignment_id = p_ack_row["assignmentId"].as_str().unwrap().to_owned();
    let acked = f
        .acknowledge_as(&p_ack_cookie, "p-ack", &p_ack_assignment_id, "ack-p-ack")
        .await;
    let recorded_ack_at = acked["acknowledgedAt"].as_str().unwrap().to_owned();

    // Make the three pending leavers overdue before they leave.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2 AND acknowledged_at IS NULL AND closed_state IS NULL",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, before_leave) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_leave}");
    assert_eq!(before_leave["counts"]["overdue"], 3);
    assert_eq!(before_leave["counts"]["acknowledged"], 1);
    assert_eq!(before_leave["counts"]["excluded"], 1);

    // 1. Deactivate p-ack (already acknowledged), p-insert-leaver (INSERT branch), p-update-leaver (UPDATE branch).
    for member_id in ["p-ack", "p-insert-leaver", "p-update-leaver"] {
        let (status, deactivated) = call(
            &f.app,
            &format!("/api/members/{member_id}/deactivate"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "requestId": format!("deact-{member_id}"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{member_id}: {deactivated}");
    }

    // 2. Mark non-member directory person left via /leave.
    let (status, left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{d_leaver_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-contractor",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{left}");
    assert_eq!(left["closedRecipientsCount"], 1);
    assert_eq!(left["person"]["active"], false);

    let (status, after_leave) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_leave}");
    assert_eq!(
        after_leave["counts"],
        json!({
            "total": 5,
            "requiredTotal": 1,
            "acknowledged": 1,
            "pending": 0,
            "overdue": 0,
            "excluded": 1,
            "notRequired": 3,
        })
    );

    // Acknowledged leaver stays acknowledged with untouched timestamp and SQL row.
    let p_ack_after = find_recipient(&after_leave, |r| r["memberId"] == "p-ack");
    assert_eq!(p_ack_after["state"], "acknowledged");
    assert_eq!(p_ack_after["acknowledgedAt"], recorded_ack_at);
    let sql_ack_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_acknowledgements
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_ack_assignment_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(sql_ack_count, 1);

    // Every pending leaver closed as not_required with reason and dropped from overdue counts.
    for row in [
        find_recipient(&after_leave, |r| r["memberId"] == "p-insert-leaver"),
        find_recipient(&after_leave, |r| r["memberId"] == "p-update-leaver"),
        find_recipient(&after_leave, |r| r["displayName"] == "Contractor Leaver"),
    ] {
        assert_eq!(row["state"], "not_required", "{row}");
        assert_eq!(row["closedReason"], "Person left the workspace", "{row}");
        assert!(row["closedAt"].is_string());
    }

    // Overview overdue policy acknowledgements count drops to 0.
    let (status, attention) = call(&f.app, NEEDS_ATTENTION, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(
        attention["groups"]["overduePolicyAcknowledgements"]["total"],
        0
    );

    // 3. Ending p-excl's exclusion reopens their open-round recipient and restores participant grant.
    let (status, empty_mine) = call(&f.app, MINE, Some(&p_excl_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{empty_mine}");
    assert_eq!(empty_mine["assignments"], json!([]));

    let (status, ended) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{exclusion_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "end-sabbatical",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["affectedRecipientsCount"], 1);
    assert_eq!(ended["exclusion"]["active"], false);

    let (status, after_lift) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_lift}");
    let reopened = find_recipient(&after_lift, |r| r["memberId"] == "p-excl");
    assert_eq!(reopened["state"], "pending");
    assert!(reopened["assignmentId"].is_string());
    assert_eq!(after_lift["counts"]["excluded"], 0);
    assert_eq!(after_lift["counts"]["pending"], 1);
    assert_eq!(after_lift["counts"]["requiredTotal"], 2);

    let (status, restored_mine) = call(&f.app, MINE, Some(&p_excl_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{restored_mine}");
    assert_eq!(restored_mine["assignments"].as_array().unwrap().len(), 1);

    let history_kinds: Vec<&str> = after_lift["snapshotHistory"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ev| ev["kind"].as_str().unwrap())
        .collect();
    assert!(
        history_kinds.contains(&"leaver_closed"),
        "{history_kinds:?}"
    );
    assert!(
        history_kinds.contains(&"exclusion_lifted"),
        "{history_kinds:?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn material_revision_opens_new_round_while_minor_revision_does_not() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "a3",
            "Acceptable Use Policy",
            "Version 1: company equipment is for authorized work.",
        )
        .await;

    let p1_cookie = f.participant("p1").await;
    let _ = f.participant("p2").await;

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-v1",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let p1_v1_assignment = find_recipient(&round1, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&p1_cookie, "p1", &p1_v1_assignment, "ack-v1")
        .await;

    // 1. Publish a MINOR v2: must NOT open a new distribution round.
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "v2-minor",
        title: "Acceptable Use Policy",
        content: "Version 2: company equipment is for authorized work (minor clarification).",
        change_class: "minor",
        change_reason: Some("Clarified phrasing without changing obligations."),
        effective_from: None,
    })
    .await;

    let (status, after_minor) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_minor}");
    assert_eq!(after_minor["rounds"].as_array().unwrap().len(), 1);
    assert_eq!(after_minor["rounds"][0]["id"], round1_id);
    assert!(after_minor["rounds"][0]["closedAt"].is_null());
    assert_eq!(after_minor["rounds"][0]["counts"]["acknowledged"], 1);

    // 2. Publish a MATERIAL v3 effective today: automatically opens Round 2 and closes Round 1.
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 2,
        req: "v3-material",
        title: "Acceptable Use Policy",
        content: "Version 3: added mandatory endpoint encryption requirement.",
        change_class: "material",
        change_reason: None,
        effective_from: None,
    })
    .await;

    let (status, after_material) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_material}");
    let rounds = after_material["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 2, "{after_material}");
    let r2 = rounds.iter().find(|r| r["roundNumber"] == 2).unwrap();
    let r1 = rounds.iter().find(|r| r["roundNumber"] == 1).unwrap();
    assert_eq!(r2["revision"], 3);
    assert_eq!(r2["trigger"], "material_revision");
    assert!(r2["closedAt"].is_null());
    assert_eq!(r2["counts"]["requiredTotal"], 2);
    assert_eq!(r2["counts"]["pending"], 2);
    assert_eq!(r2["counts"]["acknowledged"], 0);
    assert!(r1["closedAt"].is_string());
    assert_eq!(r1["counts"]["acknowledged"], 1);

    // Participant p1 receives a fresh pending assignment for v3.
    let (status, mine) = call(&f.app, MINE, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert!(
        mine["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["revision"] == 3 && a["acknowledgedAt"].is_null()),
        "{mine}"
    );

    // 3. Future-dated MATERIAL v4 must NOT close Round 2 prematurely.
    let future_date = (today + Days::new(30)).format("%Y-%m-%d").to_string();
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 3,
        req: "v4-future",
        title: "Acceptable Use Policy",
        content: "Version 4: future-dated AI tool governance rules.",
        change_class: "material",
        change_reason: None,
        effective_from: Some(&future_date),
    })
    .await;

    let (status, while_future) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{while_future}");
    assert_eq!(while_future["rounds"].as_array().unwrap().len(), 2);
    let r2_still_open = while_future["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 2)
        .unwrap();
    assert!(r2_still_open["closedAt"].is_null());

    // Once v4's effective_from arrives, distribution read activates Round 3 automatically.
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 4",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, after_effective) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_effective}");
    let rounds = after_effective["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 3, "{after_effective}");
    let r3 = rounds.iter().find(|r| r["roundNumber"] == 3).unwrap();
    assert_eq!(r3["revision"], 4);
    assert_eq!(r3["trigger"], "material_revision");
    assert!(r3["closedAt"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn renewal_round_opens_fresh_pending_while_preserving_prior_acknowledgements() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "a4",
            "Code of Conduct",
            "Annual renewal policy text for all staff.",
        )
        .await;

    let p1_cookie = f.participant("p1").await;
    let _ = f.participant("p2").await;

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-1",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "dueDays": 14,
            "renewalIntervalMonths": 6,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let p1_r1_assignment_str = find_recipient(&round1, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p1_r1_assignment = p1_r1_assignment_str.parse::<i64>().unwrap();
    let _ = f
        .acknowledge_as(&p1_cookie, "p1", &p1_r1_assignment_str, "ack-r1")
        .await;

    // Snapshot Round 1's recorded acknowledgement and assignment row before renewal.
    let ack_before: (i64, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT assignment_id, request_id, acknowledged_at
         FROM policy_acknowledgements
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let assignment_before: (i64, i32, String, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT id, revision, recipient_member_id, revision_digest, assigned_at
         FROM policy_acknowledgement_assignments
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    // Manual renewal round on the same version using saved policy audience rules.
    let (status, round2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-2-renewal",
            "trigger": "renewal",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round2}");
    let round2_id = round2["round"]["id"].as_str().unwrap().to_owned();
    assert_eq!(round2["round"]["roundNumber"], 2);
    assert_eq!(round2["round"]["trigger"], "renewal");
    assert_eq!(round2["round"]["revision"], 1);
    assert_eq!(round2["counts"]["pending"], 2);
    assert_eq!(round2["counts"]["acknowledged"], 0);

    // Round 1's SQL rows remain byte-for-byte unchanged.
    let ack_after: (i64, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT assignment_id, request_id, acknowledged_at
         FROM policy_acknowledgements
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let assignment_after: (i64, i32, String, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT id, revision, recipient_member_id, revision_digest, assigned_at
         FROM policy_acknowledgement_assignments
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(ack_after, ack_before);
    assert_eq!(assignment_after, assignment_before);

    let (status, r1_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_after}");
    assert_eq!(r1_after["counts"]["acknowledged"], 1);

    // Verify setup-checklist does not double-count renewal rounds (counts only active round 2).
    let read_ack_step = |checklist: &Value| -> (i64, i64) {
        let step = checklist["stages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|stage| stage["steps"].as_array().unwrap().iter())
            .find(|step| step["key"] == "policies_acknowledged")
            .expect("policies_acknowledged step");
        (
            step["counts"][0]["done"].as_i64().unwrap(),
            step["counts"][0]["total"].as_i64().unwrap(),
        )
    };
    let (status, checklist_before_r2_ack) = call(
        &f.app,
        "/api/workspace/setup-checklist",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist_before_r2_ack}");
    assert_eq!(read_ack_step(&checklist_before_r2_ack), (0, 2));

    // Participant p1 receives a fresh pending assignment for Round 2 and can acknowledge it.
    let p1_r2_assignment = find_recipient(&round2, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(p1_r2_assignment, p1_r1_assignment_str);
    let _ = f
        .acknowledge_as(&p1_cookie, "p1", &p1_r2_assignment, "ack-r2")
        .await;

    let (status, checklist_after_r2_ack) = call(
        &f.app,
        "/api/workspace/setup-checklist",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist_after_r2_ack}");
    assert_eq!(read_ack_step(&checklist_after_r2_ack), (1, 2));

    // Link a control to the policy and verify GET /api/controls/{id}/policies reflects in-force rev.
    let (status, ctrl) = call(
        &f.app,
        "/api/controls",
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "ctrl-renewal",
            "title": "Annual Policy Review",
            "objective": "Ensure staff acknowledge the security policy annually.",
            "scope": "All staff",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": (today + Days::new(90)).format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl}");
    let control_id = ctrl["control"]["id"].as_str().unwrap().to_owned();
    let (status, linked) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/controls"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "link-renewal",
            "controlIds": [control_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let (status, ctrl_policies) = call(
        &f.app,
        &format!("/api/controls/{control_id}/policies"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_policies}");
    assert_eq!(ctrl_policies["links"].as_array().unwrap().len(), 1);
    assert_eq!(ctrl_policies["links"][0]["policy"]["inForceRevision"], 1);

    // Periodic renewal worker helper (`open_due_renewals_in_tx`) is idempotent.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '200 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round2_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut tx1 = f.pool.begin().await.unwrap();
    let opened_first =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx1,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx1.commit().await.unwrap();
    assert_eq!(opened_first, 1);

    let mut tx2 = f.pool.begin().await.unwrap();
    let opened_second =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx2,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx2.commit().await.unwrap();
    assert_eq!(opened_second, 0);

    let (status, overview) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["rounds"].as_array().unwrap().len(), 3);
    let r3 = overview["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 3)
        .unwrap();
    assert_eq!(r3["trigger"], "renewal");
    assert_eq!(r3["counts"]["pending"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pending_person_becomes_overdue_day_after_due_date_and_appears_in_overview_and_my_work() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let yesterday = today - Days::new(1);
    let yesterday_str = yesterday.format("%Y-%m-%d").to_string();

    let (policy_id, _) = f
        .publish_v1(
            "a5",
            "Incident Response Policy",
            "Report suspected security incidents within one hour.",
        )
        .await;
    let p1_cookie = f.participant("p1").await;

    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-due-today",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueOn": today_str,
            "renewalIntervalMonths": 12,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"].as_str().unwrap().to_owned();
    let round_id_i64 = round_id.parse::<i64>().unwrap();

    // Boundary: due_on == TODAY_UTC is NOT overdue yet.
    assert_eq!(round["counts"]["pending"], 1);
    assert_eq!(round["counts"]["overdue"], 0);
    assert_eq!(
        find_recipient(&round, |r| r["memberId"] == "p1")["state"],
        "pending"
    );

    let (status, att_today) = call(&f.app, NEEDS_ATTENTION, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{att_today}");
    assert_eq!(
        att_today["groups"]["overduePolicyAcknowledgements"]["total"],
        0
    );

    let (status, work_today) = call(&f.app, MY_WORK, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work_today}");
    assert_eq!(work_today["groups"]["overdue"]["items"], json!([]));
    let non_overdue_items: Vec<&Value> = ["dueSoon", "upcoming", "noDate"]
        .into_iter()
        .flat_map(|bucket| work_today["groups"][bucket]["items"].as_array().unwrap())
        .collect();
    assert!(
        non_overdue_items
            .iter()
            .any(|item| item["kind"] == "policy_acknowledgement" && item["dueOn"] == today_str),
        "{work_today}"
    );

    // Day after due_on (`due_on == TODAY_UTC - 1`): immediately overdue in round, overview, and My work.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '30 days',
             due_on = $3,
             next_renewal_on = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, overdue_round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overdue_round}");
    assert_eq!(overdue_round["counts"]["overdue"], 1);
    assert_eq!(overdue_round["counts"]["pending"], 0);
    assert_eq!(
        find_recipient(&overdue_round, |r| r["memberId"] == "p1")["state"],
        "overdue"
    );

    let (status, att_overdue) = call(&f.app, NEEDS_ATTENTION, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{att_overdue}");
    let overdue_group = &att_overdue["groups"]["overduePolicyAcknowledgements"];
    assert_eq!(overdue_group["total"], 1);
    assert_eq!(overdue_group["rows"][0]["id"], policy_id);
    assert_eq!(
        overdue_group["rows"][0]["recordKind"],
        "policy_acknowledgement"
    );
    assert_eq!(overdue_group["rows"][0]["revision"], 1);
    assert_eq!(overdue_group["rows"][0]["since"], yesterday_str);
    assert_eq!(
        att_overdue["groups"]["policyAcknowledgementRenewalsDue"]["total"],
        1
    );

    let (status, work_overdue) = call(&f.app, MY_WORK, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work_overdue}");
    let overdue_work = work_overdue["groups"]["overdue"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(overdue_work.len(), 1, "{work_overdue}");
    assert_eq!(overdue_work[0]["kind"], "policy_acknowledgement");
    assert_eq!(overdue_work[0]["dueOn"], yesterday_str);

    // Retiring the policy closes the open round and drops it from Overview overdue counts.
    let (status, retired) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/retire"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "retire-a5",
        })),
    )
    .await;
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "{status}: {retired}"
    );

    let (status, att_retired) = call(&f.app, NEEDS_ATTENTION, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{att_retired}");
    assert_eq!(
        att_retired["groups"]["overduePolicyAcknowledgements"]["total"],
        0
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn round_csv_and_json_export_reassign_and_remind_end_to_end() {
    let notif_config = NotificationConfig {
        smtp: Some(Smtp {
            host: "127.0.0.1".to_owned(),
            port: 2525,
            security: SmtpSecurity::None,
            from: "compliance@example.test".to_owned(),
            credentials: None,
        }),
        webhook: None,
        public_origin: ORIGIN.to_owned(),
        due_soon_days: Some(7),
        digest_hour_utc: 7,
        max_attempts: 3,
        retry_after: Duration::from_secs(300),
    };
    let f = Fixture::with_notifications(Some(notif_config)).await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "exp",
            "Vendor Access Policy",
            "External vendor access requires MFA and annual review.",
        )
        .await;

    let _ = f.participant("p1").await;
    f.set_profile("p1", "Priya One", Some("p1@example.test"))
        .await;
    let p2_cookie = f.participant("p2").await;
    f.set_profile("p2", "Paul Two", Some("p2@example.test"))
        .await;
    let _ = f.participant("p-rep").await;
    f.set_profile("p-rep", "Rachel Replacement", Some("rep@example.test"))
        .await;

    let formula_person = f
        .create_directory_person("formula", "=CMD('calc')", Some("+evil@example.test"))
        .await;
    let formula_id = formula_person["id"].as_str().unwrap().to_owned();

    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-export",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "personIds": [formula_id],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();

    // p2 acknowledges so the round has a mix of acknowledged and pending rows.
    let p2_aid = find_recipient(&created, |r| r["memberId"] == "p2")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f.acknowledge_as(&p2_cookie, "p2", &p2_aid, "ack-p2").await;

    let (status, screen_detail) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{screen_detail}");

    // 1. Export JSON & CSV and verify counts, digests, headers, and formula neutralization.
    let (status, json_headers, json_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json_headers[header::CONTENT_TYPE],
        "application/json; charset=utf-8"
    );
    let exported_json: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(exported_json["counts"], screen_detail["counts"]);
    assert_eq!(
        exported_json["revisionDigest"],
        screen_detail["round"]["revisionDigest"]
    );
    let roster_digest = exported_json["rosterDigest"].as_str().unwrap().to_owned();
    assert!(roster_digest.starts_with("sha256:"));
    assert_eq!(exported_json["rows"].as_array().unwrap().len(), 3);

    let (status, csv_headers, csv_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/export?format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(csv_headers[header::CONTENT_TYPE], "text/csv; charset=utf-8");
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    let lines: Vec<&str> = csv_text.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 4, "{csv_text}");
    assert!(lines[0].starts_with("policy_id,policy_title,revision,revision_digest,"));
    assert!(csv_text.contains(screen_detail["round"]["revisionDigest"].as_str().unwrap()));
    assert!(csv_text.contains(&roster_digest));
    assert!(csv_text.contains("'=CMD('calc')"), "{csv_text}");
    assert!(csv_text.contains("'+evil@example.test"), "{csv_text}");

    // 2. Reassign due date on p1, then reassign p1 to replacement member p-rep.
    let p1_rec_id = find_recipient(&screen_detail, |r| r["memberId"] == "p1")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reassign_path = format!(
        "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{p1_rec_id}/reassign"
    );
    let new_due = (today + Days::new(21)).format("%Y-%m-%d").to_string();
    let (status, updated_due) = call(
        &f.app,
        &reassign_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reassign-due",
            "dueOn": new_due,
            "reason": "Extended deadline",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_due}");
    assert_eq!(
        find_recipient(&updated_due, |r| r["memberId"] == "p1")["dueOn"],
        new_due
    );

    let rep_due = (today + Days::new(25)).format("%Y-%m-%d").to_string();
    let (status, reassigned) = call(
        &f.app,
        &reassign_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reassign-person",
            "dueOn": rep_due,
            "replacementMemberId": "p-rep",
            "reason": "Role handoff",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    let old_p1 = find_recipient(&reassigned, |r| r["memberId"] == "p1");
    assert_eq!(old_p1["state"], "not_required");
    assert_eq!(old_p1["closedReason"], "Role handoff");
    let new_rep = find_recipient(&reassigned, |r| r["memberId"] == "p-rep");
    assert_eq!(new_rep["state"], "pending");
    assert_eq!(new_rep["addedReason"], "reassignment");
    assert_eq!(new_rep["dueOn"], rep_due);
    assert!(new_rep["assignmentId"].is_string());

    // 3. Send reminder: p-rep queued via IAN-83, non-member suppressed cleanly, p2 & p1 skipped.
    let (status, reminded) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reminded}");
    assert_eq!(reminded["remindedCount"], 1);
    assert_eq!(reminded["suppressedCount"], 1);
    assert_eq!(reminded["alreadyRemindedTodayCount"], 0);
    assert_eq!(reminded["skippedClosedCount"], 2);

    let queued_deliveries: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT event, channel, recipient_member_id
         FROM notification_deliveries
         WHERE workspace_id = $1 AND event = 'policy_acknowledgement_reminder'",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        queued_deliveries,
        vec![(
            "policy_acknowledgement_reminder".to_owned(),
            "email".to_owned(),
            Some("p-rep".to_owned()),
        )]
    );

    // Second remind on the same UTC day deduplicates the sent participant while keeping the
    // suppressed non-member retryable.
    let (status, deduped) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-2",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deduped}");
    assert_eq!(deduped["remindedCount"], 0);
    assert_eq!(deduped["suppressedCount"], 1);
    assert_eq!(deduped["alreadyRemindedTodayCount"], 1);
    assert_eq!(deduped["skippedClosedCount"], 2);

    // Exact requestId replay returns 200 with original counts; mismatched payload returns 409.
    let (status, replayed) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["remindedCount"], 1);
    assert_eq!(replayed["suppressedCount"], 1);
    assert_eq!(replayed["alreadyRemindedTodayCount"], 0);
    assert_eq!(replayed["skippedClosedCount"], 2);

    let (status, conflict) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
            "recipientIds": [p1_rec_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "request_id_reused");

    // Snapshot history must never leak internal request_id markers.
    let (status, round_after_remind) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{round_after_remind}");
    let history = round_after_remind["snapshotHistory"].as_array().unwrap();
    let mut saw_reminded = false;
    for ev in history {
        let detail = ev["detail"].as_str().unwrap_or("");
        assert!(!detail.contains("request_id="), "{history:?}");
        if ev["kind"] == "recipient_reminded" {
            saw_reminded = true;
        }
    }
    assert!(saw_reminded, "{history:?}");

    // Reusing the same remind requestId on a second round returns 409 request_id_reused.
    let (status, round2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-2-for-remind-idem",
            "trigger": "reissue",
            "memberIds": ["p-rep"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round2}");
    let round2_id = round2["round"]["id"].as_str().unwrap().to_owned();
    let (status, cross_round_conflict) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round2_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{cross_round_conflict}");
    assert_eq!(cross_round_conflict["error"], "request_id_reused");

    // Activity events recorded for reassignment and reminder.
    let event_kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events
         WHERE workspace_id = $1 AND policy_id = $2
         ORDER BY id",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert!(
        event_kinds
            .iter()
            .any(|k| k == "policy_acknowledgement_reassigned"),
        "{event_kinds:?}"
    );
    assert!(
        event_kinds
            .iter()
            .any(|k| k == "policy_acknowledgement_reminded"),
        "{event_kinds:?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn participant_acknowledges_only_self_only_in_force_and_cannot_read_audience_or_cross_workspace()
 {
    let f = Fixture::new().await;
    let (policy_id, _) = f
        .publish_v1(
            "a7",
            "Remote Work Security Policy",
            "Use encrypted company laptops on untrusted networks.",
        )
        .await;

    let p1_cookie = f.participant("p1").await;
    let p2_cookie = f.participant("p2").await;

    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-a7",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"].as_str().unwrap().to_owned();
    let p1_aid = find_recipient(&round, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2_aid = find_recipient(&round, |r| r["memberId"] == "p2")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, p1_detail) =
        call(&f.app, &format!("{MINE}/{p1_aid}"), Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p1_detail}");
    assert_eq!(
        p1_detail["policy"]["agreementStatement"],
        "I have read and understood this policy."
    );
    let v1_digest = p1_detail["policy"]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // p2 cannot read or acknowledge p1's assignment.
    let hidden = (StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    assert_eq!(
        call(&f.app, &format!("{MINE}/{p1_aid}"), Some(&p2_cookie), None).await,
        hidden
    );
    assert_eq!(
        call(
            &f.app,
            &format!("{MINE}/{p1_aid}/acknowledge"),
            Some(&p2_cookie),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "p2",
                "requestId": "steal-ack",
                "revisionDigest": v1_digest,
            })),
        )
        .await,
        hidden
    );

    // Participant calling operator audience/distribution/timeline/roster routes receives 403 role_not_allowed.
    let forbidden = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for path in [
        format!("{AUDIENCE}/people"),
        format!("{AUDIENCE}/groups"),
        format!("{AUDIENCE}/exclusions"),
        format!("{POLICIES}/{policy_id}/distribution"),
        format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        format!("{POLICIES}/{policy_id}/timeline"),
        format!("{POLICIES}/{policy_id}/revisions/1/roster"),
    ] {
        assert_eq!(
            call(&f.app, &path, Some(&p1_cookie), None).await,
            forbidden,
            "path={path}"
        );
    }

    // Cross-workspace operator gets 404 byte-identical to missing policy.
    let missing_resp = call(
        &f.app,
        &format!("{POLICIES}/999999999/distribution"),
        Some(&f.foreign_operator),
        None,
    )
    .await;
    assert_eq!(missing_resp, hidden);
    for path in [
        format!("{POLICIES}/{policy_id}/distribution"),
        format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        format!("{POLICIES}/{policy_id}/timeline"),
        format!("{POLICIES}/{policy_id}/revisions/1/roster"),
    ] {
        assert_eq!(
            call(&f.app, &path, Some(&f.foreign_operator), None).await,
            missing_resp,
            "cross-workspace path={path}"
        );
    }

    // Also verify PUT /distribution/settings refuses cross-workspace with 404.
    assert_eq!(
        call_method(
            &f.app,
            Method::PUT,
            &format!("{POLICIES}/{policy_id}/distribution/settings"),
            Some(&f.foreign_operator),
            Some(json!({
                "workspaceId": f.foreign_workspace,
                "memberId": "operator",
                "requestId": "foreign-settings",
                "dueDays": 10,
            })),
        )
        .await,
        hidden
    );

    // p1 acknowledges v1 cleanly.
    let acked = f.acknowledge_as(&p1_cookie, "p1", &p1_aid, "p1-ack").await;
    assert!(acked["acknowledgedAt"].is_string());
    assert_eq!(acked["state"], "acknowledged");

    // Publish material v2 so v1 is superseded; p2 can no longer acknowledge superseded v1.
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "v2-supersede",
        title: "Remote Work Security Policy",
        content: "Version 2: mandatory hardware security keys.",
        change_class: "material",
        change_reason: None,
        effective_from: None,
    })
    .await;

    assert_eq!(
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await,
        hidden
    );
    assert_eq!(
        call(
            &f.app,
            &format!("{MINE}/{p2_aid}/acknowledge"),
            Some(&p2_cookie),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "p2",
                "requestId": "p2-late-v1",
                "revisionDigest": v1_digest,
            })),
        )
        .await,
        hidden
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_timeline_point_in_time_and_period_and_dated_roster_accuracy() {
    let f = Fixture::new().await;
    let (policy_id, _) = f
        .publish_v1(
            "tl",
            "Password & Authentication Policy",
            "Version 1: 12-character minimum with MFA.",
        )
        .await;
    let policy_id_i64 = policy_id.parse::<i64>().unwrap();

    let p_early_cookie = f.participant("p-early").await;
    f.set_profile("p-early", "Alice Early", Some("alice@example.test"))
        .await;
    let p_late_cookie = f.participant("p-late").await;
    f.set_profile("p-late", "Bob Late", Some("bob@example.test"))
        .await;
    let _ = f.participant("p-joiner").await;
    f.set_profile("p-joiner", "Cara Joiner", Some("cara@example.test"))
        .await;
    let _ = f.participant("p-excl").await;
    f.set_profile("p-excl", "Dana Excluded", Some("dana@example.test"))
        .await;
    let p_legacy_cookie = f.participant("p-legacy").await;
    f.set_profile("p-legacy", "Evan Legacy", Some("evan@example.test"))
        .await;

    // Exclude p-excl before issuing the round, then lift the exclusion after the round so we test
    // that point-in-time roster queries honor historical exclusion intervals.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-hist",
            "targetMemberId": "p-excl",
            "policyId": policy_id,
            "reason": "Medical leave in March",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let excl_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-hist",
            "trigger": "initial",
            "memberIds": ["p-early", "p-late", "p-joiner", "p-excl"],
            "dueDays": 30,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();

    // Legacy pre-0165 direct assignment (round_id IS NULL) for p-legacy on revision 1.
    let (status, legacy_assign) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "legacy-assign",
            "recipientMemberId": "p-legacy",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{legacy_assign}");
    let legacy_aid = legacy_assign["assignment"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Record real acknowledgements for p-early, p-late, and p-legacy while v1 is in force.
    let p_early_aid = find_recipient(&round, |r| r["memberId"] == "p-early")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p_late_aid = find_recipient(&round, |r| r["memberId"] == "p-late")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&p_early_cookie, "p-early", &p_early_aid, "ack-early")
        .await;
    let _ = f
        .acknowledge_as(&p_late_cookie, "p-late", &p_late_aid, "ack-late")
        .await;
    let _ = f
        .acknowledge_as(&p_legacy_cookie, "p-legacy", &legacy_aid, "ack-legacy")
        .await;

    // Lift p-excl's exclusion (in April in our timeline).
    let (status, lifted) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "lift-excl-hist",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{lifted}");

    // Publish v2 so timeline has v1 (effective 2026-01-01, superseded 2026-04-01) and v2 (effective 2026-04-01).
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "tl-v2",
        title: "Password & Authentication Policy",
        content: "Version 2: passkeys required for administrative access.",
        change_class: "material",
        change_reason: None,
        effective_from: None,
    })
    .await;

    // Backdate publications, round, recipient additions, acknowledgements, exclusion interval, and legacy row.
    sqlx::query(
        "UPDATE program_policy_publications SET effective_from = '2026-01-01'
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_id_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE program_policy_publications SET effective_from = '2026-04-01'
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(policy_id_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = '2026-01-05T09:00:00Z', due_on = '2026-02-01'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = '2026-01-05T09:00:00Z', due_on = '2026-02-01'
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    // p-joiner joined AFTER 2026-03-15.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = '2026-03-18T12:00:00Z'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'p-joiner'",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    // p-early acknowledged BEFORE 2026-03-15; p-late acknowledged AFTER 2026-03-15.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET acknowledged_at = '2026-01-20T12:00:00Z'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'p-early'",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET acknowledged_at = '2026-03-20T12:00:00Z'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'p-late'",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_exclusions
         SET excluded_at = '2026-02-10T00:00:00Z', ended_at = '2026-04-05T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(excl_id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = '2026-01-10T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_aid.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgements
         SET acknowledged_at = '2026-01-12T00:00:00Z'
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_aid.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Timeline point-in-time & operating-period queries.
    let (status, tl_mar) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?asOf=2026-03-15"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl_mar}");
    assert_eq!(tl_mar["inForceRevisions"], json!([1]));
    assert_eq!(tl_mar["versions"][0]["effectiveFrom"], "2026-01-01");
    assert_eq!(tl_mar["versions"][0]["supersededOn"], "2026-04-01");
    assert_eq!(tl_mar["versions"][0]["inForceForQuery"], true);
    assert_eq!(tl_mar["versions"][1]["inForceForQuery"], false);
    assert_eq!(tl_mar["versions"][0]["approval"]["decision"], "approved");

    let (status, tl_apr) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?asOf=2026-04-01"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl_apr}");
    assert_eq!(tl_apr["inForceRevisions"], json!([2]));
    assert!(tl_apr["versions"][1]["supersededOn"].is_null());

    let (status, tl_period) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?from=2026-01-01&to=2026-06-30"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl_period}");
    assert_eq!(tl_period["inForceRevisions"], json!([1, 2]));

    // 2. Point-in-time roster as of 2026-03-15.
    let (status, roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-03-15"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster}");
    assert_eq!(
        roster["counts"],
        json!({
            "total": 4,
            "requiredTotal": 3,
            "acknowledged": 2,
            "pending": 0,
            "overdue": 1,
            "excluded": 1,
            "notRequired": 0,
        })
    );
    let rows = roster["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    // Joiner added on 2026-03-18 MUST NOT appear as of 2026-03-15.
    assert!(
        !rows.iter().any(|r| r["memberId"] == "p-joiner"),
        "post-cutoff joiner leaked into roster: {roster}"
    );
    let early = rows.iter().find(|r| r["memberId"] == "p-early").unwrap();
    assert_eq!(early["state"], "acknowledged");
    assert!(early["acknowledgedAt"].is_string());
    assert!(early["revisionDigest"].is_string());

    // Person who acknowledged on 2026-03-20 MUST appear not yet acknowledged (overdue) on 2026-03-15.
    let late = rows.iter().find(|r| r["memberId"] == "p-late").unwrap();
    assert_eq!(late["state"], "overdue");
    assert!(late["acknowledgedAt"].is_null());
    assert!(late["revisionDigest"].is_null());

    // Person excluded during March stays excluded on 2026-03-15 even though exclusion ended in April.
    let excluded = rows.iter().find(|r| r["memberId"] == "p-excl").unwrap();
    assert_eq!(excluded["state"], "excluded");
    assert_eq!(excluded["reason"], "Medical leave in March");

    // Legacy round_id IS NULL assignment is included cleanly.
    let legacy = rows.iter().find(|r| r["memberId"] == "p-legacy").unwrap();
    assert_eq!(legacy["state"], "acknowledged");
    assert!(legacy["dueOn"].is_null());

    // Refuses asOf earlier than effective_from.
    let (status, bad_as_of) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2025-12-31"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_as_of}");

    // Deterministic JSON and CSV roster exports match rosterDigest.
    let expected_digest = roster["rosterDigest"].as_str().unwrap();
    let (status, _, json_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-03-15&format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exported_json: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(exported_json["rosterDigest"], expected_digest);
    assert_eq!(exported_json["counts"], roster["counts"]);

    let (status, _, csv_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-03-15&format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    assert!(csv_text.contains(expected_digest), "{csv_text}");
    assert!(!csv_text.contains("Cara Joiner"), "{csv_text}");

    // Querying after 2026-04-05 reflects the joiner, late acknowledgement, and lifted exclusion.
    let (status, later_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-04-10"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{later_roster}");
    let later_rows = later_roster["rows"].as_array().unwrap();
    assert_eq!(later_rows.len(), 5);
    assert_eq!(
        later_rows
            .iter()
            .find(|r| r["memberId"] == "p-late")
            .unwrap()["state"],
        "acknowledged"
    );
    assert!(later_rows.iter().any(|r| r["memberId"] == "p-joiner"));
    assert_eq!(
        later_rows
            .iter()
            .find(|r| r["memberId"] == "p-excl")
            .unwrap()["state"],
        "overdue"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn superseded_rounds_close_refuse_mutations_and_minor_revisions_preserve_renewal() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let p3 = f
        .create_directory_person("p3-extra", "Extra Staff", Some("extra@example.test"))
        .await;
    let p3_id = p3["id"].as_str().unwrap().to_owned();

    // 1. Explicit-dueOn Round 1 (no dueDays) closes and auto-reissues on material Rev 2.
    let (policy_id, _) = f
        .publish_v1("sup-v1", "Access Standard", "Version 1 text.")
        .await;
    let explicit_due = (today + Days::new(15)).format("%Y-%m-%d").to_string();
    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sup-r1",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueOn": explicit_due,
            "renewalIntervalMonths": 6,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["round"]["id"].as_str().unwrap().to_owned();
    let r1_rec_id = r1["recipients"][0]["id"].as_str().unwrap().to_owned();

    let today_str = today.format("%Y-%m-%d").to_string();
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "sup-v2",
        title: "Access Standard",
        content: "Version 2 material text.",
        change_class: "material",
        change_reason: Some("Material update"),
        effective_from: Some(&today_str),
    })
    .await;

    let (status, overview) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let rounds = overview["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 2, "{overview}");
    let r1_summary = rounds.iter().find(|r| r["id"] == r1_id).unwrap();
    assert!(r1_summary["closedAt"].is_string(), "{r1_summary}");
    let r2_summary = rounds.iter().find(|r| r["roundNumber"] == 2).unwrap();
    assert_eq!(r2_summary["revision"], 2);
    assert_eq!(r2_summary["trigger"], "material_revision");
    let r2_id = r2_summary["id"].as_str().unwrap().to_owned();

    // 2. Also verify explicit-dueOn Round 1 with saveAsPolicyDefaults: false still closes on Rev 2.
    let (p_no_def, _) = f
        .publish_v1("nodef-v1", "No Default Policy", "Initial text.")
        .await;
    let (status, nd_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_no_def}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "nodef-r1",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueOn": explicit_due,
            "saveAsPolicyDefaults": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nd_r1}");
    f.publish_revision(RevisionSpec {
        policy_id: &p_no_def,
        expected_revision: 1,
        req: "nodef-v2",
        title: "No Default Policy",
        content: "Material v2 text.",
        change_class: "material",
        change_reason: Some("Major change"),
        effective_from: Some(&today_str),
    })
    .await;
    let (status, nd_overview) = call(
        &f.app,
        &format!("{POLICIES}/{p_no_def}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{nd_overview}");
    assert!(nd_overview["rounds"][0]["closedAt"].is_string());

    // 3. Mutating or reminding a closed superseded round returns 409 policy_recipient_closed.
    let (status, add_err) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "add-superseded",
            "personIds": [p3_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{add_err}");
    assert_eq!(add_err["error"], "policy_recipient_closed");

    let reas_superseded_url = format!(
        "{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/recipients/{r1_rec_id}/reassign"
    );
    let (status, reas_err) = call(
        &f.app,
        &reas_superseded_url,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reas-superseded",
            "dueOn": explicit_due,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reas_err}");
    assert_eq!(reas_err["error"], "policy_recipient_closed");

    let (status, rem_err) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "rem-superseded",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{rem_err}");
    assert_eq!(rem_err["error"], "policy_recipient_closed");

    // 4. Periodic renewal survives a minor revision (opens Round 3 on in-force Rev 3).
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 2,
        req: "sup-v3-minor",
        title: "Access Standard",
        content: "Version 3 typo fix.",
        change_class: "minor",
        change_reason: Some("Fix typo"),
        effective_from: Some(&today_str),
    })
    .await;
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '200 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut tx = f.pool.begin().await.unwrap();
    let opened =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(opened, 1);

    let (status, after_renewal) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_renewal}");
    let r3 = after_renewal["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 3)
        .unwrap();
    assert_eq!(r3["revision"], 3);
    assert_eq!(r3["trigger"], "renewal");
    assert!(r3["nextRenewalOn"].is_string());

    // 5. Clearing renewalIntervalMonths: null clears nextRenewalOn on the open round.
    let (status, cleared) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "clear-renewal",
            "dueDays": 14,
            "renewalIntervalMonths": null,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    let r3_after = cleared["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 3)
        .unwrap();
    assert!(r3_after["nextRenewalOn"].is_null(), "{r3_after}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn idempotency_backdated_leaver_sync_draft_roster_dedup_csv_and_cross_workspace_mutations() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let _ = f.participant("-hyphen-id").await;

    // 1. POST /people/sync imports workspace members cleanly.
    let (status, synced) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");
    assert!(synced["addedCount"].as_i64().unwrap() >= 3, "{synced}");

    // 2. Group + direct deduplication keeps 1 row with sourceKind: "group".
    let (status, people_page) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{people_page}");
    let p1_person_id = people_page["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["memberId"] == "p1")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2_person_id = people_page["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["memberId"] == "p2")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let group = f
        .create_group("dedup-grp", "Core", vec![p1_person_id.clone()], vec![])
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (policy_id, _) = f
        .publish_v1("edge-v1", "Edge Case Policy", "Approved v1 content.")
        .await;
    let round_req = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-round-1",
        "trigger": "initial",
        "groupIds": [group_id],
        "personIds": [p1_person_id],
        "memberIds": ["-hyphen-id"],
        "dueDays": 14,
    });
    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_req.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["counts"]["total"], 2, "{created}");
    let p1_row = find_recipient(&created, |r| r["memberId"] == "p1");
    assert_eq!(p1_row["sourceKind"], "group");
    assert_eq!(p1_row["sourceGroupName"], "Core");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    let r1_id = p1_row["id"].as_str().unwrap().to_owned();

    // 3. create_round exact requestId replay -> 200; mismatched payload -> 409 request_id_reused.
    let (status, replayed) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["round"]["id"], round_id);

    let (status, bad_replay) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-round-1",
            "trigger": "initial",
            "memberIds": ["p2"],
            "dueDays": 30,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{bad_replay}");
    assert_eq!(bad_replay["error"], "request_id_reused");

    // 4. POST .../remind when notifications Config is None suppresses cleanly without 500.
    let (status, rem_none) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "rem-no-config",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rem_none}");
    assert_eq!(rem_none["remindedCount"], 0);
    assert_eq!(rem_none["suppressedCount"], 2);

    // Suppressed-only remind must not emit recipient_reminded or leak request_id= in history.
    let (status, suppressed_round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{suppressed_round}");
    let suppressed_history = suppressed_round["snapshotHistory"].as_array().unwrap();
    for ev in suppressed_history {
        let detail = ev["detail"].as_str().unwrap_or("");
        assert!(!detail.contains("request_id="), "{suppressed_history:?}");
        assert_ne!(ev["kind"], "recipient_reminded", "{suppressed_history:?}");
    }

    // 5. reassign_recipient exact replay -> 200, mismatch -> 409, A -> B -> A -> 409 closed.
    let due_a = (today + Days::new(12)).format("%Y-%m-%d").to_string();
    let due_b = (today + Days::new(20)).format("%Y-%m-%d").to_string();
    let reas_url = format!(
        "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{r1_id}/reassign"
    );
    let reas_req = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-reas-1",
        "dueOn": due_a,
        "replacementPersonId": p2_person_id,
    });
    let (status, reas_ok) =
        call(&f.app, &reas_url, Some(&f.operator), Some(reas_req.clone())).await;
    assert_eq!(status, StatusCode::OK, "{reas_ok}");
    let p2_rec_id = find_recipient(&reas_ok, |r| r["memberId"] == "p2")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, reas_retry) = call(&f.app, &reas_url, Some(&f.operator), Some(reas_req)).await;
    assert_eq!(status, StatusCode::OK, "{reas_retry}");

    let (status, reas_conflict) = call(
        &f.app,
        &reas_url,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-reas-1",
            "dueOn": due_b,
            "replacementPersonId": p2_person_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reas_conflict}");
    assert_eq!(reas_conflict["error"], "request_id_reused");

    // Reassigning B back to already-closed A is refused with 409 policy_recipient_closed.
    let (status, aba_err) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{p2_rec_id}/reassign"
        ),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reas-b-to-a",
            "dueOn": due_b,
            "replacementPersonId": p1_person_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{aba_err}");
    assert_eq!(aba_err["error"], "policy_recipient_closed");

    // 6. Draft revision excluded on /timeline and 409 on /revisions/{draft}/roster.
    let (status, draft_rev) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "draft-rev-2",
            "expectedRevision": 1,
            "title": "Edge Case Policy",
            "content": "Unpublished draft content.",
            "changeClass": "material",
            "changeReason": "Drafting",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft_rev}");

    let today_str = today.format("%Y-%m-%d").to_string();
    let (status, timeline) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?asOf={today_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{timeline}");
    let draft_entry = timeline["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["revision"] == 2)
        .unwrap();
    assert_eq!(draft_entry["inForceForQuery"], false);

    let (status, draft_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/2/roster"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{draft_roster}");
    assert_eq!(draft_roster["error"], "policy_revision_not_in_force");

    // 7. Backdated leftOn appears not_required in roster?asOf= and BCE date returns 400 (never 500).
    let (status, bce_err) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p2_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-bce",
            "leftOn": "-05000-01-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bce_err}");

    let eff_past = today - Days::new(30);
    let left_day = today - Days::new(10);
    let query_day = today - Days::new(5);
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(eff_past)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '25 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '25 days',
             due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id.parse::<i64>().unwrap())
    .bind(today - Days::new(15))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, left_ok) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p2_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-backdated",
            "leftOn": left_day.format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{left_ok}");

    let (status, hist_roster) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/revisions/1/roster?asOf={}",
            query_day.format("%Y-%m-%d")
        ),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hist_roster}");
    let p2_hist = hist_roster["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["memberId"] == "p2")
        .unwrap();
    assert_eq!(p2_hist["state"], "not_required");

    // 8. CSV neutralization of leading whitespace/newline and hyphen-prefixed member_id.
    use open_compliance_controls::control_register::policies::roster::csv_safe_cell;
    assert_eq!(csv_safe_cell(" =SUM(A1:A2)"), "' =SUM(A1:A2)");
    assert_eq!(csv_safe_cell("\n=cmd"), "'\n=cmd");
    let (status, _, csv_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/export?format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    assert!(csv_text.contains("'-hyphen-id"), "{csv_text}");

    // 9. Cross-workspace 404 on audience and distribution mutation routes.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-xws",
            "personId": p1_person_id,
            "policyId": policy_id,
            "reason": "Cross-workspace check",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let excl_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    let foreign_ws = f.foreign_workspace.clone();
    let foreign_op = f.foreign_operator.clone();
    for (path, body) in [
        (
            format!("{AUDIENCE}/groups/{group_id}/members"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-1",
                "personIds": [p1_person_id],
            }),
        ),
        (
            format!("{AUDIENCE}/people/{p1_person_id}/leave"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-2",
            }),
        ),
        (
            format!("{AUDIENCE}/exclusions/{excl_id}/end"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-3",
            }),
        ),
        (
            format!("{POLICIES}/{policy_id}/distribution/rounds"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-4",
                "trigger": "initial",
                "dueDays": 14,
            }),
        ),
        (
            format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-5",
                "personIds": [p1_person_id],
            }),
        ),
        (
            format!(
                "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{r1_id}/reassign"
            ),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-6",
                "dueOn": due_a,
            }),
        ),
        (
            format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-7",
            }),
        ),
    ] {
        let (st, res) = call(&f.app, &path, Some(&foreign_op), Some(body)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "path={path} res={res}");
    }
}
