use std::{sync::Arc, time::Duration};

use axum::{Extension, http::Method};
use chrono::{Days, TimeZone};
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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

    async fn link_required_control(&self, policy_id: &str, req: &str) -> Value {
        let library = crate::control_register::starter_controls::library::shipped().unwrap();
        let entry = library
            .entries
            .iter()
            .find(|e| e.title == "Access control rules")
            .expect("Access control rules starter entry");
        let (status, act) = call(
            &self.app,
            "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-activate"),
                "active": true,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{act}");
        let (status, adopted) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-adopt"),
                "libraryVersion": library.version,
                "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
                "entryIds": [entry.id],
                "ownerMemberId": "operator",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{adopted}");
        let control_id: i64 = sqlx::query_scalar(
            "SELECT id FROM program_controls
             WHERE workspace_id = $1 AND title = 'Access control rules'",
        )
        .bind(&self.workspace)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        let (status, linked) = call(
            &self.app,
            &format!("{POLICIES}/{policy_id}/controls"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-link"),
                "controlIds": [control_id.to_string()],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
        self.required_access_control_policy().await
    }

    async fn required_access_control_policy(&self) -> Value {
        let (status, req_page) = call(
            &self.app,
            "/api/program/policies/required",
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{req_page}");
        req_page["required"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["controlTitle"] == "Access control rules")
            .expect("Access control rules required row")["policies"][0]
            .clone()
    }

    async fn deactivate_member_via_api(&self, member_id: &str, req: &str) {
        let (status, deactivated) = call(
            &self.app,
            &format!("/api/members/{member_id}/deactivate"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": req,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{deactivated}");
    }

    async fn readd_participant_via_api(
        &self,
        member_id: &str,
        display_name: &str,
        email: &str,
        req: &str,
    ) -> String {
        let (status, added) = call(
            &self.app,
            "/api/members",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "newMemberId": member_id,
                "displayName": display_name,
                "contactEmail": email,
                "role": "participant",
                "requestId": req,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{added}");
        let code = added["accessCode"]["code"].as_str().unwrap();
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post("/api/session")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "code": code }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }
}

fn utc_noon(day: NaiveDate) -> DateTime<Utc> {
    Utc.from_utc_datetime(&day.and_hms_opt(12, 0, 0).unwrap())
}

fn find_recipient(detail: &Value, predicate: impl Fn(&Value) -> bool) -> &Value {
    detail["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| predicate(row))
        .expect("expected matching recipient row")
}

fn find_roster_row<'a>(roster: &'a Value, member_id: &str) -> &'a Value {
    roster["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["memberId"] == member_id)
        .expect("expected matching roster row")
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

    let required_link = f.link_required_control(&policy_id, "req-renewal").await;
    assert_eq!(
        required_link["acknowledgements"],
        json!({"assigned": 2, "acknowledged": 1}),
        "{required_link}"
    );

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
         SET assigned_at = '2026-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_aid.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgements
         SET acknowledged_at = '2026-01-03T00:00:00Z'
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

    // 2a. Before Round 1 existed (2026-01-04), no round governs rev 1, so legacy round_id IS NULL
    // assignments appear with roundId = null and export filename omits `-round-` (353-42, 353-52).
    let (status, pre_round_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-01-04"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pre_round_roster}");
    assert!(pre_round_roster["roundId"].is_null(), "{pre_round_roster}");
    assert!(
        pre_round_roster["roundNumber"].is_null(),
        "{pre_round_roster}"
    );
    assert_eq!(
        pre_round_roster["counts"],
        json!({
            "total": 1,
            "requiredTotal": 1,
            "acknowledged": 1,
            "pending": 0,
            "overdue": 0,
            "excluded": 0,
            "notRequired": 0,
        })
    );
    let pre_round_rows = pre_round_roster["rows"].as_array().unwrap();
    assert_eq!(pre_round_rows.len(), 1);
    assert_eq!(pre_round_rows[0]["memberId"], "p-legacy");
    assert_eq!(pre_round_rows[0]["state"], "acknowledged");
    assert!(pre_round_rows[0]["dueOn"].is_null());

    let (status, leg_headers, _) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-01-04&format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        leg_headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"policy-{policy_id}-r1-roster-2026-01-04.csv\"")
    );

    // 2b. Point-in-time roster as of 2026-03-15 (governed by Round 1): omitted and explicit
    // roundId return identical rows, counts, and rosterDigest without merging legacy rows (353-42).
    let (status, roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-03-15"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster}");
    assert_eq!(roster["roundId"], round_id.to_string());
    assert_eq!(roster["roundNumber"], 1);
    assert_eq!(
        roster["counts"],
        json!({
            "total": 3,
            "requiredTotal": 2,
            "acknowledged": 1,
            "pending": 0,
            "overdue": 1,
            "excluded": 1,
            "notRequired": 0,
        })
    );
    let rows = roster["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    // Joiner added on 2026-03-18 MUST NOT appear as of 2026-03-15, nor does legacy p-legacy once
    // Round 1 governs the date.
    assert!(
        !rows.iter().any(|r| r["memberId"] == "p-joiner"),
        "post-cutoff joiner leaked into roster: {roster}"
    );
    assert!(
        !rows.iter().any(|r| r["memberId"] == "p-legacy"),
        "legacy row merged into governed round: {roster}"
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

    // Explicit roundId produces identical rows, counts, and rosterDigest as omitted roundId.
    let (status, explicit_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-03-15&roundId={round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{explicit_roster}");
    assert_eq!(explicit_roster["counts"], roster["counts"]);
    assert_eq!(explicit_roster["rows"], roster["rows"]);
    assert_eq!(explicit_roster["rosterDigest"], roster["rosterDigest"]);

    // Refuses asOf earlier than effective_from.
    let (status, bad_as_of) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2025-12-31"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_as_of}");

    // Deterministic JSON and CSV roster exports match rosterDigest and include `-round-1` (353-52).
    let expected_digest = roster["rosterDigest"].as_str().unwrap();
    let (status, json_headers, json_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-03-15&format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json_headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"policy-{policy_id}-r1-roster-2026-03-15-round-1.json\"")
    );
    let exported_json: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(exported_json["rosterDigest"], expected_digest);
    assert_eq!(exported_json["counts"], roster["counts"]);

    let (status, csv_headers, csv_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-03-15&format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        csv_headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"policy-{policy_id}-r1-roster-2026-03-15-round-1.csv\"")
    );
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
    assert_eq!(later_rows.len(), 4);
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

    // Future leftOn > TODAY_UTC is refused with 400 invalid_request (353-25).
    let (status, future_left_err) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p2_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-future",
            "leftOn": (today + Days::new(5)).format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{future_left_err}");
    assert_eq!(future_left_err["error"], "invalid_request");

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn minor_revision_keeps_open_round_completable_consistent_and_manageable() {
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
    let today_str = today.format("%Y-%m-%d").to_string();
    let future_str = (today + Days::new(10)).format("%Y-%m-%d").to_string();

    let p1_cookie = f.participant("p1").await;
    let p2_cookie = f.participant("p2").await;
    let _p3_cookie = f.participant("p3").await;
    let _p4_cookie = f.participant("p4").await;
    let _p5_cookie = f.participant("p5").await;
    for (id, name, email) in [
        ("p1", "Alice Acknowledged", "p1@northwind.example"),
        ("p2", "Bob Pending", "p2@northwind.example"),
        ("p3", "Cara Joiner", "p3@northwind.example"),
        ("p4", "Devon Excluded", "p4@northwind.example"),
        ("p5", "Elena DirectAdd", "p5@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let group = f
        .create_group(
            "minor-grp",
            "Engineering",
            vec![],
            vec!["p1".to_owned(), "p2".to_owned(), "p4".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let p4_person_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "p4")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (policy_id, _) = f
        .publish_v1(
            "minor-p1",
            "Security Policy v1",
            "Original approved policy text.",
        )
        .await;
    let _ = f.link_required_control(&policy_id, "minor-req").await;

    // Exclude p4 before issuing Round 1 so lifting the exclusion is tested after the minor revision.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-excl-p4",
            "personId": p4_person_id,
            "policyId": policy_id,
            "reason": "Parental leave",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let excl_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    // Issue Round 1 targeting Engineering (`p1`, `p2` required; `p4` excluded).
    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let p1_aid = find_recipient(&round1, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2_row = find_recipient(&round1, |r| r["memberId"] == "p2");
    let p2_rec_id = p2_row["id"].as_str().unwrap().to_owned();
    let p2_aid = p2_row["assignmentId"].as_str().unwrap().to_owned();

    // Capture Rev 1 digest and let p1 acknowledge Rev 1 BEFORE any minor revision.
    let (status, p2_rev1_detail) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_rev1_detail}");
    let rev1_digest = p2_rev1_detail["policy"]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let p1_ack = f
        .acknowledge_as(&p1_cookie, "p1", &p1_aid, "minor-ack-p1")
        .await;
    let p1_acked_at = p1_ack["acknowledgedAt"].as_str().unwrap().to_owned();
    assert_eq!(p1_ack["revisionDigest"], rev1_digest);

    // Make p2 overdue so Overview Needs Attention and My Work overdue counts are exercised.
    let overdue_day = today - Days::new(2);
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p2_rec_id.parse::<i64>().unwrap())
    .bind(overdue_day)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p2_aid.parse::<i64>().unwrap())
    .bind(overdue_day)
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Future-dated minor rev 2 (`effectiveFrom = today + 10`) keeps Round 1 on rev 1 until
    // its effective date arrives, then follows rev 2 once effective_from <= today.
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "minor-v2-future",
            title: "Security Policy v2 Future Minor",
            content: "Future minor clarification.",
            change_class: "minor",
            change_reason: Some("Clarify wording"),
            effective_from: Some(&future_str),
        })
        .await;
    let (status, p2_before_eff) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_before_eff}");
    assert_eq!(p2_before_eff["policy"]["revision"], 1);

    // Advance future minor rev 2 to take effect today.
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, p2_on_v2) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_on_v2}");
    assert_eq!(p2_on_v2["policy"]["revision"], 2);
    assert_eq!(
        p2_on_v2["policy"]["title"],
        "Security Policy v2 Future Minor"
    );

    // /revisions/{revision}/acknowledgements filters by effective.revision so rev 1 returns only
    // p1 (acknowledged rev 1) and rev 2 returns pending p2 (353-47).
    let (status, rev1_acks_on_v2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev1_acks_on_v2}");
    let rev1_rows_on_v2 = rev1_acks_on_v2["assignments"].as_array().unwrap();
    assert_eq!(rev1_rows_on_v2.len(), 1, "{rev1_acks_on_v2}");
    assert_eq!(rev1_rows_on_v2[0]["recipientMemberId"], "p1");
    assert_eq!(rev1_rows_on_v2[0]["revision"], 1);

    let (status, rev2_acks_on_v2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/2/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev2_acks_on_v2}");
    let rev2_rows_on_v2 = rev2_acks_on_v2["assignments"].as_array().unwrap();
    assert_eq!(rev2_rows_on_v2.len(), 1, "{rev2_acks_on_v2}");
    assert_eq!(rev2_rows_on_v2[0]["recipientMemberId"], "p2");
    assert_eq!(rev2_rows_on_v2[0]["revision"], 2);
    assert_eq!(
        rev2_rows_on_v2[0]["title"],
        "Security Policy v2 Future Minor"
    );

    // 2. Immediate minor rev 3 (`effectiveFrom = today`): Round 1 stays open, follows rev 3.
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 2,
            req: "minor-v3-imm",
            title: "Security Policy v3 Typo Fix",
            content: "Updated policy text with typo fix.",
            change_class: "minor",
            change_reason: Some("Fix spelling typo"),
            effective_from: Some(&today_str),
        })
        .await;

    // 3. Pending participant p2 remains visible in /api/policy-acknowledgements and /api/my-work
    // and reads rev 3's title, content, and digest.
    let (status, p2_mine) = call(&f.app, MINE, Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_mine}");
    assert_eq!(p2_mine["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(p2_mine["assignments"][0]["revision"], 3);
    assert_eq!(
        p2_mine["assignments"][0]["title"],
        "Security Policy v3 Typo Fix"
    );
    let rev3_digest = p2_mine["assignments"][0]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rev3_digest, rev1_digest);

    let (status, p2_work) = call(&f.app, MY_WORK, Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_work}");
    let overdue_items = p2_work["groups"]["overdue"]["items"].as_array().unwrap();
    assert_eq!(overdue_items.len(), 1, "{p2_work}");
    assert_eq!(overdue_items[0]["kind"], "policy_acknowledgement");
    assert_eq!(overdue_items[0]["revision"], 3);
    assert_eq!(overdue_items[0]["title"], "Security Policy v3 Typo Fix");

    let (status, p2_detail) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_detail}");
    assert_eq!(p2_detail["policy"]["revision"], 3);
    assert_eq!(
        p2_detail["policy"]["content"],
        "Updated policy text with typo fix."
    );
    assert_eq!(p2_detail["policy"]["revisionDigest"], rev3_digest);

    // 4. All 5 surfaces agree on counts: 1 acknowledged (p1), 1 overdue (p2), 2 assigned/required.
    let (status, rd_detail) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rd_detail}");
    assert!(rd_detail["round"]["closedAt"].is_null(), "{rd_detail}");
    assert_eq!(rd_detail["policyTitle"], "Security Policy v3 Typo Fix");
    assert_eq!(rd_detail["counts"]["acknowledged"], 1);
    assert_eq!(rd_detail["counts"]["overdue"], 1);
    assert_eq!(rd_detail["counts"]["requiredTotal"], 2);
    let p1_rec_after = find_recipient(&rd_detail, |r| r["memberId"] == "p1");
    assert_eq!(p1_rec_after["acknowledgedAt"], p1_acked_at);
    assert_eq!(p1_rec_after["acknowledgedRevisionDigest"], rev1_digest);

    let (status, dist_overview) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dist_overview}");
    assert_eq!(dist_overview["latestOpenRoundId"], round1_id);
    assert_eq!(dist_overview["latestOpenCounts"]["acknowledged"], 1);
    assert_eq!(dist_overview["latestOpenCounts"]["overdue"], 1);

    let (status, attention) = call(&f.app, NEEDS_ATTENTION, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    let overdue_group = &attention["groups"]["overduePolicyAcknowledgements"];
    assert_eq!(overdue_group["total"], 1, "{attention}");
    assert_eq!(overdue_group["rows"][0]["id"], policy_id);
    assert_eq!(overdue_group["rows"][0]["revision"], 3);
    assert!(
        overdue_group["rows"][0]["label"]
            .as_str()
            .unwrap()
            .contains("1 overdue"),
        "{overdue_group}"
    );

    let (status, checklist) = call(
        &f.app,
        "/api/workspace/setup-checklist",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist}");
    let ack_step = checklist["stages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["steps"].as_array().unwrap().iter())
        .find(|s| s["key"] == "policies_acknowledged")
        .unwrap();
    assert_eq!(ack_step["counts"][0]["done"], 1);
    assert_eq!(ack_step["counts"][0]["total"], 2);

    let req_policy = f.required_access_control_policy().await;
    assert_eq!(
        req_policy["acknowledgements"],
        json!({"assigned": 2, "acknowledged": 1}),
        "{req_policy}"
    );

    // 5. Operator management (remind, reassign, add_round_recipients, joiner, lifted exclusion)
    // all continue working cleanly on open Round 1 after the minor revision.
    let (status, reminded) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-remind",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reminded}");
    assert_eq!(reminded["remindedCount"], 1);

    let new_due = (today + Days::new(7)).format("%Y-%m-%d").to_string();
    let (status, reassigned) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/distribution/rounds/{round1_id}/recipients/{p2_rec_id}/reassign"
        ),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-reassign",
            "dueOn": new_due,
            "reason": "Extended deadline after typo fix",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(
        find_recipient(&reassigned, |r| r["id"] == p2_rec_id)["dueOn"],
        new_due
    );

    let (status, added_rec) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-add-p5",
            "memberIds": ["p5"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added_rec}");
    assert_eq!(added_rec["counts"]["requiredTotal"], 3);

    let (status, joined) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-join-p3",
            "memberIds": ["p3"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert_eq!(joined["propagatedRoundsCount"], 1);

    let (status, ended_excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-end-excl",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended_excl}");
    assert_eq!(ended_excl["affectedRecipientsCount"], 1);

    // 6. Stale rev 1 digest is refused; acknowledging with rev 3 digest succeeds and preserves p1's
    // original rev 1 acknowledgement digest.
    let (status, stale_err) = call(
        &f.app,
        &format!("{MINE}/{p2_aid}/acknowledge"),
        Some(&p2_cookie),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "p2",
            "requestId": "minor-ack-p2-stale",
            "revisionDigest": rev1_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale_err}");
    assert_eq!(stale_err["error"], "policy_revision_digest_mismatch");

    let p2_acked = f
        .acknowledge_as(&p2_cookie, "p2", &p2_aid, "minor-ack-p2-v3")
        .await;
    assert_eq!(p2_acked["revision"], 3);
    assert_eq!(p2_acked["revisionDigest"], rev3_digest);

    // Dated roster for minor rev 3 resolves governing Round 1 cleanly (p1 + p2 acknowledged,
    // p3 + p4 + p5 pending -> 2 acknowledged, 3 pending, 5 required).
    let (status, rev3_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/3/roster?asOf={today_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev3_roster}");
    assert_eq!(rev3_roster["counts"]["acknowledged"], 2);
    assert_eq!(rev3_roster["counts"]["requiredTotal"], 5);

    // After rev 3 takes effect and p2 acknowledges rev 3, each /revisions/{n}/acknowledgements
    // endpoint returns only rows whose projected revision equals {n} (353-47).
    let (status, rev1_acks) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev1_acks}");
    let rev1_list = rev1_acks["assignments"].as_array().unwrap();
    assert_eq!(rev1_list.len(), 1, "{rev1_acks}");
    assert_eq!(rev1_list[0]["recipientMemberId"], "p1");
    assert_eq!(rev1_list[0]["revision"], 1);

    let (status, rev2_acks) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/2/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev2_acks}");
    assert!(
        rev2_acks["assignments"].as_array().unwrap().is_empty(),
        "{rev2_acks}"
    );

    let (status, rev3_acks) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/3/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev3_acks}");
    let rev3_list = rev3_acks["assignments"].as_array().unwrap();
    assert_eq!(rev3_list.len(), 4, "{rev3_acks}");
    assert!(
        rev3_list.iter().all(|row| row["revision"] == 3),
        "{rev3_acks}"
    );
    assert!(
        rev3_list
            .iter()
            .any(|row| row["recipientMemberId"] == "p2" && row["state"] == "acknowledged"),
        "{rev3_acks}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn same_day_material_revision_and_due_renewal_opens_single_material_round() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let tomorrow_str = (today + Days::new(1)).format("%Y-%m-%d").to_string();

    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let group = f
        .create_group(
            "col-grp",
            "Staff",
            vec![],
            vec!["p1".to_owned(), "p2".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (policy_id, _) = f
        .publish_v1("col-p1", "Access Control Policy", "Version 1 text.")
        .await;

    let (status, _) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "col-settings",
            "dueDays": 14,
            "renewalIntervalMonths": 12,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "col-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id: i64 = round1["round"]["id"].as_str().unwrap().parse().unwrap();

    // Schedule Round 1's renewal due today, AND publish a future-dated material rev 2 that arrives
    // on the exact same UTC day (`today`).
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '365 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round1_id)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "col-v2-mat",
            title: "Access Control Policy",
            content: "Version 2 material update.",
            change_class: "material",
            change_reason: Some("Annual material revision"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Direct `open_due_renewals_in_tx` MUST skip policies with an un-distributed due material
    // revision (353-3).
    let mut tx = f.pool.begin().await.unwrap();
    let skipped_renewals =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(skipped_renewals, 0);

    // 2. Standalone scheduler tick (`distribution::run_once`, no SMTP/webhook required — 353-2)
    // opens exactly 1 `material_revision` round on rev 2 and 0 duplicate `renewal` rounds.
    let (activated, renewed) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((activated, renewed), (1, 0));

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
    assert_eq!(rounds[0]["roundNumber"], 2);
    assert_eq!(rounds[0]["revision"], 2);
    assert_eq!(rounds[0]["trigger"], "material_revision");
    assert!(rounds[0]["closedAt"].is_null());
    assert!(rounds[1]["closedAt"].is_string());

    // Second tick is completely idempotent.
    let (activated_again, renewed_again) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((activated_again, renewed_again), (0, 0));

    // 3. When no material revision is pending and Round 2's renewal date arrives, `run_once` opens
    // exactly 1 `renewal` round independently of SMTP/webhook.
    let round2_id: i64 = rounds[0]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '365 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round2_id)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let (mat_r3, ren_r3) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((mat_r3, ren_r3), (0, 1));
    let (mat_r3_again, ren_r3_again) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((mat_r3_again, ren_r3_again), (0, 0));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_preserves_manual_and_hr_leavers_until_membership_reactivated() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let manual_left_on = today - Days::new(2);
    let hr_left_on = today - Days::new(1);

    let _ = f.participant("p-manual").await;
    let _ = f.participant("p-hr").await;
    let _ = f.participant("p-stay").await;
    f.set_profile(
        "p-manual",
        "Manual Leaver",
        Some("manual@northwind.example"),
    )
    .await;
    f.set_profile("p-hr", "HR Leaver", Some("hrleaver@northwind.example"))
        .await;
    f.set_profile("p-stay", "Active Member", Some("stay@northwind.example"))
        .await;

    let (status, _) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-init",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let group = f
        .create_group(
            "leaver-grp",
            "Company",
            vec![],
            vec![
                "p-manual".to_owned(),
                "p-hr".to_owned(),
                "p-stay".to_owned(),
            ],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let p_manual_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "p-manual")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p_hr_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "p-hr")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (policy_id, _) = f
        .publish_v1("leaver-p1", "Code of Conduct", "Conduct rules.")
        .await;
    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leaver-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"].as_str().unwrap().to_owned();

    // 1. Operator marks p-manual left via /leave while p-manual still has a workspace_members row.
    let (status, left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p_manual_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mark-manual-left",
            "leftOn": manual_left_on.format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{left}");

    let manual_before: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_manual_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(!manual_before.0);
    assert_eq!(manual_before.1, Some(manual_left_on));
    assert!(manual_before.2.is_some());

    // Routine sync_people and memberIds lookup (ensure_member_person_in_tx) MUST NOT resurrect
    // p-manual or wipe left_on / left_at.
    let (status, sync_after_manual) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-after-manual",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_after_manual}");

    let _ = f
        .create_group(
            "lookup-grp",
            "Lookup Check",
            vec![],
            vec!["p-manual".to_owned()],
        )
        .await;

    let manual_after: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_manual_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(manual_after, manual_before);

    // 2. Seed an HR roster marking p-hr (still in workspace_members) as HrStatus::Leaver.
    let hr_roster_json = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-leaver-1",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(100)).format("%Y-%m-%d").to_string(),
                "endDate": hr_left_on.format("%Y-%m-%d").to_string(),
                "workEmail": "hrleaver@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "Engineer",
            }
        ],
    });
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', statement_timestamp(), true, $2)",
    )
    .bind(&f.workspace)
    .bind(hr_roster_json)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_hr_1) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-hr-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_hr_1}");
    assert_eq!(sync_hr_1["leaversClosedCount"], 1);

    let hr_after_first: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_hr_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(!hr_after_first.0);
    assert_eq!(hr_after_first.1, Some(hr_left_on));
    assert!(hr_after_first.2.is_some());

    // Repeated sync_people MUST NOT bounce p-hr (updatedCount == 0, leaversClosedCount == 0,
    // left_at unchanged, never re-enrolled into Round 1).
    let (status, sync_hr_2) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-hr-2",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_hr_2}");
    assert_eq!(sync_hr_2["updatedCount"], 0, "{sync_hr_2}");
    assert_eq!(sync_hr_2["leaversClosedCount"], 0, "{sync_hr_2}");

    let hr_after_second: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_hr_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(hr_after_second, hr_after_first);

    let (status, rd_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rd_after}");
    assert_eq!(rd_after["counts"]["requiredTotal"], 1);
    assert_eq!(rd_after["counts"]["notRequired"], 2);

    // 3. Genuine workspace membership reactivation (save_profile sets created_at > left_at and
    // clears deactivated_at) DOES reactivate p-manual on sync.
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             created_at = statement_timestamp() + interval '1 second'
         WHERE workspace_id = $1 AND member_id = 'p-manual'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_reactivated) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-reactivate",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_reactivated}");
    assert_eq!(sync_reactivated["updatedCount"], 1, "{sync_reactivated}");

    let manual_reactivated: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_manual_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(manual_reactivated, (true, None, None));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audience_and_round_post_idempotency_pagination_and_uncapped_windows() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();

    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let _ = f.participant("p3").await;

    // 1. Exact replay and 409 request_id_reused across all 7 POST routes (353-5).
    // 1a. create_person
    let person_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-person-1",
        "displayName": "Dana Contractor",
        "email": "dana@northwind.example",
    });
    let (s1, p_first) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        Some(person_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{p_first}");
    let (s2, p_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        Some(person_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{p_replay}");
    assert_eq!(p_replay["person"]["id"], p_first["person"]["id"]);
    let (s3, p_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-person-1",
            "displayName": "Different Name",
        })),
    )
    .await;
    assert_eq!(
        (s3, p_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );
    let dana_id = p_first["person"]["id"].as_str().unwrap().to_owned();

    // 1b. create_group
    let group_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-group-1",
        "name": "Security Team",
        "memberIds": ["p1"],
    });
    let (s1, g_first) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        Some(group_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{g_first}");
    let (s2, g_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        Some(group_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{g_replay}");
    assert_eq!(g_replay["group"]["id"], g_first["group"]["id"]);
    let (s3, g_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-group-1",
            "name": "Other Team",
            "memberIds": ["p1"],
        })),
    )
    .await;
    assert_eq!(
        (s3, g_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );
    let group_id = g_first["group"]["id"].as_str().unwrap().to_owned();

    // 1c. add_group_members
    let add_m_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-add-m-1",
        "memberIds": ["p2"],
    });
    let (s1, am_first) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(add_m_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{am_first}");
    assert_eq!(am_first["addedCount"], 1);
    let (s2, am_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(add_m_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{am_replay}");
    assert_eq!(am_replay["addedCount"], 1);
    let (s3, am_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-add-m-1",
            "memberIds": ["p3"],
        })),
    )
    .await;
    assert_eq!(
        (s3, am_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 1d. create_exclusion + 1e. end_exclusion
    let excl_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-excl-1",
        "personId": dana_id,
        "reason": "Contractor scope exclusion",
    });
    let (s1, ex_first) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(excl_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{ex_first}");
    let (s2, ex_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(excl_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{ex_replay}");
    assert_eq!(ex_replay["exclusion"]["id"], ex_first["exclusion"]["id"]);
    let (s3, ex_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-excl-1",
            "personId": dana_id,
            "reason": "Different exclusion reason",
        })),
    )
    .await;
    assert_eq!(
        (s3, ex_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );
    let excl_id = ex_first["exclusion"]["id"].as_str().unwrap().to_owned();

    let end_excl_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-end-excl-1",
    });
    let (s1, ee_first) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(end_excl_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{ee_first}");
    let (s2, ee_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(end_excl_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{ee_replay}");
    assert_eq!(ee_replay["exclusion"]["id"], ee_first["exclusion"]["id"]);
    let (s_ex2, ex2) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-excl-2",
            "personId": dana_id,
            "reason": "Second exclusion for end conflict check",
        })),
    )
    .await;
    assert_eq!(s_ex2, StatusCode::CREATED, "{ex2}");
    let excl_2_id = ex2["exclusion"]["id"].as_str().unwrap().to_owned();
    let (s3, ee_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_2_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-end-excl-1",
        })),
    )
    .await;
    assert_eq!(
        (s3, ee_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 1f. mark_person_left
    let leave_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-leave-1",
        "leftOn": today_str,
        "reason": "Contract ended",
    });
    let (s1, lv_first) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dana_id}/leave"),
        Some(&f.operator),
        Some(leave_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{lv_first}");
    let (s2, lv_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dana_id}/leave"),
        Some(&f.operator),
        Some(leave_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{lv_replay}");
    assert_eq!(lv_replay["person"]["id"], lv_first["person"]["id"]);
    let (s3, lv_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dana_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-leave-1",
            "leftOn": today_str,
            "reason": "Different leave reason",
        })),
    )
    .await;
    assert_eq!(
        (s3, lv_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 1g. add_round_recipients + 2. Uncapped dueDays / renewalIntervalMonths & 0-day fallback (353-26).
    let (policy_id, _) = f
        .publish_v1("idem-pol", "Data Retention Policy", "Retention policy v1.")
        .await;

    let (status, wide_settings) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "wide-settings",
            "dueDays": 400,
            "renewalIntervalMonths": 72,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{wide_settings}");
    assert_eq!(wide_settings["settings"]["dueDays"], 400);
    assert_eq!(wide_settings["settings"]["renewalIntervalMonths"], 72);

    let (status, overflow_due) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "overflow-due",
            "dueDays": i32::MAX,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{overflow_due}");

    let (status, overflow_ren) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "overflow-ren",
            "renewalIntervalMonths": i32::MAX,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{overflow_ren}");

    // Clear saved dueDays, issue a same-day (0-day) round (`dueOn = today`), and verify material
    // auto-reissue preserves `dueOn == today` with `dueDays: null` (353-26).
    let (status, _) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "clear-due-days",
            "dueDays": null,
            "renewalIntervalMonths": null,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "same-day-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueOn": today_str,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    assert_eq!(r1["round"]["dueOn"], today_str);
    assert!(r1["round"]["dueDays"].is_null());

    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "same-day-v2",
            title: "Data Retention Policy",
            content: "Retention policy v2 material update.",
            change_class: "material",
            change_reason: Some("Updated retention rules"),
            effective_from: Some(&today_str),
        })
        .await;
    let (status, after_v2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_v2}");
    let r2_id = after_v2["latestOpenRoundId"].as_str().unwrap().to_owned();
    assert_eq!(after_v2["rounds"][0]["dueOn"], today_str);
    assert!(after_v2["rounds"][0]["dueDays"].is_null());

    let add_rec_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-add-rec-1",
        "memberIds": ["p3"],
    });
    let (s1, ar_first) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(add_rec_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{ar_first}");
    assert_eq!(ar_first["counts"]["requiredTotal"], 3);
    let (s2, ar_replay) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(add_rec_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{ar_replay}");
    assert_eq!(ar_replay["counts"]["requiredTotal"], 3);
    let (s3, ar_conflict) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-add-rec-1",
            "memberIds": ["p1"],
        })),
    )
    .await;
    assert_eq!(
        (s3, ar_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 3. snapshot_history cursor pagination reaches `round_issued` and `joiner_added` past >30
    // events (353-7).
    let r2_id_i64: i64 = r2_id.parse().unwrap();
    sqlx::query(
        "INSERT INTO policy_distribution_events
             (workspace_id, round_id, kind, detail, actor_member_id)
         VALUES ($1, $2, 'joiner_added', 'Joiner propagated', 'operator')",
    )
    .bind(&f.workspace)
    .bind(r2_id_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    for idx in 1..=35 {
        sqlx::query(
            "INSERT INTO policy_distribution_events
                 (workspace_id, round_id, kind, detail, actor_member_id)
             VALUES ($1, $2, 'recipient_reminded', $3, 'operator')",
        )
        .bind(&f.workspace)
        .bind(r2_id_i64)
        .bind(format!("Reminder {idx}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, hist_p1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hist_p1}");
    assert_eq!(hist_p1["snapshotHistory"].as_array().unwrap().len(), 30);
    assert!(hist_p1["snapshotHistoryTotal"].as_i64().unwrap() >= 37);
    let hist_cursor = hist_p1["nextHistoryBefore"].as_str().unwrap().to_owned();

    let (status, hist_p2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}?historyBefore={hist_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hist_p2}");
    let p2_kinds: Vec<&str> = hist_p2["snapshotHistory"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(p2_kinds.contains(&"joiner_added"), "{p2_kinds:?}");
    assert!(p2_kinds.contains(&"round_issued"), "{p2_kinds:?}");
    assert!(hist_p2["nextHistoryBefore"].is_null());

    // 4. Cursor pagination (`before` / `nextBefore`) on list_groups, list_exclusions, and
    // get_overview rounds, preserving latestOpenRoundId/latestOpenCounts on page 2 (353-27).
    for idx in 1..=31 {
        sqlx::query(
            "INSERT INTO policy_audience_groups (workspace_id, name, created_by_member_id)
             VALUES ($1, $2, 'operator')",
        )
        .bind(&f.workspace)
        .bind(format!("Paged Group {idx:02}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, grp_p1) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grp_p1}");
    assert_eq!(grp_p1["groups"].as_array().unwrap().len(), 30);
    let grp_cursor = grp_p1["nextBefore"].as_str().unwrap().to_owned();
    let (status, grp_p2) = call(
        &f.app,
        &format!("{AUDIENCE}/groups?before={grp_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grp_p2}");
    assert_eq!(grp_p2["groups"].as_array().unwrap().len(), 2);
    assert!(grp_p2["nextBefore"].is_null());

    // We already created 2 exclusions above (excl_1 + excl_2); insert 30 more so total is 32.
    let dana_i64: i64 = dana_id.parse().unwrap();
    for idx in 1..=30 {
        sqlx::query(
            "INSERT INTO policy_directory_exclusions
                 (workspace_id, person_id, reason, excluded_by_member_id, ended_at, ended_by_member_id)
             VALUES ($1, $2, $3, 'operator', statement_timestamp(), 'operator')",
        )
        .bind(&f.workspace)
        .bind(dana_i64)
        .bind(format!("Ended exclusion {idx:02}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, excl_p1) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{excl_p1}");
    assert_eq!(excl_p1["exclusions"].as_array().unwrap().len(), 30);
    let excl_cursor = excl_p1["nextBefore"].as_str().unwrap().to_owned();
    let (status, excl_p2) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions?before={excl_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{excl_p2}");
    assert_eq!(excl_p2["exclusions"].as_array().unwrap().len(), 2);
    assert!(excl_p2["nextBefore"].is_null());

    let digest_hex: String = sqlx::query_scalar(
        "SELECT revision_digest FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_id_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let policy_i64: i64 = policy_id.parse().unwrap();
    for rn in 3..=32 {
        sqlx::query(
            "INSERT INTO policy_distribution_rounds
                 (workspace_id, policy_id, revision, round_number, trigger, revision_digest,
                  due_on, issued_by_member_id, request_id, closed_at)
             VALUES ($1, $2, 2, $3, 'reissue', $4, $5, 'operator', $6, statement_timestamp())",
        )
        .bind(&f.workspace)
        .bind(policy_i64)
        .bind(rn)
        .bind(&digest_hex)
        .bind(today)
        .bind(format!("paged-round-{rn}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, ov_p1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_p1}");
    assert_eq!(ov_p1["rounds"].as_array().unwrap().len(), 30);
    assert_eq!(ov_p1["latestOpenRoundId"], r2_id);
    assert_eq!(ov_p1["latestOpenCounts"]["requiredTotal"], 3);
    let ov_cursor = ov_p1["nextBefore"].as_str().unwrap().to_owned();

    let (status, ov_p2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution?before={ov_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_p2}");
    assert_eq!(ov_p2["rounds"].as_array().unwrap().len(), 2);
    assert!(ov_p2["nextBefore"].is_null());
    assert_eq!(ov_p2["latestOpenRoundId"], r2_id);
    assert_eq!(ov_p2["latestOpenCounts"]["requiredTotal"], 3);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dated_roster_legacy_exclusions_zero_day_refusal_and_closed_round_overdue_cap() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;

    let _ = f.participant("evan").await;
    f.set_profile("evan", "Evan Legacy", Some("evan@northwind.example"))
        .await;

    // 1. Legacy round_id IS NULL assignment respects historical policy_directory_exclusions (353-6).
    let (legacy_policy, _) = f
        .publish_v1("leg-pol", "Legacy Policy", "Legacy body text.")
        .await;
    let legacy_pid: i64 = legacy_policy.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(legacy_pid)
    .bind(today - Days::new(20))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, assigned) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leg-assign-evan",
            "recipientMemberId": "evan",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assigned}");
    let legacy_aid: i64 = assigned["assignment"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = statement_timestamp() - interval '15 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_aid)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, _) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leg-sync",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let evan_person_id: i64 = sqlx::query_scalar(
        "SELECT id FROM policy_directory_people
         WHERE workspace_id = $1 AND member_id = 'evan'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO policy_directory_exclusions
             (workspace_id, person_id, policy_id, reason, excluded_at, excluded_by_member_id,
              ended_at, ended_by_member_id)
         VALUES ($1, $2, $3, 'Medical leave',
                 statement_timestamp() - interval '10 days', 'operator',
                 statement_timestamp() - interval '5 days', 'operator')",
    )
    .bind(&f.workspace)
    .bind(evan_person_id)
    .bind(legacy_pid)
    .execute(&f.pool)
    .await
    .unwrap();

    let during_excl = (today - Days::new(7)).format("%Y-%m-%d").to_string();
    let (status, roster_excl) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy}/revisions/1/roster?asOf={during_excl}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_excl}");
    assert_eq!(roster_excl["counts"]["excluded"], 1);
    assert_eq!(roster_excl["counts"]["requiredTotal"], 0);
    assert_eq!(roster_excl["rows"][0]["state"], "excluded");
    assert_eq!(roster_excl["rows"][0]["reason"], "Medical leave");

    let after_excl = (today - Days::new(3)).format("%Y-%m-%d").to_string();
    let (status, roster_after) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy}/revisions/1/roster?asOf={after_excl}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_after}");
    assert_eq!(roster_after["counts"]["excluded"], 0);
    assert_eq!(roster_after["counts"]["pending"], 1);
    assert_eq!(roster_after["counts"]["requiredTotal"], 1);
    assert_eq!(roster_after["rows"][0]["state"], "pending");

    // 2. Zero-day revision (effective_from == superseded_on) refused consistently across timeline
    // and roster (353-6).
    let same_day = today - Days::new(10);
    let same_day_str = same_day.format("%Y-%m-%d").to_string();
    let (zero_pol, _) = f
        .publish_v1("zd-v1", "Zero Day Policy", "Superseded same day.")
        .await;
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &zero_pol,
            expected_revision: 1,
            req: "zd-v2",
            title: "Zero Day Policy",
            content: "Replacement effective same day.",
            change_class: "material",
            change_reason: Some("Immediate replacement"),
            effective_from: None,
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&f.workspace)
    .bind(zero_pol.parse::<i64>().unwrap())
    .bind(same_day)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, tl) = call(
        &f.app,
        &format!("{POLICIES}/{zero_pol}/timeline?asOf={same_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl}");
    assert_eq!(tl["inForceRevisions"], json!([2]), "{tl}");

    let (status, zd_roster) = call(
        &f.app,
        &format!("{POLICIES}/{zero_pol}/revisions/1/roster?asOf={same_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{zd_roster}");
    assert_eq!(zd_roster["error"], "policy_revision_not_in_force");

    // 3. Round closed before due_on reports `pending` (not `overdue`) consistently in both live
    // round export and dated roster?asOf=<after due_on>&roundId=<r1> (353-28).
    let (cap_pol, _) = f
        .publish_v1("cap-v1", "Closed Round Policy", "Policy v1.")
        .await;
    let cap_pid: i64 = cap_pol.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(cap_pid)
    .bind(today - Days::new(20))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, cap_r1) = call(
        &f.app,
        &format!("{POLICIES}/{cap_pol}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "cap-r1",
            "trigger": "initial",
            "memberIds": ["evan"],
            "dueDays": 15,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cap_r1}");
    let cap_r1_id = cap_r1["round"]["id"].as_str().unwrap().to_owned();
    let cap_r1_i64: i64 = cap_r1_id.parse().unwrap();

    // Round issued 20 days ago, due 5 days ago, closed 10 days ago (5 days BEFORE due_on!).
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '20 days',
             due_on = $3,
             closed_at = statement_timestamp() - interval '10 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(cap_r1_i64)
    .bind(today - Days::new(5))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '20 days',
             due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(cap_r1_i64)
    .bind(today - Days::new(5))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, _, live_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{cap_pol}/distribution/rounds/{cap_r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let live_json: Value = serde_json::from_slice(&live_bytes).unwrap();
    assert_eq!(live_json["rows"][0]["state"], "pending", "{live_json}");
    assert_eq!(live_json["counts"]["overdue"], 0);

    let after_due = (today - Days::new(2)).format("%Y-%m-%d").to_string();
    let (status, dated_closed) = call(
        &f.app,
        &format!("{POLICIES}/{cap_pol}/revisions/1/roster?asOf={after_due}&roundId={cap_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_closed}");
    assert_eq!(
        dated_closed["rows"][0]["state"], "pending",
        "{dated_closed}"
    );
    assert_eq!(dated_closed["counts"]["overdue"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn minor_revision_over_future_material_revision_activates_material_round_and_blocks_renewal()
{
    use open_compliance_controls::control_register::policies::distribution::{
        activate_due_material_revisions_on_day_in_tx, open_due_renewals_on_day_in_tx,
    };

    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let tomorrow_str = (today + Days::new(1)).format("%Y-%m-%d").to_string();

    let p1_cookie = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let group = f
        .create_group(
            "mrm-grp",
            "Engineering",
            vec![],
            vec!["p1".to_owned(), "p2".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    // 1. Policy P1 with saved audience rules + Round 1 whose renewal arrives on the same day as
    // future material rev 2 + same-day minor rev 3 (353-40).
    let (policy_id, _) = f
        .publish_v1("mrm-p1", "Data Handling Policy", "Version 1 rules.")
        .await;
    let policy_id_i64: i64 = policy_id.parse().unwrap();

    let (status, _) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-settings",
            "dueDays": 14,
            "renewalIntervalMonths": 12,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let round1_i64: i64 = round1_id.parse().unwrap();

    // Publish future-dated material rev 2, then future-dated minor rev 3 on the same future day.
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "mrm-v2-mat",
            title: "Data Handling Policy",
            content: "Version 2 material retention changes.",
            change_class: "material",
            change_reason: Some("New retention window"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 2,
            req: "mrm-v3-min",
            title: "Data Handling Policy",
            content: "Version 3 typo fix over retention changes.",
            change_class: "minor",
            change_reason: Some("Fix typo"),
            effective_from: Some(&tomorrow_str),
        })
        .await;

    // Before the future effective date arrives, Round 1 remains open and active.
    let (status, ov_before) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_before}");
    assert_eq!(ov_before["latestOpenRoundId"], round1_id);
    assert_eq!(ov_before["rounds"].as_array().unwrap().len(), 1);

    // Advance rev 2 and rev 3 to take effect today, and make Round 1's renewal due today too.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '365 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round1_i64)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision IN (2, 3)",
    )
    .bind(&f.workspace)
    .bind(policy_id_i64)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    // Calling open_due_renewals_on_day_in_tx FIRST must return 0 (never falls through to renewal).
    let mut tx = f.pool.begin().await.unwrap();
    let renewals = open_due_renewals_on_day_in_tx(&mut tx, Some(&f.workspace), today)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(renewals, 0);

    // Calling activate_due_material_revisions_on_day_in_tx closes Round 1 and opens Round 2
    // (`trigger = "material_revision"`, `revision = 3`).
    let mut tx = f.pool.begin().await.unwrap();
    let activated =
        activate_due_material_revisions_on_day_in_tx(&mut tx, Some(&f.workspace), None, today)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(activated, 1);

    // Re-running activation is idempotent (0 opened).
    let mut tx = f.pool.begin().await.unwrap();
    let activated_again =
        activate_due_material_revisions_on_day_in_tx(&mut tx, Some(&f.workspace), None, today)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(activated_again, 0);

    let (status, ov_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_after}");
    let rounds = ov_after["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 2, "{ov_after}");
    assert_eq!(rounds[0]["roundNumber"], 2);
    assert_eq!(rounds[0]["revision"], 3);
    assert_eq!(rounds[0]["trigger"], "material_revision");
    assert!(rounds[0]["closedAt"].is_null());
    let round2_id = rounds[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(ov_after["latestOpenRoundId"], round2_id);
    assert!(rounds[1]["closedAt"].is_string());

    // Participant p1 can read and acknowledge Round 2 on rev 3 (201 Created).
    let (status, p1_mine) = call(&f.app, MINE, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p1_mine}");
    let p1_assignment = p1_mine["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policyId"] == policy_id)
        .unwrap();
    assert_eq!(p1_assignment["revision"], 3);
    assert_eq!(p1_assignment["roundNumber"], 2);
    let p1_aid = p1_assignment["id"].as_str().unwrap().to_owned();
    let p1_acked = f
        .acknowledge_as(&p1_cookie, "p1", &p1_aid, "mrm-ack-p1-r2")
        .await;
    assert_eq!(p1_acked["revision"], 3);

    // 2. Policy P2 with NO saved audience rules: Round 1 closes without staying stranded open.
    let (p2_policy, _) = f.publish_v1("mrm-p2", "Ad-hoc Policy", "Ad-hoc v1.").await;
    let p2_pid: i64 = p2_policy.parse().unwrap();
    let (status, p2_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p2_policy}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-p2-r1",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueDays": 14,
            "saveAsPolicyDefaults": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p2_r1}");
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p2_policy,
            expected_revision: 1,
            req: "mrm-p2-v2",
            title: "Ad-hoc Policy",
            content: "Ad-hoc material v2.",
            change_class: "material",
            change_reason: Some("Material"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p2_policy,
            expected_revision: 2,
            req: "mrm-p2-v3",
            title: "Ad-hoc Policy",
            content: "Ad-hoc minor v3.",
            change_class: "minor",
            change_reason: Some("Typo"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision IN (2, 3)",
    )
    .bind(&f.workspace)
    .bind(p2_pid)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut tx = f.pool.begin().await.unwrap();
    let p2_activated = activate_due_material_revisions_on_day_in_tx(
        &mut tx,
        Some(&f.workspace),
        Some(p2_pid),
        today,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(p2_activated, 0);

    let (status, p2_ov) = call(
        &f.app,
        &format!("{POLICIES}/{p2_policy}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p2_ov}");
    assert!(p2_ov["latestOpenRoundId"].is_null(), "{p2_ov}");
    assert!(p2_ov["rounds"][0]["closedAt"].is_string(), "{p2_ov}");

    // 3. Policy P3: publishing an immediate minor rev 3 on top of an already-due un-activated
    // material rev 2 immediately activates Round 2 inside put_in_force.
    let (p3_policy, _) = f
        .publish_v1("mrm-p3", "Immediate Minor Policy", "V1 body.")
        .await;
    let p3_pid: i64 = p3_policy.parse().unwrap();
    let (status, _) = call(
        &f.app,
        &format!("{POLICIES}/{p3_policy}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-p3-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p3_policy,
            expected_revision: 1,
            req: "mrm-p3-v2",
            title: "Immediate Minor Policy",
            content: "Material V2.",
            change_class: "material",
            change_reason: Some("Material update"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(p3_pid)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p3_policy,
            expected_revision: 2,
            req: "mrm-p3-v3",
            title: "Immediate Minor Policy",
            content: "Immediate minor V3.",
            change_class: "minor",
            change_reason: Some("Immediate typo fix"),
            effective_from: Some(&today_str),
        })
        .await;

    // Directly prove transitions.rs::put_in_force closed Round 1 and opened Round 2 BEFORE
    // GET /distribution (which also triggers activate_due_material_revisions_in_tx).
    let p3_db_rounds: Vec<(i32, i32, String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT round_number, revision, trigger, closed_at
         FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND policy_id = $2
         ORDER BY round_number ASC",
    )
    .bind(&f.workspace)
    .bind(p3_pid)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(p3_db_rounds.len(), 2, "{p3_db_rounds:?}");
    assert_eq!(p3_db_rounds[0].0, 1);
    assert!(p3_db_rounds[0].3.is_some(), "{p3_db_rounds:?}");
    assert_eq!(p3_db_rounds[1].0, 2);
    assert_eq!(p3_db_rounds[1].1, 3);
    assert_eq!(p3_db_rounds[1].2, "material_revision");
    assert!(p3_db_rounds[1].3.is_none(), "{p3_db_rounds:?}");

    let (status, p3_ov) = call(
        &f.app,
        &format!("{POLICIES}/{p3_policy}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p3_ov}");
    assert_eq!(p3_ov["rounds"].as_array().unwrap().len(), 2, "{p3_ov}");
    assert_eq!(p3_ov["rounds"][0]["revision"], 3);
    assert_eq!(p3_ov["rounds"][0]["trigger"], "material_revision");
    assert!(p3_ov["rounds"][1]["closedAt"].is_string());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_identical_double_submits_replay_200_on_audience_create_routes() {
    let f = Fixture::new().await;
    let _ = f.participant("cp1").await;
    let (policy_id, _) = f
        .publish_v1("conc-pol", "Concurrency Policy", "Policy text.")
        .await;
    let people_path = format!("{AUDIENCE}/people");
    let groups_path = format!("{AUDIENCE}/groups");
    let exclusions_path = format!("{AUDIENCE}/exclusions");

    // 1. Concurrent identical create_person with externalRef: null (same requestId) -> {201, 200}.
    for i in 0..8 {
        let req_id = format!("conc-person-null-{i}");
        let name = format!("Concurrent Person Null {i}");
        let body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "displayName": name,
            "email": format!("cnull{i}@northwind.example"),
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &people_path, Some(&f.operator), Some(body.clone())),
            call(&f.app, &people_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["person"], b2["person"]);

        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM policy_directory_people
             WHERE workspace_id = $1 AND display_name = $2",
        )
        .bind(&f.workspace)
        .bind(&name)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }
    let (status, conflict) = call(
        &f.app,
        &people_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-person-null-0",
            "displayName": "Different Person Name",
        })),
    )
    .await;
    assert_eq!(
        (status, conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 2. Concurrent identical create_person with non-null externalRef -> {201, 200}.
    for i in 0..8 {
        let req_id = format!("conc-person-ext-{i}");
        let body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "displayName": format!("Concurrent Person Ext {i}"),
            "externalRef": format!("hr-ext-{i}"),
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &people_path, Some(&f.operator), Some(body.clone())),
            call(&f.app, &people_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["person"]["id"], b2["person"]["id"]);
    }

    // 3. Concurrent identical create_group -> {201, 200}, different payload -> 409 request_id_reused.
    for i in 0..8 {
        let req_id = format!("conc-group-{i}");
        let body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "name": format!("Concurrent Group {i}"),
            "memberIds": ["cp1"],
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &groups_path, Some(&f.operator), Some(body.clone())),
            call(&f.app, &groups_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["group"]["id"], b2["group"]["id"]);
    }
    let (status, conflict) = call(
        &f.app,
        &groups_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-group-0",
            "name": "Different Group Name",
            "memberIds": ["cp1"],
        })),
    )
    .await;
    assert_eq!(
        (status, conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 4. Concurrent identical create_exclusion (both policy-scoped and workspace-scoped) -> {201, 200}.
    let mut excl_people = Vec::new();
    for i in 0..8 {
        let person = f
            .create_directory_person(&format!("conc-ep-{i}"), &format!("Excl Target {i}"), None)
            .await;
        excl_people.push(person["id"].as_str().unwrap().to_owned());
    }
    let (status, _) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-round",
            "trigger": "initial",
            "personIds": excl_people,
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    for (i, pid) in excl_people.iter().enumerate() {
        let req_id = format!("conc-excl-{i}");
        let mut body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "personId": pid,
            "reason": format!("Concurrent leave {i}"),
        });
        if i % 2 == 0 {
            body["policyId"] = json!(policy_id);
        }
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(
                &f.app,
                &exclusions_path,
                Some(&f.operator),
                Some(body.clone()),
            ),
            call(&f.app, &exclusions_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["exclusion"]["id"], b2["exclusion"]["id"]);
        assert_eq!(b1["affectedRecipientsCount"], 1);
        assert_eq!(b2["affectedRecipientsCount"], 1);
    }
    let (status, conflict) = call(
        &f.app,
        &exclusions_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-excl-0",
            "personId": excl_people[0],
            "policyId": policy_id,
            "reason": "Different reason",
        })),
    )
    .await;
    assert_eq!(
        (status, conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 5. Concurrent DIFFERENT requestIds excluding the same person on the same policy ->
    // {201 Created, 409 policy_exclusion_already_active}.
    for i in 0..6 {
        let target = f
            .create_directory_person(&format!("conc-dup-p-{i}"), &format!("Dup Excl {i}"), None)
            .await;
        let target_id = target["id"].as_str().unwrap().to_owned();
        let body_a = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": format!("conc-dup-a-{i}"),
            "personId": target_id,
            "policyId": policy_id,
            "reason": "First concurrent exclusion",
        });
        let body_b = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": format!("conc-dup-b-{i}"),
            "personId": target_id,
            "policyId": policy_id,
            "reason": "Second concurrent exclusion",
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &exclusions_path, Some(&f.operator), Some(body_a)),
            call(&f.app, &exclusions_path, Some(&f.operator), Some(body_b)),
        );
        let pairs = [(s1, b1), (s2, b2)];
        let created = pairs
            .iter()
            .filter(|(s, _)| *s == StatusCode::CREATED)
            .count();
        let dup_conflicts = pairs
            .iter()
            .filter(|(s, b)| {
                *s == StatusCode::CONFLICT
                    && b["error"].as_str() == Some("policy_exclusion_already_active")
            })
            .count();
        assert_eq!((created, dup_conflicts), (1, 1), "iter {i}: {pairs:?}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn multi_round_closed_round_cutoff_departure_history_and_rejoiner_reenrollment() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let eff_day = today - Days::new(60);
    let r1_due = today - Days::new(36);
    let r2_due = today - Days::new(16);
    let mid_day = today - Days::new(10);
    let mid_day_str = mid_day.format("%Y-%m-%d").to_string();
    let r2_due_str = r2_due.format("%Y-%m-%d").to_string();

    let alice_cookie = f.participant("alice").await;
    let _bob_initial_cookie = f.participant("bob").await;
    let _cara_cookie = f.participant("cara").await;
    let _dave_initial_cookie = f.participant("dave").await;
    let _eve_cookie = f.participant("eve").await;
    let _frank_cookie = f.participant("frank").await;
    let _gina_initial_cookie = f.participant("gina").await;
    for (id, name, email) in [
        ("alice", "Alice Acked", "alice@northwind.example"),
        ("bob", "Bob Rejoiner", "bob@northwind.example"),
        ("cara", "Cara Excluded", "cara@northwind.example"),
        ("dave", "Dave Direct", "dave@northwind.example"),
        ("eve", "Eve Reassigned", "eve@northwind.example"),
        ("frank", "Frank Replacement", "frank@northwind.example"),
        ("gina", "Gina GroupReopen", "gina@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let group = f
        .create_group(
            "mr-eng",
            "Engineering",
            vec![],
            vec!["alice".to_owned(), "bob".to_owned(), "cara".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let cara_person_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "cara")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (policy_id, _) = f
        .publish_v1("mr-pol", "Information Security Policy", "Policy v1 text.")
        .await;
    let policy_i64: i64 = policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();

    // Separate legacy-only policy to verify departure history preserves legacy roster digests too.
    let (legacy_policy_id, _) = f
        .publish_v1("mr-leg-pol", "Legacy Security Policy", "Legacy v1 text.")
        .await;
    let legacy_policy_i64: i64 = legacy_policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(legacy_policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, leg_assign) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-leg-dave",
            "recipientMemberId": "dave",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{leg_assign}");
    let leg_aid: i64 = leg_assign["assignment"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = statement_timestamp() - interval '50 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(leg_aid)
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Open Round 1 (`alice`, `bob`, `cara`); `alice` acknowledges, `bob` & `cara` stay open.
    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["round"]["id"].as_str().unwrap().to_owned();
    let r1_i64: i64 = r1_id.parse().unwrap();
    let alice_r1_aid = find_recipient(&r1, |r| r["memberId"] == "alice")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&alice_cookie, "alice", &alice_r1_aid, "mr-ack-alice-r1")
        .await;

    // 2. Open Round 2 (closing Round 1 while bob & cara are active and overdue in Round 1),
    // including direct members `dave` (will leave and be manually re-enrolled) and `eve`
    // (reassigned to `frank`, so `closed_cause = 'reassigned'`).
    let (status, r2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-r2",
            "trigger": "reissue",
            "groupIds": [group_id],
            "memberIds": ["dave", "eve", "gina"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let r2_id = r2["round"]["id"].as_str().unwrap().to_owned();
    let r2_i64: i64 = r2_id.parse().unwrap();
    let alice_r2_aid = find_recipient(&r2, |r| r["memberId"] == "alice")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&alice_cookie, "alice", &alice_r2_aid, "mr-ack-alice-r2")
        .await;

    let eve_r2_rec_id = find_recipient(&r2, |r| r["memberId"] == "eve")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, reassigned) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients/{eve_r2_rec_id}/reassign"
        ),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-reassign-eve",
            "dueOn": (today + Days::new(14)).format("%Y-%m-%d").to_string(),
            "replacementMemberId": "frank",
            "reason": "Role transferred to Frank",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");

    // Backdate Round 1 (issued -50d, due -36d, closed -30d) and Round 2 (issued -30d, due -16d).
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '50 days',
             due_on = $3,
             closed_at = statement_timestamp() - interval '30 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(r1_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '50 days',
             due_on = $3,
             acknowledged_at = CASE WHEN acknowledged_at IS NOT NULL
                                    THEN statement_timestamp() - interval '45 days'
                                    ELSE NULL END
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(r1_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '30 days',
             due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(r2_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '30 days',
             due_on = $3,
             acknowledged_at = CASE WHEN acknowledged_at IS NOT NULL
                                    THEN statement_timestamp() - interval '25 days'
                                    ELSE NULL END,
             closed_at = CASE WHEN closed_at IS NOT NULL
                              THEN statement_timestamp() - interval '25 days'
                              ELSE NULL END
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(r2_due)
    .execute(&f.pool)
    .await
    .unwrap();

    // 3. At `today - 20 days` (10 days AFTER Round 1 closed):
    //    - bob, dave, and already-acknowledged alice leave the workspace (via member deactivation
    //      trigger -> policy_directory_person_departures + closing open Round 2 rows);
    //    - cara receives a policy exclusion.
    for leaver in ["bob", "dave", "alice", "gina"] {
        sqlx::query(
            "DELETE FROM workspace_members
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(leaver)
        .execute(&f.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE workspace_member_profiles
             SET deactivated_at = statement_timestamp() - interval '20 days',
                 deactivated_by_member_id = 'operator'
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(leaver)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, cara_excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-excl-cara",
            "personId": cara_person_id,
            "policyId": policy_id,
            "reason": "Sabbatical after Round 1 closed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cara_excl}");
    let cara_excl_id: i64 = cara_excl["exclusion"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_directory_exclusions
         SET excluded_at = statement_timestamp() - interval '20 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(cara_excl_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET closed_at = statement_timestamp() - interval '20 days'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'cara'",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // 4a. Closed Round 1 as of `mid_day` caps exclusions and departures at Round 1's closed_at:
    // bob and cara MUST stay `overdue`, matching snapshot_for_round_live(r1).
    let (status, r1_mid) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_mid}");
    let r1_mid_rows = r1_mid["rows"].as_array().unwrap();
    assert_eq!(
        r1_mid_rows.iter().find(|r| r["memberId"] == "bob").unwrap()["state"],
        "overdue",
        "{r1_mid}"
    );
    assert_eq!(
        r1_mid_rows
            .iter()
            .find(|r| r["memberId"] == "cara")
            .unwrap()["state"],
        "overdue",
        "{r1_mid}"
    );
    assert_eq!(
        r1_mid_rows
            .iter()
            .find(|r| r["memberId"] == "alice")
            .unwrap()["state"],
        "acknowledged",
        "{r1_mid}"
    );
    let d_r1_mid = r1_mid["rosterDigest"].as_str().unwrap().to_owned();

    let (status, _, r1_live_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let r1_live: Value = serde_json::from_slice(&r1_live_bytes).unwrap();
    assert_eq!(r1_live["counts"], r1_mid["counts"]);
    assert_eq!(
        r1_live["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["memberId"] == "bob")
            .unwrap()["state"],
        "overdue"
    );
    assert_eq!(
        r1_live["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["memberId"] == "cara")
            .unwrap()["state"],
        "overdue"
    );

    // 4b. Open Round 2 as of `mid_day`: bob & dave are `not_required` (dueOn = r2_due), cara is
    // `excluded`, eve is `not_required` (reassigned).
    let (status, r2_mid) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid}");
    let r2_mid_rows = r2_mid["rows"].as_array().unwrap();
    let bob_r2_mid = r2_mid_rows.iter().find(|r| r["memberId"] == "bob").unwrap();
    assert_eq!(bob_r2_mid["state"], "not_required");
    assert_eq!(bob_r2_mid["dueOn"], r2_due_str);
    assert_eq!(
        r2_mid_rows
            .iter()
            .find(|r| r["memberId"] == "cara")
            .unwrap()["state"],
        "excluded"
    );
    assert_eq!(
        r2_mid_rows
            .iter()
            .find(|r| r["memberId"] == "dave")
            .unwrap()["state"],
        "not_required"
    );
    assert_eq!(
        r2_mid_rows.iter().find(|r| r["memberId"] == "eve").unwrap()["state"],
        "not_required"
    );
    let d_r2_mid = r2_mid["rosterDigest"].as_str().unwrap().to_owned();

    // 4c. Legacy policy as of `mid_day`: dave is `not_required`.
    let (status, leg_mid) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{leg_mid}");
    assert_eq!(leg_mid["rows"][0]["state"], "not_required");
    let d_leg_mid = leg_mid["rosterDigest"].as_str().unwrap().to_owned();

    // 5. On `today`, bob (with an updated profile name/email) and alice re-join the workspace and
    // `sync_people` runs.
    let bob_cookie = f.participant("bob").await;
    let _alice_rejoin_cookie = f.participant("alice").await;
    for (member_id, display_name, email) in [
        (
            "bob",
            "Bob Rejoined NewName",
            "bob.rejoined@northwind.example",
        ),
        ("alice", "Alice Acked", "alice@northwind.example"),
    ] {
        sqlx::query(
            "UPDATE workspace_member_profiles
             SET display_name = $3,
                 contact_email = $4,
                 deactivated_at = NULL,
                 deactivated_by_member_id = NULL,
                 created_at = statement_timestamp()
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(member_id)
        .bind(display_name)
        .bind(email)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    for member_id in ["bob", "alice"] {
        let active: bool = sqlx::query_scalar(
            "SELECT active FROM policy_directory_people
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(member_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(active, "{member_id} should reactivate immediately");
    }

    let (status, synced) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-sync-rejoin",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");
    assert_eq!(synced["updatedCount"], 0, "{synced}");
    assert_eq!(synced["joinersPropagatedCount"], 1, "{synced}");

    // 5a. Historical digests on Round 1 and Round 2 at `mid_day` MUST be bit-for-bit unchanged
    // after re-join and re-enrollment (even though bob's display name and email changed!).
    let (status, r1_mid_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_mid_after}");
    assert_eq!(r1_mid_after["rosterDigest"], d_r1_mid);
    assert_eq!(
        r1_mid_after["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["memberId"] == "bob")
            .unwrap()["state"],
        "overdue"
    );

    let (status, r2_mid_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid_after}");
    assert_eq!(r2_mid_after["rosterDigest"], d_r2_mid);
    let bob_r2_mid_after = r2_mid_after["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["memberId"] == "bob")
        .unwrap();
    assert_eq!(bob_r2_mid_after["state"], "not_required");
    assert_eq!(bob_r2_mid_after["dueOn"], r2_due_str);
    assert_eq!(bob_r2_mid_after["displayName"], "Bob Rejoiner");

    // 5b. Live and as-of-today Round 2: bob is re-enrolled (`pending` with fresh dueOn >= today),
    // alice stays `acknowledged`, and reassigned eve stays `not_required`.
    let (status, r2_today) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={today_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_today}");
    let r2_today_rows = r2_today["rows"].as_array().unwrap();
    let bob_today = r2_today_rows
        .iter()
        .find(|r| r["memberId"] == "bob")
        .unwrap();
    assert_eq!(bob_today["state"], "pending", "{r2_today}");
    assert!(
        bob_today["dueOn"].as_str().unwrap() >= today_str.as_str(),
        "{bob_today}"
    );
    assert_eq!(
        r2_today_rows
            .iter()
            .find(|r| r["memberId"] == "alice")
            .unwrap()["state"],
        "acknowledged"
    );
    assert_eq!(
        r2_today_rows
            .iter()
            .find(|r| r["memberId"] == "eve")
            .unwrap()["state"],
        "not_required"
    );

    // Bob sees Round 2 in GET /api/policy-acknowledgements and acknowledges it (201 Created).
    let (status, bob_mine) = call(&f.app, MINE, Some(&bob_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{bob_mine}");
    let bob_r2_assignment = bob_mine["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policyId"] == policy_id)
        .unwrap();
    assert_eq!(bob_r2_assignment["roundNumber"], 2);
    let bob_aid = bob_r2_assignment["id"].as_str().unwrap().to_owned();
    let bob_acked = f
        .acknowledge_as(&bob_cookie, "bob", &bob_aid, "mr-ack-bob-rejoined")
        .await;
    assert_eq!(bob_acked["state"], "acknowledged");

    // 6. Direct-assigned leaver `dave` re-joins and is manually re-enrolled via
    // POST .../rounds/{r2}/recipients without sync_people.
    let dave_cookie = f.participant("dave").await;
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             deactivated_by_member_id = NULL,
             created_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = 'dave'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, dave_added) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-manual-reopen-dave",
            "memberIds": ["dave"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dave_added}");
    let dave_rec = find_recipient(&dave_added, |r| r["memberId"] == "dave");
    assert_eq!(dave_rec["state"], "pending");
    assert!(dave_rec["dueOn"].as_str().unwrap() >= today_str.as_str());
    let dave_aid = dave_rec["assignmentId"].as_str().unwrap().to_owned();
    let dave_acked = f
        .acknowledge_as(&dave_cookie, "dave", &dave_aid, "mr-ack-dave-rejoined")
        .await;
    assert_eq!(dave_acked["state"], "acknowledged");

    // Historical digests at `mid_day` for both Round 2 and the legacy policy remain bit-for-bit
    // unchanged after bob and dave re-joined, reopened, and acknowledged on `today`.
    let (status, r2_mid_final) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid_final}");
    assert_eq!(r2_mid_final["rosterDigest"], d_r2_mid);

    let (status, leg_mid_after) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{leg_mid_after}");
    assert_eq!(leg_mid_after["rosterDigest"], d_leg_mid);
    assert_eq!(leg_mid_after["rows"][0]["state"], "not_required");

    // 7. Leaver `gina` re-joins and is added to the targeted group via
    // POST /groups/{id}/members (exercising propagate_group_joiner_in_tx reopen).
    let gina_cookie = f.participant("gina").await;
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             deactivated_by_member_id = NULL,
             created_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = 'gina'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, gina_group_add) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-group-reopen-gina",
            "memberIds": ["gina"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gina_group_add}");
    assert_eq!(
        gina_group_add["propagatedRoundsCount"], 1,
        "{gina_group_add}"
    );

    let (status, r2_after_gina) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_after_gina}");
    let gina_rec = find_recipient(&r2_after_gina, |r| r["memberId"] == "gina");
    assert_eq!(gina_rec["state"], "pending", "{r2_after_gina}");
    assert!(gina_rec["dueOn"].as_str().unwrap() >= today_str.as_str());
    let gina_aid = gina_rec["assignmentId"].as_str().unwrap().to_owned();
    let gina_acked = f
        .acknowledge_as(&gina_cookie, "gina", &gina_aid, "mr-ack-gina-rejoined")
        .await;
    assert_eq!(gina_acked["state"], "acknowledged");

    let (status, r2_mid_after_gina) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid_after_gina}");
    assert_eq!(r2_mid_after_gina["rosterDigest"], d_r2_mid);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn closed_round_dated_roster_ignores_post_closure_backdated_leavers_and_matches_live_export()
{
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let eff_day = today - Days::new(40);
    let r1_issued_day = today - Days::new(35);
    let r1_ack_day = today - Days::new(30);
    let r1_due_day = today - Days::new(21);
    let dan_left_day = today - Days::new(15);
    let backdated_left_day = today - Days::new(14);
    let pre_close_day = today - Days::new(12);
    let closed_day = today - Days::new(10);
    let after_day = today - Days::new(5);
    let r2_due_day = today - Days::new(3);

    let dan_left_str = dan_left_day.format("%Y-%m-%d").to_string();
    let backdated_left_str = backdated_left_day.format("%Y-%m-%d").to_string();
    let pre_close_str = pre_close_day.format("%Y-%m-%d").to_string();
    let closed_day_str = closed_day.format("%Y-%m-%d").to_string();
    let after_day_str = after_day.format("%Y-%m-%d").to_string();

    let alice_cookie = f.participant("alice").await;
    for member_id in ["bob", "cara", "dan", "eve"] {
        let _ = f.participant(member_id).await;
    }
    for (id, name, email) in [
        ("alice", "Alice Acked", "alice@northwind.example"),
        ("bob", "Bob ManualBackdate", "bob@northwind.example"),
        ("cara", "Cara HrBackdate", "cara@northwind.example"),
        ("dan", "Dan PreClose", "dan@northwind.example"),
        ("eve", "Eve ClosedDayBackdate", "eve@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let group = f
        .create_group(
            "r54-eng",
            "Engineering",
            vec![],
            vec![
                "alice".to_owned(),
                "bob".to_owned(),
                "cara".to_owned(),
                "dan".to_owned(),
                "eve".to_owned(),
            ],
        )
        .await;
    let eng_id = group["id"].as_str().unwrap().to_owned();
    let person_id_of = |member_id: &str| -> String {
        group["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["memberId"] == member_id)
            .unwrap()["personId"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let bob_person_id = person_id_of("bob");
    let dan_person_id = person_id_of("dan");
    let eve_person_id = person_id_of("eve");
    let dan_person_i64: i64 = dan_person_id.parse().unwrap();

    let (policy_id, _) = f
        .publish_v1("r54-pol", "Closed Round Policy", "Policy v1 text.")
        .await;
    let policy_i64: i64 = policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();

    let (legacy_policy_id, _) = f
        .publish_v1("r54-leg", "Legacy Policy", "Legacy v1 text.")
        .await;
    let legacy_policy_i64: i64 = legacy_policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(legacy_policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, leg_assign) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leg-bob",
            "recipientMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{leg_assign}");
    let leg_aid: i64 = leg_assign["assignment"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(leg_aid)
    .bind(utc_noon(r1_issued_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // Open Round 1; alice acknowledges and dan leaves before Round 1 closes.
    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-r1",
            "trigger": "initial",
            "groupIds": [eng_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["round"]["id"].as_str().unwrap().to_owned();
    let r1_i64: i64 = r1_id.parse().unwrap();
    let alice_r1_aid = find_recipient(&r1, |r| r["memberId"] == "alice")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&alice_cookie, "alice", &alice_r1_aid, "r54-ack-alice")
        .await;

    let (status, dan_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dan_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leave-dan",
            "leftOn": dan_left_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dan_left}");

    // Open Round 2, closing Round 1 while bob, cara, and eve remain active & unacknowledged.
    let (status, r2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-r2",
            "trigger": "reissue",
            "groupIds": [eng_id],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let r2_id = r2["round"]["id"].as_str().unwrap().to_owned();
    let r2_i64: i64 = r2_id.parse().unwrap();

    // Backdate Round 1, Round 2, and dan's pre-closure departure using deterministic UTC noons.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = $3,
             due_on = $4,
             closed_at = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(utc_noon(r1_issued_day))
    .bind(r1_due_day)
    .bind(utc_noon(closed_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = $3,
             due_on = $4,
             acknowledged_at = CASE WHEN acknowledged_at IS NOT NULL THEN $5 ELSE NULL END,
             closed_at = CASE WHEN closed_at IS NOT NULL THEN $6 ELSE NULL END
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(utc_noon(r1_issued_day))
    .bind(r1_due_day)
    .bind(utc_noon(r1_ack_day))
    .bind(utc_noon(dan_left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_person_departures
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND person_id = $2",
    )
    .bind(&f.workspace)
    .bind(dan_person_i64)
    .bind(dan_left_day)
    .bind(utc_noon(dan_left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_people
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(dan_person_i64)
    .bind(dan_left_day)
    .bind(utc_noon(dan_left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = $3, due_on = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(utc_noon(closed_day))
    .bind(r2_due_day)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = $3, due_on = $4
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(utc_noon(closed_day))
    .bind(r2_due_day)
    .execute(&f.pool)
    .await
    .unwrap();

    // Baseline before post-closure backdated departures.
    let (status, _, live_before_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let live_before: Value = serde_json::from_slice(&live_before_bytes).unwrap();
    assert_eq!(
        find_roster_row(&live_before, "alice")["state"],
        "acknowledged"
    );
    assert_eq!(find_roster_row(&live_before, "bob")["state"], "overdue");
    assert_eq!(find_roster_row(&live_before, "cara")["state"], "overdue");
    assert_eq!(find_roster_row(&live_before, "eve")["state"], "overdue");
    assert_eq!(
        find_roster_row(&live_before, "dan")["state"],
        "not_required"
    );
    assert_eq!(live_before["counts"]["requiredTotal"], 4);
    assert_eq!(live_before["counts"]["acknowledged"], 1);
    assert_eq!(live_before["counts"]["overdue"], 3);
    assert_eq!(live_before["counts"]["notRequired"], 1);

    let (status, dated_closed_before) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={closed_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_closed_before}");
    assert_eq!(dated_closed_before["counts"], live_before["counts"]);
    assert_eq!(
        dated_closed_before["rosterDigest"],
        live_before["rosterDigest"]
    );

    let (status, dated_after_before) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={after_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_after_before}");
    assert_eq!(dated_after_before["counts"], live_before["counts"]);
    let d_after_before = dated_after_before["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // Post-closure backdated departures recorded today (10 days after Round 1 closed):
    // 1. Manual /leave with leftOn < closed_day (bob);
    // 2. Manual /leave with leftOn == closed_day (eve);
    // 3. HR HrStatus::Leaver sync with endDate < closed_day (cara).
    let (status, bob_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{bob_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leave-bob",
            "leftOn": backdated_left_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bob_left}");

    let (status, eve_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{eve_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leave-eve",
            "leftOn": closed_day_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eve_left}");

    let hr_roster_json = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-cara-backdate",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(120)).format("%Y-%m-%d").to_string(),
                "endDate": backdated_left_str,
                "workEmail": "cara@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "Engineer",
            }
        ],
    });
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', statement_timestamp(), true, $2)",
    )
    .bind(&f.workspace)
    .bind(hr_roster_json)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, synced_hr) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-sync-hr",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced_hr}");
    assert_eq!(synced_hr["leaversClosedCount"], 1, "{synced_hr}");

    // Closed Round 1 live export and dated rosters on/after closed_day remain completely unchanged.
    let (status, _, live_after_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let live_after: Value = serde_json::from_slice(&live_after_bytes).unwrap();
    assert_eq!(live_after["rosterDigest"], live_before["rosterDigest"]);
    assert_eq!(find_roster_row(&live_after, "bob")["state"], "overdue");
    assert_eq!(find_roster_row(&live_after, "cara")["state"], "overdue");
    assert_eq!(find_roster_row(&live_after, "eve")["state"], "overdue");
    assert_eq!(find_roster_row(&live_after, "dan")["state"], "not_required");

    let (status, dated_closed_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={closed_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_closed_after}");
    assert_eq!(
        find_roster_row(&dated_closed_after, "bob")["state"],
        "overdue",
        "{dated_closed_after}"
    );
    assert_eq!(
        find_roster_row(&dated_closed_after, "cara")["state"],
        "overdue",
        "{dated_closed_after}"
    );
    assert_eq!(
        find_roster_row(&dated_closed_after, "eve")["state"],
        "overdue",
        "{dated_closed_after}"
    );
    assert_eq!(
        find_roster_row(&dated_closed_after, "dan")["state"],
        "not_required",
        "{dated_closed_after}"
    );
    assert_eq!(dated_closed_after["counts"], live_after["counts"]);
    assert_eq!(
        dated_closed_after["rosterDigest"],
        live_after["rosterDigest"]
    );
    assert_eq!(
        dated_closed_after["rosterDigest"],
        dated_closed_before["rosterDigest"]
    );

    let (status, dated_after_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={after_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_after_after}");
    assert_eq!(
        find_roster_row(&dated_after_after, "bob")["state"],
        "overdue",
        "{dated_after_after}"
    );
    assert_eq!(
        find_roster_row(&dated_after_after, "cara")["state"],
        "overdue",
        "{dated_after_after}"
    );
    assert_eq!(
        find_roster_row(&dated_after_after, "eve")["state"],
        "overdue",
        "{dated_after_after}"
    );
    assert_eq!(
        find_roster_row(&dated_after_after, "dan")["state"],
        "not_required",
        "{dated_after_after}"
    );
    assert_eq!(dated_after_after["counts"], live_after["counts"]);
    assert_eq!(dated_after_after["rosterDigest"], d_after_before);

    // Open Round 2 keeps left_on <= as_of_on.
    let (status, r2_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={after_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_after}");
    assert_eq!(r2_after["roundId"], r2_id);
    assert_eq!(find_roster_row(&r2_after, "alice")["state"], "pending");
    assert_eq!(find_roster_row(&r2_after, "bob")["state"], "not_required");
    assert_eq!(find_roster_row(&r2_after, "cara")["state"], "not_required");
    assert_eq!(find_roster_row(&r2_after, "eve")["state"], "not_required");

    // Pre-closure date on Round 1 (before closed_day) keeps left_on <= as_of_on.
    let (status, r1_pre_close) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={pre_close_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_pre_close}");
    assert_eq!(
        find_roster_row(&r1_pre_close, "bob")["state"],
        "not_required",
        "{r1_pre_close}"
    );
    assert_eq!(
        find_roster_row(&r1_pre_close, "cara")["state"],
        "not_required",
        "{r1_pre_close}"
    );
    assert_eq!(
        find_roster_row(&r1_pre_close, "eve")["state"],
        "overdue",
        "{r1_pre_close}"
    );
    assert_eq!(
        find_roster_row(&r1_pre_close, "dan")["state"],
        "not_required",
        "{r1_pre_close}"
    );

    // Legacy policy L keeps left_on <= as_of_on.
    let (status, legacy_roster) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={pre_close_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_roster}");
    assert_eq!(
        find_roster_row(&legacy_roster, "bob")["state"],
        "not_required",
        "{legacy_roster}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reactivating_deactivated_member_closes_departure_immediately_without_mutating_digests() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let eff_day = today - Days::new(30);
    let assigned_day = today - Days::new(25);
    let left_day = today - Days::new(15);
    let during_leave_day = today - Days::new(10);
    let erin_rejoin_day = today - Days::new(5);
    let mid_day = today - Days::new(2);

    let left_day_str = left_day.format("%Y-%m-%d").to_string();
    let during_leave_str = during_leave_day.format("%Y-%m-%d").to_string();
    let mid_day_str = mid_day.format("%Y-%m-%d").to_string();

    for member_id in ["dave", "erin", "alice", "p-manual", "p-hr"] {
        let _ = f.participant(member_id).await;
    }
    for (id, name, email) in [
        ("dave", "Dave Rejoiner", "dave@northwind.example"),
        ("erin", "Erin PastRejoin", "erin@northwind.example"),
        ("alice", "Alice Active", "alice@northwind.example"),
        ("p-manual", "Manual Leaver", "p-manual@northwind.example"),
        ("p-hr", "HR Leaver", "p-hr@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    // Seed all workspace members into policy_directory_people before marking leavers.
    let (status, init_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-sync-init",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{init_sync}");

    let group = f
        .create_group(
            "r55-eng",
            "Engineering",
            vec![],
            vec!["alice".to_owned(), "dave".to_owned(), "erin".to_owned()],
        )
        .await;
    let eng_id = group["id"].as_str().unwrap().to_owned();

    let lookup_person_id = |member_id: &str| {
        let pool = f.pool.clone();
        let workspace = f.workspace.clone();
        let member_id = member_id.to_owned();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM policy_directory_people
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(workspace)
            .bind(member_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let dave_pid = lookup_person_id("dave").await;
    let erin_pid = lookup_person_id("erin").await;
    let p_manual_pid = lookup_person_id("p-manual").await;
    let p_hr_pid = lookup_person_id("p-hr").await;

    // Legacy policy L with round_id IS NULL assignments for dave and erin.
    let (legacy_policy_id, _) = f
        .publish_v1("r55-leg", "Legacy Roster Policy", "Legacy v1 text.")
        .await;
    let legacy_policy_i64: i64 = legacy_policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(legacy_policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();
    for member_id in ["dave", "erin"] {
        let (status, assigned) = call(
            &f.app,
            &format!("{POLICIES}/{legacy_policy_id}/revisions/1/acknowledgements"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "requestId": format!("r55-leg-{member_id}"),
                "recipientMemberId": member_id,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{assigned}");
        let aid: i64 = assigned["assignment"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        sqlx::query(
            "UPDATE policy_acknowledgement_assignments
             SET assigned_at = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&f.workspace)
        .bind(aid)
        .bind(utc_noon(assigned_day))
        .execute(&f.pool)
        .await
        .unwrap();
    }

    // Mark p-manual left via /leave and p-hr left via HR leaver sync (neither has deactivated_at).
    let (status, manual_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p_manual_pid}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-leave-manual",
            "leftOn": left_day_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manual_left}");

    let hr_roster_json = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-p-hr",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(100)).format("%Y-%m-%d").to_string(),
                "endDate": left_day_str,
                "workEmail": "p-hr@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "Engineer",
            }
        ],
    });
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', statement_timestamp(), true, $2)",
    )
    .bind(&f.workspace)
    .bind(hr_roster_json)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, sync_hr) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-sync-hr",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_hr}");
    assert_eq!(sync_hr["leaversClosedCount"], 1, "{sync_hr}");

    // Deactivate dave via real Identity endpoint, confirm immediate closure, then backdate to -15d.
    f.deactivate_member_via_api("dave", "r55-deact-dave").await;
    let dave_active_after_deact: bool = sqlx::query_scalar(
        "SELECT active FROM policy_directory_people WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(!dave_active_after_deact);
    let dave_open_deps: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_directory_person_departures
         WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(dave_open_deps, 1);

    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = $2
         WHERE workspace_id = $1 AND member_id = 'dave'",
    )
    .bind(&f.workspace)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_people
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .bind(left_day)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_person_departures
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .bind(left_day)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // Deactivate erin at -15d via profile deactivation trigger.
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'erin'")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = $2, deactivated_by_member_id = 'operator'
         WHERE workspace_id = $1 AND member_id = 'erin'",
    )
    .bind(&f.workspace)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // Capture historical legacy roster while both dave and erin are departed.
    let (status, roster_during_before) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={during_leave_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_during_before}");
    assert_eq!(
        find_roster_row(&roster_during_before, "dave")["state"],
        "not_required"
    );
    assert_eq!(
        find_roster_row(&roster_during_before, "erin")["state"],
        "not_required"
    );
    let d_during_leave = roster_during_before["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Re-add dave via real Identity POST /api/members (keeping displayName/email identical).
    let _dave_cookie = f
        .readd_participant_via_api(
            "dave",
            "Dave Rejoiner",
            "dave@northwind.example",
            "r55-readd-dave",
        )
        .await;
    let rejoin_day = f.today_utc().await;
    let rejoin_day_str = rejoin_day.format("%Y-%m-%d").to_string();

    // 2. Re-add erin in workspace_members and simulate past reactivation at -5d.
    let _erin_cookie = f.participant("erin").await;
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             deactivated_by_member_id = NULL,
             created_at = $2
         WHERE workspace_id = $1 AND member_id = 'erin'",
    )
    .bind(&f.workspace)
    .bind(utc_noon(erin_rejoin_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // 3. Immediately (BEFORE sync_people): DB directory rows are active and departures are closed.
    for (pid, label) in [(dave_pid, "dave"), (erin_pid, "erin")] {
        let person_state: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT active, left_on, left_at FROM policy_directory_people
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(
            person_state,
            (true, None, None),
            "{label} should be active immediately after reactivation"
        );
        let dep_state: (Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT rejoined_on, rejoined_at FROM policy_directory_person_departures
             WHERE workspace_id = $1 AND person_id = $2
             ORDER BY id DESC LIMIT 1",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(
            dep_state.0.is_some() && dep_state.1.is_some(),
            "{label} departure should close immediately: {dep_state:?}"
        );
    }

    // 4. Immediately (BEFORE sync_people): dated legacy rosters reflect rejoin with stable digests.
    let (status, roster_during_pre_sync) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={during_leave_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_during_pre_sync}");
    assert_eq!(
        find_roster_row(&roster_during_pre_sync, "dave")["state"],
        "not_required"
    );
    assert_eq!(
        find_roster_row(&roster_during_pre_sync, "erin")["state"],
        "not_required"
    );
    assert_eq!(roster_during_pre_sync["rosterDigest"], d_during_leave);

    let (status, roster_mid_pre_sync) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_mid_pre_sync}");
    assert_eq!(
        find_roster_row(&roster_mid_pre_sync, "erin")["state"],
        "pending",
        "{roster_mid_pre_sync}"
    );
    assert_eq!(
        find_roster_row(&roster_mid_pre_sync, "dave")["state"],
        "not_required",
        "{roster_mid_pre_sync}"
    );
    let d_mid_rejoined = roster_mid_pre_sync["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, roster_today_pre_sync) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={rejoin_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_today_pre_sync}");
    assert_eq!(
        find_roster_row(&roster_today_pre_sync, "dave")["state"],
        "pending",
        "{roster_today_pre_sync}"
    );
    assert_eq!(
        find_roster_row(&roster_today_pre_sync, "erin")["state"],
        "pending",
        "{roster_today_pre_sync}"
    );
    let d_today_rejoined = roster_today_pre_sync["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 5. Immediately (BEFORE sync_people): GET /people?active=true returns dave and erin.
    let (status, active_people) = call(
        &f.app,
        &format!("{AUDIENCE}/people?active=true"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{active_people}");
    let people_rows = active_people["people"].as_array().unwrap();
    let dave_row = people_rows
        .iter()
        .find(|p| p["memberId"] == "dave")
        .expect("reactivated dave must appear in active=true picker immediately");
    assert_eq!(dave_row["active"], true);
    let erin_row = people_rows
        .iter()
        .find(|p| p["memberId"] == "erin")
        .expect("reactivated erin must appear in active=true picker immediately");
    assert_eq!(erin_row["active"], true);
    assert!(!people_rows.iter().any(|p| p["memberId"] == "p-manual"));
    assert!(!people_rows.iter().any(|p| p["memberId"] == "p-hr"));

    // 6. Immediately (BEFORE sync_people): newly issued round for Engineering includes dave & erin.
    let (p2_id, _) = f
        .publish_v1("r55-p2", "Immediate Rejoiner Policy", "Policy P2 v1.")
        .await;
    let (status, p2_round) = call(
        &f.app,
        &format!("{POLICIES}/{p2_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-p2-r1",
            "trigger": "initial",
            "groupIds": [eng_id],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p2_round}");
    assert_eq!(p2_round["counts"]["requiredTotal"], 3, "{p2_round}");
    assert_eq!(
        find_recipient(&p2_round, |r| r["memberId"] == "alice")["state"],
        "pending"
    );
    assert_eq!(
        find_recipient(&p2_round, |r| r["memberId"] == "dave")["state"],
        "pending"
    );
    assert_eq!(
        find_recipient(&p2_round, |r| r["memberId"] == "erin")["state"],
        "pending"
    );

    // 7. Touch p-manual and p-hr profiles (where OLD.deactivated_at IS NULL), then run sync_people.
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET display_name = display_name, deactivated_at = NULL
         WHERE workspace_id = $1 AND member_id IN ('p-manual', 'p-hr')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_after) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-sync-after",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_after}");

    // 8. Historical legacy digests across all three dates are bit-for-bit identical after sync.
    for (as_of, expected_digest) in [
        (&during_leave_str, &d_during_leave),
        (&mid_day_str, &d_mid_rejoined),
        (&rejoin_day_str, &d_today_rejoined),
    ] {
        let (status, roster_after) = call(
            &f.app,
            &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={as_of}"),
            Some(&f.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{roster_after}");
        assert_eq!(
            roster_after["rosterDigest"],
            expected_digest.as_str(),
            "asOf={as_of} digest mutated after sync_people"
        );
    }

    // 9. 353-4 preserved: manual & HR leavers stay inactive with open departures.
    for (pid, label) in [(p_manual_pid, "p-manual"), (p_hr_pid, "p-hr")] {
        let active: bool = sqlx::query_scalar(
            "SELECT active FROM policy_directory_people
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(!active, "{label} must stay inactive");
        let open_deps: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM policy_directory_person_departures
             WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(open_deps, 1, "{label} departure must stay open");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_reopens_group_rejoiners_only_while_active_in_unarchived_source_group() {
    let f = Fixture::new().await;

    for member_id in ["alice", "bob", "cara", "dave", "erin"] {
        let _ = f.participant(member_id).await;
    }
    for (id, name, email) in [
        ("alice", "Alice Anchor", "alice@northwind.example"),
        ("bob", "Bob RemovedGroup", "bob@northwind.example"),
        ("cara", "Cara ArchivedGroup", "cara@northwind.example"),
        ("dave", "Dave Direct", "dave@northwind.example"),
        ("erin", "Erin AdHocGroup", "erin@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let eng = f
        .create_group(
            "r56-eng",
            "Engineering",
            vec![],
            vec!["alice".to_owned(), "bob".to_owned()],
        )
        .await;
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let bob_person_id = eng["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "bob")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let sales = f.create_group("r56-sales", "Sales", vec![], vec![]).await;
    let sales_id = sales["id"].as_str().unwrap().to_owned();

    let legacy = f
        .create_group(
            "r56-legacy",
            "LegacyTeam",
            vec![],
            vec!["alice".to_owned(), "cara".to_owned()],
        )
        .await;
    let legacy_id = legacy["id"].as_str().unwrap().to_owned();
    let legacy_i64: i64 = legacy_id.parse().unwrap();

    let adhoc = f
        .create_group(
            "r56-adhoc",
            "AdHocTeam",
            vec![],
            vec!["alice".to_owned(), "erin".to_owned()],
        )
        .await;
    let adhoc_id = adhoc["id"].as_str().unwrap().to_owned();

    // Open rounds across the 4 policies:
    // - P_eng: group Engineering (bob) + direct (dave), saveAsPolicyDefaults = true
    // - P_sales: group Sales (empty) + direct (alice), saveAsPolicyDefaults = true
    // - P_legacy: group LegacyTeam (cara), saveAsPolicyDefaults = true
    // - P_adhoc: group AdHocTeam (erin), saveAsPolicyDefaults = false (no policy_audience_rules)
    let (p_eng_id, _) = f
        .publish_v1(
            "r56-p-eng",
            "Engineering Policy",
            "Engineering policy text.",
        )
        .await;
    let (status, p_eng_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_eng_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-eng-r1",
            "trigger": "initial",
            "groupIds": [eng_id],
            "memberIds": ["dave"],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_eng_r1}");
    let p_eng_r1_id = p_eng_r1["round"]["id"].as_str().unwrap().to_owned();
    let p_eng_r1_i64: i64 = p_eng_r1_id.parse().unwrap();
    assert_eq!(
        find_recipient(&p_eng_r1, |r| r["memberId"] == "bob")["sourceKind"],
        "group"
    );
    assert_eq!(
        find_recipient(&p_eng_r1, |r| r["memberId"] == "dave")["sourceKind"],
        "direct"
    );

    let (p_sales_id, _) = f
        .publish_v1("r56-p-sales", "Sales Policy", "Sales policy text.")
        .await;
    let (status, p_sales_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_sales_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-sales-r1",
            "trigger": "initial",
            "groupIds": [sales_id],
            "memberIds": ["alice"],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_sales_r1}");

    let (p_legacy_id, _) = f
        .publish_v1("r56-p-legacy", "Legacy Team Policy", "Legacy team text.")
        .await;
    let (status, p_legacy_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_legacy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-legacy-r1",
            "trigger": "initial",
            "groupIds": [legacy_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_legacy_r1}");
    let p_legacy_r1_id = p_legacy_r1["round"]["id"].as_str().unwrap().to_owned();
    let p_legacy_r1_i64: i64 = p_legacy_r1_id.parse().unwrap();

    let (p_adhoc_id, _) = f
        .publish_v1("r56-p-adhoc", "Ad Hoc Group Policy", "Ad hoc group text.")
        .await;
    let p_adhoc_i64: i64 = p_adhoc_id.parse().unwrap();
    let (status, p_adhoc_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_adhoc_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-adhoc-r1",
            "trigger": "initial",
            "groupIds": [adhoc_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_adhoc_r1}");
    let p_adhoc_r1_id = p_adhoc_r1["round"]["id"].as_str().unwrap().to_owned();
    let adhoc_rules_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_audience_rules
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_adhoc_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(adhoc_rules_count, 0);

    // 1. Deactivate bob, cara, dave, erin -> all 4 closed as leavers, grants revoked.
    for member_id in ["bob", "cara", "dave", "erin"] {
        f.deactivate_member_via_api(member_id, &format!("r56-deact-{member_id}"))
            .await;
    }

    // 2. Admin removes bob from Engineering.
    let (status, removed) = call_method(
        &f.app,
        Method::DELETE,
        &format!("{AUDIENCE}/groups/{eng_id}/members/{bob_person_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");

    // 3. Archive LegacyTeam.
    sqlx::query(
        "UPDATE policy_audience_groups
         SET archived_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // 4-5. Re-add bob, cara, dave, erin via Identity API (erin stays in unarchived AdHocTeam).
    let bob_cookie = f
        .readd_participant_via_api(
            "bob",
            "Bob RemovedGroup",
            "bob@northwind.example",
            "r56-readd-bob",
        )
        .await;
    let cara_cookie = f
        .readd_participant_via_api(
            "cara",
            "Cara ArchivedGroup",
            "cara@northwind.example",
            "r56-readd-cara",
        )
        .await;
    let _dave_cookie = f
        .readd_participant_via_api(
            "dave",
            "Dave Direct",
            "dave@northwind.example",
            "r56-readd-dave",
        )
        .await;
    let _erin_cookie = f
        .readd_participant_via_api(
            "erin",
            "Erin AdHocGroup",
            "erin@northwind.example",
            "r56-readd-erin",
        )
        .await;

    // 6. Add bob to Sales -> propagates into P_sales Round 1 only.
    let (status, added_sales) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{sales_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-add-bob-sales",
            "memberIds": ["bob"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added_sales}");
    assert_eq!(added_sales["propagatedRoundsCount"], 1, "{added_sales}");

    // 7. Run sync_people.
    let (status, synced) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-sync",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");

    // P_eng Round 1: removed group member bob stays not_required; direct dave is re-enrolled.
    let (status, p_eng_after) = call(
        &f.app,
        &format!("{POLICIES}/{p_eng_id}/distribution/rounds/{p_eng_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_eng_after}");
    assert_eq!(
        find_recipient(&p_eng_after, |r| r["memberId"] == "bob")["state"],
        "not_required",
        "{p_eng_after}"
    );
    assert_eq!(
        find_recipient(&p_eng_after, |r| r["memberId"] == "dave")["state"],
        "pending",
        "{p_eng_after}"
    );

    let (status, bob_mine) = call(&f.app, MINE, Some(&bob_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{bob_mine}");
    let bob_assignments = bob_mine["assignments"].as_array().unwrap();
    assert!(
        bob_assignments
            .iter()
            .any(|a| a["policyId"] == p_sales_id && a["roundNumber"] == 1),
        "{bob_mine}"
    );
    assert!(
        !bob_assignments.iter().any(|a| a["policyId"] == p_eng_id),
        "{bob_mine}"
    );
    let bob_eng_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_acknowledgement_grants
         WHERE workspace_id = $1 AND recipient_member_id = 'bob' AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_eng_r1_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(bob_eng_grants, 0);

    // P_legacy Round 1: archived source group member cara stays not_required with zero grants.
    let (status, p_legacy_after) = call(
        &f.app,
        &format!("{POLICIES}/{p_legacy_id}/distribution/rounds/{p_legacy_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_legacy_after}");
    assert_eq!(
        find_recipient(&p_legacy_after, |r| r["memberId"] == "cara")["state"],
        "not_required",
        "{p_legacy_after}"
    );
    let (status, cara_mine) = call(&f.app, MINE, Some(&cara_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{cara_mine}");
    assert!(
        !cara_mine["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["policyId"] == p_legacy_id),
        "{cara_mine}"
    );
    let cara_legacy_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_acknowledgement_grants
         WHERE workspace_id = $1 AND recipient_member_id = 'cara' AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_legacy_r1_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(cara_legacy_grants, 0);

    // P_adhoc Round 1: active member erin of unarchived AdHocTeam IS re-enrolled.
    let (status, p_adhoc_after) = call(
        &f.app,
        &format!("{POLICIES}/{p_adhoc_id}/distribution/rounds/{p_adhoc_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_adhoc_after}");
    assert_eq!(
        find_recipient(&p_adhoc_after, |r| r["memberId"] == "erin")["state"],
        "pending",
        "{p_adhoc_after}"
    );

    // Re-adding bob to Engineering reopens P_eng Round 1 via propagate_group_joiner_in_tx.
    let (status, readded_eng) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{eng_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-readd-bob-eng",
            "memberIds": ["bob"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{readded_eng}");
    assert_eq!(readded_eng["propagatedRoundsCount"], 1, "{readded_eng}");

    let (status, p_eng_reopened) = call(
        &f.app,
        &format!("{POLICIES}/{p_eng_id}/distribution/rounds/{p_eng_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_eng_reopened}");
    assert_eq!(
        find_recipient(&p_eng_reopened, |r| r["memberId"] == "bob")["state"],
        "pending",
        "{p_eng_reopened}"
    );

    let (status, bob_mine_after) = call(&f.app, MINE, Some(&bob_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{bob_mine_after}");
    assert!(
        bob_mine_after["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["policyId"] == p_eng_id && a["roundNumber"] == 1),
        "{bob_mine_after}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_composes_multiple_active_hr_rosters_skips_conflicts_and_fails_closed_when_incomplete()
 {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let left_day = today - Days::new(2);

    // Pre-sync workspace members so subsequent sync counts reflect only HR roster effects.
    let (status, initial_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-initial",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_sync}");
    assert!(initial_sync["hrProvider"].is_null(), "{initial_sync}");
    assert_eq!(initial_sync["hrConflictCount"], 0, "{initial_sync}");
    assert_eq!(initial_sync["hrConflicts"], json!([]), "{initial_sync}");

    // Seed two active complete HR rosters for the same workspace:
    // - rip-1 & bhr-1: disjoint active people (both synced with non-double-prefixed external_ref)
    // - shared@northwind.example: active in BambooHR, leaver in Rippling -> active overrides leaver
    // - conflict@northwind.example: active in Rippling, not_started in BambooHR -> omitted (never guessed)
    let rippling_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-1",
                "status": "active",
                "sourceStatus": "ACTIVE",
                "startDate": (today - Days::new(30)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "rip-only@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "Engineer",
            },
            {
                "id": "rip-shared",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(120)).format("%Y-%m-%d").to_string(),
                "endDate": left_day.format("%Y-%m-%d").to_string(),
                "workEmail": "shared@northwind.example",
                "managerId": null,
                "department": "Contractors",
                "title": "Contractor",
            },
            {
                "id": "rip-conflict",
                "status": "active",
                "sourceStatus": "ACTIVE",
                "startDate": (today - Days::new(10)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "conflict@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            }
        ],
    });
    let bamboohr_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "bhr-1",
                "status": "active",
                "sourceStatus": "Active",
                "startDate": (today - Days::new(20)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "bhr-only@northwind.example",
                "managerId": null,
                "department": "Security",
                "title": "Analyst",
            },
            {
                "id": "bhr-shared",
                "status": "active",
                "sourceStatus": "Active",
                "startDate": (today - Days::new(5)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "shared@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "FTE Engineer",
            },
            {
                "id": "bhr-conflict",
                "status": "not_started",
                "sourceStatus": "Onboarding",
                "startDate": (today + Days::new(14)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "conflict@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            },
            {
                "id": "bhr-2",
                "status": "leaver",
                "sourceStatus": "Inactive",
                "startDate": (today - Days::new(90)).format("%Y-%m-%d").to_string(),
                "endDate": left_day.format("%Y-%m-%d").to_string(),
                "workEmail": "bhr-left@northwind.example",
                "managerId": null,
                "department": "Security",
                "title": "Former Analyst",
            }
        ],
    });
    for (provider, roster) in [("rippling", rippling_roster), ("bamboohr", bamboohr_roster)] {
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, $2, statement_timestamp(), true, $3)",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    // With two complete active HR sources, sync composes both, applies active-overrides-leaver,
    // and never guesses on conflicting people.
    let (status, composed_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-composed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{composed_sync}");
    assert_eq!(
        composed_sync["hrProvider"], "bamboohr,rippling",
        "{composed_sync}"
    );
    assert_eq!(composed_sync["addedCount"], 3, "{composed_sync}");
    assert_eq!(composed_sync["leaversClosedCount"], 0, "{composed_sync}");
    assert_eq!(composed_sync["hrConflictCount"], 1, "{composed_sync}");
    let conflicts = composed_sync["hrConflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1, "{composed_sync}");
    assert_eq!(conflicts[0]["workEmail"], "conflict@northwind.example");
    assert_eq!(conflicts[0]["kind"], "conflicting_status");
    assert!(
        conflicts[0]["detail"]
            .as_str()
            .unwrap()
            .contains("conflict@northwind.example"),
        "{composed_sync}"
    );
    let synced_refs: Vec<String> = sqlx::query_scalar(
        "SELECT external_ref FROM policy_directory_people
         WHERE workspace_id = $1 AND external_ref IS NOT NULL
         ORDER BY external_ref",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        synced_refs,
        vec![
            "bamboohr:bhr-1".to_owned(),
            "bamboohr:bhr-shared".to_owned(),
            "rippling:rip-1".to_owned(),
        ]
    );

    // If one active HR source becomes incomplete, sync fails closed on HR (`hrProvider: null`).
    sqlx::query(
        "UPDATE hr_rosters
         SET complete = false,
             roster = jsonb_set(roster, '{complete}', 'false'::jsonb)
         WHERE workspace_id = $1 AND provider = 'rippling'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, incomplete_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-incomplete",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{incomplete_sync}");
    assert!(incomplete_sync["hrProvider"].is_null(), "{incomplete_sync}");
    assert_eq!(incomplete_sync["addedCount"], 0, "{incomplete_sync}");
    assert_eq!(incomplete_sync["hrConflictCount"], 0, "{incomplete_sync}");
    assert_eq!(
        incomplete_sync["hrConflicts"],
        json!([]),
        "{incomplete_sync}"
    );

    // Disconnect Rippling -> BambooHR becomes the single active HR source and syncs cleanly.
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
         VALUES ($1, 'rippling', ARRAY['company'], 'operator', statement_timestamp(), 'operator')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, resolved_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-resolved",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved_sync}");
    assert_eq!(resolved_sync["hrProvider"], "bamboohr", "{resolved_sync}");
    assert_eq!(resolved_sync["addedCount"], 0, "{resolved_sync}");
    assert_eq!(resolved_sync["updatedCount"], 2, "{resolved_sync}");
    assert_eq!(resolved_sync["hrConflictCount"], 0, "{resolved_sync}");
    assert_eq!(resolved_sync["hrConflicts"], json!([]), "{resolved_sync}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_reports_conflicts_on_all_conflicting_composed_hr_roster() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;

    let (status, initial_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "all-conflict-initial",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_sync}");

    let rippling_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-only-conflict",
                "status": "active",
                "sourceStatus": "ACTIVE",
                "startDate": (today - Days::new(10)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "carol@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            }
        ],
    });
    let bamboohr_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "bhr-only-conflict",
                "status": "not_started",
                "sourceStatus": "Onboarding",
                "startDate": (today + Days::new(14)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "carol@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            }
        ],
    });
    for (provider, roster) in [("rippling", rippling_roster), ("bamboohr", bamboohr_roster)] {
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, $2, statement_timestamp(), true, $3)",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "all-conflict-sync",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync}");
    assert_eq!(sync["hrProvider"], "bamboohr,rippling", "{sync}");
    assert_eq!(sync["addedCount"], 0, "{sync}");
    assert_eq!(sync["updatedCount"], 0, "{sync}");
    assert_eq!(sync["hrConflictCount"], 1, "{sync}");
    let conflicts = sync["hrConflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1, "{sync}");
    assert_eq!(conflicts[0]["workEmail"], "carol@northwind.example");
    assert_eq!(conflicts[0]["kind"], "conflicting_status");
    let detail = conflicts[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("BambooHR") && detail.contains("Rippling"),
        "{sync}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_matches_all_contributing_external_refs_when_fresher_hr_source_alternates() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let started_day = today - Days::new(30);
    let left_day = today - Days::new(2);
    let now = Utc::now();

    let (status, initial_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-initial",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_sync}");

    // Step 1: BambooHR is fresher than Rippling; both report `shared@northwind.example` as Active.
    let t_bhr_1 = now - chrono::Duration::minutes(5);
    let t_rip_1 = now - chrono::Duration::minutes(10);
    let active_person = |id: &str| {
        json!({
            "id": id,
            "status": "active",
            "sourceStatus": "ACTIVE",
            "startDate": started_day.format("%Y-%m-%d").to_string(),
            "endDate": null,
            "workEmail": "shared@northwind.example",
            "managerId": null,
            "department": "Security",
            "title": "Engineer",
        })
    };
    for (provider, as_of, id) in [
        ("bamboohr", t_bhr_1, "bhr-shared"),
        ("rippling", t_rip_1, "rip-shared"),
    ] {
        let roster = json!({
            "asOf": as_of.to_rfc3339(),
            "complete": true,
            "people": [active_person(id)],
        });
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, $2, $3, true, $4)",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(as_of)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, sync_1) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-sync-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_1}");
    assert_eq!(sync_1["hrProvider"], "bamboohr,rippling", "{sync_1}");
    assert_eq!(sync_1["addedCount"], 1, "{sync_1}");
    assert_eq!(sync_1["hrConflictCount"], 0, "{sync_1}");

    // Add a historical inactive row sharing the same email so email fallback returns 2 rows and
    // cannot disambiguate — only matching all contributing `external_ref`s can find the active row.
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, display_name, email, active, joined_on, left_on, left_at)
         VALUES ($1, 'Prior Shared Account', 'shared@northwind.example', false, $2, $3, statement_timestamp())",
    )
    .bind(&f.workspace)
    .bind(today - Days::new(180))
    .bind(today - Days::new(60))
    .execute(&f.pool)
    .await
    .unwrap();

    // Step 2: Rippling becomes fresher than BambooHR, changing primary `external_ref` from
    // `bamboohr:bhr-shared` to `rippling:rip-shared`. Sync must update the existing active row via
    // its secondary `bamboohr:bhr-shared` ref rather than inserting a duplicate active row.
    let t_rip_2 = now - chrono::Duration::minutes(1);
    let rip_roster_2 = json!({
        "asOf": t_rip_2.to_rfc3339(),
        "complete": true,
        "people": [active_person("rip-shared")],
    });
    sqlx::query(
        "UPDATE hr_rosters
         SET as_of = $3, roster = $4
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(&f.workspace)
    .bind("rippling")
    .bind(t_rip_2)
    .bind(rip_roster_2)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_2) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-sync-2",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_2}");
    assert_eq!(sync_2["addedCount"], 0, "{sync_2}");
    assert_eq!(sync_2["updatedCount"], 1, "{sync_2}");
    assert_eq!(sync_2["leaversClosedCount"], 0, "{sync_2}");

    let active_refs: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT external_ref FROM policy_directory_people
         WHERE workspace_id = $1 AND lower(email) = 'shared@northwind.example' AND active = true
         ORDER BY id",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        active_refs,
        vec![Some("bamboohr:bhr-shared".to_owned())],
        "alternating fresher HR source must not duplicate active directory row"
    );

    // Step 3: Both sources mark `shared@northwind.example` as Leaver with Rippling still fresher.
    // Sync must find the existing active `bamboohr:bhr-shared` row via `ANY($2)` and close it.
    let leaver_person = |id: &str| {
        json!({
            "id": id,
            "status": "leaver",
            "sourceStatus": "TERMINATED",
            "startDate": started_day.format("%Y-%m-%d").to_string(),
            "endDate": left_day.format("%Y-%m-%d").to_string(),
            "workEmail": "shared@northwind.example",
            "managerId": null,
            "department": "Security",
            "title": "Engineer",
        })
    };
    for (provider, as_of, id) in [
        (
            "bamboohr",
            now - chrono::Duration::seconds(30),
            "bhr-shared",
        ),
        ("rippling", now, "rip-shared"),
    ] {
        let roster = json!({
            "asOf": as_of.to_rfc3339(),
            "complete": true,
            "people": [leaver_person(id)],
        });
        sqlx::query(
            "UPDATE hr_rosters
             SET as_of = $3, roster = $4
             WHERE workspace_id = $1 AND provider = $2",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(as_of)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, sync_3) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-sync-3",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_3}");
    assert_eq!(sync_3["addedCount"], 0, "{sync_3}");
    assert_eq!(sync_3["leaversClosedCount"], 1, "{sync_3}");

    let remaining_active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM policy_directory_people
         WHERE workspace_id = $1 AND lower(email) = 'shared@northwind.example' AND active = true",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        remaining_active, 0,
        "leaver must be closed when fresher HR source differs from stored external_ref"
    );
}
