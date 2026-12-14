use std::{sync::Arc, time::Duration};

use axum::{Extension, http::Method};
use chrono::{Days, TimeZone};
use open_compliance_views::notifications::config::{
    Config as NotificationConfig, Smtp, SmtpSecurity,
};

use super::*;

mod acknowledgements;
mod audience;
mod reminders;
mod rosters;
mod timeline;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

const POLICIES: &str = "/api/program/policies";

const AUDIENCE: &str = "/api/program/policy-audience";

const MINE: &str = "/api/policy-acknowledgements";

const MY_WORK: &str = "/api/my-work";

/// The fixture operator's own open My work items of one kind, from every group: the operator owns
/// the policies the fixture publishes.
async fn owner_work(f: &Fixture, kind: &str) -> Vec<Value> {
    open_work(f, &f.operator, &format!("kind={kind}")).await
}

/// A member's open My work items for a query, from every group.
async fn open_work(f: &Fixture, cookie: &str, query: &str) -> Vec<Value> {
    let (status, work) = call(&f.app, &format!("{MY_WORK}?{query}"), Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
    .collect()
}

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
