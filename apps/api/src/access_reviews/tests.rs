use open_compliance_audit::system_accounts;
use open_compliance_connectors::{
    ReviewIdentity,
    connector_contract::Provider,
    connector_inventory::accounts::{Inventory, Read, Target},
};
use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::tests::{ORIGIN, call, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const REVIEWS: &str = "/api/access-reviews";
const PEOPLE: &str = "/api/program/people";

#[derive(Clone)]
struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    /// Priya: administrator and compliance manager, who starts and signs off reviews.
    priya: String,
    /// Dana: a contributor with no program management, the reviewer.
    dana: String,
    /// Omar: a contributor who is not the reviewer of anything.
    omar: String,
}

fn router(pool: &PgPool) -> Router {
    router_storing(pool, None)
}

fn router_storing(
    pool: &PgPool,
    evidence_store: Option<crate::evidence_store::EvidenceStore>,
) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn member(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    id: &str,
    name: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, id, Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, member_id)
         DO UPDATE SET display_name = EXCLUDED.display_name, contact_email = EXCLUDED.contact_email",
    )
    .bind(workspace)
    .bind(id)
    .bind(name)
    .bind(format!("{id}@example.com"))
    .execute(pool)
    .await
    .unwrap();
    cookie
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let priya = member(
        &pool,
        &app,
        &workspace,
        "priya",
        "Priya Shah",
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    let dana = member(
        &pool,
        &app,
        &workspace,
        "dana",
        "Dana Okafor",
        &[Preset::Contributor],
    )
    .await;
    let omar = member(
        &pool,
        &app,
        &workspace,
        "omar",
        "Omar Haddad",
        &[Preset::Contributor],
    )
    .await;
    Fixture {
        pool,
        app,
        workspace,
        priya,
        dana,
        omar,
    }
}

impl Fixture {
    async fn start(&self, request: &str, body: Value) -> (StatusCode, Value) {
        let mut payload = json!({
            "workspaceId": self.workspace,
            "memberId": "priya",
            "requestId": request,
            "systemName": "Production AWS",
            "reviewerMemberId": "dana",
            "dueOn": "2027-01-15",
        });
        payload
            .as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        call(&self.app, REVIEWS, Some(&self.priya), Some(payload)).await
    }

    /// The access review rows of the member's My work, as (action, detail).
    async fn work(&self, cookie: &str) -> Vec<(String, String)> {
        let (status, body) = call(
            &self.app,
            "/api/my-work?kind=access_review",
            Some(cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["groups"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|group| group["items"].as_array().unwrap().clone())
            .map(|item| {
                let text = |field: &str| item[field].as_str().unwrap().to_owned();
                (text("primaryAction"), text("detail"))
            })
            .collect()
    }

    /// The members named by the workspace's notices of one kind.
    async fn told(&self, kind: &str) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT recipient_scope FROM notification_events
             WHERE workspace_id = $1 AND event_kind = $2 ORDER BY id",
        )
        .bind(&self.workspace)
        .bind(kind)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn start_members(&self, request: &str) -> Value {
        let (status, body) = self
            .start(request, json!({ "source": "workspace_members" }))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    async fn decide(
        &self,
        cookie: &str,
        member: &str,
        review: &str,
        account: &str,
        decision: &str,
        reason: Option<&str>,
    ) -> (StatusCode, Value) {
        // Like the app, says which mark the decider read on the account.
        let path = format!("{REVIEWS}/{review}");
        let (_, read) = call(&self.app, &path, Some(cookie), None).await;
        let shown = read["accounts"].as_array().and_then(|accounts| {
            let found = accounts.iter().find(|found| found["id"] == account)?;
            Some(found["departure"].clone())
        });
        let mut payload = json!({
            "workspaceId": self.workspace,
            "memberId": member,
            "accountId": account,
            "decision": decision,
            "expectedDeparture": shown,
        });
        if let Some(reason) = reason {
            payload["reason"] = json!(reason);
        }
        call(
            &self.app,
            &format!("{REVIEWS}/{review}/decisions"),
            Some(cookie),
            Some(payload),
        )
        .await
    }

    async fn keep(
        &self,
        cookie: &str,
        member: &str,
        review: &str,
        accounts: &[&str],
    ) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{REVIEWS}/{review}/decisions/keep"),
            Some(cookie),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": member,
                "accountIds": accounts,
            })),
        )
        .await
    }

    /// One decision and one reason for several accounts; a `reason` of `None` leaves the field out.
    async fn decide_several(
        &self,
        cookie: &str,
        member: &str,
        review: &str,
        accounts: &[&str],
        decision: &str,
        reason: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut payload = json!({
            "workspaceId": self.workspace,
            "memberId": member,
            "accountIds": accounts,
            "decision": decision,
        });
        if let Some(reason) = reason {
            payload["reason"] = json!(reason);
        }
        call(
            &self.app,
            &format!("{REVIEWS}/{review}/decisions/several"),
            Some(cookie),
            Some(payload),
        )
        .await
    }

    async fn record_removal(
        &self,
        cookie: &str,
        member: &str,
        review: &str,
        account: &str,
        removed_on: &str,
    ) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{REVIEWS}/{review}/removals"),
            Some(cookie),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": member,
                "accountId": account,
                "removedOn": removed_on,
                "reference": "CHG-4410",
            })),
        )
        .await
    }

    /// The newest decision a signer reads; a review with none yet answers a time no decision has.
    async fn latest_decision_at(&self, cookie: &str, review: &str) -> Value {
        let (_, detail) = call(
            &self.app,
            &format!("{REVIEWS}/{review}"),
            Some(cookie),
            None,
        )
        .await;
        match &detail["latestDecisionAt"] {
            Value::Null => json!("2026-01-01T00:00:00Z"),
            latest => latest.clone(),
        }
    }

    async fn sign_off(&self, cookie: &str, member: &str, review: &str) -> (StatusCode, Value) {
        let latest = self.latest_decision_at(cookie, review).await;
        call(
            &self.app,
            &format!("{REVIEWS}/{review}/sign-off"),
            Some(cookie),
            Some(json!({ "workspaceId": self.workspace, "memberId": member, "expectedLatestDecisionAt": latest })),
        )
        .await
    }

    async fn add_person(&self, name: &str, email: &str) {
        sqlx::query(
            "INSERT INTO policy_directory_people (workspace_id, display_name, email) VALUES ($1, $2, $3)",
        )
        .bind(&self.workspace)
        .bind(name)
        .bind(email)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn person_record(&self, name: &str) -> Value {
        let id: i64 = sqlx::query_scalar(
            "SELECT id FROM policy_directory_people WHERE workspace_id = $1 AND display_name = $2",
        )
        .bind(&self.workspace)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        let path = format!("{PEOPLE}/{id}");
        let (status, body) = call(&self.app, &path, Some(&self.priya), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// The states of the accounts on a person's own record, sorted, and whether they share an email.
    async fn accounts_of(&self, name: &str) -> (Value, Value) {
        let body = self.person_record(name).await;
        let accounts = body["accounts"].as_array().unwrap();
        let mut states: Vec<_> = accounts
            .iter()
            .map(|account| account["state"].as_str().unwrap())
            .collect();
        states.sort_unstable();
        (json!(states), body["sharedEmail"].clone())
    }

    async fn today(&self) -> String {
        sqlx::query_scalar::<_, String>(
            "SELECT to_char((statement_timestamp() AT TIME ZONE 'UTC')::date, 'YYYY-MM-DD')",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

fn account_id(detail: &Value, account: &str) -> String {
    detail["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["account"] == account)
        .unwrap_or_else(|| panic!("no account {account} in {detail}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The SQLSTATE a direct write was refused with, or "ok" when the database took it.
fn sqlstate<T>(result: Result<T, sqlx::Error>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => error
            .as_database_error()
            .and_then(|error| error.code())
            .map_or_else(|| error.to_string(), |code| code.into_owned()),
    }
}

fn accounts(detail: &Value) -> Vec<String> {
    detail["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["account"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_review_freezes_the_members_it_started_with() {
    let fixture = fixture().await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Decisions', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&fixture.workspace)
    .bind(json!([{"capability":"approval","reach":"workspace"}]))
    .execute(&fixture.pool)
    .await
    .unwrap();
    let detail = fixture.start_members("freeze").await;
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    assert_eq!(accounts(&detail), ["dana", "omar", "priya"]);
    assert_eq!(detail["review"]["status"], "in_review");
    assert_eq!(detail["review"]["accountCount"], 3);
    let priya = detail["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["account"] == "priya")
        .unwrap()
        .clone();
    assert_eq!(priya["displayName"], "Priya Shah");
    assert_eq!(
        priya["role"],
        "Administrator, Compliance manager, custom: Decisions"
    );
    sqlx::query(
        "UPDATE workspace_members SET custom_role_id=NULL WHERE workspace_id=$1 AND member_id='priya'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(priya["state"], "to_decide");

    // A member who joins afterwards is not in the review.
    member(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "lee",
        "Lee Park",
        &[Preset::Contributor],
    )
    .await;
    let (status, reread) = call(
        &fixture.app,
        &format!("{REVIEWS}/{review}"),
        Some(&fixture.priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reread}");
    assert_eq!(accounts(&reread), ["dana", "omar", "priya"]);
    assert_eq!(reread["accounts"][2]["role"], priya["role"]);

    // The same request again answers with the same review; another review under it is refused.
    let (status, again) = fixture
        .start("freeze", json!({ "source": "workspace_members" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["review"]["id"], review.as_str());
    let (status, body) = fixture
        .start(
            "freeze",
            json!({ "source": "workspace_members", "systemName": "Another system" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "request_id_reused");

    a_members_review_lists_working_service_accounts_and_their_owners_never_decide_them(&fixture)
        .await;
}

/// Creates a service account as Priya, who administers the workspace, and returns its ID.
async fn service_account(fixture: &Fixture, request: &str, name: &str) -> String {
    let expires_on = sqlx::query_scalar::<_, String>(
        "SELECT to_char((statement_timestamp() AT TIME ZONE 'UTC')::date + 30, 'YYYY-MM-DD')",
    )
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let (status, body) = call(
        &fixture.app,
        "/api/api-tokens",
        Some(&fixture.priya),
        Some(json!({
            "serviceAccount": true,
            "requestId": request,
            "name": name,
            "scopes": ["read_status"],
            "expiresOn": expires_on,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["token"]["serviceAccountId"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The rest of `a_review_freezes_the_members_it_started_with`, on its fixture: a members review
/// freezes the working service accounts too, and neither the creator nor the responsible member
/// decides on one.
async fn a_members_review_lists_working_service_accounts_and_their_owners_never_decide_them(
    fixture: &Fixture,
) {
    let nightly = service_account(fixture, "nightly", "Nightly export").await;
    let retired = service_account(fixture, "retired", "Old sync").await;
    let (status, body) = call(
        &fixture.app,
        &format!("/api/service-accounts/{retired}/revoke"),
        Some(&fixture.priya),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Priya created the export and handed it to Omar, who has since left the workspace.
    let (status, body) = call(
        &fixture.app,
        &format!("/api/service-accounts/{nightly}/responsible"),
        Some(&fixture.priya),
        Some(json!({ "memberId": "omar" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'omar'")
        .bind(&fixture.workspace)
        .execute(&fixture.pool)
        .await
        .unwrap();

    let detail = fixture.start_members("service").await;
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    let service = format!("service:{nightly}");
    // A revoked account is not reviewed.
    assert_eq!(
        accounts(&detail),
        ["dana", "lee", "priya", service.as_str()]
    );
    let row = detail["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["account"] == service.as_str())
        .unwrap()
        .clone();
    assert_eq!(row["displayName"], "Nightly export");
    assert_eq!(row["isMember"], false);
    assert_eq!(row["own"], true, "Priya created it");
    let frozen = &row["serviceAccount"];
    assert_eq!(frozen["id"], nightly.as_str());
    assert_eq!(frozen["createdBy"]["id"], "priya");
    assert_eq!(frozen["responsible"]["id"], "omar");
    assert_eq!(frozen["responsibleActive"], false);
    assert_eq!(frozen["scopes"], json!(["read_status"]));
    assert_eq!(frozen["grants"], json!([]));
    assert!(frozen["createdAt"].is_string());
    assert!(frozen["lastRotatedAt"].is_null());
    assert!(row["lastActivity"].is_null());
    assert!(
        detail["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["account"] != service.as_str())
            .all(|row| row["serviceAccount"].is_null())
    );

    // Its creator does not decide on it; the reviewer does, and records its removal.
    let id = account_id(&detail, &service);
    let (status, body) = fixture
        .decide(&fixture.priya, "priya", &review, &id, "keep", None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_own_account");
    let (status, body) = fixture
        .decide(
            &fixture.dana,
            "dana",
            &review,
            &id,
            "revoke",
            Some("Nobody answers for it"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let today = fixture.today().await;
    let (status, body) = fixture
        .record_removal(&fixture.dana, "dana", &review, &id, &today)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // What the review froze stays as it was.
    let refused = sqlx::query(
        "UPDATE access_review_accounts SET service_responsible_active = true
         WHERE workspace_id = $1 AND review_id = $2::bigint AND account = $3",
    )
    .bind(&fixture.workspace)
    .bind(&review)
    .bind(&service)
    .execute(&fixture.pool)
    .await;
    assert_eq!(sqlstate(refused), "55000");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn nobody_decides_on_their_own_account() {
    let fixture = fixture().await;
    let detail = fixture.start_members("own").await;
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    let dana = account_id(&detail, "dana");
    let (status, body) = fixture
        .decide(&fixture.dana, "dana", &review, &dana, "keep", None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_own_account");

    // Keeping several at once keeps none when one is their own or already decided.
    let priya = account_id(&detail, "priya");
    let omar = account_id(&detail, "omar");
    let (status, body) = fixture
        .keep(&fixture.dana, "dana", &review, &[&priya, &dana])
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_own_account");
    let (status, body) = fixture
        .keep(&fixture.dana, "dana", &review, &[&priya])
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["review"]["decidedCount"], 1);
    let (status, body) = fixture
        .keep(&fixture.dana, "dana", &review, &[&omar, &priya])
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "access_review_account_decided");
    let (status, body) = fixture
        .keep(&fixture.dana, "dana", &review, &[&omar, &omar])
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Nor does one decision for several, which also needs the reason a single change or removal needs.
    let reason = Some("Left the project");
    for (accounts, decision, reason, expected) in [
        (vec![&omar, &dana], "revoke", reason, StatusCode::FORBIDDEN),
        (vec![&omar, &priya], "revoke", reason, StatusCode::CONFLICT),
        (vec![&omar], "revoke", None, StatusCode::BAD_REQUEST),
        (vec![&omar], "change", Some(" "), StatusCode::BAD_REQUEST),
    ] {
        let accounts: Vec<&str> = accounts.into_iter().map(String::as_str).collect();
        let (status, body) = fixture
            .decide_several(&fixture.dana, "dana", &review, &accounts, decision, reason)
            .await;
        assert_eq!(status, expected, "{body}");
    }
    let (_, body) = call(
        &fixture.app,
        &format!("{REVIEWS}/{review}"),
        Some(&fixture.dana),
        None,
    )
    .await;
    assert_eq!(body["review"]["decidedCount"], 1);

    // Nor records the removal of their own account, through the API or in the database.
    let (status, body) = fixture
        .decide(
            &fixture.priya,
            "priya",
            &review,
            &dana,
            "revoke",
            Some("Left the project"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let today = fixture.today().await;
    let (status, body) = fixture
        .record_removal(&fixture.dana, "dana", &review, &dana, &today)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_own_account");
    let refused = sqlx::query(
        "UPDATE access_review_accounts
         SET removed_on = (statement_timestamp() AT TIME ZONE 'UTC')::date,
             removal_reference = 'CHG-1', removal_recorded_by_member_id = 'dana',
             removal_recorded_at = statement_timestamp()
         WHERE workspace_id = $1 AND review_id = $2 AND id = $3",
    )
    .bind(&fixture.workspace)
    .bind(review.parse::<i64>().unwrap())
    .bind(dana.parse::<i64>().unwrap())
    .execute(&fixture.pool)
    .await;
    assert_eq!(sqlstate(refused), "23514");
    let (status, body) = fixture
        .record_removal(&fixture.priya, "priya", &review, &dana, &today)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A pasted account whose identifier is a member's contact email is that member's own.
    let (status, pasted) = fixture
        .start(
            "own-pasted",
            json!({
                "source": "pasted_list",
                "sourceNote": "IAM users export, 3 Jan 2027",
                "accounts": [
                    { "account": "DANA@example.com", "displayName": "Dana", "role": "Admin" },
                    { "account": "sam@example.com" },
                    { "account": "build-bot" }
                ]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{pasted}");
    let pasted_review = pasted["review"]["id"].as_str().unwrap().to_owned();
    let dana_pasted = account_id(&pasted, "DANA@example.com");
    let (status, body) = fixture
        .decide(
            &fixture.dana,
            "dana",
            &pasted_review,
            &dana_pasted,
            "keep",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_own_account");
    // The program manager decides it instead.
    let (status, body) = fixture
        .decide(
            &fixture.priya,
            "priya",
            &pasted_review,
            &dana_pasted,
            "keep",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A person's own record names their accounts alone, and none by an email two people share.
    let (status, _) = call(&fixture.app, PEOPLE, Some(&fixture.priya), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fixture.accounts_of("Dana Okafor").await,
        (json!(["kept", "removed"]), json!(false))
    );
    assert_eq!(
        fixture.accounts_of("Omar Haddad").await,
        (json!(["to_decide"]), json!(false))
    );
    fixture.add_person("Sam Lee", "sam@example.com").await;
    assert_eq!(
        fixture.accounts_of("Sam Lee").await,
        (json!(["to_decide"]), json!(false))
    );
    fixture.add_person("Sam Hill", "SAM@example.com").await;
    assert_eq!(
        fixture.accounts_of("Sam Lee").await,
        (json!([]), json!(true))
    );

    // Every account named gets the decision, its reason and who decided as its own record, and no other account does.
    let others = [
        account_id(&pasted, "sam@example.com"),
        account_id(&pasted, "build-bot"),
    ];
    let named: Vec<&str> = others.iter().map(String::as_str).collect();
    let (status, body) = fixture
        .decide_several(
            &fixture.dana,
            "dana",
            &pasted_review,
            &named,
            "revoke",
            reason,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for row in body["accounts"].as_array().unwrap() {
        if row["id"] == dana_pasted.as_str() {
            assert_eq!(row["decision"], "keep", "{row}");
        } else {
            assert_eq!(row["decision"], "revoke", "{row}");
            assert_eq!(row["reason"], "Left the project", "{row}");
            assert_eq!(row["decidedBy"]["id"], "dana", "{row}");
        }
    }

    // A repeated account in a pasted list is refused, whatever its case.
    let (status, body) = fixture
        .start(
            "repeated",
            json!({
                "source": "pasted_list",
                "sourceNote": "Export",
                "accounts": [{ "account": "a@example.com" }, { "account": "A@example.com" }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    failed_sources_never_create_partial_reviews_and_csv_cannot_bypass_self_review().await;
}

/// Adds a review as evidence through an API that has document storage.
struct Evidence<'a> {
    fixture: &'a Fixture,
    cookie: &'a str,
    path: String,
    app: Router,
    control: i64,
    foreign: i64,
    _root: tempfile::TempDir,
}

impl<'a> Evidence<'a> {
    async fn new(fixture: &'a Fixture, review: &str, cookie: &'a str) -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = crate::evidence_store::EvidenceStore::open(root.path().to_path_buf()).unwrap();
        let foreign = access::random_token().unwrap();
        sign_in(
            &fixture.pool,
            &fixture.app,
            &foreign,
            "priya",
            Role::Operator,
        )
        .await;
        let control = async |workspace: &str| -> i64 {
            sqlx::query_scalar(
                "INSERT INTO program_controls
                    (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
                     created_by_member_id,request_id,evidence_cadence)
                 VALUES ($1,'Quarterly access review','Review access','Production','priya',
                         'applicable','2028-01-01','priya','access-review-control','event_driven')
                 RETURNING id",
            )
            .bind(workspace)
            .fetch_one(&fixture.pool)
            .await
            .unwrap()
        };
        Self {
            fixture,
            cookie,
            path: format!("{REVIEWS}/{review}/evidence"),
            app: router_storing(&fixture.pool, Some(store)),
            control: control(&fixture.workspace).await,
            foreign: control(&foreign).await,
            _root: root,
        }
    }

    async fn add(&self, control: i64) -> (StatusCode, Value) {
        let body = json!({
            "workspaceId": self.fixture.workspace,
            "memberId": "lena",
            "controlId": control.to_string(),
        });
        call(&self.app, &self.path, Some(self.cookie), Some(body)).await
    }

    async fn refuses_an_open_review(&self) {
        let (status, body) = self.add(self.control).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "access_review_not_ready");
    }

    async fn stores_the_review_once(&self, signed: &Value) -> String {
        assert_eq!(signed["evidence"], Value::Null);
        assert_eq!(
            signed["suggestedControl"]["id"],
            json!(self.control.to_string())
        );
        // Another workspace's control answers like a missing one.
        let missing = self.add(i64::MAX).await;
        assert_eq!(missing.0, StatusCode::NOT_FOUND);
        assert_eq!(self.add(self.foreign).await, missing);

        let (status, added) = self.add(self.control).await;
        assert_eq!(status, StatusCode::OK, "{added}");
        assert_eq!(
            added["evidence"]["controls"],
            json!([{ "id": self.control.to_string(), "title": "Quarterly access review" }])
        );
        assert_eq!(
            self.add(self.control).await,
            (StatusCode::OK, added.clone())
        );
        let stored: Vec<(String, i64)> = sqlx::query_as(
            "SELECT document.classification::text,
                    (SELECT count(*) FROM control_document_pins pin
                     WHERE pin.workspace_id = document.workspace_id AND pin.document_id = document.id)
             FROM evidence_documents document WHERE document.workspace_id = $1",
        )
        .bind(&self.fixture.workspace)
        .fetch_all(&self.fixture.pool)
        .await
        .unwrap();
        assert_eq!(stored, [("restricted".to_owned(), 1)]);

        // A pin to an earlier revision of the control no longer counts, and can be renewed.
        sqlx::query(
            "INSERT INTO program_control_revisions
                (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
             SELECT workspace_id, id, 2, jsonb_build_object(
                        'title', title, 'objective', objective, 'scope', scope,
                        'ownerMemberId', 'kofi', 'applicability', applicability,
                        'nextReviewOn', next_review_on, 'evidenceCadence', evidence_cadence),
                    'priya', 'new-owner'
             FROM program_controls WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&self.fixture.workspace)
        .bind(self.control)
        .execute(&self.fixture.pool)
        .await
        .unwrap();
        let review = self.path.trim_end_matches("/evidence");
        let (_, stale) = call(&self.app, review, Some(self.cookie), None).await;
        assert_eq!(stale["evidence"]["controls"], json!([]), "{stale}");
        let (status, renewed) = self.add(self.control).await;
        assert_eq!(status, StatusCode::OK, "{renewed}");
        assert_eq!(renewed["evidence"], added["evidence"]);
        renewed["evidence"]["documentId"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The control's owner sees that the control has the evidence, and reads none of the accounts.
    async fn hides_the_accounts_from_the_control_owner(&self, document: &str, system: &str) {
        let fixture = self.fixture;
        let kofi = member(
            &fixture.pool,
            &fixture.app,
            &fixture.workspace,
            "kofi",
            "Kofi Mensah",
            &[Preset::ControlOwner],
        )
        .await;
        let owner = Some(kofi.as_str());
        let pins = format!("/api/controls/{}/document-pins", self.control);
        let (status, body) = call(&self.app, &pins, owner, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["pins"][0]["documentId"], document);
        assert!(!body.to_string().contains(system), "{body}");
        let managed = call(&self.app, &pins, Some(self.cookie), None).await.1;
        for field in ["digest", "sizeBytes"] {
            assert_eq!(body["pins"][0].get(field), None, "{body}");
            assert!(managed["pins"][0].get(field).is_some(), "{managed}");
        }

        for (cookie, total) in [(owner, 0), (Some(self.cookie), 1)] {
            for path in ["/api/documents", "/api/documents?search=access"] {
                let (status, body) = call(&self.app, path, cookie, None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["total"], total, "{path}: {body}");
                assert_eq!(body["documents"].as_array().unwrap().len(), total);
            }
        }
        let (status, body) = call(
            &self.app,
            &format!("/api/documents/{document}"),
            Some(self.cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let redaction: i64 = sqlx::query_scalar(
            "INSERT INTO evidence_redactions
                (workspace_id, target_kind, document_id, document_version, original_digest,
                 redacted_digest, redacted_content_digest, redacted_file_name,
                 redacted_content_type, redacted_size_bytes, redacted_fields, reason,
                 created_by_member_id, request_id, request_digest)
             SELECT workspace_id, 'document_version', document_id, version,
                    'sha256:' || content_digest, 'sha256:' || repeat('a', 64), repeat('a', 64),
                    'redacted.csv', 'text/csv', 1, ARRAY['email'], 'Shared copy', 'lena',
                    'redaction', decode(repeat('ab', 32), 'hex')
             FROM evidence_document_versions WHERE workspace_id = $1 AND document_id = $2
             RETURNING id",
        )
        .bind(&fixture.workspace)
        .bind(document.parse::<i64>().unwrap())
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        for path in [
            String::new(),
            "/uses".to_owned(),
            "/prechecks".to_owned(),
            "/versions/1/download".to_owned(),
            "/versions/1/download?purpose=preview".to_owned(),
            "/versions/1/redactions".to_owned(),
            format!("/versions/1/redactions/{redaction}/download"),
        ] {
            let read = async |id: &str| {
                call(
                    &self.app,
                    &format!("/api/documents/{id}{path}"),
                    owner,
                    None,
                )
                .await
            };
            let hidden = read(document).await;
            assert_eq!(hidden.0, StatusCode::NOT_FOUND, "{path}: {}", hidden.1);
            assert_eq!(hidden, read("999999999").await, "{path}");
        }
        let pin = json!({
            "workspaceId": fixture.workspace, "memberId": "kofi", "requestId": "pin-again",
            "expectedRevision": 2, "documentId": document, "version": 1,
            "evidenceOn": fixture.today().await,
        });
        let (status, body) = call(&self.app, &pins, owner, Some(pin)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

        // Nor does the owner answer an evidence request with it.
        let requests = format!("/api/controls/{}/evidence-requests", self.control);
        let ask = json!({
            "workspaceId": fixture.workspace, "memberId": "lena", "requestId": "ask-kofi",
            "expectedRevision": 2, "assigneeMemberId": "kofi", "prompt": "Latest access review",
            "dueOn": "2028-01-01",
        });
        let (status, asked) = call(&self.app, &requests, Some(self.cookie), Some(ask)).await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        let submit = format!(
            "{requests}/{}/submit",
            asked["request"]["id"].as_str().unwrap()
        );
        let today = fixture.today().await;
        let answer = async |id: &str| {
            let body = json!({
                "workspaceId": fixture.workspace, "memberId": "kofi", "requestId": "answer",
                "submission": {
                    "kind": "document", "title": "Access review", "documentId": id,
                    "version": 1, "evidenceOn": today,
                },
            });
            call(&self.app, &submit, owner, Some(body)).await
        };
        let hidden = answer(document).await;
        assert_eq!(hidden.0, StatusCode::NOT_FOUND, "{}", hidden.1);
        assert_eq!(hidden, answer("999999999").await);

        // A manager answers with it, and with the record that made: the owner sees neither file.
        let today = fixture.today().await;
        let request = async |id: &str, submission: Value| {
            let ask = json!({
                "workspaceId": fixture.workspace, "memberId": "lena", "requestId": id,
                "expectedRevision": 2, "assigneeMemberId": "lena", "prompt": "Latest access review",
                "dueOn": "2028-01-01",
            });
            let (status, asked) = call(&self.app, &requests, Some(self.cookie), Some(ask)).await;
            assert_eq!(status, StatusCode::CREATED, "{asked}");
            let path = format!("{requests}/{}", asked["request"]["id"].as_str().unwrap());
            let answer = json!({
                "workspaceId": fixture.workspace, "memberId": "lena", "requestId": id,
                "submission": submission,
            });
            let submit = format!("{path}/submit");
            let (status, body) = call(&self.app, &submit, Some(self.cookie), Some(answer)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            path
        };
        let filed = request(
            "file",
            json!({
                "kind": "document", "title": "Access review", "documentId": document,
                "version": 1, "evidenceOn": today,
            }),
        )
        .await;
        let accept = json!({
            "workspaceId": fixture.workspace, "memberId": "priya", "requestId": "accept",
            "attempt": 1, "review": { "kind": "accepted", "reason": "Complete" },
        });
        let (status, accepted) = call(
            &self.app,
            &format!("{filed}/review"),
            Some(&fixture.priya),
            Some(accept),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{accepted}");
        let record = &accepted["request"]["review"]["manualEvidenceId"];
        let chosen = request(
            "record",
            json!({ "kind": "existing", "manualEvidenceId": record }),
        )
        .await;

        let digest: String = sqlx::query_scalar(
            "SELECT content_digest FROM evidence_document_versions
             WHERE workspace_id = $1 AND document_id = $2",
        )
        .bind(&fixture.workspace)
        .bind(document.parse::<i64>().unwrap())
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        let records = format!("/api/controls/{}/manual-evidence", self.control);
        for path in [&requests, &filed, &chosen, &records] {
            let (status, managed) = call(&self.app, path, Some(self.cookie), None).await;
            assert_eq!(status, StatusCode::OK, "{managed}");
            assert!(managed.to_string().contains(&digest), "{path}: {managed}");
            let (status, owned) = call(&self.app, path, owner, None).await;
            assert_eq!(status, StatusCode::OK, "{owned}");
            let owned = owned.to_string();
            assert!(owned.contains("Access review"), "{path}: {owned}");
            for hidden in [digest.as_str(), "sizeBytes"] {
                assert!(!owned.contains(hidden), "{path}: {owned}");
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_review_is_signed_off_only_when_complete_and_then_never_changes() {
    let fixture = fixture().await;
    let detail = fixture.start_members("sign-off").await;
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    let (omar, priya) = (account_id(&detail, "omar"), account_id(&detail, "priya"));
    let dana = account_id(&detail, "dana");
    // Lena, a second program manager who joins after the review started, decides nothing in it.
    let lena = member(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "lena",
        "Lena Brandt",
        &[Preset::ComplianceManager],
    )
    .await;

    // The review waits on its reviewer, who is told once. Dana's own account waits on the managers.
    let review_access = |detail: &str| vec![("review_access".to_owned(), detail.to_owned())];
    assert_eq!(
        fixture.work(&fixture.dana).await,
        review_access("2 accounts left")
    );
    for cookie in [&fixture.priya, &lena] {
        assert_eq!(fixture.work(cookie).await, review_access("1 account left"));
    }
    assert!(fixture.work(&fixture.omar).await.is_empty());
    let dana_alone = json!({ "kind": "members", "ids": ["dana"] });
    assert_eq!(
        fixture.told("access_review_assigned").await,
        std::slice::from_ref(&dana_alone)
    );
    sqlx::query(
        "UPDATE access_reviews SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    for _ in 0..2 {
        super::work::sweep_overdue(&fixture.pool, Some(&fixture.workspace))
            .await
            .unwrap();
    }
    assert_eq!(fixture.told("access_review_overdue").await, [dana_alone]);

    // A revoke needs a reason.
    let (status, _) = fixture
        .decide(&fixture.dana, "dana", &review, &omar, "revoke", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = fixture
        .decide(
            &fixture.dana,
            "dana",
            &review,
            &omar,
            "revoke",
            Some("Left the project"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fixture
        .decide(&fixture.dana, "dana", &review, &priya, "keep", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Undecided accounts hold the sign-off.
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &review).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "access_review_not_ready");
    let (status, body) = fixture
        .decide(&fixture.priya, "priya", &review, &dana, "keep", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["review"]["decidedCount"], 3);
    assert_eq!(body["review"]["openRemovalCount"], 1);

    // The removal is still the reviewer's.
    assert_eq!(
        fixture.work(&fixture.dana).await,
        review_access("1 account left")
    );
    assert!(fixture.work(&lena).await.is_empty());

    // An open removal holds it too, and only a revoked account has a removal.
    let (status, body) = fixture.sign_off(&lena, "lena", &review).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "access_review_not_ready");
    let today = fixture.today().await;
    let (status, body) = fixture
        .record_removal(&fixture.dana, "dana", &review, &priya, &today)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "access_review_account_not_revoked");
    let (status, body) = fixture
        .record_removal(&fixture.dana, "dana", &review, &omar, "2001-01-01")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = fixture
        .record_removal(&fixture.dana, "dana", &review, &omar, &today)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let removed = body["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["account"] == "omar")
        .unwrap()
        .clone();
    assert_eq!(removed["state"], "removed");
    assert_eq!(removed["removalReference"], "CHG-4410");
    assert_eq!(removed["removalRecordedBy"]["id"], "dana");

    // The finished review asks only the managers who may sign it: Priya decided an account.
    assert_eq!(
        fixture.work(&lena).await,
        [(
            "sign_off_access_review".to_owned(),
            "Ready to sign off".to_owned()
        )]
    );
    for cookie in [&fixture.priya, &fixture.dana, &fixture.omar] {
        assert!(fixture.work(cookie).await.is_empty());
    }

    // Overdue once finished, it is announced to her alone. The notice of the due date it passed
    // before is taken back so that the sweep sees the review anew.
    sqlx::query(
        "DELETE FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'access_review_overdue'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    super::work::sweep_overdue(&fixture.pool, Some(&fixture.workspace))
        .await
        .unwrap();
    assert_eq!(
        fixture.told("access_review_overdue").await,
        [json!({ "kind": "members", "ids": ["lena"] })]
    );
    // Without her nobody is left who took no part, so Priya is asked, though she decided an account.
    let presets_of_lena = async |presets: &[Preset]| {
        sqlx::query(
            "UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1 AND member_id = 'lena'",
        )
        .bind(&fixture.workspace)
        .bind(presets)
        .execute(&fixture.pool)
        .await
        .unwrap();
    };
    presets_of_lena(&[Preset::Contributor]).await;
    assert_eq!(
        fixture.work(&fixture.priya).await,
        [(
            "sign_off_access_review".to_owned(),
            "Ready to sign off".to_owned()
        )]
    );
    assert!(fixture.work(&fixture.dana).await.is_empty());
    presets_of_lena(&[Preset::ComplianceManager]).await;

    // The reviewer never signs off their own review.
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&fixture.workspace)
    .bind("dana")
    .bind(&[Preset::ComplianceManager][..])
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (status, body) = fixture.sign_off(&fixture.dana, "dana", &review).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_signer_is_reviewer");

    // Priya decided Dana's account, so another program manager signs off.
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &review).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_signer_decided");
    let evidence = Evidence::new(&fixture, &review, &lena).await;
    evidence.refuses_an_open_review().await;
    let (status, body) = fixture.sign_off(&lena, "lena", &review).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let document = evidence.stores_the_review_once(&body).await;
    evidence
        .hides_the_accounts_from_the_control_owner(
            &document,
            body["review"]["systemName"].as_str().unwrap(),
        )
        .await;
    // The export is recorded with the review it exported.
    let (status, exported) = call(
        &fixture.app,
        &format!("{REVIEWS}/{review}/export"),
        Some(&lena),
        Some(json!({"workspaceId": fixture.workspace, "memberId": "lena"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(body["review"]["status"], "completed");
    assert_eq!(body["review"]["signedOffBy"]["id"], "lena");
    assert_eq!(body["canDecide"], false);
    assert_eq!(body["canSignOff"], false);

    // Every later change is refused, through the API and in the database.
    let (status, body) = fixture
        .decide(
            &fixture.priya,
            "priya",
            &review,
            &dana,
            "revoke",
            Some("Changed my mind"),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "access_review_completed");
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &review).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "access_review_completed");
    let id: i64 = review.parse().unwrap();
    let refused = sqlx::query(
        "UPDATE access_review_accounts SET reason = 'edited' WHERE workspace_id = $1 AND review_id = $2",
    )
    .bind(&fixture.workspace)
    .bind(id)
    .execute(&fixture.pool)
    .await;
    assert!(refused.is_err(), "a signed-off review's account changed");
    let refused = sqlx::query(
        "UPDATE access_reviews SET due_on = '2030-01-01' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fixture.workspace)
    .bind(id)
    .execute(&fixture.pool)
    .await;
    assert!(refused.is_err(), "a signed-off review changed");
    let refused = sqlx::query(
        "INSERT INTO access_review_accounts (workspace_id, review_id, account)
         VALUES ($1, $2, 'late-account')",
    )
    .bind(&fixture.workspace)
    .bind(id)
    .execute(&fixture.pool)
    .await;
    assert_eq!(sqlstate(refused), "55000");
    let refused = sqlx::query(
        "DELETE FROM access_review_accounts WHERE workspace_id = $1 AND review_id = $2",
    )
    .bind(&fixture.workspace)
    .bind(id)
    .execute(&fixture.pool)
    .await;
    assert_eq!(sqlstate(refused), "55000");

    a_held_overdue_notice_does_not_stop_the_next(&fixture).await;
    connected_identities_cannot_decide_or_complete_their_own_access().await;
}

/// The notice of the first of two overdue reviews cannot be stored while another session holds its
/// key: the second review is announced all the same, and the next sweep announces the first.
async fn a_held_overdue_notice_does_not_stop_the_next(fixture: &Fixture) {
    let mut reviews = Vec::new();
    for request in ["held", "next"] {
        let detail = fixture.start_members(request).await;
        reviews.push(detail["review"]["id"].as_str().unwrap().to_owned());
    }
    sqlx::query(
        "UPDATE access_reviews SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id::text = ANY($2)",
    )
    .bind(&fixture.workspace)
    .bind(&reviews)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let announced = async || -> Vec<String> {
        sqlx::query_scalar(
            "SELECT target_id FROM notification_events
             WHERE workspace_id = $1 AND event_kind = 'access_review_overdue' AND target_id = ANY($2)
             ORDER BY id",
        )
        .bind(&fixture.workspace)
        .bind(&reviews)
        .fetch_all(&fixture.pool)
        .await
        .unwrap()
    };

    let mut holder = fixture.pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO notification_events (workspace_id, event_kind, category, dedupe_key,
             target_kind, target_id, target_title, link_path, recipient_scope)
         VALUES ($1, 'access_review_overdue', 'due_reminders', 'access_review_overdue:' || $2,
             'access_review', $2, 'Held', '/access-reviews', '{\"kind\":\"members\",\"ids\":[\"dana\"]}')",
    )
    .bind(&fixture.workspace)
    .bind(&reviews[0])
    .execute(&mut *holder)
    .await
    .unwrap();
    // The sweep gives up on the held key after a second instead of the suite's lock timeout.
    let impatient = fixture
        .pool
        .connect_options()
        .as_ref()
        .clone()
        .options([("lock_timeout", "1s")]);
    let impatient = PgPool::connect_with(impatient).await.unwrap();
    super::work::sweep_overdue(&impatient, Some(&fixture.workspace))
        .await
        .unwrap();
    impatient.close().await;
    holder.rollback().await.unwrap();
    assert_eq!(announced().await, reviews[1..]);

    super::work::sweep_overdue(&fixture.pool, Some(&fixture.workspace))
        .await
        .unwrap();
    assert_eq!(announced().await, [reviews[1].clone(), reviews[0].clone()]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn nobody_signs_off_a_review_whose_accounts_they_decided() {
    let fixture = fixture().await;
    let (status, detail) = fixture
        .start(
            "decided",
            json!({
                "source": "pasted_list",
                "sourceNote": "CI service accounts, 3 Jan 2027",
                "accounts": [{ "account": "build-bot" }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{detail}");
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    let bot = account_id(&detail, "build-bot");

    // A program manager may decide for an absent reviewer, and then may not sign off.
    let (status, body) = fixture
        .decide(&fixture.priya, "priya", &review, &bot, "keep", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["canSignOff"], false);
    assert_eq!(body["lacksSigner"], true);
    assert_eq!(body["needsOtherDecision"], true);
    assert_eq!(body["accounts"][0]["decideAgain"], true);
    assert_eq!(
        fixture.work(&fixture.priya).await,
        [(
            "sign_off_access_review".to_owned(),
            "Needs somebody else to decide an account".to_owned()
        )]
    );
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &review).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_signer_decided");
    let id: i64 = review.parse().unwrap();
    // Nor in the database, also when the review would keep that they took part.
    for took_part in [false, true] {
        let refused = sqlx::query(
            "UPDATE access_reviews
             SET signed_off_by_member_id = 'priya', signed_off_at = statement_timestamp(),
                 signer_took_part = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&fixture.workspace)
        .bind(id)
        .bind(took_part)
        .execute(&fixture.pool)
        .await;
        assert_eq!(sqlstate(refused), "23514", "{took_part}");
    }

    // Where two people decided and nobody else could sign, the one who is not the reviewer does,
    // and the review keeps that they took part. An account that matches no member could be the
    // signer's own, so somebody else decides it too, in place.
    let shared = async |request: &str| {
        let (status, detail) = fixture
            .start(
                request,
                json!({
                    "source": "pasted_list",
                    "sourceNote": "CI service accounts, 3 Jan 2027",
                    "accounts": [
                        { "account": "build-bot" },
                        { "account": "deploy-bot" },
                        { "account": "omar@example.com" }
                    ]
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{detail}");
        let review = detail["review"]["id"].as_str().unwrap().to_owned();
        for (cookie, member, account) in [
            (&fixture.dana, "dana", "build-bot"),
            (&fixture.priya, "priya", "omar@example.com"),
            (&fixture.priya, "priya", "deploy-bot"),
        ] {
            let account = account_id(&detail, account);
            let (status, body) = fixture
                .decide(cookie, member, &review, &account, "keep", None)
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let bot = account_id(&detail, "deploy-bot");
        let (_, read) = call(
            &fixture.app,
            &format!("{REVIEWS}/{review}"),
            Some(&fixture.priya),
            None,
        )
        .await;
        if read["lacksSigner"] == true {
            assert_eq!(read["canSignOff"], false, "{read}");
            let again: Vec<&str> = read["accounts"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|account| account["decideAgain"] == true)
                .map(|account| account["id"].as_str().unwrap())
                .collect();
            assert_eq!(again, [bot.as_str()], "{read}");
            assert!(
                fixture
                    .work(&fixture.dana)
                    .await
                    .contains(&("review_access".to_owned(), "1 account left".to_owned()))
            );
            let (status, body) = fixture.sign_off(&fixture.priya, "priya", &review).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            let refused = sqlx::query(
                "UPDATE access_reviews
                 SET signed_off_by_member_id = 'priya', signed_off_at = statement_timestamp(),
                     signer_took_part = true
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&fixture.workspace)
            .bind(review.parse::<i64>().unwrap())
            .execute(&fixture.pool)
            .await;
            assert_eq!(sqlstate(refused), "23514");
            // Not by whoever decided it, only by somebody else.
            let marked = request == "waiting";
            for (cookie, member, expected) in [
                (&fixture.priya, "priya", StatusCode::CONFLICT),
                (
                    &fixture.dana,
                    "dana",
                    if marked {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::OK
                    },
                ),
            ] {
                let (status, body) = fixture
                    .decide_several(cookie, member, &review, &[&bot], "keep", None)
                    .await;
                assert_eq!(status, expected, "{body}");
            }
            if marked {
                // Neither is a mark overlooked by who names none, or another day than the one shown.
                for shown in [
                    Value::Null,
                    json!({ "state": "left", "lastDay": "2026-01-30", "hrActive": false }),
                ] {
                    let (status, body) = call(
                        &fixture.app,
                        &format!("{REVIEWS}/{review}/decisions"),
                        Some(&fixture.dana),
                        Some(json!({
                            "workspaceId": fixture.workspace,
                            "memberId": "dana",
                            "accountId": bot,
                            "decision": "keep",
                            "expectedDeparture": shown,
                        })),
                    )
                    .await;
                    assert_eq!(status, StatusCode::CONFLICT, "{body}");
                    assert_eq!(body["error"], "revision_changed");
                }
                let (status, body) = fixture
                    .decide(&fixture.dana, "dana", &review, &bot, "keep", None)
                    .await;
                assert_eq!(status, StatusCode::OK, "{body}");
            }
        }
        review
    };
    let pair = shared("pair").await;
    // The reviewer, who may not sign, reads that somebody who took part will.
    let (_, read) = call(
        &fixture.app,
        &format!("{REVIEWS}/{pair}"),
        Some(&fixture.dana),
        None,
    )
    .await;
    assert_eq!(read["canSignOff"], false, "{read}");
    assert_eq!(read["participantSigns"], true);
    // Who may sign it is named to the reviewer, who may not.
    assert_eq!(read["nextSigners"][0]["id"], "priya", "{read}");
    assert_eq!(read["nextSigners"].as_array().unwrap().len(), 1);
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &pair).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["review"]["signerTookPart"], true);
    assert_eq!(body["formerManagers"], json!([]));
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events
         WHERE workspace_id = $1 AND access_review_id = $2 AND kind LIKE 'access_review_signed_off%'",
    )
    .bind(&fixture.workspace)
    .bind(pair.parse::<i64>().unwrap())
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(kinds, ["access_review_signed_off_by_participant"]);

    // Whoever decides alone can't record the last removal: nobody could sign after it. An account that
    // nobody else may decide makes no difference.
    let (_, detail) = fixture
        .start(
            "alone",
            json!({
                "source": "pasted_list",
                "sourceNote": "CI service accounts, 3 Jan 2027",
                "accounts": [
                    { "account": "build-bot" },
                    { "account": "deploy-bot" },
                    { "account": "DANA@example.com" }
                ]
            }),
        )
        .await;
    let alone = detail["review"]["id"].as_str().unwrap().to_owned();
    let today = chrono::Utc::now().date_naive().to_string();
    let bots = ["build-bot", "deploy-bot"].map(|bot| account_id(&detail, bot));
    for bot in &bots {
        let (status, body) = fixture
            .decide(
                &fixture.priya,
                "priya",
                &alone,
                bot,
                "revoke",
                Some("Unused"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    for (bot, expected) in bots.iter().zip([StatusCode::OK, StatusCode::FORBIDDEN]) {
        let (status, body) = fixture
            .record_removal(&fixture.priya, "priya", &alone, bot, &today)
            .await;
        assert_eq!(status, expected, "{body}");
    }

    // Changing such an account keeps it too, so who decided it can't record the change alone. Once
    // somebody else decided it again, the first still took part.
    let (_, detail) = fixture
        .start(
            "changed",
            json!({
                "source": "pasted_list",
                "sourceNote": "CI service accounts, 3 Jan 2027",
                "accounts": [{ "account": "build-bot" }, { "account": "deploy-bot" }]
            }),
        )
        .await;
    let changed = detail["review"]["id"].as_str().unwrap().to_owned();
    let bot = account_id(&detail, "deploy-bot");
    for (cookie, member, account, decision) in [
        (&fixture.dana, "dana", "build-bot", "keep"),
        (&fixture.priya, "priya", "deploy-bot", "change"),
    ] {
        let account = account_id(&detail, account);
        let (status, body) = fixture
            .decide(
                cookie,
                member,
                &changed,
                &account,
                decision,
                Some("Read only"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert!(
        fixture
            .work(&fixture.dana)
            .await
            .contains(&("review_access".to_owned(), "1 account left".to_owned()))
    );
    let (status, body) = call(
        &fixture.app,
        &format!("{REVIEWS}/{changed}/changes"),
        Some(&fixture.priya),
        Some(json!({
            "workspaceId": fixture.workspace,
            "memberId": "priya",
            "accountId": bot,
            "changedOn": chrono::Utc::now().date_naive(),
            "reference": "CHG-4410",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "second_person_required");
    // A decision made before anybody had decided the account is refused; the one it would replace stays.
    let (status, refused) = call(
        &fixture.app,
        &format!("{REVIEWS}/{changed}/decisions"),
        Some(&fixture.dana),
        Some(json!({
            "workspaceId": fixture.workspace,
            "memberId": "dana",
            "accountId": bot,
            "decision": "keep",
            "expectedDecidedAt": null,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "revision_changed");
    let (status, body) = fixture
        .decide(&fixture.dana, "dana", &changed, &bot, "keep", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let earlier = &body["accounts"][1]["earlierDecisions"];
    assert_eq!(earlier.as_array().unwrap().len(), 1, "{body}");
    assert_eq!(earlier[0]["decision"], "change");
    assert_eq!(earlier[0]["reason"], "Read only");
    assert_eq!(earlier[0]["decidedBy"]["id"], "priya");
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &changed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["review"]["signerTookPart"], true);
    // One account's person has left, and only the HR system names a last day of another's.
    let run = async |sql: &'static str| {
        sqlx::query(sql)
            .bind(&fixture.workspace)
            .execute(&fixture.pool)
            .await
            .unwrap();
    };
    run("INSERT INTO policy_directory_people (workspace_id, display_name, email, active, left_on, left_at)
         VALUES ($1, 'Sam Lee', 'deploy-bot', false, '2026-01-31', '2026-01-31T12:00:00Z'),
                ($1, 'Omar Haddad', 'omar@example.com', true, NULL, NULL)")
        .await;
    run("INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'personio', statement_timestamp(), true, jsonb_build_object(
             'complete', true, 'asOf', statement_timestamp(), 'people', jsonb_build_array(jsonb_build_object(
                 'id', '1', 'status', 'active', 'sourceStatus', 'active', 'startDate', '2020-01-01',
                 'endDate', '2999-12-31', 'workEmail', 'omar@example.com'))))")
        .await;
    let waiting = shared("waiting").await;
    // What the records say later does not change what a decision was made on.
    run("DELETE FROM hr_rosters WHERE workspace_id = $1").await;
    run("DELETE FROM policy_directory_people WHERE workspace_id = $1 AND display_name IN ('Sam Lee', 'Omar Haddad')")
        .await;

    let lena = member(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "lena",
        "Lena Brandt",
        &[Preset::ComplianceManager],
    )
    .await;
    let (status, body) = call(
        &fixture.app,
        &format!("{REVIEWS}/{review}"),
        Some(&lena),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["canSignOff"], true);
    let (status, body) = fixture.sign_off(&lena, "lena", &review).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["review"]["signedOffBy"]["id"], "lena");
    assert_eq!(body["review"]["signerTookPart"], false);

    // Once somebody who took no part can sign, only they do.
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &waiting).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_signer_decided");

    // Taking that role away lets a participant sign, and the review names who lost it, also once
    // they have it back.
    let give = async |preset: Preset| {
        sqlx::query(
            "UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1 AND member_id = 'lena'",
        )
        .bind(&fixture.workspace)
        .bind(&[preset][..])
        .execute(&fixture.pool)
        .await
        .unwrap();
    };
    give(Preset::Contributor).await;
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &waiting).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    give(Preset::ComplianceManager).await;
    // The signed review keeps what each decider could see, and shows a viewer only what they may know.
    let left = |day: Value| json!({ "state": "left", "lastDay": day, "hrActive": false });
    let leaving = json!({ "state": "leaving", "lastDay": "2999-12-31", "hrActive": false });
    for (cookie, deploy_bot, omar) in [
        (&fixture.priya, left(json!("2026-01-31")), leaving),
        (&lena, left(json!("2026-01-31")), Value::Null),
        (&fixture.dana, left(Value::Null), Value::Null),
    ] {
        let path = format!("{REVIEWS}/{waiting}");
        let (_, body) = call(&fixture.app, &path, Some(cookie), None).await;
        let marks: Vec<&Value> = body["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|account| &account["departure"])
            .collect();
        assert_eq!(marks, [&Value::Null, &deploy_bot, &omar]);
        // The decision that was replaced keeps its own mark.
        let earlier = &body["accounts"][1]["earlierDecisions"][0]["departure"];
        assert_eq!(earlier, &deploy_bot);
    }
    // An administrator, who knows more than the file may say, adds it.
    run(
        "UPDATE workspace_members SET presets = '{administrator,compliance_manager}'
         WHERE workspace_id = $1 AND member_id = 'lena'",
    )
    .await;
    let evidence = Evidence::new(&fixture, &waiting, &lena).await;
    let (status, body) = evidence.add(evidence.control).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accounts"][2]["departure"]["state"], "leaving");
    give(Preset::ComplianceManager).await;
    assert_eq!(body["review"]["signerTookPart"], true);
    let former = body["formerManagers"].as_array().unwrap();
    assert_eq!(former.len(), 1, "{former:?}");
    assert_eq!(former[0]["person"]["id"], "lena");
    let day = &former[0]["endedAt"].as_str().unwrap()[..10];
    let digest: String = sqlx::query_scalar(
        "SELECT content_digest FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&fixture.workspace)
    .bind(
        body["evidence"]["documentId"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap(),
    )
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let stored = crate::evidence_store::EvidenceStore::open(evidence._root.path().to_path_buf())
        .unwrap()
        .read(&digest)
        .await
        .unwrap();
    let stored = String::from_utf8(stored.to_vec()).unwrap();
    let lines: Vec<&str> = stored.lines().collect();
    assert!(
        lines[0].ends_with(
            ",signer_took_part,decided_by_signer,uninvolved_managers_who_lost_the_role_during_the_review,earlier_decisions,account_list_source,account_list_source_note"
        ),
        "{stored}"
    );
    for (account, decided_by_signer, earlier) in [
        ("build-bot", "no", ""),
        ("deploy-bot", "no", "keep by Priya Shah at "),
        ("omar@example.com", "yes", ""),
    ] {
        let line = lines.iter().find(|line| line.contains(account)).unwrap();
        // Control owners read the file, so it leaves out the day and what only the HR system said.
        assert_eq!(line.contains(",left,"), account == "deploy-bot");
        assert_eq!(line.contains(" (left)"), account == "deploy-bot");
        assert!(!line.contains("2999-12-31") && !line.contains("2026-01-31"));
        let (_, last) = line
            .rsplit_once(&format!(",yes,{decided_by_signer},Lena Brandt ({day}),"))
            .unwrap();
        // The file says that a person supplied the list, and which export it came from.
        let (last, _) = last.split_once(",pasted list,").unwrap();
        assert!(
            last.starts_with(earlier) && last.is_empty() == earlier.is_empty(),
            "{line}"
        );
    }

    // A manager whose membership ended and who is let in again on the host works here again and
    // signs independently, but not while somebody else has their address.
    let readmitted = shared("readmitted").await;
    for statement in [
        "INSERT INTO policy_directory_people (workspace_id, member_id, display_name)
         VALUES ($1, 'lena', 'Lena Brandt') ON CONFLICT DO NOTHING",
        "UPDATE workspace_member_profiles SET deactivated_at = now()
         WHERE workspace_id = $1 AND member_id = 'lena'",
        "DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'lena'",
        "INSERT INTO workspace_members (workspace_id, member_id, role)
         VALUES ($1, 'lena-2', 'participant')",
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, 'lena-2', 'Lena Brandt', 'Lena@example.com')",
    ] {
        sqlx::query(statement)
            .bind(&fixture.workspace)
            .execute(&fixture.pool)
            .await
            .unwrap();
    }
    let works_here = async || -> bool {
        sqlx::query_scalar(
            "SELECT active FROM policy_directory_people
             WHERE workspace_id = $1 AND member_id = 'lena'",
        )
        .bind(&fixture.workspace)
        .fetch_one(&fixture.pool)
        .await
        .unwrap()
    };
    assert!(!works_here().await);
    let let_in = async || {
        let mut tx = fixture.pool.begin().await.unwrap();
        let granted =
            access::grant(&mut tx, &fixture.workspace, "lena", Role::Operator, None).await;
        let is_granted = granted.is_ok();
        if is_granted {
            tx.commit().await.unwrap();
        }
        is_granted
    };
    assert!(!let_in().await);
    sqlx::query(
        "UPDATE workspace_member_profiles SET contact_email = 'lena.b@example.com'
         WHERE workspace_id = $1 AND member_id = 'lena-2'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    assert!(let_in().await);
    assert!(works_here().await);
    give(Preset::ComplianceManager).await;
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &readmitted).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Somebody added again under a new member ID took part in what they decided under the old one.
    let lena = member(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "lena",
        "Lena Brandt",
        &[Preset::ComplianceManager],
    )
    .await;
    let (_, detail) = call(
        &fixture.app,
        &format!("{REVIEWS}/{readmitted}"),
        Some(&lena),
        None,
    )
    .await;
    let bot = account_id(&detail, "build-bot");
    let (status, body) = fixture
        .decide(&lena, "lena", &readmitted, &bot, "keep", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for statement in [
        "UPDATE workspace_member_profiles SET deactivated_at = now()
         WHERE workspace_id = $1 AND member_id = 'lena'",
        "DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'lena'",
    ] {
        sqlx::query(statement)
            .bind(&fixture.workspace)
            .execute(&fixture.pool)
            .await
            .unwrap();
    }
    member(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "lena-3",
        "Lena Brandt",
        &[Preset::ComplianceManager],
    )
    .await;
    sqlx::query(
        "UPDATE workspace_member_profiles SET contact_email = 'Lena@example.com'
         WHERE workspace_id = $1 AND member_id = 'lena-3'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (_, read) = call(
        &fixture.app,
        &format!("{REVIEWS}/{readmitted}"),
        Some(&fixture.priya),
        None,
    )
    .await;
    // Each manager alone kept an account that could be theirs, so nobody signs yet.
    assert_eq!(read["lacksSigner"], true, "{read}");
    assert_eq!(read["needsOtherDecision"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_database_keeps_the_list_a_review_started_with() {
    let fixture = fixture().await;
    let (status, detail) = fixture
        .start(
            "frozen",
            json!({
                "source": "pasted_list",
                "sourceNote": "IAM users export, 3 Jan 2027",
                "accounts": [{ "account": "build-bot" }, { "account": "DANA@example.com" }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{detail}");
    let review: i64 = detail["review"]["id"].as_str().unwrap().parse().unwrap();
    let bot: i64 = account_id(&detail, "build-bot").parse().unwrap();
    let dana: i64 = account_id(&detail, "DANA@example.com").parse().unwrap();
    let pool = &fixture.pool;
    let workspace = &fixture.workspace;

    // While the review is open, no account joins or leaves the list, and none changes who it is.
    let added = sqlx::query(
        "INSERT INTO access_review_accounts (workspace_id, review_id, account)
         VALUES ($1, $2, 'late-account')",
    )
    .bind(workspace)
    .bind(review)
    .execute(pool)
    .await;
    assert_eq!(sqlstate(added), "55000");
    let removed = sqlx::query(
        "DELETE FROM access_review_accounts WHERE workspace_id = $1 AND review_id = $2 AND id = $3",
    )
    .bind(workspace)
    .bind(review)
    .bind(bot)
    .execute(pool)
    .await;
    assert_eq!(sqlstate(removed), "55000");
    for change in ["account = 'renamed-bot'", "member_id = 'omar'"] {
        let changed = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE access_review_accounts SET {change}
             WHERE workspace_id = $1 AND review_id = $2 AND id = $3"
        )))
        .bind(workspace)
        .bind(review)
        .bind(bot)
        .execute(pool)
        .await;
        assert_eq!(sqlstate(changed), "55000", "{change}");
    }
    let unlinked = sqlx::query(
        "UPDATE access_review_accounts SET member_id = NULL
         WHERE workspace_id = $1 AND review_id = $2 AND id = $3",
    )
    .bind(workspace)
    .bind(review)
    .bind(dana)
    .execute(pool)
    .await;
    assert_eq!(sqlstate(unlinked), "55000");

    // A write to an account waits for the review row, so it never races the sign-off.
    let mut signing = pool.begin().await.unwrap();
    sqlx::query("UPDATE access_reviews SET due_on = due_on WHERE workspace_id = $1 AND id = $2")
        .bind(workspace)
        .bind(review)
        .execute(&mut *signing)
        .await
        .unwrap();
    let mut deciding = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '200ms'")
        .execute(&mut *deciding)
        .await
        .unwrap();
    let waited = sqlx::query(
        "UPDATE access_review_accounts
         SET decision = 'keep', decided_by_member_id = 'dana', decided_at = statement_timestamp()
         WHERE workspace_id = $1 AND review_id = $2 AND id = $3",
    )
    .bind(workspace)
    .bind(review)
    .bind(bot)
    .execute(&mut *deciding)
    .await;
    assert_eq!(sqlstate(waited), "55P03");
    deciding.rollback().await.unwrap();
    signing.rollback().await.unwrap();

    // The database refuses to sign off a review with an undecided account.
    let (status, body) = fixture
        .decide(
            &fixture.dana,
            "dana",
            &review.to_string(),
            &bot.to_string(),
            "keep",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let early = sqlx::query(
        "UPDATE access_reviews
         SET signed_off_by_member_id = 'lena', signed_off_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(review)
    .execute(pool)
    .await;
    assert_eq!(sqlstate(early), "55000");

    // Nor one whose revoked account has no recorded removal.
    let (status, body) = fixture
        .decide(
            &fixture.priya,
            "priya",
            &review.to_string(),
            &dana.to_string(),
            "revoke",
            Some("Moved teams"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let early = sqlx::query(
        "UPDATE access_reviews
         SET signed_off_by_member_id = 'lena', signed_off_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(review)
    .execute(pool)
    .await;
    assert_eq!(sqlstate(early), "55000");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retried_start_repeats_its_source_note_and_accounts() {
    let fixture = fixture().await;
    let pasted = json!({
        "source": "pasted_list",
        "sourceNote": "IAM users export, 3 Jan 2027",
        "accounts": [{ "account": "build-bot", "role": "Deployer" }, { "account": "ops@example.com" }]
    });
    let (status, first) = fixture.start("retry", pasted.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (status, again) = fixture.start("retry", pasted.clone()).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["review"]["id"], first["review"]["id"]);

    let mut other_note = pasted.clone();
    other_note["sourceNote"] = json!("IAM users export, 4 Jan 2027");
    let mut other_accounts = pasted.clone();
    other_accounts["accounts"] = json!([{ "account": "build-bot", "role": "Deployer" }]);
    let mut other_role = pasted.clone();
    other_role["accounts"][0]["role"] = json!("Administrator");
    for body in [other_note, other_accounts, other_role] {
        let (status, refused) = fixture.start("retry", body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "request_id_reused");
    }

    connected_accounts_freeze_all_pages_and_retries_never_recollect().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_member_known_only_by_a_long_email_is_frozen_under_it() {
    let fixture = fixture().await;
    let email = format!("{}@example.com", "o".repeat(188));
    assert_eq!(email.chars().count(), 200);
    sqlx::query(
        "UPDATE workspace_member_profiles SET display_name = NULL, contact_email = $3
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&fixture.workspace)
    .bind("omar")
    .bind(&email)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let detail = fixture.start_members("long-email").await;
    let omar = detail["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["account"] == "omar")
        .unwrap()
        .clone();
    assert_eq!(omar["displayName"], email.as_str());

    // A pasted account may carry such a name too.
    let (status, body) = fixture
        .start(
            "long-name",
            json!({
                "source": "pasted_list",
                "sourceNote": "IAM users export, 3 Jan 2027",
                "accounts": [{ "account": "omar-login", "displayName": email }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["accounts"][0]["displayName"], email.as_str());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_reviewer_reads_only_their_reviews_and_another_workspace_reads_none() {
    let fixture = fixture().await;
    let sources = "/api/access-reviews/sources";
    let (status, body) = call(&fixture.app, sources, Some(&fixture.priya), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["systems"], json!([]));
    assert_eq!(
        call(&fixture.app, sources, Some(&fixture.dana), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let detail = fixture.start_members("scope").await;
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    let path = format!("{REVIEWS}/{review}");

    let (status, body) = call(&fixture.app, REVIEWS, Some(&fixture.dana), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reviews"].as_array().unwrap().len(), 1);
    let (status, body) = call(&fixture.app, &path, Some(&fixture.dana), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["canDecide"], true);
    assert_eq!(body["canSignOff"], false);

    // Another internal member reads no review that is not theirs, and decides nothing on it.
    let (status, body) = call(&fixture.app, REVIEWS, Some(&fixture.omar), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["reviews"].as_array().unwrap().is_empty(), "{body}");
    let (status, missing) = call(&fixture.app, &path, Some(&fixture.omar), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    let (status, absent) = call(
        &fixture.app,
        &format!("{REVIEWS}/999999999"),
        Some(&fixture.omar),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing, absent);
    let priya = account_id(&detail, "priya");
    let (status, _) = fixture
        .decide(&fixture.omar, "omar", &review, &priya, "keep", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A program manager of another workspace reads it exactly like a review that does not exist.
    let other = access::random_token().unwrap();
    let outsider = member(
        &fixture.pool,
        &fixture.app,
        &other,
        "priya",
        "Priya Shah",
        &[Preset::ComplianceManager],
    )
    .await;
    let (status, foreign) = call(&fixture.app, &path, Some(&outsider), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, nothing) = call(
        &fixture.app,
        &format!("{REVIEWS}/999999999"),
        Some(&outsider),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(foreign, nothing);
    for (action, input) in [
        ("decisions/keep", json!({ "accountIds": [priya] })),
        (
            "decisions/several",
            json!({ "accountIds": [priya], "decision": "keep" }),
        ),
        ("evidence", json!({ "controlId": "1" })),
    ] {
        let write = async |review: &str| {
            let mut body = json!({ "workspaceId": other, "memberId": "priya" });
            body.as_object_mut()
                .unwrap()
                .extend(input.as_object().unwrap().clone());
            let path = format!("{REVIEWS}/{review}/{action}");
            call(&fixture.app, &path, Some(&outsider), Some(body)).await
        };
        let foreign = write(&review).await;
        assert_eq!(foreign.0, StatusCode::NOT_FOUND, "{}", foreign.1);
        assert_eq!(foreign, write("999999999").await);
    }
    let (status, body) = call(&fixture.app, REVIEWS, Some(&outsider), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["reviews"].as_array().unwrap().is_empty(), "{body}");

    // A reviewer must be an internal member.
    crate::members::codes::issue_code(
        &fixture.pool,
        &fixture.workspace,
        "auditor",
        Role::Reviewer,
        None,
    )
    .await
    .unwrap();
    let (status, body) = fixture
        .start(
            "external",
            json!({ "source": "workspace_members", "reviewerMemberId": "auditor" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "access_review_reviewer_not_eligible");
}

async fn failed_sources_never_create_partial_reviews_and_csv_cannot_bypass_self_review() {
    let fixture = fixture().await;
    let (status, failure) = fixture
        .start(
            "sources",
            json!({
                "source": "connected", "providers": ["okta", "aws"]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::FAILED_DEPENDENCY, "{failure}");
    assert_eq!(failure["failedSources"], json!(["aws", "okta"]));

    // A source is not named as unreadable when our own database fails while it is read: the
    // connection is lost, or none is free. The pool counts the connections it lends, so the later
    // starts get good ones up to the read of the source.
    let lent = Arc::new(AtomicUsize::new(0));
    let allowed = Arc::new(AtomicUsize::new(usize::MAX));
    let full = Arc::new(AtomicBool::new(false));
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(1))
        .before_acquire({
            let (lent, allowed, full) = (lent.clone(), allowed.clone(), full.clone());
            move |connection, _| {
                let fails = lent.fetch_add(1, SeqCst) == allowed.load(SeqCst);
                let full = full.load(SeqCst);
                Box::pin(async move {
                    if fails && full {
                        std::future::pending::<()>().await;
                    } else if fails {
                        sqlx::query("SELECT pg_terminate_backend(pg_backend_pid())")
                            .execute(connection)
                            .await
                            .unwrap_err();
                    }
                    Ok(true)
                })
            }
        })
        .connect_with(crate::test_support::test_connect_options(
            &std::env::var(DATABASE).unwrap(),
        ))
        .await
        .unwrap();
    let busy = Fixture {
        app: router(&pool).layer(axum::Extension(crate::vercel::Connector::of(
            crate::vercel::Config::fixture(
                &fixture.workspace,
                "team_a",
                ORIGIN.parse().unwrap(),
                "unused".into(),
            ),
        ))),
        ..fixture.clone()
    };
    let vercel = json!({ "source": "connected", "providers": ["vercel"] });
    for (no_free_connection, expected, code) in [
        (false, StatusCode::GATEWAY_TIMEOUT, "access_unavailable"),
        (true, StatusCode::SERVICE_UNAVAILABLE, "server_busy"),
    ] {
        // Only a connection the pool already holds is counted, and a failed start leaves it none.
        allowed.store(usize::MAX, SeqCst);
        drop(pool.acquire().await.unwrap());
        lent.store(0, SeqCst);
        let (status, failure) = busy.start("sources", vercel.clone()).await;
        assert_eq!(status, StatusCode::FAILED_DEPENDENCY, "{failure}");
        // The last three were lent to the two reads of Vercel and to the transaction after them.
        allowed.store(lent.swap(0, SeqCst) - 3, SeqCst);
        full.store(no_free_connection, SeqCst);
        let (status, failure) = busy.start("sources", vercel.clone()).await;
        assert_eq!(status, expected, "{failure}");
        assert_eq!(failure, json!({ "error": code }));
        assert_eq!(lent.load(SeqCst), allowed.load(SeqCst) + 1);
    }

    // A refused file says what is wrong and in which of its rows.
    for (csv, problem) in [
        (
            "Name,Role\r\nDana,Owner\r\n",
            json!({ "problem": "no_account_column" }),
        ),
        (
            "email;E-Mail\r\na;b\r\n",
            json!({ "problem": "repeated_column", "column": "email" }),
        ),
        ("account;name\r\n;\r\n", json!({ "problem": "no_accounts" })),
        (
            "account,name\r\na,A\r\nb",
            json!({ "problem": "column_count", "row": 3 }),
        ),
        (
            "account,name\r\n\r\n,B\r\n",
            json!({ "problem": "account_missing", "row": 3 }),
        ),
        (
            "account,name\r\na,A\r\nb,B\r\nA,C\r\n",
            json!({ "problem": "repeated_account", "row": 4, "firstRow": 2, "account": "A" }),
        ),
        (
            "account,note\r\na,\"x\r\ny\"\r\nb,\"open\r\nc,z\r\n",
            json!({ "problem": "unclosed_quote", "row": 3 }),
        ),
        // The comma inside a header does not make this semicolon list a comma one.
        (
            "Email [Required];Name (last, first)\r\na;Doe, Jane\r\na;Roe, Bo\r\n",
            json!({ "problem": "repeated_account", "row": 3, "firstRow": 2, "account": "a" }),
        ),
        (
            "account\r\nJos\u{fffd}\r\n",
            json!({ "problem": "not_utf8" }),
        ),
    ] {
        let (status, mut refused) = fixture
            .start(
                "sources",
                json!({ "source": "csv", "sourceNote": "export.csv", "csv": csv }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{csv:?}: {refused}");
        assert_eq!(refused["error"], "invalid_csv");
        refused.as_object_mut().unwrap().remove("error");
        assert_eq!(refused, problem, "{csv:?}");
    }

    // The failed requests did not consume their ID or create an empty review.
    let (status, detail) = fixture
        .start(
            "sources",
            json!({
                "source": "csv", "sourceNote": "export.csv",
                "csv": "\u{feff}E-mail Address [Required];Name;Last seen;Role\r\nDANA@example.com;\"'=Dana, D.\";today;Owner\r\n;;;\r\n"
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{detail}");
    // The apostrophe an exported file puts before a formula is taken off again.
    assert_eq!(detail["accounts"][0]["displayName"], "=Dana, D.");
    let review = detail["review"]["id"].as_str().unwrap();
    let account = account_id(&detail, "DANA@example.com");
    let (status, _) = fixture
        .decide(
            &fixture.dana,
            "dana",
            review,
            &account,
            "change",
            Some("Reader"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fixture
        .decide(&fixture.priya, "priya", review, &account, "change", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, changed) = fixture
        .decide(
            &fixture.priya,
            "priya",
            review,
            &account,
            "change",
            Some("Reader"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["accounts"][0]["state"], "changed");

    // A stored team listing is frozen at collection time, never reconstructed
    // from check outcomes or an earlier successful run.
    let config = crate::vercel::Config::fixture(
        &fixture.workspace,
        "team_a",
        ORIGIN.parse().unwrap(),
        "unused".into(),
    );
    let mut fixture = fixture;
    let snowflake = crate::snowflake::Config::with_origin_for_test(
        &fixture.workspace,
        "EXAMPLE",
        "READER",
        "VIEWER",
        "WH",
        ORIGIN.parse().unwrap(),
        "unused".into(),
    );
    fixture.app = fixture
        .app
        .layer(axum::Extension(crate::vercel::Connector::of(config)))
        .layer(axum::Extension(crate::snowflake::Connector::of(
            snowflake.clone(),
        )));
    let row = json!({"uid":"member_1","email":"dana@example.com","role":"OWNER","confirmed":true});
    let invited = json!({"uid":"member_2","email":"invited@example.com","confirmed":false});
    let replaced = json!({"collection":{"users":[
        {"userId":"old","loginName":"dana@example.com","disabled":false,"deletedOn":"2026-01-01T00:00:00Z"},
        {"userId":"new","loginName":"dana@example.com","disabled":false},
        {"userId":"disabled","loginName":"former@example.com","disabled":true}
    ]}});
    for (provider, target, days, complete, inputs, expected) in [
        (
            "vercel",
            "team_b",
            1,
            true,
            json!({"members":[row]}),
            StatusCode::FAILED_DEPENDENCY,
        ),
        (
            "vercel",
            "team_a",
            1,
            true,
            json!({"members":[row,invited]}),
            StatusCode::CREATED,
        ),
        (
            "vercel",
            "team_a",
            1,
            false,
            json!({"members":[row]}),
            StatusCode::FAILED_DEPENDENCY,
        ),
        (
            "vercel",
            "team_a",
            1,
            true,
            json!({"members":[row],"membersError":"rate_limit"}),
            StatusCode::FAILED_DEPENDENCY,
        ),
        (
            "vercel",
            "team_a",
            1,
            true,
            json!({"members":[row,row]}),
            StatusCode::FAILED_DEPENDENCY,
        ),
        (
            "vercel",
            "team_a",
            8,
            true,
            json!({"members":[row]}),
            StatusCode::FAILED_DEPENDENCY,
        ),
        (
            "snowflake",
            snowflake.account(),
            1,
            true,
            replaced,
            StatusCode::CREATED,
        ),
    ] {
        let finished = chrono::Utc::now() - chrono::Duration::days(days);
        let insert = if provider == "snowflake" {
            "INSERT INTO snowflake_runs(workspace_id,account,warehouse,trigger,started_at,finished_at,
             outcome,mfa_outcome,leavers_outcome,complete,mfa_check_id,leavers_check_id,receipt)
             VALUES ($1,$2,'WH','scheduled',$5::timestamptz - interval '1 minute',$5,
             'passed','passed','passed',$3,'mfa','leavers',$4)"
        } else {
            "INSERT INTO vercel_runs(workspace_id,target,trigger,started_at,finished_at,complete,checks,receipt)
             VALUES ($1,$2,'scheduled',$5::timestamptz - interval '1 minute',$5,$3,'[]',$4)"
        };
        sqlx::query(insert)
            .bind(&fixture.workspace)
            .bind(target)
            .bind(complete)
            .bind(json!({"inputs":inputs}))
            .bind(finished)
            .execute(&fixture.pool)
            .await
            .unwrap();
        if days == 8 {
            let (_, sources) = call(
                &fixture.app,
                "/api/access-reviews/sources",
                Some(&fixture.priya),
                None,
            )
            .await;
            let source = sources["systems"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["provider"] == provider)
                .unwrap();
            assert_eq!(source["expired"], true);
        }
        let request = json!({"source":"connected", "providers":[provider]});
        let (status, body) = fixture
            .start(&access::random_token().unwrap(), request)
            .await;
        assert_eq!(status, expected, "{provider}: {body}");
        if status == StatusCode::CREATED {
            assert_eq!(body["accounts"].as_array().unwrap().len(), 1);
            assert_eq!(body["accounts"][0]["account"], "dana@example.com");
            if provider == "vercel" {
                assert_eq!(body["accounts"][0]["groups"], json!(["OWNER"]));
            }
            assert!(
                body["accounts"][0]["fetchedAt"].as_str().unwrap()
                    < body["review"]["asOf"].as_str().unwrap()
            );
        } else {
            assert_eq!(body["failedSources"], json!([provider]));
        }
    }

    // Exercise the provider-specific receipt shapes with no external credentials.
    use open_compliance_connectors::{
        connector_contract::Provider, connector_inventory::accounts::Reader,
    };
    let mut db = fixture.pool.acquire().await.unwrap();
    for insert in [
        "INSERT INTO mongodb_atlas_connections(workspace_id,target_id,target_name,client_id,sealed_client_secret,connected_by_member_id)
         VALUES ($1,'test','Team','test',''::bytea,'priya')",
    ] {
        sqlx::query(insert).bind(&fixture.workspace).execute(&mut *db).await.unwrap();
    }
    // Go through the connector's own type, so a renamed field fails here.
    macro_rules! stored {
        ($name:ident, $inputs:tt) => {
            json!(serde_json::from_value::<crate::$name::rules::Inputs>(json!($inputs)).unwrap())
        };
    }
    for (provider, inputs, expected_roles) in [
        (
            Provider::Sentry,
            stored!(sentry, {"target":"test","observedAt":"2026-12-24T09:00:00Z","sourceError":null,
                "parameters":{"excludedMembers":[],"ssoEnforcesMfa":false},"members":[
                {"id":"1","name":null,"email":"a@example.com","role":"owner","pending":false,"twoFactor":false,"ssoLinked":false},
                {"id":"2","name":null,"email":"b@example.com","role":"member","pending":false,"twoFactor":false,"ssoLinked":true},
                {"id":"3","name":null,"email":"c@example.com","role":"member","pending":true,"twoFactor":null,"ssoLinked":false}]}),
            vec![vec!["owner"], vec!["member"]],
        ),
        (
            Provider::Notion,
            stored!(notion, {"target":"test","observedAt":"2026-12-24T09:00:00Z","sourceError":null,
                "parameters":{"allowedEmailDomains":[]},"members":[
                {"id":"1","name":"Ana","email":null,"bot":false},
                {"id":"2","name":"Sync","email":null,"bot":true}]}),
            vec![vec![]],
        ),
        (
            Provider::Zendesk,
            stored!(zendesk, {"target":"test","observedAt":"2026-12-24T09:00:00Z","sourceError":null,
                "parameters":{"excludedMembers":[]},"members":[
                {"id":"1","name":null,"email":"a@example.com","role":"admin","suspended":false,"twoFactor":true},
                {"id":"2","name":null,"email":"b@example.com","role":"agent","suspended":false,"twoFactor":null},
                {"id":"3","name":null,"email":"c@example.com","role":"agent","suspended":true,"twoFactor":null}]}),
            vec![vec!["admin"], vec!["agent"]],
        ),
        (
            Provider::Anthropic,
            stored!(anthropic, {"target":"test","observed_at":"2026-12-24T09:00:00Z","source_error":null,"roster":null,
                "parameters":{"leaverGraceDays":null,"maxRosterAgeDays":null,"maxKeyAgeDays":null},
                "data":{"invites":[{"id":"i","email":"c@example.com","role":"user","status":"pending","expires_at":null}],"keys":[],
                    "users":[{"id":"u","email":"a@example.com","role":"admin","status":null,"expires_at":null}]}}),
            vec![vec!["admin"]],
        ),
        (
            Provider::Doppler,
            stored!(doppler, {"target":"test","observed_at":"2026-12-24T09:00:00Z","source_error":null,"tokens_error":null,
                "parameters":{"maxIdleDays":null},"data":{"workplace":null,"service_accounts":null,"members":[
                {"id":"1","email":"a@example.com","name":null,"access":"owner","mfa":false,"saml_sso":false,"thirdparty_sso":false},
                {"id":"2","email":"b@example.com","name":null,"access":"collaborator","mfa":false,"saml_sso":false,"thirdparty_sso":true}]}}),
            vec![vec!["owner"], vec!["collaborator"]],
        ),
        (
            Provider::Supabase,
            json!({"members":[{"id":"a","roles":[{"name":"Owner"},{"name":"Admin","projects":[{"name":"Web"}]}]}]}),
            vec![vec!["Owner", "Web: Admin"]],
        ),
        (
            Provider::Cloudflare,
            json!({"members":[{"id":"a","status":"accepted","roles":[{"name":"Admin"}]},{"id":"b","status":"pending"}]}),
            vec![vec!["Admin"]],
        ),
        (
            Provider::MongodbAtlas,
            json!({"orgUsers":[{"id":"a","orgMembershipStatus":"ACTIVE","orgRoles":["ORG_OWNER"]},{"id":"b","orgMembershipStatus":"PENDING"}]}),
            vec![vec!["ORG_OWNER"]],
        ),
        (
            Provider::Knowbe4,
            json!({"users":[{"id":1,"status":"active"},{"id":2,"status":"archived"},{"id":3,"status":"active","archivedAt":"2026-01-01T00:00:00Z"}]}),
            vec![vec![]],
        ),
    ] {
        let insert = match provider {
            Provider::Knowbe4 => "INSERT INTO knowbe4_runs(workspace_id,base_url,trigger,started_at,finished_at,outcome,complete,check_id,receipt)
                VALUES ($1,'test','scheduled',now(),now(),'passed',true,'check',$2)".to_owned(),
            Provider::Sentry | Provider::Notion | Provider::Zendesk => format!("INSERT INTO {}_runs(workspace_id,target,trigger,started_at,finished_at,outcome,complete,check_id,receipt)
                VALUES ($1,'test','scheduled',now(),now(),'passed',true,'check',$2)", provider.as_str()),
            // Incomplete for a test that needs more than the members, whose list is whole.
            Provider::Anthropic | Provider::Doppler => format!("INSERT INTO {}_runs(workspace_id,target,trigger,started_at,finished_at,outcome,complete,check_ids,receipt)
                VALUES ($1,'test','scheduled',now(),now(),'insufficient_evidence',false,'{{a,b}}',$2)", provider.as_str()),
            _ => {
                let key = if matches!(provider, Provider::MongodbAtlas) {"target_id"} else {"target"};
                format!("INSERT INTO {}_runs(workspace_id,{key},trigger,started_at,finished_at,complete,checks,receipt)
                    VALUES ($1,'test','scheduled',now(),now(),true,'[]',$2)",provider.as_str())
            }
        };
        sqlx::query(sqlx::AssertSqlSafe(insert))
            .bind(&fixture.workspace)
            .bind(json!({"inputs":inputs}))
            .execute(&mut *db)
            .await
            .unwrap();
        if matches!(provider, Provider::Anthropic | Provider::Doppler) {
            // What the connector records when only the read beside the members was refused.
            use open_compliance_connectors::connector_contract::{CoverageReason, health};
            let change = health::HealthChange {
                state: health::HealthState::Degraded,
                reason: Some(CoverageReason::MissingPermission),
            };
            health::record_change(&mut db, &fixture.workspace, provider, change)
                .await
                .unwrap();
        }
        let reader = Reader::open(
            &mut db,
            &fixture.workspace,
            provider,
            Some(vec!["test".into()]),
            false,
        )
        .await
        .unwrap()
        .unwrap();
        let receipt = reader
            .receipt(&mut db, &fixture.workspace)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reader.source.collected_at, Some(receipt.fetched_at));
        assert_eq!(
            reader.source.expires_at,
            Some(receipt.fetched_at + chrono::Duration::days(7))
        );
        // A second factor the system does not report, or leaves to single sign-on, stays unknown.
        let expected_mfa = match provider {
            Provider::Sentry | Provider::Doppler => vec![Some(false), None],
            Provider::Zendesk => vec![Some(true), None],
            _ => vec![None],
        };
        assert_eq!(
            receipt.rows.iter().map(|r| r.mfa).collect::<Vec<_>>(),
            expected_mfa,
            "{provider:?}"
        );
        assert_eq!(
            receipt
                .rows
                .into_iter()
                .map(|r| r.roles)
                .collect::<Vec<_>>(),
            expected_roles,
            "{provider:?}"
        );
    }

    // Members read before the source stopped answering are no list.
    sqlx::query(
        "INSERT INTO doppler_runs(workspace_id,target,trigger,started_at,finished_at,outcome,complete,check_ids,receipt)
         SELECT workspace_id,target,trigger,now(),now(),outcome,complete,check_ids,
                jsonb_set(receipt,'{inputs,source_error}','\"rate_limited\"')
         FROM doppler_runs WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&mut *db)
    .await
    .unwrap();
    // Nor are those read before the settings came to name an account that may be another one.
    sqlx::query(
        "INSERT INTO connector_settings_removals (workspace_id, provider, restored_at)
         VALUES ($1, 'notion', statement_timestamp())",
    )
    .bind(&fixture.workspace)
    .execute(&mut *db)
    .await
    .unwrap();
    for provider in [Provider::Doppler, Provider::Notion] {
        let reader = Reader::open(
            &mut db,
            &fixture.workspace,
            provider,
            Some(vec!["test".into()]),
            false,
        )
        .await
        .unwrap()
        .unwrap();
        let receipt = reader.receipt(&mut db, &fixture.workspace).await.unwrap();
        assert!(receipt.is_none(), "{provider:?}");
    }
}

/// The reviewer of a system reads and decides its accounts and cannot sign the review off; the
/// review's reviewer has only the systems without a reviewer of their own.
async fn system_reviewers_decide_only_their_system(fixture: &Fixture, detail: &Value) {
    let review = detail["review"]["id"].as_str().unwrap();
    let path = format!("{REVIEWS}/{review}");
    let account = account_id(detail, "lena-fischer");
    let (status, body) = call(&fixture.app, &path, Some(&fixture.dana), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accounts"], json!([]));
    assert_eq!(body["allAccounts"], false);
    let (status, body) = fixture
        .decide(&fixture.dana, "dana", review, &account, "keep", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = fixture
        .keep(&fixture.dana, "dana", review, &[&account])
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = call(
        &fixture.app,
        &format!("{path}/export"),
        Some(&fixture.dana),
        Some(json!({ "workspaceId": fixture.workspace, "memberId": "dana" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(fixture.work(&fixture.dana).await.is_empty());
    assert_eq!(fixture.work(&fixture.omar).await.len(), 1);
    marks_who_left(fixture, &path).await;
    let (status, body) = fixture
        .decide(&fixture.omar, "omar", review, &account, "keep", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accounts"].as_array().unwrap().len(), 5);

    let presets = |presets: &'static [Preset]| {
        sqlx::query(
            "UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1 AND member_id = 'omar'",
        )
        .bind(fixture.workspace.clone())
        .bind(presets)
        .execute(&fixture.pool)
    };
    presets(&[Preset::ComplianceManager]).await.unwrap();
    let (status, body) = fixture.sign_off(&fixture.omar, "omar", review).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_review_signer_is_reviewer");
    presets(&[Preset::Contributor]).await.unwrap();

    // Priya decided here too, and the one manager who had not leaves. Everyone reads that somebody
    // who took part will sign, but only those who read the whole review learn who left.
    let other = account_id(detail, "tomas-berg");
    let (status, body) = fixture
        .decide(
            &fixture.priya,
            "priya",
            review,
            &other,
            "revoke",
            Some("Access is not needed."),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    member(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "lena",
        "Lena Brandt",
        &[Preset::ComplianceManager],
    )
    .await;
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'lena'")
        .bind(&fixture.workspace)
        .execute(&fixture.pool)
        .await
        .unwrap();
    for (cookie, names) in [(&fixture.priya, 1), (&fixture.dana, 0)] {
        let (status, body) = call(&fixture.app, &path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["participantSigns"], true);
        assert_eq!(body["formerManagers"].as_array().unwrap().len(), names);
    }
}

/// An account is marked while its one owner has left or has a last day in the HR system. Only those who
/// may read the people records learn the day, and only they learn what the HR system alone says.
async fn marks_who_left(fixture: &Fixture, path: &str) {
    let marks = async |cookie: &str, account: &str| {
        let (status, body) = call(&fixture.app, path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let accounts = body["accounts"].as_array().unwrap();
        let found = accounts.iter().find(|a| a["account"] == account).unwrap();
        found["departure"].clone()
    };
    let run = async |sql: &'static str| {
        sqlx::query(sql)
            .bind(&fixture.workspace)
            .execute(&fixture.pool)
            .await
            .unwrap();
    };
    let today = fixture.today().await;
    run("INSERT INTO policy_directory_people (workspace_id, display_name, email, active, left_on, left_at)
         VALUES ($1, 'Lena Fischer', 'Lena-Fischer', false, (statement_timestamp() AT TIME ZONE 'UTC')::date, statement_timestamp())")
        .await;
    let left = json!({ "state": "left", "lastDay": today, "hrActive": false });
    let day_hidden = json!({ "state": "left", "lastDay": null, "hrActive": false });
    assert_eq!(marks(&fixture.priya, "lena-fischer").await, left);
    assert_eq!(marks(&fixture.omar, "lena-fischer").await, day_hidden);

    // Somebody who works here has the address too, so the account is theirs.
    fixture.add_person("Lena Again", "lena-fischer").await;
    assert_eq!(marks(&fixture.priya, "lena-fischer").await, Value::Null);
    // Of two people who left, nobody knows whose it is.
    run("UPDATE policy_directory_people SET active = false, left_on = current_date, left_at = statement_timestamp()
         WHERE workspace_id = $1 AND display_name = 'Lena Again'")
        .await;
    assert_eq!(marks(&fixture.priya, "lena-fischer").await, Value::Null);
    run("DELETE FROM policy_directory_people WHERE workspace_id = $1 AND display_name = 'Lena Again'")
        .await;
    assert_eq!(marks(&fixture.priya, "lena-fischer").await, left);

    let hr = async |status: &str, last_day: Option<chrono::NaiveDate>, days_old: i32| {
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             SELECT $1, 'personio', read_at, true, jsonb_build_object(
                 'complete', true, 'asOf', read_at, 'people', jsonb_build_array(jsonb_build_object(
                     'id', '1', 'status', $2::text, 'sourceStatus', $2::text, 'startDate', '2020-01-01',
                     'endDate', $3::date, 'workEmail', 'lena-fischer')))
             FROM (SELECT statement_timestamp() - make_interval(days => $4) AS read_at) moment
             ON CONFLICT (workspace_id, provider)
             DO UPDATE SET as_of = EXCLUDED.as_of, roster = EXCLUDED.roster",
        )
        .bind(&fixture.workspace)
        .bind(status)
        .bind(last_day)
        .bind(days_old)
        .execute(&fixture.pool)
        .await
        .unwrap();
    };
    let today: chrono::NaiveDate = today.parse().unwrap();
    let earlier = today - chrono::Days::new(2);
    let later = today + chrono::Days::new(30);
    hr("active", None, 0).await;
    assert_eq!(marks(&fixture.priya, "lena-fischer").await, left);
    // An HR system that lags behind takes no mark off, and only administrators read that it does.
    run("UPDATE policy_directory_people SET left_on = left_on - 1, left_at = left_at - interval '1 day'
         WHERE workspace_id = $1 AND display_name = 'Lena Fischer'")
        .await;
    assert_eq!(
        marks(&fixture.priya, "lena-fischer").await,
        json!({ "state": "left", "lastDay": today - chrono::Days::new(1), "hrActive": true })
    );
    assert_eq!(marks(&fixture.omar, "lena-fischer").await, day_hidden);
    // Nobody keeps the access of a leaver together with other accounts.
    let review = path.strip_prefix(REVIEWS).unwrap().trim_matches('/');
    let (_, body) = call(&fixture.app, path, Some(&fixture.omar), None).await;
    let both = ["lena-fischer", "tomas-berg"].map(|account| account_id(&body, account));
    let both = both.each_ref().map(String::as_str);
    let (status, body) = fixture.keep(&fixture.omar, "omar", review, &both).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "access_review_person_left");

    // The people records say that they work here. What the HR system says is for administrators.
    run(
        "UPDATE policy_directory_people SET active = true, left_on = NULL, left_at = NULL
         WHERE workspace_id = $1 AND display_name = 'Lena Fischer'",
    )
    .await;
    for (status, last_day, state) in [
        ("active", Some(later), "leaving"),
        ("active", Some(earlier), "last_day_passed"),
        ("leaver", Some(earlier), "left"),
        ("leaver", None, "left"),
    ] {
        hr(status, last_day, 0).await;
        assert_eq!(
            marks(&fixture.priya, "lena-fischer").await,
            json!({ "state": state, "lastDay": last_day, "hrActive": false })
        );
        assert_eq!(marks(&fixture.omar, "lena-fischer").await, Value::Null);
    }
    // A list this old says nothing, and only administrators are told.
    hr("leaver", Some(earlier), 8).await;
    for (cookie, told) in [(&fixture.priya, true), (&fixture.omar, false)] {
        assert_eq!(marks(cookie, "lena-fischer").await, Value::Null);
        let (_, body) = call(&fixture.app, path, Some(cookie), None).await;
        assert_eq!(body["leaversUnread"], told);
    }
    run("DELETE FROM hr_rosters WHERE workspace_id = $1").await;
    run("DELETE FROM policy_directory_people WHERE workspace_id = $1 AND display_name = 'Lena Fischer'")
        .await;
}

/// The list of accounts under People reads the same systems. An account counts as closed only when a
/// complete read of the same connection no longer lists it.
async fn the_list_of_accounts_closes_only_what_a_complete_read_leaves_out(
    fixture: &Fixture,
    state: &AppState,
    outsider: &str,
) {
    const ACCOUNTS: &str = "/api/program/accounts";
    let connections = super::live::Connections::of(
        crate::router::account_readers::registry,
        &axum::http::Extensions::new(),
    );
    let read = async |state: &AppState| {
        sqlx::query(
            "UPDATE system_account_sources SET next_read_at = statement_timestamp()
             WHERE workspace_id = $1",
        )
        .bind(&fixture.workspace)
        .execute(&fixture.pool)
        .await
        .unwrap();
        system_accounts::schedule::read_due(state, &connections, Some(&fixture.workspace))
            .await
            .unwrap();
    };
    let list = async |show: &str| {
        let path = format!("{ACCOUNTS}?show={show}");
        let (status, body) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    };
    let names = |page: &Value| -> Vec<String> {
        page["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|account| account["account"].as_str().unwrap().to_owned())
            .collect()
    };
    // An account the last read listed, which the system does not list now.
    let earlier = async |account: &str| {
        sqlx::query(
            "INSERT INTO system_accounts (workspace_id, provider, account_key, account, reach,
                 first_listed_at, last_listed_at)
             SELECT workspace_id, provider, $2, $2, 'unknown', read_at, read_at
             FROM system_account_sources WHERE workspace_id = $1",
        )
        .bind(&fixture.workspace)
        .bind(account)
        .execute(&fixture.pool)
        .await
        .unwrap();
    };

    read(state).await;
    let first = list("open").await;
    assert_eq!(first["total"], 5, "{first}");
    let account = |name: &str| {
        let accounts = first["accounts"].as_array().unwrap();
        accounts.iter().find(|a| a["account"] == name).unwrap()
    };
    assert_eq!(account("priya-shah")["reach"], "high");
    assert_eq!(account("lena-fischer")["mfa"], false);
    assert_eq!(account("lena-fischer")["person"], Value::Null);
    let (status, foreign) = call(&fixture.app, ACCOUNTS, Some(outsider), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (&foreign["accounts"], &foreign["sources"]),
        (&json!([]), &json!([]))
    );
    let (status, _) = call(&fixture.app, ACCOUNTS, Some(&fixture.dana), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A failed read closes nothing and says as of when the list is.
    earlier("gone").await;
    let (unreachable, server) =
        crate::github_tests::tests::review_connection(&fixture.workspace).await;
    server.abort();
    let _ = server.await;
    let mut offline = state.clone();
    offline.github = Some(std::sync::Arc::new(unreachable));
    read(&offline).await;
    let kept = list("open").await;
    assert_eq!(
        (&kept["total"], &kept["summary"]["ended"]),
        (&json!(6), &json!(0))
    );
    assert_eq!(kept["sources"][0]["failed"], true);
    assert_eq!(kept["sources"][0]["readAt"], first["sources"][0]["readAt"]);

    // One that a list did not show, and could not show to have ended, stays with the open ones.
    sqlx::query(
        "UPDATE system_accounts
         SET first_listed_at = first_listed_at - interval '1 day',
             last_listed_at = last_listed_at - interval '1 day'
         WHERE workspace_id = $1 AND account = 'gone'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let open = list("open").await;
    let open = open["accounts"].as_array().unwrap();
    let gone = open.iter().find(|a| a["account"] == "gone").unwrap();
    assert_eq!(gone["state"], "unlisted");
    let gone: i64 = sqlx::query_scalar(
        "INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account,
             reach, blocked, first_read_at, last_read_at, unlisted_since)
         SELECT workspace_id, provider, source.scope, 'gone', 'gone', 'unknown', false,
                account.last_listed_at, account.last_listed_at, source.read_at
         FROM system_accounts account JOIN system_account_sources source USING (workspace_id, provider)
         WHERE workspace_id = $1 AND account.account = 'gone' RETURNING id",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();

    // A complete one does, and an account still open for somebody who left is found by name.
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, display_name, email, active, left_on, left_at)
         VALUES ($1, 'Tomas Berg', 'tomas-berg', false, current_date, statement_timestamp())",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    // The one an erasure marked goes instead of being listed as closed.
    earlier("erased").await;
    sqlx::query(
        "UPDATE system_accounts SET erased_person_id =
             (SELECT id FROM policy_directory_people WHERE workspace_id = $1 AND email = 'tomas-berg')
         WHERE workspace_id = $1 AND account = 'erased'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    // Until now the system said that Priya was an ordinary member.
    sqlx::query(
        "UPDATE system_account_history SET roles = '{member}', reach = 'usual'
         WHERE workspace_id = $1 AND account = 'priya-shah'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    // And that Lena's account was somebody else's.
    sqlx::query(
        "UPDATE system_account_history SET display_name = 'Holder before'
         WHERE workspace_id = $1 AND account = 'lena-fischer'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    read(state).await;
    let ended = list("ended").await;
    assert_eq!(names(&ended), ["gone"]);
    let path = format!("{ACCOUNTS}/history/{gone}");
    let (_, gone) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
    let ended_at = &gone["entries"][0]["closedAt"];
    assert_eq!(*ended_at, ended["sources"][0]["readAt"], "{gone}");
    // The history keeps both roles and the reads the change lies between. The failed read left no
    // trace in it, and one that changed nothing only prolonged the entries of the others.
    let month = chrono::Utc::now().format("%Y-%m");
    let history = format!("{ACCOUNTS}/history");
    let path = format!("{history}?month={month}&show=high_access&q=priya-shah");
    let (status, admins) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
    assert_eq!(status, StatusCode::OK, "{admins}");
    assert_eq!(admins["total"], 1, "{admins}");
    let latest = &admins["accounts"][0];
    assert_eq!(latest["notBefore"], first["sources"][0]["readAt"]);
    assert_eq!(latest["firstReadAt"], ended["sources"][0]["readAt"]);
    assert_eq!(latest["current"], true);
    let entry = format!("{history}/{}", latest["id"].as_str().unwrap());
    let (status, both) = call(&fixture.app, &entry, Some(&fixture.priya), None).await;
    assert_eq!(status, StatusCode::OK, "{both}");
    assert_eq!(both["entries"][0], *latest);
    assert_eq!(both["entries"][1]["reach"], "usual");
    assert_eq!(both["entries"][1]["changedBy"], latest["firstReadAt"]);
    assert_eq!(both["gaps"], json!([]));
    // An account given to somebody else keeps the earlier name in the earlier entry.
    let path = format!("{history}?month={month}&q=holder%20before");
    let (_, before) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
    assert_eq!(before["total"], 1, "{before}");
    assert_eq!(before["accounts"][0]["current"], false);
    let path = format!("{history}?month={month}");
    let (_, foreign) = call(&fixture.app, &path, Some(outsider), None).await;
    assert_eq!(
        (&foreign["accounts"], &foreign["systems"]),
        (&json!([]), &json!([]))
    );
    let foreign = call(&fixture.app, &entry, Some(outsider), None).await;
    let missing = format!("{history}/{}", i64::MAX);
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(
        foreign,
        call(&fixture.app, &missing, Some(outsider), None).await
    );
    assert_eq!(ended["accounts"][0]["state"], "closed");
    assert_eq!(
        ended["accounts"][0]["endedAt"],
        ended["sources"][0]["readAt"]
    );
    let left = list("left").await;
    assert_eq!(names(&left), ["tomas-berg"]);
    assert_eq!(left["accounts"][0]["person"]["displayName"], "Tomas Berg");
    // Their own page lists that account and nobody else's.
    let record = fixture.person_record("Tomas Berg").await;
    assert_eq!(record["systemAccounts"], left["accounts"]);
    // Once somebody else who left had the same address, it is neither's, and the page says why.
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, display_name, email, active, left_on, left_at)
         VALUES ($1, 'Tomas Berg again', 'tomas-berg', false, current_date, statement_timestamp())",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let record = fixture.person_record("Tomas Berg").await;
    assert_eq!(
        (&record["systemAccounts"], &record["sharedEmail"]),
        (&json!([]), &json!(true))
    );
    // Nor does a past month say whose it was, unless only one of them worked here then.
    let path = format!("{history}?month={month}&q=tomas-berg");
    let (_, past) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
    assert_eq!(past["accounts"][0]["severalPeople"], true, "{past}");
    sqlx::query(
        "UPDATE policy_directory_people
         SET active = true, left_on = NULL, left_at = NULL,
             joined_on = current_date + 1, joined_on_known = true
         WHERE workspace_id = $1 AND display_name = 'Tomas Berg again'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (_, past) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
    let holder = &past["accounts"][0]["person"]["displayName"];
    assert_eq!(holder, "Tomas Berg", "{past}");
    // Who starts on the 1st was not here in the month before, though the account was still listed then.
    let first_of_month = chrono::Datelike::with_day(&chrono::Utc::now().date_naive(), 1).unwrap();
    for statement in [
        "UPDATE policy_directory_people SET joined_on = $2
         WHERE workspace_id = $1 AND display_name = 'Tomas Berg again'",
        "UPDATE system_account_history SET first_read_at = $2::date - 40
         WHERE workspace_id = $1 AND account = 'tomas-berg'",
    ] {
        sqlx::query(statement)
            .bind(&fixture.workspace)
            .bind(first_of_month)
            .execute(&fixture.pool)
            .await
            .unwrap();
    }
    let month_before = (first_of_month - chrono::Days::new(1)).format("%Y-%m");
    let path = format!("{history}?month={month_before}&q=tomas-berg");
    let (_, past) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
    let holder = &past["accounts"][0]["person"]["displayName"];
    assert_eq!(holder, "Tomas Berg", "{past}");
    sqlx::query(
        "UPDATE policy_directory_people SET email = NULL
         WHERE workspace_id = $1 AND display_name = 'Tomas Berg again'",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();

    // Settings that may name another account hide the earlier list, and what only it named did not
    // lose access.
    earlier("elsewhere").await;
    sqlx::query(
        "INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account,
             reach, blocked, first_read_at, last_read_at)
         SELECT workspace_id, provider, scope, 'elsewhere', 'elsewhere', 'unknown', false, read_at, read_at
         FROM system_account_sources WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_settings_removals (workspace_id, provider, restored_at)
         SELECT workspace_id, provider, statement_timestamp()
         FROM system_account_sources WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let hidden = list("open").await;
    assert_eq!(hidden["accounts"], json!([]));
    assert_eq!(hidden["sources"][0]["readAt"], Value::Null);
    read(state).await;
    assert_eq!(list("open").await["total"], 5);
    assert_eq!(names(&list("ended").await), ["gone"]);
    // The history says that it is not read any more, not that it ended.
    let path = format!("{history}?month={month}&q=elsewhere");
    let (_, unread) = call(&fixture.app, &path, Some(&fixture.priya), None).await;
    let entry = &unread["accounts"][0];
    assert_eq!(entry["changedBy"], Value::Null, "{unread}");
    assert_eq!(unread["unread"][0]["since"], entry["unreadSince"]);
    assert_eq!(unread["unread"][0]["accounts"], 1);

    // Everybody in Azure is moved into a group whose members are unknown: nobody's access ended, and
    // nobody vanishes. Once no such group is left, a missing account is closed, also by an empty list.
    // The same holds while a project is left out of a Google Cloud organization.
    let cloud = CloudList::default();
    let mut extensions = axum::http::Extensions::new();
    extensions.insert(cloud.clone());
    let connections = super::live::Connections::of(|e| Box::new(CloudList::of(e)), &extensions);
    for (target, listed, kept) in [
        (
            AZURE,
            vec!["lena", "omar"],
            vec![("lena", false), ("omar", false)],
        ),
        (
            AZURE,
            vec!["group:staff"],
            vec![("group:staff", false), ("lena", false), ("omar", false)],
        ),
        (AZURE, vec!["omar"], vec![("lena", true), ("omar", false)]),
        (AZURE, vec![], vec![("lena", true), ("omar", true)]),
        (
            "organizations/1",
            vec!["ali", "omar"],
            vec![("ali", false), ("omar", false)],
        ),
        (
            "organizations/1,projects/trial",
            vec!["omar"],
            vec![("ali", false), ("omar", false)],
        ),
        (
            "organizations/1",
            vec!["omar"],
            vec![("ali", true), ("omar", false)],
        ),
    ] {
        *cloud.0.lock().unwrap() = (target, listed);
        let provider = CloudList::provider(target).as_str();
        sqlx::query(
            "UPDATE system_account_sources SET next_read_at = statement_timestamp()
             WHERE workspace_id = $1 AND provider = $2",
        )
        .bind(&fixture.workspace)
        .bind(provider)
        .execute(&fixture.pool)
        .await
        .unwrap();
        system_accounts::schedule::read_due(state, &connections, Some(&fixture.workspace))
            .await
            .unwrap();
        let rows: Vec<(String, bool)> = sqlx::query_as(
            "SELECT account, closed_at IS NOT NULL FROM system_accounts
             WHERE workspace_id = $1 AND provider = $2 ORDER BY account",
        )
        .bind(&fixture.workspace)
        .bind(provider)
        .fetch_all(&fixture.pool)
        .await
        .unwrap();
        let rows: Vec<_> = rows
            .iter()
            .map(|(name, closed)| (name.as_str(), *closed))
            .collect();
        assert_eq!(rows, kept, "{target}");
    }
    // The history tells the same: the group is gone from the list, and only Lena's access and Omar's
    // later one are known to have ended.
    let entries: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT account, unlisted_since IS NOT NULL, closed_at IS NOT NULL, unread_since IS NOT NULL
         FROM system_account_history
         WHERE workspace_id = $1 AND provider = 'azure' ORDER BY account, first_read_at",
    )
    .bind(&fixture.workspace)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(
        entries,
        [
            ("group:staff".to_owned(), true, false, false),
            ("lena".to_owned(), true, true, false),
            ("omar".to_owned(), true, false, false),
            ("omar".to_owned(), false, false, false),
        ]
    );
}

const AZURE: &str = "tenant/subscription";

/// A Google Cloud or Azure connection: what it reads, and the accounts it lists.
#[derive(Clone, Default)]
struct CloudList(Arc<std::sync::Mutex<(&'static str, Vec<&'static str>)>>);

impl CloudList {
    fn of(extensions: &axum::http::Extensions) -> Self {
        extensions.get().cloned().unwrap_or_default()
    }

    fn provider(target: &str) -> Provider {
        if target == AZURE {
            Provider::Azure
        } else {
            Provider::GoogleCloud
        }
    }
}

impl Inventory for CloudList {
    fn target<'a>(
        &'a self,
        _: &'a mut sqlx::PgConnection,
        _: &'a str,
        provider: Provider,
    ) -> Target<'a> {
        let target = self.0.lock().unwrap().0;
        let is_connected = provider == Self::provider(target);
        Box::pin(async move { Ok(is_connected.then(|| target.to_owned())) })
    }

    fn read<'a>(&'a self, _: &'a PgPool, _: &'a str, _: Provider) -> Read<'a> {
        let listed = self.0.lock().unwrap().1.clone();
        let rows = listed.into_iter().map(|account| ReviewIdentity {
            account: account.to_owned(),
            members_unnamed: account.starts_with("group:"),
            ..Default::default()
        });
        Box::pin(std::future::ready(Ok(Some(rows.collect()))))
    }
}

/// A due schedule starts one review, however often it is looked at; when the accounts cannot be
/// read it starts none and tells program management once.
async fn a_repeating_review_starts_again_with_the_same_systems_and_reviewers(
    fixture: &Fixture,
    state: &AppState,
    server: tokio::task::JoinHandle<()>,
) {
    let connections = super::live::Connections::of(
        crate::router::account_readers::registry,
        &axum::http::Extensions::new(),
    );
    let look_twice_when_due = async || {
        sqlx::query(
            "UPDATE access_review_schedules
             SET first_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 40,
                 next_on = (statement_timestamp() AT TIME ZONE 'UTC')::date
             WHERE workspace_id = $1",
        )
        .bind(&fixture.workspace)
        .execute(&fixture.pool)
        .await
        .unwrap();
        for _ in 0..2 {
            super::schedule::start_due(state, &connections, Some(&fixture.workspace))
                .await
                .unwrap();
        }
        let (status, body) = call(&fixture.app, REVIEWS, Some(&fixture.priya), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["reviews"].as_array().unwrap().clone()
    };

    let reviews = look_twice_when_due().await;
    assert_eq!(reviews.len(), 2, "{reviews:?}");
    for field in [
        "systemName",
        "sourceNote",
        "dueOn",
        "reviewer",
        "systemReviewers",
        "accountCount",
    ] {
        assert_eq!(reviews[0][field], reviews[1][field], "{field}");
    }
    assert_eq!(reviews[0]["decidedCount"], 0);
    assert_eq!(fixture.told("access_review_assigned").await.len(), 2);

    server.abort();
    let _ = server.await;
    assert_eq!(look_twice_when_due().await.len(), 2);
    assert_eq!(
        fixture.told("access_review_not_started").await,
        [json!({ "kind": "capability", "name": "program_management" })]
    );

    let schedules = format!("{REVIEWS}/schedules");
    let (status, body) = call(&fixture.app, &schedules, Some(&fixture.priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["schedules"][0]["failedProviders"], json!(["github"]));

    // Nor does a review start in which there is nobody to decide on: it could never be signed off.
    sqlx::query(
        "UPDATE access_review_schedules
         SET providers = '{google_cloud}', system_reviewers = '{}', failed_providers = NULL, failed_at = NULL
         WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let nobody = CloudList::default();
    nobody.0.lock().unwrap().0 = "organizations/1";
    let mut extensions = axum::http::Extensions::new();
    extensions.insert(nobody);
    let empty = super::live::Connections::of(|e| Box::new(CloudList::of(e)), &extensions);
    super::schedule::start_due(state, &empty, Some(&fixture.workspace))
        .await
        .unwrap();
    let (_, body) = call(&fixture.app, &schedules, Some(&fixture.priya), None).await;
    assert_eq!(
        body["schedules"][0]["failedProviders"],
        json!(["google_cloud"])
    );
    let (_, body) = call(&fixture.app, REVIEWS, Some(&fixture.priya), None).await;
    assert_eq!(body["reviews"].as_array().unwrap().len(), 2);

    // A start that fails for any other reason is announced once too: here the database refuses the
    // review of a schedule nobody created.
    sqlx::query(
        "UPDATE access_review_schedules
         SET source = 'workspace_members', providers = '{}', system_reviewers = '{}',
             created_by_member_id = ' ', failed_providers = NULL, failed_at = NULL,
             next_on = next_on - 1
         WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    for _ in 0..2 {
        super::schedule::start_due(state, &connections, Some(&fixture.workspace))
            .await
            .unwrap();
        sqlx::query(
            "UPDATE access_review_schedules SET failed_at = failed_at - interval '2 hours'
             WHERE workspace_id = $1",
        )
        .bind(&fixture.workspace)
        .execute(&fixture.pool)
        .await
        .unwrap();
    }
    assert_eq!(fixture.told("access_review_not_started").await.len(), 2);
    let (_, body) = call(&fixture.app, &schedules, Some(&fixture.priya), None).await;
    assert_eq!(body["schedules"][0]["failed"], true, "{body}");
    assert_eq!(body["schedules"][0]["failedProviders"], json!([]));
    let id = body["schedules"][0]["id"].as_str().unwrap().to_owned();
    let other = format!("{}-manager", fixture.workspace);
    let manager = [Preset::ComplianceManager];
    let outsider = member(
        &fixture.pool,
        &fixture.app,
        &other,
        "priya",
        "Priya",
        &manager,
    )
    .await;
    let stop = async |cookie: &str, workspace: &str, id: &str| {
        call(
            &fixture.app,
            &format!("{schedules}/{id}/stop"),
            Some(cookie),
            Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
        )
        .await
    };
    let foreign = stop(&outsider, &other, &id).await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign, stop(&outsider, &other, "999999999").await);
    let (status, body) = stop(&fixture.priya, &fixture.workspace, &id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["schedules"], json!([]));
    assert_eq!(look_twice_when_due().await.len(), 2);

    // The trail tells the member's start from the schedule's, and says once that each happened.
    let trail: Vec<(String, String)> = sqlx::query_as(
        "SELECT event.kind, event.member_id FROM access_events event
         JOIN access_reviews review
           ON (review.workspace_id, review.id) = (event.workspace_id, event.access_review_id)
         WHERE event.workspace_id = $1 AND review.schedule_id = $2::text::bigint ORDER BY event.id",
    )
    .bind(&fixture.workspace)
    .bind(&id)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    let expected = [
        ("access_review_started", "priya"),
        ("access_review_repeat_started", "priya"),
        ("access_review_started", "system"),
        ("access_review_repeat_stopped", "priya"),
    ];
    assert_eq!(
        trail,
        expected.map(|(kind, member)| (kind.to_owned(), member.to_owned()))
    );
}

async fn connected_accounts_freeze_all_pages_and_retries_never_recollect() {
    let mut fixture = fixture().await;
    let (connection, server) =
        crate::github_tests::tests::review_connection(&fixture.workspace).await;
    let state = AppState {
        pool: fixture.pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: Some(std::sync::Arc::new(connection)),
    };
    fixture.app = crate::app(state.clone(), Path::new("unused"));
    let path = "/api/access-reviews/sources";
    let (_, sources) = call(&fixture.app, path, Some(&fixture.priya), None).await;
    assert_eq!(sources["providers"], json!(["github"]));
    assert_eq!(sources["systems"][0]["provider"], "github");
    let other = sign_in(
        &fixture.pool,
        &fixture.app,
        &format!("{}-other", fixture.workspace),
        "other",
        Role::Operator,
    )
    .await;
    let (status, foreign) = call(&fixture.app, path, Some(&other), None).await;
    assert_eq!(status, StatusCode::OK, "{foreign}");
    assert_eq!(foreign["systems"], json!([]));
    the_list_of_accounts_closes_only_what_a_complete_read_leaves_out(&fixture, &state, &other)
        .await;
    let (status, failure) = fixture
        .start(
            "live",
            json!({
                "source": "connected", "providers": ["github", "okta"]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::FAILED_DEPENDENCY, "{failure}");
    assert_eq!(failure["failedSources"], json!(["okta"]));

    let due_on: String =
        sqlx::query_scalar("SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + 14)::text")
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
    let input = json!({
        "source": "connected", "providers": ["github"], "systemReviewers": {"github": "omar"},
        "repeat": "monthly", "dueOn": due_on,
    });
    let (status, detail) = fixture.start("live", input.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{detail}");
    system_reviewers_decide_only_their_system(&fixture, &detail).await;
    let detail = {
        let path = format!("{REVIEWS}/{}", detail["review"]["id"].as_str().unwrap());
        call(&fixture.app, &path, Some(&fixture.priya), None)
            .await
            .1
    };
    a_repeating_review_starts_again_with_the_same_systems_and_reviewers(&fixture, &state, server)
        .await;
    let rows = detail["accounts"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .all(|row| row["provider"] == "github" && row["fetchedAt"].is_string())
    );
    let owner = rows.iter().find(|r| r["account"] == "priya-shah").unwrap();
    assert_eq!(owner["groups"], json!(["Owner"]));
    let outside = rows
        .iter()
        .find(|r| r["account"] == "lena-fischer")
        .unwrap();
    assert_eq!(outside["mfa"], false);
    assert!(
        sqlx::query("UPDATE access_review_accounts SET mfa = NOT mfa WHERE workspace_id = $1")
            .bind(&fixture.workspace)
            .execute(&fixture.pool)
            .await
            .is_err()
    );
    let (status, replay) = fixture.start("live", input).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["accounts"], detail["accounts"]);

    // The example can fill only an absent configuration, never replace a real account list.
    use open_compliance_connectors::{
        connector_contract::Provider,
        connector_inventory::{Health, RunCoverage, accounts::Reader},
    };
    let mut db = fixture.pool.acquire().await.unwrap();
    for provider in [Provider::Okta, Provider::Entra, Provider::Aws] {
        let real = Reader::open(
            &mut db,
            access::WORKSPACE,
            provider,
            Some(vec!["tenant".into()]),
            true,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!real.example);
        assert!(real.example_accounts().is_none());
    }
    for (workspace, enabled) in [
        (fixture.workspace.as_str(), true),
        (access::WORKSPACE, false),
    ] {
        assert!(
            Reader::open(&mut db, workspace, Provider::Okta, None, enabled)
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut example = Reader::open(&mut db, access::WORKSPACE, Provider::Vercel, None, true)
        .await
        .unwrap()
        .unwrap();
    assert!(example.example);
    assert!(example.source.expires_at.is_none());
    assert!(!example.source.expired);
    let seeded = chrono::Utc::now() - chrono::Duration::days(8);
    example.source.collected_at = Some(seeded);
    assert!(
        example
            .current(&mut db, access::WORKSPACE, seeded)
            .await
            .unwrap()
    );
    for (health, coverage, available) in [
        (Health::Healthy, Some(RunCoverage::Complete), true),
        (Health::Healthy, Some(RunCoverage::Incomplete), false),
        (Health::Healthy, None, false),
        (Health::Degraded, Some(RunCoverage::Complete), false),
        (Health::Failing, Some(RunCoverage::Complete), false),
    ] {
        example.source.health = health;
        example.source.coverage = coverage;
        assert_eq!(example.example_accounts().is_some(), available);
    }
}

async fn connected_identities_cannot_decide_or_complete_their_own_access() {
    use open_compliance_connectors::test_settings::{self, Change, Value as SettingValue};
    use open_compliance_github::github_tests::linked_people;
    let mut f = fixture().await;
    let (connection, server) = crate::github_tests::tests::review_connection(&f.workspace).await;
    f.app = crate::app(
        AppState {
            pool: f.pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: Some(std::sync::Arc::new(connection)),
        },
        Path::new("unused"),
    );
    let mut tx = f.pool.begin().await.unwrap();
    test_settings::change(
        &mut tx,
        &f.workspace,
        linked_people::PARAMETERS.rule_id,
        &linked_people::ACCOUNT_LINKS,
        Change::Operator {
            value: SettingValue::Names {
                names: vec!["priya-shah:dana@example.com".to_owned()],
            },
        },
        "priya",
    )
    .await
    .unwrap()
    .unwrap();
    sqlx::query(
        "INSERT INTO oidc_identities(workspace_id,issuer,subject,member_id)
                 VALUES ($1,'https://login.example.test','2','dana')",
    )
    .bind(&f.workspace)
    .execute(&mut *tx)
    .await
    .unwrap();
    // A user of an added AWS account is listed after the account's name and is still the member.
    let named = "Production (AWS account 444455556666): Dana";
    let identities = [open_compliance_connectors::ReviewIdentity {
        account: named.to_owned(),
        user_name: Some("Dana".to_owned()),
        ..Default::default()
    }];
    let linked = open_compliance_audit::access_reviews::live::linked_members(
        &mut tx,
        &f.workspace,
        &identities,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();
    assert_eq!(linked[named], ["dana"]);
    tx.commit().await.unwrap();
    let input = json!({"source":"connected","providers":["github"]});
    let (a, b) = tokio::join!(
        f.start("identity", input.clone()),
        f.start("identity", input.clone())
    );
    server.abort();
    let ((created, detail), (repeated, replay)) = if a.0 == StatusCode::CREATED {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(created, StatusCode::CREATED, "{detail}");
    assert_eq!(repeated, StatusCode::OK, "{replay}");
    assert_eq!(detail["review"]["id"], replay["review"]["id"]);
    // The member's own record shows the roles the connected system stated for their account.
    let (status, _) = call(&f.app, PEOPLE, Some(&f.priya), None).await;
    assert_eq!(status, StatusCode::OK);
    let record = f.person_record("Dana Okafor").await;
    let accounts = record["accounts"].as_array().unwrap();
    let owner = accounts.iter().find(|a| a["account"] == "priya-shah");
    assert_eq!(owner.unwrap()["groups"], json!(["Owner"]));
    let review = detail["review"]["id"].as_str().unwrap();
    let today = f.today().await;
    let mut unlinked = Vec::new();
    for row in detail["accounts"].as_array().unwrap() {
        let account = row["id"].as_str().unwrap();
        let (status, body) = f
            .decide(&f.dana, "dana", review, account, "keep", None)
            .await;
        if matches!(row["account"].as_str(), Some("priya-shah" | "tomas-berg")) {
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body["error"], "access_review_own_account");
            let (status, body) = f
                .decide(
                    &f.priya,
                    "priya",
                    review,
                    account,
                    "change",
                    Some("Limit access"),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        } else {
            assert_eq!(status, StatusCode::OK, "{body}");
            unlinked.push(account);
        }
    }
    let lena = member(
        &f.pool,
        &f.app,
        &f.workspace,
        "lena",
        "Lena",
        &[Preset::ComplianceManager],
    )
    .await;
    let latest = f.latest_decision_at(&lena, review).await;
    let sign = json!({"workspaceId":f.workspace,"memberId":"lena","confirmedKeepIds":unlinked,"expectedLatestDecisionAt":latest});
    let path = format!("{REVIEWS}/{review}/sign-off");
    assert_eq!(
        call(&f.app, &path, Some(&lena), Some(sign.clone())).await.0,
        StatusCode::CONFLICT
    );
    for login in ["priya-shah", "tomas-berg"] {
        for (actor, cookie, expected) in [
            ("dana", &f.dana, StatusCode::FORBIDDEN),
            ("priya", &f.priya, StatusCode::OK),
        ] {
            let (status,body)=call(&f.app,&format!("{REVIEWS}/{review}/changes"),Some(cookie),Some(json!({
                "workspaceId":f.workspace,"memberId":actor,"accountId":account_id(&detail,login),
                "changedOn":today,"reference":"CHG-42"
            }))).await;
            assert_eq!(status, expected, "{body}");
        }
    }
    assert_eq!(
        f.sign_off(&lena, "lena", review).await.0,
        StatusCode::CONFLICT
    );
    // A sign-off that names no decision, or an older one than the newest, is refused.
    for (expected, status, code) in [
        (
            Value::Null,
            StatusCode::BAD_REQUEST,
            "expected_latest_decision_at_required",
        ),
        (
            json!("2026-01-01T00:00:00Z"),
            StatusCode::CONFLICT,
            "revision_changed",
        ),
    ] {
        let mut stale = sign.clone();
        stale["expectedLatestDecisionAt"] = expected;
        let (refused, body) = call(&f.app, &path, Some(&lena), Some(stale)).await;
        assert_eq!((refused, &body["error"]), (status, &json!(code)), "{body}");
    }
    let (status, body) = call(&f.app, &path, Some(&lena), Some(sign)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
