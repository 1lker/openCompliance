use std::path::Path;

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
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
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
        let mut payload = json!({
            "workspaceId": self.workspace,
            "memberId": member,
            "accountId": account,
            "decision": decision,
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

    async fn sign_off(&self, cookie: &str, member: &str, review: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{REVIEWS}/{review}/sign-off"),
            Some(cookie),
            Some(json!({ "workspaceId": self.workspace, "memberId": member })),
        )
        .await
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
    assert_eq!(priya["role"], "Administrator, Compliance manager");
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

    // A pasted account whose identifier is a member's contact email is that member's own.
    let (status, pasted) = fixture
        .start(
            "own-pasted",
            json!({
                "source": "pasted_list",
                "sourceNote": "IAM users export, 3 Jan 2027",
                "accounts": [
                    { "account": "DANA@example.com", "displayName": "Dana", "role": "Admin" },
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_review_is_signed_off_only_when_complete_and_then_never_changes() {
    let fixture = fixture().await;
    let detail = fixture.start_members("sign-off").await;
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    let (omar, priya) = (account_id(&detail, "omar"), account_id(&detail, "priya"));
    let dana = account_id(&detail, "dana");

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

    // An open removal holds it too, and only a revoked account has a removal.
    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &review).await;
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

    let (status, body) = fixture.sign_off(&fixture.priya, "priya", &review).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["review"]["status"], "completed");
    assert_eq!(body["review"]["signedOffBy"]["id"], "priya");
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_reviewer_reads_only_their_reviews_and_another_workspace_reads_none() {
    let fixture = fixture().await;
    let detail = fixture.start_members("scope").await;
    let review = detail["review"]["id"].as_str().unwrap().to_owned();
    let path = format!("{REVIEWS}/{review}");

    let (status, body) = call(&fixture.app, REVIEWS, Some(&fixture.dana), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(body["canStart"], false);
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
