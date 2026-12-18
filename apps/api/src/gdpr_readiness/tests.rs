use std::path::Path;

use axum::{Router, http::StatusCode};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

const READINESS: &str = "/api/gdpr/readiness";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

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

struct Fixture {
    app: Router,
    participant: String,
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let app = router(&pool);
    sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "sam", Role::Participant).await;
    Fixture { app, participant }
}

impl Fixture {}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn participants_and_signed_out_callers_cannot_read_the_overview() {
    let f = fixture().await;
    let (status, body) = call(&f.app, READINESS, Some(&f.participant), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "role_not_allowed");
    let (status, _) = call(&f.app, READINESS, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
