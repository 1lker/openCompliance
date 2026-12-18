//! Route tests for the shipped starter vendor catalog (`GET /api/vendors/catalog`).

use super::*;

const CATALOG: &str = "/api/vendors/catalog";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn catalog_route_refuses_unauthenticated_and_non_operator_roles() {
    let fx = fixture(None).await;
    let (status, _) = call(&fx.app, CATALOG, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for (member, role) in [
        ("auditor", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member, role).await;
        let (status, body) = call(&fx.app, CATALOG, Some(&cookie), None).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::FORBIDDEN, json!("role_not_allowed")),
            "{role:?}"
        );
    }
}
