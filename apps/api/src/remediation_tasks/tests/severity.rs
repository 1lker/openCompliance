use super::*;

const DUE_DATES: &str = "/api/remediations/due-dates";

impl Fixture {}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn due_dates_refuse_other_roles_and_workspaces() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let reviewer = f.login(&w, "reviewer", Role::Reviewer, Some(&failed)).await;
    let tester = f.login(&w, "tester", Role::Tester, None).await;
    let participant = f.login(&w, "participant", Role::Participant, None).await;
    let foreign = f
        .login(
            &access::random_token().unwrap(),
            "operator",
            Role::Operator,
            None,
        )
        .await;
    let route = format!("{DUE_DATES}?sourceKind=connector_check&sourceId={failed}");
    assert_eq!(f.call(&route, &operator, None).await.0, StatusCode::OK);
    for (cookie, refused) in [
        (&reviewer, StatusCode::FORBIDDEN),
        (&tester, StatusCode::FORBIDDEN),
        (&participant, StatusCode::FORBIDDEN),
        (&foreign, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(f.call(&route, cookie, None).await.0, refused);
    }
    let (status, _) = f
        .call(
            &format!("{DUE_DATES}?sourceKind=connector_check"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
