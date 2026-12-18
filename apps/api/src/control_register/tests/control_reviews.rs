use super::*;

const URL_VAR: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env(URL_VAR).await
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

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn definition(owner: &str, title: &str, next_review_on: &str) -> Value {
    json!({
        "title":title,"objective":"Changes to production are approved by someone other than the author.",
        "scope":"Production releases","ownerMemberId":owner,"applicability":"applicable",
        "nextReviewOn":next_review_on
    })
}

async fn create_control(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    title: &str,
    next_review_on: &str,
) -> String {
    let mut body = definition(member, title, next_review_on);
    body["workspaceId"] = json!(workspace);
    body["memberId"] = json!(member);
    body["requestId"] = json!(format!("create-{title}").replace(' ', "-").to_lowercase());
    let (status, created) = call(app, CONTROLS, Some(cookie), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

fn review(workspace: &str, member: &str, request: &str, revision: i32, outcome: &str) -> Value {
    json!({
        "workspaceId":workspace,"memberId":member,"requestId":request,
        "expectedRevision":revision,"outcome":outcome,"note":"Walked through the release log with the owner."
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_operators_review_a_current_revision_of_their_own_workspace() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "staff", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &other, "owner", Role::Operator).await;
    let control = create_control(&app, &owner, &workspace, "owner", "Backups", "2031-01-15").await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let interval = format!("{CONTROLS}/{control}/review-interval");
    let refused = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));

    for (cookie, member) in [
        (&reviewer, "reviewer"),
        (&tester, "tester"),
        (&participant, "staff"),
    ] {
        let body = review(&workspace, member, "attempt", 1, "confirmed_unchanged");
        assert_eq!(
            call(&app, &reviews, Some(cookie), Some(body)).await,
            refused
        );
        assert_eq!(call(&app, &reviews, Some(cookie), None).await, refused);
        let set = json!({"workspaceId":workspace,"memberId":member,"intervalMonths":12});
        assert_eq!(put(&app, &interval, cookie, set).await, refused);
    }

    // Another workspace's control reads exactly like a missing one.
    let missing = format!("{CONTROLS}/999999999/reviews");
    let foreign_review = review(&other, "owner", "foreign", 1, "confirmed_unchanged");
    let absent = call(&app, &missing, Some(&foreign), Some(foreign_review.clone())).await;
    assert_eq!(absent.0, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&app, &reviews, Some(&foreign), Some(foreign_review)).await,
        absent
    );
    assert_eq!(
        call(&app, &reviews, Some(&foreign), None).await,
        call(&app, &missing, Some(&foreign), None).await
    );
    let set = json!({"workspaceId":other,"memberId":"owner","intervalMonths":12});
    assert_eq!(put(&app, &interval, &foreign, set).await, absent);

    // A review of a revision that is no longer current is refused.
    let mut edit = definition("owner", "Backups and restores", "2031-01-15");
    edit["workspaceId"] = json!(workspace);
    edit["memberId"] = json!("owner");
    edit["requestId"] = json!("edit");
    edit["expectedRevision"] = json!(1);
    let (status, revised) = call(
        &app,
        &format!("{CONTROLS}/{control}/revisions"),
        Some(&owner),
        Some(edit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(
        call(
            &app,
            &reviews,
            Some(&owner),
            Some(review(
                &workspace,
                "owner",
                "stale",
                1,
                "confirmed_unchanged"
            ))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["reviews"], json!([]));
}

fn interval_body(workspace: &str, member: &str, months: Value) -> Value {
    json!({"workspaceId":workspace,"memberId":member,"intervalMonths":months})
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_writes_need_the_app_origin_and_the_signed_in_member() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control =
        create_control(&app, &owner, &workspace, "owner", "Hardening", "2031-01-15").await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let interval = format!("{CONTROLS}/{control}/review-interval");
    let mismatch = (
        StatusCode::FORBIDDEN,
        json!({"error":"session_binding_mismatch"}),
    );

    for (method, path, body) in [
        (
            "POST",
            reviews.clone(),
            review(&workspace, "owner", "no-origin", 1, "confirmed_unchanged"),
        ),
        (
            "PUT",
            interval.clone(),
            interval_body(&workspace, "owner", json!(12)),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(&path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    assert_eq!(
        call(
            &app,
            &reviews,
            Some(&owner),
            Some(review(
                &workspace,
                "someone-else",
                "bound",
                1,
                "confirmed_unchanged"
            )),
        )
        .await,
        mismatch
    );
    assert_eq!(
        put(
            &app,
            &interval,
            &owner,
            interval_body(&workspace, "someone-else", json!(12))
        )
        .await,
        mismatch
    );
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["reviews"], json!([]));
    assert_eq!(page["schedule"]["intervalMonths"], Value::Null);
}
