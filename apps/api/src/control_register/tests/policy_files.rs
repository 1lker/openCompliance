use super::*;

const POLICIES: &str = "/api/program/policies";
const MINE: &str = "/api/policy-acknowledgements";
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

/// A GET answered with a file: its status, content type, `Content-Disposition` and bytes.
async fn download(app: &Router, path: &str, cookie: &str) -> (StatusCode, String, String, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let value = |name: header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let content_type = value(header::CONTENT_TYPE);
    let disposition = value(header::CONTENT_DISPOSITION);
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, content_type, disposition, bytes)
}

fn binding(workspace: &str, member: &str, request: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":member,"requestId":request})
}

async fn draft(
    app: &Router,
    operator: &str,
    workspace: &str,
    key: &str,
    title: &str,
    content: &str,
) -> String {
    let mut creation = binding(workspace, "operator", &format!("create-{key}"));
    creation["title"] = json!(title);
    creation["content"] = json!(content);
    let (status, created) = call(app, POLICIES, Some(operator), Some(creation)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["revision"]["policyId"].as_str().unwrap().to_owned()
}

async fn approve(app: &Router, operator: &str, workspace: &str, id: &str) {
    let mut review = binding(workspace, "operator", &format!("review-{id}"));
    review["decision"] = json!("approved");
    review["reason"] = json!("Ready for the workspace.");
    review["singleOperator"] = json!(true);
    let path = format!("{POLICIES}/{id}/revisions/1/review");
    let (status, body) = call(app, &path, Some(operator), Some(review)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

async fn publish(app: &Router, operator: &str, workspace: &str, id: &str) {
    let path = format!("{POLICIES}/{id}/revisions/1/publish");
    let publication = binding(workspace, "operator", &format!("publish-{id}"));
    let (status, body) = call(app, &path, Some(operator), Some(publication)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// Assigns revision 1 of policy `id` to `recipient` and answers the assignment ID.
async fn assign(
    app: &Router,
    operator: &str,
    workspace: &str,
    id: &str,
    recipient: &str,
) -> String {
    let mut grant = binding(workspace, "operator", &format!("grant-{id}-{recipient}"));
    grant["recipientMemberId"] = json!(recipient);
    let path = format!("{POLICIES}/{id}/revisions/1/acknowledgements");
    let (status, body) = call(app, &path, Some(operator), Some(grant)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["assignment"]["id"].as_str().unwrap().to_owned()
}

fn is_pdf(content_type: &str, bytes: &[u8]) -> bool {
    content_type == "application/pdf" && bytes.starts_with(b"%PDF-")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_pdfs_print_approved_text_only_to_the_members_who_may_read_it() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
    let app = router(&pool);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "recipient", Role::Participant).await;
    let second = sign_in(&pool, &app, &workspace, "second", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &beta, "operator", Role::Operator).await;
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    let in_force = format!("{POLICIES}/in-force/pdf");

    let id = draft(
        &app,
        &operator,
        &workspace,
        "access",
        "Erişim ve parola politikası",
        "# Erişim\n\nアクセス権を管理します。\n\n- Größe\n- ไทย தமி",
    )
    .await;
    let revision_pdf = format!("{POLICIES}/{id}/revisions/1/pdf");
    assert_eq!(
        call(&app, &revision_pdf, Some(&operator), None).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"revision_not_approved"})
        )
    );
    assert_eq!(
        call(&app, &in_force, Some(&operator), None).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"policy_revision_not_in_force"})
        )
    );

    approve(&app, &operator, &workspace, &id).await;
    // The file is not written with marks in place of its text until the member says so.
    assert_eq!(
        call(&app, &revision_pdf, Some(&operator), None).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"pdf_characters_missing","characters":["த","ம","ி"]})
        )
    );
    let as_it_is = |path: &str| format!("{path}?allowMissingCharacters=true");
    let (status, content_type, disposition, bytes) =
        download(&app, &as_it_is(&revision_pdf), &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
    let text = lopdf::Document::load_mem(&bytes)
        .unwrap()
        .extract_text(&[1])
        .unwrap();
    assert!(
        text.contains("アクセス権を管理します。")
            && text.contains("ไทย")
            && text.contains("\u{FFFD}"),
        "{text}"
    );
    assert!(
        disposition.starts_with("attachment")
            && disposition.contains(&format!("policy-{id}-revision-1.pdf")),
        "{disposition}"
    );
    assert_eq!(
        call(&app, &revision_pdf, Some(&participant), None).await,
        wrong_role
    );
    assert_eq!(
        call(&app, &in_force, Some(&participant), None).await,
        wrong_role
    );
    let (status, hidden) = call(&app, &revision_pdf, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!(
        call(
            &app,
            &format!("{POLICIES}/{}/revisions/1/pdf", i64::MAX),
            Some(&foreign),
            None
        )
        .await,
        (status, hidden.clone())
    );
    assert_eq!(
        call(&app, &in_force, Some(&foreign), None).await.0,
        StatusCode::CONFLICT,
        "another workspace's policy is not in this workspace's bundle"
    );

    publish(&app, &operator, &workspace, &id).await;
    let (status, content_type, disposition, bytes) =
        download(&app, &as_it_is(&in_force), &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
    assert!(disposition.contains("policies-in-force-"), "{disposition}");

    let assignment = assign(&app, &operator, &workspace, &id, "recipient").await;
    let assigned_pdf = format!("{MINE}/{assignment}/pdf");
    let (status, content_type, _, bytes) =
        download(&app, &as_it_is(&assigned_pdf), &participant).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
    let missing = call(
        &app,
        &format!("{MINE}/{}/pdf", i64::MAX),
        Some(&second),
        None,
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&app, &assigned_pdf, Some(&second), None).await,
        missing
    );
    assert_eq!(
        call(&app, &assigned_pdf, Some(&operator), None).await,
        missing
    );
    let foreign_missing = download(&app, &format!("{MINE}/{}/pdf", i64::MAX), &foreign).await;
    assert_eq!(foreign_missing.0, StatusCode::NOT_FOUND);
    assert_eq!(
        download(&app, &assigned_pdf, &foreign).await,
        foreign_missing,
        "another workspace's assignment reads byte for byte like a missing one"
    );
}
