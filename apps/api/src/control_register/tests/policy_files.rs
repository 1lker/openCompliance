use base64::Engine;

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
        "# Erişim\n\nÜçüncü taraflar için kurallar.\n\n- Größe\n- Café",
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
    let (status, content_type, disposition, bytes) = download(&app, &revision_pdf, &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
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
    let (status, content_type, disposition, bytes) = download(&app, &in_force, &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
    assert!(disposition.contains("policies-in-force-"), "{disposition}");

    let assignment = assign(&app, &operator, &workspace, &id, "recipient").await;
    let assigned_pdf = format!("{MINE}/{assignment}/pdf");
    let (status, content_type, _, bytes) = download(&app, &assigned_pdf, &participant).await;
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn acknowledge_all_records_each_listed_assignment_like_one_at_a_time_and_reports_the_rest() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
    let app = router(&pool);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "recipient", Role::Participant).await;
    let second = sign_in(&pool, &app, &workspace, "second", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &beta, "recipient", Role::Participant).await;
    let all = format!("{MINE}/acknowledge-all");

    let mut ids = Vec::new();
    for (key, title) in [
        ("use", "Acceptable use policy"),
        ("backup", "Backup policy"),
    ] {
        let id = draft(
            &app,
            &operator,
            &workspace,
            key,
            title,
            "Synthetic policy text.",
        )
        .await;
        approve(&app, &operator, &workspace, &id).await;
        publish(&app, &operator, &workspace, &id).await;
        ids.push(id);
    }
    let first = assign(&app, &operator, &workspace, &ids[0], "recipient").await;
    let other = assign(&app, &operator, &workspace, &ids[1], "recipient").await;
    let theirs = assign(&app, &operator, &workspace, &ids[0], "second").await;
    let mut digests = Vec::new();
    for assignment in [&first, &other] {
        let (status, detail) = call(
            &app,
            &format!("{MINE}/{assignment}"),
            Some(&participant),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        digests.push(
            detail["policy"]["revisionDigest"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let stale = format!("sha256:{}", "0".repeat(64));
    let (first, other, theirs, stale) = (
        first.as_str(),
        other.as_str(),
        theirs.as_str(),
        stale.as_str(),
    );
    let digests: Vec<&str> = digests.iter().map(String::as_str).collect();
    let request = |id: &str, items: &[(&str, &str)]| {
        let mut body = binding(&workspace, "recipient", id);
        body["assignments"] = items
            .iter()
            .map(|(id, digest)| json!({"id":id,"revisionDigest":digest}))
            .collect();
        body
    };

    let mixed = request(
        "acknowledge-all",
        &[(theirs, digests[0]), (other, stale), (first, digests[0])],
    );
    let (status, done) = call(&app, &all, Some(&participant), Some(mixed.clone())).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    let acknowledged = done["acknowledged"].as_array().unwrap();
    assert_eq!(acknowledged.len(), 1, "{done}");
    assert_eq!(acknowledged[0]["id"], json!(first));
    assert!(acknowledged[0]["acknowledgedAt"].as_str().is_some());
    assert_eq!(
        done["skipped"],
        json!([
            {"id":other,"reason":"changed"},
            {"id":theirs,"reason":"unavailable"},
        ])
    );
    assert_eq!(
        call(&app, &all, Some(&participant), Some(mixed)).await,
        (StatusCode::OK, done.clone()),
        "an exact retry answers the same"
    );

    let rest = request(
        "acknowledge-rest",
        &[(first, digests[0]), (other, digests[1])],
    );
    let (status, rest) = call(&app, &all, Some(&participant), Some(rest)).await;
    assert_eq!(status, StatusCode::OK, "{rest}");
    assert_eq!(rest["acknowledged"][0]["id"], json!(other));
    assert_eq!(
        rest["skipped"],
        json!([{"id":first,"reason":"already_acknowledged"}])
    );
    let (_, list) = call(&app, MINE, Some(&participant), None).await;
    assert!(
        list["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|assignment| assignment["acknowledgedAt"].as_str().is_some()),
        "{list}"
    );

    let mut foreign_request = request("foreign", &[(other, digests[1])]);
    foreign_request["workspaceId"] = json!(beta);
    let (status, refused) = call(&app, &all, Some(&foreign), Some(foreign_request)).await;
    assert_eq!(status, StatusCode::OK, "{refused}");
    assert_eq!(refused["acknowledged"], json!([]));
    assert_eq!(
        refused["skipped"],
        json!([{"id":other,"reason":"unavailable"}])
    );
    assert_eq!(
        call(
            &app,
            &all,
            Some(&second),
            Some(request("bound", &[(theirs, digests[0])]))
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    for items in [
        vec![],
        vec![(theirs, digests[0]); 2],
        vec![(theirs, "not a digest")],
    ] {
        let mut body = request("invalid", &items);
        body["memberId"] = json!("second");
        assert_eq!(
            call(&app, &all, Some(&second), Some(body)).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }

    let recorded: Vec<(i64, String)> = sqlx::query_as(
        "SELECT assignment_id, request_id FROM policy_acknowledgements
         WHERE workspace_id=$1 ORDER BY assignment_id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        recorded,
        vec![
            (first.parse().unwrap(), "acknowledge-all".to_owned()),
            (other.parse().unwrap(), "acknowledge-rest".to_owned()),
        ]
    );
    let (_, activity) = call(&app, "/api/workspace/activity", Some(&operator), None).await;
    let mut acknowledged: Vec<_> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "policy_acknowledged")
        .map(|event| (event["policyId"].clone(), event["policyRevision"].clone()))
        .collect();
    acknowledged.sort_by_key(|(id, _)| id.as_str().unwrap_or_default().to_owned());
    let mut expected = vec![(json!(ids[0]), json!(1)), (json!(ids[1]), json!(1))];
    expected.sort_by_key(|(id, _)| id.as_str().unwrap_or_default().to_owned());
    assert_eq!(acknowledged, expected);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn imported_files_become_drafts_titled_by_their_first_heading_or_their_name() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let app = router(&pool);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "recipient", Role::Participant).await;
    let import = format!("{POLICIES}/import");
    let file = |request: &str, name: &str, bytes: &[u8]| {
        let mut body = binding(&workspace, "operator", request);
        body["fileName"] = json!(name);
        body["fileContent"] = json!(base64::engine::general_purpose::STANDARD.encode(bytes));
        body
    };

    let markdown = "Introduction\n\n# Zugriffsrichtlinie\n\nGilt für alle Prüfer.";
    let upload = file("markdown", "access.md", markdown.as_bytes());
    let (status, created) = call(&app, &import, Some(&operator), Some(upload.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["revision"]["title"], "Zugriffsrichtlinie");
    assert_eq!(created["revision"]["content"], markdown);
    assert_eq!(created["revision"]["revision"], 1);
    assert_eq!(
        call(&app, &import, Some(&operator), Some(upload)).await,
        (StatusCode::OK, created.clone())
    );
    assert_eq!(
        call(
            &app,
            &import,
            Some(&operator),
            Some(file("markdown", "other.md", b"# Other"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let id = created["revision"]["policyId"].as_str().unwrap();
    let (status, policy) = call(&app, &format!("{POLICIES}/{id}"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{policy}");

    let word = crate::control_register::policies::import::word_document(&[(
        None,
        "Kişisel veriler yalnızca amaçla sınırlı işlenir.",
    )]);
    let (status, imported) = call(
        &app,
        &import,
        Some(&operator),
        Some(file("word", "Gizlilik Politikası.docx", &word)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["revision"]["title"], "Gizlilik Politikası");
    assert_eq!(
        imported["revision"]["content"],
        "Kişisel veriler yalnızca amaçla sınırlı işlenir."
    );

    for (index, (name, bytes, expected)) in [
        (
            "policy.pdf",
            b"%PDF-1.7".as_slice(),
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "document_type_not_allowed",
            ),
        ),
        (
            "policy.docx",
            b"# Markdown named as Word".as_slice(),
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "document_type_not_allowed",
            ),
        ),
        (
            "policy.docx",
            b"PK\x03\x04 not an archive".as_slice(),
            (StatusCode::UNPROCESSABLE_ENTITY, "archive_invalid"),
        ),
        (
            "empty.md",
            b" \n\n ".as_slice(),
            (StatusCode::BAD_REQUEST, "document_empty"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            call(
                &app,
                &import,
                Some(&operator),
                Some(file(&format!("refused-{index}"), name, bytes))
            )
            .await,
            (expected.0, json!({"error":expected.1})),
            "{name}"
        );
    }
    let mut not_base64 = file("not-base64", "policy.md", b"# Text");
    not_base64["fileContent"] = json!("not base64!");
    assert_eq!(
        call(&app, &import, Some(&operator), Some(not_base64)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    let mut theirs = file("participant", "policy.md", b"# Text");
    theirs["memberId"] = json!("recipient");
    assert_eq!(
        call(&app, &import, Some(&participant), Some(theirs)).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let drafts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM program_policies WHERE workspace_id=$1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(drafts, 2, "refused files leave no policy behind");
}
