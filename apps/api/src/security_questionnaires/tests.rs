use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use base64::Engine;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn build_app(pool: PgPool) -> Router {
    let state = AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    crate::app(state, Path::new("unused"))
}

async fn raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Vec<u8>, Option<String>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match payload {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, bytes.to_vec(), content_type)
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes, _) = raw(app, method, path, cookie, payload).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn sign_in(app: &Router, pool: &PgPool, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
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

fn file(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

/// Publishes a one-paragraph-per-line policy as the workspace's only operator.
async fn publish_policy(app: &Router, workspace: &str, cookie: &str, member: &str, content: &str) {
    let actor =
        |request: &str| json!({"workspaceId": workspace, "memberId": member, "requestId": request});
    let mut creation = actor("policy");
    creation["title"] = json!("Encryption policy");
    creation["content"] = json!(content);
    let (status, created) = call(
        app,
        Method::POST,
        "/api/program/policies",
        cookie,
        Some(creation),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let revisions = format!(
        "/api/program/policies/{}/revisions",
        created["revision"]["policyId"].as_str().unwrap()
    );
    let mut review = actor("review");
    review["decision"] = json!("approved");
    review["reason"] = json!("Ready.");
    review["singleOperator"] = json!(true);
    let (status, body) = call(
        app,
        Method::POST,
        &format!("{revisions}/1/review"),
        cookie,
        Some(review),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = call(
        app,
        Method::POST,
        &format!("{revisions}/1/publish"),
        cookie,
        Some(actor("publication")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_questionnaire_is_suggested_from_the_library_and_policies_approved_exported_and_completed()
 {
    let pool = pool().await;
    let app = build_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &workspace, "op", Role::Operator).await;
    let actor =
        |request: &str| json!({"workspaceId": workspace, "memberId": "op", "requestId": request});

    publish_policy(
        &app,
        &workspace,
        &op,
        "op",
        "# Encryption\n\nCustomer data at rest is encrypted with AES-256.\n\nKeys rotate every year.",
    )
    .await;

    let mut entry = actor("library-1");
    entry["question"] = json!("Do you enforce multi-factor authentication?");
    entry["answer"] = json!("Yes. Every workforce account signs in with MFA.");
    let (status, library) = call(
        &app,
        Method::POST,
        "/api/questionnaire-answers",
        &op,
        Some(entry.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{library}");
    let library_id = library["answer"]["id"].as_str().unwrap().to_owned();
    let (status, again) = call(
        &app,
        Method::POST,
        "/api/questionnaire-answers",
        &op,
        Some(entry),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["answer"]["id"], library_id.as_str());

    let mut upload = actor("questionnaire-1");
    upload["title"] = json!("Vendor security review");
    upload["requester"] = json!("Northwind");
    upload["dueOn"] = json!("2099-01-31");
    upload["file"] = json!(file(
        "Category,Question\n\
         Access,Is multi-factor authentication enforced?\n\
         Data,Is customer data at rest encrypted?\n\
         People,Do you run background checks?\n"
    ));
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/security-questionnaires",
        &op,
        Some(upload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["questionnaire"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["questionnaire"]["questionCount"], 3);
    assert_eq!(created["questions"][1]["section"], "Data");
    assert_eq!(created["questions"][2]["state"], "open");
    let (status, replay) = call(
        &app,
        Method::POST,
        "/api/security-questionnaires",
        &op,
        Some(upload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    upload["title"] = json!("Another title");
    let (status, reused) = call(
        &app,
        Method::POST,
        "/api/security-questionnaires",
        &op,
        Some(upload),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");

    let base = format!("/api/security-questionnaires/{id}");
    let session = json!({"workspaceId": workspace, "memberId": "op"});
    let (status, suggested) = call(
        &app,
        Method::POST,
        &format!("{base}/suggestions"),
        &op,
        Some(session.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{suggested}");
    assert_eq!(suggested["filled"], 2);
    let questions = &suggested["questions"];
    assert_eq!(questions[0]["state"], "suggested");
    assert_eq!(questions[0]["source"], "library");
    assert_eq!(questions[0]["sourceAnswerId"], library_id.as_str());
    assert_eq!(questions[1]["source"], "policy");
    assert_eq!(
        questions[1]["answer"],
        "Customer data at rest is encrypted with AES-256."
    );
    assert_eq!(questions[1]["sourceTitle"], "Encryption policy");
    assert_eq!(questions[2]["state"], "open");

    // A second run fills nothing new and never overwrites a suggestion.
    let (_, rerun) = call(
        &app,
        Method::POST,
        &format!("{base}/suggestions"),
        &op,
        Some(session.clone()),
    )
    .await;
    assert_eq!(rerun["filled"], 0);

    // Completing needs every answer approved, and the export never carries an unapproved one.
    let (status, refused) = call(
        &app,
        Method::POST,
        &format!("{base}/complete"),
        &op,
        Some(session.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "questionnaire_not_ready");

    let revision = questions[0]["revision"].as_i64().unwrap();
    let approve = |revision: i64, answer: Option<&str>| {
        let mut body = session.clone();
        body["revision"] = json!(revision);
        body["approved"] = json!(true);
        if let Some(answer) = answer {
            body["answer"] = json!(answer);
        }
        body
    };
    let (status, stale) = call(
        &app,
        Method::PUT,
        &format!("{base}/questions/1"),
        &op,
        Some(approve(revision - 1, Some("Yes"))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale["error"], "stale_revision");
    let (status, approved) = call(
        &app,
        Method::PUT,
        &format!("{base}/questions/1"),
        &op,
        Some(approve(
            revision,
            Some("Yes. MFA is enforced for every account."),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["questions"][0]["state"], "approved");
    assert_eq!(approved["questions"][0]["source"], "library");
    assert_eq!(approved["questions"][0]["updatedBy"]["id"], "op");

    let (status, csv, content_type) =
        raw(&app, Method::GET, &format!("{base}/export"), &op, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/csv; charset=utf-8"));
    let csv = String::from_utf8(csv).unwrap();
    assert!(
        csv.contains("Yes. MFA is enforced for every account."),
        "{csv}"
    );
    assert!(!csv.contains("AES-256"), "{csv}");

    let mut no_answer = session.clone();
    no_answer["revision"] = json!(questions[2]["revision"]);
    no_answer["approved"] = json!(true);
    let (status, _) = call(
        &app,
        Method::PUT,
        &format!("{base}/questions/3"),
        &op,
        Some(no_answer),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut from_library = approve(questions[2]["revision"].as_i64().unwrap(), None);
    from_library["libraryAnswerId"] = json!(library_id);
    let (status, picked) = call(
        &app,
        Method::PUT,
        &format!("{base}/questions/3"),
        &op,
        Some(from_library),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{picked}");
    assert_eq!(picked["questions"][2]["source"], "library");
    // Replacing either kind of suggestion must drop every source field, even after reopening.
    for (index, text) in [
        (0, "Yes. MFA is enforced for every account."),
        (1, "Yes, with AES-256."),
    ] {
        let path = format!("{base}/questions/{}", index + 1);
        let revision = picked["questions"][index]["revision"].as_i64().unwrap();
        let mut replacement = approve(revision, Some(text));
        replacement["approved"] = json!(false);
        replacement["clearSource"] = json!(true);
        let (status, saved) = call(&app, Method::PUT, &path, &op, Some(replacement)).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        let (status, reopened) = call(&app, Method::GET, &base, &op, None).await;
        assert_eq!(status, StatusCode::OK);
        let question = &reopened["questions"][index];
        assert_eq!(question["state"], "drafted");
        assert_eq!(question["answer"], text);
        for field in [
            "source",
            "sourceTitle",
            "sourceAnswerId",
            "sourcePolicyId",
            "sourcePolicyRevision",
        ] {
            assert_eq!(question.get(field), Some(&Value::Null), "{field}");
        }
        let (status, _) = call(
            &app,
            Method::PUT,
            &path,
            &op,
            Some(approve(revision + 1, Some(text))),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (status, completed) = call(
        &app,
        Method::POST,
        &format!("{base}/complete"),
        &op,
        Some(session.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{completed}");
    assert_eq!(completed["questionnaire"]["status"], "completed");
    assert_eq!(completed["questionnaire"]["completedBy"]["id"], "op");

    // A completed questionnaire is what was sent: nothing in it changes again.
    let revision = completed["questions"][0]["revision"].as_i64().unwrap();
    let (status, locked) = call(
        &app,
        Method::PUT,
        &format!("{base}/questions/1"),
        &op,
        Some(approve(revision, Some("Changed"))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(locked["error"], "questionnaire_completed");
    let write = sqlx::query(
        "UPDATE security_questionnaire_questions SET answer = 'Changed'
         WHERE workspace_id = $1 AND questionnaire_id = $2::bigint AND position = 1",
    )
    .bind(&workspace)
    .bind(&id)
    .execute(&pool)
    .await;
    assert!(write.is_err());

    let (status, open) = call(
        &app,
        Method::GET,
        "/api/security-questionnaires?status=open",
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(open["questionnaires"].as_array().unwrap().len(), 0);
    let (_, done) = call(
        &app,
        Method::GET,
        "/api/security-questionnaires?status=completed",
        &op,
        None,
    )
    .await;
    assert_eq!(done["questionnaires"][0]["approvedCount"], 3);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn library_entries_are_searched_revised_against_their_revision_and_archived() {
    let pool = pool().await;
    let app = build_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &workspace, "op", Role::Operator).await;
    let mut entry = json!({"workspaceId": workspace, "memberId": "op", "requestId": "entry"});
    entry["question"] = json!("Do you have a disaster recovery plan?");
    entry["answer"] = json!("Yes, tested twice a year.");
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/questionnaire-answers",
        &op,
        Some(entry),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["answer"]["id"].as_str().unwrap().to_owned();

    let (_, found) = call(
        &app,
        Method::GET,
        "/api/questionnaire-answers?q=recovery%20plans",
        &op,
        None,
    )
    .await;
    assert_eq!(found["answers"].as_array().unwrap().len(), 1);
    let (_, missed) = call(
        &app,
        Method::GET,
        "/api/questionnaire-answers?q=firewall",
        &op,
        None,
    )
    .await;
    assert_eq!(missed["answers"].as_array().unwrap().len(), 0);

    let revise = |revision: i64| {
        json!({
            "workspaceId": workspace, "memberId": "op", "revision": revision,
            "question": "Do you have a business continuity plan?", "answer": "Yes.",
        })
    };
    let path = format!("/api/questionnaire-answers/{id}");
    let (status, revised) = call(&app, Method::PUT, &path, &op, Some(revise(1))).await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    assert_eq!(revised["answer"]["revision"], 2);
    let (status, stale) = call(&app, Method::PUT, &path, &op, Some(revise(1))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale["error"], "stale_revision");

    let archive = json!({"workspaceId": workspace, "memberId": "op", "revision": 2});
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("{path}/archive"),
        &op,
        Some(archive.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, listed) = call(&app, Method::GET, "/api/questionnaire-answers", &op, None).await;
    assert_eq!(listed["answers"].as_array().unwrap().len(), 0);
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("{path}/archive"),
        &op,
        Some(archive),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_questionnaire_reads_exactly_like_no_questionnaire() {
    let pool = pool().await;
    let app = build_app(pool.clone());
    let ours = access::random_token().unwrap();
    let theirs = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &ours, "op", Role::Operator).await;
    let other = sign_in(&app, &pool, &theirs, "op", Role::Operator).await;
    let mut upload = json!({"workspaceId": theirs, "memberId": "op", "requestId": "q"});
    upload["title"] = json!("Review");
    upload["requester"] = json!("Contoso");
    upload["file"] = json!(file("Is data backed up?\n"));
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/security-questionnaires",
        &other,
        Some(upload),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["questionnaire"]["id"].as_str().unwrap();
    let missing = (i64::MAX).to_string();

    for path in [
        format!("/api/security-questionnaires/{id}"),
        format!("/api/security-questionnaires/{id}/export"),
    ] {
        let (status, body, _) = raw(&app, Method::GET, &path, &op, None).await;
        let (missing_status, missing_body, _) =
            raw(&app, Method::GET, &path.replace(id, &missing), &op, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!((status, body), (missing_status, missing_body));
    }
    let session = json!({"workspaceId": ours, "memberId": "op"});
    let path = format!("/api/security-questionnaires/{id}/suggestions");
    let (status, body, _) = raw(&app, Method::POST, &path, &op, Some(session.clone())).await;
    let (missing_status, missing_body, _) = raw(
        &app,
        Method::POST,
        &path.replace(id, &missing),
        &op,
        Some(session),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!((status, body), (missing_status, missing_body));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_file_with_no_questions_or_not_a_spreadsheet_is_refused_with_its_reason() {
    let pool = pool().await;
    let app = build_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &workspace, "op", Role::Operator).await;
    for (request, content, code) in [
        (
            "a",
            base64::engine::general_purpose::STANDARD.encode([0xff_u8, 0xfe, 0x00]),
            "questionnaire_file_unreadable",
        ),
        (
            "b",
            file("Name,Owner\nLaptop,Ana\n"),
            "questionnaire_has_no_questions",
        ),
        (
            "c",
            "not base64!".to_owned(),
            "questionnaire_file_unreadable",
        ),
    ] {
        let body = json!({
            "workspaceId": workspace, "memberId": "op", "requestId": request,
            "title": "Review", "requester": "Contoso", "file": content,
        });
        let (status, refused) = call(
            &app,
            Method::POST,
            "/api/security-questionnaires",
            &op,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], code);
    }
}
