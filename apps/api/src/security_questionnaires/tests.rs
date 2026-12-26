use std::{fs, os::unix::fs::PermissionsExt, path::Path};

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
    evidence_store::EvidenceStore,
    framework_packs::publisher::fixtures::{part, questionnaire_book},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn build_app(pool: PgPool, evidence_store: Option<EvidenceStore>) -> Router {
    let state = AppState {
        pool,
        evidence_store,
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_questionnaire_reads_exactly_like_no_questionnaire() {
    let pool = pool().await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let app = build_app(pool.clone(), Some(store));
    let ours = access::random_token().unwrap();
    let theirs = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &ours, "op", Role::Operator).await;
    let other = sign_in(&app, &pool, &theirs, "op", Role::Operator).await;
    let mut upload = json!({"workspaceId": theirs, "memberId": "op", "requestId": "q"});
    upload["title"] = json!("Review");
    upload["requester"] = json!("Contoso");
    upload["file"] = json!(
        base64::engine::general_purpose::STANDARD.encode(questionnaire_book("Is data backed up?"))
    );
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
        format!("/api/security-questionnaires/{id}/answered-file"),
    ] {
        let (status, body, _) = raw(&app, Method::GET, &path, &op, None).await;
        let (missing_status, missing_body, _) =
            raw(&app, Method::GET, &path.replace(id, &missing), &op, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!((status, body), (missing_status, missing_body));
    }
    // The file is there for its own workspace, and an answer nobody approved is not in it.
    let question = format!("/api/security-questionnaires/{id}/questions/1");
    let answered = format!("/api/security-questionnaires/{id}/answered-file");
    for (revision, choice, approved, expected) in [
        (1, None, true, StatusCode::BAD_REQUEST),
        (1, Some("Maybe"), false, StatusCode::BAD_REQUEST),
        (1, Some("No"), false, StatusCode::OK),
        (2, Some("Yes"), true, StatusCode::OK),
    ] {
        let mut answer = json!({"workspaceId": theirs, "memberId": "op", "answer": "Every day."});
        answer["revision"] = json!(revision);
        answer["choice"] = json!(choice);
        answer["approved"] = json!(approved);
        let (status, saved) = call(&app, Method::PUT, &question, &other, Some(answer)).await;
        assert_eq!(status, expected, "{saved}");
        let (status, filled, _) = raw(&app, Method::GET, &answered, &other, None).await;
        assert_eq!(status, StatusCode::OK);
        let sheet = part(&filled, "xl/worksheets/sheet1.xml");
        assert_eq!(
            sheet.contains(r#"<t xml:space="preserve">Yes</t>"#),
            expected == StatusCode::OK && approved
        );
        assert!(!sheet.contains(">No<") && !sheet.contains("Every day."));
    }
    let session = json!({"workspaceId": ours, "memberId": "op"});
    let mut draft = session.clone();
    draft["revision"] = json!(1);
    for (path, payload) in [("suggestions", &session), ("questions/1/draft", &draft)] {
        let of = |id: &str| format!("/api/security-questionnaires/{id}/{path}");
        let (status, body, _) = raw(&app, Method::POST, &of(id), &op, Some(payload.clone())).await;
        let (missing_status, missing_body, _) = raw(
            &app,
            Method::POST,
            &of(&missing),
            &op,
            Some(payload.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!((status, body), (missing_status, missing_body));
    }

    // A question is matched by meaning, across languages, and only against its own workspace.
    let mut entry = json!({"workspaceId": ours, "memberId": "op", "requestId": "a"});
    entry["question"] = json!("Müşteri verilerini yedekliyor musunuz?");
    entry["answer"] = json!("Evet, her gün.");
    let (status, saved) = call(
        &app,
        Method::POST,
        "/api/questionnaire-answers",
        &op,
        Some(entry),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let mut upload = json!({"workspaceId": ours, "memberId": "op", "requestId": "q"});
    upload["title"] = json!("Review");
    upload["requester"] = json!("Contoso");
    upload["file"] = json!(file(
        "Is customer data backed up?\nAre backups encrypted?\nWho makes the backups?\n"
    ));
    let (status, mine) = call(
        &app,
        Method::POST,
        "/api/security-questionnaires",
        &op,
        Some(upload),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mine}");
    let mine = mine["questionnaire"]["id"].as_str().unwrap();
    for (cookie, workspace, id, filled) in [(&op, &ours, mine, 1), (&other, &theirs, id, 0)] {
        let (status, suggested) = call(
            &app,
            Method::POST,
            &format!("/api/security-questionnaires/{id}/suggestions"),
            cookie,
            Some(json!({"workspaceId": workspace, "memberId": "op"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{suggested}");
        assert_eq!(suggested["filled"], filled, "{suggested}");
        if filled == 1 {
            let question = &suggested["questions"][0];
            assert_eq!(question["state"], "suggested");
            assert_eq!(question["sourceAnswerId"], saved["answer"]["id"]);
            assert_eq!(question["matchedTopics"], json!(["backup"]));
            // The person sees that the answer is not in the customer's language.
            assert_eq!(question["answerLanguage"], "tr");
            assert_eq!(suggested["questions"][1]["state"], "open");
            // The same topic, but the answer does not say who.
            assert_eq!(suggested["questions"][2]["state"], "open");
        }
    }

    // Past answers are compared with their own workspace's library, and only accepted ones enter it.
    let library = |cookie: String| {
        let app = app.clone();
        async move {
            let path = "/api/questionnaire-answers";
            let (_, page) = call(&app, Method::GET, path, &cookie, None).await;
            page["answers"].as_array().unwrap().clone()
        }
    };
    let past = |workspace: &str| {
        json!({
            "workspaceId": workspace, "memberId": "op", "fileName": "past.csv",
            "file": file(
                "Question,Answer\n\
                 Müşteri verilerini yedekliyor musunuz?,Hayır\n\
                 Do you scan code?,Yes\n\
                 Do you scan code?,No\n\
                 1. Do you train staff?,Every year\n\
                 Do you delete logs?,Select an option\n"
            ),
            "sheets": [{"name": "", "headerRow": 1, "questionColumn": 0, "answerColumn": 1}],
        })
    };
    let preview = "/api/questionnaire-answers/import/preview";
    let (status, unknown) = call(&app, Method::POST, preview, &other, Some(past(&theirs))).await;
    assert_eq!(status, StatusCode::OK, "{unknown}");
    assert_eq!(unknown["answers"][0]["library"], Value::Null);
    let (status, read) = call(&app, Method::POST, preview, &op, Some(past(&ours))).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["answers"][0]["library"]["kind"], "other_answer");
    assert_eq!(
        read["answers"][0]["library"]["entry"]["id"],
        saved["answer"]["id"]
    );
    assert_eq!(read["answers"][1]["otherAnswers"], json!([3]));
    assert_eq!(read["answers"][3]["question"], "Do you train staff?");
    assert_eq!(read["leftOut"][0]["reason"], "no_answer");
    assert_eq!(library(op.clone()).await.len(), 1);
    let take = |request: &str, accepted: Value, digest: &Value| {
        json!({
            "questionnaire": past(&ours), "requestId": request, "givenTo": "Northwind",
            "answeredOn": "2024-03-12", "previewDigest": digest, "accepted": accepted,
        })
    };
    let import = "/api/questionnaire-answers/import";
    for (request, accepted, digest, expected) in [
        // Two answers to one question, an answer that is not there and another preview.
        ("i", json!([2, 3]), &read["digest"], StatusCode::BAD_REQUEST),
        ("i", json!([5]), &read["digest"], StatusCode::BAD_REQUEST),
        ("i", json!([4]), &unknown["digest"], StatusCode::CONFLICT),
        ("i", json!([1, 4]), &read["digest"], StatusCode::CREATED),
        ("i", json!([1, 4]), &read["digest"], StatusCode::OK),
        ("i", json!([4]), &read["digest"], StatusCode::CONFLICT),
        // The library is another one since.
        ("j", json!([1, 4]), &read["digest"], StatusCode::CONFLICT),
    ] {
        let body = take(request, accepted, digest);
        let (status, imported) = call(&app, Method::POST, import, &op, Some(body)).await;
        assert_eq!(status, expected, "{imported}");
        if status.is_success() {
            assert_eq!(
                (&imported["added"], &imported["replaced"]),
                (&json!(1), &json!(1))
            );
        }
    }
    let entries = library(op.clone()).await;
    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert_eq!(entry["origin"]["givenTo"], "Northwind");
        assert_eq!(entry["origin"]["answeredOn"], "2024-03-12");
        assert!(["Hayır", "Every year"].contains(&entry["answer"].as_str().unwrap()));
    }
    assert!(library(other.clone()).await.is_empty());
    // A question that took the entry before says nothing of the import that replaced it since; one
    // that takes it now does.
    let path = format!("/api/security-questionnaires/{mine}");
    let (_, detail) = call(&app, Method::GET, &path, &op, None).await;
    assert_eq!(
        detail["questions"][0]["sourceAnswerId"],
        saved["answer"]["id"]
    );
    assert_eq!(detail["questions"][0]["sourceOrigin"], Value::Null);
    let body = json!({
        "workspaceId": ours, "memberId": "op", "approved": false,
        "revision": detail["questions"][0]["revision"], "libraryAnswerId": saved["answer"]["id"],
    });
    let path = format!("{path}/questions/1");
    let (status, taken) = call(&app, Method::PUT, &path, &op, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{taken}");
    assert_eq!(
        taken["questions"][0]["sourceOrigin"]["givenTo"],
        "Northwind"
    );

    // A later import replaces both answers. Undoing the first then the second brings back what a
    // person wrote, never the first import's text; the question keeps the answer it took.
    let imports =
        |id: &str, action: &str| format!("/api/questionnaire-answers/imports/{id}{action}");
    let first = taken["questions"][0]["sourceOrigin"]["importId"].clone();
    let mut later = past(&ours);
    later["file"] = json!(file(
        "Question,Answer\n\
         Müşteri verilerini yedekliyor musunuz?,Bazen\n\
         Do you train staff?,Monthly\n"
    ));
    let (_, read) = call(&app, Method::POST, preview, &op, Some(later.clone())).await;
    let mut body = take("k", json!([1, 2]), &read["digest"]);
    body["questionnaire"] = later;
    let (status, imported) = call(&app, Method::POST, import, &op, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["replaced"], 2);
    let second = library(op.clone()).await[0]["origin"]["importId"].clone();
    let (first, second) = (first.as_str().unwrap(), second.as_str().unwrap());
    let corrected = |workspace: &str| {
        json!({"workspaceId": workspace, "memberId": "op", "revision": 1,
               "givenTo": "Fabrikam", "answeredOn": "2023-01-02"})
    };
    let undone = |workspace: &str| json!({"workspaceId": workspace, "memberId": "op"});
    for (method, action, body) in [
        (Method::GET, "", None),
        (Method::PUT, "", Some(corrected(&theirs))),
        (Method::POST, "/undo", Some(undone(&theirs))),
    ] {
        let theirs = raw(
            &app,
            method.clone(),
            &imports(first, action),
            &other,
            body.clone(),
        )
        .await;
        let nobodys = raw(&app, method, &imports(&missing, action), &other, body).await;
        assert_eq!(theirs.0, StatusCode::NOT_FOUND);
        assert_eq!((theirs.0, theirs.1), (nobodys.0, nobodys.1));
    }
    for expected in [StatusCode::OK, StatusCode::CONFLICT] {
        let path = imports(first, "");
        let (status, found) = call(&app, Method::PUT, &path, &op, Some(corrected(&ours))).await;
        assert_eq!(status, expected, "{found}");
    }
    for (import, counts, answers) in [
        (first, [0, 0, 1], vec!["Bazen", "Monthly"]),
        (second, [1, 1, 0], vec!["Evet, her gün."]),
        (second, [0, 0, 0], vec!["Evet, her gün."]),
    ] {
        let (_, found) = call(&app, Method::GET, &imports(import, ""), &op, None).await;
        let found = &found["import"];
        assert_eq!(
            json!([found["removed"], found["restored"], found["inUse"]]),
            json!(counts)
        );
        let path = imports(import, "/undo");
        let (status, body) = call(&app, Method::POST, &path, &op, Some(undone(&ours))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let entries = library(op.clone()).await;
        let mut left: Vec<_> = entries
            .iter()
            .map(|entry| entry["answer"].as_str().unwrap())
            .collect();
        left.sort_unstable();
        assert_eq!(left, answers);
    }
    assert_eq!(library(op.clone()).await[0]["origin"], Value::Null);
    let path = format!("/api/security-questionnaires/{mine}");
    let (_, detail) = call(&app, Method::GET, &path, &op, None).await;
    assert_eq!(detail["questions"][0]["answer"], "Hayır");
    assert_eq!(
        detail["questions"][0]["sourceOrigin"]["givenTo"],
        "Fabrikam"
    );
    let (_, read) = call(&app, Method::POST, preview, &op, Some(past(&ours))).await;
    assert_eq!(read["answers"][3]["library"], Value::Null);

    // A draft that used an imported answer is counted too, and what a person archived stays known
    // as archived after the import that had replaced their answer is undone.
    let body = take("l", json!([1]), &read["digest"]);
    let (status, imported) = call(&app, Method::POST, import, &op, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let entry = library(op.clone()).await[0].clone();
    let third = entry["origin"]["importId"].as_str().unwrap();
    sqlx::query(
        "UPDATE security_questionnaire_questions
         SET answer = 'No', state = 'suggested', source = 'draft', draft_sources = $3
         WHERE workspace_id = $1 AND questionnaire_id = $2::bigint AND position = 2",
    )
    .bind(&ours)
    .bind(mine)
    .bind(json!([{"kind": "answer", "id": entry["id"], "title": "", "origin": entry["origin"]}]))
    .execute(&pool)
    .await
    .unwrap();
    let (_, found) = call(&app, Method::GET, &imports(third, ""), &op, None).await;
    assert_eq!(found["import"]["inUse"], 1, "{found}");
    let path = format!(
        "/api/questionnaire-answers/{}/archive",
        entry["id"].as_str().unwrap()
    );
    let mut body = undone(&ours);
    body["revision"] = entry["revision"].clone();
    let archived = raw(&app, Method::POST, &path, &op, Some(body)).await;
    assert_eq!(archived.0, StatusCode::NO_CONTENT);
    let path = imports(third, "/undo");
    let (status, body) = call(&app, Method::POST, &path, &op, Some(undone(&ours))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, read) = call(&app, Method::POST, preview, &op, Some(past(&ours))).await;
    assert_eq!(read["answers"][0]["library"]["kind"], "archived");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_file_with_no_questions_or_not_a_spreadsheet_is_refused_with_its_reason() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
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
