use std::{fs, os::unix::fs::PermissionsExt, path::Path as FilePath};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    access::AccessPolicy,
    evidence_store::{EvidenceStore, MAX_OBJECT_BYTES, sha256},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const FINDINGS: &str = "/api/external-findings";
const ENGAGEMENTS: &str = "/api/audit-engagements";

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    content_type: &str,
    body: Vec<u8>,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

async fn json_of(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn call(app: &Router, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
    let response = match body {
        Some(body) => {
            send(
                app,
                "POST",
                path,
                Some(cookie),
                "application/json",
                body.to_string().into_bytes(),
            )
            .await
        }
        None => send(app, "GET", path, Some(cookie), "", Vec::new()).await,
    };
    json_of(response).await
}

async fn sign_in(app: &Router, pool: &PgPool, workspace: &str, member: &str, role: Role) -> String {
    let code = access::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = send(
        app,
        "POST",
        "/api/session",
        None,
        "application/json",
        json!({ "code": code }).to_string().into_bytes(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn upload_path(workspace: &str, finding: &str, member: &str, request: &str, extra: &str) -> String {
    format!(
        "{FINDINGS}/{finding}/report-files?workspaceId={workspace}&memberId={member}\
         &requestId={request}&fileName=pentest%20report.pdf{extra}"
    )
}

async fn upload(app: &Router, path: &str, cookie: &str, bytes: Vec<u8>) -> (StatusCode, Value) {
    json_of(send(app, "POST", path, Some(cookie), "application/pdf", bytes).await).await
}

async fn download(app: &Router, path: &str, cookie: &str) -> (StatusCode, Vec<u8>, HeaderMap) {
    let response = send(app, "GET", path, Some(cookie), "", Vec::new()).await;
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), MAX_OBJECT_BYTES)
        .await
        .unwrap();
    (status, bytes.to_vec(), headers)
}

fn report(workspace: &str, request: &str, date: &str, outcome: &str, document: Value) -> Value {
    let mut report = json!({
        "workspaceId":workspace, "memberId":"tester", "requestId":request, "assessedOn":date,
        "outcome":outcome, "summary":"Synthetic penetration test report",
    });
    report
        .as_object_mut()
        .unwrap()
        .extend(document.as_object().unwrap().clone());
    report
}

async fn events(pool: &PgPool, workspace: &str, member: &str, kind: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = $2 AND kind = $3",
    )
    .bind(workspace)
    .bind(member)
    .bind(kind)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tester_attaches_the_report_file_and_the_server_fingerprints_it() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(store.clone()),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), FilePath::new("unused"))
        .layer(Extension(DocumentLimits::default()));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester).await;
    let other_tester = sign_in(&app, &pool, &workspace, "other-tester", Role::Tester).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer).await;
    let participant = sign_in(&app, &pool, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&app, &pool, &foreign_workspace, "operator", Role::Operator).await;
    let foreign_tester = sign_in(&app, &pool, &foreign_workspace, "tester", Role::Tester).await;
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));

    let (status, finding) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"finding",
            "title":"Synthetic penetration test", "scope":"Fixture scope", "testerMemberId":"tester",
            "remediationOwnerMemberId":"operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    let finding = finding["id"].as_str().unwrap().to_owned();
    let detail = format!("{FINDINGS}/{finding}");
    let reports = format!("{detail}/reports");

    // The tester learns the document limits before choosing a file.
    let (status, details) = call(&app, &detail, &tester, None).await;
    assert_eq!(status, StatusCode::OK, "{details}");
    assert_eq!(
        details["reportFileLimits"],
        serde_json::to_value(DocumentLimits::default()).unwrap()
    );

    // The document allow-list, emptiness check and size limit apply before anything is stored.
    let bytes = b"%PDF-1.7 synthetic penetration test report".to_vec();
    let (status, body) = json_of(
        send(
            &app,
            "POST",
            &upload_path(&workspace, &finding, "tester", "html", ""),
            Some(&tester),
            "text/html",
            b"<html>".to_vec(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
    let mut oversized = bytes.clone();
    oversized.resize(MAX_OBJECT_BYTES + 1, b' ');
    let (status, body) = upload(
        &app,
        &upload_path(&workspace, &finding, "tester", "large", ""),
        &tester,
        oversized,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["error"], "document_too_large");
    let objects = || {
        fs::read_dir(root.path().join("objects"))
            .map(|entries| entries.count())
            .unwrap_or(0)
    };
    assert_eq!(objects(), 0);

    // Only the assigned tester uploads; other roles and workspaces see no finding.
    for cookie in [&other_tester, &participant, &operator, &auditor] {
        let member = if cookie == &other_tester {
            "other-tester"
        } else if cookie == &participant {
            "participant"
        } else if cookie == &operator {
            "operator"
        } else {
            "auditor"
        };
        assert_eq!(
            upload(
                &app,
                &upload_path(&workspace, &finding, member, "refused", ""),
                cookie,
                bytes.clone()
            )
            .await,
            hidden,
            "{member}"
        );
    }
    assert_eq!(
        upload(
            &app,
            &upload_path(&foreign_workspace, &finding, "tester", "foreign", ""),
            &foreign_tester,
            bytes.clone()
        )
        .await,
        hidden
    );

    // A digest the client sends is ignored: the server keeps the hash of the bytes it received.
    let wrong = format!("&sha256=sha256:{}", "0".repeat(64));
    let (status, file) = upload(
        &app,
        &upload_path(&workspace, &finding, "tester", "file", &wrong),
        &tester,
        bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{file}");
    let digest = format!("sha256:{}", sha256(&bytes));
    assert_eq!(file["digest"], digest);
    assert_eq!(file["fileName"], "pentest report.pdf");
    assert_eq!(file["sizeBytes"], bytes.len());
    assert_eq!(file["contentType"], "application/pdf");
    assert_eq!(store.read(&sha256(&bytes)).await.unwrap(), bytes);
    let replayed = upload(
        &app,
        &upload_path(&workspace, &finding, "tester", "file", ""),
        &tester,
        bytes.clone(),
    )
    .await;
    assert_eq!(replayed, (StatusCode::OK, file.clone()));
    let file_id = file["id"].as_str().unwrap();

    // The report names the stored file; a digest sent with it is refused.
    let stored = json!({"reportFileId":file_id});
    let mut with_digest = stored.clone();
    with_digest["documentDigest"] = json!(digest);
    let (status, body) = call(
        &app,
        &reports,
        &tester,
        Some(report(&workspace, "digest", "2026-02-01", "finding_confirmed", with_digest)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, recorded) = call(
        &app,
        &reports,
        &tester,
        Some(report(&workspace, "original", "2026-02-01", "finding_confirmed", stored.clone())),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["documentDigest"], digest);
    assert_eq!(recorded["file"], file);
    assert!(recorded.get("documentReference").is_none(), "{recorded}");
    assert_eq!(
        call(
            &app,
            &reports,
            &tester,
            Some(report(&workspace, "original", "2026-02-01", "finding_confirmed", stored.clone())),
        )
        .await,
        (StatusCode::OK, recorded.clone())
    );
    let report_id = recorded["id"].as_str().unwrap().to_owned();
    let file_path = format!("{reports}/{report_id}/file");

    // Another tester's upload cannot back this tester's report.
    let (status, other_finding) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"other-finding",
            "title":"Second synthetic test", "scope":"Fixture scope", "testerMemberId":"other-tester",
            "remediationOwnerMemberId":"operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let other_finding = other_finding["id"].as_str().unwrap();
    let (status, body) = call(
        &app,
        &format!("{FINDINGS}/{other_finding}/reports"),
        &other_tester,
        Some(json!({
            "workspaceId":workspace, "memberId":"other-tester", "requestId":"borrowed",
            "assessedOn":"2026-02-01", "outcome":"finding_confirmed", "summary":"Borrowed file",
            "reportFileId":file_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "report_file_unavailable");

    // The reference-only path records the custodian reference and digest as before.
    let custodian = format!("sha256:{}", "a".repeat(64));
    let (status, retest) = call(
        &app,
        &reports,
        &tester,
        Some(report(
            &workspace,
            "retest",
            "2026-03-01",
            "still_open",
            json!({"documentReference":"custodian-retest.pdf","documentDigest":custodian}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retest}");
    assert_eq!(retest["documentReference"], "custodian-retest.pdf");
    assert_eq!(retest["documentDigest"], custodian);
    assert!(retest.get("file").is_none(), "{retest}");
    for document in [
        json!({"documentReference":"custodian.pdf"}),
        json!({"documentDigest":custodian}),
        json!({"documentReference":"custodian.pdf","documentDigest":custodian,"reportFileId":file_id}),
        json!({}),
    ] {
        let (status, body) = call(
            &app,
            &reports,
            &tester,
            Some(report(&workspace, "mixed", "2026-03-02", "resolved", document)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let retest_id = retest["id"].as_str().unwrap();
    assert_eq!(
        call(&app, &format!("{reports}/{retest_id}/file"), &tester, None).await,
        hidden
    );

    // The tester and operators read the stored file, as attachments, and each read is recorded.
    for (cookie, member) in [(&tester, "tester"), (&operator, "operator")] {
        let before = events(&pool, &workspace, member, "external_finding_read").await;
        let (status, body, headers) = download(&app, &file_path, cookie).await;
        assert_eq!(status, StatusCode::OK, "{member}");
        assert_eq!(body, bytes);
        assert_eq!(headers[header::CONTENT_TYPE], "application/pdf");
        assert!(
            headers[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .starts_with("attachment;")
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(
            events(&pool, &workspace, member, "external_finding_read").await,
            before + 1
        );
    }
    let (status, details) = call(&app, &detail, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(details["reports"][1]["file"], file);

    // Reviewers outside an engagement, participants, unassigned testers and other workspaces
    // see no file, exactly like a missing one.
    for cookie in [&auditor, &participant, &other_tester, &foreign] {
        assert_eq!(call(&app, &file_path, cookie, None).await, hidden);
    }

    // A reviewer reads the file only through an engagement that selected the report.
    let engagement = |request: &str, report: &str| {
        json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":request,
            "title":"Penetration test sample", "periodFrom":"2026-01-01", "periodUntil":"2026-12-31",
            "reviewerMemberId":"auditor",
            "selections":[{"kind":"report","findingId":finding,"reportId":report}]
        })
    };
    let (status, selected) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(engagement("selected", &report_id)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{selected}");
    let (status, unselected) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(engagement("unselected", retest_id)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unselected}");
    let through = |engagement: &Value| {
        format!(
            "{ENGAGEMENTS}/{}/findings/{finding}/reports/{report_id}/file",
            engagement["id"].as_str().unwrap()
        )
    };
    let before = events(&pool, &workspace, "auditor", "audit_report_read").await;
    let (status, body, headers) = download(&app, &through(&selected), &auditor).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, bytes);
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        events(&pool, &workspace, "auditor", "audit_report_read").await,
        before + 1
    );
    let (status, evidence) = call(
        &app,
        &format!(
            "{ENGAGEMENTS}/{}/findings/{finding}/reports/{report_id}",
            selected["id"].as_str().unwrap()
        ),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{evidence}");
    assert_eq!(evidence["report"]["file"], file);
    for cookie in [&auditor, &participant, &foreign] {
        assert_eq!(call(&app, &through(&unselected), cookie, None).await, hidden);
    }
    for cookie in [&participant, &foreign] {
        assert_eq!(call(&app, &through(&selected), cookie, None).await, hidden);
    }

    // Without private storage the details say so, the upload is refused and nothing changes.
    let unconfigured = crate::app(
        AppState {
            evidence_store: None,
            ..state.clone()
        },
        FilePath::new("unused"),
    )
    .layer(Extension(DocumentLimits::default()));
    let (status, details) = call(&unconfigured, &detail, &tester, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(details["reportFileLimits"], Value::Null);
    let (status, body) = upload(
        &unconfigured,
        &upload_path(&workspace, &finding, "tester", "unconfigured", ""),
        &tester,
        bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "document_storage_unavailable");
}
