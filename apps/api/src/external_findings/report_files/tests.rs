use std::{fs, os::unix::fs::PermissionsExt, path::Path as FilePath};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    access::{AccessPolicy, Role},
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
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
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

/// Report file downloads the member made: engagement, finding, report and file of each.
async fn downloads(
    pool: &PgPool,
    workspace: &str,
    member: &str,
) -> Vec<(Option<String>, String, String, String)> {
    sqlx::query_as(
        "SELECT audit_engagement_id, external_finding_id, audit_item_id, report_file_id::text
         FROM access_events
         WHERE workspace_id = $1 AND member_id = $2 AND kind = 'external_report_file_downloaded'
         ORDER BY id",
    )
    .bind(workspace)
    .bind(member)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The operator releases a drafted engagement to its audit team.
async fn release(app: &Router, workspace: &str, cookie: &str, engagement: &Value) {
    let (status, released) = call(
        app,
        &format!(
            "{ENGAGEMENTS}/{}/release",
            engagement["id"].as_str().unwrap()
        ),
        cookie,
        Some(json!({"workspaceId":workspace, "memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
}

fn sql_state(error: sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .unwrap()
        .into_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tester_attaches_the_report_file_and_the_server_fingerprints_it() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    // Only the assigned tester uploads: another tester and other workspaces see no finding, and
    // other roles are refused.
    for (cookie, refused) in [
        (&other_tester, &hidden),
        (&participant, &wrong_role),
        (&operator, &wrong_role),
        (&auditor, &wrong_role),
    ] {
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
            *refused,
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
    let mut other_bytes = bytes.clone();
    other_bytes.extend_from_slice(b" with another page");
    let (status, body) = upload(
        &app,
        &upload_path(&workspace, &finding, "tester", "file", ""),
        &tester,
        other_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "request_id_reused");
    let file_id = file["id"].as_str().unwrap();

    // Only the member who uploaded the file can name it, even on the same finding.
    let reassign = |member: &'static str| {
        sqlx::query(
            "UPDATE external_finding_assignments SET member_id = $3
             WHERE workspace_id = $1 AND finding_id = $2",
        )
        .bind(&workspace)
        .bind(&finding)
        .bind(member)
        .execute(&pool)
    };
    reassign("other-tester").await.unwrap();
    let (status, body) = call(
        &app,
        &reports,
        &other_tester,
        Some(json!({
            "workspaceId":workspace, "memberId":"other-tester", "requestId":"reassigned",
            "assessedOn":"2026-02-01", "outcome":"finding_confirmed", "summary":"Reassigned tester",
            "reportFileId":file_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "report_file_unavailable");
    reassign("tester").await.unwrap();

    // The report names the stored file; a digest sent with it is refused.
    let stored = json!({"reportFileId":file_id});
    let mut with_digest = stored.clone();
    with_digest["documentDigest"] = json!(digest);
    let (status, body) = call(
        &app,
        &reports,
        &tester,
        Some(report(
            &workspace,
            "digest",
            "2026-02-01",
            "finding_confirmed",
            with_digest,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, recorded) = call(
        &app,
        &reports,
        &tester,
        Some(report(
            &workspace,
            "original",
            "2026-02-01",
            "finding_confirmed",
            stored.clone(),
        )),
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
            Some(report(
                &workspace,
                "original",
                "2026-02-01",
                "finding_confirmed",
                stored.clone()
            )),
        )
        .await,
        (StatusCode::OK, recorded.clone())
    );
    let report_id = recorded["id"].as_str().unwrap().to_owned();
    let file_path = format!("{reports}/{report_id}/file");

    // The database itself refuses a stored file with another digest, or with a custodian reference.
    let file_number: i64 = file_id.parse().unwrap();
    for (revision, reference, digest, refusal) in [
        (90, None, format!("sha256:{}", "b".repeat(64)), "23503"),
        (91, Some("custodian.pdf"), digest.clone(), "23514"),
    ] {
        let refused = sqlx::query(
            "INSERT INTO external_finding_reports
                 (workspace_id, finding_id, revision_number, recorded_by_member_id, request_id,
                  assessed_on, document_reference, document_digest, summary, outcome, file_id)
             VALUES ($1, $2, $3, 'tester', $4, DATE '2026-02-02', $5, $6, 'Direct write', 'resolved', $7)",
        )
        .bind(&workspace)
        .bind(&finding)
        .bind(revision)
        .bind(format!("direct-{revision}"))
        .bind(reference)
        .bind(&digest)
        .bind(file_number)
        .execute(&pool)
        .await
        .unwrap_err();
        assert_eq!(sql_state(refused), refusal, "revision {revision}");
    }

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
            Some(report(
                &workspace,
                "mixed",
                "2026-03-02",
                "resolved",
                document,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let retest_id = retest["id"].as_str().unwrap();
    assert_eq!(
        call(&app, &format!("{reports}/{retest_id}/file"), &tester, None).await,
        hidden
    );

    // The tester and operators read the stored file, as attachments, and each read is recorded
    // with the finding, report and file.
    let read = (None, finding.clone(), report_id.clone(), file_id.to_owned());
    for (cookie, member) in [(&tester, "tester"), (&operator, "operator")] {
        let before = downloads(&pool, &workspace, member).await;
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
        let after = downloads(&pool, &workspace, member).await;
        assert_eq!(after[..before.len()], before[..], "{member}");
        assert_eq!(
            &after[before.len()..],
            std::slice::from_ref(&read),
            "{member}"
        );
    }
    let (status, details) = call(&app, &detail, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(details["reports"][1]["file"], file);

    // Unassigned testers and other workspaces see no file, exactly like a missing one; reviewers
    // outside an engagement and participants are refused by role.
    for (cookie, refused) in [
        (&auditor, &wrong_role),
        (&participant, &wrong_role),
        (&other_tester, &hidden),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &file_path, cookie, None).await, *refused);
    }

    // A reviewer reads the file only through an engagement that selected the report.
    let engagement = |request: &str, report: &str| {
        json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":request,
            "title":"Penetration test sample", "periodFrom":"2026-01-01", "periodUntil":"2026-12-31",
            "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "reviewerMemberId":"auditor",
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
    for drafted in [&selected, &unselected] {
        release(&app, &workspace, &operator, drafted).await;
    }
    let through = |engagement: &Value| {
        format!(
            "{ENGAGEMENTS}/{}/findings/{finding}/reports/{report_id}/file",
            engagement["id"].as_str().unwrap()
        )
    };
    let (status, body, headers) = download(&app, &through(&selected), &auditor).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, bytes);
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let through_engagement = (
        selected["id"].as_str().map(str::to_owned),
        read.1.clone(),
        read.2.clone(),
        read.3.clone(),
    );
    assert_eq!(
        downloads(&pool, &workspace, "auditor").await,
        [through_engagement]
    );

    // A download event names a report together with the file that report stores.
    let refused = sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, external_finding_id, audit_item_id, report_file_id)
         VALUES ($1, 'tester', 'external_report_file_downloaded', $2, $3, $4)",
    )
    .bind(&workspace)
    .bind(&finding)
    .bind(retest_id)
    .bind(file_number)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(sql_state(refused), "23503");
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
    for (cookie, refused) in [
        (&auditor, &hidden),
        (&participant, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(
            call(&app, &through(&unselected), cookie, None).await,
            *refused
        );
    }
    for (cookie, refused) in [(&participant, &wrong_role), (&foreign, &hidden)] {
        assert_eq!(
            call(&app, &through(&selected), cookie, None).await,
            *refused
        );
    }

    // The file route follows the audit team's rule for every engagement route: once an engagement
    // is completed or its access window has passed, its file reads like a missing one and records
    // no download, while another open engagement keeps the reviewer signed in.
    let (status, windowed) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(engagement("windowed", &report_id)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{windowed}");
    release(&app, &workspace, &operator, &windowed).await;
    let (status, body, _) = download(&app, &through(&windowed), &auditor).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, bytes);
    let recorded = downloads(&pool, &workspace, "auditor").await;
    assert_eq!(recorded.len(), 2);
    sqlx::query(
        "UPDATE audit_engagements SET access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(windowed["id"].as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, completed) = call(
        &app,
        &format!(
            "{ENGAGEMENTS}/{}/complete",
            selected["id"].as_str().unwrap()
        ),
        &operator,
        Some(json!({"workspaceId":workspace, "memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{completed}");
    for closed in [&selected, &windowed] {
        assert_eq!(call(&app, &through(closed), &auditor, None).await, hidden);
    }
    assert_eq!(downloads(&pool, &workspace, "auditor").await, recorded);
    let (status, open) = call(
        &app,
        &format!("{ENGAGEMENTS}/{}", unselected["id"].as_str().unwrap()),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{open}");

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

async fn assigned_finding(app: &Router, workspace: &str, operator: &str) -> String {
    let (status, finding) = call(
        app,
        FINDINGS,
        operator,
        Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"finding",
            "title":"Synthetic penetration test", "scope":"Fixture scope", "testerMemberId":"tester",
            "remediationOwnerMemberId":"operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    finding["id"].as_str().unwrap().to_owned()
}

/// A body whose client starts sending and never finishes. The receiver learns when the server
/// starts reading it, or that the request ended without reading it.
fn unfinished_body() -> (Body, tokio::sync::oneshot::Receiver<()>) {
    use futures_util::StreamExt;
    let (reading, read) = tokio::sync::oneshot::channel();
    let stream = futures_util::stream::once(async move {
        let _ = reading.send(());
        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"%PDF-1.7 "))
    })
    .chain(futures_util::stream::pending());
    (Body::from_stream(stream), read)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slow_uploads_hold_no_database_connection() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let setup = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    // The server's own pool: a request that waits past its acquire timeout fails.
    let pool = crate::database_pool()
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(EvidenceStore::open(root.path().to_path_buf()).unwrap()),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app =
        crate::app(state, FilePath::new("unused")).layer(Extension(DocumentLimits::default()));
    let operator = sign_in(&app, &setup, &workspace, "operator", Role::Operator).await;
    let tester = sign_in(&app, &setup, &workspace, "tester", Role::Tester).await;
    let bystander = sign_in(&app, &setup, &other_workspace, "operator", Role::Operator).await;
    let finding = assigned_finding(&app, &workspace, &operator).await;
    let stored = b"%PDF-1.7 synthetic stored document".to_vec();
    let declared = format!("sha256:{}", sha256(&stored));
    let document = format!(
        "/api/documents?workspaceId={workspace}&memberId=operator&title=Access%20review\
         &classification=confidential&ownerMemberId=operator&fileName=review.pdf&sha256={declared}"
    );
    let (status, created) = upload(
        &app,
        &format!("{document}&requestId=stored"),
        &operator,
        stored,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let version = format!(
        "/api/documents/{}/versions?workspaceId={workspace}&memberId=operator\
         &fileName=review.pdf&sha256={declared}",
        created["document"]["id"].as_str().unwrap()
    );

    for (route, cookie, path) in [
        (
            "report file",
            &tester,
            format!(
                "{FINDINGS}/{finding}/report-files?workspaceId={workspace}&memberId=tester\
                 &fileName=report.pdf&requestId=slow"
            ),
        ),
        ("document", &operator, format!("{document}&requestId=slow")),
        (
            "document version",
            &operator,
            format!("{version}&requestId=slow"),
        ),
    ] {
        // As many clients as the pool has connections start an upload and never finish it.
        let mut uploads = Vec::new();
        for client in 0..pool.options().get_max_connections() {
            let (body, read) = unfinished_body();
            let request = Request::post(format!("{path}-{client}"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/pdf")
                .header(header::COOKIE, cookie.as_str())
                .body(body)
                .unwrap();
            uploads.push(tokio::spawn(app.clone().oneshot(request)));
            read.await
                .unwrap_or_else(|_| panic!("{route}: the upload was not read"));
        }

        // Everyone else, in this workspace and in others, still gets an answer.
        let (status, body) = call(&app, &format!("{FINDINGS}/{finding}"), &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{route}: {body}");
        let (status, body) = call(&app, "/api/workspace/activity", &bystander, None).await;
        assert_eq!(status, StatusCode::OK, "{route}: {body}");
        for upload in uploads {
            upload.abort();
        }
    }
}

async fn run_failed_document_upload_keeps_a_report_files_object() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_report_trigger", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
        let workspace = access::random_token().unwrap();
        let state = AppState {
            pool: pool.clone(),
            evidence_store: Some(store.clone()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let app =
            crate::app(state, FilePath::new("unused")).layer(Extension(DocumentLimits::default()));
        let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator).await;
        let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester).await;
        let finding = assigned_finding(&app, &workspace, &operator).await;
        let bytes = b"%PDF-1.7 synthetic penetration test report".to_vec();
        let (status, file) = upload(
            &app,
            &upload_path(&workspace, &finding, "tester", "report", ""),
            &tester,
            bytes.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{file}");
        let (status, recorded) = call(
            &app,
            &format!("{FINDINGS}/{finding}/reports"),
            &tester,
            Some(report(
                &workspace,
                "original",
                "2026-02-01",
                "finding_confirmed",
                json!({"reportFileId":file["id"]}),
            )),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{recorded}");

        // An operator uploads the same bytes as a document, and storing its version fails.
        let marker = &workspace[..16];
        sqlx::query(&format!(
            "CREATE FUNCTION refuse_version_{marker}() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'version refused'; END $$"
        ))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(&format!(
            "CREATE TRIGGER refuse_{marker} BEFORE INSERT ON evidence_document_versions FOR EACH ROW
             WHEN (NEW.workspace_id = '{workspace}') EXECUTE FUNCTION refuse_version_{marker}()"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let (status, body) = upload(
            &app,
            &format!(
                "/api/documents?workspaceId={workspace}&memberId=operator&requestId=same-bytes\
                 &title=Penetration%20test&classification=confidential&ownerMemberId=operator\
                 &fileName=report.pdf&sha256=sha256:{}",
                sha256(&bytes)
            ),
            &operator,
            bytes.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        for statement in [
            format!("DROP TRIGGER refuse_{marker} ON evidence_document_versions"),
            format!("DROP FUNCTION refuse_version_{marker}()"),
        ] {
            sqlx::query(&statement).execute(&pool).await.unwrap();
        }

        // The report still downloads: the failed upload did not remove the object it stores.
        let (status, body, _) = download(
            &app,
            &format!(
                "{FINDINGS}/{finding}/reports/{}/file",
                recorded["id"].as_str().unwrap()
            ),
            &tester,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, bytes);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_failed_document_upload_keeps_a_report_files_object() {
    run_failed_document_upload_keeps_a_report_files_object().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ddl_isolation_failed_document_upload_does_not_block_shared_main_readers() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "evidence_document_versions",
        run_failed_document_upload_keeps_a_report_files_object,
        "SELECT count(*) FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'evidence_document_versions'
           AND t.tgname LIKE 'refuse_%'",
    )
    .await;
}
