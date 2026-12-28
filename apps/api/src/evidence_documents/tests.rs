use open_compliance_core::canonical_json::hex_lower;
use std::{
    fs,
    io::{Cursor, Write},
    os::unix::fs::PermissionsExt,
    path::Path as FilePath,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use open_compliance_core::{
    malware_scan::{self, Scanner},
    scratch_database::ScratchDatabase,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

use super::*;
use crate::{access::AccessPolicy, evidence_store::MAX_OBJECT_BYTES};

const ORIGIN: &str = "http://127.0.0.1:3000";
const DOCUMENTS: &str = "/api/documents";

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(Sha256::digest(bytes)))
}

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":code}).to_string()))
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

async fn get(app: &Router, path: &str, cookie: Option<&str>) -> Response {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn json_of(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn upload(
    app: &Router,
    path: &str,
    cookie: &str,
    content_type: &str,
    bytes: Vec<u8>,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    json_of(response).await
}

fn new_document(workspace: &str, request: &str, title: &str, sha256: &str) -> String {
    format!(
        "{DOCUMENTS}?workspaceId={workspace}&memberId=operator&requestId={request}&title={title}\
         &classification=confidential&ownerMemberId=accountable&fileName=access%20review.pdf&sha256={sha256}"
    )
}

fn with_file_name(path: String, file_name: &str) -> String {
    path.replace(
        "fileName=access%20review.pdf",
        &format!("fileName={file_name}"),
    )
}

fn new_version(workspace: &str, id: &str, request: &str, sha256: &str) -> String {
    format!(
        "{DOCUMENTS}/{id}/versions?workspaceId={workspace}&memberId=operator&requestId={request}\
         &fileName=access%20review%20v2.pdf&sha256={sha256}"
    )
}

fn object_count(root: &FilePath) -> usize {
    fs::read_dir(root.join("objects"))
        .map(|entries| entries.count())
        .unwrap_or(0)
}

#[test]
fn downloads_are_attachments_that_cannot_render_or_run() {
    let response = attachment(
        "text/plain",
        "notes\"; filename=evil.html",
        b"<script>alert(1)</script>".to_vec(),
    );
    let headers = response.headers();
    let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(disposition.starts_with("attachment; filename=\"notes__ filename_evil.html\";"));
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        headers[header::CONTENT_SECURITY_POLICY],
        "sandbox; default-src 'none'"
    );
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn documents_keep_hashed_immutable_versions_behind_object_authorization() {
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "accountable", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    let first = b"%PDF-1.7 synthetic access review, version one".to_vec();
    let second = b"%PDF-1.7 synthetic access review, version two".to_vec();

    // Refusals before anything is stored: type, hash, empty file and size.
    let (status, body) = upload(
        &app,
        &new_document(&workspace, "html", "Access%20review", &digest(b"<html>")),
        &operator,
        "text/html",
        b"<html>".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
    assert_eq!(body["error"], "document_type_not_allowed");
    let (status, body) = upload(
        &app,
        &new_document(&workspace, "mismatch", "Access%20review", &digest(&second)),
        &operator,
        "application/pdf",
        first.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "document_hash_mismatch");
    let (status, body) = upload(
        &app,
        &new_document(&workspace, "empty", "Access%20review", &digest(b"")),
        &operator,
        "application/pdf",
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "document_empty");
    let mut oversized = first.clone();
    oversized.resize(MAX_OBJECT_BYTES + 1, b' ');
    let (status, body) = upload(
        &app,
        &new_document(
            &workspace,
            "oversized",
            "Access%20review",
            &digest(&oversized),
        ),
        &operator,
        "application/pdf",
        oversized,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "document_too_large");
    let limited = crate::app(state.clone(), FilePath::new("unused")).layer(Extension(
        DocumentLimits::default().with_max_bytes(first.len() - 1),
    ));
    let (status, body) = upload(
        &limited,
        &new_document(&workspace, "limited", "Access%20review", &digest(&first)),
        &operator,
        "application/pdf",
        first.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "document_too_large");

    // The file name and the leading bytes must both match the declared type.
    let html = b"<!DOCTYPE html><script>alert(1)</script>".to_vec();
    let executable = b"MZ\x90\x00\x03 synthetic executable".to_vec();
    for (request, file_name, content_type, bytes) in [
        ("html-as-text", "report.txt", "text/plain", &html),
        ("html-name", "report.html", "text/plain", &html),
        (
            "exe-as-pdf",
            "invoice.pdf.exe",
            "application/pdf",
            &executable,
        ),
        ("exe-name", "invoice.pdf.exe", "application/pdf", &first),
        ("exe-bytes", "invoice.pdf", "application/pdf", &executable),
        ("pdf-as-png", "chart.png", "image/png", &first),
    ] {
        let path = with_file_name(
            new_document(&workspace, request, "Access%20review", &digest(bytes)),
            file_name,
        );
        let (status, body) = upload(&app, &path, &operator, content_type, bytes.clone()).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{request}");
        assert_eq!(body["error"], "document_type_not_allowed", "{request}");
    }
    for (request, file_name) in [
        ("bidi-override", "invoice%E2%80%AEfdp.pdf"),
        ("bidi-isolate", "invoice%E2%81%A6fdp.pdf"),
        ("control", "invoice%07.pdf"),
    ] {
        let path = with_file_name(
            new_document(&workspace, request, "Access%20review", &digest(&first)),
            file_name,
        );
        let (status, body) = upload(&app, &path, &operator, "application/pdf", first.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}");
        assert_eq!(body["error"], "invalid_request", "{request}");
    }
    assert_eq!(object_count(root.path()), 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM evidence_documents WHERE workspace_id=$1"
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );

    // Upload, replay and conflicting replay.
    let create = new_document(&workspace, "upload-1", "Access%20review", &digest(&first));
    let (status, created) =
        upload(&app, &create, &operator, "application/pdf", first.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["version"]["digest"], digest(&first));
    assert_eq!(created["version"]["version"], 1);
    assert_eq!(created["document"]["ownerMemberId"], "accountable");
    let id = created["document"]["id"].as_str().unwrap().to_owned();
    let (status, replay) = upload(&app, &create, &operator, "application/pdf", first.clone()).await;
    assert_eq!(
        (status, &replay["document"]["id"]),
        (StatusCode::OK, &created["document"]["id"])
    );
    let reused = new_document(&workspace, "upload-1", "Access%20review", &digest(&second));
    let (status, _) = upload(&app, &reused, &operator, "application/pdf", second.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A second version leaves the first downloadable with its original hash.
    let (status, revised) = upload(
        &app,
        &new_version(&workspace, &id, "upload-2", &digest(&second)),
        &operator,
        "application/pdf",
        second.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["version"]["version"], 2);
    for (version, bytes) in [(1, &first), (2, &second)] {
        let response = get(
            &app,
            &format!("{DOCUMENTS}/{id}/versions/{version}/download"),
            Some(&operator),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .starts_with("attachment;")
        );
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        let downloaded = to_bytes(response.into_body(), MAX_OBJECT_BYTES)
            .await
            .unwrap();
        assert_eq!(digest(&downloaded), digest(bytes));
    }
    let (status, detail) =
        json_of(get(&app, &format!("{DOCUMENTS}/{id}"), Some(&operator)).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["document"]["versionCount"], 2);
    assert_eq!(detail["versions"][0]["version"], 2);
    assert_eq!(detail["versions"][1]["digest"], digest(&first));
    assert_eq!(detail["limits"]["maxBytes"], MAX_OBJECT_BYTES);
    let (status, page) = json_of(get(&app, DOCUMENTS, Some(&operator)).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["limits"]["maxBytes"], MAX_OBJECT_BYTES);
    assert_eq!(page["documents"][0]["id"], id.as_str());
    assert_eq!(
        page["documents"][0]["currentVersion"]["digest"],
        digest(&second)
    );
    assert_eq!(page["total"], 1);
    for (query, total) in [
        ("search=ACCESS&classification=confidential", 1),
        ("search=payroll", 0),
        ("classification=internal", 0),
    ] {
        let (status, page) =
            json_of(get(&app, &format!("{DOCUMENTS}?{query}"), Some(&operator)).await).await;
        assert_eq!(
            (status, &page["total"]),
            (StatusCode::OK, &json!(total)),
            "{query}"
        );
    }

    // Other roles in the workspace are refused per object and every attempt is recorded.
    let denied_before = denied_events(&pool, &workspace).await;
    for cookie in [&reviewer, &tester, &participant] {
        for path in [
            format!("{DOCUMENTS}/{id}"),
            format!("{DOCUMENTS}/{id}/versions/1/download"),
            format!("{DOCUMENTS}/{id}/uses"),
            DOCUMENTS.to_owned(),
        ] {
            let (status, body) = json_of(get(&app, &path, Some(cookie)).await).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(body["error"], "document_access_denied");
        }
        let (status, _) = upload(
            &app,
            &new_version(&workspace, &id, "denied", &digest(&first)),
            cookie,
            "application/pdf",
            first.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, body) = upload(
            &app,
            &new_document(&workspace, "denied", "Access%20review", &digest(&first)),
            cookie,
            "application/pdf",
            first.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "document_access_denied");
    }
    assert_eq!(denied_events(&pool, &workspace).await, denied_before + 18);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM evidence_documents WHERE workspace_id=$1"
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM access_events
             WHERE workspace_id=$1 AND kind='document_access_denied' AND document_id=$2"
        )
        .bind(&workspace)
        .bind(id.parse::<i64>().unwrap())
        .fetch_one(&pool)
        .await
        .unwrap(),
        12
    );

    // Another workspace's document is indistinguishable from a missing one.
    let missing = "999999999999";
    for (target, cookie) in [(id.as_str(), &foreign), (missing, &operator)] {
        for path in [
            format!("{DOCUMENTS}/{target}"),
            format!("{DOCUMENTS}/{target}/versions/1/download"),
            format!("{DOCUMENTS}/{target}/uses"),
        ] {
            assert_eq!(
                json_of(get(&app, &path, Some(cookie)).await).await,
                (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
            );
        }
    }
    let (status, _) = upload(
        &app,
        &new_version(&foreign_workspace, &id, "foreign", &digest(&first)),
        &foreign,
        "application/pdf",
        first.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = upload(
        &app,
        &new_document(&workspace, "foreign", "Access%20review", &digest(&first)),
        &foreign,
        "application/pdf",
        first.clone(),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM evidence_documents WHERE request_id='foreign'
             AND workspace_id IN ($1, $2)"
        )
        .bind(&workspace)
        .bind(&foreign_workspace)
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    let (status, foreign_page) = json_of(get(&app, DOCUMENTS, Some(&foreign)).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (&foreign_page["total"], &foreign_page["documents"]),
        (&json!(0), &json!([]))
    );
    let (status, _) = json_of(get(&app, &format!("{DOCUMENTS}/{id}"), None).await).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A preview is recorded as viewed, never as a copy taken.
    let count = |kind: &'static str| {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind=$2",
        )
        .bind(&workspace)
        .bind(kind)
        .fetch_one(&pool)
    };
    let downloads = count("document_downloaded").await.unwrap();
    let read = format!("{DOCUMENTS}/{id}/versions/1/download");
    let preview = get(&app, &format!("{read}?purpose=preview"), Some(&operator)).await;
    assert_eq!(preview.status(), StatusCode::OK);
    let refused = get(&app, &format!("{read}?purpose=other"), Some(&operator)).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(count("document_viewed").await.unwrap(), 1);
    assert_eq!(count("document_downloaded").await.unwrap(), downloads);

    // Uploads and downloads appear in workspace activity, previews with the other reads.
    let (status, activity) =
        json_of(get(&app, "/api/workspace/activity", Some(&operator)).await).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!activity.to_string().contains("document_viewed"));
    let (status, activity) = json_of(
        get(
            &app,
            "/api/workspace/activity?reads=include",
            Some(&operator),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let kinds: Vec<(&str, Option<&str>)> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["kind"].as_str().unwrap(),
                event["documentId"].as_str(),
            )
        })
        .collect();
    for kind in [
        "document_uploaded",
        "document_downloaded",
        "document_viewed",
    ] {
        assert!(kinds.contains(&(kind, Some(id.as_str()))), "{kind}");
    }

    // Backup and restore into a clean store keep every version and its hash.
    let versions = sqlx::query_scalar::<_, String>(
        "SELECT content_digest FROM evidence_document_versions WHERE workspace_id=$1 ORDER BY version",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(versions.len(), 2);
    let mut archive = Vec::new();
    store.archive(&mut archive).unwrap();
    let restored_root = tempfile::tempdir().unwrap();
    fs::set_permissions(restored_root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let restored = EvidenceStore::open(restored_root.path().to_path_buf()).unwrap();
    restored
        .restore(archive.as_slice(), &hex_lower(Sha256::digest(&archive)))
        .unwrap();
    for (stored, original) in versions.iter().zip([&first, &second]) {
        let bytes = restored.read(stored).await.unwrap();
        assert_eq!(digest(&bytes), digest(original));
    }

    // Text passes as UTF-8 under its own extension and downloads under the stored name.
    let csv = "control,owner\nAccess review,Priya Shah\n"
        .as_bytes()
        .to_vec();
    let (status, created) = upload(
        &app,
        &with_file_name(
            new_document(&workspace, "csv", "Owners", &digest(&csv)),
            "owners.CSV",
        ),
        &operator,
        "text/csv",
        csv.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let response = get(
        &app,
        &format!(
            "{DOCUMENTS}/{}/versions/1/download",
            created["document"]["id"].as_str().unwrap()
        ),
        Some(&operator),
    )
    .await;
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/csv");
    assert!(
        response.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"owners.CSV\";")
    );
    assert_eq!(
        to_bytes(response.into_body(), MAX_OBJECT_BYTES)
            .await
            .unwrap(),
        csv
    );

    // Each Office format takes the same upload and attachment path as other evidence.
    for (extension, media, main, main_type) in [
        (
            "docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "word/document.xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        ),
        (
            "pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "ppt/presentation.xml",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        ),
        (
            "xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "xl/workbook.xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        ),
    ] {
        let types = format!(
            r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/{main}" ContentType="{main_type}"/></Types>"#
        );
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in [
            ("[Content_Types].xml", types.as_bytes()),
            (main, &b"<root/>"[..]),
        ] {
            writer
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        let bytes = writer.finish().unwrap().into_inner();
        assert!(
            verify_import_file(
                &DocumentLimits::default(),
                &format!("file.{extension}"),
                &bytes
            )
            .is_ok()
        );
        let spoofed = b"PK\x03\x04 [Content_Types].xml word/ ppt/ xl/".to_vec();
        let invalid_path = with_file_name(
            new_document(
                &workspace,
                &format!("fake-{extension}"),
                "Office",
                &digest(&spoofed),
            ),
            &format!("fake.{extension}"),
        );
        let (status, _) = upload(&app, &invalid_path, &operator, media, spoofed.clone()).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(
            verify_import_file(
                &DocumentLimits::default(),
                &format!("fake.{extension}"),
                &spoofed
            )
            .is_err()
        );
        let path = with_file_name(
            new_document(&workspace, extension, "Office", &digest(&bytes)),
            &format!("file.{extension}"),
        );
        let (status, uploaded) = upload(&app, &path, &operator, media, bytes.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{uploaded}");
        let response = get(
            &app,
            &format!(
                "{DOCUMENTS}/{}/versions/1/download",
                uploaded["document"]["id"].as_str().unwrap()
            ),
            Some(&operator),
        )
        .await;
        assert_eq!(response.headers()[header::CONTENT_TYPE], media);
        assert!(
            response.headers()[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .starts_with("attachment;")
        );
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        assert_eq!(
            to_bytes(response.into_body(), MAX_OBJECT_BYTES)
                .await
                .unwrap(),
            bytes
        );
    }
}

async fn denied_events(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='document_access_denied'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_participant_is_refused_and_recorded_on_a_router_without_upload_limits() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        FilePath::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;

    let response = get(&app, DOCUMENTS, Some(&participant)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!response.headers().contains_key(header::CONTENT_DISPOSITION));
    assert_eq!(json_of(response).await.1["error"], "document_access_denied");
    assert_eq!(denied_events(&pool, &workspace).await, 1);
    let refusal = sqlx::query_as::<_, (String, Option<i64>, Option<i32>)>(
        "SELECT member_id, document_id, document_version FROM access_events
         WHERE workspace_id=$1 AND kind='document_access_denied'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(refusal, ("participant".to_owned(), None, None));

    let bytes = b"%PDF-1.7 synthetic refused upload".to_vec();
    let (status, body) = upload(
        &app,
        &new_document(&workspace, "refused", "Refused", &digest(&bytes)),
        &participant,
        "application/pdf",
        bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "document_access_denied");
    assert_eq!(denied_events(&pool, &workspace).await, 2);

    // Routes that name a document refuse the role the same way for an unknown one, never with a
    // server fault, and record each attempt.
    let (status, _) = json_of(get(&app, &format!("{DOCUMENTS}/1"), Some(&participant)).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let download = format!("{DOCUMENTS}/1/versions/1/download");
    let (status, _) = json_of(get(&app, &download, Some(&participant)).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = upload(
        &app,
        &new_version(&workspace, "1", "refused-version", &digest(&bytes)),
        &participant,
        "application/pdf",
        bytes,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied_events(&pool, &workspace).await, 5);

    // Without private storage an operator can still list documents, and is told nothing can be
    // stored: the page carries no upload limits.
    let (status, page) = json_of(get(&app, DOCUMENTS, Some(&operator)).await).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page["limits"].is_null(), "{page}");
    assert_eq!(page["documents"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_failed_version_write_removes_its_object_unless_a_version_names_it() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
        "oc_ev_doc_trigger",
        |pool| async move {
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
            let app = crate::app(state, FilePath::new("unused"))
                .layer(Extension(DocumentLimits::default()));
            let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
            let _ = sign_in(&pool, &app, &workspace, "accountable", Role::Operator).await;

            let stored = b"%PDF-1.7 synthetic stored document".to_vec();
            // The bytes carry the workspace so the failed-write bytes stay distinct from `stored`.
            let unstored =
                format!("%PDF-1.7 synthetic document whose write fails {workspace}").into_bytes();
            let (status, created) = upload(
                &app,
                &new_document(&workspace, "stored", "Stored", &digest(&stored)),
                &operator,
                "application/pdf",
                stored.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            let id = created["document"]["id"].as_str().unwrap().to_owned();
            assert_eq!(object_count(root.path()), 1);

            // The version row insert fails in the first round and the commit fails in the second.
            let marker = &workspace[..16];
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE FUNCTION refuse_version_{marker}() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'version refused'; END $$"
            )))
            .execute(&pool)
            .await
            .unwrap();
            for (round, trigger) in [
                (
                    "insert",
                    format!("CREATE TRIGGER refuse_{marker} BEFORE INSERT"),
                ),
                (
                    "commit",
                    format!("CREATE CONSTRAINT TRIGGER refuse_{marker} AFTER INSERT"),
                ),
            ] {
                let deferred = if round == "commit" {
                    "DEFERRABLE INITIALLY DEFERRED"
                } else {
                    ""
                };
                sqlx::query(sqlx::AssertSqlSafe(format!(
                "{trigger} ON evidence_document_versions {deferred} FOR EACH ROW
                 WHEN (NEW.workspace_id = '{workspace}') EXECUTE FUNCTION refuse_version_{marker}()"
            )))
                .execute(&pool)
                .await
                .unwrap();

                let request = format!("fails-{round}");
                let (status, _) = upload(
                    &app,
                    &new_document(&workspace, &request, "Refused", &digest(&unstored)),
                    &operator,
                    "application/pdf",
                    unstored.clone(),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{round} document"
                );
                let (status, _) = upload(
                    &app,
                    &new_version(&workspace, &id, &request, &digest(&unstored)),
                    &operator,
                    "application/pdf",
                    unstored.clone(),
                )
                .await;
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{round} version");
                assert!(
                    store
                        .read(&evidence_store::sha256(&unstored))
                        .await
                        .is_err(),
                    "{round}: the object of a failed write stays behind"
                );
                assert_eq!(object_count(root.path()), 1, "{round}");

                // An object a stored version names survives a failed write of the same bytes.
                let (status, _) = upload(
                    &app,
                    &new_document(
                        &workspace,
                        &format!("same-{round}"),
                        "Again",
                        &digest(&stored),
                    ),
                    &operator,
                    "application/pdf",
                    stored.clone(),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{round} same bytes"
                );
                assert_eq!(
                    store.read(&evidence_store::sha256(&stored)).await.unwrap(),
                    stored,
                    "{round}"
                );
                let response = get(
                    &app,
                    &format!("{DOCUMENTS}/{id}/versions/1/download"),
                    Some(&operator),
                )
                .await;
                assert_eq!(response.status(), StatusCode::OK, "{round}");

                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP TRIGGER refuse_{marker} ON evidence_document_versions"
                )))
                .execute(&pool)
                .await
                .unwrap();
            }
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP FUNCTION refuse_version_{marker}()"
            )))
            .execute(&pool)
            .await
            .unwrap();
            assert_eq!(
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM evidence_document_versions WHERE workspace_id=$1"
                )
                .bind(&workspace)
                .fetch_one(&pool)
                .await
                .unwrap(),
                1
            );

            // The refused requests left nothing behind, so the same request IDs store the file now.
            let (status, created) = upload(
                &app,
                &new_document(&workspace, "fails-insert", "Refused", &digest(&unstored)),
                &operator,
                "application/pdf",
                unstored.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            assert_eq!(object_count(root.path()), 2);
        },
    )
    .await;
}

fn earlier_upload(bytes: &[u8]) -> Upload {
    let version = DocumentVersion {
        version: 1,
        digest: digest(bytes),
        size_bytes: bytes.len() as i64,
        content_type: "application/pdf".into(),
        file_name: "access review.pdf".into(),
        uploaded_by_member_id: "operator".into(),
        uploaded_by: person("operator"),
        uploaded_at: Utc::now(),
        uploaded_through: None,
        retention_due_at: None,
        tombstoned_at: None,
    };
    Upload {
        document: Document {
            id: "1".into(),
            title: "Access review".into(),
            classification: Classification::Confidential,
            owner_member_id: "accountable".into(),
            owner: person("accountable"),
            created_by_member_id: "operator".into(),
            created_by: person("operator"),
            created_at: Utc::now(),
            version_count: 1,
            current_version: version.clone(),
        },
        version,
    }
}

fn person(id: &str) -> PersonRef {
    PersonRef {
        id: id.into(),
        display_name: String::new(),
        active: Some(true),
        can_open: None,
    }
}

fn replayed(bytes: &[u8]) -> Received {
    Received {
        digest: evidence_store::sha256(bytes),
        content_type: "application/pdf".into(),
        file_name: "access review.pdf".into(),
        bytes: Bytes::copy_from_slice(bytes),
    }
}

fn replay_request(classification: Classification, owner: &str) -> NewDocument {
    NewDocument {
        workspace_id: "northwind".into(),
        member_id: "operator".into(),
        request_id: "upload-1".into(),
        title: "Access review".into(),
        classification,
        owner_member_id: owner.into(),
        file_name: "access review.pdf".into(),
        sha256: digest(b"%PDF-1.7 synthetic"),
    }
}

#[test]
fn a_document_replay_must_match_title_classification_owner_version_and_file() {
    let bytes = b"%PDF-1.7 synthetic access review";
    let same = |upload: &Upload, title: &str, input: &NewDocument, file: &[u8]| {
        let fields = NewDocumentFields {
            title,
            classification: input.classification,
            owner_member_id: &input.owner_member_id,
            request_id: &input.request_id,
            evidence_request: None,
            api_token_id: None,
        };
        same_document_upload(upload, &fields, &replayed(file))
    };
    let request = replay_request(Classification::Confidential, "accountable");
    let earlier = earlier_upload(bytes);
    assert!(same(&earlier, "Access review", &request, bytes));
    assert!(!same(&earlier, "Other title", &request, bytes));
    assert!(!same(
        &earlier,
        "Access review",
        &replay_request(Classification::Restricted, "accountable"),
        bytes
    ));
    assert!(!same(
        &earlier,
        "Access review",
        &replay_request(Classification::Confidential, "operator"),
        bytes
    ));
    assert!(!same(
        &earlier,
        "Access review",
        &request,
        b"%PDF-1.7 other"
    ));
    let mut later = earlier_upload(bytes);
    later.version.version = 2;
    assert!(!same(&later, "Access review", &request, bytes));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_upload_that_hides_a_script_or_malware_is_refused_and_never_stored() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        FilePath::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _accountable = sign_in(&pool, &app, &workspace, "accountable", Role::Operator).await;

    let comment_script = b"<!--x--><script>alert(1)</script>".to_vec();
    let bom_comment_script = b"\xef\xbb\xbf  \n<!--x--><script>alert(1)</script>".to_vec();
    let xml_pi = b"<?xml-stylesheet type=\"text/xsl\" href=\"evil.xsl\"?>".to_vec();

    for (request, file_name, content_type, bytes) in [
        ("comment-txt", "notes.txt", "text/plain", &comment_script),
        ("comment-csv", "export.csv", "text/csv", &comment_script),
        (
            "bom-comment-txt",
            "bom-notes.txt",
            "text/plain",
            &bom_comment_script,
        ),
        ("xml-pi-txt", "stylesheet.txt", "text/plain", &xml_pi),
    ] {
        let path = with_file_name(
            new_document(&workspace, request, "Notes", &digest(bytes)),
            file_name,
        );
        let (status, body) = upload(&app, &path, &operator, content_type, bytes.clone()).await;
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{request}: {body}"
        );
        assert_eq!(body["error"], "document_type_not_allowed", "{request}");
        assert!(
            verify_import_file(&settings::DocumentLimits::default(), file_name, bytes).is_err(),
            "verify_import_file must also refuse {request}"
        );
    }

    // With a malware scanner, only a file it found nothing in is stored.
    let scanner = fake_scanner().await;
    let send = async |request: &str, bytes: &[u8], scanner: Scanner| {
        let path = with_file_name(
            new_document(&workspace, request, "Notes", &digest(bytes)),
            "notes.txt",
        );
        let sent = upload(&app, &path, &operator, "text/plain", bytes.to_vec());
        malware_scan::with_scanner_for_tests(scanner, sent).await
    };
    for (request, bytes, status, reason) in [
        ("found", "VIRUS", 422, "file_malware_found"),
        ("password", "LOCKED", 422, "file_not_scannable"),
        ("too-long", "LONG", 422, "file_not_scannable"),
        ("error", "BROKEN", 503, "malware_scanner_unavailable"),
        ("silent", "SILENT", 503, "malware_scanner_unavailable"),
    ] {
        let (answered, body) = send(request, bytes.as_bytes(), scanner.clone()).await;
        assert_eq!(
            (answered.as_u16(), body["error"].as_str()),
            (status, Some(reason))
        );
    }
    let nobody = Scanner::Unix(root.path().join("no-scanner"));
    let (status, body) = send("away", b"clean", nobody).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "malware_scanner_unavailable");
    assert_eq!(object_count(root.path()), 0);

    // Activity says who sent what, and only of the file something was found in.
    let recorded: Vec<(String, Value)> = sqlx::query_as(
        "SELECT member_id, program_record FROM access_events WHERE workspace_id = $1 AND kind = $2",
    )
    .bind(&workspace)
    .bind(malware_scan::REFUSED_EVENT)
    .fetch_all(&pool)
    .await
    .unwrap();
    let entry = json!({
        "id": "refused_file", "displayName": "notes.txt", "previousName": null,
        "currentName": "Test.Virus",
    });
    assert_eq!(recorded, [("operator".to_owned(), entry)]);

    let (status, _) = send("clean", b"clean", scanner).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(object_count(root.path()), 1);
}

/// Answers like `clamd`, by the word the file holds; `SILENT` gets no answer.
async fn fake_scanner() -> Scanner {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut connection, _)) = listener.accept().await {
            let mut command = [0; 10];
            connection.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"zINSTREAM\0");
            let mut file = Vec::new();
            loop {
                let length = connection.read_u32().await.unwrap();
                if length == 0 {
                    break;
                }
                let mut part = vec![0; length as usize];
                connection.read_exact(&mut part).await.unwrap();
                file.extend(part);
            }
            let answer: &[u8] = match file.as_slice() {
                b"VIRUS" => b"stream: Test.Virus FOUND\0",
                b"LOCKED" => b"stream: Heuristics.Encrypted.PDF FOUND\0",
                b"LONG" => b"INSTREAM size limit exceeded. ERROR\0",
                b"BROKEN" => b"stream: Can't allocate memory ERROR\0",
                b"SILENT" => b"",
                _ => b"stream: OK\0",
            };
            connection.write_all(answer).await.unwrap();
        }
    });
    Scanner::Tcp(address)
}
