//! Training material uploaded as a file: stored in private document storage, named by the
//! training, and downloaded by the people it is assigned to.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{Fixture, TRAININGS, fixture, send};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, sign_in},
    evidence_documents::settings::DocumentLimits,
    evidence_store::EvidenceStore,
};

const PDF: &[u8] = b"%PDF-1.7 synthetic awareness slides";

fn router_with_store(fixture: &Fixture, root: PathBuf) -> (Router, EvidenceStore) {
    let store = EvidenceStore::open(root).unwrap();
    let app = crate::app(
        AppState {
            pool: fixture.pool.clone(),
            evidence_store: Some(store.clone()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
    .layer(Extension(DocumentLimits::default()));
    (app, store)
}

#[allow(clippy::too_many_arguments)]
async fn upload(
    app: &Router,
    fixture: &Fixture,
    cookie: &str,
    member: &str,
    request: &str,
    file_name: &str,
    content_type: &str,
    bytes: &[u8],
) -> (StatusCode, Value) {
    let path = format!(
        "/api/program/training-files?workspaceId={}&memberId={member}&requestId={request}&fileName={file_name}",
        fixture.workspace
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn download(app: &Router, path: &str, cookie: &str) -> (StatusCode, String, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let disposition = response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, disposition, bytes.to_vec())
}

async fn create(
    app: &Router,
    fixture: &Fixture,
    request: &str,
    material: Value,
) -> (StatusCode, Value) {
    let mut payload = json!({
        "workspaceId": fixture.workspace,
        "memberId": "priya",
        "requestId": request,
        "title": format!("Awareness {request}"),
        "dueDays": 30,
        "audience": { "everyone": true },
    });
    payload
        .as_object_mut()
        .unwrap()
        .extend(material.as_object().unwrap().clone());
    send(app, Method::POST, TRAININGS, &fixture.priya, Some(payload)).await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn an_uploaded_file_is_the_material_people_download_from_their_work_list() {
    let fixture = fixture().await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let (app, store) = router_with_store(&fixture, root.path().to_path_buf());

    // Without document storage only links and videos are offered.
    let (status, without) = fixture.get(TRAININGS, &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{without}");
    assert_eq!(without["fileLimits"], Value::Null);
    let (status, with) = send(&app, Method::GET, TRAININGS, &fixture.priya, None).await;
    assert_eq!(status, StatusCode::OK, "{with}");
    let types = with["fileLimits"]["contentTypes"].as_array().unwrap();
    assert!(types.contains(&json!("video/mp4")), "{with}");
    assert!(types.contains(&json!("application/pdf")), "{with}");

    // A program manager uploads it; the same request again answers the same file.
    let (status, file) = upload(
        &app,
        &fixture,
        &fixture.priya,
        "priya",
        "slides-1",
        "awareness.pdf",
        "application/pdf",
        PDF,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{file}");
    assert_eq!(file["fileName"], "awareness.pdf");
    assert_eq!(file["sizeBytes"], PDF.len());
    let (status, again) = upload(
        &app,
        &fixture,
        &fixture.priya,
        "priya",
        "slides-1",
        "awareness.pdf",
        "application/pdf",
        PDF,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["id"], file["id"]);
    let (status, reused) = upload(
        &app,
        &fixture,
        &fixture.priya,
        "priya",
        "slides-1",
        "other.pdf",
        "application/pdf",
        PDF,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");

    // Only material types, checked from the bytes; and only program managers upload.
    let (status, _) = upload(
        &app,
        &fixture,
        &fixture.priya,
        "priya",
        "page-1",
        "page.html",
        "text/html",
        b"<html>",
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let (status, _) = upload(
        &app,
        &fixture,
        &fixture.priya,
        "priya",
        "fake-1",
        "clip.mp4",
        "video/mp4",
        PDF,
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let (status, _) = upload(
        &app,
        &fixture,
        &fixture.sam,
        "sam",
        "sam-1",
        "awareness.pdf",
        "application/pdf",
        PDF,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A file training names the file and no address; a mismatch is refused.
    let file_id = file["id"].as_str().unwrap().to_owned();
    let (status, refused) = create(&app, &fixture, "f0", json!({ "materialKind": "file" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "training_material_file_unknown");
    let (status, refused) = create(
        &app,
        &fixture,
        "f0",
        json!({ "materialKind": "file", "materialFileId": "999999999999" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "training_material_file_unknown");
    let (status, _) = create(
        &app,
        &fixture,
        "f0",
        json!({ "materialKind": "link", "materialUrl": "https://learn.example.com", "materialFileId": file_id }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, created) = create(
        &app,
        &fixture,
        "f1",
        json!({ "materialKind": "file", "materialFileId": file_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let training = &created["training"];
    assert_eq!(training["materialKind"], "file");
    assert_eq!(training["materialUrl"], Value::Null);
    assert_eq!(training["materialFile"]["fileName"], "awareness.pdf");
    let id = training["id"].as_str().unwrap().to_owned();

    // Sam is assigned: the material is on their list and downloads as an attachment.
    let (status, mine) = send(&app, Method::GET, "/api/trainings/mine", &fixture.sam, None).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    let assigned = mine["trainings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == id.as_str())
        .unwrap();
    assert_eq!(assigned["materialFile"]["id"], file_id.as_str());
    let mine_path = format!("/api/trainings/{id}/material");
    let (status, disposition, bytes) = download(&app, &mine_path, &fixture.sam).await;
    assert_eq!(status, StatusCode::OK);
    assert!(disposition.starts_with("attachment"), "{disposition}");
    assert_eq!(bytes, PDF);
    let (status, _, bytes) =
        download(&app, &format!("{TRAININGS}/{id}/material"), &fixture.priya).await;
    assert_eq!((status, bytes.as_slice()), (StatusCode::OK, PDF));

    // The outside reviewer is not assigned, and another workspace sees nothing.
    let (status, _, _) = download(&app, &mine_path, &fixture.rita).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let other_workspace = access::random_token().unwrap();
    let stranger = sign_in(
        &fixture.pool,
        &app,
        &other_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let (status, _, _) = download(&app, &mine_path, &stranger).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, refused) = send(
        &app,
        Method::POST,
        TRAININGS,
        &stranger,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "priya",
            "requestId": "theirs",
            "title": "Not yours",
            "materialKind": "file",
            "materialFileId": file_id,
            "dueDays": 30,
            "audience": { "everyone": true },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "training_material_file_unknown");

    // Moving the training to a link drops the download but keeps the stored file.
    let (status, updated) = send(
        &app,
        Method::PUT,
        &format!("{TRAININGS}/{id}"),
        &fixture.priya,
        Some(json!({
            "workspaceId": fixture.workspace,
            "memberId": "priya",
            "title": "Awareness f1",
            "materialKind": "link",
            "materialUrl": "https://learn.example.com/awareness",
            "dueDays": 30,
            "audience": { "everyone": true },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["training"]["materialFile"], Value::Null);
    let (status, _, _) = download(&app, &mine_path, &fixture.sam).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let digest = crate::evidence_store::sha256(PDF);
    assert_eq!(store.read(&digest).await.unwrap(), PDF);
}
