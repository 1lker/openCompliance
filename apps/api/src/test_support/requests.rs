//! Requests the router tests share: signing a member in, calling a route, and a register's CSV import
//! and download.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use open_compliance_identity::members::codes::issue_code;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::access::Role;

pub(crate) const ORIGIN: &str = "http://127.0.0.1:3000";
pub(crate) async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    sign_in_for(pool, app, workspace, member, role, None).await
}

/// [`sign_in`] for a reviewer who may read one check.
pub(crate) async fn sign_in_for(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = issue_code(pool, workspace, member, role, check)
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

pub(crate) async fn call(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = if body.is_some() {
        Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
    } else {
        Request::get(path)
    };
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let package = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/zip");
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    if package {
        return (
            status,
            open_compliance_audit::handoff_package::test_support::unpack(&bytes),
        );
    }
    if status == StatusCode::NO_CONTENT {
        return (status, Value::Null);
    }
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Imports the CSV `file` under `path` and checks what every register's import promises: a preview
/// saves nothing, only a confirmed preview is written, a retry answers the same, importing the
/// file again adds nothing, and a file bound to another workspace is refused. Answers the first
/// preview.
pub(crate) async fn import_csv(
    app: &Router,
    path: &str,
    cookie: &str,
    file: &Value,
    created: usize,
) -> Value {
    let (preview_path, apply_path) = (format!("{path}/preview"), format!("{path}/apply"));
    let apply = |request: &str, digest: &Value| json!({"file": file, "requestId": request, "previewDigest": digest});
    let (status, preview) = call(app, &preview_path, Some(cookie), Some(file.clone())).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let (_, again) = call(app, &preview_path, Some(cookie), Some(file.clone())).await;
    assert_eq!(again, preview, "a preview saved something");

    let mut foreign = file.clone();
    foreign["workspaceId"] = json!("another-workspace");
    let (status, _) = call(app, &preview_path, Some(cookie), Some(foreign.clone())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut body = apply("import-foreign", &preview["digest"]);
    body["file"] = foreign;
    let (status, _) = call(app, &apply_path, Some(cookie), Some(body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let stale = apply("import-1", &json!("0".repeat(64)));
    let (status, refused) = call(app, &apply_path, Some(cookie), Some(stale)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused, json!({"error": "import_preview_changed"}));

    let confirmed = apply("import-1", &preview["digest"]);
    for _ in 0..2 {
        let (status, done) = call(app, &apply_path, Some(cookie), Some(confirmed.clone())).await;
        assert_eq!(status, StatusCode::OK, "{done}");
        assert_eq!(done["created"], created);
    }

    let (_, second) = call(app, &preview_path, Some(cookie), Some(file.clone())).await;
    assert!(
        !outcomes(&second).contains(&"new"),
        "imported twice: {second}"
    );
    let repeated = apply("import-2", &second["digest"]);
    let (status, done) = call(app, &apply_path, Some(cookie), Some(repeated)).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["created"], 0);
    preview
}

/// The CSV file a register's list downloads as, `path` being its export with the filters.
pub(crate) async fn export_csv(app: &Router, path: &str, cookie: &str) -> String {
    let request = Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let file = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(status, StatusCode::OK, "{file}");
    file
}

/// What an import does with each row of its file.
pub(crate) fn outcomes(preview: &Value) -> Vec<&str> {
    preview["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["outcome"].as_str().unwrap())
        .collect()
}
