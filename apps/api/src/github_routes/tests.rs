use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::access::Role;
use crate::evidence_store::EvidenceStore;
use crate::github_transport::fake_listing;

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn post_fixture(
    router: &Router,
    cookie: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    request_fixture(router, cookie, axum::http::Method::POST, path, body).await
}

async fn post_fixture_response(router: &Router, cookie: &str, path: &str, body: Value) -> Response {
    request_fixture_response(router, cookie, axum::http::Method::POST, path, body).await
}

async fn request_fixture(
    router: &Router,
    cookie: &str,
    method: axum::http::Method,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = request_fixture_response(router, cookie, method, path, body).await;
    (
        response.status(),
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap(),
    )
}

async fn request_fixture_response(
    router: &Router,
    cookie: &str,
    method: axum::http::Method,
    path: &str,
    body: Value,
) -> Response {
    router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn sign_in_fixture(router: &Router, code: &str) -> String {
    let response = post_fixture_response(router, "", "/api/session", json!({"code": code})).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn oidc_fixture_session(
    pool: &sqlx::PgPool,
    access_policy: &AccessPolicy,
    workspace: &str,
    member: &str,
) -> String {
    let policy = access_policy.oidc.as_ref().unwrap();
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, Role::Operator, None)
        .await
        .unwrap();
    crate::oidc_store::link(&mut tx, workspace, member, &policy.issuer, member)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, authentication_method, identity_issuer,
                               identity_subject, identity_acr, oidc_generation)
         VALUES ($1, $2, $3, 'oidc', $4, $3, $5, $6)",
    )
    .bind(digest.as_slice()).bind(workspace).bind(member).bind(&policy.issuer)
    .bind(&policy.acr).bind(policy.generation).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    access_policy.cookie(&token, 3600)[0]
        .1
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

mod bundle_window;
mod connection_health;
pub(crate) mod harness;
mod verify;
mod window_member_binding;
mod writer_policy_lock;
