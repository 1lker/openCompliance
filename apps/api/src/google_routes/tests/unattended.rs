//! Unattended collection through the real router with real session cookies, against the
//! synthetic Google.

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use open_compliance_google_workspace::SCOPES;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use crate::access::Role;

pub(super) const ORIGIN: &str = "http://localhost:3000";
pub(super) const BASE: &str = "/api/connectors/google-workspace";

/// Every response body and log line the test saw, to prove the token never appears in them.
#[derive(Clone, Default)]
pub(super) struct Seen(pub(super) Arc<Mutex<Vec<u8>>>);

impl Write for Seen {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) struct Client {
    pub(super) app: Router,
    pub(super) seen: Seen,
}

impl Client {
    pub(super) async fn send(
        &self,
        method: &str,
        path: &str,
        cookie: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, ORIGIN);
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 << 20).await.unwrap();
        self.seen.clone().write_all(&bytes).unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    pub(super) async fn consent(&self, cookie: &str) -> (StatusCode, Value) {
        let state = self.start_consent(cookie).await;
        self.complete_consent(cookie, &state).await
    }

    /// Starts a consent and returns the state Google would send back.
    pub(super) async fn start_consent(&self, cookie: &str) -> String {
        self.start_consent_asking(cookie, None, &SCOPES.join(" "))
            .await
    }

    /// Starts a consent with `choice` and checks that Google is asked for exactly `scopes`.
    pub(super) async fn start_consent_asking(
        &self,
        cookie: &str,
        choice: Option<Value>,
        scopes: &str,
    ) -> String {
        let (status, start) = self
            .send("POST", &format!("{BASE}/start"), cookie, choice)
            .await;
        assert_eq!(status, StatusCode::OK);
        let url = Url::parse(start["authorizationUrl"].as_str().unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        // Exactly the documented read-only scopes, with offline access.
        assert_eq!(params["scope"], scopes);
        assert_eq!(params["access_type"], "offline");
        assert_eq!(params["prompt"], "consent");
        params["state"].clone()
    }

    /// Completes a consent Google answered with `state`.
    pub(super) async fn complete_consent(&self, cookie: &str, state: &str) -> (StatusCode, Value) {
        let form = format!("state={state}&code=consent-code");
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("{BASE}/complete"))
                    .header(header::COOKIE, cookie)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        self.seen.clone().write_all(&bytes).unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

pub(super) async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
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

pub(super) async fn force_due(pool: &PgPool, workspace: &str) {
    sqlx::query(
        "UPDATE google_workspace_schedules SET next_due_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
}

pub(super) async fn latest_run(pool: &PgPool, workspace: &str) -> (String, String, Value, String) {
    sqlx::query_as(
        "SELECT run.id::text, run.trigger, run.receipt, run.check_id FROM google_directory_runs run
         WHERE run.workspace_id = $1 ORDER BY run.id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

pub(super) fn kinds(status: &Value) -> Vec<(String, String)> {
    status["roster"]["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["userId"].as_str().unwrap().to_owned(),
                d["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}
