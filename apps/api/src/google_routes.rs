use std::{io, sync::Arc};

use axum::{
    Extension, Form, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use oauth2::{AuthorizationCode, ClientSecret, CsrfToken, PkceCodeChallenge, PkceCodeVerifier};
use open_compliance_api::google_workspace::{Directory, Scope, evaluate, oauth::OAuth};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{ApiFailure, AppState, access, api_error, oidc_routes::setting};

const CALLBACK: &str = "/api/connectors/google-workspace/callback";

pub(crate) struct Config {
    workspace: String,
    scope: Scope,
    fingerprint: Vec<u8>,
    oauth: OAuth,
    secret: ClientSecret,
    directory: Directory,
}

impl Config {
    pub(crate) fn load(policy: &access::AccessPolicy) -> io::Result<Option<Arc<Self>>> {
        let keys = [
            "WORKSPACE",
            "CUSTOMER",
            "USER_IDS",
            "CLIENT_ID",
            "CLIENT_SECRET_FILE",
        ];
        let values = keys.map(|key| setting(&format!("OPEN_COMPLIANCE_GOOGLE_{key}")));
        if values.iter().all(Option::is_none) {
            return Ok(None);
        }
        let invalid = || io::Error::other("Invalid Google Workspace connector configuration");
        let [
            Some(workspace),
            Some(customer),
            Some(ids),
            Some(client),
            Some(file),
        ] = values
        else {
            return Err(invalid());
        };
        if policy.public_demo || !crate::valid_id(&workspace) || workspace == access::DEMO_WORKSPACE
        {
            return Err(invalid());
        }
        let scope = Scope::new(
            customer,
            ids.split(',').map(|s| s.trim().to_owned()).collect(),
        )
        .map_err(|_| invalid())?;
        let redirect = format!("{}{CALLBACK}", policy.origin());
        let fingerprint = Sha256::digest(serde_json::to_vec(&(
            scope.customer_id(),
            scope.user_ids(),
            &workspace,
            &client,
            &redirect,
        ))?)
        .to_vec();
        let secret = std::fs::read_to_string(file).map_err(|_| invalid())?;
        if secret.trim().is_empty() {
            return Err(invalid());
        }
        Ok(Some(Arc::new(Self {
            workspace,
            scope,
            fingerprint,
            oauth: OAuth::new(&client, &redirect).map_err(|_| invalid())?,
            secret: ClientSecret::new(secret.trim().to_owned()),
            directory: Directory::new().map_err(|_| invalid())?,
        })))
    }
}

fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}
fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_google_consent")
}

pub(crate) async fn start(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiFailure> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let config = config
        .filter(|c| c.workspace == member.workspace_id)
        .ok_or_else(hidden)?;
    let session = state.access.session_digest(&headers).ok_or_else(hidden)?;
    let nonce = access::random_token()
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "entropy_unavailable"))?;
    let digest = access::digest_token(&nonce).ok_or_else(invalid)?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let url = config
        .oauth
        .authorization_url(CsrfToken::new(nonce), challenge)
        .map_err(|_| invalid())?;
    let changed=sqlx::query("UPDATE sessions SET google_state_digest=$2,google_pkce_verifier=$3,google_consent_scope=$4,google_consent_expires_at=statement_timestamp()+interval '10 minutes' WHERE digest=$1 AND expires_at>statement_timestamp()")
        .bind(session.as_slice())
        .bind(digest.as_slice())
        .bind(verifier.secret())
        .bind(&config.fingerprint)
        .execute(&mut *tx).await.map_err(access::unavailable)?;
    if changed.rows_affected() != 1 {
        return Err(hidden());
    }
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(json!({"authorizationUrl":url.as_str()})))
}

#[derive(Deserialize)]
pub(crate) struct Callback {
    state: String,
    code: String,
}

// The top-level cross-site redirect cannot carry the Strict session cookie. An
// explicit same-origin form submission restores the original session binding.
pub(crate) async fn callback(Query(input): Query<Callback>) -> Result<Response, ApiFailure> {
    if access::digest_token(&input.state).is_none()
        || input.code.is_empty()
        || input.code.len() > 2048
        || !input
            .code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./~".contains(&b))
    {
        return Err(invalid());
    }
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Google Workspace consent</title><main><h1>Google Workspace</h1><form method="post" action="/api/connectors/google-workspace/complete"><input type="hidden" name="state" value="{}"><input type="hidden" name="code" value="{}"><button>Collect selected admin evidence</button></form></main></html>"#,
        input.state, input.code
    );
    Ok((
        [
            (header::REFERRER_POLICY, "origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        Html(html),
    )
        .into_response())
}

pub(crate) async fn complete(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    Form(input): Form<Callback>,
) -> Result<Json<Value>, ApiFailure> {
    let (config, member, verifier) = consume(&state, config, &headers, &input).await?;
    let grant = config
        .oauth
        .exchange(
            AuthorizationCode::new(input.code),
            PkceCodeVerifier::new(verifier),
            &config.secret,
        )
        .await
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "google_exchange_failed"))?;
    let (observations, coverage) = match grant.collect(&config.directory, &config.scope).await {
        Ok(observations) => (observations, "complete"),
        Err(_) => (Vec::new(), "incomplete"),
    };
    record(
        &state,
        &headers,
        &member,
        &config.scope,
        &observations,
        coverage,
    )
    .await
}

async fn consume(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    input: &Callback,
) -> Result<(Arc<Config>, access::Member, String), ApiFailure> {
    state.access.require_origin(headers)?;
    let (mut tx, member) = access::workspace_operator(state, headers).await?;
    let config = config
        .filter(|c| c.workspace == member.workspace_id)
        .ok_or_else(hidden)?;
    let session = state.access.session_digest(headers).ok_or_else(hidden)?;
    let digest = access::digest_token(&input.state).ok_or_else(invalid)?;
    if input.code.is_empty() || input.code.len() > 2048 {
        return Err(invalid());
    }
    let verifier: String = sqlx::query_scalar(
        "SELECT google_pkce_verifier FROM sessions
         WHERE digest=$1 AND google_state_digest=$2 AND google_consent_scope=$3
           AND google_consent_expires_at>statement_timestamp() AND expires_at>statement_timestamp()
         FOR UPDATE",
    )
    .bind(session.as_slice())
    .bind(digest.as_slice())
    .bind(&config.fingerprint)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(invalid)?;
    sqlx::query("UPDATE sessions SET google_pkce_verifier=NULL,google_state_digest=NULL,google_consent_scope=NULL,google_consent_expires_at=NULL WHERE digest=$1")
        .bind(session.as_slice())
        .execute(&mut *tx).await.map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((config.0, member, verifier))
}

async fn record(
    state: &AppState,
    headers: &HeaderMap,
    member: &access::Member,
    scope: &Scope,
    observations: &[open_compliance_api::google_workspace::AccountObservation],
    coverage: &str,
) -> Result<Json<Value>, ApiFailure> {
    let receipt = json!({"customerId":scope.customer_id(),"selectedUserIds":scope.user_ids(),"coverage":coverage,"check":evaluate(scope,observations),"observations":observations});
    let (mut tx, current) = access::workspace_operator(state, headers).await?;
    if current.workspace_id != member.workspace_id || current.member_id != member.member_id {
        return Err(hidden());
    }
    let session = state.access.session_digest(headers).ok_or_else(hidden)?;
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM sessions WHERE digest=$1 AND expires_at>statement_timestamp() FOR SHARE",
    )
    .bind(session.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(hidden)?;
    let authorized = if let Some(policy) = &state.access.oidc {
        crate::oidc_store::require_current_policy(&mut tx, policy.generation).await
    } else {
        crate::oidc_store::require_preview_policy(&mut tx).await
    }
    .map_err(access::unavailable)?;
    if !authorized {
        return Err(hidden());
    }
    let id: i64 = sqlx::query_scalar("INSERT INTO google_directory_runs (workspace_id,member_id,receipt) VALUES ($1,$2,$3) RETURNING id")
        .bind(&current.workspace_id)
        .bind(&current.member_id)
        .bind(&receipt)
        .fetch_one(&mut *tx).await.map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(json!({"id":id.to_string(),"receipt":receipt})))
}

pub(crate) async fn latest(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiFailure> {
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let row: Option<Value> = sqlx::query_scalar("SELECT jsonb_build_object('id',id::text,'recordedAt',recorded_at,'receipt',receipt) FROM google_directory_runs WHERE workspace_id=$1 ORDER BY id DESC LIMIT 1")
        .bind(&member.workspace_id)
        .fetch_optional(&mut *tx).await.map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(json!({"latest":row})))
}

#[cfg(test)]
mod tests;
