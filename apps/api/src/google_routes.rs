use std::{io, sync::Arc};

use axum::{
    Extension, Form, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use oauth2::{AuthorizationCode, ClientSecret, CsrfToken, PkceCodeChallenge, PkceCodeVerifier};
use open_compliance_api::google_workspace::{Directory, Scope, evaluate, oauth::OAuth};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::{
    ApiFailure, AppState, access, api_error,
    connector_contract::{
        self, Provider,
        health::{self, HealthState},
    },
    oidc_routes::setting,
};

const CALLBACK: &str = "/api/connectors/google-workspace/callback";

pub(crate) struct Config {
    workspace: String,
    scope: Scope,
    secret_file: String,
    fingerprint: Vec<u8>,
    oauth: OAuth,
    secret: ClientSecret,
    directory: Directory,
}

impl Config {
    pub(crate) fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn client(&self) -> (&OAuth, &ClientSecret) {
        (&self.oauth, &self.secret)
    }

    #[cfg(test)]
    pub(crate) fn fixture(workspace: String, secret_file: &str) -> Arc<Self> {
        Arc::new(Self {
            workspace,
            scope: Scope::new("C01abc".into(), vec!["112233".into()]).unwrap(),
            secret_file: secret_file.to_owned(),
            fingerprint: vec![1; 32],
            oauth: OAuth::new(
                "fixture",
                "http://localhost:3000/api/connectors/google-workspace/callback",
            )
            .unwrap(),
            secret: ClientSecret::new("fixture-client-secret".into()),
            directory: Directory::new().unwrap(),
        })
    }

    pub(crate) fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Where the client secret was read from; the value itself stays in memory only.
    pub(crate) fn secret_file(&self) -> &str {
        &self.secret_file
    }

    pub(crate) fn load(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
    ) -> io::Result<Option<Arc<Self>>> {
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
        if !shared_oidc
            || policy.public_demo
            || !crate::valid_id(&workspace)
            || workspace == access::DEMO_WORKSPACE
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
        let secret = std::fs::read_to_string(&file).map_err(|_| invalid())?;
        if secret.trim().is_empty() {
            return Err(invalid());
        }
        Ok(Some(Arc::new(Self {
            workspace,
            scope,
            secret_file: file,
            fingerprint,
            oauth: OAuth::new(&client, &redirect).map_err(|_| invalid())?,
            secret: ClientSecret::new(secret.trim().to_owned()),
            directory: Directory::new().map_err(|_| invalid())?,
        })))
    }
}

async fn lock_policy(state: &AppState, tx: &mut sqlx::PgConnection) -> Result<(), ApiFailure> {
    let authorized = access::sign_in_is_current(tx, &state.access)
        .await
        .map_err(access::unavailable)?;
    if !authorized {
        return Err(hidden());
    }
    Ok(())
}

async fn lock_session(
    state: &AppState,
    headers: &HeaderMap,
    tx: &mut sqlx::PgConnection,
) -> Result<(), ApiFailure> {
    lock_policy(state, tx).await?;
    let session = state.access.session_digest(headers).ok_or_else(hidden)?;
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM sessions WHERE digest=$1 AND expires_at>statement_timestamp() FOR SHARE",
    )
    .bind(session.as_slice())
    .fetch_optional(tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(hidden)?;
    Ok(())
}

fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}
fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_google_consent")
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleConsentStart {
    authorization_url: String,
}

#[utoipa::path(post,path="/api/connectors/google-workspace/start",operation_id="startGoogleWorkspaceConsent",
responses((status=200,description="One-time operator consent URL",body=GoogleConsentStart),(status=401,description="Sign-in required"),(status=403,description="Origin refused"),(status=404,description="Connector unavailable in this workspace"),(status=409,description="The connector is disconnected")))]
pub(crate) async fn start(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<GoogleConsentStart>, ApiFailure> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let config = config
        .filter(|c| c.workspace == member.workspace_id)
        .ok_or_else(hidden)?;
    crate::connector_inventory::require_connected(
        &mut tx,
        &member.workspace_id,
        Provider::GoogleWorkspace,
    )
    .await?;
    lock_policy(&state, &mut tx).await?;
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
    Ok(Json(GoogleConsentStart {
        authorization_url: url.to_string(),
    }))
}

#[derive(Deserialize, ToSchema)]
#[schema(as = GoogleConsentCallback)]
pub(crate) struct Callback {
    state: String,
    code: String,
}

// The top-level cross-site redirect cannot carry the Strict session cookie. An
// explicit same-origin form submission restores the original session binding.
#[utoipa::path(get,path="/api/connectors/google-workspace/callback",operation_id="returnGoogleWorkspaceConsent",
params(("code"=String, Query),("state"=String, Query)),
responses((status=200,description="Same-origin consent confirmation",body=String,content_type="text/html"),(status=400,description="Invalid Google consent response")))]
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

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleReceipt<'a> {
    customer_id: &'a str,
    selected_user_ids: &'a [String],
    coverage: &'a str,
    #[schema(required = true)]
    source_error: Option<open_compliance_api::google_workspace::SourceError>,
    check: open_compliance_api::google_workspace::Evaluation,
    observations: &'a [open_compliance_api::google_workspace::AccountObservation],
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleRun {
    id: String,
    #[schema(value_type=GoogleReceipt)]
    receipt: Value,
    /// Evidence check recorded for this run.
    check_id: String,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleRecordedRun {
    id: String,
    recorded_at: chrono::DateTime<chrono::Utc>,
    #[schema(value_type=GoogleReceipt)]
    receipt: Value,
    /// Evidence check recorded for this run; absent until a stored receipt is replayed.
    #[schema(required = true)]
    check_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct GoogleLatestRun {
    #[schema(required = true)]
    latest: Option<GoogleRecordedRun>,
    /// Connection health, recorded separately from every check outcome.
    health: HealthState,
}

#[utoipa::path(post,path="/api/connectors/google-workspace/complete",operation_id="completeGoogleWorkspaceConsent",
request_body(content=Callback,content_type="application/x-www-form-urlencoded"),
responses((status=200,description="Saved scoped Directory run",body=GoogleRun),(status=400,description="Expired or invalid consent"),(status=401,description="Sign-in required"),(status=403,description="Origin refused"),(status=404,description="Connector unavailable"),(status=409,description="The connector is disconnected; nothing was stored"),(status=502,description="Exchange failed")))]
pub(crate) async fn complete(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    Form(input): Form<Callback>,
) -> Result<Json<GoogleRun>, ApiFailure> {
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
    let started_at = chrono::Utc::now();
    let (observations, source_error) = match grant.collect(&config.directory, &config.scope).await {
        Ok(observations) => (observations, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    record(
        &state,
        &headers,
        &member,
        &config.scope,
        started_at,
        &observations,
        source_error,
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
    lock_policy(state, &mut tx).await?;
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
    started_at: chrono::DateTime<chrono::Utc>,
    observations: &[open_compliance_api::google_workspace::AccountObservation],
    source_error: Option<open_compliance_api::google_workspace::SourceError>,
) -> Result<Json<GoogleRun>, ApiFailure> {
    let coverage = if source_error.is_none() {
        "complete"
    } else {
        "incomplete"
    };
    let receipt = json!(GoogleReceipt {
        customer_id: scope.customer_id(),
        selected_user_ids: scope.user_ids(),
        coverage,
        source_error,
        check: evaluate(scope, observations),
        observations
    });
    let (mut tx, current) = access::workspace_operator(state, headers).await?;
    if current.workspace_id != member.workspace_id || current.member_id != member.member_id {
        return Err(hidden());
    }
    lock_session(state, headers, &mut tx).await?;
    // A disconnect since the consent started stops the run it would have stored.
    crate::connector_inventory::require_connected(
        &mut tx,
        &current.workspace_id,
        Provider::GoogleWorkspace,
    )
    .await?;
    let result = connector_contract::google::result(
        scope,
        started_at,
        chrono::Utc::now(),
        observations,
        source_error,
    );
    let check_id = connector_contract::store::record(&mut tx, &current.workspace_id, &result)
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "google_check_unavailable",
            )
        })?;
    health::record(
        &mut tx,
        &current.workspace_id,
        Provider::GoogleWorkspace,
        connector_contract::google::health(source_error, !observations.is_empty()),
    )
    .await
    .map_err(access::unavailable)?;
    let id: i64 = sqlx::query_scalar("INSERT INTO google_directory_runs (workspace_id,member_id,receipt,check_id) VALUES ($1,$2,$3,$4) RETURNING id")
        .bind(&current.workspace_id)
        .bind(&current.member_id)
        .bind(&receipt)
        .bind(&check_id)
        .fetch_one(&mut *tx).await.map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(GoogleRun {
        id: id.to_string(),
        receipt,
        check_id,
    }))
}

#[utoipa::path(get,path="/api/connectors/google-workspace/latest",operation_id="getLatestGoogleWorkspaceRun",
responses((status=200,description="Most recent scoped run, with coverage separate from check outcome",body=GoogleLatestRun),(status=401,description="Sign-in required"),(status=404,description="Operator access required")))]
pub(crate) async fn latest(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<GoogleLatestRun>, ApiFailure> {
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let latest=sqlx::query_as::<_,GoogleRecordedRun>("SELECT id::text, recorded_at, receipt, check_id FROM google_directory_runs WHERE workspace_id=$1 ORDER BY id DESC LIMIT 1")
        .bind(&member.workspace_id).fetch_optional(&mut *tx).await.map_err(access::unavailable)?;
    let health = health::current(&mut tx, &member.workspace_id, Provider::GoogleWorkspace)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(GoogleLatestRun { latest, health }))
}

#[cfg(test)]
mod tests;

#[utoipa::path(post,path="/api/connectors/google-workspace/runs/{id}/export",operation_id="exportGoogleDirectoryRun",
params(("id"=String,Path,description="Stored Google Directory run ID")),
responses((status=200,description="Portable normalized receipt with X-Content-SHA256 integrity pin",body=open_compliance_api::google_workspace::portable::Bundle,content_type="application/json",headers(("X-Content-SHA256"=String,description="SHA-256 of the complete download, prefixed by sha256:"))),
(status=400,description="Invalid run ID"),(status=401,description="Sign-in required"),(status=403,description="Origin refused"),(status=404,description="Run outside operator scope"),(status=422,description="Stored receipt cannot be exported")))]
pub(crate) async fn export(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    use open_compliance_api::google_workspace::portable::{self, Bundle};
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    lock_session(&state, &headers, &mut tx).await?;
    let number = id
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == id)
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "invalid_run_id"))?;
    let refused = || {
        api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "google_export_unavailable",
        )
    };
    let (recorded_at, receipt): (chrono::DateTime<chrono::Utc>, Option<Value>) = sqlx::query_as(
        "SELECT recorded_at, CASE WHEN octet_length(receipt::text)<=$3 THEN receipt END
         FROM google_directory_runs WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&member.workspace_id)
    .bind(number)
    .bind(portable::MAX_BYTES as i32)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(hidden)?;
    let bundle = Bundle {
        format: portable::FORMAT.into(),
        workspace_id: member.workspace_id.clone(),
        run_id: id,
        recorded_at,
        receipt: serde_json::from_value(receipt.ok_or_else(refused)?).map_err(|_| refused())?,
    };
    bundle.replay().map_err(|_| refused())?;
    let bytes = serde_json::to_vec(&bundle).map_err(|_| refused())?;
    if bytes.len() > portable::MAX_BYTES {
        return Err(refused());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "evidence_exported",
        None,
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    let hash = portable::digest(&bytes);
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"google-directory-run.json\"",
            ),
            (
                header::HeaderName::from_static("x-content-sha256"),
                hash.as_str(),
            ),
        ],
        bytes,
    )
        .into_response())
}
