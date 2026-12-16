//! Workspace SAML configuration. The server imports public IdP certificates and sends unsigned requests.
mod login;
use crate::{AppError, AppState, ErrorCode, access, errors};
use axum::{Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use errors::database_unavailable as db_error;
pub use login::*;
use nornir_auth_saml::sp;
use open_compliance_core::net_guard;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

// Recovery must survive custom role changes. Only a built-in administrator
// can be designated, and OIDC installations need an already linked subject.
async fn recovery_options(
    db: &mut PgConnection,
    state: &AppState,
    w: &str,
) -> Result<Vec<access::Member>, AppError> {
    let mut admins = access::saml::administrators(db, w).await?;
    admins.retain(|member| {
        member
            .presets
            .contains(&crate::capabilities::Preset::Administrator)
    });
    if let Some(policy) = &state.access.oidc {
        let linked: std::collections::HashSet<String> = sqlx::query_scalar(
            "SELECT member_id FROM oidc_identities WHERE workspace_id=$1 AND issuer=$2",
        )
        .bind(w)
        .bind(&policy.issuer)
        .fetch_all(db)
        .await
        .map_err(db_error)?
        .into_iter()
        .collect();
        admins.retain(|member| linked.contains(&member.member_id));
    }
    Ok(admins)
}

#[derive(sqlx::FromRow)]
struct Connection {
    revision: String,
    metadata_xml: String,
    email_attribute: String,
    name_attribute: String,
    domains: Vec<String>,
    enforced: bool,
    allow_idp_initiated: bool,
    recovery_member: String,
    tested_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlSettings {
    access: access::Member,
    entity_id: String,
    acs_url: String,
    administrators: Vec<access::Member>,
    connection: Option<SamlConnection>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlConnection {
    revision: String,
    issuer: String,
    email_attribute: String,
    name_attribute: String,
    domains: Vec<String>,
    enforced: bool,
    allow_idp_initiated: bool,
    recovery_member: String,
    tested_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlUpdate {
    revision: Option<String>,
    metadata_url: Option<String>,
    metadata_xml: Option<String>,
    email_attribute: String,
    name_attribute: String,
    domains: Vec<String>,
    enforced: bool,
    allow_idp_initiated: bool,
    recovery_member: String,
}

fn endpoints(state: &AppState, workspace: &str) -> (String, String) {
    let base = format!("{}/api/saml/{workspace}", state.access.origin());
    (format!("{base}/metadata"), format!("{base}/acs"))
}

fn token() -> Result<String, AppError> {
    access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}

async fn connection(
    db: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Connection>, AppError> {
    sqlx::query_as("SELECT * FROM workspace_saml WHERE workspace_id=$1")
        .bind(workspace)
        .fetch_optional(db)
        .await
        .map_err(db_error)
}

fn parse(xml: &str) -> Result<sp::IdpMetadata, AppError> {
    if xml.len() > 192 * 1024 {
        return Err(errors::invalid());
    }
    let idp = sp::parse_idp_metadata(xml).map_err(|_| errors::invalid())?;
    net_guard::parse_and_validate_http_url(&idp.sso_redirect_url, Default::default())
        .map_err(|_| errors::invalid())?;
    if idp.certificates_der.len() > 8 {
        return Err(errors::invalid());
    }
    Ok(idp)
}

async fn fetch_metadata(url: &str) -> Result<String, AppError> {
    let target = net_guard::resolve_and_validate_http_url(url, Default::default())
        .await
        .map_err(|_| errors::invalid())?;
    let client = target.build_client().map_err(|_| errors::invalid())?;
    let mut res = client
        .get(target.into_url())
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| errors::invalid())?;
    if !res.status().is_success() {
        return Err(errors::invalid());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| errors::invalid())? {
        if bytes.len() + chunk.len() > 192 * 1024 {
            return Err(errors::invalid());
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| errors::invalid())
}

#[utoipa::path(get,path="/api/workspace/saml",operation_id="readSaml",responses((status=200,body=SamlSettings)))]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SamlSettings>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    settings(&mut tx, &state, actor).await
}

async fn settings(
    db: &mut PgConnection,
    state: &AppState,
    actor: access::Member,
) -> Result<Json<SamlSettings>, AppError> {
    let w = &actor.workspace_id;
    let (entity_id, acs_url) = endpoints(state, w);
    let administrators = recovery_options(db, state, w).await?;
    let connection = if let Some(c) = connection(db, w).await? {
        Some(SamlConnection {
            issuer: parse(&c.metadata_xml)?.entity_id,
            revision: c.revision,
            email_attribute: c.email_attribute,
            name_attribute: c.name_attribute,
            domains: c.domains,
            enforced: c.enforced,
            allow_idp_initiated: c.allow_idp_initiated,
            recovery_member: c.recovery_member,
            tested_at: c.tested_at,
        })
    } else {
        None
    };
    Ok(Json(SamlSettings {
        access: actor,
        entity_id,
        acs_url,
        administrators,
        connection,
    }))
}

fn domain_valid(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[utoipa::path(put,path="/api/workspace/saml",operation_id="saveSaml",request_body=SamlUpdate,responses((status=200,body=SamlSettings)))]
pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut input): Json<SamlUpdate>,
) -> Result<Json<SamlSettings>, AppError> {
    let expected = access::current_member(&state, &headers).await?;
    let xml = match (input.metadata_url, input.metadata_xml) {
        (Some(url), None) => Some(fetch_metadata(&url).await?),
        (None, xml) => xml,
        _ => return Err(errors::invalid()),
    };
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    access::require_same_member(&mut tx, &state, &headers, &expected).await?;
    let actor = expected;
    let w = &actor.workspace_id;
    access::lock_workspace(&mut tx, w).await.map_err(db_error)?;
    for d in &mut input.domains {
        *d = d.trim().to_ascii_lowercase();
    }
    input.domains.sort();
    input.domains.dedup();
    let admins = recovery_options(&mut tx, &state, w).await?;
    if !admins.iter().any(|a| a.member_id == input.recovery_member)
        || !(1..=64).contains(&input.domains.len())
        || !input.domains.iter().all(|d| domain_valid(d))
        || [&input.email_attribute, &input.name_attribute]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 512)
        || input.email_attribute == input.name_attribute
    {
        return Err(errors::invalid());
    }
    let old = connection(&mut tx, w).await?;
    if old.as_ref().map(|c| &c.revision) != input.revision.as_ref() {
        return Err(errors::invalid());
    }
    let xml = xml
        .or_else(|| old.as_ref().map(|c| c.metadata_xml.clone()))
        .ok_or_else(errors::invalid)?;
    parse(&xml)?;
    let unchanged = old.as_ref().filter(|c| {
        c.metadata_xml == xml
            && c.email_attribute == input.email_attribute
            && c.name_attribute == input.name_attribute
            && c.domains == input.domains
    });
    let tested = unchanged.and_then(|c| c.tested_at);
    if input.enforced && tested.is_none() {
        return Err(errors::invalid());
    }
    let revision = token()?;
    sqlx::query("INSERT INTO workspace_saml (workspace_id,revision,metadata_xml,email_attribute,name_attribute,domains,enforced,recovery_member,tested_at,allow_idp_initiated)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(workspace_id) DO UPDATE SET
        revision=$2,metadata_xml=$3,email_attribute=$4,name_attribute=$5,domains=$6,enforced=$7,recovery_member=$8,tested_at=$9,allow_idp_initiated=$10")
        .bind(w).bind(&revision).bind(xml).bind(input.email_attribute).bind(input.name_attribute)
        .bind(&input.domains).bind(input.enforced).bind(&input.recovery_member).bind(tested).bind(input.allow_idp_initiated)
        .execute(&mut *tx).await.map_err(db_error)?;
    sqlx::query("DELETE FROM sessions s WHERE s.workspace_id=$1 AND (s.authentication_method='saml'
        OR ($2 AND s.member_id<>$3 AND saml_domain_matches((SELECT p.contact_email FROM workspace_member_profiles p
        WHERE p.workspace_id=$1 AND p.member_id=s.member_id),$4)))")
        .bind(w).bind(input.enforced).bind(input.recovery_member).bind(input.domains)
        .execute(&mut *tx).await.map_err(db_error)?;
    access::event(&mut tx, w, &actor.member_id, "saml_settings_changed", None)
        .await
        .map_err(db_error)?;
    let result = settings(&mut tx, &state, actor).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(result)
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteSaml {
    revision: String,
}

#[utoipa::path(delete,path="/api/workspace/saml",operation_id="deleteSaml",request_body=DeleteSaml,responses((status=200,body=SamlSettings)))]
pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeleteSaml>,
) -> Result<Json<SamlSettings>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let w = &actor.workspace_id;
    // Outstanding requests cascade. Keep consumed assertion IDs until expiry,
    // including across a delete and immediate re-import of the same metadata.
    let result = sqlx::query("DELETE FROM workspace_saml WHERE workspace_id=$1 AND revision=$2")
        .bind(w)
        .bind(input.revision)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    if result.rows_affected() != 1 {
        return Err(errors::invalid());
    }
    sqlx::query("DELETE FROM sessions WHERE workspace_id=$1 AND authentication_method='saml'")
        .bind(w)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    access::event(&mut tx, w, &actor.member_id, "saml_settings_changed", None)
        .await
        .map_err(db_error)?;
    let result = settings(&mut tx, &state, actor).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(result)
}
