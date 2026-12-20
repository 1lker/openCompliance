//! A domain of the organisation's own for its public Trust Center, such as
//! `trust.example.com`. The organisation proves it holds the domain with a TXT record that names
//! a random token, and points the domain at this server with an alias (CNAME) or an address
//! record. Where the server's Trust Center listener is on and no origin is fixed
//! (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`), the server serves the page there as soon as the
//! domain is verified, with no restart. On a shared installation it does so for every workspace
//! that verified a domain, told apart by the host name of the request. An installed server
//! (deploy/cloud) also gets the domain's certificate itself and reports here how that went;
//! elsewhere TLS stays with the operator's proxy, as for the app.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_core::trust_center_site::{Source, TrustCenterSite};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use url::Url;
use utoipa::ToSchema;

use super::{
    EVENT_SETTINGS_UPDATED, TrustCenterSettings, TrustCenterSettingsResponse, bind_actor,
    load_settings,
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, AccessPolicy},
    errors::{self, invalid},
};
use open_compliance_email_domain::email_domain::{
    records::domain_valid,
    resolver::{DnsResolver, Read},
};

/// The label in front of the domain that holds the proof.
const CHALLENGE_LABEL: &str = "_open-compliance-challenge";
/// What the proof's TXT record starts with, before the token.
const CHALLENGE_PREFIX: &str = "open-compliance-verification=";

/// The custom domain and what DNS showed about it in the last check.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomDomain {
    domain: String,
    /// Name of the TXT record that proves the domain, for example
    /// `_open-compliance-challenge.trust.example.com`.
    verification_name: String,
    /// What that TXT record holds.
    verification_value: String,
    /// The host the domain points at with an alias (CNAME): this server's Trust Center site, or
    /// the app when no site is set.
    alias_target: String,
    /// When the proof was first found; null until it is, and again once it is gone.
    #[schema(required = true)]
    verified_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    checked_at: Option<DateTime<Utc>>,
    /// The alias the domain pointed at in the last check; null when it is not an alias or was
    /// not checked yet.
    #[schema(required = true)]
    alias: Option<String>,
    /// Whether this server's Trust Center site is this domain and this workspace.
    serving: bool,
    /// How this server's own request for the domain's certificate went.
    certificate: Certificate,
    /// When the server last reported on the certificate; null when it has not.
    #[schema(required = true)]
    certificate_checked_at: Option<DateTime<Utc>>,
}

/// The certificate of a verified domain on a server that gets certificates itself.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Certificate {
    /// This server gets no certificate for the domain: the domain is not verified, the site's
    /// address is fixed, or certificates are the operator's proxy's.
    None,
    /// The server has not reported yet; it asks within a few minutes of the verification.
    Waiting,
    Ready,
    /// The domain does not resolve to this server, so no certificate was asked for.
    WrongAddress,
    /// The certificate authority refused; the server asks again.
    Refused,
}

/// What the installed server's certificate job may report, as the settings row stores it.
pub const CERTIFICATE_OUTCOMES: [&str; 3] = ["ready", "address", "issuer"];
const HOST_INSTALL: &str = "OPEN_COMPLIANCE_HOST_INSTALL";

/// Whether this server gets certificates itself (an install from deploy/cloud).
fn gets_certificates() -> bool {
    open_compliance_core::config::setting(HOST_INSTALL).as_deref() == Some("true")
}

/// What the settings row stores about the custom domain.
pub(crate) struct StoredDomain {
    pub(crate) domain: String,
    pub(crate) token: String,
    pub(crate) verified_at: Option<DateTime<Utc>>,
    pub(crate) checked_at: Option<DateTime<Utc>>,
    pub(crate) alias: Option<String>,
    pub(crate) certificate: Option<String>,
    pub(crate) certificate_at: Option<DateTime<Utc>>,
}

/// A domain an operator typed: lowercase, no trailing dot, a public DNS name of at least three
/// labels' worth of a host (a bare top-level domain or an IP address is refused).
pub(crate) fn domain(raw: &str) -> Result<String, AppError> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain_valid(&name) && name.contains('.') && !name.starts_with(CHALLENGE_LABEL) {
        Ok(name)
    } else {
        Err(invalid())
    }
}

/// A fresh proof token.
pub(crate) fn new_token() -> Result<String, AppError> {
    access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}

fn host_of(origin: &str) -> String {
    Url::parse(origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The domain as operators see it.
pub(crate) fn view(
    policy: &AccessPolicy,
    workspace_id: &str,
    stored: StoredDomain,
) -> CustomDomain {
    let source = policy.trust_center_source();
    let site = policy.trust_center_of(workspace_id);
    // A fixed site has a host of its own to point at; a chosen domain is the site, and points at
    // the app.
    let alias_target = match &site {
        Some(site) if source == Source::Fixed => site.host().to_owned(),
        _ => host_of(policy.origin()),
    };
    let serving = site.is_some_and(|site| site.host() == stored.domain);
    let managed = source == Source::Settings && gets_certificates() && stored.verified_at.is_some();
    let certificate = match (managed, stored.certificate.as_deref()) {
        (false, _) => Certificate::None,
        (true, Some("ready")) => Certificate::Ready,
        (true, Some("address")) => Certificate::WrongAddress,
        (true, Some(_)) => Certificate::Refused,
        (true, None) => Certificate::Waiting,
    };
    CustomDomain {
        verification_name: format!("{CHALLENGE_LABEL}.{}", stored.domain),
        verification_value: format!("{CHALLENGE_PREFIX}{}", stored.token),
        alias_target,
        verified_at: stored.verified_at,
        checked_at: stored.checked_at,
        alias: stored.alias,
        serving,
        certificate,
        certificate_checked_at: stored.certificate_at.filter(|_| managed),
        domain: stored.domain,
    }
}

/// The workspace and verified domain the settings choose for this server's site: the domain
/// verified first. `with_certificate` leaves out a domain whose certificate is not ready.
async fn chosen(
    connection: &mut PgConnection,
    with_certificate: bool,
) -> Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT workspace_id, custom_domain FROM trust_center_settings
         WHERE custom_domain_verified_at IS NOT NULL AND workspace_id <> $1
           AND (NOT $2 OR custom_domain_certificate = 'ready')
         ORDER BY custom_domain_verified_at, workspace_id LIMIT 1",
    )
    .bind(access::DEMO_WORKSPACE)
    .bind(with_certificate)
    .fetch_optional(connection)
    .await
}

/// Every workspace's verified domain, for a shared installation. A domain is verified in one
/// workspace at a time, which a unique index holds.
async fn verified(connection: &mut PgConnection) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT workspace_id, custom_domain FROM trust_center_settings
         WHERE custom_domain_verified_at IS NOT NULL AND workspace_id <> $1",
    )
    .bind(access::DEMO_WORKSPACE)
    .fetch_all(connection)
    .await
}

/// Points the server's site at the domain the settings choose now, or on a shared installation
/// each workspace's site at its own. Only a server whose site comes from settings changes; a
/// server that gets certificates itself waits for the certificate, so the page's own address
/// never names a host that cannot answer yet. On a shared installation certificates are the
/// operator's proxy's.
pub async fn refresh_site(state: &AppState) -> Result<(), sqlx::Error> {
    let source = state.access.trust_center_source();
    if !source.follows_settings() {
        return Ok(());
    }
    let mut connection = state.pool.acquire().await?;
    let domains = if source == Source::EachWorkspace {
        verified(&mut connection).await?
    } else {
        let chosen = chosen(&mut connection, gets_certificates()).await?;
        chosen.into_iter().collect()
    };
    let sites = domains
        .into_iter()
        .filter_map(|(workspace, domain)| {
            TrustCenterSite::new(
                &format!("https://{domain}"),
                &workspace,
                state.access.origin(),
            )
            .ok()
        })
        .collect();
    state.access.choose_trust_centers(sites);
    Ok(())
}

/// Refreshes the site after a change to a domain; a failed read keeps the site as it was until
/// the next refresh.
async fn refresh_after_change(state: &AppState) {
    if let Err(error) = refresh_site(state).await {
        tracing::warn!(%error, "Could not read the Trust Center site's address");
    }
}

/// The settings to answer with once a change to a domain is committed: read again after the
/// site moved, since the page's address and whether the domain is served come from the site.
pub(crate) async fn settings_after_change(
    state: &AppState,
    workspace_id: &str,
    settings: TrustCenterSettings,
) -> Result<TrustCenterSettings, AppError> {
    if !state.access.trust_center_source().follows_settings() {
        return Ok(settings);
    }
    refresh_after_change(state).await;
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    load_settings(&mut connection, &state.access, workspace_id).await
}

/// How often the server reads the site's address again, for what changes outside its own
/// requests: the certificate job's reports.
pub const SITE_REFRESH: std::time::Duration = std::time::Duration::from_secs(20);

/// Keeps the site's address current until the server stops.
pub async fn keep_site_current(state: AppState) {
    if !state.access.trust_center_source().follows_settings() {
        return;
    }
    loop {
        refresh_after_change(&state).await;
        tokio::time::sleep(SITE_REFRESH).await;
    }
}

/// What the installed server's certificate job reads: the domain to hold a certificate for and
/// what it reported last. No domain when none is verified.
#[derive(Serialize)]
pub struct WantedCertificate {
    domain: Option<String>,
    certificate: Option<String>,
}

impl WantedCertificate {
    /// The answer of a server that takes no address from its settings.
    pub fn none() -> Self {
        Self {
            domain: None,
            certificate: None,
        }
    }
}

/// The domain the certificate job should hold a certificate for.
pub async fn wanted_certificate(
    connection: &mut PgConnection,
) -> Result<WantedCertificate, sqlx::Error> {
    let Some((workspace, domain)) = chosen(connection, false).await? else {
        return Ok(WantedCertificate::none());
    };
    let certificate = sqlx::query_scalar(
        "SELECT custom_domain_certificate FROM trust_center_settings WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(connection)
    .await?;
    Ok(WantedCertificate {
        domain: Some(domain),
        certificate,
    })
}

/// Records what the certificate job found for `domain`. Only the verified domain it was asked
/// about takes the report: one changed or removed meanwhile keeps its own state.
pub async fn record_certificate(
    connection: &mut PgConnection,
    domain: &str,
    outcome: &str,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE trust_center_settings
         SET custom_domain_certificate = $2, custom_domain_certificate_at = statement_timestamp()
         WHERE custom_domain = $1 AND custom_domain_verified_at IS NOT NULL",
    )
    .bind(domain)
    .bind(outcome)
    .execute(connection)
    .await?;
    Ok(updated.rows_affected() > 0)
}

/// What one check found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) proved: bool,
    pub(crate) alias: Option<String>,
}

/// Reads the proof and the domain's alias. A failed read is not proof, and not a reason to drop a
/// proof found before: it leaves the domain as the last good check left it.
pub(crate) async fn check(
    resolver: &dyn DnsResolver,
    domain: &str,
    token: &str,
) -> Option<Finding> {
    let challenge = format!("{CHALLENGE_LABEL}.{domain}");
    let expected = format!("{CHALLENGE_PREFIX}{token}");
    let (proof, own): (Read, Read) =
        futures_util::future::join(resolver.txt(&challenge), resolver.txt(domain)).await;
    let proof = proof.ok()?;
    let alias = own
        .ok()
        .and_then(|answer| answer.alias)
        .map(|alias| alias.trim_end_matches('.').to_ascii_lowercase());
    Some(Finding {
        proved: proof.texts.iter().any(|text| text.trim() == expected),
        alias,
    })
}

/// Request body to check the custom domain's DNS records now.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckCustomDomain {
    workspace_id: String,
    member_id: String,
}

#[utoipa::path(
    post, path = "/api/trust-center/custom-domain/check",
    operation_id = "checkTrustCenterCustomDomain",
    request_body = CheckCustomDomain,
    responses(
        (status = 200, description = "The domain's proof and alias were read; the settings show what was found", body = TrustCenterSettingsResponse),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 404, description = "No custom domain is set", body = crate::ApiError),
        (status = 409, description = "Another workspace has already verified this domain", body = crate::ApiError),
        (status = 503, description = "DNS could not be read; nothing changed", body = crate::ApiError)
    )
)]
pub async fn check_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    payload: Result<Json<CheckCustomDomain>, JsonRejection>,
) -> Result<Json<TrustCenterSettingsResponse>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let resolver = resolver
        .map(|Extension(resolver)| resolver)
        .ok_or_else(|| AppError::internal(ErrorCode::ResolverUnavailable))?;
    let stored: Option<(String, String)> = sqlx::query_as(
        "SELECT custom_domain, custom_domain_token FROM trust_center_settings
         WHERE workspace_id = $1 AND custom_domain IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    let (domain, token) = stored.ok_or_else(errors::not_found)?;

    // DNS is read with no transaction open.
    let finding = check(resolver.as_ref(), &domain, &token)
        .await
        .ok_or_else(|| AppError::service_unavailable(ErrorCode::ResolverUnavailable))?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    // Only the domain and token just read get the result: a domain changed meanwhile keeps its own.
    let changed: Option<bool> = sqlx::query_scalar(
        "UPDATE trust_center_settings s
         SET custom_domain_checked_at = statement_timestamp(),
             custom_domain_alias = $4,
             custom_domain_certificate = CASE WHEN $5 THEN s.custom_domain_certificate END,
             custom_domain_certificate_at = CASE WHEN $5 THEN s.custom_domain_certificate_at END,
             custom_domain_verified_at = CASE
                 WHEN NOT $5 THEN NULL
                 ELSE coalesce(s.custom_domain_verified_at, statement_timestamp())
             END
         FROM (SELECT custom_domain_verified_at IS NOT NULL AS was FROM trust_center_settings
               WHERE workspace_id = $1 FOR UPDATE) before
         WHERE s.workspace_id = $1 AND s.custom_domain = $2 AND s.custom_domain_token = $3
         RETURNING before.was <> $5",
    )
    .bind(&member.workspace_id)
    .bind(&domain)
    .bind(&token)
    .bind(&finding.alias)
    .bind(finding.proved)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if changed == Some(true) {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            EVENT_SETTINGS_UPDATED,
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let settings = load_settings(&mut tx, &state.access, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let settings = settings_after_change(&state, &member.workspace_id, settings).await?;
    Ok(Json(TrustCenterSettingsResponse {
        access: member,
        settings,
    }))
}
