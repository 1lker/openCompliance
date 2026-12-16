//! A domain of the organisation's own for its public Trust Center, such as
//! `trust.example.com`. The organisation proves it holds the domain with a TXT record that names
//! a random token, and points the domain at this server with an alias (CNAME). The server serves
//! the page there once the operator sets the Trust Center site's origin to that domain
//! (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`); TLS stays with the operator's proxy, as for the app.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use super::{EVENT_SETTINGS_UPDATED, TrustCenterSettingsResponse, bind_actor, load_settings};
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
    /// Whether this server's Trust Center site is set to this domain and this workspace.
    serving: bool,
}

/// What the settings row stores about the custom domain.
pub(crate) struct StoredDomain {
    pub(crate) domain: String,
    pub(crate) token: String,
    pub(crate) verified_at: Option<DateTime<Utc>>,
    pub(crate) checked_at: Option<DateTime<Utc>>,
    pub(crate) alias: Option<String>,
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
    let site = policy
        .trust_center
        .as_ref()
        .filter(|site| site.workspace() == workspace_id);
    let alias_target = match site {
        Some(site) => host_of(site.origin()),
        None => host_of(policy.origin()),
    };
    let serving = site.is_some_and(|site| host_of(site.origin()) == stored.domain);
    CustomDomain {
        verification_name: format!("{CHALLENGE_LABEL}.{}", stored.domain),
        verification_value: format!("{CHALLENGE_PREFIX}{}", stored.token),
        alias_target,
        verified_at: stored.verified_at,
        checked_at: stored.checked_at,
        alias: stored.alias,
        serving,
        domain: stored.domain,
    }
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
    Ok(Json(TrustCenterSettingsResponse {
        access: member,
        settings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::future::BoxFuture;
    use open_compliance_email_domain::email_domain::resolver::{Answer, Dnssec, Reason};

    struct Recorded(Vec<(&'static str, Read)>);

    impl DnsResolver for Recorded {
        fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
            let answer = self
                .0
                .iter()
                .find(|(recorded, _)| *recorded == name)
                .map_or_else(|| Ok(Answer::none()), |(_, read)| read.clone());
            Box::pin(async move { answer })
        }

        fn dnssec<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Dnssec> {
            Box::pin(async { Dnssec::NotDeterminable })
        }

        fn describe(&self) -> &str {
            "recorded"
        }
    }

    #[test]
    fn a_domain_is_a_lowercase_host_name() {
        assert_eq!(domain(" Trust.Example.com. ").unwrap(), "trust.example.com");
        for refused in [
            "",
            "com",
            "example",
            "10.0.0.1",
            "trust example.com",
            "https://trust.example.com",
            "_open-compliance-challenge.example.com",
        ] {
            assert!(domain(refused).is_err(), "{refused}");
        }
    }

    #[tokio::test]
    async fn the_proof_must_name_this_token_and_a_failed_read_proves_nothing() {
        let token = "a".repeat(64);
        let proof = format!("{CHALLENGE_PREFIX}{token}");
        let mut alias = Answer::none();
        alias.alias = Some("Trust.Host.example.".to_owned());
        let proved = Recorded(vec![
            (
                "_open-compliance-challenge.trust.example.com",
                Ok(Answer::texts(&["v=spf1 -all", &proof])),
            ),
            ("trust.example.com", Ok(alias)),
        ]);
        assert_eq!(
            check(&proved, "trust.example.com", &token).await,
            Some(Finding {
                proved: true,
                alias: Some("trust.host.example".to_owned())
            })
        );
        let other = Recorded(vec![(
            "_open-compliance-challenge.trust.example.com",
            Ok(Answer::texts(&[&format!(
                "{CHALLENGE_PREFIX}{}",
                "b".repeat(64)
            )])),
        )]);
        assert_eq!(
            check(&other, "trust.example.com", &token).await,
            Some(Finding {
                proved: false,
                alias: None
            })
        );
        let failing = Recorded(vec![(
            "_open-compliance-challenge.trust.example.com",
            Err(Reason::Timeout),
        )]);
        assert_eq!(check(&failing, "trust.example.com", &token).await, None);
    }
}
