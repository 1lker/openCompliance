//! Connection health: an append-only record that never touches stored outcomes.

use open_compliance_core::notification_events::{
    NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope, emit,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{CoverageReason, Provider};
use crate::access::DEMO_WORKSPACE;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorHealth)]
pub enum HealthState {
    NotConfigured,
    Configured,
    Verified,
    Degraded,
    Revoked,
}

impl HealthState {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::Configured => "configured",
            Self::Verified => "verified",
            Self::Degraded => "degraded",
            Self::Revoked => "revoked",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "not_configured" => Self::NotConfigured,
            "configured" => Self::Configured,
            "verified" => Self::Verified,
            "degraded" => Self::Degraded,
            "revoked" => Self::Revoked,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthChange {
    pub state: HealthState,
    pub reason: Option<CoverageReason>,
}

/// The human-readable name each connector's screen carries.
pub fn provider_display_name(provider: Provider) -> &'static str {
    match provider {
        Provider::Github => "GitHub",
        Provider::GoogleWorkspace => "Google Workspace",
        Provider::GoogleCloud => "Google Cloud",
        Provider::Slack => "Slack",
        Provider::EmailDomain => "Email domains",
        Provider::Azure => "Azure",
        Provider::Aws => "AWS",
        Provider::Entra => "Microsoft Entra ID",
        Provider::Okta => "Okta",
        Provider::Rippling => "Rippling",
        Provider::Jumpcloud => "JumpCloud",
        Provider::Supabase => "Supabase",
        Provider::Vercel => "Vercel",
        Provider::Cloudflare => "Cloudflare",
        Provider::Netlify => "Netlify",
        Provider::Render => "Render",
        Provider::Digitalocean => "DigitalOcean",
        Provider::MongodbAtlas => "MongoDB Atlas",
        Provider::Intune => "Microsoft Intune",
        Provider::JamfPro => "Jamf Pro",
        Provider::Kandji => "Kandji (Iru)",
        Provider::AzureDevops => "Azure DevOps",
        Provider::Bitbucket => "Bitbucket Cloud",
        Provider::Gitlab => "GitLab",
        Provider::CrowdstrikeFalcon => "CrowdStrike Falcon",
        Provider::MicrosoftDefenderEndpoint => "Microsoft Defender for Endpoint",
        Provider::Datadog => "Datadog",
        Provider::Knowbe4 => "KnowBe4",
        Provider::Onepassword => "1Password",
        Provider::Pagerduty => "PagerDuty",
        Provider::Bamboohr => "BambooHR",
        Provider::Deel => "Deel",
        Provider::Jira => "Jira Cloud",
        Provider::Linear => "Linear",
        Provider::Snyk => "Snyk",
        Provider::PeopleJoins => "People joins",
        Provider::SophosCentral => "Sophos Central",
        Provider::Snowflake => "Snowflake",
        Provider::TenableVm => "Tenable Vulnerability Management",
        Provider::QualysVmdr => "Qualys VMDR",
        Provider::Fleet => "Fleet",
        Provider::Personio => "Personio",
        Provider::Hibob => "HiBob",
        Provider::Auth0 => "Auth0",
        Provider::Tailscale => "Tailscale",
        Provider::Sentinelone => "SentinelOne",
        Provider::Oci => "OCI",
        Provider::Anthropic => "Anthropic",
        Provider::Openai => "OpenAI",
        Provider::Clerk => "Clerk",
        Provider::Doppler => "Doppler",
        Provider::Hetzner => "Hetzner",
        Provider::Terraform => "Terraform",
        Provider::Kubernetes => "Kubernetes",
        Provider::Sentry => "Sentry",
        Provider::Posthog => "PostHog",
        Provider::Notion => "Notion",
        Provider::Confluence => "Confluence",
        Provider::Zendesk => "Zendesk",
    }
}

/// The canonical web path for each connector's screen.
pub(crate) fn provider_connection_path(provider: Provider) -> &'static str {
    match provider {
        Provider::Github => "/github",
        Provider::GoogleWorkspace => "/google-workspace",
        Provider::GoogleCloud => "/google-cloud",
        Provider::Slack => "/slack",
        Provider::EmailDomain => "/email-domains",
        Provider::Azure => "/azure",
        Provider::Aws => "/aws",
        Provider::Entra => "/entra",
        Provider::Okta => "/okta",
        Provider::Rippling => "/rippling",
        Provider::Jumpcloud => "/jumpcloud",
        Provider::Supabase => "/supabase",
        Provider::Vercel => "/vercel",
        Provider::Cloudflare => "/cloudflare",
        Provider::Netlify => "/netlify",
        Provider::Render => "/render",
        Provider::Digitalocean => "/digitalocean",
        Provider::MongodbAtlas => "/mongodb-atlas",
        Provider::Intune => "/intune",
        Provider::JamfPro => "/jamf-pro",
        Provider::Kandji => "/kandji",
        Provider::AzureDevops => "/azure-devops",
        Provider::Bitbucket => "/bitbucket",
        Provider::Gitlab => "/gitlab",
        Provider::CrowdstrikeFalcon => "/crowdstrike-falcon",
        Provider::MicrosoftDefenderEndpoint => "/microsoft-defender-endpoint",
        Provider::Datadog => "/datadog",
        Provider::Knowbe4 => "/knowbe4",
        Provider::Onepassword => "/onepassword",
        Provider::Pagerduty => "/pagerduty",
        Provider::Bamboohr => "/bamboohr",
        Provider::Deel => "/deel",
        Provider::Jira => "/jira",
        Provider::Linear => "/linear",
        Provider::Snyk => "/snyk",
        Provider::PeopleJoins => "/connectors",
        Provider::SophosCentral => "/connectors",
        Provider::Snowflake => "/connectors",
        Provider::TenableVm => "/connectors",
        Provider::QualysVmdr => "/connectors",
        Provider::Fleet => "/connectors",
        Provider::Personio => "/connectors",
        Provider::Hibob => "/connectors",
        Provider::Auth0 => "/connectors",
        Provider::Tailscale => "/connectors",
        Provider::Sentinelone => "/connectors",
        Provider::Oci => "/connectors",
        Provider::Anthropic => "/connectors",
        Provider::Openai => "/connectors",
        Provider::Clerk => "/connectors",
        Provider::Doppler => "/connectors",
        Provider::Hetzner => "/connectors",
        Provider::Terraform => "/connectors",
        Provider::Kubernetes => "/connectors",
        Provider::Sentry => "/connectors",
        Provider::Posthog => "/connectors",
        Provider::Notion => "/connectors",
        Provider::Confluence => "/connectors",
        Provider::Zendesk => "/connectors",
    }
}

async fn emit_attention_if_transitioned(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    provider: Provider,
    change: HealthChange,
    health_event_id: i64,
    previous_state: Option<HealthState>,
) -> Result<(), sqlx::Error> {
    if workspace == DEMO_WORKSPACE
        || !matches!(change.state, HealthState::Degraded | HealthState::Revoked)
        || previous_state == Some(change.state)
    {
        return Ok(());
    }
    let provider_name = provider_display_name(provider);
    let mut payload = Map::new();
    payload.insert(
        "provider".to_owned(),
        Value::String(provider.as_str().to_owned()),
    );
    payload.insert(
        "providerName".to_owned(),
        Value::String(provider_name.to_owned()),
    );
    payload.insert(
        "state".to_owned(),
        Value::String(change.state.as_str().to_owned()),
    );
    if let Some(previous) = previous_state {
        payload.insert(
            "previousState".to_owned(),
            Value::String(previous.as_str().to_owned()),
        );
    }
    if let Some(reason) = change.reason {
        payload.insert(
            "reason".to_owned(),
            Value::String(reason.as_str().to_owned()),
        );
    }
    let event = NewNotificationEvent::new(
        workspace,
        NotificationEventKind::ConnectorAttention,
        format!(
            "connector_attention:{}:{health_event_id}",
            provider.as_str()
        ),
        NotificationTarget::new(
            "connector",
            provider.as_str(),
            provider_name,
            provider_connection_path(provider),
        ),
        RecipientScope::Workspace,
    )
    .with_payload(payload);
    emit(tx, event).await?;
    Ok(())
}

/// Acquires a transaction-scoped advisory lock for `(workspace, provider)` before reading the
/// latest `connector_health_events` row and inserting a new state transition, serializing
/// concurrent health writers so one transition emits at most one `connector_attention` event.
///
/// Lock order: this lock comes after the four connector-control locks. A caller takes each of
/// them that its transaction needs (the `oidc_session_policy` row, the `connector-disconnect`
/// advisory lock, the `connector_inventory` row, and the provider's schedule, claim or run
/// lock) before it calls [`record`] or [`record_change`] in the same transaction.
///
/// It is not the last lock of every transaction. Some run transactions take other locks after
/// [`record_change`]:
/// - Snyk, Tenable VM and Qualys VMDR call `vulnerability_feed::sync_scanner_findings`, which
///   locks `vulnerabilities` rows `FOR UPDATE` and updates them.
/// - Writes to `hr_rosters` and `training_completion_snapshots` (BambooHR, Deel, Rippling,
///   KnowBe4) and inserts into `access_events` fire triggers that take the shared
///   `evidence-retention-rule:` advisory lock.
/// - Bitbucket, GitLab and Okta delete or upsert child rows they do not lock first.
///
/// A transaction that already holds a `vulnerabilities` row or an `evidence-retention-rule:`
/// lock must not call [`record`] or [`record_change`].
///
/// The code keeps no single order among the four connector-control locks. In particular the
/// `connector_inventory` row and the provider's schedule, claim or run lock are taken in
/// either order. Most claims and run writes hold the inventory row first (GitHub's finishing
/// transaction locks the row with `github_inventory::lock_for_finish` before its claim, as its
/// claim does), but these paths take the provider's lock first:
/// - Azure's and Entra's `schedule::claim_due` and `schedule::claim_requested`: they take the
///   workspace's run advisory lock, then read the inventory row `FOR SHARE` (`changed_at`).
/// - The `run` of AWS (through `record_claimed`), Cloudflare, CrowdStrike Falcon, Datadog,
///   Jira, Linear, Microsoft Defender for Endpoint, Netlify, Okta, 1Password, PagerDuty,
///   Supabase and Vercel: it locks the provider's `*_check_schedules` row `FOR UPDATE`
///   (`lock_claim`), then `store_run` reads the inventory row `FOR SHARE`
///   (`connector_inventory::disconnected_held`).
///
/// Azure, Entra and those 13 providers cannot deadlock today: they read the inventory row only
/// `FOR SHARE`, and a disconnect never takes their run or schedule locks. A new lock must not
/// assume an order between the inventory row and a schedule lock.
async fn lock_health(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('connector-health'::text, $1::text, $2::text)::text,
             0
         ))",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    change: HealthChange,
) -> Result<(), sqlx::Error> {
    let mut write = connection.begin().await?;
    lock_health(&mut write, workspace, provider).await?;
    let (event_id, previous): (i64, Option<String>) = sqlx::query_as(
        "WITH previous AS (
             SELECT state
             FROM connector_health_events
             WHERE workspace_id = $1 AND provider = $2
             ORDER BY id DESC
             LIMIT 1
         ),
         inserted AS (
             INSERT INTO connector_health_events (workspace_id, provider, state, reason)
             VALUES ($1, $2, $3, $4)
             RETURNING id
         )
         SELECT inserted.id, previous.state
         FROM inserted
         LEFT JOIN previous ON true",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(change.state.as_str())
    .bind(change.reason.map(CoverageReason::as_str))
    .fetch_one(&mut *write)
    .await?;
    emit_attention_if_transitioned(
        &mut write,
        workspace,
        provider,
        change,
        event_id,
        previous.as_deref().and_then(HealthState::parse),
    )
    .await?;
    write.commit().await?;
    Ok(())
}

/// Records health only when it differs from the latest recorded state and reason.
pub async fn record_change(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    change: HealthChange,
) -> Result<(), sqlx::Error> {
    let mut write = connection.begin().await?;
    lock_health(&mut write, workspace, provider).await?;
    let inserted: Option<(i64, Option<String>)> = sqlx::query_as(
        "WITH previous AS (
             SELECT state, reason
             FROM connector_health_events
             WHERE workspace_id = $1 AND provider = $2
             ORDER BY id DESC
             LIMIT 1
         ),
         inserted AS (
             INSERT INTO connector_health_events (workspace_id, provider, state, reason)
             SELECT $1, $2, $3, $4
             WHERE (SELECT (state, reason) IS NOT DISTINCT FROM ($3, $4) FROM previous) IS NOT TRUE
             RETURNING id
         )
         SELECT inserted.id, previous.state
         FROM inserted
         LEFT JOIN previous ON true",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(change.state.as_str())
    .bind(change.reason.map(CoverageReason::as_str))
    .fetch_optional(&mut *write)
    .await?;
    if let Some((event_id, previous)) = inserted {
        emit_attention_if_transitioned(
            &mut write,
            workspace,
            provider,
            change,
            event_id,
            previous.as_deref().and_then(HealthState::parse),
        )
        .await?;
    }
    write.commit().await?;
    Ok(())
}

/// The latest recorded state; a provider with no history is not configured.
pub async fn current(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<HealthState, sqlx::Error> {
    Ok(latest(connection, workspace, provider).await?.state)
}

/// The latest recorded state with the reason recorded beside it; a provider with no history
/// is not configured, with no reason.
pub async fn latest(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<HealthChange, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT state, reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_optional(connection)
    .await?;
    Ok(row
        .and_then(|(state, reason)| {
            Some(HealthChange {
                state: HealthState::parse(&state)?,
                reason: reason.as_deref().and_then(CoverageReason::parse),
            })
        })
        .unwrap_or(HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        }))
}
