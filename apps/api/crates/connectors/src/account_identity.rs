//! Best-effort provider metadata, kept out of health, evidence and browser responses.
//! No connection is held while a provider is contacted.

use std::{future::Future, time::Duration};

use crate::{connector_contract::Provider, saved_settings};
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, PgPool};

/// How long a provider may take to name the account.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// The condition that the request `a` waits for a worker and its connection still stands.
const WAITING: &str = "a.pending AND NOT a.conflicted
           AND (a.lease_until IS NULL OR a.lease_until < statement_timestamp())
           AND NOT EXISTS(SELECT FROM connector_inventory i WHERE i.workspace_id=a.workspace_id AND i.provider=a.provider
                          AND (i.disconnected_at IS NOT NULL OR i.connection_generation<>a.generation))";

/// Claim only work visible to the currently loaded configuration. A crashed worker
/// leaves a short lease. No secret material is part of the claim.
pub async fn claim(
    pool: &PgPool,
    workspace: &str,
    provider: Provider,
    loaded: DateTime<Utc>,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(AssertSqlSafe(format!(
        "UPDATE connector_account_identities a SET lease_until=statement_timestamp()+interval '60 seconds'
         WHERE a.workspace_id=$1 AND a.provider=$2 AND {WAITING}
           AND (a.settings_at IS NULL OR a.settings_at <= $3)
           AND NOT EXISTS(SELECT FROM connector_switches WHERE workspace_id IS NULL AND provider=$2)
         RETURNING a.request_id")))
        .bind(workspace).bind(provider.as_str()).bind(loaded).fetch_optional(pool).await
}

/// [`claim`] for the workspaces that connect `provider` with settings of their own, the request
/// waiting longest first. `token` is the setting that holds their secret. These settings are read
/// after the claim, and [`finish`] refuses the answer if a save has replaced them since.
pub async fn claim_own(
    pool: &PgPool,
    provider: Provider,
    tokens: &[&'static str],
) -> Result<Option<(String, i64)>, sqlx::Error> {
    let in_use = saved_settings::in_use_sql("a.workspace_id", provider, tokens);
    sqlx::query_as(AssertSqlSafe(format!(
        "UPDATE connector_account_identities SET lease_until=statement_timestamp()+interval '60 seconds'
         WHERE provider=$1 AND workspace_id=(
             SELECT a.workspace_id FROM connector_account_identities a
             WHERE a.provider=$1 AND {WAITING} AND {in_use}
             ORDER BY a.request_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED)
         RETURNING workspace_id, request_id")))
        .bind(provider.as_str()).fetch_optional(pool).await
}

/// Answers a claimed request with the account the provider names in time, if any.
pub async fn look_up(
    pool: &PgPool,
    workspace: &str,
    provider: Provider,
    request: i64,
    account: impl Future<Output = Option<String>>,
) {
    let account = tokio::time::timeout(LOOKUP_TIMEOUT, account).await;
    let account = account.ok().flatten();
    // A lookup that is not recorded leaves the account unverified, never the connection worse.
    let _ = finish(pool, workspace, provider, request, account.as_deref()).await;
}

/// Do not infer an identity from a label or change accounts silently. A conflicting
/// answer clears the verification. When it is certainly another account, what the connection read
/// until then also no longer counts as a pass (`connector_result_counts`): it was read from the
/// account verified before. It is not certain when the answers share an account (Snyk without a
/// pinned organization answers with every organization it can read, joined with commas), nor for
/// PagerDuty, whose answer is a subdomain its owner can rename. A failed read does not affect the
/// connection.
pub async fn finish(
    pool: &PgPool,
    workspace: &str,
    provider: Provider,
    request: i64,
    account: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let account = account.filter(|s| {
        !s.is_empty()
            && s.len() <= 4096
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.,:".contains(&b))
    });
    sqlx::query_scalar(
        "WITH before AS (SELECT account_id FROM connector_account_identities
            WHERE workspace_id=$1 AND provider=$2),
         finished AS (UPDATE connector_account_identities a
            SET pending=false, lease_until=NULL,
                conflicted=($4::text IS NOT NULL AND account_id IS NOT NULL AND account_id<>$4),
                account_id=CASE WHEN $4::text IS NULL THEN account_id
                            WHEN account_id IS NULL OR account_id=$4 THEN $4 END,
                verified_at=CASE WHEN $4::text IS NULL THEN verified_at
                             WHEN account_id IS NULL OR account_id=$4 THEN statement_timestamp() END
          WHERE workspace_id=$1 AND provider=$2 AND request_id=$3 AND pending
            AND settings_at IS NOT DISTINCT FROM connector_identity_revision($1,$2)
            AND NOT EXISTS (SELECT FROM connector_switches WHERE workspace_id IS NULL AND provider=$2)
            AND NOT EXISTS (SELECT FROM connector_inventory WHERE workspace_id=$1 AND provider=$2
                            AND (disconnected_at IS NOT NULL OR connection_generation<>a.generation))
          RETURNING a.conflicted),
         left_behind AS (INSERT INTO connector_settings_removals (workspace_id, provider, restored_at)
            SELECT $1, $2, statement_timestamp() FROM finished CROSS JOIN before
            WHERE finished.conflicted AND $5
              AND NOT string_to_array(before.account_id, ',') && string_to_array($4, ','))
         SELECT EXISTS (SELECT 1 FROM finished)")
        .bind(workspace).bind(provider.as_str()).bind(request).bind(account)
        .bind(provider != Provider::Pagerduty).fetch_one(pool).await
}

pub fn tracked(provider: Provider) -> bool {
    matches!(
        provider,
        Provider::Datadog
            | Provider::TenableVm
            | Provider::QualysVmdr
            | Provider::Rippling
            | Provider::Deel
            | Provider::Knowbe4
            | Provider::Notion
            | Provider::Pagerduty
            | Provider::Snyk
            | Provider::SophosCentral
    )
}

/// The request number also changes on a new setup, even if the account is the same.
pub async fn verified(
    conn: &mut sqlx::PgConnection,
    workspace: &str,
    provider: Provider,
    lock: bool,
) -> Result<Option<(i64, String)>, sqlx::Error> {
    if !tracked(provider) {
        return Ok(None);
    }
    let sql = "SELECT a.request_id,a.account_id FROM connector_account_identities a
               LEFT JOIN connector_inventory i USING(workspace_id,provider)
               WHERE a.workspace_id=$1 AND a.provider=$2 AND NOT a.conflicted
               AND a.account_id IS NOT NULL AND a.verified_at IS NOT NULL
               AND i.disconnected_at IS NULL AND a.generation=coalesce(i.connection_generation,0)
               AND a.settings_at IS NOT DISTINCT FROM connector_identity_revision($1,$2)";
    let query = if lock {
        format!("{sql} FOR UPDATE OF a")
    } else {
        sql.to_owned()
    };
    sqlx::query_as(AssertSqlSafe(query))
        .bind(workspace)
        .bind(provider.as_str())
        .fetch_optional(conn)
        .await
}
