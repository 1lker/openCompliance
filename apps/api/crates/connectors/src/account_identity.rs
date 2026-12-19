//! Best-effort provider metadata, kept out of health, evidence and browser responses.
//! No connection is held while a provider is contacted.

use crate::connector_contract::Provider;
use chrono::{DateTime, Utc};
use sqlx::PgPool;

/// Claim only work visible to the currently loaded configuration. A crashed worker
/// leaves a short lease. No secret material is part of the claim.
pub async fn claim(
    pool: &PgPool,
    workspace: &str,
    provider: Provider,
    loaded: DateTime<Utc>,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE connector_account_identities a SET lease_until=statement_timestamp()+interval '60 seconds'
         WHERE workspace_id=$1 AND provider=$2 AND pending AND NOT conflicted AND (settings_at IS NULL OR settings_at <= $3)
           AND (lease_until IS NULL OR lease_until < statement_timestamp())
           AND NOT EXISTS(SELECT FROM connector_switches WHERE provider=$2)
           AND NOT EXISTS(SELECT FROM connector_inventory WHERE workspace_id=$1 AND provider=$2
                          AND (disconnected_at IS NOT NULL OR connection_generation<>a.generation))
         RETURNING request_id")
        .bind(workspace).bind(provider.as_str()).bind(loaded).fetch_optional(pool).await
}

/// Do not infer an identity from a label or change accounts silently. A conflicting
/// answer clears the verification. A failed read does not affect the connection.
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
    let result=sqlx::query(
        "UPDATE connector_account_identities a
            SET pending=false, lease_until=NULL,
                conflicted=($4::text IS NOT NULL AND account_id IS NOT NULL AND account_id<>$4),
                account_id=CASE WHEN $4::text IS NULL THEN account_id
                            WHEN account_id IS NULL OR account_id=$4 THEN $4 END,
                verified_at=CASE WHEN $4::text IS NULL THEN verified_at
                             WHEN account_id IS NULL OR account_id=$4 THEN statement_timestamp() END
          WHERE workspace_id=$1 AND provider=$2 AND request_id=$3 AND pending
            AND settings_at IS NOT DISTINCT FROM (SELECT max(updated_at) FROM connector_settings WHERE provider=$2)
            AND NOT EXISTS (SELECT FROM connector_switches WHERE provider=$2)
            AND NOT EXISTS (SELECT FROM connector_inventory WHERE workspace_id=$1 AND provider=$2
                            AND (disconnected_at IS NOT NULL OR connection_generation<>a.generation))")
        .bind(workspace).bind(provider.as_str()).bind(request).bind(account).execute(pool).await?;
    Ok(result.rows_affected() == 1)
}
