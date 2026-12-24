//! Cloud systems as assets: what each connector lists of one cloud account, one listing per
//! product, in the shape every provider shares.
//!
//! A new provider passes its listings to [`reconcile_systems`], names its products in
//! [`super::SERVICES`] and ends the accounts it no longer reads with [`keep_accounts`].

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::sha256_prefixed;
use serde_json::{Map, Value};
use sqlx::PgConnection;

use super::{
    ID_LIMIT, Kind, NAME_LIMIT, Observed, ResourceType, Source, reconcile, stop_reading_account,
};
use crate::connector_contract::Provider;

/// One cloud system as its provider lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct System {
    /// Names the system for good inside its account and product.
    pub id: String,
    pub name: String,
    /// The region, as the provider names it, when the listing says.
    pub region: Option<String>,
}

/// The systems of one product in one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemListing {
    /// A product of [`super::SERVICES`].
    pub service: &'static str,
    /// `None` when the listing was not read to its end: its systems then stay as they are.
    pub systems: Option<Vec<System>>,
}

/// The cloud account, subscription or project whose systems were listed, by its ID and name.
#[derive(Clone, Copy, Debug)]
pub struct Account<'a> {
    pub id: &'a str,
    pub name: &'a str,
}

impl System {
    fn observed(&self, service: &str, account: Account<'_>) -> Observed {
        let mut details = Map::new();
        details.insert("service".into(), service.into());
        if let Some(region) = self.region.as_deref().filter(|region| !region.is_empty()) {
            details.insert("region".into(), region.into());
        }
        if !account.name.is_empty() && account.name != account.id {
            let name: String = account.name.chars().take(NAME_LIMIT).collect();
            details.insert("accountName".into(), name.into());
        }
        // An ID longer than the inventory keys by is keyed by its digest and shown in full.
        let id = self.id.trim();
        let provider_id = if id.len() > ID_LIMIT {
            details.insert("resourceId".into(), Value::String(id.to_owned()));
            sha256_prefixed(id.as_bytes())
        } else {
            id.to_owned()
        };
        Observed {
            provider_id,
            name: self.name.clone(),
            details,
        }
    }
}

/// Reconciles the systems read of `account` at `at`, one source `account/service` for each
/// listing. A system without an ID leaves its listing incomplete, so nothing is retired on it. A
/// product listed before and left out now, such as one the connector may no longer read, keeps its
/// systems and reads as incomplete too.
pub async fn reconcile_systems(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    account: Account<'_>,
    at: DateTime<Utc>,
    listings: &[SystemListing],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE asset_syncs SET complete = false, attempted_at = GREATEST(attempted_at, $4)
         WHERE workspace_id = $1 AND provider = $2 AND kind = 'system'
           AND split_part(source, '/', 1) = $3
           AND (completed_at IS NULL OR completed_at <= $4)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(account.id)
    .bind(at)
    .execute(&mut *connection)
    .await?;
    for SystemListing { service, systems } in listings {
        debug_assert!(ResourceType::of(service).is_some(), "{service} has no type");
        let rows = systems
            .as_ref()
            .filter(|systems| systems.iter().all(|system| !system.id.trim().is_empty()))
            .map(|systems| {
                systems
                    .iter()
                    .map(|system| system.observed(service, account))
                    .collect::<Vec<_>>()
            });
        reconcile(
            &mut *connection,
            workspace,
            Source {
                provider,
                source: &format!("{}/{service}", account.id),
                kind: Kind::System,
            },
            at,
            rows.as_deref(),
        )
        .await?;
    }
    Ok(())
}

/// Ends the listings of every account of `provider` that is not one of `accounts`, the accounts
/// the connector reads now. Call it only with the whole list of them.
pub async fn keep_accounts(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    accounts: &[String],
) -> Result<(), sqlx::Error> {
    let left = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT split_part(source, '/', 1) FROM asset_syncs
         WHERE workspace_id = $1 AND provider = $2 AND kind = 'system'
           AND NOT (split_part(source, '/', 1) = ANY($3))
         ORDER BY 1",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(accounts)
    .fetch_all(&mut *connection)
    .await?;
    for account in left {
        stop_reading_account(&mut *connection, workspace, provider, &account).await?;
    }
    Ok(())
}

/// Notes that a run at `at` read no account of `provider` but `read`, such as one that could not sign
/// in: the listings of the others stand as they were, and read as incomplete.
pub async fn note_unread_accounts(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    read: &[String],
    at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE asset_syncs SET complete = false, attempted_at = GREATEST(attempted_at, $4)
         WHERE workspace_id = $1 AND provider = $2 AND kind = 'system'
           AND NOT (split_part(source, '/', 1) = ANY($3))
           AND (completed_at IS NULL OR completed_at <= $4)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(read)
    .bind(at)
    .execute(connection)
    .await?;
    Ok(())
}
