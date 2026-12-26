//! The asset inventory: every repository, account and device a connector lists, one record each,
//! keyed by the provider's immutable ID inside the source that listed it.
//!
//! A complete sync of a source reconciles its assets in the caller's transaction:
//!
//! - an ID the inventory has never seen appears as a new asset, unowned and in no scope entry;
//! - a new name or new details are recorded as a change, so a renamed repository keeps its record;
//! - an asset seen again after it went missing returns;
//! - an asset missing from the listing becomes `not_seen`, and (except for a cloud system) `removed`
//!   at the first complete sync that finds it still missing [`REMOVED_AFTER_DAYS`] days after it was
//!   last seen. It keeps its history, owner and scope either way.
//!
//! A sync that did not read the whole listing changes no asset: it only marks its source
//! incomplete, beside the time of the last complete sync. Running the same complete sync twice
//! records nothing the second time, and a sync older than the last complete one is ignored.
//!
//! An account carries a person's directory entry, so accounts are people records: a retention
//! rule or a data subject erasure deletes one with its history (`account_asset:<id>`), and a later
//! sync that still lists it records it again as new.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Row};
use utoipa::ToSchema;

use crate::connector_contract::Provider;
use crate::device_roster;

pub mod systems;

/// How long a missing asset stays `not_seen` before a complete sync marks it `removed`.
pub const REMOVED_AFTER_DAYS: i64 = 30;
/// The longest name an asset keeps; a longer one is cut.
const NAME_LIMIT: usize = 300;
/// The longest provider ID the inventory accepts; an asset with a longer one is not recorded.
const ID_LIMIT: usize = 256;

/// What an asset is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Repository,
    Account,
    Device,
    System,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Account => "account",
            Self::Device => "device",
            Self::System => "system",
        }
    }
}

/// What a cloud system is, in the words every provider's systems share, so one filter finds the
/// databases of all of them.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AssetResourceType)]
pub enum ResourceType {
    Server,
    Database,
    Storage,
    KubernetesCluster,
    Function,
    WebApp,
    KeyVault,
    Domain,
    Namespace,
}

/// The product a system's `service` detail may name, and what it is. A new kind of cloud system is
/// one more line here.
pub const SERVICES: &[(&str, ResourceType)] = &[
    ("EC2", ResourceType::Server),
    ("RDS", ResourceType::Database),
    ("RDS cluster", ResourceType::Database),
    ("S3", ResourceType::Storage),
    ("Lambda", ResourceType::Function),
    ("EKS", ResourceType::KubernetesCluster),
    ("EFS", ResourceType::Storage),
    ("ElastiCache", ResourceType::Database),
    ("OpenSearch", ResourceType::Database),
    ("Redshift", ResourceType::Database),
    ("CloudFront", ResourceType::WebApp),
    ("Azure Virtual Machines", ResourceType::Server),
    ("Azure SQL Database", ResourceType::Database),
    ("Azure Storage", ResourceType::Storage),
    ("Azure Key Vault", ResourceType::KeyVault),
    ("Azure App Service", ResourceType::WebApp),
    ("Azure Functions", ResourceType::Function),
    ("Azure Kubernetes Service", ResourceType::KubernetesCluster),
    ("Compute Engine", ResourceType::Server),
    ("Cloud SQL", ResourceType::Database),
    ("Cloud Storage", ResourceType::Storage),
    ("BigQuery", ResourceType::Database),
    ("Cloud Run", ResourceType::WebApp),
    ("Cloud Functions", ResourceType::Function),
    ("App Engine", ResourceType::WebApp),
    ("Google Kubernetes Engine", ResourceType::KubernetesCluster),
    ("DigitalOcean Droplets", ResourceType::Server),
    ("DigitalOcean Managed Databases", ResourceType::Database),
    ("DigitalOcean Kubernetes", ResourceType::KubernetesCluster),
    ("DigitalOcean App Platform", ResourceType::WebApp),
    ("Cloudflare zones", ResourceType::Domain),
    ("Supabase projects", ResourceType::Database),
    ("Vercel projects", ResourceType::WebApp),
    ("Render services", ResourceType::WebApp),
    ("Render Postgres", ResourceType::Database),
    ("Render Key Value", ResourceType::Database),
    ("Netlify sites", ResourceType::WebApp),
    ("Oracle Object Storage", ResourceType::Storage),
    ("Kubernetes namespaces", ResourceType::Namespace),
];

impl ResourceType {
    /// The products of this type.
    pub fn services(self) -> Vec<&'static str> {
        SERVICES
            .iter()
            .filter(|(_, of)| *of == self)
            .map(|(service, _)| *service)
            .collect()
    }

    /// What `service` is; `None` for a product this version does not list.
    pub fn of(service: &str) -> Option<Self> {
        SERVICES
            .iter()
            .find(|(name, _)| *name == service)
            .map(|(_, of)| *of)
    }
}

/// The products of `aws` whose resources a member can leave out of the tests. A test that meets a
/// server, a function or a cluster in what another service says about it drops it there too. The
/// Object Lock and CloudTrail log tests still judge the buckets that a setting or a trail names for
/// them, and the triage of security findings still counts the threats found on any resource.
pub const LEAVES_TESTS: [&str; 11] = [
    "EC2",
    "EKS",
    "Lambda",
    "RDS",
    "RDS cluster",
    "S3",
    "EFS",
    "ElastiCache",
    "OpenSearch",
    "Redshift",
    "CloudFront",
];

/// The listing a sync reconciles: one provider's assets of one kind inside one source, such as a
/// GitHub App installation or a Google Workspace customer. A source without such a scope is `""`.
/// The source of a system starts with the cloud account it belongs to: `account/...`.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    pub provider: Provider,
    pub source: &'a str,
    pub kind: Kind,
}

/// One asset as a listing read it.
#[derive(Clone, Debug, PartialEq)]
pub struct Observed {
    pub provider_id: String,
    pub name: String,
    /// The facts the provider reports that matter to the program, such as an account's
    /// multi-factor state. A different value is recorded as a change.
    pub details: Map<String, Value>,
}

/// What one complete sync changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    pub appeared: usize,
    pub changed: usize,
    pub returned: usize,
    pub not_seen: usize,
    pub removed: usize,
}

struct Known {
    id: i64,
    name: String,
    state: String,
    details: Value,
    last_seen_at: DateTime<Utc>,
}

fn clip(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.chars().count() <= NAME_LIMIT {
        return trimmed.to_owned();
    }
    trimmed.chars().take(NAME_LIMIT).collect()
}

// Tags and the account's name belong on the current record of a cloud system, never in immutable
// event snapshots.
fn event_details(kind: Kind, details: &Value) -> Value {
    let mut snapshot = details.clone();
    if kind == Kind::System
        && let Some(fields) = snapshot.as_object_mut()
    {
        fields.remove("tags");
        fields.remove("ownerTag");
        fields.remove("accountName");
    }
    snapshot
}

/// Takes the workspace's turn at changing many assets, held until the transaction ends. A sync locks
/// its assets one source after another and a batch across sources, so without it two of them could
/// wait for each other.
pub async fn lock_assets(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('asset-inventory:' || $1, 0))")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

async fn event(
    connection: &mut PgConnection,
    workspace: &str,
    asset: i64,
    at: DateTime<Utc>,
    kind: &str,
    before: Option<Value>,
    after: Option<Value>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO asset_events (workspace_id, asset_id, at, event, before, after)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(asset)
    .bind(at)
    .bind(kind)
    .bind(before)
    .bind(after)
    .execute(connection)
    .await?;
    Ok(())
}

/// Reconciles `source` with the listing a sync read at `at`, in the caller's transaction.
/// `listing` is `None` when the sync did not read the whole listing: nothing but the source's
/// sync state changes then. Returns what a complete sync changed, or `None` when the sync was
/// incomplete or older than the last complete one.
pub async fn reconcile(
    connection: &mut PgConnection,
    workspace: &str,
    source: Source<'_>,
    at: DateTime<Utc>,
    listing: Option<&[Observed]>,
) -> Result<Option<Reconciled>, sqlx::Error> {
    let provider = source.provider.as_str();
    let kind = source.kind.as_str();
    if source.kind == Kind::Account {
        // Accounts are people records: hold the people_records rule lock before any account row,
        // in the order `open_compliance_audit::evidence_retention::engine` documents.
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-rule:' || $1 || ':people_records', 0)
             )",
        )
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    }
    lock_assets(&mut *connection, workspace).await?;
    sqlx::query(
        "INSERT INTO asset_syncs (workspace_id, provider, source, kind, attempted_at, complete)
         VALUES ($1, $2, $3, $4, $5, false)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(provider)
    .bind(source.source)
    .bind(kind)
    .bind(at)
    .execute(&mut *connection)
    .await?;
    let completed_at = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT completed_at FROM asset_syncs
         WHERE workspace_id = $1 AND provider = $2 AND source = $3 AND kind = $4
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(provider)
    .bind(source.source)
    .bind(kind)
    .fetch_one(&mut *connection)
    .await?;
    if completed_at.is_some_and(|completed| completed > at) {
        return Ok(None);
    }
    let Some(listing) = listing else {
        sqlx::query(
            "UPDATE asset_syncs SET attempted_at = GREATEST(attempted_at, $5), complete = false
             WHERE workspace_id = $1 AND provider = $2 AND source = $3 AND kind = $4",
        )
        .bind(workspace)
        .bind(provider)
        .bind(source.source)
        .bind(kind)
        .bind(at)
        .execute(&mut *connection)
        .await?;
        return Ok(None);
    };

    let rows = sqlx::query(
        "SELECT id, provider_id, name, state, details, last_seen_at FROM assets
         WHERE workspace_id = $1 AND provider = $2 AND source = $3 AND kind = $4
         ORDER BY id
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(provider)
    .bind(source.source)
    .bind(kind)
    .fetch_all(&mut *connection)
    .await?;
    let mut known: BTreeMap<String, Known> = BTreeMap::new();
    for row in rows {
        known.insert(
            row.try_get("provider_id")?,
            Known {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                state: row.try_get("state")?,
                details: row.try_get("details")?,
                last_seen_at: row.try_get("last_seen_at")?,
            },
        );
    }

    // One record per ID, the last listed entry winning, in a stable order.
    let mut observed: BTreeMap<&str, &Observed> = BTreeMap::new();
    for item in listing {
        let id = item.provider_id.trim();
        if id.is_empty() || id.len() > ID_LIMIT {
            continue;
        }
        observed.insert(id, item);
    }

    let mut reconciled = Reconciled::default();
    for (id, item) in &observed {
        let name = clip(&item.name);
        let name = if name.is_empty() {
            (*id).to_owned()
        } else {
            name
        };
        let details = Value::Object(item.details.clone());
        let Some(existing) = known.get(*id) else {
            let asset = sqlx::query_scalar::<_, i64>(
                "INSERT INTO assets
                     (workspace_id, kind, provider, source, provider_id, name, state, details,
                      first_seen_at, last_seen_at, changed_at)
                 VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $8, $8)
                 RETURNING id",
            )
            .bind(workspace)
            .bind(kind)
            .bind(provider)
            .bind(source.source)
            .bind(id)
            .bind(&name)
            .bind(&details)
            .bind(at)
            .fetch_one(&mut *connection)
            .await?;
            event(
                connection,
                workspace,
                asset,
                at,
                "appeared",
                None,
                Some(json!({ "name": name, "details": event_details(source.kind, &details) })),
            )
            .await?;
            reconciled.appeared += 1;
            continue;
        };
        let mut touched = false;
        if existing.name != name {
            event(
                connection,
                workspace,
                existing.id,
                at,
                "renamed",
                Some(json!({ "name": existing.name })),
                Some(json!({ "name": name })),
            )
            .await?;
            touched = true;
        }
        if existing.details != details {
            let before = event_details(source.kind, &existing.details);
            let after = event_details(source.kind, &details);
            if before != after {
                event(
                    connection,
                    workspace,
                    existing.id,
                    at,
                    "changed",
                    Some(json!({ "details": before })),
                    Some(json!({ "details": after })),
                )
                .await?;
            }
            touched = true;
        }
        let returns = existing.state == "not_seen" || existing.state == "removed";
        if returns {
            event(
                connection,
                workspace,
                existing.id,
                at,
                "returned",
                Some(json!({ "state": existing.state, "lastSeenAt": existing.last_seen_at })),
                Some(json!({ "state": "active" })),
            )
            .await?;
            reconciled.returned += 1;
        }
        if touched {
            reconciled.changed += 1;
        }
        sqlx::query(
            "UPDATE assets
             SET name = $3, details = $4, last_seen_at = GREATEST(last_seen_at, $5),
                 state = CASE WHEN state IN ('not_seen', 'removed') THEN 'active' ELSE state END,
                 changed_at = CASE WHEN $6 THEN $5 ELSE changed_at END
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(existing.id)
        .bind(&name)
        .bind(&details)
        .bind(at)
        .bind(touched || returns)
        .execute(&mut *connection)
        .await?;
    }

    let listed: BTreeSet<&str> = observed.keys().copied().collect();
    let removal_cutoff = at - Duration::days(REMOVED_AFTER_DAYS);
    for (id, existing) in &known {
        if listed.contains(id.as_str()) {
            continue;
        }
        let next = match existing.state.as_str() {
            "active" => "not_seen",
            "not_seen"
                if source.kind != Kind::System && existing.last_seen_at <= removal_cutoff =>
            {
                "removed"
            }
            "removed" if source.kind == Kind::System => "not_seen",
            _ => continue,
        };
        event(
            connection,
            workspace,
            existing.id,
            at,
            next,
            Some(json!({ "state": existing.state, "lastSeenAt": existing.last_seen_at })),
            Some(json!({ "state": next })),
        )
        .await?;
        sqlx::query(
            "UPDATE assets SET state = $3, changed_at = $4 WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(existing.id)
        .bind(next)
        .bind(at)
        .execute(&mut *connection)
        .await?;
        if next == "removed" {
            reconciled.removed += 1;
        } else {
            reconciled.not_seen += 1;
        }
    }

    sqlx::query(
        "UPDATE asset_syncs SET attempted_at = GREATEST(attempted_at, $5), complete = true, completed_at = $5
         WHERE workspace_id = $1 AND provider = $2 AND source = $3 AND kind = $4",
    )
    .bind(workspace)
    .bind(provider)
    .bind(source.source)
    .bind(kind)
    .bind(at)
    .execute(&mut *connection)
    .await?;
    Ok(Some(reconciled))
}

/// Ends the listings of an account a member stopped reading (sources `account/region/service`): its
/// assets become `not_seen` and keep their history, owner and scope, and its syncs no longer count.
pub async fn stop_reading_account(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    account: &str,
) -> Result<(), sqlx::Error> {
    lock_assets(&mut *connection, workspace).await?;
    sqlx::query(
        "WITH unread AS (
             UPDATE assets SET state = 'not_seen', changed_at = statement_timestamp()
             WHERE workspace_id = $1 AND provider = $2 AND state = 'active'
               AND split_part(source, '/', 1) = $3
             RETURNING id, last_seen_at
         )
         INSERT INTO asset_events (workspace_id, asset_id, at, event, before, after)
         SELECT $1, id, statement_timestamp(), 'not_seen',
                jsonb_build_object('state', 'active', 'lastSeenAt', last_seen_at),
                jsonb_build_object('state', 'not_seen')
         FROM unread",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(account)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "DELETE FROM asset_syncs
         WHERE workspace_id = $1 AND provider = $2 AND split_part(source, '/', 1) = $3",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(account)
    .execute(connection)
    .await?;
    Ok(())
}

/// The devices of a roster as assets, or `None` when the roster was not read in full.
pub fn devices(roster: &device_roster::Roster) -> Option<Vec<Observed>> {
    if !roster.complete {
        return None;
    }
    Some(
        roster
            .devices
            .iter()
            .map(|device| {
                let name = device
                    .hostname
                    .clone()
                    .or_else(|| device.serial_number.clone())
                    .unwrap_or_else(|| device.id.clone());
                let mut details = Map::new();
                details.insert("platform".into(), json!(device.platform));
                if let Some(serial) = &device.serial_number {
                    details.insert("serialNumber".into(), json!(serial));
                }
                Observed {
                    provider_id: device.id.clone(),
                    name,
                    details,
                }
            })
            .collect(),
    )
}

/// Marks the latest listing of `provider`'s devices as not whole, because the manager lists them no
/// longer or could not be read: nothing passes on them until a whole read. Changes nothing for a
/// manager that never listed any.
pub async fn stop_counting_devices(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    lock_assets(&mut *connection, workspace).await?;
    sqlx::query(
        "UPDATE asset_syncs SET complete = false
         WHERE workspace_id = $1 AND provider = $2 AND source = '' AND kind = $3",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(Kind::Device.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

/// Reconciles the devices of `provider`'s latest roster.
pub async fn reconcile_devices(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    roster: &device_roster::Roster,
) -> Result<Option<Reconciled>, sqlx::Error> {
    let devices = devices(roster);
    reconcile(
        connection,
        workspace,
        Source {
            provider,
            source: "",
            kind: Kind::Device,
        },
        roster.as_of,
        devices.as_deref(),
    )
    .await
}

#[cfg(test)]
mod tests;
