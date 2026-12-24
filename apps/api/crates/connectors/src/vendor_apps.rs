//! The apps an identity provider lists, kept so the vendor register can suggest vendors it does not
//! name yet. Reading them needs an optional permission of its own: without it the connector's
//! checks, coverage and health stay exactly as they are. Nobody who uses an app is read or stored.

use std::{collections::BTreeMap, time::Duration};

use sqlx::{Connection, PgConnection};

use crate::{
    connector_contract::Provider,
    vendor_names::{NAME_MAX, catalog_name, name_key},
};

/// How long one run may spend listing apps, so a slow listing never costs the checks their lease.
pub const READ_BUDGET: Duration = Duration::from_secs(30);
/// The most apps kept of one provider.
const APPS_MAX: usize = 2_000;

/// One app as the provider names it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct App {
    pub name: String,
    /// Named by whoever set it up rather than taken from the provider's own catalog, such as an
    /// internal tool. It is kept only when the starter catalog knows its name, and under the
    /// catalog's name: what else its name says can be about a person.
    pub is_custom: bool,
}

/// What reading a provider's app list came to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppsRead {
    Read(Vec<App>),
    /// The optional permission is not granted. Apps read while it was are removed.
    NotGranted,
    /// The list could not be read this time. Apps read before stay.
    Failed,
}

impl AppsRead {
    fn state(&self) -> &'static str {
        match self {
            Self::Read(_) => "read",
            Self::NotGranted => "not_granted",
            Self::Failed => "failed",
        }
    }
}

/// The name on one line, cut to what is kept; `None` when no letter or digit is in it.
fn shown_name(name: &str) -> Option<String> {
    let line = name
        .split(|ch: char| ch.is_whitespace() || ch.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let cut: String = line.chars().take(NAME_MAX).collect();
    (!name_key(&cut).is_empty()).then(|| cut.trim_end().to_owned())
}

/// Stores what a run read of the provider's app list.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    read: &AppsRead,
) -> Result<(), sqlx::Error> {
    let mut write = connection.begin().await?;
    sqlx::query(
        "INSERT INTO vendor_app_sources (workspace_id, provider, state) VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, provider)
         DO UPDATE SET state = excluded.state, checked_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(read.state())
    .execute(&mut *write)
    .await?;
    let apps: &[App] = match read {
        AppsRead::Read(apps) => apps,
        AppsRead::NotGranted => &[],
        AppsRead::Failed => return write.commit().await,
    };
    let mut kept = BTreeMap::<String, String>::new();
    for app in apps {
        let name = if app.is_custom {
            catalog_name(&app.name).map(str::to_owned)
        } else {
            shown_name(&app.name)
        };
        let Some(name) = name else {
            continue;
        };
        kept.entry(name_key(&name)).or_insert(name);
    }
    let (keys, names): (Vec<String>, Vec<String>) = kept.into_iter().take(APPS_MAX).unzip();
    sqlx::query(
        "DELETE FROM vendor_app_sightings
         WHERE workspace_id = $1 AND provider = $2 AND app_key <> ALL($3)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(&keys)
    .execute(&mut *write)
    .await?;
    sqlx::query(
        "INSERT INTO vendor_app_sightings (workspace_id, provider, app_key, name)
         SELECT $1, $2, app.key, app.name
         FROM unnest($3::text[], $4::text[]) AS app(key, name)
         ON CONFLICT (workspace_id, provider, app_key)
         DO UPDATE SET name = excluded.name",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(&keys)
    .bind(&names)
    .execute(&mut *write)
    .await?;
    write.commit().await
}

/// Whether the last run found the optional permission granted, also when it could not read the list.
pub async fn is_granted(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vendor_app_sources
                        WHERE workspace_id = $1 AND provider = $2 AND state <> 'not_granted')",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_one(connection)
    .await
}

/// Removes what was read of a provider's app list, for a connection that ended.
pub(crate) async fn forget(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    for statement in [
        "DELETE FROM vendor_app_sightings WHERE workspace_id = $1 AND provider = $2",
        "DELETE FROM vendor_app_sources WHERE workspace_id = $1 AND provider = $2",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(provider.as_str())
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}
