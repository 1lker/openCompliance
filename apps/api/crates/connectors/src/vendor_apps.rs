//! The apps an identity provider lists, kept so the vendor register can suggest vendors it does not
//! name yet. Reading them needs an optional permission of its own: without it the connector's
//! checks, coverage and health stay exactly as they are. Nobody who uses an app is read or stored.

use std::{collections::BTreeMap, time::Duration};

use sqlx::{Connection, PgConnection};

use crate::connector_contract::Provider;

/// How long one run may spend listing apps, so a slow listing never costs the checks their lease.
pub const READ_BUDGET: Duration = Duration::from_secs(30);
/// The most apps kept of one provider.
const APPS_MAX: usize = 2_000;
/// The longest app name kept, as a vendor's name allows.
const NAME_MAX: usize = 160;

/// One app as the provider names it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct App {
    pub name: String,
    /// Set up by the organisation itself, such as its own internal tool.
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

/// A name reduced to its lowercase letters and digits, by which names are compared.
pub fn name_key(name: &str) -> String {
    name.chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .take(NAME_MAX)
        .collect()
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
    // One app can be listed twice, once from the provider's directory and once set up by hand: the
    // directory's entry says more about whether it is someone else's product.
    let mut kept = BTreeMap::<String, (String, bool)>::new();
    for app in apps {
        let Some(name) = shown_name(&app.name) else {
            continue;
        };
        kept.entry(name_key(&name))
            .and_modify(|(_, is_custom)| *is_custom &= app.is_custom)
            .or_insert((name, app.is_custom));
    }
    let mut keys = Vec::new();
    let mut names = Vec::new();
    let mut customs = Vec::new();
    for (key, (name, is_custom)) in kept.into_iter().take(APPS_MAX) {
        keys.push(key);
        names.push(name);
        customs.push(is_custom);
    }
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
        "INSERT INTO vendor_app_sightings (workspace_id, provider, app_key, name, is_custom)
         SELECT $1, $2, app.key, app.name, app.is_custom
         FROM unnest($3::text[], $4::text[], $5::boolean[]) AS app(key, name, is_custom)
         ON CONFLICT (workspace_id, provider, app_key)
         DO UPDATE SET name = excluded.name, is_custom = excluded.is_custom",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(&keys)
    .bind(&names)
    .bind(&customs)
    .execute(&mut *write)
    .await?;
    write.commit().await
}
