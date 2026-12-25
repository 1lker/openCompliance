//! Live reads run outside the write transaction. No credential or provider response leaves here.
use super::*;
use axum::{
    extract::FromRequestParts,
    http::{Extensions, request::Parts},
};
use open_compliance_aws::aws_connector;
use open_compliance_connectors::{
    ReviewIdentity, connector_contract::Provider, connector_inventory,
};
use open_compliance_entra::entra;
use open_compliance_github::{
    github_routes,
    github_tests::{collect, evaluate::AccountKind},
};
use open_compliance_google::google_routes;
use open_compliance_okta::okta_connector;
use sqlx::Connection as _;
use std::{sync::Arc, time::Duration};

/// How long one source may take to list its accounts.
const SOURCE_WAIT: Duration = Duration::from_secs(60);

pub struct Connections {
    inventory: Box<dyn accounts::Inventory>,
    google: Option<Arc<google_routes::Config>>,
    aws: Option<Arc<aws_connector::Config>>,
    okta: Option<Arc<okta_connector::Config>>,
    entra: Option<Arc<entra::Config>>,
}

impl FromRequestParts<AppState> for Connections {
    type Rejection = <axum::Extension<accounts::Registry> as FromRequestParts<AppState>>::Rejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let axum::Extension(registry) =
            axum::Extension::<accounts::Registry>::from_request_parts(parts, state).await?;
        Ok(Self::of(registry, &parts.extensions))
    }
}

/// The SQLSTATE classes of an error in the stored data: data exceptions and integrity constraint
/// violations.
const DATA_ERRORS: [&str; 2] = ["22", "23"];

/// Whether an error comes from what is stored for one source, which must not keep the other sources
/// from being reviewed. Every other error is our own database's and says nothing about a source.
fn source_data_failed(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => true,
        sqlx::Error::Database(database) => database.code().is_some_and(|code| {
            code.get(..2)
                .is_some_and(|class| DATA_ERRORS.contains(&class))
        }),
        _ => false,
    }
}

/// What the log may say about a database error: its SQLSTATE or its kind. Never its text, which can
/// hold SQL or stored values.
fn error_kind(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => {
            return database
                .code()
                .map_or_else(|| "database".to_owned(), |code| format!("SQLSTATE {code}"));
        }
        sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => "decoding",
        sqlx::Error::PoolTimedOut => "no free connection",
        sqlx::Error::PoolClosed => "pool closed",
        sqlx::Error::Io(_) => "connection lost",
        sqlx::Error::Tls(_) => "TLS",
        sqlx::Error::Protocol(_) => "protocol",
        _ => "other",
    }
    .to_owned()
}

impl Connections {
    /// The connections of a server whose connector configurations are in `extensions`.
    pub fn of(registry: accounts::Registry, extensions: &Extensions) -> Self {
        Self {
            inventory: registry(extensions),
            google: extensions.get().cloned(),
            aws: extensions.get().cloned(),
            okta: extensions.get().cloned(),
            entra: extensions.get().cloned(),
        }
    }
}

async fn github(state: &AppState, workspace: &str) -> Option<Vec<ReviewIdentity>> {
    let connection = github_routes::connection(state).filter(|c| c.workspace() == workspace)?;
    let credentials = connection.credentials().ok()?;
    let (transport, _) = connection.verification_parts();
    let installation = transport.installation(&credentials).await.ok()?;
    let limit = Duration::from_secs(20);
    let (lists, owners) = tokio::join!(
        collect::two_factor_accounts(transport, &credentials, &installation, limit),
        collect::organization_owners(transport, &credentials, &installation, limit)
    );
    let owners: BTreeSet<_> = owners.ok()?.into_iter().map(|a| a.id).collect();
    let mut rows = Vec::new();
    for list in lists {
        let disabled = list
            .disabled
            .ok()
            .map(|accounts| accounts.into_iter().map(|a| a.id).collect::<BTreeSet<_>>());
        for account in list.all.ok()? {
            let role = match list.kind {
                AccountKind::OutsideCollaborators => "Outside collaborator",
                AccountKind::Members if owners.contains(&account.id) => "Owner",
                AccountKind::Members => "Member",
            };
            rows.push(ReviewIdentity {
                subject: Some(account.id.to_string()),
                account: account.login,
                roles: vec![role.to_owned()],
                mfa: disabled.as_ref().map(|ids| !ids.contains(&account.id)),
                ..Default::default()
            });
        }
    }
    Some(rows)
}

pub(crate) struct Snapshot {
    provider: Provider,
    pub(crate) reader: accounts::Reader,
    pub(crate) fetched_at: DateTime<Utc>,
    pub(crate) rows: Vec<ReviewIdentity>,
}

/// Whether the systems were read and none of them lists anybody. Such a review could never be signed off.
pub(super) fn nobody_listed(reads: &[Snapshot]) -> bool {
    !reads.is_empty() && reads.iter().all(|read| read.rows.is_empty())
}

/// A source as the server can open it now.
pub(crate) enum Source {
    NotConnected,
    /// Connected, but what is stored for it cannot be read.
    Unreadable,
    Connected(Box<accounts::Reader>),
}

impl Connections {
    pub(super) async fn open(
        &self,
        db: &mut PgConnection,
        state: &AppState,
        workspace: &str,
        provider: Provider,
    ) -> Result<Option<accounts::Reader>, sqlx::Error> {
        let configured = match provider {
            Provider::Github => github_routes::connection(state)
                .filter(|c| c.workspace() == workspace)
                .map(|_| vec![]),
            Provider::Aws => self
                .aws
                .as_ref()
                .filter(|c| c.workspace() == workspace)
                .map(|_| vec![]),
            Provider::Okta => self
                .okta
                .as_ref()
                .filter(|c| c.workspace() == workspace)
                .map(|c| vec![c.org().to_owned()]),
            Provider::Entra => self
                .entra
                .as_ref()
                .filter(|c| c.workspace == workspace)
                .map(|c| vec![c.tenant_id.clone()]),
            Provider::GoogleWorkspace
                if self
                    .google
                    .as_ref()
                    .is_some_and(|c| c.workspace() == workspace) =>
            {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM google_workspace_grants WHERE workspace_id = $1)",
                )
                .bind(workspace)
                .fetch_one(&mut *db)
                .await?
                .then(Vec::new)
            }
            _ => self
                .inventory
                .target(&mut *db, workspace, provider)
                .await?
                .map(|target| vec![target]),
        };
        accounts::Reader::open(
            db,
            workspace,
            provider,
            configured,
            state.access.approval_example,
        )
        .await
    }

    /// The source as the list of sources shows it, `None` when it is not connected. A source whose
    /// stored data cannot be read is listed as failing.
    pub(super) async fn listed(
        &self,
        db: &mut PgConnection,
        state: &AppState,
        workspace: &str,
        provider: Provider,
    ) -> Result<Option<accounts::AccountSource>, sqlx::Error> {
        Ok(match self.source(db, state, workspace, provider).await? {
            Source::NotConnected => None,
            Source::Unreadable => Some(accounts::AccountSource::unreadable(provider)),
            Source::Connected(reader) => Some(reader.source),
        })
    }

    /// Opens one of several sources. One whose stored data cannot be read does not hide the others:
    /// the savepoint keeps the transaction usable after PostgreSQL refused that data.
    pub(crate) async fn source(
        &self,
        db: &mut PgConnection,
        state: &AppState,
        workspace: &str,
        provider: Provider,
    ) -> Result<Source, sqlx::Error> {
        let mut savepoint = db.begin().await?;
        match self.open(&mut savepoint, state, workspace, provider).await {
            Ok(reader) => {
                savepoint.commit().await?;
                Ok(reader.map_or(Source::NotConnected, |reader| {
                    Source::Connected(Box::new(reader))
                }))
            }
            Err(error) if source_data_failed(&error) => {
                savepoint.rollback().await?;
                tracing::error!(
                    source = provider.as_str(),
                    kind = error_kind(&error),
                    "An access review source could not be read from the database"
                );
                Ok(Source::Unreadable)
            }
            Err(error) => Err(error),
        }
    }

    /// What tells the connection `reader` was opened for from an earlier one, for the sources whose
    /// account the reader itself does not name.
    pub(crate) fn account(&self, state: &AppState, provider: Provider) -> String {
        match provider {
            Provider::Github => github_routes::connection(state)
                .map(|c| c.installation_id().to_string())
                .unwrap_or_default(),
            Provider::Aws => self
                .aws
                .as_ref()
                .map(|c| c.account_id().to_owned())
                .unwrap_or_default(),
            Provider::GoogleWorkspace => self
                .google
                .as_ref()
                .map(|c| c.customer().to_owned())
                .unwrap_or_default(),
            _ => String::new(),
        }
    }

    /// Azure states no second factor, but its users are Entra ID's, with the same object ID. It stays
    /// unknown for an account that the list of accounts does not hold from Entra ID, and for all of them
    /// unless Entra ID is connected and that list is as current as a stored list has to be.
    async fn with_entra_mfa(
        &self,
        state: &AppState,
        workspace: &str,
        mut rows: Vec<ReviewIdentity>,
    ) -> Result<Vec<ReviewIdentity>, sqlx::Error> {
        let mut db = state.pool.acquire().await?;
        let entra = Provider::Entra;
        let Source::Connected(reader) = self.source(&mut db, state, workspace, entra).await? else {
            return Ok(rows);
        };
        // A list read before a reconnection may be another tenant's.
        let connection = crate::system_accounts::schedule::connection(
            &mut db, state, self, workspace, entra, &reader,
        )
        .await?;
        let known: BTreeMap<String, bool> = sqlx::query_as::<_, (String, bool, DateTime<Utc>)>(
            "SELECT account.account_key, account.mfa, source.read_at
             FROM system_accounts account
             JOIN system_account_sources source
               ON (source.workspace_id, source.provider) = (account.workspace_id, account.provider)
             WHERE (account.workspace_id, account.provider) = ($1, $2) AND account.mfa IS NOT NULL
               AND account.last_listed_at = source.read_at AND account.superseded_at IS NULL
               AND source.scope = $3",
        )
        .bind(workspace)
        .bind(entra.as_str())
        .bind(&connection.scope)
        .fetch_all(&mut *db)
        .await?
        .into_iter()
        .filter(|(_, _, read_at)| accounts::fresh(*read_at))
        .map(|(id, mfa, _)| (id.to_ascii_lowercase(), mfa))
        .collect();
        for row in &mut rows {
            row.mfa = row.subject.as_ref().and_then(|id| known.get(id).copied());
        }
        Ok(rows)
    }

    /// The source's accounts now: `None` when the source could not be read, an error when the
    /// database could not ([`source_data_failed`] tells whether the source's stored data is why).
    async fn read(
        &self,
        state: &AppState,
        workspace: &str,
        source: Provider,
    ) -> Result<Option<Snapshot>, sqlx::Error> {
        let opened = {
            let mut db = state.pool.acquire().await?;
            self.open(&mut db, state, workspace, source).await?
        };
        let Some(reader) = opened else {
            return Ok(None);
        };
        let mut fetched_at = reader.source.collected_at;
        let rows = if reader.example {
            reader.example_accounts()
        } else {
            match source {
                Provider::Github => github(state, workspace).await,
                Provider::Aws => match self.aws.as_ref().filter(|c| c.workspace() == workspace) {
                    Some(config) => aws_connector::review_accounts(&state.pool, config).await?,
                    None => None,
                },
                Provider::GoogleWorkspace => {
                    match self.google.as_ref().filter(|c| c.workspace() == workspace) {
                        Some(config) => google_routes::review_accounts(config, &state.pool).await?,
                        None => None,
                    }
                }
                Provider::Okta => match self.okta.as_ref().filter(|c| c.workspace() == workspace) {
                    Some(config) => okta_connector::review_accounts(config).await,
                    None => None,
                },
                Provider::Entra => match self.entra.as_ref().filter(|c| c.workspace == workspace) {
                    Some(config) => entra::review_accounts(config).await,
                    None => None,
                },
                _ if reader.recorded() => {
                    let mut db = state.pool.acquire().await?;
                    reader.receipt(&mut db, workspace).await?.map(|stored| {
                        fetched_at = Some(stored.fetched_at);
                        stored.rows
                    })
                }
                Provider::Azure => {
                    match self.inventory.read(&state.pool, workspace, source).await? {
                        Some(rows) => Some(self.with_entra_mfa(state, workspace, rows).await?),
                        None => None,
                    }
                }
                _ => self.inventory.read(&state.pool, workspace, source).await?,
            }
        };
        let Some(rows) = rows else {
            return Ok(None);
        };
        // Service accounts alone may hold every role in a project or subscription.
        let may_be_empty = matches!(source, Provider::GoogleCloud | Provider::Azure);
        let mut seen = BTreeSet::new();
        if (rows.is_empty() && !may_be_empty)
            || rows.iter().any(|r| {
                !seen.insert(&r.account)
                    || validation::single_line_text(&r.account, TEXT_MAX).as_ref()
                        != Some(&r.account)
                    || [&r.display_name, &r.email]
                        .into_iter()
                        .flatten()
                        .any(|v| validation::single_line_text(v, EMAIL_MAX).is_none())
                    || r.roles
                        .iter()
                        .any(|v| validation::single_line_text(v, TEXT_MAX).is_none())
            })
        {
            return Ok(None);
        }
        Ok(Some(Snapshot {
            provider: source,
            reader,
            fetched_at: fetched_at.unwrap_or_else(Utc::now),
            rows,
        }))
    }

    /// Reads every source at once: the snapshots, and the keys of the sources that could not be
    /// read. When our own database fails the whole read ends in an error, which names no source
    /// ([`source_data_failed`]). A source not read within [`SOURCE_WAIT`] counts as unreadable, whatever
    /// it waited for.
    pub(crate) async fn fetch(
        &self,
        state: &AppState,
        workspace: &str,
        keys: &[String],
    ) -> Result<(Vec<Snapshot>, Vec<String>), AppError> {
        let results = futures_util::future::try_join_all(keys.iter().map(|key| async move {
            let Some(source) = accounts::provider(key) else {
                return Ok(None);
            };
            let read = tokio::time::timeout(SOURCE_WAIT, self.read(state, workspace, source));
            match read.await {
                Ok(Err(error)) if source_data_failed(&error) => {
                    tracing::error!(source = %key, kind = error_kind(&error), "An access review source could not be read from the database");
                    Ok(None)
                }
                Ok(read) => read,
                Err(_) => {
                    tracing::warn!(source = %key, "An access review source was not read in time");
                    Ok(None)
                }
            }
        }))
        .await
        .map_err(|error| {
            tracing::error!(kind = error_kind(&error), "The database failed while access review sources were read");
            errors::database_unavailable(error)
        })?;
        let mut snapshots = Vec::new();
        let mut failed = Vec::new();
        for (key, result) in keys.iter().zip(results) {
            if let Some(snapshot) = result {
                snapshots.push(snapshot)
            } else {
                failed.push(key.clone())
            }
        }
        Ok((snapshots, failed))
    }
}

impl Snapshot {
    pub(crate) async fn check(
        &self,
        db: &mut PgConnection,
        workspace: &str,
        failed: &mut Vec<String>,
    ) -> Result<(), AppError> {
        connector_inventory::lock_provider(db, workspace, self.provider)
            .await
            .map_err(errors::database_unavailable)?;
        if !self
            .reader
            .current(db, workspace, self.fetched_at)
            .await
            .map_err(errors::database_unavailable)?
        {
            failed.push(self.provider.as_str().into());
        }
        Ok(())
    }

    /// The workspace members each account belongs to, by what the review calls the account.
    pub(crate) async fn linked(
        &self,
        db: &mut PgConnection,
        workspace: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, AppError> {
        use open_compliance_github::github_tests::linked_people;
        let mut links = BTreeMap::<String, Vec<String>>::new();
        if self.provider == Provider::Github {
            let settings =
                crate::test_settings::resolve(&mut *db, workspace, &linked_people::PARAMETERS)
                    .await
                    .map_err(errors::database_unavailable)?;
            for link in settings
                .names(linked_people::ACCOUNT_LINKS.key)
                .unwrap_or_default()
            {
                if let Some((login, email)) = link.trim().split_once(':') {
                    links
                        .entry(login.to_ascii_lowercase())
                        .or_default()
                        .push(email.to_ascii_lowercase());
                }
            }
        }
        linked_members(db, workspace, &self.rows, &links)
            .await
            .map_err(errors::database_unavailable)
    }

    pub(super) async fn freeze(
        self,
        db: &mut PgConnection,
        workspace: &str,
        id: i64,
        reviewers: &BTreeMap<String, String>,
    ) -> Result<(), AppError> {
        let matched = self.linked(&mut *db, workspace).await?;
        sqlx::query(
            "INSERT INTO access_review_accounts
              (workspace_id, review_id, provider, fetched_at, account, display_name, email,
               groups, mfa, last_activity, member_id, linked_members, reviewer_member_id)
             SELECT $1, $2, $3, $4, r.account, r.display_name, r.email,
                    r.roles, r.mfa, r.last_activity, matched.ids[1], matched.ids, $7
             FROM jsonb_to_recordset($5) AS r(account text, display_name text,
                  email text, roles text[], mfa boolean, last_activity timestamptz)
             CROSS JOIN LATERAL (
               SELECT ARRAY(SELECT jsonb_array_elements_text($6::jsonb -> r.account)) AS ids
             ) matched
             ORDER BY r.account",
        )
        .bind(workspace)
        .bind(id)
        .bind(self.provider.as_str())
        .bind(self.fetched_at)
        .bind(sqlx::types::Json(self.rows))
        .bind(sqlx::types::Json(matched))
        .bind(reviewers.get(self.provider.as_str()))
        .execute(db)
        .await
        .map_err(errors::database_input)?;
        Ok(())
    }
}

/// The workspace members each account belongs to, by what the review calls the account. `links` are
/// the member emails an administrator linked to a provider's user name, in lower case.
///
/// Every match is kept: picking just one could allow another matching member to decide their own
/// access when the directory has ambiguous links.
pub async fn linked_members(
    db: &mut PgConnection,
    workspace: &str,
    identities: &[ReviewIdentity],
    links: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, Vec<String>>, sqlx::Error> {
    let matched: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT r.account, matched.ids
         FROM jsonb_to_recordset($2) AS r(account text, user_name text, subject text, email text)
         -- Members are known by the provider's own user name, not by a longer name for the account.
         CROSS JOIN LATERAL (SELECT COALESCE(r.user_name, r.account) AS name) provider_user
         CROSS JOIN LATERAL (
           SELECT ARRAY(
             SELECT DISTINCT m.member_id FROM workspace_members m
             LEFT JOIN workspace_member_profiles p USING(workspace_id, member_id)
             LEFT JOIN oidc_identities i USING(workspace_id, member_id)
             WHERE m.workspace_id = $1 AND (
                lower(m.member_id) = lower(provider_user.name)
                OR i.subject IN (r.subject, provider_user.name)
                OR lower(i.subject) = lower(r.email)
                OR lower(p.contact_email) IN (lower(r.email), lower(provider_user.name))
                OR ($3::jsonb -> lower(provider_user.name)) ? lower(p.contact_email)
                OR ($3::jsonb -> lower(provider_user.name)) ? lower(i.subject)
             ) ORDER BY m.member_id
           ) AS ids
         ) matched",
    )
    .bind(workspace)
    .bind(sqlx::types::Json(identities))
    .bind(sqlx::types::Json(links))
    .fetch_all(db)
    .await?;
    Ok(matched.into_iter().collect())
}
