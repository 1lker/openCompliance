//! Which repositories of the GitHub App installation a workspace collects, by GitHub's
//! immutable repository ID, and which it does not.
//!
//! Every repository the installation reaches gets a decision: selected and mapped to a program
//! scope entry, or out of scope with a reason. A repository without one, and a selected one
//! that is no longer reachable, was renamed, archived or transferred, is listed as not
//! covered. Each selected repository keeps its own checkpoint, windows, scheduled runs and
//! health, so a rename never splits its history and one repository's failure never stops
//! another.

pub mod routes;

use std::num::NonZeroU64;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use crate::{
    asset_inventory,
    connector_contract::health::HealthState,
    connector_inventory::Health,
    github_inventory::run_health,
    github_routes::source_status,
    github_transport::{InstalledRepository, SourceError},
    people::{PersonRef, person_sql},
};

/// A selected repository as collection reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedRepository {
    pub(crate) id: NonZeroU64,
    pub full_name: String,
}

#[cfg(any(test, feature = "test-support"))]
impl SelectedRepository {
    pub fn fixture(id: NonZeroU64, full_name: &str) -> Self {
        Self {
            id,
            full_name: full_name.to_owned(),
        }
    }
}

fn parse_id(value: &str) -> Result<NonZeroU64, sqlx::Error> {
    value
        .parse()
        .map_err(|_| sqlx::Error::Protocol("invalid GitHub repository ID".into()))
}

/// The selected repositories of the installation, in the order they were decided.
pub async fn selected(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
) -> Result<Vec<SelectedRepository>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT repository_id::text, full_name FROM github_repositories
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND decision = 'selected'
         ORDER BY decided_at, repository_id",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .fetch_all(database)
    .await?;
    rows.into_iter()
        .map(|(id, full_name)| {
            Ok(SelectedRepository {
                id: parse_id(&id)?,
                full_name,
            })
        })
        .collect()
}

/// Whether no repository of the installation has a decision yet. Only until one does, the
/// deployment's bootstrap repository stands in for the selection.
pub(crate) async fn nothing_decided(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM github_repositories decided
                            WHERE decided.workspace_id = $1 AND decided.installation_id = $2::text::numeric
                              AND decided.decision IS NOT NULL)",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .fetch_one(database)
    .await
}

/// Whether the repository is still selected. Its row is held `FOR SHARE` until the caller's
/// transaction ends, so a decision committed meanwhile waits for the work it would refuse.
pub(crate) async fn still_selected(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    repository_id: NonZeroU64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(decision = 'selected', false) FROM github_repositories
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric
           AND repository_id = $3::text::numeric
         FOR SHARE",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(repository_id.to_string())
    .fetch_optional(database)
    .await?
    .unwrap_or(false))
}

/// Selects the repository a deployment collected before repositories were selected by ID,
/// when nothing in the installation has been decided yet. No member decides it: it is
/// recorded as selected at upgrade. When a member's listing or verification selects it, a
/// selection event under that member records when it entered scope; a scheduled job has no
/// member, and the collection run it starts at once records that time. Returns whether it was
/// selected now. One whose number the workspace decided on another GitHub is not, as in [`decide`].
pub async fn select_at_upgrade(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    repository_id: NonZeroU64,
    full_name: &str,
    member: Option<&str>,
) -> Result<bool, sqlx::Error> {
    // Serialize upgrades without blocking a concurrent schedule save's workspace foreign key.
    crate::access::lock_workspace(database, workspace).await?;
    if number_used_elsewhere(database, workspace, installation, repository_id).await? {
        return Ok(false);
    }
    let selected = sqlx::query_scalar::<_, bool>(
        "INSERT INTO github_repositories
             (workspace_id, installation_id, repository_id, full_name, accessible,
              decision, decided_name, decided_at)
         SELECT $1, $2::text::numeric, $3::text::numeric, $4, true,
                'selected', $4, statement_timestamp()
         WHERE NOT EXISTS (SELECT 1 FROM github_repositories decided
                           WHERE decided.workspace_id = $1 AND decided.installation_id = $2::text::numeric
                             AND decided.decision IS NOT NULL)
         ON CONFLICT (workspace_id, installation_id, repository_id) DO UPDATE
         SET decision = 'selected', decided_name = github_repositories.full_name,
             decided_at = statement_timestamp()
         WHERE github_repositories.decision IS NULL
         RETURNING true",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(repository_id.to_string())
    .bind(full_name)
    .fetch_optional(&mut *database)
    .await?
    .is_some();
    if selected {
        remember_name(database, workspace, installation, repository_id, full_name).await?;
        // A scheduled job already holds its schedule row and must not take the locks in reverse.
        if let Some(member) = member {
            crate::github_schedule_store::schedule_selected(database, workspace, installation)
                .await?;
            sqlx::query(
                "INSERT INTO access_events (workspace_id, member_id, kind, github_repository_id)
                 VALUES ($1, $2, 'github_repository_selected', $3::text::numeric)",
            )
            .bind(workspace)
            .bind(member)
            .bind(repository_id.to_string())
            .execute(&mut *database)
            .await?;
        }
    }
    Ok(selected)
}

/// Selects at upgrade the repository the workspace's schedule was configured for, while
/// nothing in the installation is decided, without asking GitHub. Its name is the deployment's
/// bootstrap repository, else the name its last verification recorded.
pub(crate) async fn upgrade_from_schedule(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    bootstrap_name: Option<&str>,
) -> Result<(), sqlx::Error> {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT schedule.repository_id::text,
                (SELECT observation.repository FROM github_scope_observations observation
                 WHERE (observation.workspace_id, observation.installation_id, observation.repository_id) =
                       (schedule.workspace_id, schedule.installation_id, schedule.repository_id)
                 ORDER BY observation.observation_order DESC LIMIT 1)
         FROM github_check_schedules schedule
         WHERE schedule.workspace_id = $1 AND schedule.installation_id = $2::text::numeric
           AND schedule.repository_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM github_repositories decided
                           WHERE decided.workspace_id = $1 AND decided.installation_id = $2::text::numeric
                             AND decided.decision IS NOT NULL)",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .fetch_optional(&mut *database)
    .await?;
    let Some((repository_id, observed)) = row else {
        return Ok(());
    };
    let Some(name) = bootstrap_name.map(str::to_owned).or(observed) else {
        return Ok(());
    };
    select_at_upgrade(
        database,
        workspace,
        installation,
        parse_id(&repository_id)?,
        &name,
        None,
    )
    .await?;
    Ok(())
}

async fn remember_name(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    repository_id: NonZeroU64,
    full_name: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO github_repository_names (workspace_id, installation_id, repository_id, full_name)
         SELECT $1, $2::text::numeric, $3::text::numeric, $4
         WHERE NOT EXISTS (SELECT 1 FROM github_repository_names known
                           WHERE (known.workspace_id, known.installation_id, known.repository_id) =
                                 ($1, $2::text::numeric, $3::text::numeric)
                             AND lower(known.full_name) = lower($4))
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(repository_id.to_string())
    .bind(full_name)
    .execute(database)
    .await?;
    Ok(())
}

/// Records what a verification listed: each repository under its current name, the names it
/// had before kept, and every repository it no longer lists marked as not accessible.
pub(crate) async fn record_listing(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    listed: &[InstalledRepository],
) -> Result<(), sqlx::Error> {
    for repository in listed {
        sqlx::query(
            "INSERT INTO github_repositories
                 (workspace_id, installation_id, repository_id, full_name, accessible, archived, observed_at)
             VALUES ($1, $2::text::numeric, $3::text::numeric, $4, true, $5, statement_timestamp())
             ON CONFLICT (workspace_id, installation_id, repository_id) DO UPDATE
             SET full_name = EXCLUDED.full_name, accessible = true, archived = EXCLUDED.archived,
                 observed_at = EXCLUDED.observed_at",
        )
        .bind(workspace)
        .bind(installation.to_string())
        .bind(repository.id.to_string())
        .bind(&repository.full_name)
        .bind(repository.archived)
        .execute(&mut *database)
        .await?;
        remember_name(
            database,
            workspace,
            installation,
            repository.id,
            &repository.full_name,
        )
        .await?;
    }
    let listed_ids: Vec<String> = listed.iter().map(|item| item.id.to_string()).collect();
    sqlx::query(
        "UPDATE github_repositories SET accessible = false, observed_at = statement_timestamp()
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric
           AND repository_id::text <> ALL($3::text[])",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(&listed_ids)
    .execute(&mut *database)
    .await?;
    reconcile_assets(database, workspace, installation, Some(listed)).await
}

/// Ends the results of the GitHub account the connection read before it was moved to another one: its
/// organization, and its repositories the installation does not list. An installation lists the
/// repositories of one account, so their owner tells the two apart. A repository of the same account
/// that is not listed stays, because lost access looks the same. On another GitHub every account is
/// another one, also under the same name, and leaves even when this one lists nothing, or before
/// anybody asked it. A number decided here as a repository is this GitHub's: a former organization with
/// that number leaves as of its last read, so that what is read of the repository later counts.
pub(crate) async fn note_former_account(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    listed: &[InstalledRepository],
) -> Result<(), sqlx::Error> {
    let owners: Vec<String> = listed
        .iter()
        .filter_map(|repository| repository.full_name.split_once('/'))
        .map(|(owner, _)| owner.to_lowercase())
        .collect();
    let ids: Vec<String> = listed.iter().map(|item| item.id.to_string()).collect();
    let host: String = sqlx::query_scalar(
        "SELECT COALESCE((SELECT host FROM github_installation_servers
                          WHERE workspace_id = $1 AND installation_id = $2::text::numeric),
                         'github.com')",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .fetch_one(&mut *database)
    .await?;
    let former: Vec<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT former.repository_id::text, NULL::timestamptz FROM github_repositories former
         LEFT JOIN github_installation_servers server USING (workspace_id, installation_id)
         LEFT JOIN github_repositories known
           ON (known.workspace_id, known.installation_id, known.repository_id)
              = ($1, $2::text::numeric, former.repository_id)
         WHERE former.workspace_id = $1 AND former.installation_id <> $2::text::numeric
           AND CASE WHEN COALESCE(server.host, 'github.com') <> $5 THEN known.decision IS NULL
               ELSE cardinality($4) > 0 AND known.repository_id IS NULL
                    AND former.repository_id::text <> ALL($3)
                    AND lower(split_part(former.full_name, '/', 1)) <> ALL($4) END
         UNION
         SELECT record.target_id,
                CASE WHEN EXISTS (
                    SELECT 1 FROM github_repositories known
                    WHERE known.workspace_id = $1 AND known.installation_id = $2::text::numeric
                      AND known.repository_id::text = record.target_id
                      AND known.decision IS NOT NULL) THEN max(head.checked_at) END
         FROM live_connector_heads head
         JOIN connector_check_records record USING (workspace_id, check_id)
         JOIN github_organization_reads read USING (workspace_id, check_id)
         LEFT JOIN github_installation_servers server
           ON (server.workspace_id, server.installation_id)
              = (read.workspace_id, read.installation_id)
         WHERE head.workspace_id = $1 AND head.provider = 'github'
           AND read.installation_id <> $2::text::numeric
           AND (COALESCE(server.host, 'github.com') <> $5
                OR (cardinality($4) > 0 AND lower(record.target_name) <> ALL($4)))
           AND NOT EXISTS (
               SELECT 1 FROM live_connector_heads present
               JOIN github_organization_reads by USING (workspace_id, check_id)
               WHERE (present.workspace_id, present.provider, present.target_id)
                     = (head.workspace_id, head.provider, head.target_id)
                 AND by.installation_id = $2::text::numeric)
         GROUP BY record.target_id",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(&ids)
    .bind(&owners)
    .bind(&host)
    .fetch_all(&mut *database)
    .await?;
    let mut gone = Vec::new();
    let mut renumbered = Vec::new();
    let mut last_read = Vec::new();
    for (target, read_at) in former {
        match read_at {
            Some(read_at) => {
                renumbered.push(target);
                last_read.push(read_at);
            }
            None => gone.push(target),
        }
    }
    crate::checks::note_targets_gone(
        database,
        workspace,
        crate::connector_contract::Provider::Github,
        &gone,
    )
    .await?;
    if renumbered.is_empty() {
        return Ok(());
    }
    // Gone and back in the same moment. A repository out of scope has left already.
    sqlx::query(
        "INSERT INTO connector_repositories_left AS known
             (workspace_id, provider, repository_id, left_at, returned_at)
         SELECT $1, 'github', former.id, former.read_at, former.read_at
         FROM unnest($2::text[], $3::timestamptz[]) AS former(id, read_at)
         ON CONFLICT (workspace_id, provider, repository_id) DO UPDATE
             SET left_at = EXCLUDED.left_at, left_by_member_id = NULL,
                 returned_at = EXCLUDED.returned_at, dropped_at = NULL
             WHERE known.returned_at < EXCLUDED.returned_at",
    )
    .bind(workspace)
    .bind(&renumbered)
    .bind(&last_read)
    .execute(&mut *database)
    .await?;
    // An open task on one of its failures can be closed without proof, which no run can give.
    sqlx::query(
        "INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
         SELECT $1, record.check_id, 'github', statement_timestamp()
         FROM connector_check_records record
         JOIN github_organization_reads read USING (workspace_id, check_id)
         WHERE record.workspace_id = $1 AND record.target_id = ANY($2)
           AND read.installation_id <> $3::text::numeric
           AND EXISTS (SELECT 1 FROM remediation_tasks task
                       WHERE (task.workspace_id, task.failure_check_id) = ($1, record.check_id))
         ON CONFLICT (workspace_id, check_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&renumbered)
    .bind(installation.to_string())
    .execute(database)
    .await
    .map(|_| ())
}

/// Records that a run begun at `started_at` read these repositories and organizations: one of a former
/// account is back. Nothing read it while it was gone, so whatever was read since it left counts.
pub(crate) async fn note_read(
    database: &mut PgConnection,
    workspace: &str,
    targets: &[String],
    started_at: chrono::DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT connector_targets_back($1, 'github', ARRAY[known.repository_id], known.left_at)
         FROM connector_repositories_left known
         WHERE known.workspace_id = $1 AND known.provider = 'github'
           AND known.repository_id = ANY($2) AND known.returned_at IS NULL
           AND known.left_at <= $3",
    )
    .bind(workspace)
    .bind(targets)
    .bind(started_at)
    .execute(database)
    .await
    .map(|_| ())
}

/// Reconciles the installation's repositories in the asset inventory, and what a former account left
/// behind: every repository a
/// listing returned, or, when the listing failed (`None`), only the note that it did.
pub(crate) async fn reconcile_assets(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    listed: Option<&[InstalledRepository]>,
) -> Result<(), sqlx::Error> {
    if let Some(listed) = listed {
        note_former_account(database, workspace, installation, listed).await?;
    }
    let observed: Option<Vec<asset_inventory::Observed>> = listed.map(|listed| {
        listed
            .iter()
            .map(|repository| {
                let mut details = serde_json::Map::new();
                details.insert("archived".into(), serde_json::json!(repository.archived));
                if let Some(visibility) = &repository.visibility {
                    details.insert("visibility".into(), serde_json::json!(visibility));
                }
                asset_inventory::Observed {
                    provider_id: repository.id.to_string(),
                    name: repository.full_name.clone(),
                    details,
                }
            })
            .collect()
    });
    let source = installation.to_string();
    asset_inventory::reconcile(
        database,
        workspace,
        asset_inventory::Source {
            provider: crate::connector_contract::Provider::Github,
            source: &source,
            kind: asset_inventory::Kind::Repository,
        },
        Utc::now(),
        observed.as_deref(),
    )
    .await?;
    Ok(())
}

/// An operator's decision for one repository.
#[derive(Clone, Debug)]
pub(crate) enum Decision {
    /// Collect it, as part of an active program scope entry.
    Selected { scope_entry_id: i64 },
    /// Do not collect it, for this reason.
    OutOfScope { reason: String },
}

/// Why a decision was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The installation never listed this repository for the workspace.
    UnknownRepository,
    /// The last verification did not list it, so it cannot be selected.
    NotAccessible,
    /// Its number already names a repository of another GitHub in this workspace.
    OnAnotherServer,
    /// The scope entry is not an active entry of the workspace.
    UnknownScopeEntry,
    Invalid,
}

/// Whether the workspace decided on a repository with this number on another GitHub. Results and audit
/// samples know a repository by its number, so the two would be read as one.
async fn number_used_elsewhere(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    repository_id: NonZeroU64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM github_repositories other
             LEFT JOIN github_installation_servers server
               ON (server.workspace_id, server.installation_id)
                  = (other.workspace_id, other.installation_id)
             WHERE other.workspace_id = $1 AND other.repository_id = $3::text::numeric
               AND other.installation_id <> $2::text::numeric AND other.decision IS NOT NULL
               AND COALESCE(server.host, 'github.com') <> COALESCE(
                   (SELECT host FROM github_installation_servers
                    WHERE workspace_id = $1 AND installation_id = $2::text::numeric),
                   'github.com'))",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(repository_id.to_string())
    .fetch_one(database)
    .await
}

/// Records one decision. The repository must be one the installation listed for this
/// workspace; a selection needs it reachable at the last verification.
pub(crate) async fn decide(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    member: &str,
    repository_id: NonZeroU64,
    decision: &Decision,
) -> Result<Result<(), Refusal>, sqlx::Error> {
    let accessible = sqlx::query_scalar::<_, bool>(
        "SELECT accessible FROM github_repositories
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric
           AND repository_id = $3::text::numeric
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .bind(repository_id.to_string())
    .fetch_optional(&mut *database)
    .await?;
    let Some(accessible) = accessible else {
        return Ok(Err(Refusal::UnknownRepository));
    };
    match decision {
        Decision::Selected { scope_entry_id } => {
            if !accessible {
                return Ok(Err(Refusal::NotAccessible));
            }
            if number_used_elsewhere(database, workspace, installation, repository_id).await? {
                return Ok(Err(Refusal::OnAnotherServer));
            }
            let entry = *scope_entry_id;
            let active = sqlx::query_scalar::<_, bool>(
                "SELECT program_scope_entry_active($1, $2)
                 FROM program_scope_entries WHERE workspace_id = $1 AND id = $2 FOR SHARE",
            )
            .bind(workspace)
            .bind(entry)
            .fetch_optional(&mut *database)
            .await?;
            if active != Some(true) {
                return Ok(Err(Refusal::UnknownScopeEntry));
            }
            sqlx::query(
                "UPDATE github_repositories
                 SET decision = 'selected', scope_entry_id = $4, reason = NULL,
                     decided_name = full_name, decided_by_member_id = $5,
                     decided_at = statement_timestamp()
                 WHERE workspace_id = $1 AND installation_id = $2::text::numeric
                   AND repository_id = $3::text::numeric",
            )
            .bind(workspace)
            .bind(installation.to_string())
            .bind(repository_id.to_string())
            .bind(entry)
            .bind(member)
            .execute(database)
            .await?;
        }
        Decision::OutOfScope { reason } => {
            let reason = reason.trim();
            if reason.is_empty() || reason.chars().count() > MAX_REASON_CHARS {
                return Ok(Err(Refusal::Invalid));
            }
            sqlx::query(
                "UPDATE github_repositories
                 SET decision = 'out_of_scope', scope_entry_id = NULL, reason = $4,
                     decided_name = full_name, decided_by_member_id = $5,
                     decided_at = statement_timestamp()
                 WHERE workspace_id = $1 AND installation_id = $2::text::numeric
                   AND repository_id = $3::text::numeric",
            )
            .bind(workspace)
            .bind(installation.to_string())
            .bind(repository_id.to_string())
            .bind(reason)
            .bind(member)
            .execute(database)
            .await?;
        }
    }
    Ok(Ok(()))
}

/// The longest out-of-scope reason, the bound of the stored column.
pub(crate) const MAX_REASON_CHARS: usize = 1000;

/// What changed for a repository that is not covered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GitHubRepositoryChange)]
pub(crate) enum Change {
    /// The installation reaches it and nobody decided whether it is in scope.
    Undecided,
    /// Selected at upgrade; it collects, and still needs a program scope entry.
    NoScopeEntry,
    /// Selected under a program scope entry that is no longer in scope.
    ScopeEntryRetired,
    /// Selected, and the last verification no longer listed it.
    NoLongerAccessible,
    /// Selected under another name in the same account.
    Renamed,
    /// Selected under another account.
    Transferred,
    /// Selected and archived on GitHub.
    Archived,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GitHubRepositoryDecisionState)]
pub(crate) enum DecisionState {
    Selected,
    OutOfScope,
}

/// Source coverage of one selected repository, separate from its health and check results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GitHubRepositoryCoverage)]
pub(crate) enum Coverage {
    /// Its latest scheduled run was complete and it is not listed as not covered.
    Complete,
    /// Its latest scheduled run was incomplete.
    Incomplete,
    /// Nothing was collected for it yet.
    NotCollected,
    /// It is listed as not covered. Its collection, checkpoint and windows carry on.
    NotCovered,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRepositoryScopeEntry)]
pub(crate) struct ScopeEntry {
    id: String,
    name: String,
}

/// The latest collection attempt of a repository, scheduled or manual.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRepositoryWindow)]
pub(crate) struct LastWindow {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    recorded_at: DateTime<Utc>,
    complete: bool,
    #[schema(required = true)]
    reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRepository)]
pub(crate) struct RepositoryState {
    /// GitHub's immutable repository ID, as a decimal string.
    repository_id: String,
    /// The current `owner/name`.
    full_name: String,
    /// Earlier names of the same repository, oldest first.
    previous_names: Vec<String>,
    accessible: bool,
    archived: bool,
    #[schema(required = true)]
    decision: Option<DecisionState>,
    #[schema(required = true)]
    scope_entry: Option<ScopeEntry>,
    #[schema(required = true)]
    reason: Option<String>,
    /// Null for a decision recorded at upgrade.
    #[schema(required = true)]
    decided_by: Option<PersonRef>,
    #[schema(required = true)]
    decided_at: Option<DateTime<Utc>>,
    /// Selected when the deployment was upgraded from one configured repository.
    decided_at_upgrade: bool,
    /// Coverage of a selected repository; null for the others.
    #[schema(required = true)]
    coverage: Option<Coverage>,
    /// Exclusive end of the last complete collection window.
    #[schema(required = true)]
    checkpoint: Option<DateTime<Utc>>,
    #[schema(required = true)]
    last_window: Option<LastWindow>,
    /// Health of a selected repository; null for the others.
    #[schema(required = true)]
    health: Option<Health>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRepositoryNotCovered)]
pub(crate) struct NotCovered {
    repository_id: String,
    full_name: String,
    change: Change,
    /// The name it was decided under, for a rename or transfer.
    #[schema(required = true)]
    previous_name: Option<String>,
}

/// "N of M selected repositories complete", with how many repositories need a decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRepositoryRollUp)]
pub(crate) struct RollUp {
    pub(crate) complete: u32,
    pub(crate) selected: u32,
    pub(crate) not_covered: u32,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRepositoryReport)]
pub struct Report {
    pub(crate) roll_up: RollUp,
    /// Selected repositories first, then the others; by name within each.
    pub(crate) repositories: Vec<RepositoryState>,
    pub(crate) not_covered: Vec<NotCovered>,
    /// When the installation's repositories were last listed.
    #[schema(required = true)]
    pub(crate) last_verified_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct Row {
    repository_id: String,
    full_name: String,
    accessible: bool,
    archived: bool,
    observed_at: Option<DateTime<Utc>>,
    decision: Option<String>,
    scope_entry_id: Option<String>,
    scope_entry_name: Option<String>,
    scope_entry_active: bool,
    reason: Option<String>,
    decided_name: Option<String>,
    #[sqlx(json(nullable))]
    decided_by: Option<PersonRef>,
    decided_at: Option<DateTime<Utc>>,
    previous_names: Vec<String>,
    checkpoint: Option<DateTime<Utc>>,
    last_window: Option<Json<RecordedAttempt>>,
    last_run: Option<Json<RecordedAttempt>>,
}

/// A recorded window or scheduled run, as the report query returns it.
#[derive(Deserialize)]
struct RecordedAttempt {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    recorded_at: DateTime<Utc>,
    complete: bool,
    /// A window's stored source error, or a run's reason code.
    failure: Option<String>,
    window: bool,
}

impl RecordedAttempt {
    fn reason(&self) -> Option<String> {
        let failure = self.failure.clone()?;
        if !self.window {
            return (!self.complete).then_some(failure);
        }
        let error = serde_json::from_value(serde_json::Value::String(failure))
            .unwrap_or(SourceError::Unavailable);
        Some(source_status(error).1.to_owned())
    }
}

const REPORT: &str = concat!(
    "SELECT repo.repository_id::text AS repository_id, repo.full_name, repo.accessible, repo.archived,
            repo.observed_at, repo.decision, repo.scope_entry_id::text AS scope_entry_id,
            scope.name AS scope_entry_name,
            COALESCE(program_scope_entry_active(repo.workspace_id, repo.scope_entry_id), false) AS scope_entry_active,
            repo.reason, repo.decided_name, ",
    person_sql!("repo.workspace_id", "repo.decided_by_member_id"),
    " AS decided_by, repo.decided_at,
            COALESCE((SELECT array_agg(known.full_name ORDER BY known.first_seen_at, known.full_name)
                      FROM github_repository_names known
                      WHERE (known.workspace_id, known.installation_id, known.repository_id) =
                            (repo.workspace_id, repo.installation_id, repo.repository_id)
                        AND lower(known.full_name) <> lower(repo.full_name)), ARRAY[]::text[]) AS previous_names,
            checkpoint.checkpoint,
            (SELECT jsonb_build_object('from', run.window_from, 'until', run.window_until,
                                       'recorded_at', run.recorded_at, 'complete', run.failure IS NULL,
                                       'failure', run.failure #>> '{}', 'window', true)
             FROM github_collection_runs run
             WHERE (run.workspace_id, run.installation_id, run.repository_id) =
                   (repo.workspace_id, repo.installation_id, repo.repository_id)
             ORDER BY run.id DESC LIMIT 1) AS last_window,
            (SELECT jsonb_build_object('from', run.window_from, 'until', run.due_at,
                                       'recorded_at', run.recorded_at, 'complete', run.complete,
                                       'failure', run.reason, 'window', false)
             FROM github_scheduled_check_runs run
             WHERE (run.workspace_id, run.installation_id, run.repository_id) =
                   (repo.workspace_id, repo.installation_id, repo.repository_id)
             ORDER BY run.recorded_at DESC, run.id DESC LIMIT 1) AS last_run
     FROM github_repositories repo
     LEFT JOIN program_scope_current_entries scope
       ON scope.workspace_id = repo.workspace_id AND scope.id = repo.scope_entry_id
     LEFT JOIN github_collection_checkpoints checkpoint
       ON (checkpoint.workspace_id, checkpoint.installation_id, checkpoint.repository_id) =
          (repo.workspace_id, repo.installation_id, repo.repository_id)
     WHERE repo.workspace_id = $1 AND repo.installation_id = $2::text::numeric
     ORDER BY repo.decision = 'selected' DESC NULLS LAST, lower(repo.full_name), repo.repository_id"
);

impl Report {
    /// Number of installation repositories included in this coverage snapshot.
    pub fn repository_count(&self) -> usize {
        self.repositories.len()
    }

    /// The report as an audit handoff carries it: who decided is named without whether they
    /// still belong to the workspace, which only operators see.
    pub fn for_handoff(mut self) -> Self {
        for repository in &mut self.repositories {
            if let Some(person) = repository.decided_by.as_mut() {
                person.active = None;
            }
        }
        self
    }
}

/// Every repository of the installation the workspace knows, its decision, coverage and
/// health, what is not covered, and the roll-up.
pub async fn report(
    database: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
) -> Result<Report, sqlx::Error> {
    let rows: Vec<Row> = sqlx::query_as(REPORT)
        .bind(workspace)
        .bind(installation.to_string())
        .fetch_all(database)
        .await?;
    let mut report = Report {
        roll_up: RollUp::default(),
        repositories: Vec::with_capacity(rows.len()),
        not_covered: Vec::new(),
        last_verified_at: None,
    };
    for mut row in rows {
        report.last_verified_at = report.last_verified_at.max(row.observed_at);
        let decision = match row.decision.as_deref() {
            Some("selected") => Some(DecisionState::Selected),
            Some("out_of_scope") => Some(DecisionState::OutOfScope),
            _ => None,
        };
        let selected = decision == Some(DecisionState::Selected);
        let change = change(&row, decision);
        // A selected repository on the Not covered list is not covered, whatever its runs
        // reached. Otherwise coverage is what the latest scheduled run reached: a manual
        // window over any range shows as the last window and leaves coverage alone. The
        // latest attempt of either kind decides health.
        let run = row.last_run.take().map(|item| item.0);
        let coverage = selected.then_some(match &run {
            _ if change.is_some() => Coverage::NotCovered,
            Some(run) if run.complete && row.accessible => Coverage::Complete,
            Some(_) => Coverage::Incomplete,
            None if !row.accessible => Coverage::Incomplete,
            None => Coverage::NotCollected,
        });
        let attempt = [row.last_window.take().map(|item| item.0), run]
            .into_iter()
            .flatten()
            .max_by_key(|attempt| attempt.recorded_at);
        let health = selected.then(|| repository_health(row.accessible, attempt.as_ref()));
        if selected {
            report.roll_up.selected += 1;
            if coverage == Some(Coverage::Complete) {
                report.roll_up.complete += 1;
            }
        }
        if let Some(change) = change {
            report.not_covered.push(NotCovered {
                repository_id: row.repository_id.clone(),
                full_name: row.full_name.clone(),
                change,
                previous_name: matches!(change, Change::Renamed | Change::Transferred)
                    .then(|| row.decided_name.clone())
                    .flatten(),
            });
        }
        let decided_at_upgrade = selected && row.decided_by.is_none();
        report.repositories.push(RepositoryState {
            repository_id: row.repository_id,
            full_name: row.full_name,
            previous_names: row.previous_names,
            accessible: row.accessible,
            archived: row.archived,
            decision,
            scope_entry: row
                .scope_entry_id
                .zip(row.scope_entry_name)
                .map(|(id, name)| ScopeEntry { id, name }),
            reason: row.reason,
            decided_by: row.decided_by,
            decided_at: row.decided_at,
            decided_at_upgrade,
            coverage,
            checkpoint: row.checkpoint.filter(|_| selected || attempt.is_some()),
            last_window: attempt.map(|attempt| LastWindow {
                reason: attempt.reason(),
                from: attempt.from,
                until: attempt.until,
                recorded_at: attempt.recorded_at,
                complete: attempt.complete,
            }),
            health,
        });
    }
    report.roll_up.not_covered = u32::try_from(report.not_covered.len()).unwrap_or(u32::MAX);
    Ok(report)
}

/// Why a repository is not covered, if it is not.
fn change(row: &Row, decision: Option<DecisionState>) -> Option<Change> {
    match decision {
        None if row.accessible => Some(Change::Undecided),
        None | Some(DecisionState::OutOfScope) => None,
        Some(DecisionState::Selected) => {
            let decided = row.decided_name.as_deref().unwrap_or(&row.full_name);
            let owner = |name: &str| name.split_once('/').map(|(owner, _)| owner.to_lowercase());
            if !row.accessible {
                Some(Change::NoLongerAccessible)
            } else if owner(decided) != owner(&row.full_name) {
                Some(Change::Transferred)
            } else if !decided.eq_ignore_ascii_case(&row.full_name) {
                Some(Change::Renamed)
            } else if row.archived {
                Some(Change::Archived)
            } else if row.scope_entry_id.is_none() {
                Some(Change::NoScopeEntry)
            } else if !row.scope_entry_active {
                Some(Change::ScopeEntryRetired)
            } else {
                None
            }
        }
    }
}

/// Health of one selected repository: revoked when the installation no longer reaches it,
/// otherwise as its latest attempt left it.
fn repository_health(accessible: bool, attempt: Option<&RecordedAttempt>) -> Health {
    if !accessible {
        return Health::from_recorded(HealthState::Revoked);
    }
    match attempt {
        None => Health::Unchecked,
        Some(attempt) => {
            Health::from_recorded(run_health(attempt.complete, attempt.reason().as_deref()).state)
        }
    }
}
