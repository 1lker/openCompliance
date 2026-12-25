//! Projects and folders of the organization an administrator left out of the tests, each with a
//! reason. Every check names them, so a workspace that reads part of its organization never looks
//! as if it read all of it.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, Scope,
    auth::{self, AuthError},
    collect::{self, Project, Projects},
    routes::{Connection, configured_for, read_connection},
    rules::Fact,
    schedule,
    source::Google,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    asset_inventory::stop_reading_account,
    checks,
    connector_contract::Provider,
    connector_inventory, errors,
    people::{PersonRef, person_sql},
    validation,
};

/// The most projects and folders a workspace leaves out of one organization at a time.
const EXCLUSIONS_MAX: usize = 100;
/// The longest reason (`google_cloud_exclusions.reason`).
const REASON_MAX: usize = 200;
/// The longest name kept (`google_cloud_exclusions.name`).
const NAME_MAX: usize = 200;
/// How many exclusions one check names; it counts the others, so a check keeps its size.
const NAMED_IN_CHECK: usize = 10;
/// How many projects of a folder one check names.
const PROJECTS_NAMED_IN_CHECK: usize = 5;
/// Label of the observation that names what was left out.
pub(crate) const LEFT_OUT: &str = "Left out of this connection";

/// The activity events of leaving something out and of reading it again.
const ADDED: &str = "google_cloud_exclusion_added";
const REMOVED: &str = "google_cloud_exclusion_removed";

/// A project or folder an administrator left out.
#[derive(Clone, Debug, PartialEq, Eq, FromRow)]
pub struct Exclusion {
    /// `projects/<project ID>` or `folders/<folder number>`.
    pub resource: String,
    pub name: String,
    pub reason: String,
    pub added_at: DateTime<Utc>,
}

/// An exclusion the walk found, and the projects that go unread for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeftOut {
    pub(crate) exclusion: Exclusion,
    pub(crate) projects: Vec<Project>,
    /// Google did not list everything inside, so there may be more projects.
    pub(crate) cut_short: bool,
}

/// What a run left out, as its record keeps it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordedLeftOut {
    resource: String,
    reason: String,
    projects: Vec<String>,
    cut_short: bool,
    /// The organization no longer lists the resource.
    #[serde(default)]
    missing: bool,
}

/// Collects what a walk leaves out. What is inside two exclusions, or is one inside another, counts
/// for each, so reading one again never forgets the other.
pub(crate) struct LeftOutProjects {
    found: Vec<Option<LeftOut>>,
    exclusions: Vec<Exclusion>,
}

impl LeftOutProjects {
    pub(crate) fn new(exclusions: &[Exclusion]) -> Self {
        Self {
            found: vec![None; exclusions.len()],
            exclusions: exclusions.to_vec(),
        }
    }

    /// The exclusion that names `resource`, which the walk has now found.
    pub(crate) fn find(&mut self, resource: &str) -> Option<usize> {
        let index = self
            .exclusions
            .iter()
            .position(|exclusion| exclusion.resource == resource)?;
        self.entry(index);
        Some(index)
    }

    fn entry(&mut self, index: usize) -> &mut LeftOut {
        self.found[index].get_or_insert_with(|| LeftOut {
            exclusion: self.exclusions[index].clone(),
            projects: Vec::new(),
            cut_short: false,
        })
    }

    pub(crate) fn add(&mut self, index: usize, project: Project) {
        self.entry(index).projects.push(project);
    }

    pub(crate) fn cut_short(&mut self, index: usize) {
        self.entry(index).cut_short = true;
    }

    /// Whether the walk found none of what is left out.
    pub(crate) fn is_empty(&self) -> bool {
        self.found.iter().all(Option::is_none)
    }

    /// What is left out that the walk did not find.
    pub(crate) fn missing(&self) -> Vec<Exclusion> {
        self.exclusions
            .iter()
            .zip(&self.found)
            .filter(|(_, found)| found.is_none())
            .map(|(exclusion, _)| exclusion.clone())
            .collect()
    }

    pub(crate) fn finish(self) -> Vec<LeftOut> {
        self.found
            .into_iter()
            .flatten()
            .map(|mut left_out| {
                left_out.projects.sort_by(|a, b| a.id.cmp(&b.id));
                left_out.projects.dedup_by(|a, b| a.id == b.id);
                left_out
            })
            .collect()
    }
}

/// The projects that go unread for any of `left_out`.
pub(crate) fn project_ids(left_out: &[LeftOut]) -> Vec<String> {
    let ids: BTreeSet<&str> = left_out
        .iter()
        .flat_map(|item| &item.projects)
        .map(|project| project.id.as_str())
        .collect();
    ids.into_iter().map(str::to_owned).collect()
}

/// `left_out`, and what is left out but `missing` from the organization, as the run's record keeps it.
pub(crate) fn recorded(
    left_out: &[LeftOut],
    missing: &[Exclusion],
) -> impl sqlx::Type<sqlx::Postgres> + for<'q> sqlx::Encode<'q, sqlx::Postgres> + Send + 'static {
    Stored(
        left_out
            .iter()
            .map(|item| RecordedLeftOut {
                resource: item.exclusion.resource.clone(),
                reason: item.exclusion.reason.clone(),
                projects: item
                    .projects
                    .iter()
                    .map(|project| project.id.clone())
                    .collect(),
                cut_short: item.cut_short,
                missing: false,
            })
            .chain(missing.iter().map(|exclusion| RecordedLeftOut {
                resource: exclusion.resource.clone(),
                reason: exclusion.reason.clone(),
                projects: Vec::new(),
                cut_short: false,
                missing: true,
            }))
            .collect::<Vec<_>>(),
    )
}

/// What every check of a run says about the rest of the organization.
pub(crate) fn facts(left_out: &[LeftOut]) -> Vec<Fact> {
    let fact = |key: String, detail: String| Fact {
        key,
        label: LEFT_OUT,
        detail,
        source: "Open Compliance settings",
    };
    let mut facts: Vec<Fact> = left_out
        .iter()
        .take(NAMED_IN_CHECK)
        .map(|item| {
            let Exclusion {
                resource,
                name,
                reason,
                added_at,
            } = &item.exclusion;
            let since = added_at.format("%Y-%m-%d");
            let detail = match resource.strip_prefix("projects/") {
                Some(id) => format!("Project {name} ({id}) is not read since {since}: {reason}"),
                None => format!(
                    "Folder {name} ({resource}) is not read since {since}: {reason}. {}",
                    inside(item)
                ),
            };
            fact(format!("left-out-{resource}"), detail)
        })
        .collect();
    let rest = &left_out[left_out.len().min(NAMED_IN_CHECK)..];
    if !rest.is_empty() {
        facts.push(fact(
            "left-out-others".to_owned(),
            format!(
                "{} more projects or folders are left out, with {} projects in all.",
                rest.len(),
                project_ids(rest).len()
            ),
        ));
    }
    facts
}

/// The projects inside a folder that was left out, in words.
fn inside(item: &LeftOut) -> String {
    let named: Vec<&str> = item
        .projects
        .iter()
        .take(PROJECTS_NAMED_IN_CHECK)
        .map(|project| project.id.as_str())
        .collect();
    let more = item.projects.len() - named.len();
    let mut text = match named.is_empty() {
        true => "No project was found inside".to_owned(),
        false => format!("Projects inside: {}", named.join(", ")),
    };
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text.push('.');
    if item.cut_short {
        text.push_str(" Google did not list all of them.");
    }
    text
}

/// The projects of the organization that `resource` is or holds.
fn inside_of(walk: &Projects, resource: &str) -> Vec<String> {
    walk.projects
        .iter()
        .filter(|project| {
            resource.strip_prefix("projects/") == Some(project.id.as_str())
                || project
                    .ancestors
                    .iter()
                    .flatten()
                    .any(|folder| folder == resource)
        })
        .map(|project| project.id.clone())
        .collect()
}

/// Records that no run reads `projects` any more: their results count no more, and their systems in
/// the asset inventory read as not seen instead of waiting for a listing.
pub(crate) async fn leave_out(
    connection: &mut PgConnection,
    workspace: &str,
    projects: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT google_cloud_projects_left_out($1, $2)")
        .bind(workspace)
        .bind(projects)
        .execute(&mut *connection)
        .await?;
    for project in projects {
        stop_reading_account(connection, workspace, Provider::GoogleCloud, project).await?;
    }
    Ok(())
}

/// What is left out now of the organization `config` reads; nothing where it reads a list of projects.
pub async fn standing(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<Vec<Exclusion>, sqlx::Error> {
    let Scope::Organization(organization) = &config.scope else {
        return Ok(Vec::new());
    };
    sqlx::query_as(
        "SELECT resource, name, reason, added_at FROM google_cloud_exclusions
         WHERE workspace_id = $1 AND organization_id = $2 AND removed_at IS NULL
         ORDER BY added_at, resource",
    )
    .bind(&config.workspace)
    .bind(organization)
    .fetch_all(connection)
    .await
}

/// A project or folder that is left out, as the connection shows it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudExclusion)]
pub(crate) struct ExclusionView {
    /// `projects/<project ID>` or `folders/<folder number>`.
    resource: String,
    name: String,
    reason: String,
    added_by: PersonRef,
    added_at: DateTime<Utc>,
    /// The projects left out for it: those the latest run found, or, before one did, those it held
    /// when it was left out. Where Google did not list all of them, those known before count too.
    projects: Vec<String>,
    /// False once a run listed the whole organization without it: it was deleted or moved away.
    found: bool,
}

/// What `workspace` leaves out of `organization`, each with what the latest run that could tell says
/// of it.
pub(crate) async fn views(
    connection: &mut PgConnection,
    workspace: &str,
    organization: &str,
) -> Result<Vec<ExclusionView>, sqlx::Error> {
    #[derive(FromRow)]
    struct Row {
        resource: String,
        name: String,
        reason: String,
        added_by: Stored<PersonRef>,
        added_at: DateTime<Utc>,
        projects: Vec<String>,
        /// What the runs say of it, the latest first, back to the last one that listed it whole.
        recorded: Stored<Vec<RecordedLeftOut>>,
    }
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT resource, name, reason, added_at, projects,
             (SELECT COALESCE(jsonb_agg(item ORDER BY run.id DESC), '[]')
              FROM google_cloud_runs run
              CROSS JOIN LATERAL jsonb_array_elements(run.left_out) item
              WHERE run.workspace_id = excluded.workspace_id
                AND run.started_at >= excluded.added_at
                AND item->>'resource' = excluded.resource
                -- Reads back to the last run that listed it whole, not the whole history.
                AND run.id >= COALESCE((
                    SELECT whole.id FROM google_cloud_runs whole
                    WHERE whole.workspace_id = excluded.workspace_id
                      AND whole.started_at >= excluded.added_at
                      AND whole.left_out @> jsonb_build_array(jsonb_build_object(
                          'resource', excluded.resource, 'cutShort', false))
                    ORDER BY whole.id DESC LIMIT 1), 0)) AS recorded, ",
        person_sql!("excluded.workspace_id", "excluded.added_by_member_id"),
        " AS added_by FROM google_cloud_exclusions excluded
         WHERE workspace_id = $1 AND organization_id = $2 AND removed_at IS NULL
         ORDER BY lower(name), resource"
    ))
    .bind(workspace)
    .bind(organization)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let Stored(recorded) = row.recorded;
            let found = recorded.first().is_none_or(|latest| !latest.missing);
            // Where Google did not list all of them, those known before may still be there.
            let mut projects: BTreeSet<String> = match recorded.iter().all(|item| item.cut_short) {
                true => row.projects.into_iter().collect(),
                false => BTreeSet::new(),
            };
            projects.extend(recorded.into_iter().flat_map(|item| item.projects));
            ExclusionView {
                resource: row.resource,
                name: row.name,
                reason: row.reason,
                added_by: row.added_by.0,
                added_at: row.added_at,
                projects: projects.into_iter().collect(),
                found,
            }
        })
        .collect())
}

/// One project or folder of the organization.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudResource)]
pub(crate) struct ResourceView {
    /// `projects/<project ID>` or `folders/<folder number>`.
    resource: String,
    name: String,
    /// The names of the folders above it, the outermost first.
    path: Vec<String>,
    /// Whether it, or a folder above it, is left out already.
    left_out: bool,
}

/// The projects and folders of the organization.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudResources)]
pub struct Resources {
    access: Member,
    resources: Vec<ResourceView>,
    /// False when Google did not list everything, so a project or folder may be missing.
    complete: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleCloudExclusionsRequest)]
pub struct AddRequest {
    /// `projects/<project ID>` or `folders/<folder number>`, each one the organization lists.
    resources: Vec<String>,
    /// Why, at most 200 characters. Every check names it.
    reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleCloudExclusionRequest)]
pub struct RemoveRequest {
    resource: String,
}

/// The connection's settings and organization ID, where it reads a whole organization. A list of projects already says
/// what is read, so nothing is left out of it.
fn organization(
    config: Option<Extension<Arc<Config>>>,
    member: &Member,
) -> Result<(Arc<Config>, String), AppError> {
    let config = configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    match &config.scope {
        Scope::Organization(id) => {
            let id = id.clone();
            Ok((config, id))
        }
        Scope::Projects(_) => Err(errors::not_found()),
    }
}

/// Every project and folder of the organization, whatever is left out.
async fn walk(config: &Config) -> Result<Projects, AppError> {
    let client =
        schedule::client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    let tokens = auth::tokens(&client, &config.credentials)
        .await
        .map_err(|error| match error {
            AuthError::Unreadable => errors::conflict(ErrorCode::CredentialUnreadable),
            AuthError::Refused => errors::conflict(ErrorCode::CredentialRefused),
            AuthError::Unavailable | AuthError::ResponseTooLarge => {
                AppError::bad_gateway(ErrorCode::SourceUnavailable)
            }
        })?;
    Ok(collect::projects(&Google::new(client, tokens), &config.scope).await)
}

/// The walk as a list: each folder and project with the names of the folders above it.
fn listed(walk: &Projects, exclusions: &[Exclusion]) -> Vec<ResourceView> {
    let left_out: BTreeSet<&str> = exclusions
        .iter()
        .map(|exclusion| exclusion.resource.as_str())
        .collect();
    let names: HashMap<&str, &str> = walk
        .folders
        .iter()
        .map(|folder| (folder.resource.as_str(), folder.name.as_str()))
        .collect();
    let view = |resource: String, name: &str, above: &[String]| ResourceView {
        path: above
            .iter()
            .rev()
            .filter_map(|folder| names.get(folder.as_str()).map(|name| (*name).to_owned()))
            .collect(),
        left_out: left_out.contains(resource.as_str())
            || above
                .iter()
                .any(|folder| left_out.contains(folder.as_str())),
        name: validation::single_line_text(name, NAME_MAX).unwrap_or_else(|| resource.clone()),
        resource,
    };
    let mut resources: Vec<ResourceView> = walk
        .folders
        .iter()
        .map(|folder| view(folder.resource.clone(), &folder.name, &folder.above))
        .chain(walk.projects.iter().map(|project| {
            view(
                format!("projects/{}", project.id),
                &project.name,
                project.ancestors.as_deref().unwrap_or_default(),
            )
        }))
        .collect();
    resources.sort_by_cached_key(|item| {
        (
            item.path.join("/").to_lowercase(),
            item.name.to_lowercase(),
            item.resource.clone(),
        )
    });
    resources
}

/// Records in Activity what `member` did with the exclusion `id`, whose name and reason the entry shows.
async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4::text)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Leaves `picked` out for `reason`, each named as `walk` of the organization of `config` found it.
pub async fn leave_out_found(
    connection: &mut PgConnection,
    member: &Member,
    config: &Config,
    walk: &Projects,
    picked: &BTreeSet<String>,
    reason: &str,
) -> Result<(), AppError> {
    let Scope::Organization(organization) = &config.scope else {
        return Err(errors::not_found());
    };
    let names: HashMap<String, String> = listed(walk, &[])
        .into_iter()
        .map(|item| (item.resource, item.name))
        .collect();
    if let Some(unlisted) = picked.iter().find(|id| !names.contains_key(*id)) {
        tracing::debug!(resource = %unlisted, "the organization does not list this resource");
        return Err(match walk.gaps.is_empty() {
            true => errors::not_found(),
            false => AppError::bad_gateway(ErrorCode::SourceUnavailable),
        });
    }
    for resource in picked {
        let projects = inside_of(walk, resource);
        let added: Option<i64> = sqlx::query_scalar(
            "INSERT INTO google_cloud_exclusions
                 (workspace_id, resource, name, reason, added_by_member_id, projects, organization_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (workspace_id, organization_id, resource) WHERE removed_at IS NULL DO NOTHING
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(resource)
        .bind(&names[resource])
        .bind(reason)
        .bind(&member.member_id)
        .bind(&projects)
        .bind(organization)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_input)?;
        // Their last results stop counting now, not at the next run.
        leave_out(connection, &member.workspace_id, &projects)
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(id) = added {
            record_event(connection, member, ADDED, id).await?;
        }
    }
    let standing = standing(connection, config)
        .await
        .map_err(errors::database_unavailable)?;
    if standing.len() > EXCLUSIONS_MAX {
        return Err(errors::invalid());
    }
    Ok(())
}

/// What is left out now, while the connector is connected.
async fn standing_while_connected(
    state: &AppState,
    config: &Config,
) -> Result<Vec<Exclusion>, AppError> {
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    connector_inventory::require_connected(
        &mut connection,
        &config.workspace,
        Provider::GoogleCloud,
    )
    .await?;
    standing(&mut connection, config)
        .await
        .map_err(errors::database_unavailable)
}

#[utoipa::path(
    post,
    path = "/api/connectors/google-cloud/resources/find",
    operation_id = "findGoogleCloudResources",
    responses(
        (status = 200, description = "The projects and folders of the organization; nothing is changed", body = Resources),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector does not read an organization for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected, or Google refused its credential (credential_refused, credential_unreadable)", body = ApiError),
        (status = 502, description = "Google did not answer", body = ApiError)
    )
)]
pub async fn find(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<Resources>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let (config, _) = organization(config, &member)?;
    let exclusions = standing_while_connected(&state, &config).await?;
    let walk = walk(&config).await?;
    let resources = listed(&walk, &exclusions);
    if resources.is_empty() && !walk.gaps.is_empty() {
        return Err(AppError::bad_gateway(ErrorCode::SourceUnavailable));
    }
    Ok(Json(Resources {
        access: member,
        resources,
        complete: walk.gaps.is_empty(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/google-cloud/exclusions",
    operation_id = "leaveOutGoogleCloudResources",
    request_body = AddRequest,
    responses(
        (status = 200, description = "They are left out; the next run, due now where a schedule is on, reads without them, and their last results stop counting", body = Connection),
        (status = 400, description = "No resource, no reason, one that is too long, or more than a workspace may leave out", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector does not read an organization for this workspace, or the organization does not list one of them", body = ApiError),
        (status = 409, description = "The connector is disconnected, or Google refused its credential", body = ApiError),
        (status = 502, description = "Google did not answer", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<AddRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let (config, _) = organization(config, &member)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let picked: BTreeSet<String> = payload.resources.into_iter().collect();
    let reason = validation::single_line_text(&payload.reason, REASON_MAX)
        .filter(|_| !picked.is_empty() && picked.len() <= EXCLUSIONS_MAX)
        .ok_or_else(errors::invalid)?;
    standing_while_connected(&state, &config).await?;
    // The name and that the organization holds it come from Google, never from the request.
    let walk = walk(&config).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    connector_inventory::lock_provider(&mut tx, &member.workspace_id, Provider::GoogleCloud)
        .await
        .map_err(errors::database_unavailable)?;
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::GoogleCloud)
        .await?;
    leave_out_found(&mut tx, &member, &config, &walk, &picked, &reason).await?;
    saved(tx, &config, member).await
}

#[utoipa::path(
    post,
    path = "/api/connectors/google-cloud/exclusions/remove",
    operation_id = "readGoogleCloudResourceAgain",
    request_body = RemoveRequest,
    responses(
        (status = 200, description = "It is no longer left out; the next run, due now where a schedule is on, reads it", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector does not read an organization for this workspace, or it is not left out", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<RemoveRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let (config, organization) = organization(config, &member)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    // Takes turns with a run that ends now, which reads what is left out and then records it.
    connector_inventory::lock_provider(&mut tx, &member.workspace_id, Provider::GoogleCloud)
        .await
        .map_err(errors::database_unavailable)?;
    let before = views(&mut tx, &member.workspace_id, &organization)
        .await
        .map_err(errors::database_unavailable)?;
    let removed: Option<i64> = sqlx::query_scalar(
        "UPDATE google_cloud_exclusions
         SET removed_at = statement_timestamp(), removed_by_member_id = $3
         WHERE workspace_id = $1 AND resource = $2 AND organization_id = $4
           AND removed_at IS NULL
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&payload.resource)
    .bind(&member.member_id)
    .bind(&organization)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let removed = removed.ok_or_else(errors::not_found)?;
    record_event(&mut tx, &member, REMOVED, removed).await?;
    // Until a run has read them, the tests wait for them instead of passing on the others alone.
    let (again, others): (Vec<_>, Vec<_>) = before
        .into_iter()
        .partition(|item| item.resource == payload.resource);
    let back: Vec<String> = again
        .into_iter()
        .flat_map(|item| item.projects)
        .filter(|project| !others.iter().any(|item| item.projects.contains(project)))
        .collect();
    let now = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    checks::note_targets_read(
        &mut tx,
        &member.workspace_id,
        Provider::GoogleCloud,
        &back,
        now,
    )
    .await
    .map_err(errors::database_unavailable)?;
    saved(tx, &config, member).await
}

/// Makes the next run due, so that what counts and what is left out agree soon, and answers with
/// the connection.
async fn saved(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    config: &Config,
    member: Member,
) -> Result<Json<Connection>, AppError> {
    sqlx::query(
        "UPDATE google_cloud_schedules SET next_due_at = statement_timestamp()
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(&member.workspace_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let connection = read_connection(&mut tx, Some(config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}
