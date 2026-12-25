//! Populations of the accounts that held an administrator role in a connected directory: Google
//! Workspace, Okta or Microsoft Entra ID.
//!
//! Each is the list of one moment, and its rule says which. Only a read that reached the end of
//! every list counts: when none did since the period started, the population is refused, never
//! built from the part that was read. The connectors' runs mark such a read
//! (`administrators_read_at`, migration `1060_administrator_populations.sql`).

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use open_compliance_connectors::connector_inventory;
use open_compliance_entra::entra::rules::{Evidence, HolderKind, RoleHolding};
use open_compliance_okta::okta_connector::rules::{Account, Administrator};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use super::{Built, GapState, NewRow, PopulationCompleteness, PopulationGap, records::label};
use crate::{
    AppError, ErrorCode,
    connector_contract::Provider,
    errors::{self, conflict, not_found},
};

/// A directory whose administrators a connector reads.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdministratorDirectory {
    GoogleWorkspace,
    Okta,
    Entra,
}

impl AdministratorDirectory {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::GoogleWorkspace => "Google Workspace",
            Self::Okta => "Okta",
            Self::Entra => "Microsoft Entra ID",
        }
    }
}

/// The run of Okta or Microsoft Entra ID a population is built from.
struct FullRead {
    run: i64,
    /// The Okta org or Entra tenant the run read.
    organization: String,
    read_at: DateTime<Utc>,
}

/// What the runs of a directory offer an engagement.
enum Runs {
    /// The connector never ran in this workspace.
    None,
    /// No run since the period started read every administrator. `needs_run` when the last run
    /// missed nothing: it is older than the period, or than the version that marks a full read.
    Unread {
        needs_run: bool,
    },
    Read(FullRead),
}

/// The runs of the organization the connector read last: its last full read in the period, or the
/// first one after the period ended. Another organization the connector was pointed at before is
/// never mixed in.
async fn runs(
    connection: &mut PgConnection,
    workspace: &str,
    directory: AdministratorDirectory,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Runs, AppError> {
    let (table, organization, recorded) = match directory {
        AdministratorDirectory::GoogleWorkspace => return Ok(Runs::None),
        AdministratorDirectory::Okta => ("okta_runs", "org", "true"),
        AdministratorDirectory::Entra => ("entra_runs", "tenant_id", "administrators_recorded"),
    };
    let Some(current) = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
        "SELECT {organization} FROM {table} WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1"
    )))
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Ok(Runs::None);
    };
    let read = sqlx::query_as::<_, (i64, DateTime<Utc>)>(sqlx::AssertSqlSafe(format!(
        "(SELECT id, administrators_read_at FROM {table}
          WHERE workspace_id = $1 AND {organization} = $2
            AND administrators_read_at >= $3 AND administrators_read_at < $4
          ORDER BY administrators_read_at DESC, id DESC LIMIT 1)
         UNION ALL
         (SELECT id, administrators_read_at FROM {table}
          WHERE workspace_id = $1 AND {organization} = $2
            AND administrators_read_at >= GREATEST($3, $4)
          ORDER BY administrators_read_at, id LIMIT 1)
         ORDER BY administrators_read_at LIMIT 1"
    )))
    .bind(workspace)
    .bind(&current)
    .bind(from)
    .bind(until)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((run, read_at)) = read {
        return Ok(Runs::Read(FullRead {
            run,
            organization: current,
            read_at,
        }));
    }
    let needs_run = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT administrators_read_at IS NOT NULL OR NOT {recorded} FROM {table}
         WHERE workspace_id = $1 AND {organization} = $2 AND finished_at IS NOT NULL
         ORDER BY id DESC LIMIT 1"
    )))
    .bind(workspace)
    .bind(&current)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(Runs::Unread {
        needs_run: needs_run.unwrap_or(true),
    })
}

/// When Google Workspace last listed its administrators in full, if it did so at or after
/// `from`: a list read before the period started says nothing about the period.
async fn google_read_at(
    connection: &mut PgConnection,
    workspace: &str,
    from: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, AppError> {
    sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT discovered_at FROM google_roster_state
         WHERE workspace_id = $1 AND discovered_at >= $2",
    )
    .bind(workspace)
    .bind(from)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// A directory the operator can generate from.
pub(super) struct Source {
    pub(super) directory: AdministratorDirectory,
    /// When the list the population would hold was read; `None` when there is no such list.
    pub(super) read_at: Option<DateTime<Utc>>,
    /// There is no list, and another run is all it takes.
    pub(super) needs_run: bool,
}

/// The directories the operator can generate from. A connected Okta or Entra ID with no full read
/// since the period started is listed without one, so the operator sees that the list is missing.
pub(super) async fn sources(
    connection: &mut PgConnection,
    workspace: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Vec<Source>, AppError> {
    let mut sources = Vec::new();
    if let Some(read_at) = google_read_at(connection, workspace, from).await? {
        sources.push(Source {
            directory: AdministratorDirectory::GoogleWorkspace,
            read_at: Some(read_at),
            needs_run: false,
        });
    }
    for (directory, provider) in [
        (AdministratorDirectory::Okta, Provider::Okta),
        (AdministratorDirectory::Entra, Provider::Entra),
    ] {
        match runs(connection, workspace, directory, from, until).await? {
            Runs::None => {}
            Runs::Read(read) => sources.push(Source {
                directory,
                read_at: Some(read.read_at),
                needs_run: false,
            }),
            Runs::Unread { needs_run } => {
                let state =
                    connector_inventory::collection_state(connection, workspace, provider, true)
                        .await
                        .map_err(errors::database_unavailable)?;
                if state == connector_inventory::CollectionState::Connected {
                    sources.push(Source {
                        directory,
                        read_at: None,
                        needs_run,
                    });
                }
            }
        }
    }
    Ok(sources)
}

/// The population of the directory's administrators. Refused when no read since the period
/// started reached its end.
pub(super) async fn build(
    connection: &mut PgConnection,
    workspace: &str,
    directory: AdministratorDirectory,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Built, AppError> {
    if directory == AdministratorDirectory::GoogleWorkspace {
        let read_at = google_read_at(connection, workspace, from)
            .await?
            .ok_or_else(not_found)?;
        let rows = google_rows(connection, workspace, read_at).await?;
        return Ok(built(
            directory,
            "google_workspace".to_owned(),
            format!(
                "Every account that held an administrator role in Google Workspace when the directory was last read in full, at {}. The list is that one moment: an account that held a role earlier in the period and lost it before then is not listed, and one that gained a role after the period ended is.",
                stated(read_at)
            ),
            rows,
            read_at,
            from,
            until,
        ));
    }
    let read = match runs(connection, workspace, directory, from, until).await? {
        Runs::None => return Err(not_found()),
        Runs::Unread { .. } => return Err(conflict(ErrorCode::AdministratorsNotReadInFull)),
        Runs::Read(read) => read,
    };
    let organization = &read.organization;
    let when = format!(
        "{} finished at {}",
        if read.read_at < until {
            "the last full read in the period,"
        } else {
            "the first full read after the period,"
        },
        stated(read.read_at)
    );
    let moment = if read.read_at < until {
        "The list is that one moment: whoever held a role earlier in the period and lost it before then is not listed."
    } else {
        "The list is that one moment: whoever lost a role before then is not listed, and whoever gained one after the period ended is."
    };
    let (source_key, rule, rows) = if directory == AdministratorDirectory::Okta {
        (
            format!("okta:{organization}"),
            format!(
                "Every user who held an administrator role in the Okta org {organization} in {when}. Standard and custom administrator roles count, assigned to the user or to a group the user is in. Suspended and deactivated users are listed with their status, and an assignment that Okta marks as inactive is listed as such. Applications that hold a role are not listed. {moment}"
            ),
            okta_rows(connection, workspace, &read).await?,
        )
    } else {
        let evidence = entra_evidence(connection, workspace, &read).await?;
        let (or_could, ways) = if evidence.privileged_identity_management_missing() {
            (
                "",
                "held directly or through a group; each row says which. Microsoft answered that the tenant has no licence for Privileged Identity Management, without which no role can be activated on demand, so there are none to list.",
            )
        } else {
            (
                ", or could activate one,",
                "held directly, through a group, or on demand through Privileged Identity Management; each row says which.",
            )
        };
        (
            format!("entra:{organization}"),
            format!(
                "Every member, guest and application that held a directory role in the Microsoft Entra tenant {organization}{or_could} in {when}. Built-in and custom directory roles count, for the whole directory or a part of it, {ways} Disabled accounts are listed as such. A group that gives a role is listed as its members. Azure subscription roles and roles kept inside other Microsoft services, such as Exchange, are not covered. {moment}"
            ),
            entra_rows(evidence, &read),
        )
    };
    Ok(built(
        directory,
        source_key,
        rule,
        rows,
        read.read_at,
        from,
        until,
    ))
}

fn stated(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn built(
    directory: AdministratorDirectory,
    source_key: String,
    rule: String,
    mut rows: Vec<NewRow>,
    read_at: DateTime<Utc>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Built {
    rows.sort_by(|left, right| left.item_key.cmp(&right.item_key));
    rows.dedup_by(|left, right| left.item_key == right.item_key);
    // The list is one moment: the population ends there when that moment is in the period.
    let until = until.min(read_at.max(from + Duration::seconds(1)));
    Built {
        until,
        source_key,
        source_label: directory.label().to_owned(),
        rule,
        rows,
        // One read never shows who held a role through the period, so the list is never complete.
        completeness: PopulationCompleteness::Incomplete,
        gaps: vec![PopulationGap {
            from,
            until,
            state: GapState::NotCollected,
            reason: None,
        }],
    }
}

async fn google_rows(
    connection: &mut PgConnection,
    workspace: &str,
    read_at: DateTime<Utc>,
) -> Result<Vec<NewRow>, AppError> {
    Ok(
        sqlx::query_as::<_, (String, bool, bool, bool, Option<String>)>(
            "SELECT found.admin->>'userId',
                COALESCE((found.admin->>'superAdmin')::boolean, false),
                COALESCE((found.admin->>'delegated')::boolean, false),
                COALESCE((found.admin->>'viaGroup')::boolean, false),
                COALESCE(account.full_name, account.primary_email)
         FROM google_roster_state state
         CROSS JOIN LATERAL jsonb_array_elements(state.administrators) AS found (admin)
         LEFT JOIN google_admin_accounts account
           ON (account.workspace_id, account.user_id) = (state.workspace_id, found.admin->>'userId')
         WHERE state.workspace_id = $1 AND found.admin->>'userId' IS NOT NULL
         ORDER BY found.admin->>'userId'",
        )
        .bind(workspace)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|(user, super_admin, delegated, via_group, name)| NewRow {
            item_key: format!("google_user:{user}"),
            label: label(name.as_deref().unwrap_or(&user)),
            occurred_at: read_at,
            facts: json!({
                "userId": user,
                "superAdmin": super_admin,
                "delegated": delegated,
                "viaGroup": via_group,
            }),
        })
        .collect(),
    )
}

async fn okta_rows(
    connection: &mut PgConnection,
    workspace: &str,
    read: &FullRead,
) -> Result<Vec<NewRow>, AppError> {
    let (Json(administrators), Json(accounts)) =
        sqlx::query_as::<_, (Json<Vec<Administrator>>, Json<Vec<Account>>)>(
            "SELECT receipt->'inputs'->'administrators', receipt->'inputs'->'accounts'
             FROM okta_runs WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(read.run)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(administrators
        .into_iter()
        .map(|administrator| {
            let user = administrator.user_id;
            // Okta no longer had an administrator whose account is missing: only the ID is known.
            let account = accounts.iter().find(|account| account.user_id == user);
            let login = account.and_then(|account| account.login.as_deref());
            NewRow {
                item_key: format!("okta_user:{user}"),
                label: label(login.unwrap_or(&user)),
                occurred_at: read.read_at,
                facts: json!({
                    "userId": user,
                    "login": login,
                    "status": account.map(|account| &account.status),
                    "roles": administrator.roles.iter().map(|grant| json!({
                        "role": grant.label.as_ref().unwrap_or(&grant.role_type),
                        "type": grant.role_type,
                        "throughGroup": grant.group_id,
                        "inactive": grant.inactive,
                    })).collect::<Vec<_>>(),
                }),
            }
        })
        .collect())
}

async fn entra_evidence(
    connection: &mut PgConnection,
    workspace: &str,
    read: &FullRead,
) -> Result<Evidence, AppError> {
    let Json(evidence) = sqlx::query_scalar::<_, Json<Evidence>>(
        "SELECT evidence FROM entra_runs WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(read.run)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(evidence)
}

fn entra_rows(evidence: Evidence, read: &FullRead) -> Vec<NewRow> {
    let row = |id: String,
               name: Option<String>,
               login: Option<String>,
               kind: &str,
               enabled: Option<bool>,
               roles: Vec<RoleHolding>| {
        NewRow {
            item_key: format!("entra_principal:{id}"),
            label: label(login.as_deref().or(name.as_deref()).unwrap_or(&id)),
            occurred_at: read.read_at,
            facts: json!({
                "objectId": id,
                "displayName": name,
                "userPrincipalName": login,
                "accountType": kind,
                "enabled": enabled,
                "roles": roles.iter().map(held).collect::<Vec<_>>(),
            }),
        }
    };
    // The accounts the workspace selected, and every other holder. An entry without a role is a
    // roster entry, not an administrator.
    let selected = evidence
        .accounts
        .into_iter()
        .filter(|account| !account.roles.is_empty())
        .map(|account| {
            row(
                account.object_id,
                account.display_name,
                account.user_principal_name,
                "member",
                account.enabled,
                account.roles,
            )
        });
    let others = evidence
        .other_holders
        .into_iter()
        .filter(|holder| !holder.roles.is_empty())
        .map(|holder| {
            let kind = match holder.kind {
                HolderKind::Guest => "guest",
                HolderKind::ServicePrincipal => "application",
                HolderKind::NotSelected | HolderKind::Excluded => "member",
            };
            row(
                holder.object_id,
                holder.display_name,
                holder.user_principal_name,
                kind,
                holder.enabled,
                holder.roles,
            )
        });
    selected.chain(others).collect()
}

fn held(role: &RoleHolding) -> Value {
    json!({
        "role": role.role,
        "held": role.held,
        "scope": role.scope,
        "onDemand": role.on_demand,
    })
}
