//! Finding the accounts of the connection's AWS organization and adding the ones an administrator
//! picks. Nothing is added on its own, and an account is saved only after its role opened.

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::{Json, extract::State, extract::rejection::JsonRejection, http::HeaderMap};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Config,
    accounts::{self, ADDED_ACCOUNTS_MAX},
    collect::policy_match::aws_partition,
    routes::{
        Aws, Connection, NewAccount, OperatorRequest, config_for, read_connection,
        require_connected, same_member, save_opened, session_error,
    },
    sdk::{
        Session, SessionError,
        organizations::{ListError, ListedAccount},
    },
    source::CallError,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
};

/// The longest role name with its path that IAM takes.
/// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html>
const ROLE_NAME_MAX: usize = 512 + 64;

/// One account of the organization.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsOrganizationAccount)]
pub struct OrganizationAccount {
    account_id: String,
    /// The name the organization gave the account.
    name: String,
    /// Whether the workspace reads the account already.
    connected: bool,
    /// False for an account that is suspended, closed or not yet active: its role cannot be read.
    active: bool,
}

/// The accounts of the organization the connection's own account belongs to.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsOrganizationAccounts)]
pub struct OrganizationAccounts {
    access: Member,
    accounts: Vec<OrganizationAccount>,
    /// How many more accounts the workspace may add.
    places_left: usize,
    /// The role the connection itself reads with, offered as the role of the other accounts; null
    /// when it reads with an access key alone.
    #[schema(required = true)]
    role_name: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsOrganizationAccountsRequest)]
pub struct AddRequest {
    workspace_id: String,
    member_id: String,
    /// The accounts to add, each one the organization lists.
    account_ids: Vec<String>,
    /// The name of the read-only role, the same in every account; a path may come before it.
    role_name: String,
    /// The external ID the roles' trust policies require. Left out, the connection's own is used,
    /// which only a connection that reads with a role has. It is stored and never returned.
    #[serde(default)]
    external_id: Option<String>,
    /// The Regions to read; left out or empty reads every Region enabled for each account.
    #[serde(default)]
    regions: Vec<String>,
}

/// What became of one picked account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AwsAccountOutcome)]
pub enum Outcome {
    Added,
    AlreadyConnected,
    /// The organization does not list the account, or it is not active.
    NotInOrganization,
    /// AWS refused the role: it does not exist, or it does not trust this connection.
    RoleRefused,
    /// AWS did not answer, so nothing is known about the role.
    Unavailable,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsAccountResult)]
pub struct AccountResult {
    account_id: String,
    outcome: Outcome,
}

/// What became of each picked account, and the connection after it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsOrganizationAccountsAdded)]
pub struct Added {
    access: Member,
    results: Vec<AccountResult>,
    connection: Connection,
}

fn list_error(error: ListError) -> AppError {
    match error {
        ListError::NotInUse => errors::conflict(ErrorCode::AwsOrganizationNotInUse),
        ListError::Denied => AppError::bad_gateway(ErrorCode::AwsOrganizationAccessDenied),
        ListError::Unavailable => AppError::bad_gateway(ErrorCode::AwsOrganizationUnavailable),
    }
}

/// Whether `name` is a role name, with or without a path before it.
fn role_name_shape(name: &str) -> bool {
    name.len() <= ROLE_NAME_MAX
        && name.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+=,.@_-".contains(&byte))
        })
}

/// The name evidence gives a listed account: the organization's, with the account ID after it when
/// another account has that name.
fn unique_name(account: &ListedAccount, taken: &mut HashSet<String>) -> String {
    if taken.insert(account.name.to_lowercase()) {
        return account.name.clone();
    }
    let suffix = format!(" ({})", account.id);
    let kept = accounts::NAME_MAX - suffix.len();
    let name: String = account
        .name
        .chars()
        .take(kept)
        .chain(suffix.chars())
        .collect();
    taken.insert(name.to_lowercase());
    name
}

#[utoipa::path(
    post,
    path = "/api/connectors/aws/organization/accounts/find",
    operation_id = "findAwsOrganizationAccounts",
    request_body = OperatorRequest,
    responses(
        (status = 200, description = "The accounts of the organization; nothing is added", body = OrganizationAccounts),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No AWS account is connected to this workspace", body = ApiError),
        (status = 409, description = "The account belongs to no organization (aws_organization_not_in_use), the credentials belong to another account (aws_account_mismatch), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 502, description = "AWS refused the list, because the permission organizations:ListAccounts is missing or the account is neither the management account nor a delegated administrator (aws_organization_access_denied), AWS did not answer (aws_organization_unavailable), or the role could not be assumed", body = ApiError)
    )
)]
pub async fn find_accounts(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<Json<OrganizationAccounts>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    let added = connected_beside(&state, &config).await?;
    let (listed, _) = list(&config).await?;
    let connected: HashSet<&str> = added
        .iter()
        .map(|account| account.account_id.as_str())
        .chain([config.account_id()])
        .collect();
    Ok(Json(OrganizationAccounts {
        access: member,
        places_left: ADDED_ACCOUNTS_MAX.saturating_sub(added.len()),
        role_name: config.role_name().map(str::to_owned),
        accounts: listed
            .into_iter()
            .map(|account| OrganizationAccount {
                connected: connected.contains(account.id.as_str()),
                account_id: account.id,
                name: account.name,
                active: account.active,
            })
            .collect(),
    }))
}

/// The accounts added beside the connection's own, while the connector is connected.
async fn connected_beside(
    state: &AppState,
    config: &Config,
) -> Result<Vec<accounts::Added>, AppError> {
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    require_connected(&mut connection, config.workspace()).await?;
    accounts::added(&mut connection, config)
        .await
        .map_err(errors::database_unavailable)
}

/// The accounts of the organization and the AWS partition they are in.
async fn list(config: &Config) -> Result<(Vec<ListedAccount>, &'static str), AppError> {
    let session = Session::open(config).await.map_err(session_error)?;
    let accounts = session.organization_accounts().await.map_err(list_error)?;
    Ok((accounts, aws_partition(session.home_region())))
}

#[utoipa::path(
    post,
    path = "/api/connectors/aws/organization/accounts",
    operation_id = "addAwsOrganizationAccounts",
    request_body = AddRequest,
    responses(
        (status = 200, description = "What became of each account; those whose role opened are connected, and the next run, due now, reads them with the others", body = Added),
        (status = 400, description = "Invalid request, or no external ID where the connection has none of its own", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No AWS account is connected to this workspace", body = ApiError),
        (status = 409, description = "The workspace has no room for this many accounts (aws_account_limit_reached), an account or name was added meanwhile (aws_account_already_connected, aws_account_name_taken), the account belongs to no organization (aws_organization_not_in_use), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The accounts could not be saved", body = ApiError),
        (status = 502, description = "AWS refused to list the organization or did not answer, or the connection's own role could not be assumed", body = ApiError)
    )
)]
pub async fn add_accounts(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    payload: Result<Json<AddRequest>, JsonRejection>,
) -> Result<Json<Added>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    let picked: BTreeSet<String> = payload.account_ids.into_iter().collect();
    let role_name = payload.role_name.trim();
    let external_id = payload
        .external_id
        .as_deref()
        .or_else(|| config.role.as_ref().map(|role| role.external_id.as_str()))
        .ok_or_else(errors::invalid)?;
    if picked.is_empty()
        || !picked.iter().all(|id| super::account_id_shape(id))
        || !role_name_shape(role_name)
    {
        return Err(errors::invalid());
    }
    if picked.len() > ADDED_ACCOUNTS_MAX {
        return Err(errors::conflict(ErrorCode::AwsAccountLimitReached));
    }
    let added = connected_beside(&state, &config).await?;
    // The name of an account and that it belongs to the organization come from AWS, never from
    // the request.
    let (listed, partition) = list(&config).await?;
    let listed: HashMap<String, ListedAccount> = listed
        .into_iter()
        .filter(|account| account.active)
        .map(|account| (account.id.clone(), account))
        .collect();
    let mut taken: HashSet<String> = added
        .iter()
        .map(|account| account.name.to_lowercase())
        .collect();
    let mut results = Vec::with_capacity(picked.len());
    let mut candidates = Vec::new();
    for account_id in picked {
        let connected = account_id == config.account_id()
            || added.iter().any(|account| account.account_id == account_id);
        let outcome = if connected {
            Outcome::AlreadyConnected
        } else if let Some(account) = listed.get(&account_id) {
            candidates.push(
                NewAccount::read(
                    &unique_name(account, &mut taken),
                    &format!("arn:{partition}:iam::{account_id}:role/{role_name}"),
                    external_id,
                    &payload.regions,
                )
                .ok_or_else(errors::invalid)?,
            );
            continue;
        } else {
            Outcome::NotInOrganization
        };
        results.push(AccountResult {
            account_id,
            outcome,
        });
    }
    if added.len() + candidates.len() > ADDED_ACCOUNTS_MAX {
        return Err(errors::conflict(ErrorCode::AwsAccountLimitReached));
    }
    let answers = join_all(candidates.into_iter().map(|account| {
        let config = account.config(&config);
        async move { (account, Session::open(&config).await.map(|_| ())) }
    }))
    .await;
    let mut opened = Vec::new();
    for (account, answer) in answers {
        let outcome = match answer {
            Ok(()) => Outcome::Added,
            Err(SessionError::AssumeRole(CallError::Denied)) => Outcome::RoleRefused,
            Err(_) => Outcome::Unavailable,
        };
        results.push(AccountResult {
            account_id: account.account_id.clone(),
            outcome,
        });
        if outcome == Outcome::Added {
            opened.push(account);
        }
    }
    results.sort_by(|a, b| a.account_id.cmp(&b.account_id));
    let access = member.clone();
    let connection = if opened.is_empty() {
        let (mut tx, member) = access::guard(&state, &headers).await?;
        read_connection(&mut tx, Some(&config), member)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        save_opened(&state, &headers, member, &config, &opened, false).await?
    };
    Ok(Json(Added {
        access,
        results,
        connection,
    }))
}
