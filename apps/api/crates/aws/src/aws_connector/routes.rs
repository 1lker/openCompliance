//! Operator routes of the AWS connection: read its state, verify the connection, run the
//! tests now and set the schedule.

use std::{collections::HashMap, future::Future, sync::Arc};

use axum::{
    Extension, Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, Failure, RunCheck, Trigger, accounts, collect,
    essential_eight_settings::{
        CW_APP_CONTROL_EVENT_WINDOW_HOURS, CW_APP_CONTROL_PARAMETER, CW_APP_CONTROL_PARAMS,
    },
    rules,
    sdk::{Session, SessionError},
    source::{
        CallError, IdentityCenterInstance, IdentityCenterInstanceDetails,
        IdentityCenterInstanceStatus, RegionalService,
    },
};
use open_compliance_connectors::vulnerability_feed_setting::{self, FeedSetting, FeedSource};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{self, INTERVAL_HOURS},
    },
    connector_inventory::{self, CollectionState},
    errors,
    test_settings::{self, Settings},
    validation,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsOperatorRequest)]
pub struct OperatorRequest {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsVerifyRequest)]
pub struct VerifyRequest {
    workspace_id: String,
    member_id: String,
    /// The connected account to verify; the connection's own account when left out.
    #[serde(default)]
    account_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsSchedule)]
pub(crate) struct Schedule {
    interval_hours: i32,
    enabled: bool,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsRun)]
pub(crate) struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    regions: Vec<String>,
    unread_regions: Vec<String>,
    #[schema(required = true)]
    failure: Option<Failure>,
}

/// One AWS account the workspace reads and its latest run.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsAccount)]
pub(crate) struct Account {
    account_id: String,
    /// The name an administrator gave the account; null for the connection's own account, which
    /// the AWS settings name.
    #[schema(required = true)]
    name: Option<String>,
    #[schema(required = true)]
    role_name: Option<String>,
    /// The role an administrator gave an added account; null for the connection's own account.
    #[schema(required = true)]
    role_arn: Option<String>,
    /// The selected Regions; empty means every Region enabled for the account.
    regions: Vec<String>,
    /// Null for the connection's own account, which only the AWS settings change.
    #[schema(required = true)]
    added_at: Option<DateTime<Utc>>,
    /// Null until a run has read the account.
    #[schema(required = true)]
    latest_run: Option<Run>,
}

/// The check one test's latest run recorded for one account.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsAccountCheck)]
pub(crate) struct AccountCheck {
    account_id: String,
    /// Null until a run has read the account with this test.
    #[schema(required = true)]
    check: Option<RunCheck>,
}

/// One shipped AWS test and the check its latest run recorded.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsTest)]
pub(crate) struct Test {
    rule_id: &'static str,
    title: &'static str,
    statement: &'static str,
    /// The check of the connection's own account; null before the first run.
    #[schema(required = true)]
    latest: Option<RunCheck>,
    /// The result over every connected account: passed only when each account was read and passed,
    /// and insufficient_evidence while one has no result. Null before the first run.
    #[schema(required = true)]
    result: Option<&'static str>,
    /// One entry for each account in `accounts`, in the same order.
    accounts: Vec<AccountCheck>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has an AWS account connected in the deployment settings.
    configured: bool,
    #[schema(required = true)]
    account_id: Option<String>,
    #[schema(required = true)]
    role_name: Option<String>,
    /// The selected Regions; empty means every Region enabled for the account.
    regions: Vec<String>,
    health: HealthState,
    /// True when the connector was disconnected on the Connectors screen.
    disconnected: bool,
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Whether a run is in progress; its results replace the latest run when it ends.
    running: bool,
    /// The latest run of the connection's own account.
    #[schema(required = true)]
    latest_run: Option<Run>,
    /// Every account the workspace reads, the connection's own first.
    accounts: Vec<Account>,
    tests: Vec<Test>,
    /// Whether Amazon Inspector's findings enter the vulnerability register.
    inspector_feed: FeedSetting,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsPermission)]
pub(crate) struct Permission {
    pub(crate) action: &'static str,
    pub(crate) granted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsNotCheckedPermission)]
pub(crate) struct NotCheckedPermission {
    pub(crate) action: &'static str,
    /// Why this opt-in permission has not been checked yet.
    pub(crate) reason: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsVerification)]
pub struct Verification {
    access: Member,
    account_id: String,
    /// The Regions a run reads.
    regions: Vec<String>,
    /// Actions probed during this verification.
    permissions: Vec<Permission>,
    /// Actions the role is missing; empty when every probed test can read.
    missing: Vec<&'static str>,
    /// Opt-in actions not checked yet because their workspace setting or configured resource
    /// is unset or unreadable; never listed in `missing`.
    not_checked: Vec<NotCheckedPermission>,
    health: HealthState,
}

pub(super) type Aws = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub(super) fn config_for(aws: &Aws, member: &Member) -> Option<Arc<Config>> {
    aws.as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == member.workspace_id)
}

/// The request names the signed-in member; one naming anyone else is refused.
pub(super) fn same_member(
    member: &Member,
    workspace: &str,
    member_id: &str,
) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
}

pub(super) async fn read_connection(
    tx: &mut Transaction<'_, Postgres>,
    config: Option<&Config>,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    let workspace = member.workspace_id.as_str();
    let Some(config) = config else {
        return Ok(Connection {
            access: member,
            configured: false,
            account_id: None,
            role_name: None,
            regions: Vec::new(),
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            running: false,
            latest_run: None,
            accounts: Vec::new(),
            tests: tests(&[]),
            inspector_feed: FeedSetting::OFF,
        });
    };
    let health = match health::current(tx, workspace, Provider::Aws).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let disconnected = connector_inventory::collection_state(tx, workspace, Provider::Aws, true)
        .await?
        == CollectionState::Disconnected;
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM aws_check_schedules WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await?;
    let running = row.is_some_and(|(_, _, _, running)| running);
    let schedule = row.and_then(|(interval_hours, enabled, next, _)| {
        interval_hours
            .zip(next)
            .map(|(interval_hours, next)| Schedule {
                interval_hours,
                enabled,
                next_run_at: (enabled && !disconnected).then_some(next),
            })
    });
    let inspector_feed =
        vulnerability_feed_setting::read(tx, workspace, FeedSource::AmazonInspector).await?;
    let configs = accounts::configs(tx, config).await?;
    let mut runs = latest_runs(tx, workspace, &configs).await?;
    let mut accounts = Vec::with_capacity(configs.len());
    let mut checks = Vec::with_capacity(configs.len());
    for (account, added_at) in &configs {
        let (latest_run, recorded) = match runs.remove(account.account_id()) {
            None => (None, Vec::new()),
            Some((run, recorded)) => (Some(run), recorded),
        };
        accounts.push(Account {
            account_id: account.account_id().to_owned(),
            name: account.account_name.clone(),
            role_name: account.role_name().map(str::to_owned),
            role_arn: added_at.and(account.role_arn()).map(str::to_owned),
            regions: account
                .regions()
                .map(<[String]>::to_vec)
                .unwrap_or_default(),
            added_at: *added_at,
            latest_run,
        });
        checks.push((account.account_id().to_owned(), recorded));
    }
    Ok(Connection {
        access: member,
        configured: true,
        account_id: Some(config.account_id().to_owned()),
        role_name: config.role_name().map(str::to_owned),
        regions: config.regions().map(<[String]>::to_vec).unwrap_or_default(),
        health,
        disconnected,
        schedule,
        running,
        latest_run: accounts.first().and_then(|own| own.latest_run.clone()),
        accounts,
        tests: tests(&checks),
        inspector_feed,
    })
}

/// Every shipped test with the check each account's latest run recorded, the connection's own
/// account first.
fn tests(accounts: &[(String, Vec<RunCheck>)]) -> Vec<Test> {
    rules::ALL
        .iter()
        .map(|rule| {
            let checks: Vec<AccountCheck> = accounts
                .iter()
                .map(|(account_id, checks)| AccountCheck {
                    account_id: account_id.clone(),
                    check: checks
                        .iter()
                        .find(|check| check.rule_id == rule.id)
                        .cloned(),
                })
                .collect();
            Test {
                rule_id: rule.id,
                title: rule.title,
                statement: rule.statement,
                latest: checks.first().and_then(|own| own.check.clone()),
                result: result_over_accounts(&checks),
                accounts: checks,
            }
        })
        .collect()
}

/// The worst result over the accounts. An account with no result is missing evidence once
/// another account has one.
fn result_over_accounts(checks: &[AccountCheck]) -> Option<&'static str> {
    let recorded = |outcome: &str| {
        checks
            .iter()
            .filter_map(|account| account.check.as_ref())
            .any(|check| check.outcome == outcome)
    };
    if checks.iter().all(|account| account.check.is_none()) {
        None
    } else if recorded("failed") {
        Some("failed")
    } else if recorded("insufficient_evidence")
        || checks.iter().any(|account| account.check.is_none())
    {
        Some("insufficient_evidence")
    } else if recorded("passed") {
        Some("passed")
    } else {
        Some("not_applicable")
    }
}

#[derive(sqlx::FromRow)]
struct RunRow {
    account_id: String,
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    regions: Vec<String>,
    unread_regions: Vec<String>,
    failure: Option<String>,
    checks: Stored<Vec<RunCheck>>,
}

/// The latest run of each account with its checks. A run from before an account was added again
/// says nothing about the connection it has now.
async fn latest_runs(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    configs: &[(Config, Option<DateTime<Utc>>)],
) -> Result<HashMap<String, (Run, Vec<RunCheck>)>, sqlx::Error> {
    let (account_ids, added): (Vec<&str>, Vec<Option<DateTime<Utc>>>) = configs
        .iter()
        .map(|(config, added_at)| (config.account_id(), *added_at))
        .unzip();
    let rows: Vec<RunRow> = sqlx::query_as(
        "SELECT latest.* FROM unnest($2::text[], $3::timestamptz[]) AS account(id, added_at)
         CROSS JOIN LATERAL (
             SELECT account_id, trigger, started_at, finished_at, complete, regions,
                    unread_regions, failure, checks
             FROM aws_runs
             WHERE workspace_id = $1 AND account_id = account.id
               AND (account.added_at IS NULL OR started_at >= account.added_at)
             ORDER BY id DESC LIMIT 1
         ) latest",
    )
    .bind(workspace)
    .bind(account_ids)
    .bind(added)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let run = Run {
                trigger: if row.trigger == "manual" {
                    Trigger::Manual
                } else {
                    Trigger::Scheduled
                },
                started_at: row.started_at,
                finished_at: row.finished_at,
                complete: row.complete,
                regions: row.regions,
                unread_regions: row.unread_regions,
                failure: row.failure.and_then(|failure| {
                    serde_json::from_value(serde_json::Value::String(failure)).ok()
                }),
            };
            (row.account_id, (run, row.checks.0))
        })
        .collect())
}

#[utoipa::path(
    get,
    path = "/api/connectors/aws",
    operation_id = "readAwsConnection",
    responses(
        (status = 200, description = "The workspace's AWS connection, schedule, latest run and the latest check of each AWS test", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = config_for(&aws, &member);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

pub(super) fn session_error(error: SessionError) -> AppError {
    match error {
        SessionError::NoRegion => AppError::bad_gateway(ErrorCode::AwsRegionMissing),
        SessionError::AssumeRole(_) | SessionError::Identity(_) => {
            AppError::bad_gateway(ErrorCode::AwsAssumeRoleFailed)
        }
        SessionError::AccountMismatch => errors::conflict(ErrorCode::AwsAccountMismatch),
    }
}

/// Records what Verify connection found, in a write transaction that first confirms the member
/// still holds the session it started with. Verifying one of several accounts never says that the
/// whole connection works, and one account's refusal never says that every account refused.
async fn record_health(
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
    several_accounts: bool,
    change: HealthChange,
) -> Result<(), AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    let change = match change.state {
        HealthState::Verified if several_accounts => None,
        HealthState::Revoked if several_accounts => Some(HealthChange {
            state: HealthState::Degraded,
            ..change
        }),
        _ => Some(change),
    };
    if let Some(change) = change {
        health::record_change(&mut tx, &member.workspace_id, Provider::Aws, change)
            .await
            .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)
}

const SSM_GET_PARAMETER_ACTION: &str = "ssm:GetParameter";
const FILTER_LOG_EVENTS_ACTION: &str = "logs:FilterLogEvents";
const SSO_LIST_INSTANCES_ACTION: &str = "sso:ListInstances";
const SSO_DESCRIBE_INSTANCE_ACTION: &str = "sso:DescribeInstance";
const IDENTITY_CENTER_PERMISSION_SET_ACTIONS: &[&str] = &[
    "sso:DescribePermissionSet",
    "sso:GetInlinePolicyForPermissionSet",
    "sso:ListAccountAssignments",
    "sso:ListAccountsForProvisionedPermissionSet",
    "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
    "sso:ListManagedPoliciesInPermissionSet",
    "sso:ListPermissionSets",
];
const IDENTITY_STORE_ACTIONS: &[&str] = &[
    "identitystore:ListGroupMemberships",
    "identitystore:ListGroups",
    "identitystore:ListUsers",
];

fn is_identity_center_action(action: &str) -> bool {
    action == SSO_LIST_INSTANCES_ACTION
        || action == SSO_DESCRIBE_INSTANCE_ACTION
        || IDENTITY_CENTER_PERMISSION_SET_ACTIONS.contains(&action)
        || IDENTITY_STORE_ACTIONS.contains(&action)
}

const BEDROCK_AGENTCORE_LIST_RUNTIMES_ACTION: &str = "bedrock-agentcore:ListAgentRuntimes";
const BEDROCK_AGENTCORE_REMAINING_ACTIONS: &[&str] = &[
    "bedrock-agentcore:GetAgentRuntime",
    "bedrock-agentcore:GetBrowser",
    "bedrock-agentcore:GetCodeInterpreter",
    "bedrock-agentcore:GetGateway",
    "bedrock-agentcore:ListBrowsers",
    "bedrock-agentcore:ListCodeInterpreters",
    "bedrock-agentcore:ListGateways",
];

fn is_bedrock_agentcore_action(action: &str) -> bool {
    action == BEDROCK_AGENTCORE_LIST_RUNTIMES_ACTION
        || BEDROCK_AGENTCORE_REMAINING_ACTIONS.contains(&action)
}

/// Non-opt-in actions Verify always probes. Opt-in log-reading actions (`ssm:GetParameter` and
/// `logs:FilterLogEvents`) are probed only against the workspace's configured SSM parameter and
/// CloudWatch log group(s), never against a synthetic placeholder name.
pub(crate) fn required_verify_actions() -> Vec<&'static str> {
    let mut actions: Vec<&'static str> = rules::ALL
        .iter()
        .flat_map(|rule| rule.permissions.iter().copied())
        .filter(|action| !rules::is_opt_in_permission(action))
        .collect();
    actions.sort_unstable();
    actions.dedup();
    actions
}

/// Summarizes probed permissions into the missing list and connector health.
/// Missing opt-in permissions are listed so operators see why the opt-in test records
/// insufficient evidence, but they never degrade connector health.
pub(crate) fn verification_health(permissions: &[Permission]) -> (Vec<&'static str>, HealthChange) {
    let missing: Vec<&'static str> = permissions
        .iter()
        .filter(|permission| !permission.granted)
        .map(|permission| permission.action)
        .collect();
    let required_missing = missing
        .iter()
        .any(|action| !rules::is_opt_in_permission(action));
    let change = if required_missing {
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    } else {
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    };
    (missing, change)
}

pub(crate) trait PermissionProbe: Sync {
    fn home_region(&self) -> &str {
        "us-east-1"
    }
    /// Selected or enabled Regions for this verification (defaults to `[home_region()]`).
    fn regions(&self) -> Vec<String> {
        vec![self.home_region().to_owned()]
    }
    fn probe(&self, action: &str) -> impl Future<Output = Option<CallError>> + Send;
    fn probe_bedrock_agentcore(
        &self,
        action: &str,
        _region: &str,
    ) -> impl Future<Output = Result<RegionalService<()>, CallError>> + Send {
        async move {
            match self.probe(action).await {
                None => Ok(RegionalService::Available(())),
                Some(error) => Err(error),
            }
        }
    }
    fn probe_ssm_parameter(
        &self,
        parameter: &str,
    ) -> impl Future<Output = Result<Option<String>, CallError>> + Send;
    fn probe_filter_log_events(
        &self,
        log_group: &str,
    ) -> impl Future<Output = Option<CallError>> + Send;
    fn probe_sso_list_instances(
        &self,
    ) -> impl Future<Output = Result<Vec<IdentityCenterInstance>, CallError>> + Send;
    fn probe_sso_describe_instance(
        &self,
        region: &str,
        instance_arn: &str,
    ) -> impl Future<Output = Result<IdentityCenterInstanceDetails, CallError>> + Send;
    fn probe_identity_center_action(
        &self,
        action: &str,
        region: &str,
        instance_arn: &str,
        identity_store_id: &str,
    ) -> impl Future<Output = Option<CallError>> + Send;
}

struct SessionProbe<'a> {
    session: &'a Session,
    regions: &'a [String],
}

impl PermissionProbe for SessionProbe<'_> {
    fn home_region(&self) -> &str {
        &self.regions[0]
    }

    fn regions(&self) -> Vec<String> {
        self.regions.to_vec()
    }

    async fn probe(&self, action: &str) -> Option<CallError> {
        self.session.probe(action, self.home_region()).await
    }

    async fn probe_bedrock_agentcore(
        &self,
        action: &str,
        region: &str,
    ) -> Result<RegionalService<()>, CallError> {
        self.session.probe_bedrock_agentcore(action, region).await
    }

    async fn probe_ssm_parameter(&self, parameter: &str) -> Result<Option<String>, CallError> {
        self.session
            .probe_ssm_parameter(self.home_region(), parameter)
            .await
    }

    async fn probe_filter_log_events(&self, log_group: &str) -> Option<CallError> {
        self.session
            .probe_filter_log_events(self.home_region(), log_group)
            .await
    }

    async fn probe_sso_list_instances(&self) -> Result<Vec<IdentityCenterInstance>, CallError> {
        self.session
            .probe_sso_list_instances(self.home_region())
            .await
    }

    async fn probe_sso_describe_instance(
        &self,
        region: &str,
        instance_arn: &str,
    ) -> Result<IdentityCenterInstanceDetails, CallError> {
        self.session
            .probe_sso_describe_instance(region, instance_arn)
            .await
    }

    async fn probe_identity_center_action(
        &self,
        action: &str,
        region: &str,
        instance_arn: &str,
        identity_store_id: &str,
    ) -> Option<CallError> {
        self.session
            .probe_identity_center_action(action, region, instance_arn, identity_store_id)
            .await
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifyOutcome {
    pub(crate) permissions: Vec<Permission>,
    pub(crate) missing: Vec<&'static str>,
    pub(crate) not_checked: Vec<NotCheckedPermission>,
    pub(crate) health: HealthChange,
}

async fn verify_identity_center(
    probe: &impl PermissionProbe,
    permissions: &mut Vec<Permission>,
    not_checked: &mut Vec<NotCheckedPermission>,
) {
    let home = probe.home_region();
    let instances = match probe.probe_sso_list_instances().await {
        Ok(instances) => {
            permissions.push(Permission {
                action: SSO_LIST_INSTANCES_ACTION,
                granted: true,
            });
            instances
        }
        Err(_) => {
            permissions.push(Permission {
                action: SSO_LIST_INSTANCES_ACTION,
                granted: false,
            });
            let reason = "Not checked yet: sso:ListInstances failed so no active AWS IAM Identity Center instance could be discovered.".to_owned();
            not_checked.push(NotCheckedPermission {
                action: SSO_DESCRIBE_INSTANCE_ACTION,
                reason: reason.clone(),
            });
            for &action in IDENTITY_CENTER_PERMISSION_SET_ACTIONS
                .iter()
                .chain(IDENTITY_STORE_ACTIONS.iter())
            {
                not_checked.push(NotCheckedPermission {
                    action,
                    reason: reason.clone(),
                });
            }
            return;
        }
    };

    let mut active: Vec<&IdentityCenterInstance> = instances
        .iter()
        .filter(|instance| instance.status == IdentityCenterInstanceStatus::Active)
        .collect();
    active.sort_by(|a, b| a.arn.cmp(&b.arn));

    if active.is_empty() {
        let reason =
            "Not checked yet: no active AWS IAM Identity Center instance was found in this AWS account."
                .to_owned();
        not_checked.push(NotCheckedPermission {
            action: SSO_DESCRIBE_INSTANCE_ACTION,
            reason: reason.clone(),
        });
        for &action in IDENTITY_CENTER_PERMISSION_SET_ACTIONS
            .iter()
            .chain(IDENTITY_STORE_ACTIONS.iter())
        {
            not_checked.push(NotCheckedPermission {
                action,
                reason: reason.clone(),
            });
        }
        return;
    }

    let mut describe_granted = true;
    let mut org_target: Option<(String, &IdentityCenterInstance)> = None;
    let mut account_target: Option<(String, &IdentityCenterInstance)> = None;
    for instance in &active {
        let inst_region = instance.primary_region.as_deref().unwrap_or(home);
        match probe
            .probe_sso_describe_instance(inst_region, &instance.arn)
            .await
        {
            Ok(details) => {
                let target_region = details
                    .primary_region
                    .or_else(|| instance.primary_region.clone())
                    .unwrap_or_else(|| home.to_owned());
                if details.permission_sets_enabled == Some(false) {
                    account_target.get_or_insert((target_region, instance));
                } else {
                    org_target.get_or_insert((target_region, instance));
                }
            }
            Err(_) => {
                describe_granted = false;
            }
        }
    }
    permissions.push(Permission {
        action: SSO_DESCRIBE_INSTANCE_ACTION,
        granted: describe_granted,
    });

    if let Some((target_region, instance)) = org_target {
        for &action in IDENTITY_CENTER_PERMISSION_SET_ACTIONS
            .iter()
            .chain(IDENTITY_STORE_ACTIONS.iter())
        {
            let granted = probe
                .probe_identity_center_action(
                    action,
                    &target_region,
                    &instance.arn,
                    &instance.identity_store_id,
                )
                .await
                .is_none();
            permissions.push(Permission { action, granted });
        }
    } else if let Some((target_region, instance)) = account_target {
        for &action in IDENTITY_STORE_ACTIONS {
            let granted = probe
                .probe_identity_center_action(
                    action,
                    &target_region,
                    &instance.arn,
                    &instance.identity_store_id,
                )
                .await
                .is_none();
            permissions.push(Permission { action, granted });
        }
        let reason = "Not checked yet: the active AWS IAM Identity Center instance does not have permission sets enabled (account instance).".to_owned();
        for &action in IDENTITY_CENTER_PERMISSION_SET_ACTIONS {
            not_checked.push(NotCheckedPermission {
                action,
                reason: reason.clone(),
            });
        }
    } else {
        // DescribeInstance failed for all active instances; still probe Identity Store against
        // the first active instance's store while marking permission-set actions not checked yet.
        let instance = active[0];
        let target_region = instance.primary_region.as_deref().unwrap_or(home);
        for &action in IDENTITY_STORE_ACTIONS {
            let granted = probe
                .probe_identity_center_action(
                    action,
                    target_region,
                    &instance.arn,
                    &instance.identity_store_id,
                )
                .await
                .is_none();
            permissions.push(Permission { action, granted });
        }
        let reason = "Not checked yet: sso:DescribeInstance failed so permission-set support could not be verified.".to_owned();
        for &action in IDENTITY_CENTER_PERMISSION_SET_ACTIONS {
            not_checked.push(NotCheckedPermission {
                action,
                reason: reason.clone(),
            });
        }
    }
}

async fn verify_bedrock_agentcore(
    probe: &impl PermissionProbe,
    permissions: &mut Vec<Permission>,
    not_checked: &mut Vec<NotCheckedPermission>,
) {
    let mut candidate_regions = probe.regions();
    if candidate_regions.is_empty() {
        candidate_regions.push(probe.home_region().to_owned());
    } else if let Some(pos) = candidate_regions
        .iter()
        .position(|region| region == probe.home_region())
    {
        candidate_regions.swap(0, pos);
    }
    let mut supported_region: Option<(String, bool)> = None;
    for region in &candidate_regions {
        match probe
            .probe_bedrock_agentcore(BEDROCK_AGENTCORE_LIST_RUNTIMES_ACTION, region)
            .await
        {
            Ok(RegionalService::NotAvailableInRegion) => continue,
            Ok(RegionalService::Available(())) => {
                supported_region = Some((region.clone(), true));
                break;
            }
            Err(_) => {
                supported_region = Some((region.clone(), false));
                break;
            }
        }
    }

    let Some((target_region, list_granted)) = supported_region else {
        let reason =
            "Not checked: Amazon Bedrock AgentCore is not available in any selected Region."
                .to_owned();
        not_checked.push(NotCheckedPermission {
            action: BEDROCK_AGENTCORE_LIST_RUNTIMES_ACTION,
            reason: reason.clone(),
        });
        for &action in BEDROCK_AGENTCORE_REMAINING_ACTIONS {
            not_checked.push(NotCheckedPermission {
                action,
                reason: reason.clone(),
            });
        }
        return;
    };

    permissions.push(Permission {
        action: BEDROCK_AGENTCORE_LIST_RUNTIMES_ACTION,
        granted: list_granted,
    });
    for &action in BEDROCK_AGENTCORE_REMAINING_ACTIONS {
        match probe.probe_bedrock_agentcore(action, &target_region).await {
            Ok(RegionalService::Available(())) => permissions.push(Permission {
                action,
                granted: true,
            }),
            Ok(RegionalService::NotAvailableInRegion) => not_checked.push(NotCheckedPermission {
                action,
                reason: format!(
                    "Not checked: Amazon Bedrock AgentCore is not available in {target_region}."
                ),
            }),
            Err(_) => permissions.push(Permission {
                action,
                granted: false,
            }),
        }
    }
}

pub(crate) async fn verify_with(
    probe: &impl PermissionProbe,
    cw_settings: &Settings,
) -> VerifyOutcome {
    let mut permissions = Vec::new();
    for action in required_verify_actions() {
        if is_identity_center_action(action) || is_bedrock_agentcore_action(action) {
            continue;
        }
        let granted = probe.probe(action).await.is_none();
        permissions.push(Permission { action, granted });
    }

    let mut not_checked = Vec::new();
    verify_identity_center(probe, &mut permissions, &mut not_checked).await;
    verify_bedrock_agentcore(probe, &mut permissions, &mut not_checked).await;
    let cw_rule_id = rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id;
    let param_name = cw_settings
        .label(CW_APP_CONTROL_PARAMETER.key)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let window_hours =
        test_settings::parse_hours_setting(cw_settings, CW_APP_CONTROL_EVENT_WINDOW_HOURS.key);

    // Probe `ssm:GetParameter` only on the workspace's configured parameter.
    let param_read: Option<Option<String>> = match param_name.as_deref() {
        Some(name) => match probe.probe_ssm_parameter(name).await {
            Ok(value) => {
                permissions.push(Permission {
                    action: SSM_GET_PARAMETER_ACTION,
                    granted: true,
                });
                Some(value)
            }
            Err(_) => {
                permissions.push(Permission {
                    action: SSM_GET_PARAMETER_ACTION,
                    granted: false,
                });
                None
            }
        },
        None => {
            not_checked.push(NotCheckedPermission {
                action: SSM_GET_PARAMETER_ACTION,
                reason: format!(
                    "Not checked yet: {} is not set on {cw_rule_id}'s Settings page.",
                    CW_APP_CONTROL_PARAMETER.key
                ),
            });
            None
        }
    };

    // Probe `logs:FilterLogEvents` on each configured CloudWatch log group derived from the
    // CloudWatch Agent configuration stored in the configured SSM parameter.
    if window_hours.is_none() {
        let reason = if param_name.is_none() {
            format!(
                "Not checked yet: {} and {} are not set on {cw_rule_id}'s Settings page.",
                CW_APP_CONTROL_PARAMETER.key, CW_APP_CONTROL_EVENT_WINDOW_HOURS.key
            )
        } else {
            format!(
                "Not checked yet: {} is not set on {cw_rule_id}'s Settings page.",
                CW_APP_CONTROL_EVENT_WINDOW_HOURS.key
            )
        };
        not_checked.push(NotCheckedPermission {
            action: FILTER_LOG_EVENTS_ACTION,
            reason,
        });
    } else if param_name.is_none() {
        not_checked.push(NotCheckedPermission {
            action: FILTER_LOG_EVENTS_ACTION,
            reason: format!(
                "Not checked yet: {} is not set on {cw_rule_id}'s Settings page, so no CloudWatch log groups are configured to check.",
                CW_APP_CONTROL_PARAMETER.key
            ),
        });
    } else {
        match param_read {
            None => not_checked.push(NotCheckedPermission {
                action: FILTER_LOG_EVENTS_ACTION,
                reason: format!(
                    "Not checked yet: {} could not be read to discover configured CloudWatch log groups.",
                    CW_APP_CONTROL_PARAMETER.key
                ),
            }),
            Some(None) => not_checked.push(NotCheckedPermission {
                action: FILTER_LOG_EVENTS_ACTION,
                reason: format!(
                    "Not checked yet: the configured {} parameter was not found, so no CloudWatch log groups could be read.",
                    CW_APP_CONTROL_PARAMETER.key
                ),
            }),
            Some(Some(raw)) => match collect::cloudwatch_app_control_log_groups(&raw) {
                Some(log_groups) if !log_groups.is_empty() => {
                    let mut all_granted = true;
                    for group in &log_groups {
                        if probe.probe_filter_log_events(group).await.is_some() {
                            all_granted = false;
                        }
                    }
                    permissions.push(Permission {
                        action: FILTER_LOG_EVENTS_ACTION,
                        granted: all_granted,
                    });
                }
                _ => not_checked.push(NotCheckedPermission {
                    action: FILTER_LOG_EVENTS_ACTION,
                    reason: format!(
                        "Not checked yet: no application control CloudWatch log groups were found in {}.",
                        CW_APP_CONTROL_PARAMETER.key
                    ),
                }),
            },
        }
    }

    permissions.sort_unstable_by_key(|permission| permission.action);
    not_checked.sort_unstable_by_key(|permission| permission.action);
    let (missing, health) = verification_health(&permissions);
    VerifyOutcome {
        permissions,
        missing,
        not_checked,
        health,
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/aws/verify",
    operation_id = "verifyAwsConnection",
    request_body = VerifyRequest,
    responses(
        (status = 200, description = "The account the role reaches, the Regions a run reads and each permission the tests use", body = Verification),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No such AWS account is connected to this workspace", body = ApiError),
        (status = 409, description = "The role belongs to another AWS account than the connected one", body = ApiError),
        (status = 500, description = "The result could not be recorded", body = ApiError),
        (status = 502, description = "The role could not be assumed, no Region is set, or the Regions could not be listed", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    payload: Result<Json<VerifyRequest>, JsonRejection>,
) -> Result<Json<Verification>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    let (configs, cw_settings) = {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let configs = accounts::configs(&mut connection, &config)
            .await
            .map_err(errors::database_unavailable)?;
        let settings = test_settings::resolve(
            &mut connection,
            &member.workspace_id,
            &CW_APP_CONTROL_PARAMS,
        )
        .await
        .map_err(errors::database_unavailable)?;
        (configs, settings)
    };
    let several_accounts = configs.len() > 1;
    let account_id = payload.account_id.as_deref().unwrap_or(config.account_id());
    let config = configs
        .into_iter()
        .map(|(config, _)| config)
        .find(|config| config.account_id() == account_id)
        .ok_or_else(errors::not_found)?;
    let session = match Session::open(&config).await {
        Ok(session) => session,
        Err(error) => {
            let change = match error {
                SessionError::AccountMismatch
                | SessionError::AssumeRole(super::source::CallError::Denied) => HealthChange {
                    state: HealthState::Revoked,
                    reason: Some(CoverageReason::MissingPermission),
                },
                _ => HealthChange {
                    state: HealthState::Degraded,
                    reason: Some(CoverageReason::SourceUnavailable),
                },
            };
            record_health(&state, &headers, &member, several_accounts, change).await?;
            return Err(session_error(error));
        }
    };
    let regions = match config.regions() {
        Some(regions) => regions.to_vec(),
        None => session
            .enabled_regions()
            .await
            .map_err(|_| AppError::bad_gateway(ErrorCode::AwsRegionsUnreadable))?,
    };
    if regions.is_empty() {
        return Err(AppError::bad_gateway(ErrorCode::AwsRegionMissing));
    }
    let outcome = verify_with(
        &SessionProbe {
            session: &session,
            regions: &regions,
        },
        &cw_settings,
    )
    .await;
    record_health(&state, &headers, &member, several_accounts, outcome.health).await?;
    Ok(Json(Verification {
        access: member,
        account_id: session.account().to_owned(),
        regions,
        permissions: outcome.permissions,
        missing: outcome.missing,
        not_checked: outcome.not_checked,
        health: outcome.health.state,
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/aws/runs",
    operation_id = "runAwsTests",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its checks replace the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No AWS account is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (aws_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    if connector_inventory::collection_state(&mut tx, &member.workspace_id, Provider::Aws, true)
        .await
        .map_err(errors::database_unavailable)?
        == CollectionState::Disconnected
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::AwsRunInProgress))?;
    let requested_by = member.member_id.clone();
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    tokio::spawn(async move {
        super::run_logged(
            &pool,
            &config,
            &claim,
            deadline,
            Trigger::Manual,
            Some(requested_by.as_str()),
        )
        .await;
    });
    Ok((StatusCode::ACCEPTED, Json(connection)))
}

#[utoipa::path(
    post,
    path = "/api/connectors/aws/schedule",
    operation_id = "scheduleAwsTests",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The updated schedule with the connection", body = Connection),
        (status = 400, description = "Invalid schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No AWS account is connected to this workspace", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    sqlx::query(
        "INSERT INTO aws_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN aws_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(aws_check_schedules.next_due_at,
                            statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours))
                 ELSE statement_timestamp()
             END,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(payload.interval_hours)
    .bind(payload.enabled)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "aws_schedule_configured",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsInspectorFeedRequest)]
pub struct InspectorFeedRequest {
    workspace_id: String,
    member_id: String,
    enabled: bool,
}

/// Turns Amazon Inspector's findings in the vulnerability register on or off. The next run adds
/// them. Turning them off leaves what is in the register as it is.
#[utoipa::path(
    post,
    path = "/api/connectors/aws/inspector-feed",
    operation_id = "setAwsInspectorFeed",
    request_body = InspectorFeedRequest,
    responses(
        (status = 200, description = "The connection with the saved choice", body = Connection),
        (status = 400, description = "The request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No AWS account is connected to this workspace", body = ApiError),
        (status = 500, description = "The choice could not be saved", body = ApiError)
    )
)]
pub async fn set_inspector_feed(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    payload: Result<Json<InspectorFeedRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    vulnerability_feed_setting::set(
        &mut tx,
        &member.workspace_id,
        FeedSource::AmazonInspector,
        payload.enabled,
        &member.member_id,
    )
    .await
    .map_err(errors::database_input)?;
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsAccountRequest)]
pub struct AccountRequest {
    workspace_id: String,
    member_id: String,
    /// What evidence calls the account, at most 80 characters and unique in the workspace.
    name: String,
    /// The read-only role in the account to read; the account ID is the one it names.
    role_arn: String,
    /// The external ID the role's trust policy requires. It is stored and never returned.
    #[serde(default)]
    external_id: String,
    /// The Regions to read; left out or empty reads every Region enabled for the account.
    #[serde(default)]
    regions: Vec<String>,
    /// The ID of a connected account to change; left out, the account is added. An account that is
    /// changed keeps its external ID when none is given, and its results.
    #[serde(default)]
    account_id: Option<String>,
}

/// An account request whose fields have the right shape.
pub(super) struct NewAccount {
    pub(super) account_id: String,
    name: String,
    role_arn: String,
    external_id: String,
    regions: Option<Vec<String>>,
}

impl NewAccount {
    pub(super) fn read(
        name: &str,
        role_arn: &str,
        external_id: &str,
        regions: &[String],
    ) -> Option<Self> {
        let role_arn = role_arn.trim().to_owned();
        let external_id = external_id.trim().to_owned();
        let mut regions: Vec<String> = regions
            .iter()
            .map(|region| region.trim().to_owned())
            .collect();
        regions.sort();
        regions.dedup();
        let shaped = role_arn.len() <= ROLE_ARN_MAX
            && role_arn.bytes().all(|byte| byte.is_ascii_graphic())
            && super::external_id_shape(&external_id)
            && regions.len() <= REGIONS_MAX
            && regions.iter().all(|region| super::region_shape(region));
        if !shaped {
            return None;
        }
        Some(Self {
            account_id: super::role_account(&role_arn)?.to_owned(),
            name: validation::person_name(name, accounts::NAME_MAX)?,
            role_arn,
            external_id,
            regions: (!regions.is_empty()).then_some(regions),
        })
    }

    /// The settings that read the account.
    pub(super) fn config(&self, connection: &Config) -> Config {
        connection.for_role(
            &self.account_id,
            Some(&self.name),
            &self.role_arn,
            &self.external_id,
            self.regions.clone(),
        )
    }
}

/// The longest role ARN STS AssumeRole takes.
/// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
pub(super) const ROLE_ARN_MAX: usize = 2048;
/// More Regions than AWS has, so a request cannot name an unbounded list.
const REGIONS_MAX: usize = 60;

/// The external ID saved for a connected account that is changed without a new one.
async fn saved_external_id(
    connection: &mut PgConnection,
    config: &Config,
    account_id: &str,
) -> Result<String, AppError> {
    accounts::added(connection, config)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .find(|current| current.account_id == account_id)
        .map(|current| current.external_id)
        .ok_or_else(errors::not_found)
}

/// Refuses an account that is connected already, a name in use and one account too many; for a
/// change, an account that is not connected and a name another account has.
async fn room_for(
    connection: &mut PgConnection,
    config: &Config,
    account: &NewAccount,
    changes: bool,
) -> Result<(), AppError> {
    let mut added = accounts::added(connection, config)
        .await
        .map_err(errors::database_unavailable)?;
    if changes {
        let connected = added.len();
        added.retain(|current| current.account_id != account.account_id);
        if added.len() == connected {
            return Err(errors::not_found());
        }
    }
    if account.account_id == config.account_id()
        || added
            .iter()
            .any(|current| current.account_id == account.account_id)
    {
        return Err(errors::conflict(ErrorCode::AwsAccountAlreadyConnected));
    }
    if added
        .iter()
        .any(|current| current.name.to_lowercase() == account.name.to_lowercase())
    {
        return Err(errors::conflict(ErrorCode::AwsAccountNameTaken));
    }
    if !changes && added.len() >= accounts::ADDED_ACCOUNTS_MAX {
        return Err(errors::conflict(ErrorCode::AwsAccountLimitReached));
    }
    Ok(())
}

pub(super) async fn require_connected(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), AppError> {
    if connector_inventory::collection_state(connection, workspace, Provider::Aws, true)
        .await
        .map_err(errors::database_unavailable)?
        == CollectionState::Disconnected
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/connectors/aws/accounts",
    operation_id = "addAwsAccount",
    request_body = AccountRequest,
    responses(
        (status = 200, description = "The account is connected or changed; the next run, due now, reads it with the others", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No AWS account is connected to this workspace, or not the one to change", body = ApiError),
        (status = 409, description = "The account is already connected (aws_account_already_connected), another account has the name (aws_account_name_taken), the workspace has as many accounts as it may add (aws_account_limit_reached), the role belongs to another account (aws_account_mismatch), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The account could not be saved", body = ApiError),
        (status = 502, description = "The role could not be assumed, or no Region is set to sign in to", body = ApiError)
    )
)]
pub async fn add_account(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    payload: Result<Json<AccountRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(mut payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    let changed = payload.account_id.take();
    let changes = changed.is_some();
    if let Some(account_id) = &changed
        && payload.external_id.trim().is_empty()
    {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        payload.external_id = saved_external_id(&mut connection, &config, account_id).await?;
    }
    let account = NewAccount::read(
        &payload.name,
        &payload.role_arn,
        &payload.external_id,
        &payload.regions,
    )
    .ok_or_else(errors::invalid)?;
    if changed.is_some_and(|account_id| account_id != account.account_id) {
        return Err(errors::conflict(ErrorCode::AwsAccountMismatch));
    }
    {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        require_connected(&mut connection, &member.workspace_id).await?;
        room_for(&mut connection, &config, &account, changes).await?;
    }
    // Only a role that opens the account it names is saved.
    Session::open(&account.config(&config))
        .await
        .map_err(session_error)?;
    save_opened(&state, &headers, member, &config, &[account], changes)
        .await
        .map(Json)
}

/// Saves accounts whose roles opened, all or none, and makes one run that reads them due. With
/// `changes` they are connected already and only how they are read changes.
pub(super) async fn save_opened(
    state: &AppState,
    headers: &HeaderMap,
    member: Member,
    config: &Config,
    opened: &[NewAccount],
    changes: bool,
) -> Result<Connection, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, &member).await?;
    let scheduled = schedule_on(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    // Locks the schedule row, as a run does while it stores, so a run sees the account whole.
    schedule::read_after_save(
        &mut tx,
        Provider::Aws,
        &member.workspace_id,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    require_connected(&mut tx, &member.workspace_id).await?;
    for account in opened {
        room_for(&mut tx, config, account, changes).await?;
        if changes {
            change_account(&mut tx, &member, account).await
        } else {
            save_account(&mut tx, &member, account).await
        }
        .map_err(errors::database_input)?;
    }
    // The first account added also turns on a schedule nobody had set.
    if !scheduled
        && schedule_on(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
    {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "aws_schedule_configured",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let connection = read_connection(&mut tx, Some(config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(connection)
}

/// Whether AWS tests run on a schedule.
async fn schedule_on(connection: &mut PgConnection, workspace: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM aws_check_schedules WHERE workspace_id = $1 AND enabled)",
    )
    .bind(workspace)
    .fetch_one(connection)
    .await
}

/// Saves how a connected account is read. It is the same account, so its results stay.
async fn change_account(
    connection: &mut PgConnection,
    member: &Member,
    account: &NewAccount,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE aws_accounts SET name = $3, role_arn = $4, external_id = $5, regions = $6
         WHERE workspace_id = $1 AND account_id = $2 AND removed_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&account.account_id)
    .bind(&account.name)
    .bind(&account.role_arn)
    .bind(&account.external_id)
    .bind(&account.regions)
    .execute(&mut *connection)
    .await?;
    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        "connector_settings_saved",
        None,
    )
    .await
}

/// Saves an account and marks its listing in the latest collection as not read, so a custom test
/// does not pass on the other accounts alone. An account connected again keeps its earlier tasks open for a new run to close.
async fn save_account(
    connection: &mut PgConnection,
    member: &Member,
    account: &NewAccount,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO aws_accounts
             (workspace_id, account_id, name, role_arn, external_id, regions, added_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, account_id) DO UPDATE SET
             name = EXCLUDED.name, role_arn = EXCLUDED.role_arn,
             external_id = EXCLUDED.external_id, regions = EXCLUDED.regions,
             added_by_member_id = EXCLUDED.added_by_member_id, added_at = EXCLUDED.added_at,
             removed_by_member_id = NULL, removed_at = NULL",
    )
    .bind(&member.workspace_id)
    .bind(&account.account_id)
    .bind(&account.name)
    .bind(&account.role_arn)
    .bind(&account.external_id)
    .bind(&account.regions)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await?;
    accounts::forget_removal(connection, &member.workspace_id, &account.account_id).await?;
    sqlx::query(
        "INSERT INTO asset_syncs (workspace_id, provider, source, kind, attempted_at, complete)
         SELECT $1, 'aws', $2, 'system',
                COALESCE(max(attempted_at), statement_timestamp()), false
         FROM asset_syncs WHERE workspace_id = $1 AND provider = 'aws' AND kind = 'system'
         ON CONFLICT (workspace_id, provider, source, kind) DO UPDATE
         SET attempted_at = EXCLUDED.attempted_at, complete = false",
    )
    .bind(&member.workspace_id)
    .bind(&account.account_id)
    .execute(&mut *connection)
    .await?;
    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        "aws_account_added",
        None,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/api/connectors/aws/accounts/{accountId}/remove",
    operation_id = "removeAwsAccount",
    params(("accountId" = String, Path, description = "The 12-digit ID of an account added beside the connection's own")),
    request_body = OperatorRequest,
    responses(
        (status = 200, description = "The account is no longer read; its recorded evidence stays and its last results stop counting", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No such account was added to this workspace", body = ApiError),
        (status = 500, description = "The account could not be removed", body = ApiError)
    )
)]
pub async fn remove_account(
    State(state): State<AppState>,
    aws: Aws,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(account_id) = path.map_err(|_| errors::not_found())?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = config_for(&aws, &member).ok_or_else(errors::not_found)?;
    if !drop_account(&mut tx, &config, &member, &account_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

/// Whether the latest run of every connected account read it whole.
async fn every_account_read(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<bool, sqlx::Error> {
    for account in accounts::connected(connection, config).await? {
        let complete: Option<bool> = sqlx::query_scalar(
            "SELECT complete FROM aws_runs
             WHERE workspace_id = $1 AND account_id = $2
               AND ($3::timestamptz IS NULL OR started_at >= $3)
             ORDER BY id DESC LIMIT 1",
        )
        .bind(config.workspace())
        .bind(&account.account_id)
        .bind(account.added_at)
        .fetch_optional(&mut *connection)
        .await?;
        if complete != Some(true) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Stops reading an added account. Its recorded evidence, runs and tasks stay; its last results
/// stop counting, its resources read as not seen, and an open task on it can be closed without
/// proof. False when no such account is connected.
async fn drop_account(
    connection: &mut PgConnection,
    config: &Config,
    member: &Member,
    account_id: &str,
) -> Result<bool, sqlx::Error> {
    let workspace = member.workspace_id.as_str();
    // The schedule row first, as a run does while it stores. The remaining accounts are read again
    // now, so a test that waited for the removed account does not wait for the next due time.
    sqlx::query(
        "UPDATE aws_check_schedules SET next_due_at = statement_timestamp()
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .execute(&mut *connection)
    .await?;
    sqlx::query("SELECT 1 FROM aws_check_schedules WHERE workspace_id = $1 FOR UPDATE")
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    if account_id == config.account_id()
        || !accounts::stop_reading(connection, workspace, &member.member_id, account_id).await?
    {
        return Ok(false);
    }
    // Without a schedule no run follows, so a gap only the removed account caused ends here.
    if health::current(connection, workspace, Provider::Aws).await? == HealthState::Degraded
        && every_account_read(connection, config).await?
    {
        health::record_change(
            connection,
            workspace,
            Provider::Aws,
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            },
        )
        .await?;
    }
    Ok(true)
}
