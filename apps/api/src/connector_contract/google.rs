//! Google Directory 2-Step Verification rule on the connector contract.

use chrono::{DateTime, Utc};
use open_compliance_api::google_workspace::{
    self as directory, AccountObservation, READ_SCOPE, RULE_VERSION, Scope, SourceError,
};
use serde::Deserialize;
use sqlx::{PgPool, types::Json};

use super::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
    Provider, RuleIdentity, Target,
    health::{HealthChange, HealthState},
    store,
};

pub(crate) const RULE: RuleIdentity = RuleIdentity {
    id: "google-workspace.selected-super-admin-2sv",
    version: RULE_VERSION,
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE],
    check_prefix: "google-directory-2sv",
    record_addressed: true,
    title: "Super admin 2-Step Verification",
    statement: "Every selected super admin account must be active, enrolled in 2-Step Verification and have it enforced.",
};

const COLLECTOR_VERSION: &str = "google-directory-collector@1";
const SOURCE: &str = "Google Admin SDK Directory API";

fn reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::Configuration | SourceError::Unavailable | SourceError::InvalidResponse => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Health after a run. A credential refused before any account was read is
/// revoked; a refusal or failure part-way through degrades the connection.
pub(crate) fn health(error: Option<SourceError>, observed_any: bool) -> HealthChange {
    match error {
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        Some(SourceError::Authentication) if !observed_any => HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(reason(error)),
        },
    }
}

pub(crate) fn result(
    scope: &Scope,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    observations: &[AccountObservation],
    error: Option<SourceError>,
) -> CheckResult {
    let coverage = match error {
        None => Coverage::complete(),
        Some(error) => Coverage::interrupted(!observations.is_empty(), reason(error)),
    };
    let evaluated = match directory::evaluate(scope, observations).outcome {
        directory::Outcome::Passed => Outcome::Passed,
        directory::Outcome::Failed => Outcome::Failed,
        directory::Outcome::InsufficientEvidence => Outcome::InsufficientEvidence,
    };
    let customer = scope.customer_id();
    let facts = observations
        .iter()
        .map(|account| Observation {
            key: format!("account-{}", account.user_id),
            label: "Selected super admin account".to_owned(),
            detail: account_detail(account),
            source: format!("{SOURCE}, user {}", account.user_id),
            observed_at: finished_at,
        })
        .collect();
    CheckResult::new(
        Collection {
            rule: RULE,
            target: Target {
                id: customer.to_owned(),
                name: format!("Google Workspace {customer}"),
            },
            run: CollectionRun {
                requested_scope: scope.user_ids().to_vec(),
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        facts,
        format!(
            "2-Step Verification for {} selected super admin accounts in Google Workspace {customer}.",
            scope.user_ids().len()
        ),
    )
}

fn account_detail(account: &AccountObservation) -> String {
    let status = if account.suspended {
        "suspended"
    } else if account.archived {
        "archived"
    } else {
        "active"
    };
    let role = if account.super_admin {
        "super admin"
    } else {
        "not a super admin"
    };
    let enrolled = if account.enrolled {
        "enrolled"
    } else {
        "not enrolled"
    };
    let enforced = if account.enforced {
        "enforced"
    } else {
        "not enforced"
    };
    format!("The account is {status} and {role}. 2-Step Verification is {enrolled} and {enforced}.")
}

/// Fields of a stored v1 receipt needed to replay it through the contract.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    customer_id: String,
    selected_user_ids: Vec<String>,
    source_error: Option<SourceError>,
    observations: Vec<AccountObservation>,
}

/// Records a check for every stored Google receipt that has none. Receipts stay
/// as they are, so their exports and offline verification are unchanged.
pub(crate) async fn record_stored_runs(pool: &PgPool) -> Result<(), sqlx::Error> {
    let runs = sqlx::query_as::<_, (i64, String, DateTime<Utc>, Json<serde_json::Value>)>(
        "SELECT id, workspace_id, recorded_at, receipt FROM google_directory_runs
         WHERE check_id IS NULL ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    for (id, workspace, recorded_at, receipt) in runs {
        let Some((scope, receipt)) =
            serde_json::from_value::<Receipt>(receipt.0)
                .ok()
                .and_then(|receipt| {
                    Scope::new(
                        receipt.customer_id.clone(),
                        receipt.selected_user_ids.clone(),
                    )
                    .ok()
                    .map(|scope| (scope, receipt))
                })
        else {
            tracing::warn!(run = id, "Stored Google Directory receipt has no check");
            continue;
        };
        let result = result(
            &scope,
            recorded_at,
            recorded_at,
            &receipt.observations,
            receipt.source_error,
        );
        let mut tx = pool.begin().await?;
        match store::record(&mut tx, &workspace, &result).await {
            Ok(check_id) => {
                sqlx::query(
                    "UPDATE google_directory_runs SET check_id = $3
                     WHERE workspace_id = $1 AND id = $2 AND check_id IS NULL",
                )
                .bind(&workspace)
                .bind(id)
                .bind(&check_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
            }
            Err(_) => {
                tracing::warn!(run = id, "Stored Google Directory receipt has no check");
            }
        }
    }
    Ok(())
}
