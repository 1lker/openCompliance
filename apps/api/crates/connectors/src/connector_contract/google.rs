//! The Google Directory 2-Step Verification rule on the connector contract: the administrator
//! roster version every collection records, and the earlier selected-list version that stored
//! receipts still replay through.

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    self as directory, AccountObservation, DIRECTORY_SCOPES, READ_SCOPE, RULE_VERSION, Scope,
    SourceError,
    admins::{self, Difference, DifferenceKind},
};
use serde::Deserialize;
use sqlx::{PgPool, types::Json};

use super::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
    Provider, RuleIdentity, Target,
    health::{HealthChange, HealthState},
    store,
};

pub const RULE: RuleIdentity = RuleIdentity {
    id: "google-workspace.selected-super-admin-2sv",
    version: RULE_VERSION,
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE],
    check_prefix: "google-directory-2sv",
    record_addressed: true,
    title: "Super admin 2-Step Verification",
    statement: "Every selected super admin account must be active, enrolled in 2-Step Verification and have it enforced.",
};

/// The current version of [`RULE`]: the confirmed administrator roster replaces the selected
/// list, and enrollment and enforcement are recorded as separate parts.
pub const ADMIN_RULE: RuleIdentity = RuleIdentity {
    id: RULE.id,
    version: admins::RULE_VERSION,
    provider: Provider::GoogleWorkspace,
    permissions: &DIRECTORY_SCOPES,
    check_prefix: "google-admin-2sv",
    record_addressed: true,
    title: "Administrator 2-Step Verification",
    statement: "Every account in the confirmed Google Workspace administrator roster must be enrolled in 2-Step Verification and have it enforced. Suspended and archived administrators are reported separately.",
};

const COLLECTOR_VERSION: &str = "google-directory-collector@1";
const ADMIN_COLLECTOR_VERSION: &str = "google-directory-admin-collector@1";
const SOURCE: &str = "Google Admin SDK Directory API";

/// Keep a bounded, all-or-nothing list. Only opaque source IDs are shown, never
/// account names, addresses, policy queries or alert contents.
pub(super) struct Failures(Option<Vec<super::FailingResource>>);

impl Failures {
    pub(super) fn new(complete: bool) -> Self {
        Self(complete.then(Vec::new))
    }

    pub(super) fn invalidate(&mut self) {
        self.0 = None;
    }

    pub(super) fn add(&mut self, kind: &str, id: &str, name: Option<&str>) {
        let Some(items) = &mut self.0 else {
            return;
        };
        if items.len() >= super::FAILING_RESOURCES_MAX
            || id.is_empty()
            || kind.len() + 1 + id.len() > 256
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            self.invalidate();
            return;
        }
        let key = format!("{kind}/{id}");
        items.push(super::FailingResource::named_or_id(key.clone(), name, &key));
    }

    pub(super) fn attach(self, workspace: &str, result: CheckResult) -> CheckResult {
        super::portable::without_unfit_resources(workspace, result.with_failing_resources(self.0))
    }
}

pub(super) fn reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::Configuration
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Health after a run. A credential refused before any account was read is
/// revoked; a refusal or failure part-way through degrades the connection.
pub fn health(error: Option<SourceError>, observed_any: bool) -> HealthChange {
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

/// What one administrator collection established, before it is stored.
pub struct AdminAssessment {
    pub result: CheckResult,
    pub evaluation: admins::Evaluation,
}

/// The administrator rule over one collection. Coverage is complete only when discovery and
/// every account read finished and the roster has no open difference.
pub fn admin_result(
    workspace: &str,
    customer: &str,
    expected: &[String],
    collection: &admins::Collection,
    differences: &[Difference],
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> AdminAssessment {
    let accounts = collection.accounts.as_deref().unwrap_or_default();
    let observed_any = !accounts.is_empty()
        || collection
            .administrators
            .as_ref()
            .is_ok_and(|found| !found.is_empty());
    let mut coverage = Coverage::complete();
    for error in [
        &collection.administrators.as_ref().err(),
        &collection.accounts.as_ref().err(),
    ]
    .into_iter()
    .flatten()
    {
        coverage = coverage.and(observed_any, reason(**error));
    }
    if !differences.is_empty() {
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
    }
    let complete = coverage.state() == super::CoverageState::Complete;
    let evaluation = admins::evaluate(customer, expected, accounts, complete);
    // A failed account read has its own reason above; here Google answered without the account.
    if collection.accounts.is_ok() && !evaluation.unread.is_empty() {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    let evaluated = match evaluation.outcome {
        directory::Outcome::Passed => Outcome::Passed,
        directory::Outcome::Failed => Outcome::Failed,
        directory::Outcome::InsufficientEvidence => Outcome::InsufficientEvidence,
    };
    let none_read = !evaluation.unread.is_empty();
    let part = |key: &str, label: &str, part: admins::Part, verb: &str| Observation {
        key: key.to_owned(),
        label: label.to_owned(),
        // With nobody confirmed in the roster nothing was looked at, which is not a failed part.
        detail: if part.total == 0 {
            if expected.is_empty() {
                "No administrator is confirmed in the roster yet, so this part was not checked."
            } else if !none_read {
                "Every administrator in the roster is suspended or archived, so this part was not checked."
            } else {
                "No roster administrator's settings could be read, so this part was not checked."
            }
            .to_owned()
        } else {
            format!(
                "{} of {} active administrators in the roster {verb}. This part {}.",
                part.satisfied,
                part.total,
                if part.passed() {
                    "passed"
                } else {
                    "did not pass"
                }
            )
        },
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    };
    let mut facts = vec![
        part(
            "enrollment",
            "2-Step Verification enrollment",
            evaluation.enrollment,
            "are enrolled",
        ),
        part(
            "enforcement",
            "2-Step Verification enforcement",
            evaluation.enforcement,
            "have it enforced",
        ),
    ];
    facts.extend(
        accounts
            .iter()
            .filter(|account| expected.contains(&account.user_id))
            .map(|account| Observation {
                key: format!("account-{}", account.user_id),
                label: "Administrator in the roster".to_owned(),
                detail: account_detail(account),
                source: format!("{SOURCE}, user {}", account.user_id),
                observed_at: finished_at,
            }),
    );
    facts.extend(differences.iter().map(|difference| {
        Observation {
            key: format!("roster-{}", difference.user_id),
            label: "Roster difference".to_owned(),
            detail: match difference.kind {
                DifferenceKind::New => "New administrator, not yet in roster.",
                DifferenceKind::Removed => "Removed: no longer holds an administrator role.",
                DifferenceKind::Unexpected => "Unexpected administrator, not in roster.",
            }
            .to_owned(),
            source: format!("{SOURCE} role assignments, user {}", difference.user_id),
            observed_at: finished_at,
        }
    }));
    if matches!(
        collection.administrators,
        Err(SourceError::ResponseTooLarge)
    ) || matches!(collection.accounts, Err(SourceError::ResponseTooLarge))
    {
        facts.push(Observation {
            key: "response-too-large".to_owned(),
            label: "Response exceeded size limit".to_owned(),
            detail: open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    let mut requested_scope = vec![customer.to_owned()];
    requested_scope.extend(expected.iter().cloned());
    let result = CheckResult::new(
        Collection {
            rule: ADMIN_RULE,
            target: Target {
                id: customer.to_owned(),
                name: format!("Google Workspace {customer}"),
            },
            run: CollectionRun {
                requested_scope,
                window_from: None,
                as_of: finished_at,
                collector_version: ADMIN_COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        facts,
        format!(
            "2-Step Verification for the {} administrators in the confirmed roster of Google Workspace {customer}.",
            expected.len()
        ),
    );
    let mut failures = Failures::new(complete && evaluation.unread.is_empty());
    for account in accounts {
        if account.customer_id == customer
            && expected.contains(&account.user_id)
            && !account.suspended
            && !account.archived
            && (!account.enrolled || !account.enforced)
        {
            failures.add(
                "google-user",
                &account.user_id,
                account.primary_email.as_deref(),
            );
        }
    }
    let result = failures.attach(workspace, result);
    AdminAssessment { result, evaluation }
}

pub fn result(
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
    let mut facts: Vec<Observation> = observations
        .iter()
        .map(|account| Observation {
            key: format!("account-{}", account.user_id),
            label: "Selected super admin account".to_owned(),
            detail: account_detail(account),
            source: format!("{SOURCE}, user {}", account.user_id),
            observed_at: finished_at,
        })
        .collect();
    if error == Some(SourceError::ResponseTooLarge) {
        facts.push(Observation {
            key: "response-too-large".to_owned(),
            label: "Response exceeded size limit".to_owned(),
            detail: open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    let mut failures = Failures::new(error.is_none());
    for account in observations {
        if !account.enrolled || !account.enforced {
            failures.add(
                "google-user",
                &account.user_id,
                account.primary_email.as_deref(),
            );
        }
    }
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
    .with_failing_resources(failures.0)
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
pub async fn record_stored_runs(pool: &PgPool) -> Result<(), sqlx::Error> {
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
        let result = super::portable::without_unfit_resources(&workspace, result);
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

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON;
    use open_compliance_google_workspace::{Scope, SourceError, admins};

    use super::{admin_result, result};
    use crate::connector_contract::{CoverageReason, Outcome};

    #[test]
    fn response_too_large_records_deployment_limit_reason_in_google_results() {
        let now = Utc::now();
        let admin = admin_result(
            "northwind",
            "C0123abcd",
            &["u-1".to_owned()],
            &admins::Collection {
                administrators: Err(SourceError::ResponseTooLarge),
                accounts: Err(SourceError::ResponseTooLarge),
            },
            &[],
            now,
            now,
        );
        assert_eq!(admin.result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            admin.result.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable]
        );
        assert!(
            admin
                .result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(RESPONSE_TOO_LARGE_REASON))
        );

        let scope = Scope::new("C0123abcd".to_owned(), vec!["u-1".to_owned()]).unwrap();
        let account = super::AccountObservation {
            user_id: "u-1".to_owned(),
            customer_id: "C0123abcd".to_owned(),
            super_admin: true,
            suspended: false,
            archived: false,
            enrolled: false,
            enforced: false,
            primary_email: None,
            name: None,
        };
        let selected = result(&scope, now, now, std::slice::from_ref(&account), None);
        assert_eq!(selected.failing_resources()[0].id, "google-user/u-1");
        let mut collection = admins::Collection {
            administrators: Err(SourceError::ResponseTooLarge),
            accounts: Ok(vec![account]),
        };
        let assess = |collection: &admins::Collection| {
            admin_result(
                "northwind",
                scope.customer_id(),
                scope.user_ids(),
                collection,
                &[],
                now,
                now,
            )
            .result
        };
        let partial = assess(&collection);
        assert_eq!(partial.outcome(), Outcome::Failed);
        assert!(partial.failing_resources().is_empty());
        collection.administrators = Ok(vec![admins::Administrator {
            user_id: "u-1".to_owned(),
            super_admin: true,
            delegated: false,
            via_group: false,
        }]);
        assert_eq!(
            assess(&collection).failing_resources(),
            selected.failing_resources()
        );

        let selected = result(&scope, now, now, &[], Some(SourceError::ResponseTooLarge));
        assert_eq!(selected.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            selected.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable]
        );
        assert!(
            selected
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(RESPONSE_TOO_LARGE_REASON))
        );
    }
}
