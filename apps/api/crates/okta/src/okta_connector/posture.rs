//! The six checks on the whole org, beside the administrator multi-factor rule: password policies,
//! session limits, multi-factor for every user ([`policies`]), unused accounts and the number of
//! super administrators ([`accounts`]), and the accounts of people who left ([`leavers`]).
//!
//! They need no scope beyond the four `okta.admin-mfa` already asks for. Each part of the org is
//! read on its own: a part that was refused or stopped early makes only the checks that need it
//! insufficient evidence, never a pass. Every check is a pure function of the recorded inputs and
//! settings, so a record replays offline.

pub mod accounts;
pub mod leavers;
pub mod policies;

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgConnection;
use tokio::time::Instant;

use super::{
    client::{AccessToken, Okta},
    rules::{self, Engine, SourceError, coverage_reason},
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, FailingResource, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::CatalogRule,
        portable::{self, Judge, Judged},
    },
    hr_roster::Latest,
    test_settings::{self, Parameter, RuleParameterInput, RuleParameters, Settings},
};

pub(crate) const SOURCE: &str = "Okta Management API";
const COLLECTOR_VERSION: &str = "okta-posture-collector@1";
/// How long these reads may take, below the 180 s run lease, so that a long user listing cannot
/// keep the run from recording `okta.admin-mfa`.
const BUDGET: Duration = Duration::from_secs(120);

pub const RULES: [RuleIdentity; 6] = [
    policies::USERS_MFA,
    policies::PASSWORD,
    policies::SESSION,
    accounts::INACTIVE,
    accounts::SUPER_ADMINS,
    leavers::LEAVERS,
];

/// Earlier versions whose records still replay.
pub const HISTORICAL_RULES: [RuleIdentity; 1] = [policies::PASSWORD_V1];

pub const CATALOG: [CatalogRule; 6] = [
    policies::USERS_MFA_CATALOG,
    policies::PASSWORD_CATALOG,
    policies::SESSION_CATALOG,
    accounts::INACTIVE_CATALOG,
    accounts::SUPER_ADMINS_CATALOG,
    leavers::LEAVERS_CATALOG,
];

pub const PARAMETERS: [RuleParameters; 5] = [
    policies::PASSWORD_PARAMETERS,
    policies::SESSION_PARAMETERS,
    accounts::INACTIVE_PARAMETERS,
    accounts::SUPER_ADMINS_PARAMETERS,
    leavers::LEAVERS_PARAMETERS,
];

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    policies::PASSWORD_INPUTS[0],
    policies::PASSWORD_INPUTS[1],
    policies::PASSWORD_INPUTS[2],
    policies::SESSION_INPUTS[0],
    policies::SESSION_INPUTS[1],
    accounts::INACTIVE_INPUT,
    accounts::SUPER_ADMINS_INPUT,
];

pub const JUDGES: [Judge; 7] = [
    Judge {
        rule_id: policies::USERS_MFA.id,
        rule_version: policies::USERS_MFA.version,
        judge: policies::judge_users_mfa,
    },
    Judge {
        rule_id: policies::PASSWORD.id,
        rule_version: policies::PASSWORD.version,
        judge: policies::judge_password,
    },
    Judge {
        rule_id: policies::PASSWORD_V1.id,
        rule_version: policies::PASSWORD_V1.version,
        judge: policies::judge_password_v1,
    },
    Judge {
        rule_id: policies::SESSION.id,
        rule_version: policies::SESSION.version,
        judge: policies::judge_session,
    },
    Judge {
        rule_id: accounts::INACTIVE.id,
        rule_version: accounts::INACTIVE.version,
        judge: accounts::judge_inactive,
    },
    Judge {
        rule_id: accounts::SUPER_ADMINS.id,
        rule_version: accounts::SUPER_ADMINS.version,
        judge: accounts::judge_super_admins,
    },
    Judge {
        rule_id: leavers::LEAVERS.id,
        rule_version: leavers::LEAVERS.version,
        judge: leavers::judge,
    },
];

/// The settings each check judges with, read before the run.
pub struct RuleSettings {
    pub password: Settings,
    pub session: Settings,
    pub inactive: Settings,
    pub super_admins: Settings,
    pub leavers: Settings,
}

impl RuleSettings {
    /// Every setting at its default or unset, as in a workspace that set nothing.
    pub fn defaults() -> Self {
        Self {
            password: Settings::defaults(policies::PASSWORD_PARAMETERS.parameters),
            session: Settings::defaults(policies::SESSION_PARAMETERS.parameters),
            inactive: Settings::defaults(accounts::INACTIVE_PARAMETERS.parameters),
            super_admins: Settings::defaults(accounts::SUPER_ADMINS_PARAMETERS.parameters),
            leavers: Settings::defaults(leavers::LEAVERS_PARAMETERS.parameters),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            password: test_settings::resolve(connection, workspace, &policies::PASSWORD_PARAMETERS)
                .await?,
            session: test_settings::resolve(connection, workspace, &policies::SESSION_PARAMETERS)
                .await?,
            inactive: test_settings::resolve(connection, workspace, &accounts::INACTIVE_PARAMETERS)
                .await?,
            super_admins: test_settings::resolve(
                connection,
                workspace,
                &accounts::SUPER_ADMINS_PARAMETERS,
            )
            .await?,
            leavers: test_settings::resolve(connection, workspace, &leavers::LEAVERS_PARAMETERS)
                .await?,
        })
    }
}

/// What one run read for these checks. Each part is whole, or the reason it is not.
pub struct Readings {
    pub users: Result<Vec<accounts::User>, SourceError>,
    pub passwords: Result<policies::Passwords, SourceError>,
    pub sessions: Result<policies::Sessions, SourceError>,
    /// The rules of the app sign-in policies, read only on Identity Engine and only when the
    /// session rules do not hold everyone to a second factor.
    pub apps: Option<Result<policies::Apps, SourceError>>,
    pub engine: Option<Engine>,
}

impl Readings {
    /// Nothing was read, for one reason.
    pub fn unread(error: SourceError) -> Self {
        Self {
            users: Err(error),
            passwords: Err(error),
            sessions: Err(error),
            apps: None,
            engine: None,
        }
    }
}

impl Okta {
    pub(super) async fn posture(
        &self,
        token: &AccessToken,
        engine: Option<Engine>,
        deadline: Instant,
    ) -> Readings {
        let deadline = deadline.min(Instant::now() + BUDGET);
        let granted = |scope: &str| token.granted.iter().any(|item| item == scope);
        let users = async {
            if granted(rules::USERS_SCOPE) {
                self.sign_in_users(token, deadline).await
            } else {
                Err(SourceError::ScopeDenied)
            }
        };
        let policies = async {
            if granted(rules::POLICIES_SCOPE) && granted(rules::GROUPS_SCOPE) {
                self.sign_in_policies(token, engine, deadline).await
            } else {
                Readings::unread(SourceError::ScopeDenied)
            }
        };
        let (users, policies) = tokio::join!(users, policies);
        Readings { users, ..policies }
    }
}

/// The run a check belongs to.
pub struct Run<'a> {
    pub workspace: &'a str,
    pub org: &'a str,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

/// What one check established, before it is recorded.
#[derive(Clone)]
pub(super) struct Verdict {
    pub coverage: Coverage,
    pub outcome: Outcome,
    pub facts: Vec<Observation>,
    pub description: String,
    pub judged: serde_json::Value,
    /// Every resource the check failed on; `None` when a failure names none.
    pub failing: Option<Vec<FailingResource>>,
    pub blocking: Vec<&'static str>,
    /// Settings a pass rests on although Okta does not report their value.
    pub entered: Vec<&'static str>,
}

impl Run<'_> {
    pub(super) fn fact(
        &self,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
    ) -> Observation {
        Observation {
            key: key.into(),
            label: label.into(),
            detail: detail.into(),
            source: SOURCE.to_owned(),
            observed_at: self.finished_at,
        }
    }

    pub(super) fn collection(&self, rule: RuleIdentity, coverage: Coverage) -> Collection {
        Collection {
            rule,
            target: Target {
                id: self.org.to_owned(),
                name: format!("Okta {}", self.org),
            },
            run: CollectionRun {
                requested_scope: vec![self.org.to_owned()],
                window_from: None,
                as_of: self.finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    pub(super) fn record(
        &self,
        rule: RuleIdentity,
        settings: &Settings,
        verdict: Verdict,
    ) -> CheckResult {
        CheckResult::new(
            self.collection(rule, verdict.coverage),
            verdict.outcome,
            verdict.facts,
            verdict.description,
        )
        .with_settings(settings.clone())
        .with_judged(verdict.judged)
        .with_failing_resources(verdict.failing)
        .with_blocking_settings(verdict.blocking)
        .with_entered_settings(verdict.entered)
    }

    /// [`Self::record`] with one fact for each item after the verdict's own, the most important
    /// first. Items the export has no room for are counted instead of listed, and so many failing
    /// resources that they alone fill it are left out, which no exception can then cover.
    pub(super) fn record_items(
        &self,
        rule: RuleIdentity,
        settings: &Settings,
        verdict: Verdict,
        items: &[Observation],
    ) -> CheckResult {
        let build = |kept: usize, failing: Option<&Vec<FailingResource>>| {
            let mut verdict = Verdict {
                failing: failing.cloned(),
                ..verdict.clone()
            };
            verdict.facts.extend(items.iter().take(kept).cloned());
            if kept < items.len() {
                verdict.facts.push(self.fact(
                    "not-listed",
                    "Not listed",
                    format!(
                        "{} more are left out so the record fits in one export.",
                        items.len() - kept
                    ),
                ));
            }
            self.record(rule, settings, verdict)
        };
        let failing = verdict
            .failing
            .as_ref()
            .filter(|_| portable::fits(self.workspace, &build(0, verdict.failing.as_ref())));
        portable::fit_check(self.workspace, items.len(), |kept| build(kept, failing))
    }

    /// A check whose source was not read in full: insufficient evidence that says why.
    pub(super) fn unread(
        &self,
        rule: RuleIdentity,
        settings: &Settings,
        error: SourceError,
        what: &str,
    ) -> CheckResult {
        self.record(
            rule,
            settings,
            Verdict {
                coverage: Coverage::interrupted(false, coverage_reason(error)),
                outcome: Outcome::InsufficientEvidence,
                facts: vec![self.fact("summary", "Not read", error_detail(error, rule, what))],
                description: format!("{what} of Okta {} could not be read in full.", self.org),
                judged: json(&None::<()>),
                failing: None,
                blocking: Vec::new(),
                entered: Vec::new(),
            },
        )
    }
}

fn error_detail(error: SourceError, rule: RuleIdentity, what: &str) -> String {
    let why = match error {
        SourceError::ScopeDenied => {
            return format!(
                "{what} could not be read: Okta did not allow it. This check needs the scopes {} and an admin role on the service app that can view them.",
                rule.permissions.join(", ")
            );
        }
        SourceError::Authentication => "Okta refused the service app's key or token",
        SourceError::RateLimited => {
            "Okta's rate limit was reached and did not reset during the run"
        }
        SourceError::PaginationGap => "the listing stopped before its last page",
        SourceError::Unavailable => "Okta did not answer in time or answered with an error",
        SourceError::InvalidResponse => "Okta's answer could not be understood",
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    };
    format!("{what} could not be read in full: {why}.")
}

/// Every check over one run's readings.
pub(super) fn results(
    run: &Run<'_>,
    readings: &Readings,
    administrators: &rules::Inputs,
    roster: &Latest,
    settings: &RuleSettings,
) -> Vec<CheckResult> {
    vec![
        policies::users_mfa_result(run, readings),
        policies::password_result(run, readings, &settings.password),
        policies::session_result(run, readings, &settings.session),
        accounts::inactive_result(run, readings, &settings.inactive),
        accounts::super_admins_result(run, administrators, &settings.super_admins),
        leavers::result(run, readings, roster, &settings.leavers),
    ]
}

/// The key a record keeps its inputs under: null when they were not read. A record without
/// inputs could not be judged again, so an unread part is recorded as such.
const READ: &str = "read";

/// The recorded inputs of a replayed check whose settings belong to it, `Some(None)` when the
/// run did not read them.
fn recorded<T: DeserializeOwned>(
    judged: &Judged<'_>,
    parameters: &[Parameter],
) -> Option<Option<T>> {
    if !judged.settings.conforms(parameters) {
        return None;
    }
    serde_json::from_value(judged.judged.get(READ)?.clone()).ok()
}

/// What a check judged, as its record keeps it.
fn json(read: &impl Serialize) -> serde_json::Value {
    serde_json::json!({ READ: read })
}

/// The provider every rule here belongs to.
const PROVIDER: Provider = Provider::Okta;
