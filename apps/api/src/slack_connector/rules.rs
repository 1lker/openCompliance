//! The Slack tests on the connector contract. Each turns one reading of the workspace's members
//! into a check result; a fact the workspace's plan does not expose is insufficient evidence that
//! names the plan, never a failure.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::{AdminListing, AdminUser, Identity, Listing, Member, SlackError};
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
    Provider, RuleIdentity, Target,
    health::{HealthChange, HealthState},
};

/// The only scope the shipped tests use: `users.list`.
pub(crate) const USERS_READ: &str = "users:read";
/// Every scope the connector requests, and so every scope Verify connection expects.
pub(crate) const REQUIRED_SCOPES: &[&str] = &[USERS_READ];
/// The Enterprise organization scope that shows each member's two-factor and SSO state
/// (`admin.users.list`).
pub(crate) const ADMIN_USERS_READ: &str = "admin.users:read";
/// The scopes of an org-level install into a Slack Enterprise organization.
pub(crate) const ENTERPRISE_SCOPES: &[&str] = &[USERS_READ, ADMIN_USERS_READ];

/// The scopes an install requests: the admin scope only on the Enterprise path, because Slack
/// does not say what an admin scope does on a workspace that is not Enterprise.
pub(crate) fn required_scopes(enterprise_install: bool) -> &'static [&'static str] {
    if enterprise_install {
        ENTERPRISE_SCOPES
    } else {
        REQUIRED_SCOPES
    }
}

const COLLECTOR_VERSION: &str = "slack-members-collector@1";
const SOURCE: &str = "Slack Web API users.list";

pub(crate) const ADMINS_TWO_FACTOR: RuleIdentity = RuleIdentity {
    id: "slack.admins-2fa-or-sso",
    version: "slack.admins-2fa-or-sso@1",
    provider: Provider::Slack,
    permissions: REQUIRED_SCOPES,
    check_prefix: "slack-admins-2fa",
    record_addressed: true,
    title: "Slack owner and admin two-factor authentication",
    statement: "Every active Slack owner and admin must sign in with two-factor authentication or through SSO.",
};

pub(crate) const MEMBERS_TWO_FACTOR: RuleIdentity = RuleIdentity {
    id: "slack.all-users-2fa-or-sso",
    version: "slack.all-users-2fa-or-sso@1",
    provider: Provider::Slack,
    permissions: REQUIRED_SCOPES,
    check_prefix: "slack-members-2fa",
    record_addressed: true,
    title: "Slack member two-factor authentication",
    statement: "Every active Slack member must sign in with two-factor authentication or through SSO.",
};

pub(crate) const OWNER_ADMIN_COUNT: RuleIdentity = RuleIdentity {
    id: "slack.owner-admin-count",
    version: "slack.owner-admin-count@1",
    provider: Provider::Slack,
    permissions: REQUIRED_SCOPES,
    check_prefix: "slack-owner-admin-count",
    record_addressed: true,
    title: "Slack owners and admins within the limit",
    statement: "The number of active Slack owners and admins must be at most the limit the operator set.",
};

/// The Slack plan as the API exposes it: `auth.test` names an Enterprise organization, and
/// says nothing to tell Free, Pro and Business+ apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SlackPlan)]
pub(crate) enum Plan {
    Enterprise,
    /// Free, Pro or Business+.
    NotEnterprise,
}

impl Plan {
    pub(crate) fn of(identity: &Identity) -> Self {
        if identity.enterprise_id.is_some() {
            Self::Enterprise
        } else {
            Self::NotEnterprise
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Enterprise => "enterprise",
            Self::NotEnterprise => "not_enterprise",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "enterprise" => Some(Self::Enterprise),
            "not_enterprise" => Some(Self::NotEnterprise),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Enterprise => "Enterprise",
            Self::NotEnterprise => "Free, Pro or Business+",
        }
    }

    /// Why the SSO sign-in state of a member is not read on this plan.
    fn sso_gap(self) -> (CoverageReason, String) {
        match self {
            Self::Enterprise => (
                CoverageReason::MissingPermission,
                "Whether they sign in through SSO is read from admin.users.list, which needs the Enterprise organization install with admin.users:read.".to_owned(),
            ),
            Self::NotEnterprise => (
                CoverageReason::OutOfLicence,
                format!(
                    "Whether they sign in through SSO is only readable on the Slack Enterprise plan; this workspace is on {}.",
                    self.name()
                ),
            ),
        }
    }
}

/// The operator's settings the tests read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Parameters {
    /// Largest number of active owners plus admins the operator accepts. Slack states none.
    pub(crate) max_owners_and_admins: Option<i32>,
}

/// One reading of the workspace, the input of every test of a run.
#[derive(Debug)]
pub(crate) struct Reading<'a> {
    pub(crate) team_id: &'a str,
    pub(crate) team_name: &'a str,
    /// `None` when the token could not be identified, so the plan is unknown.
    pub(crate) plan: Option<Plan>,
    pub(crate) listing: &'a Listing,
    /// `admin.users.list` on the Enterprise path; `None` on every other install.
    pub(crate) admin: Option<&'a AdminListing>,
    /// The operator confirmed that the identity provider behind Slack SSO enforces MFA.
    pub(crate) sso_enforces_mfa: bool,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
}

fn reason(error: SlackError) -> CoverageReason {
    match error {
        SlackError::Authentication | SlackError::MissingScope => CoverageReason::MissingPermission,
        SlackError::Plan => CoverageReason::OutOfLicence,
        SlackError::RateLimited => CoverageReason::RateLimit,
        SlackError::InvalidResponse => CoverageReason::PaginationGap,
        SlackError::Unavailable => CoverageReason::SourceUnavailable,
    }
}

/// Connection health after a run: a refused token before anything was read is revoked.
pub(crate) fn health(error: Option<SlackError>, observed_any: bool) -> HealthChange {
    match error {
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        Some(SlackError::Authentication) if !observed_any => HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(reason(error)),
        },
    }
}

impl Reading<'_> {
    fn coverage(&self) -> Coverage {
        match self.listing.error {
            None => Coverage::complete(),
            Some(error) => Coverage::interrupted(!self.listing.members.is_empty(), reason(error)),
        }
    }

    fn collection(&self, rule: RuleIdentity, coverage: Coverage) -> Collection {
        Collection {
            rule,
            target: Target {
                id: self.team_id.to_owned(),
                name: format!("Slack {}", self.team_name),
            },
            run: CollectionRun {
                requested_scope: vec![self.team_id.to_owned()],
                window_from: None,
                as_of: self.finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    fn observation(&self, member: &Member, label: &str, detail: String) -> Observation {
        Observation {
            key: format!("member-{}", member.id),
            label: label.to_owned(),
            detail: format!("{}: {detail}", member.display_name()),
            source: format!("{SOURCE}, user {}", member.id),
            observed_at: self.finished_at,
        }
    }

    fn plan_observation(&self) -> Option<Observation> {
        self.plan.map(|plan| Observation {
            key: "plan".to_owned(),
            label: "Slack plan".to_owned(),
            detail: format!("The workspace is on {}.", plan.name()),
            source: "Slack Web API auth.test".to_owned(),
            observed_at: self.finished_at,
        })
    }

    /// What `admin.users.list` says about one member, on the Enterprise path.
    fn admin_facts(&self) -> HashMap<&str, &AdminUser> {
        self.admin
            .map(|admin| {
                admin
                    .users
                    .iter()
                    .map(|user| (user.id.as_str(), user))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Two-factor state of every member `in_scope` selects. A member with 2FA on passes. On the
    /// Enterprise path a member who signs in through SSO passes where the operator confirmed
    /// that the identity provider enforces MFA, and a member with neither fails. Elsewhere a
    /// member whose 2FA state is hidden, or who has it off while SSO state is unreadable, is
    /// insufficient evidence for the reason the plan or the token gives.
    fn two_factor(
        &self,
        rule: RuleIdentity,
        label: &str,
        subject: &str,
        in_scope: impl Fn(&Member) -> bool,
    ) -> CheckResult {
        let mut coverage = self.coverage();
        if let Some(error) = self.admin.and_then(|admin| admin.error) {
            coverage = coverage.and(
                self.admin.is_some_and(|admin| !admin.users.is_empty()),
                reason(error),
            );
        }
        let admin = self.admin_facts();
        let mut observations: Vec<Observation> = self.plan_observation().into_iter().collect();
        let mut settled = true;
        let mut failed = false;
        let mut counted = 0_usize;
        for member in self
            .listing
            .members
            .iter()
            .filter(|member| in_scope(member))
        {
            counted += 1;
            let facts = admin.get(member.id.as_str());
            let detail = match (member.has_2fa, facts) {
                (Some(true), _) => "two-factor authentication is on.".to_owned(),
                (_, Some(user)) if user.has_2fa == Some(true) => {
                    "two-factor authentication is on.".to_owned()
                }
                (_, Some(user)) if user.has_sso == Some(true) && self.sso_enforces_mfa => {
                    "signs in through SSO, and the operator confirmed that the identity provider enforces multi-factor authentication.".to_owned()
                }
                (_, Some(user)) if user.has_sso == Some(true) => {
                    settled = false;
                    "signs in through SSO; the operator has not confirmed that the identity provider enforces multi-factor authentication.".to_owned()
                }
                (_, Some(user)) if user.has_2fa == Some(false) && user.has_sso == Some(false) => {
                    failed = true;
                    "neither two-factor authentication nor SSO is on.".to_owned()
                }
                (_, Some(_)) => {
                    settled = false;
                    coverage = coverage.and(true, CoverageReason::MissingPermission);
                    "Slack did not show their two-factor or SSO state.".to_owned()
                }
                (None, None) => {
                    settled = false;
                    coverage = coverage.and(true, CoverageReason::MissingPermission);
                    "Slack did not show their two-factor state; it is only shown to a token of a workspace owner or admin, and not for invited members who have not signed up.".to_owned()
                }
                (Some(false), None) => {
                    settled = false;
                    let (gap, sso) = match self.plan {
                        Some(plan) => plan.sso_gap(),
                        None => (
                            CoverageReason::SourceUnavailable,
                            "The Slack plan could not be read.".to_owned(),
                        ),
                    };
                    coverage = coverage.and(true, gap);
                    format!("two-factor authentication is off. {sso}")
                }
            };
            observations.push(self.observation(member, label, detail));
        }
        let evaluated = if failed {
            Outcome::Failed
        } else if settled {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        };
        CheckResult::new(
            self.collection(rule, coverage),
            evaluated,
            observations,
            format!(
                "Two-factor authentication for {counted} active {subject} in Slack {}.",
                self.team_name
            ),
        )
    }

    fn owner_admin_count(&self, parameters: Parameters) -> CheckResult {
        let mut coverage = self.coverage();
        let holders: Vec<&Member> = self
            .listing
            .members
            .iter()
            .filter(|member| member.active_person() && member.privileged())
            .collect();
        if self.plan == Some(Plan::Enterprise) {
            // Organization-level roles come from admin.users.list, which this release does not read.
            coverage = coverage.and(!holders.is_empty(), CoverageReason::MissingPermission);
        }
        let count = holders.len();
        let mut observations: Vec<Observation> = self.plan_observation().into_iter().collect();
        observations.extend(holders.iter().map(|member| {
            let role = if member.is_primary_owner {
                "primary owner"
            } else if member.is_owner {
                "owner"
            } else {
                "admin"
            };
            self.observation(member, "Owner or admin", format!("{role}."))
        }));
        let evaluated = match parameters.max_owners_and_admins {
            None => {
                observations.push(Observation {
                    key: "limit".to_owned(),
                    label: "Limit".to_owned(),
                    detail: "No limit on owners and admins is set, so the count cannot be judged."
                        .to_owned(),
                    source: "Open Compliance Slack connection".to_owned(),
                    observed_at: self.finished_at,
                });
                Outcome::InsufficientEvidence
            }
            Some(limit) if usize::try_from(limit).is_ok_and(|limit| count <= limit) => {
                Outcome::Passed
            }
            Some(_) => Outcome::Failed,
        };
        let limit = parameters.max_owners_and_admins.map_or_else(
            || "no limit set".to_owned(),
            |limit| format!("limit {limit}"),
        );
        CheckResult::new(
            self.collection(OWNER_ADMIN_COUNT, coverage),
            evaluated,
            observations,
            format!(
                "{count} active owners and admins in Slack {} ({limit}).",
                self.team_name
            ),
        )
    }

    /// Every shipped test's result for this reading.
    pub(crate) fn results(&self, parameters: Parameters) -> Vec<CheckResult> {
        vec![
            self.two_factor(
                ADMINS_TWO_FACTOR,
                "Owner or admin",
                "owners and admins",
                |member| member.active_person() && member.privileged(),
            ),
            self.two_factor(
                MEMBERS_TWO_FACTOR,
                "Member",
                "members",
                Member::active_person,
            ),
            self.owner_admin_count(parameters),
        ]
    }
}
