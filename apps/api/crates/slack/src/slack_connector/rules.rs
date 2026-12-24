//! The Slack tests on the connector contract. Each turns one reading of the workspace's members
//! into a check result; a fact the workspace's plan does not expose is insufficient evidence that
//! names the plan, never a failure.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::{AdminListing, AdminUser, Identity, Listing, Member, SlackError};
pub use super::leavers::{
    LEAVER_GRACE_DAYS, LEAVERS_DEACTIVATED, LEAVERS_DEACTIVATED_CATALOG, LEAVERS_JUDGE,
    LEAVERS_PARAMETERS,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
        health::{HealthChange, HealthState},
        portable::Judge,
    },
    hr_roster,
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// The scope `users.list` needs.
pub(crate) const USERS_READ: &str = "users:read";
/// The scope `users.list` needs to include each member's `profile.email` for leaver matching.
pub const USERS_READ_EMAIL: &str = "users:read.email";
/// Every scope the workspace install requests, and so every scope Verify connection expects.
pub const REQUIRED_SCOPES: &[&str] = &[USERS_READ, USERS_READ_EMAIL];
/// The Enterprise organization scope that shows each member's two-factor, SSO and deactivation
/// state (`admin.users.list`).
pub const ADMIN_USERS_READ: &str = "admin.users:read";
/// The scopes the two-factor and owner-admin count tests use.
const MEMBERS_AND_ADMIN_SCOPES: &[&str] = &[USERS_READ, ADMIN_USERS_READ];
/// The scopes of an org-level install into a Slack Enterprise organization.
pub const ENTERPRISE_SCOPES: &[&str] = &[USERS_READ, USERS_READ_EMAIL, ADMIN_USERS_READ];

/// The scopes an install requests: the admin scope only on the Enterprise path, because Slack
/// does not say what an admin scope does on a workspace that is not Enterprise.
pub fn required_scopes(enterprise_install: bool) -> &'static [&'static str] {
    if enterprise_install {
        ENTERPRISE_SCOPES
    } else {
        REQUIRED_SCOPES
    }
}

const COLLECTOR_VERSION: &str = "slack-members-collector@1";
pub(crate) const SOURCE: &str = "Slack Web API users.list";
pub(crate) const ADMIN_SOURCE: &str = "Slack Web API admin.users.list";

pub const ADMINS_TWO_FACTOR: RuleIdentity = RuleIdentity {
    id: "slack.admins-2fa-or-sso",
    version: "slack.admins-2fa-or-sso@1",
    provider: Provider::Slack,
    permissions: MEMBERS_AND_ADMIN_SCOPES,
    check_prefix: "slack-admins-2fa",
    record_addressed: true,
    title: "Slack owner and admin two-factor authentication",
    statement: "Every active Slack owner and admin must sign in with two-factor authentication or through SSO.",
};

pub const MEMBERS_TWO_FACTOR: RuleIdentity = RuleIdentity {
    id: "slack.all-users-2fa-or-sso",
    version: "slack.all-users-2fa-or-sso@1",
    provider: Provider::Slack,
    permissions: MEMBERS_AND_ADMIN_SCOPES,
    check_prefix: "slack-members-2fa",
    record_addressed: true,
    title: "Slack member two-factor authentication",
    statement: "Every active Slack member must sign in with two-factor authentication or through SSO.",
};

pub const OWNER_ADMIN_COUNT: RuleIdentity = RuleIdentity {
    id: "slack.owner-admin-count",
    version: "slack.owner-admin-count@2",
    provider: Provider::Slack,
    permissions: MEMBERS_AND_ADMIN_SCOPES,
    check_prefix: "slack-owner-admin-count",
    record_addressed: true,
    title: "Slack owners and admins within the limit",
    statement: "The number of active Slack owners and admins must be at most the limit the operator set.",
};

/// The version that read the limit from the Slack connection. Its records carry no setting.
pub const OWNER_ADMIN_COUNT_V1: RuleIdentity = RuleIdentity {
    version: "slack.owner-admin-count@1",
    ..OWNER_ADMIN_COUNT
};

/// The largest number of active owners and admins the operator accepts. Slack states none, so it
/// has no default.
pub const MAX_OWNERS_AND_ADMINS: Parameter = Parameter {
    key: "max_owners_and_admins",
    label: "Maximum owners and admins",
    description: "The largest number of active Slack owners and admins together. Slack states no number.",
    kind: Kind::Count,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// The settings of the owner and admin count test.
pub const OWNER_ADMIN_COUNT_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: OWNER_ADMIN_COUNT.id,
    parameters: &[MAX_OWNERS_AND_ADMINS],
};

/// The count rule version whose records replay judges again with their recorded limit.
pub const OWNER_ADMIN_COUNT_JUDGE: Judge = Judge {
    rule_id: OWNER_ADMIN_COUNT.id,
    rule_version: OWNER_ADMIN_COUNT.version,
    judge: |judged| {
        if !judged
            .settings
            .conforms(OWNER_ADMIN_COUNT_PARAMETERS.parameters)
        {
            return None;
        }
        let counted: OwnerAdminCount = serde_json::from_value(judged.judged.clone()).ok()?;
        Some(counted.outcome(&judged.settings))
    },
};

/// What the owner and admin count test judges.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnerAdminCount {
    owners_and_admins: usize,
    /// Slack said of every active member whether they are an owner or admin.
    every_role_stated: bool,
}

impl OwnerAdminCount {
    fn outcome(&self, settings: &Settings) -> Outcome {
        let Some(limit) = settings.count(MAX_OWNERS_AND_ADMINS.key) else {
            return Outcome::InsufficientEvidence;
        };
        if usize::try_from(limit).is_ok_and(|limit| self.owners_and_admins > limit) {
            Outcome::Failed
        } else if self.every_role_stated {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        }
    }
}

/// The Slack plan as the API exposes it: `auth.test` names an Enterprise organization, and
/// says nothing to tell Free, Pro and Business+ apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SlackPlan)]
pub enum Plan {
    Enterprise,
    /// Free, Pro or Business+.
    NotEnterprise,
}

impl Plan {
    pub fn of(identity: &Identity) -> Self {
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

/// One reading of the workspace, the input of every test of a run.
#[derive(Debug)]
pub struct Reading<'a> {
    /// The Slack workspace the run read, which is the check's target: on an org-level install,
    /// the one workspace `auth.test` names, never the whole organization.
    pub team_id: &'a str,
    pub team_name: &'a str,
    /// `None` when the token could not be identified, so the plan is unknown.
    pub plan: Option<Plan>,
    pub listing: &'a Listing,
    /// `admin.users.list` on the Enterprise path; `None` on every other install.
    pub admin: Option<&'a AdminListing>,
    /// `admin.users.list` with `is_active=false` on the Enterprise path, carrying
    /// `deactivated_ts` for deactivated accounts; `None` on every other install.
    pub deactivated_admin: Option<&'a AdminListing>,
    /// `admin.users.list` of the organization's admins and owners on the Enterprise path.
    pub admins_and_owners: Option<&'a AdminListing>,
    /// Scopes Slack reported for the token; empty when not reported.
    pub granted_scopes: &'a [String],
    /// The operator confirmed that the identity provider behind Slack SSO enforces MFA.
    pub sso_enforces_mfa: bool,
    /// The operator confirmed that nobody signs in to this workspace through SSO.
    pub sso_not_used: bool,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

pub(crate) fn reason(error: SlackError) -> CoverageReason {
    match error {
        SlackError::Authentication | SlackError::MissingScope => CoverageReason::MissingPermission,
        SlackError::Plan => CoverageReason::OutOfLicence,
        SlackError::RateLimited => CoverageReason::RateLimit,
        SlackError::InvalidResponse => CoverageReason::PaginationGap,
        SlackError::Unavailable | SlackError::NoActiveMembers | SlackError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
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

/// Matched by Slack user ID and named as the evidence names the member.
/// A malformed ID makes the entire failure list unsuitable for scoped exceptions.
pub(super) fn failing_member(id: &str, name: &str) -> Option<FailingResource> {
    if id.len() < 2
        || !id.starts_with(['U', 'W'])
        || !id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return None;
    }
    Some(FailingResource::named_or_id(
        format!("slack-user/{id}"),
        Some(name),
        id,
    ))
}

impl Reading<'_> {
    pub(crate) fn coverage(&self) -> Coverage {
        match self.listing.error {
            None => Coverage::complete(),
            Some(error) => Coverage::interrupted(!self.listing.members.is_empty(), reason(error)),
        }
    }

    /// What a result says about the members it counted; a run that read no member list counted
    /// nobody, which is not a workspace without members.
    /// The web app says these sentences in the reader's language by matching them
    /// (`apps/web/src/connectors/serverText.ts`): change both together.
    fn counted(&self, counted: String) -> String {
        if self.listing.error.is_some() && self.listing.members.is_empty() {
            format!(
                "The member list of Slack {} could not be read, so nobody was counted.",
                self.team_name
            )
        } else {
            counted
        }
    }

    pub(crate) fn collection(&self, rule: RuleIdentity, coverage: Coverage) -> Collection {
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

    pub(crate) fn plan_observation(&self) -> Option<Observation> {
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
        [self.admin, self.admins_and_owners]
            .into_iter()
            .flatten()
            .flat_map(|listing| &listing.users)
            .map(|user| (user.id.as_str(), user))
            .collect()
    }

    /// Members `admin.users.list` names as the organization's admins or owners.
    fn organization_roles(&self) -> HashSet<&str> {
        self.admins_and_owners
            .map(|listing| listing.users.iter().map(|user| user.id.as_str()).collect())
            .unwrap_or_default()
    }

    /// An active owner or admin, by workspace role or by organization role where it was read.
    fn privileged(&self, member: &Member, organization: &HashSet<&str>) -> bool {
        member.active_person() && (member.privileged() || organization.contains(member.id.as_str()))
    }

    /// Active members whose role Slack left out, so nobody can say whether they are an owner or
    /// admin.
    fn role_unstated(&self, organization: &HashSet<&str>) -> Vec<Observation> {
        self.listing
            .members
            .iter()
            .filter(|member| {
                member.active_person()
                    && member.role_unstated()
                    && !organization.contains(member.id.as_str())
            })
            .map(|member| {
                self.observation(
                    member,
                    "Role not stated",
                    "Slack did not say whether they are an owner or admin.".to_owned(),
                )
            })
            .collect()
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
        admin_listings: &[Option<&AdminListing>],
        in_scope: impl Fn(&Member) -> bool,
        scope_unstated: Vec<Observation>,
    ) -> CheckResult {
        let mut coverage = self.coverage();
        for listing in admin_listings.iter().flatten() {
            if let Some(error) = listing.error {
                coverage = coverage.and(!listing.users.is_empty(), reason(error));
            }
        }
        let admin = self.admin_facts();
        let mut observations: Vec<Observation> = self.plan_observation().into_iter().collect();
        let mut settled = scope_unstated.is_empty();
        if !settled {
            coverage = coverage.and(true, CoverageReason::NotStated);
        }
        observations.extend(scope_unstated);
        let mut failed = Vec::new();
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
                    failed.push(member);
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
                (Some(false), None)
                    if self.sso_not_used && self.plan == Some(Plan::NotEnterprise) =>
                {
                    failed.push(member);
                    "two-factor authentication is off, and the operator confirmed that this workspace does not use SSO.".to_owned()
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
        let evaluated = if !failed.is_empty() {
            Outcome::Failed
        } else if settled {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        };
        let resources = if settled && coverage.state() == CoverageState::Complete {
            failed
                .into_iter()
                .map(|member| failing_member(&member.id, member.display_name()))
                .collect()
        } else {
            None
        };
        CheckResult::new(
            self.collection(rule, coverage),
            evaluated,
            observations,
            self.counted(format!(
                "Two-factor authentication for {counted} active {subject} in Slack {}.",
                self.team_name
            )),
        )
        .with_failing_resources(resources)
    }

    // The limit applies to the group. No individual holder is singled out as excess.
    fn owner_admin_count(&self, settings: &Settings) -> CheckResult {
        let mut coverage = self.coverage();
        let organization = self.organization_roles();
        let holders: Vec<&Member> = self
            .listing
            .members
            .iter()
            .filter(|member| self.privileged(member, &organization))
            .collect();
        match self.admins_and_owners {
            // Organization-level roles come from admin.users.list on the Enterprise install.
            Some(listing) => {
                if let Some(error) = listing.error {
                    coverage = coverage.and(!holders.is_empty(), reason(error));
                }
            }
            None if self.plan == Some(Plan::Enterprise) => {
                coverage = coverage.and(!holders.is_empty(), CoverageReason::MissingPermission);
            }
            None => {}
        }
        let count = holders.len();
        let mut observations: Vec<Observation> = self.plan_observation().into_iter().collect();
        observations.extend(holders.iter().map(|member| {
            let role = if member.is_primary_owner == Some(true) {
                "primary owner"
            } else if member.is_owner == Some(true) {
                "owner"
            } else {
                "admin"
            };
            self.observation(member, "Owner or admin", format!("{role}."))
        }));
        let unstated = self.role_unstated(&organization);
        let every_role_stated = unstated.is_empty();
        if !every_role_stated {
            coverage = coverage.and(true, CoverageReason::NotStated);
        }
        observations.extend(unstated);
        let limit = settings.count(MAX_OWNERS_AND_ADMINS.key);
        if limit.is_none() {
            let observed_any = coverage.state() != CoverageState::Unknown;
            coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        }
        let counted = OwnerAdminCount {
            owners_and_admins: count,
            every_role_stated,
        };
        let limit = limit.map_or_else(
            || "no limit set".to_owned(),
            |limit| format!("limit {limit}"),
        );
        CheckResult::new(
            self.collection(OWNER_ADMIN_COUNT, coverage),
            counted.outcome(settings),
            observations,
            self.counted(format!(
                "{count} active owners and admins in Slack {} ({limit}).",
                self.team_name
            )),
        )
        .with_blocking_settings([MAX_OWNERS_AND_ADMINS.key])
        .with_judged(serde_json::to_value(&counted).unwrap_or_default())
        .with_settings(settings.clone())
    }

    /// The result of every test but the leaver one for this reading, the count judged with
    /// `count_settings`.
    pub fn results(&self, count_settings: &Settings) -> Vec<CheckResult> {
        let organization = self.organization_roles();
        vec![
            self.two_factor(
                ADMINS_TWO_FACTOR,
                "Owner or admin",
                "owners and admins",
                &[self.admin, self.admins_and_owners],
                |member| self.privileged(member, &organization),
                self.role_unstated(&organization),
            ),
            self.two_factor(
                MEMBERS_TWO_FACTOR,
                "Member",
                "members",
                &[self.admin],
                Member::active_person,
                Vec::new(),
            ),
            self.owner_admin_count(count_settings),
        ]
    }

    /// The leaver deactivation test for this reading, joined with the latest people roster an HR
    /// connector recorded for `workspace` and judged with `settings`.
    pub fn leavers_result<'a>(
        &self,
        workspace: &str,
        roster: impl Into<hr_roster::LatestRef<'a>>,
        settings: &Settings,
    ) -> CheckResult {
        super::leavers::leavers_result(self, workspace, roster.into(), settings)
    }

    /// The first error of any listing the run read: a run with one is not complete, and the
    /// connection's health names it.
    pub(crate) fn error(&self) -> Option<SlackError> {
        self.listing.error.or_else(|| {
            [self.admin, self.deactivated_admin, self.admins_and_owners]
                .into_iter()
                .flatten()
                .find_map(|listing| listing.error)
        })
    }
}
