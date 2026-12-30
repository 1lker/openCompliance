//! Catalog entries joined with the stored results a member may read.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    num::NonZeroU64,
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    access::{Member, Role},
    audit_engagement::team_open,
    aws_connector,
    checks::{self, CheckStatus, result_counts},
    code_checks,
    connector_contract::{
        CoverageReason, CoverageState, ENTERED_SETTINGS_SQL, OVERLAPPING_SETTINGS_SQL, Provider,
        UNSET_SETTINGS_SQL, github, health::HealthState,
    },
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE,
        starter_controls::library::{Library, LibraryEntry},
    },
    github_tests::rules::ORGANIZATION_RULES,
    left_out_resources, people, test_applicability,
    test_catalog::{CatalogRule, DirectMappings, LibraryRule, RuleVersion, find},
    test_exceptions,
};

/// Since when a member has had `provider` stopped: disconnected, turned off or without the settings
/// it needs; `None` while it runs.
pub(crate) async fn stopped_at(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar("SELECT connector_stopped_at($1, $2)")
        .bind(workspace)
        .bind(provider.as_str())
        .fetch_one(connection)
        .await
}

/// Whose results a catalog read may include.
#[derive(Clone, Copy, Debug)]
pub struct Viewer<'a> {
    pub workspace: &'a str,
    /// A reviewer reads only checks selected in an engagement assigned to them.
    pub reviewer: Option<&'a str>,
}

/// Connection health and schedule intervals for the workspace's sources.
#[derive(Clone, Debug, Default)]
pub struct Sources {
    pub health: Vec<(Provider, HealthState)>,
    /// The installation of the deployment's GitHub connection when it serves the workspace. A
    /// GitHub organization result counts only when it was read through it.
    pub github_installation: Option<NonZeroU64>,
    pub github_interval_hours: Option<i32>,
    pub google_workspace_interval_hours: Option<i32>,
    pub google_cloud_interval_hours: Option<i32>,
    pub email_domain_interval_hours: Option<i32>,
    pub websites_interval_hours: Option<i32>,
    /// The interval of the Azure schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub azure_interval_hours: Option<i32>,
    /// The interval of the AWS schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub aws_interval_hours: Option<i32>,
    /// Every AWS account the workspace reads, when the connector is configured and connected. One
    /// that no run has read yet is missing evidence for every AWS test.
    pub aws_accounts: Vec<aws_connector::accounts::Connected>,
    /// The interval of the Microsoft Entra ID schedule, when the connector is connected, a run
    /// recorded health and an operator turned the schedule on.
    pub entra_interval_hours: Option<i32>,
    /// The interval of the Okta schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub okta_interval_hours: Option<i32>,
    /// The interval of the Rippling schedule, when the connector is configured and connected
    /// and an operator turned the schedule on.
    pub rippling_interval_hours: Option<i32>,
    /// The interval of the JumpCloud schedule, when the connector is configured and connected
    /// and an operator turned the schedule on.
    pub jumpcloud_interval_hours: Option<i32>,
    pub supabase_interval_hours: Option<i32>,
    pub vercel_interval_hours: Option<i32>,
    pub cloudflare_interval_hours: Option<i32>,
    pub netlify_interval_hours: Option<i32>,
    /// The interval of the Render schedule, when the connector is connected and an operator
    /// turned the schedule on.
    pub render_interval_hours: Option<i32>,
    /// The interval of the DigitalOcean schedule, when the connector is connected and an
    /// operator turned the schedule on.
    pub digitalocean_interval_hours: Option<i32>,
    /// The interval of the MongoDB Atlas schedule, when the connector is connected and an
    /// operator turned the schedule on.
    pub mongodb_atlas_interval_hours: Option<i32>,
    /// The interval of the Microsoft Intune schedule, when the connector is configured and
    /// connected and an operator turned the schedule on.
    pub intune_interval_hours: Option<i32>,
    /// The interval of the Jamf Pro schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub jamf_pro_interval_hours: Option<i32>,
    /// The interval of the Kandji (Iru) schedule, when the connector is configured and connected
    /// and an operator turned the schedule on.
    pub kandji_interval_hours: Option<i32>,
    /// The interval of the Azure DevOps schedule, when connected with schedule enabled.
    pub azure_devops_interval_hours: Option<i32>,
    /// The interval of the Bitbucket Cloud schedule, when connected with schedule enabled.
    pub bitbucket_interval_hours: Option<i32>,
    /// The interval of the GitLab schedule, when connected with schedule enabled.
    pub gitlab_interval_hours: Option<i32>,
    /// The interval of the CrowdStrike Falcon schedule, when the connector is configured and
    /// connected and an operator turned the schedule on.
    pub crowdstrike_falcon_interval_hours: Option<i32>,
    /// The interval of the Microsoft Defender for Endpoint schedule, when the connector is
    /// configured and connected and an operator turned the schedule on.
    pub microsoft_defender_endpoint_interval_hours: Option<i32>,
    /// The interval of the Datadog schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub datadog_interval_hours: Option<i32>,
    /// The interval of the KnowBe4 schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub knowbe4_interval_hours: Option<i32>,
    /// The interval of the 1Password schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub onepassword_interval_hours: Option<i32>,
    /// The interval of the PagerDuty schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub pagerduty_interval_hours: Option<i32>,
    /// The interval of the BambooHR schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub bamboohr_interval_hours: Option<i32>,
    /// The interval of the Deel schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub deel_interval_hours: Option<i32>,
    /// The interval of the Jira Cloud schedule, when the connector is configured and connected
    /// and an operator turned the schedule on.
    pub jira_interval_hours: Option<i32>,
    /// The interval of the Linear schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub linear_interval_hours: Option<i32>,
    /// The interval of the Snyk schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub snyk_interval_hours: Option<i32>,
    /// The interval of the Sophos Central schedule, when the connector is configured and connected
    /// and an operator turned the schedule on.
    pub sophos_central_interval_hours: Option<i32>,
    /// The interval of the Snowflake schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub snowflake_interval_hours: Option<i32>,
    /// The interval of the Tenable VM schedule, when the connector is configured and connected and
    /// an operator turned the schedule on.
    pub tenable_vm_interval_hours: Option<i32>,
    /// The interval of the Qualys VMDR schedule, when the connector is configured and connected
    /// and an operator turned the schedule on.
    pub qualys_vmdr_interval_hours: Option<i32>,
    /// The interval of the Fleet schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub fleet_interval_hours: Option<i32>,
    /// The interval of the Personio schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub personio_interval_hours: Option<i32>,
    /// The interval of the HiBob schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub hibob_interval_hours: Option<i32>,
    /// The interval of the Auth0 schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub auth0_interval_hours: Option<i32>,
    /// The interval of the Tailscale schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub tailscale_interval_hours: Option<i32>,
    /// The interval of the SentinelOne schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub sentinelone_interval_hours: Option<i32>,
    /// The interval of the OCI schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub oci_interval_hours: Option<i32>,
    /// The interval of the Anthropic schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub anthropic_interval_hours: Option<i32>,
    /// The interval of the OpenAI schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub openai_interval_hours: Option<i32>,
    /// The interval of the Clerk schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub clerk_interval_hours: Option<i32>,
    /// The interval of the Doppler schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub doppler_interval_hours: Option<i32>,
    /// The interval of the Hetzner schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub hetzner_interval_hours: Option<i32>,
    /// The interval of the Terraform schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub terraform_interval_hours: Option<i32>,
    /// The interval of the Kubernetes schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub kubernetes_interval_hours: Option<i32>,
    /// The interval of the Sentry schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub sentry_interval_hours: Option<i32>,
    /// The interval of the PostHog schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub posthog_interval_hours: Option<i32>,
    /// The interval of the Notion schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub notion_interval_hours: Option<i32>,
    /// The interval of the Confluence schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub confluence_interval_hours: Option<i32>,
    /// The interval of the Zendesk schedule, when the connector is configured and connected and an
    /// operator turned the schedule on.
    pub zendesk_interval_hours: Option<i32>,
}

impl Sources {
    pub(crate) fn health(&self, provider: Provider) -> HealthState {
        self.health
            .iter()
            .find(|(source, _)| *source == provider)
            .map_or(HealthState::NotConfigured, |(_, state)| *state)
    }

    /// The approval example's sources: each provider the server leaves unconfigured reads as
    /// connected to its synthetic account, with the health the example's seed recorded (configured
    /// until one is recorded), on the example's daily schedule. GitHub organization results count
    /// as read through the example's installation.
    pub(crate) fn fill_example(&mut self, recorded: &[(Provider, HealthState)]) {
        use crate::connector_inventory::example;
        for provider in example::PROVIDERS {
            if self.health(provider) != HealthState::NotConfigured {
                continue;
            }
            let state = recorded
                .iter()
                .find(|(source, _)| *source == provider)
                .map_or(HealthState::Configured, |(_, state)| *state);
            let state = if state == HealthState::NotConfigured {
                HealthState::Configured
            } else {
                state
            };
            self.health.retain(|(source, _)| *source != provider);
            self.health.push((provider, state));
        }
        self.github_installation = self
            .github_installation
            .or(NonZeroU64::new(example::GITHUB_INSTALLATION));
        let daily = Some(example::INTERVAL_HOURS);
        for interval in [
            &mut self.github_interval_hours,
            &mut self.google_cloud_interval_hours,
            &mut self.email_domain_interval_hours,
            &mut self.websites_interval_hours,
            &mut self.azure_interval_hours,
            &mut self.aws_interval_hours,
            &mut self.entra_interval_hours,
            &mut self.okta_interval_hours,
            &mut self.rippling_interval_hours,
            &mut self.jumpcloud_interval_hours,
            &mut self.supabase_interval_hours,
            &mut self.vercel_interval_hours,
            &mut self.cloudflare_interval_hours,
            &mut self.netlify_interval_hours,
            &mut self.render_interval_hours,
            &mut self.digitalocean_interval_hours,
            &mut self.mongodb_atlas_interval_hours,
            &mut self.intune_interval_hours,
            &mut self.jamf_pro_interval_hours,
            &mut self.kandji_interval_hours,
            &mut self.azure_devops_interval_hours,
            &mut self.bitbucket_interval_hours,
            &mut self.gitlab_interval_hours,
            &mut self.crowdstrike_falcon_interval_hours,
            &mut self.microsoft_defender_endpoint_interval_hours,
            &mut self.datadog_interval_hours,
            &mut self.knowbe4_interval_hours,
            &mut self.onepassword_interval_hours,
            &mut self.pagerduty_interval_hours,
            &mut self.bamboohr_interval_hours,
            &mut self.deel_interval_hours,
            &mut self.jira_interval_hours,
            &mut self.linear_interval_hours,
            &mut self.snyk_interval_hours,
            &mut self.sophos_central_interval_hours,
            &mut self.snowflake_interval_hours,
            &mut self.tenable_vm_interval_hours,
            &mut self.qualys_vmdr_interval_hours,
            &mut self.fleet_interval_hours,
            &mut self.personio_interval_hours,
            &mut self.hibob_interval_hours,
            &mut self.auth0_interval_hours,
            &mut self.tailscale_interval_hours,
            &mut self.sentinelone_interval_hours,
            &mut self.oci_interval_hours,
            &mut self.anthropic_interval_hours,
            &mut self.openai_interval_hours,
            &mut self.clerk_interval_hours,
            &mut self.doppler_interval_hours,
            &mut self.hetzner_interval_hours,
            &mut self.terraform_interval_hours,
            &mut self.kubernetes_interval_hours,
            &mut self.sentry_interval_hours,
            &mut self.posthog_interval_hours,
            &mut self.notion_interval_hours,
            &mut self.confluence_interval_hours,
            &mut self.zendesk_interval_hours,
        ] {
            *interval = interval.or(daily);
        }
    }
}

/// Records the viewer may read. Operators read every record of the workspace.
pub(crate) const VISIBLE: &str = concat!(
    "record.workspace_id = $1 AND ($2::text IS NULL OR EXISTS (
    SELECT 1 FROM audit_engagement_checks selection
    JOIN audit_engagements engagement
      ON (engagement.workspace_id, engagement.id) = (selection.workspace_id, selection.engagement_id)
    JOIN audit_engagement_reviewers assigned
      ON (assigned.workspace_id, assigned.engagement_id) = (engagement.workspace_id, engagement.id)
    WHERE selection.workspace_id = record.workspace_id AND selection.check_id = record.check_id
      AND assigned.member_id = $2 AND assigned.removed_at IS NULL
      AND selection.withdrawn_at IS NULL
      AND NOT (
          'check_receipts' = ANY(engagement.restricted_export_classes)
          OR selection.redaction_id IS NOT NULL
      )
      AND ",
    team_open!(engagement),
    "
))"
);

/// SQL: the `check_id` of every check selected in an engagement of the reviewer `$2`: all that [`VISIBLE`]
/// can let them read and more. It decides nothing. A query that starts from it still tests
/// [`VISIBLE`], but no longer on every record of the workspace. For a reviewer only: it is empty for
/// the workspace's own members, whose `$2` is null.
const SELECTED: &str = "SELECT selection.check_id
     FROM audit_engagement_reviewers assigned
     JOIN audit_engagement_checks selection
       ON (selection.workspace_id, selection.engagement_id)
        = (assigned.workspace_id, assigned.engagement_id)
     WHERE (assigned.workspace_id, assigned.member_id) = ($1, $2)";

/// Where a rule stands in the workspace. A rule that is disabled or has never run
/// has no outcome and never counts as passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TestRuleState)]
pub(crate) enum RuleState {
    /// The rule's source is not configured for this workspace.
    Disabled,
    /// The source is configured and no recorded run counts for it; `hasPastRuns` says whether there are any.
    NeverRun,
    /// At least one run is recorded; each scope carries its own outcome.
    Run,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schema(as = TestCadence)]
pub(crate) enum Cadence {
    /// Runs on the workspace's saved schedule.
    Scheduled {
        #[serde(rename = "intervalHours")]
        interval_hours: i32,
    },
    /// Runs when an operator starts a run.
    OnRequest,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRequirement)]
pub(crate) struct Requirement {
    framework: &'static str,
    /// The shipped framework's display name, such as ISO/IEC 27001.
    framework_name: &'static str,
    edition: &'static str,
    identifier: &'static str,
    title: &'static str,
}

/// The latest result of a rule for one resource scope.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestScopeState)]
pub(crate) struct ScopeState {
    pub(crate) target_id: String,
    target_name: String,
    pub(crate) result: CheckStatus,
    rule_version: String,
    /// False when the result names a version this release does not describe.
    version_known: bool,
    /// The record behind the result: for a scheduled run, the pull request that
    /// decided it. Empty when the run found nothing to check.
    #[schema(required = true)]
    pub(crate) check_id: Option<String>,
    checked_at: DateTime<Utc>,
    pub(crate) coverage: CoverageState,
    pub(crate) coverage_reasons: Vec<CoverageReason>,
    /// Labels of test settings recorded as not set when `setting_not_set` is among the
    /// coverage reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) unset_settings: Vec<String>,
    /// Labels of test settings recorded as overlapping when `overlapping_settings` is among the
    /// coverage reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) overlapping_settings: Vec<String>,
    /// Labels of the settings a pass rests on although the source does not report their value:
    /// they were entered in the workspace and are not checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) entered_settings: Vec<String>,
    /// Why the latest scheduled run did not read its whole window or found nothing
    /// to check, as the GitHub schedule records it.
    #[schema(required = true)]
    pub(crate) run_reason: Option<String>,
    /// The most recent run that read its full scope, whatever its outcome.
    #[schema(required = true)]
    pub(crate) last_complete_run_at: Option<DateTime<Utc>>,
    /// Present and true when the result no longer counts: it passed and is too old or its source was
    /// disconnected, turned off or set up again since, or, whatever it says, its repository was taken
    /// out of scope or its subscription, project, email domain or account is no
    /// longer read. It counts under no result.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) lapsed: bool,
    /// Until when an approved exception in force accepts everything the failed result found. The
    /// result stays failed and keeps counting as such. Left out for a reviewer.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub(crate) exception_until: Option<DateTime<Utc>>,
    /// Since when the scope's repository is back in scope without a run ([`hold_back_unread`]).
    #[serde(skip)]
    unread_since: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestCatalogEntry)]
pub(crate) struct CatalogEntry {
    pub(crate) rule_id: &'static str,
    title: &'static str,
    pub(crate) provider: Provider,
    version: &'static str,
    permissions: Vec<&'static str>,
    resource_scope: &'static str,
    cadence: Cadence,
    requirements: Vec<Requirement>,
    how_to_fix: &'static str,
    /// What the version this release runs checks and how its outcomes are decided.
    current: RuleVersion,
    /// The latest recorded health of the source connection, separate from any result.
    pub(crate) connector_health: HealthState,
    state: RuleState,
    /// Present and true when runs are recorded although the state is `never_run`: none of them gives the
    /// test a result now, as when the only account it read was removed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    has_past_runs: bool,
    /// Whether the workspace follows the test's results: false when the workspace (or the test's
    /// connector) follows only the tests its active frameworks need and none of them needs this
    /// one. A test that is not followed still records its runs, but no result of it counts as
    /// current, raises an alert or asks for work.
    pub(crate) needed: bool,
    /// Present and true when a member decided that the test does not apply to the workspace, so
    /// `needed` is false for that reason.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    not_applicable: bool,
    pub(crate) scopes: Vec<ScopeState>,
    /// Who answers for the test's failures: the member an operator chose, else the owner of the
    /// test's main control. Left out when it has neither, and always for a reviewer.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub(crate) owner: Option<crate::test_owners::TestOwner>,
}

/// Stored results whose rule this release does not describe.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = UnknownTestRule)]
pub(crate) struct UnknownRule {
    rule_id: String,
    provider: Provider,
    scopes: Vec<ScopeState>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestCatalog)]
pub struct Catalog {
    pub(crate) entries: Vec<CatalogEntry>,
    unknown: Vec<UnknownRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

/// The places a test read whose latest results are the same, as one.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestOutcome)]
struct Outcome {
    result: CheckStatus,
    /// Present and true when the results no longer count, as in the catalog's `lapsed`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    lapsed: bool,
    /// Present and true when no run has read the places yet, so `checkedAt` is not when one did.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unread: bool,
    /// When the oldest of them was checked.
    checked_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestOutcomes)]
struct RuleOutcomes {
    state: RuleState,
    /// Whether the workspace follows the test's results, as in the catalog's `needed`.
    needed: bool,
    scopes: Vec<Outcome>,
}

/// What a count of the tests by result needs of the catalog: every entry in its order, without the
/// places it read.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestCatalogOutcomes)]
pub struct CatalogOutcomes {
    entries: Vec<RuleOutcomes>,
    access: Member,
}

impl CatalogOutcomes {
    pub(crate) fn of(catalog: Catalog, access: Member) -> Self {
        let entries = catalog
            .entries
            .into_iter()
            .map(|entry| {
                let mut scopes: Vec<Outcome> = Vec::new();
                for scope in &entry.scopes {
                    let unread = scope.awaits_first_run();
                    match scopes.iter_mut().find(|known| {
                        (known.result, known.lapsed, known.unread)
                            == (scope.result, scope.lapsed, unread)
                    }) {
                        Some(known) => known.checked_at = known.checked_at.min(scope.checked_at),
                        None => scopes.push(Outcome {
                            result: scope.result,
                            lapsed: scope.lapsed,
                            unread,
                            checked_at: scope.checked_at,
                        }),
                    }
                }
                RuleOutcomes {
                    state: entry.state,
                    needed: entry.needed,
                    scopes,
                }
            })
            .collect();
        Self { entries, access }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRun)]
pub(crate) struct Run {
    check_id: String,
    /// The recorded check's title.
    title: String,
    rule_version: String,
    version_known: bool,
    target_name: String,
    /// The pull request a GitHub run captured.
    #[schema(required = true, value_type = Option<u64>)]
    pull_request: Option<std::num::NonZeroU64>,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    /// Labels of test settings recorded as not set when `setting_not_set` is among the
    /// coverage reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unset_settings: Vec<String>,
    /// Labels of test settings recorded as overlapping when `overlapping_settings` is among the
    /// coverage reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    overlapping_settings: Vec<String>,
    /// Labels of the settings a pass rests on although the source does not report their value:
    /// they were entered in the workspace and are not checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entered_settings: Vec<String>,
}

#[derive(Debug, Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestPinnedControl)]
pub(crate) struct PinnedControl {
    control_id: String,
    title: String,
    control_revision: i32,
    check_id: String,
}

/// A control the rule checks, before any result is pinned to it: its current revision names the
/// rule, or it was adopted from a starter entry that names the rule among its connector tests.
#[derive(Debug, Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestIntendedControl)]
pub(crate) struct IntendedControl {
    control_id: String,
    title: String,
    /// The control's current revision.
    control_revision: i32,
    /// The rule version the control, or its starter entry, names.
    rule_version: String,
}

/// A starter library entry that names the rule and that the workspace has not adopted:
/// adopting it gives the workspace a control the rule is meant to evidence.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestStarterControl)]
pub(crate) struct StarterControl {
    entry_id: String,
    title: String,
}

/// A control the workspace adopted from a starter entry whose automated rule is this one, whose
/// current revision no longer names it.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = TestDetachedControl)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DetachedControl {
    control_id: String,
    title: String,
    /// The control's current revision.
    control_revision: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestRuleDetail)]
pub struct RuleDetail {
    pub(crate) entry: CatalogEntry,
    /// What members decided about whether the test applies to the workspace.
    applicability: test_applicability::Applicability,
    /// The resources the results of `entry` left out because a member decided so, by name. None of
    /// them counts as passed.
    left_out: Vec<left_out_resources::LeftOutResource>,
    /// What the check of infrastructure code said about the latest pull requests, for 90 days. No
    /// evidence, and no part of the test's result. Empty for a reviewer.
    code_checks: Vec<code_checks::CodeCheck>,
    runs: Vec<Run>,
    /// Pass as `after` to read older runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_after: Option<String>,
    /// Controls that pin one of the rule's checks as evidence.
    controls: Vec<PinnedControl>,
    /// Controls this rule checks, by their current revision or their starter entry's connector
    /// tests, whether or not it has run.
    intended_controls: Vec<IntendedControl>,
    /// Starter library entries that name this rule and that the workspace has not adopted,
    /// which give intended controls once adopted.
    starter_controls: Vec<StarterControl>,
    /// Controls adopted from a starter entry that names this rule whose current revision no
    /// longer names it, so adopting the entry again is not possible.
    detached_controls: Vec<DetachedControl>,
    /// Since when the rule's source is disconnected, so that its runs are from before then; absent
    /// while it is connected or when it never was.
    #[serde(skip_serializing_if = "Option::is_none")]
    source_disconnected_at: Option<DateTime<Utc>>,
    /// The settings the rule judges with, each with where its value comes from. Empty for a rule
    /// without settings, and for a reviewer, who reads the values recorded on each result.
    pub(crate) settings: Vec<crate::test_settings_routes::SettingView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

#[derive(FromRow)]
struct ResultRow {
    rule_id: String,
    rule_version: String,
    provider: String,
    target_id: String,
    target_name: String,
    check_id: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    coverage: String,
    coverage_reasons: Vec<String>,
    unset_settings: Vec<String>,
    overlapping_settings: Vec<String>,
    entered_settings: Vec<String>,
    last_complete_run_at: Option<DateTime<Utc>>,
    lapsed: bool,
    unread_since: Option<DateTime<Utc>>,
}

fn coverage(value: &str) -> CoverageState {
    CoverageState::parse(value).unwrap_or(CoverageState::Unknown)
}

fn reasons(values: &[String]) -> Vec<CoverageReason> {
    values
        .iter()
        .filter_map(|value| CoverageReason::parse(value))
        .collect()
}

fn version_known(rules: &[CatalogRule], rule_id: &str, version: &str) -> bool {
    find(rules, rule_id).is_some_and(|entry| entry.knows_version(version))
}

impl ScopeState {
    /// Whether the scope only says that no run has read it yet ([`unread_scope`]).
    pub(crate) fn never_read(&self) -> bool {
        self.check_id.is_none() && self.coverage == CoverageState::Unknown
    }

    /// Whether the scope names a target that no run has read since it was added, selected or put back
    /// in scope, as the web app's `isUnreadTarget` tells it from a run that found its source
    /// unavailable.
    fn awaits_first_run(&self) -> bool {
        self.never_read()
            && self.run_reason.is_none()
            && self.coverage_reasons == [CoverageReason::SourceUnavailable]
    }
}

impl ResultRow {
    fn scope(self, rules: &[CatalogRule]) -> ScopeState {
        ScopeState {
            version_known: version_known(rules, &self.rule_id, &self.rule_version),
            target_id: self.target_id,
            target_name: self.target_name,
            result: self.result,
            rule_version: self.rule_version,
            check_id: Some(self.check_id),
            checked_at: self.checked_at,
            coverage: coverage(&self.coverage),
            coverage_reasons: reasons(&self.coverage_reasons),
            unset_settings: self.unset_settings,
            overlapping_settings: self.overlapping_settings,
            entered_settings: self.entered_settings,
            run_reason: None,
            last_complete_run_at: self.last_complete_run_at,
            lapsed: self.lapsed,
            exception_until: None,
            unread_since: self.unread_since,
        }
    }
}

/// The latest scheduled GitHub run per repository, as the schedule recorded it.
#[derive(FromRow)]
struct ScheduledRow {
    target_id: String,
    target_name: String,
    rule_version: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    complete: bool,
    reason: Option<String>,
    check_id: Option<String>,
    last_complete_run_at: Option<DateTime<Utc>>,
    lapsed: bool,
    unread_since: Option<DateTime<Utc>>,
}

impl ScheduledRow {
    fn scope(self, rules: &[CatalogRule]) -> ScopeState {
        ScopeState {
            version_known: version_known(rules, github::RULE.id, &self.rule_version),
            target_id: self.target_id,
            target_name: self.target_name,
            result: self.result,
            rule_version: self.rule_version,
            check_id: self.check_id,
            checked_at: self.checked_at,
            coverage: if self.complete {
                CoverageState::Complete
            } else {
                CoverageState::Partial
            },
            coverage_reasons: Vec::new(),
            unset_settings: Vec::new(),
            overlapping_settings: Vec::new(),
            entered_settings: Vec::new(),
            run_reason: self.reason,
            last_complete_run_at: self.last_complete_run_at,
            lapsed: self.lapsed,
            exception_until: None,
            unread_since: self.unread_since,
        }
    }
}

/// Per repository, the outcome, coverage and reason of the latest scheduled GitHub
/// run and the time of the latest complete one, read from the per-run record the
/// GitHub schedule screen shows. A run fails when any of its pull requests failed and
/// passes only when it read its whole window; a reviewer reads a run only when one of
/// its pull requests is selected for them.
async fn scheduled_results(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rules: &[CatalogRule],
) -> Result<Vec<ScopeState>, sqlx::Error> {
    let rows: Vec<ScheduledRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH visible AS (
             SELECT run.id, run.repository_id::text AS target_id, run.rule_version,
                    run.outcome AS result, run.recorded_at AS checked_at, run.complete, run.reason
             FROM github_scheduled_check_runs run
             WHERE run.workspace_id = $1 AND ($2::text IS NULL OR EXISTS (
                 SELECT 1 FROM github_scheduled_check_run_checks link
                 JOIN connector_check_records record
                   ON (record.workspace_id, record.check_id) = (link.workspace_id, link.check_id)
                 WHERE (link.workspace_id, link.run_id) = (run.workspace_id, run.id) AND {VISIBLE}
             ))
         ), latest AS (
             SELECT DISTINCT ON (target_id) *,
                    max(checked_at) FILTER (WHERE complete)
                        OVER (PARTITION BY target_id) AS last_complete_run_at
             FROM visible
             ORDER BY target_id, id DESC
         )
         SELECT latest.target_id, latest.rule_version, latest.result, latest.checked_at,
                latest.complete, latest.reason, latest.last_complete_run_at, shown.check_id,
                COALESCE(shown.target_name, named.target_name, latest.target_id) AS target_name,
                NOT counted.counts AS lapsed,
                CASE WHEN NOT counted.counts THEN (
                    SELECT known.returned_at FROM connector_repositories_left known
                    WHERE (known.workspace_id, known.provider, known.repository_id) = ($1, 'github', latest.target_id)
                      AND latest.checked_at <= known.returned_at
                ) END AS unread_since
         FROM latest
         CROSS JOIN LATERAL (SELECT {counts} AS counts) counted
         LEFT JOIN LATERAL (
             SELECT record.check_id, record.target_name
             FROM github_scheduled_check_run_checks link
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = (link.workspace_id, link.check_id)
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE (link.workspace_id, link.run_id) = ($1, latest.id) AND {VISIBLE}
             ORDER BY checks.status = latest.result DESC, checks.checked_at DESC, checks.id DESC
             LIMIT 1
         ) shown ON TRUE
         LEFT JOIN LATERAL (
             SELECT record.target_name FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE shown.target_name IS NULL AND {VISIBLE} AND record.rule_id = $3
               AND (record.target_id = latest.target_id OR split_part(record.target_id, '#', 1) = latest.target_id)
             ORDER BY checks.checked_at DESC, checks.id DESC
             LIMIT 1
         ) named ON TRUE
         ORDER BY latest.target_id",
        counts = result_counts(
            "$1",
            "'github'",
            // The run says what its pull requests do, so a failure counts as theirs.
            "latest.target_id || '#'",
            "latest.result::text",
            "latest.checked_at",
        ),
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(github::RULE.id)
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().map(|row| row.scope(rules)).collect())
}

/// The latest result of the rule in each place it reads, where that result failed and still counts.
pub(crate) async fn failed_checks(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    github_installation: Option<NonZeroU64>,
    rule: &CatalogRule,
) -> Result<Vec<String>, sqlx::Error> {
    if rule.scheduled() {
        let scopes = scheduled_results(connection, viewer, crate::test_catalog::SHIPPED).await?;
        return Ok(scopes
            .into_iter()
            .filter(|scope| scope.result == CheckStatus::Failed && !scope.lapsed)
            .filter_map(|scope| scope.check_id)
            .collect());
    }
    let rows = latest_results(
        connection,
        viewer,
        github_installation,
        Some(&[rule.rule.id]),
    )
    .await?;
    Ok(rows
        .into_iter()
        .filter(|row| row.result == CheckStatus::Failed && !row.lapsed)
        .map(|row| row.check_id)
        .collect())
}

/// The rules of which the reviewer may read any record, however old and whichever installation read
/// it.
async fn visible_rules(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let rules: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT record.rule_id FROM connector_check_records record
         WHERE {VISIBLE} AND record.check_id IN ({SELECTED})
           AND record.target_id NOT LIKE 'prowler:%'"
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .fetch_all(connection)
    .await?;
    Ok(rules.into_iter().collect())
}

/// Whether the viewer may read any record of the rule.
async fn any_visible(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM connector_check_records record
                        WHERE {VISIBLE} AND record.target_id NOT LIKE 'prowler:%' AND record.rule_id = $3)"
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_id)
    .fetch_one(connection)
    .await
}

/// Those of the rules the viewer may read any record of.
async fn rules_with_records(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rule_ids: &[&str],
) -> Result<BTreeSet<String>, sqlx::Error> {
    if rule_ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let rules: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT asked.rule_id FROM unnest($3::text[]) AS asked(rule_id)
         WHERE EXISTS (SELECT 1 FROM connector_check_records record
                       WHERE {VISIBLE} AND record.target_id NOT LIKE 'prowler:%'
                         AND record.rule_id = asked.rule_id)"
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_ids)
    .fetch_all(connection)
    .await?;
    Ok(rules.into_iter().collect())
}

/// The latest visible result per rule and resource scope, with the time of the
/// most recent run in that scope that read its full scope. A GitHub organization result counts
/// only when it was read through `github`, the installation the connection uses now: one read
/// through another installation, or recorded before results carried their installation, stays
/// recorded and among the rule's runs but is neither the scope's result nor its last complete run.
/// A custom test's results belong to its own list, never to the tests of its connector.
async fn latest_results(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    github: Option<NonZeroU64>,
    rule_ids: Option<&[&str]>,
) -> Result<Vec<ResultRow>, sqlx::Error> {
    let organization_rules: Vec<&str> = ORGANIZATION_RULES.iter().map(|rule| rule.id).collect();
    // For the workspace's own members a target's current result is its head, so its history is not
    // read. An organization result read through another installation, or one not shared with a
    // reviewer, can hide an older one that counts, so there every record of theirs is a candidate.
    let candidates = if viewer.reviewer.is_none() {
        "SELECT head.check_id FROM live_connector_heads head
         WHERE head.workspace_id = $1 AND ($3::text[] IS NULL OR head.rule_id = ANY($3))
           AND NOT (head.provider = 'github' AND head.rule_id = ANY($4))
         UNION ALL
         SELECT record.check_id FROM connector_check_records record
         WHERE record.workspace_id = $1 AND ($3::text[] IS NULL OR record.rule_id = ANY($3))
           AND record.provider = 'github' AND record.rule_id = ANY($4)"
    } else {
        &format!(
            "SELECT DISTINCT record.check_id
             FROM ({SELECTED}) selected
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = ($1, selected.check_id)
             WHERE $3::text[] IS NULL OR record.rule_id = ANY($3)"
        )
    };
    let current = format!(
        "{VISIBLE} AND record.target_id NOT LIKE 'prowler:%'
         AND NOT EXISTS (SELECT 1 FROM custom_rule_results custom
                         WHERE (custom.workspace_id, custom.check_id)
                             = (record.workspace_id, record.check_id))
         -- A removed AWS account no longer counts, and one added again counts from then on.
         AND NOT {left}
         AND (record.provider <> 'github' OR NOT record.rule_id = ANY($4)
              OR EXISTS (SELECT 1 FROM github_organization_reads link
                         WHERE (link.workspace_id, link.check_id)
                               = (record.workspace_id, record.check_id)
                           AND link.installation_id = $5::text::numeric))",
        left = checks::left_by_aws_account(
            "record.workspace_id",
            "record.provider",
            "record.target_id",
            "checks.checked_at",
        ),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH candidate AS ({candidates}), latest AS (
             SELECT DISTINCT ON (record.rule_id, record.target_id)
                    record.rule_id, record.rule_version, record.provider, record.target_id,
                    record.target_name, record.check_id, checks.status AS result, checks.checked_at,
                    record.coverage
             FROM candidate
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = ($1, candidate.check_id)
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE {current}
             ORDER BY record.rule_id, record.target_id, checks.checked_at DESC, record.check_id DESC
         )
         SELECT latest.*, record.coverage_reasons,
                {UNSET_SETTINGS_SQL} AS unset_settings,
                {OVERLAPPING_SETTINGS_SQL} AS overlapping_settings,
                {ENTERED_SETTINGS_SQL} AS entered_settings,
                CASE WHEN latest.coverage = 'complete' THEN latest.checked_at ELSE (
                    SELECT max(checks.checked_at)
                    FROM connector_check_records record
                    JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
                    WHERE (record.provider, record.rule_id, record.target_id)
                          = (latest.provider, latest.rule_id, latest.target_id)
                      AND record.coverage = 'complete' AND {current}
                ) END AS last_complete_run_at,
                NOT counted.counts AS lapsed,
                CASE WHEN NOT counted.counts THEN (
                    SELECT known.returned_at FROM connector_repositories_left known
                    WHERE (known.workspace_id, known.provider, known.repository_id)
                          = ($1, latest.provider, split_part(latest.target_id, '#', 1))
                      AND connector_repository_unread($1, latest.provider, latest.rule_id, latest.target_id)
                ) END AS unread_since
         FROM latest
         JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = ($1, latest.check_id)
         CROSS JOIN LATERAL (SELECT {counts} AS counts) counted
         ORDER BY latest.rule_id, latest.target_id",
        counts = result_counts(
            "$1",
            "latest.provider",
            "latest.target_id",
            "latest.result::text",
            "latest.checked_at",
        ),
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_ids)
    .bind(&organization_rules)
    .bind(github.map(|installation| installation.to_string()))
    .fetch_all(connection)
    .await
}

/// The latest results as the workspace's own members read them. For a reviewer they only decide
/// whether [`add_unshared_accounts`] holds a test back; nothing of them is shown.
async fn workspace_results(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    sources: &Sources,
    rule_ids: &[&str],
) -> Result<Vec<ResultRow>, sqlx::Error> {
    let workspace = Viewer {
        reviewer: None,
        ..viewer
    };
    latest_results(
        connection,
        workspace,
        sources.github_installation,
        Some(rule_ids),
    )
    .await
}

/// A target without a result, which holds its test back.
fn unread_scope(
    catalog_rule: &CatalogRule,
    target_id: String,
    target_name: String,
    since: DateTime<Utc>,
    coverage_reasons: Vec<CoverageReason>,
) -> ScopeState {
    ScopeState {
        target_id,
        target_name,
        result: CheckStatus::InsufficientEvidence,
        rule_version: catalog_rule.rule.version.to_owned(),
        version_known: true,
        check_id: None,
        checked_at: since,
        coverage: CoverageState::Unknown,
        coverage_reasons,
        unset_settings: Vec::new(),
        overlapping_settings: Vec::new(),
        entered_settings: Vec::new(),
        run_reason: None,
        last_complete_run_at: None,
        lapsed: false,
        exception_until: None,
        unread_since: None,
    }
}

/// Lists each connected AWS account the test has not read yet as insufficient evidence, once
/// another account has a result that counts, so the test does not pass on the accounts read so far.
fn add_unread_accounts(
    scopes: &mut Vec<ScopeState>,
    sources: &Sources,
    catalog_rule: &CatalogRule,
) {
    if catalog_rule.provider() != Provider::Aws || scopes.iter().all(|scope| scope.lapsed) {
        return;
    }
    for account in &sources.aws_accounts {
        let Some(added_at) = account.added_at else {
            continue;
        };
        if scopes
            .iter()
            .any(|scope| scope.target_id == account.account_id)
        {
            continue;
        }
        scopes.push(unread_scope(
            catalog_rule,
            account.account_id.clone(),
            account.target_name.clone(),
            added_at,
            vec![CoverageReason::SourceUnavailable],
        ));
    }
}

/// Shows each repository that is back in scope and was not read since as insufficient evidence: its
/// old result does not count, and the results of the other repositories do not speak for it.
fn hold_back_unread(scopes: &mut [ScopeState]) {
    for scope in scopes {
        let Some(returned_at) = scope.unread_since else {
            continue;
        };
        scope.result = CheckStatus::InsufficientEvidence;
        scope.check_id = None;
        scope.checked_at = returned_at;
        scope.coverage = CoverageState::Unknown;
        scope.coverage_reasons = vec![CoverageReason::SourceUnavailable];
        scope.unset_settings.clear();
        scope.overlapping_settings.clear();
        scope.entered_settings.clear();
        scope.run_reason = None;
        scope.lapsed = false;
    }
}

/// A selected repository, or a subscription or project to be read, that a test never read, while it
/// read another one.
#[derive(FromRow)]
struct NeverRead {
    rule_id: String,
    target_id: String,
    target_name: String,
    since: DateTime<Utc>,
}

/// The targets each of the `rules` never read, by the rule. Every screen and total asks
/// the same question ([`checks::target_never_read`]).
async fn never_read(
    connection: &mut PgConnection,
    workspace: &str,
    rules: impl Iterator<Item = &CatalogRule>,
) -> Result<BTreeMap<String, Vec<NeverRead>>, sqlx::Error> {
    let (providers, ids): (Vec<&str>, Vec<&str>) = rules
        .filter(|rule| checks::CHOSEN_TARGET_PROVIDERS.contains(&rule.provider()))
        .map(|rule| (rule.provider().as_str(), rule.rule.id))
        .unzip();
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows: Vec<NeverRead> = sqlx::query_as(
        // A cloud target has no name of its own; its newest result of any test may have given it one.
        "WITH missing AS MATERIALIZED (
             SELECT asked.provider, asked.rule_id, found.*
             FROM unnest($2::text[], $3::text[]) AS asked(provider, rule_id)
             CROSS JOIN LATERAL connector_targets_never_read($1, asked.provider, asked.rule_id) found
         ), named AS (
             SELECT DISTINCT ON (head.provider, head.target_id)
                    head.provider, head.target_id, record.target_name
             FROM live_connector_heads head
             JOIN connector_check_records record USING (workspace_id, check_id)
             WHERE head.workspace_id = $1 AND (head.provider, head.target_id) IN (
                 SELECT provider, target_id FROM missing WHERE target_name IS NULL)
             ORDER BY head.provider, head.target_id, head.checked_at DESC
         )
         SELECT missing.rule_id, missing.target_id, missing.since,
                COALESCE(missing.target_name, named.target_name, missing.target_id) AS target_name
         FROM missing LEFT JOIN named USING (provider, target_id)
         ORDER BY missing.rule_id, missing.target_id",
    )
    .bind(workspace)
    .bind(providers)
    .bind(ids)
    .fetch_all(connection)
    .await?;
    let mut by_rule: BTreeMap<String, Vec<NeverRead>> = BTreeMap::new();
    for row in rows {
        by_rule.entry(row.rule_id.clone()).or_default().push(row);
    }
    Ok(by_rule)
}

/// What a reviewer sees in place of the targets no run has read.
const UNSHARED_RESOURCES: &str = "Resources not shared with you";
/// The target ID of that row; the web app translates the row's name by it.
const UNSHARED_RESOURCES_ID: &str = "not-shared-resources";

/// Lists each target the test never read as insufficient evidence, once another one has
/// a result that counts. A reviewer reads one row that names none of them.
fn add_never_read(
    scopes: &mut Vec<ScopeState>,
    missing: &[NeverRead],
    viewer: Viewer<'_>,
    catalog_rule: &CatalogRule,
) {
    if scopes.iter().all(|scope| scope.lapsed) {
        return;
    }
    // Without one, the reviewer's own row already holds the test back.
    let newest_run = scopes
        .iter()
        .filter(|scope| !scope.never_read())
        .map(|scope| scope.checked_at)
        .max();
    let missing: Vec<ScopeState> = missing
        .iter()
        .map(|target| {
            unread_scope(
                catalog_rule,
                target.target_id.clone(),
                target.target_name.clone(),
                target.since,
                vec![CoverageReason::SourceUnavailable],
            )
        })
        .collect();
    if viewer.reviewer.is_none() {
        scopes.extend(missing);
    } else if let (Some(first), Some(newest_run)) = (missing.into_iter().next(), newest_run) {
        scopes.push(ScopeState {
            target_id: UNSHARED_RESOURCES_ID.to_owned(),
            target_name: UNSHARED_RESOURCES.to_owned(),
            coverage_reasons: Vec::new(),
            // Not when the repository was selected, which is not theirs to know.
            checked_at: newest_run,
            ..first
        });
    }
}

/// What a reviewer sees in place of the AWS accounts that hold a test back and are not shared.
const UNSHARED_ACCOUNTS: &str = "AWS accounts not shared with you";
/// The target ID of that row; the web app translates the row's name by it.
const UNSHARED_ACCOUNTS_ID: &str = "not-shared";

/// Holds a reviewer's test back while the workspace's own view of it (`all`) does not pass: an
/// account none of whose results is shared with them failed, or was not read. The row names no
/// account and does not say which of the two it is.
fn add_unshared_accounts(
    scopes: &mut Vec<ScopeState>,
    mut all: Vec<ScopeState>,
    sources: &Sources,
    catalog_rule: &CatalogRule,
) {
    let holds_back = |scope: &ScopeState| {
        matches!(
            scope.result,
            CheckStatus::Failed | CheckStatus::InsufficientEvidence
        )
    };
    let Some(checked_at) = scopes.iter().map(|scope| scope.checked_at).max() else {
        return;
    };
    if catalog_rule.provider() != Provider::Aws || scopes.iter().any(holds_back) {
        return;
    }
    add_unread_accounts(&mut all, sources, catalog_rule);
    let held_back = all.iter().any(|scope| {
        holds_back(scope)
            && !scopes
                .iter()
                .any(|shared| shared.target_id == scope.target_id)
    });
    if held_back {
        scopes.push(unread_scope(
            catalog_rule,
            UNSHARED_ACCOUNTS_ID.to_owned(),
            UNSHARED_ACCOUNTS.to_owned(),
            checked_at,
            Vec::new(),
        ));
    }
}

fn entry(
    catalog_rule: &CatalogRule,
    direct: &DirectMappings,
    sources: &Sources,
    scopes: Vec<ScopeState>,
) -> CatalogEntry {
    let provider = catalog_rule.provider();
    let connector_health = sources.health(provider);
    let state = if connector_health == HealthState::NotConfigured {
        RuleState::Disabled
    } else if scopes.is_empty() {
        RuleState::NeverRun
    } else {
        RuleState::Run
    };
    let interval = match provider {
        Provider::Github => sources.github_interval_hours,
        Provider::GoogleWorkspace => sources.google_workspace_interval_hours,
        Provider::GoogleCloud => sources.google_cloud_interval_hours,
        Provider::Azure => sources.azure_interval_hours,
        Provider::Aws => sources.aws_interval_hours,
        Provider::Entra => sources.entra_interval_hours,
        Provider::Okta => sources.okta_interval_hours,
        Provider::Rippling => sources.rippling_interval_hours,
        Provider::Jumpcloud => sources.jumpcloud_interval_hours,
        Provider::Supabase => sources.supabase_interval_hours,
        Provider::Vercel => sources.vercel_interval_hours,
        Provider::Cloudflare => sources.cloudflare_interval_hours,
        Provider::Netlify => sources.netlify_interval_hours,
        Provider::Render => sources.render_interval_hours,
        Provider::Digitalocean => sources.digitalocean_interval_hours,
        Provider::MongodbAtlas => sources.mongodb_atlas_interval_hours,
        Provider::Intune => sources.intune_interval_hours,
        Provider::JamfPro => sources.jamf_pro_interval_hours,
        Provider::Kandji => sources.kandji_interval_hours,
        Provider::AzureDevops => sources.azure_devops_interval_hours,
        Provider::Bitbucket => sources.bitbucket_interval_hours,
        Provider::Gitlab => sources.gitlab_interval_hours,
        Provider::CrowdstrikeFalcon => sources.crowdstrike_falcon_interval_hours,
        Provider::MicrosoftDefenderEndpoint => sources.microsoft_defender_endpoint_interval_hours,
        Provider::Datadog => sources.datadog_interval_hours,
        Provider::Knowbe4 => sources.knowbe4_interval_hours,
        Provider::Onepassword => sources.onepassword_interval_hours,
        Provider::Pagerduty => sources.pagerduty_interval_hours,
        Provider::Bamboohr => sources.bamboohr_interval_hours,
        Provider::Deel => sources.deel_interval_hours,
        Provider::Jira => sources.jira_interval_hours,
        Provider::Linear => sources.linear_interval_hours,
        Provider::Snyk => sources.snyk_interval_hours,
        Provider::SophosCentral => sources.sophos_central_interval_hours,
        Provider::Snowflake => sources.snowflake_interval_hours,
        Provider::TenableVm => sources.tenable_vm_interval_hours,
        Provider::QualysVmdr => sources.qualys_vmdr_interval_hours,
        Provider::Fleet => sources.fleet_interval_hours,
        Provider::Personio => sources.personio_interval_hours,
        Provider::Hibob => sources.hibob_interval_hours,
        Provider::Auth0 => sources.auth0_interval_hours,
        Provider::Tailscale => sources.tailscale_interval_hours,
        Provider::Sentinelone => sources.sentinelone_interval_hours,
        Provider::Oci => sources.oci_interval_hours,
        Provider::Anthropic => sources.anthropic_interval_hours,
        Provider::Openai => sources.openai_interval_hours,
        Provider::Clerk => sources.clerk_interval_hours,
        Provider::Doppler => sources.doppler_interval_hours,
        Provider::Hetzner => sources.hetzner_interval_hours,
        Provider::Terraform => sources.terraform_interval_hours,
        Provider::Kubernetes => sources.kubernetes_interval_hours,
        Provider::Sentry => sources.sentry_interval_hours,
        Provider::Posthog => sources.posthog_interval_hours,
        Provider::Notion => sources.notion_interval_hours,
        Provider::Confluence => sources.confluence_interval_hours,
        Provider::Zendesk => sources.zendesk_interval_hours,
        Provider::EmailDomain => sources.email_domain_interval_hours,
        Provider::Websites => sources.websites_interval_hours,
        Provider::Slack | Provider::PeopleJoins | Provider::CustomLists => None,
    };
    let cadence = match interval {
        Some(interval_hours) => Cadence::Scheduled { interval_hours },
        None => Cadence::OnRequest,
    };
    CatalogEntry {
        rule_id: catalog_rule.rule.id,
        title: catalog_rule.rule.title,
        provider,
        version: catalog_rule.rule.version,
        permissions: catalog_rule.rule.permissions.to_vec(),
        resource_scope: catalog_rule.resource_scope,
        cadence,
        requirements: direct
            .of(catalog_rule.rule.id)
            .iter()
            .map(|supported| Requirement {
                framework: supported.framework,
                framework_name: supported.framework_name,
                edition: supported.edition,
                identifier: supported.identifier,
                title: supported.title,
            })
            .collect(),
        how_to_fix: catalog_rule.how_to_fix,
        current: catalog_rule.versions[0],
        connector_health,
        state,
        has_past_runs: false,
        needed: true,
        not_applicable: false,
        scopes,
        owner: None,
    }
}

/// The rules a member decided do not apply to the workspace (`test_rule_not_applicable`).
async fn rules_not_applicable(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HashSet<String>, sqlx::Error> {
    let rules: Vec<String> = sqlx::query_scalar(
        "SELECT decided.rule_id FROM (
             SELECT DISTINCT rule_id FROM test_applicability_decisions WHERE workspace_id = $1
         ) decided
         WHERE test_rule_not_applicable($1, decided.rule_id)",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(rules.into_iter().collect())
}

/// The catalog rules of `rules` the workspace does not follow (`test_rule_needed`).
pub(crate) async fn unfollowed_rules(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[&CatalogRule],
) -> Result<HashSet<String>, sqlx::Error> {
    let (providers, ids): (Vec<&str>, Vec<&str>) = rules
        .iter()
        .map(|rule| (rule.provider().as_str(), rule.rule.id))
        .unzip();
    let unfollowed: Vec<String> = sqlx::query_scalar(
        "SELECT rule.id FROM unnest($2::text[], $3::text[]) AS rule(provider, id)
         WHERE NOT test_rule_needed($1, rule.provider, rule.id)",
    )
    .bind(workspace)
    .bind(&providers)
    .bind(&ids)
    .fetch_all(connection)
    .await?;
    Ok(unfollowed.into_iter().collect())
}

/// The scopes of one catalog rule the viewer may read.
pub(crate) struct RuleScopes<'r> {
    pub(crate) rule: &'r CatalogRule,
    pub(crate) scopes: Vec<ScopeState>,
}

/// What the stored results say about every catalog rule the viewer may read, and the stored
/// results of rules this release does not describe.
pub(crate) struct Results<'r> {
    pub(crate) rules: Vec<RuleScopes<'r>>,
    unknown: Vec<UnknownRule>,
}

/// Every catalog entry with its per-scope state, plus stored results of unknown rules.
/// A reviewer sees only entries backed by a check selected for them, whether or not that check is
/// the rule's latest result for the connection as it is now.
pub(crate) async fn catalog(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    sources: &Sources,
    rules: &[CatalogRule],
    direct: &DirectMappings,
) -> Result<Catalog, sqlx::Error> {
    let Results { rules, unknown } = results(connection, viewer, sources, rules).await?;
    let catalog_rules: Vec<&CatalogRule> = rules.iter().map(|item| item.rule).collect();
    let unfollowed = unfollowed_rules(connection, viewer.workspace, &catalog_rules).await?;
    let not_applicable = rules_not_applicable(connection, viewer.workspace).await?;
    let mut entries: Vec<CatalogEntry> = rules
        .into_iter()
        .map(|item| {
            let mut entry = entry(item.rule, direct, sources, item.scopes);
            entry.needed = !unfollowed.contains(entry.rule_id);
            entry.not_applicable = not_applicable.contains(entry.rule_id);
            entry
        })
        .collect();
    let never_run: Vec<&str> = entries
        .iter()
        .filter(|entry| entry.state == RuleState::NeverRun)
        .map(|entry| entry.rule_id)
        .collect();
    let recorded = rules_with_records(connection, viewer, &never_run).await?;
    for entry in &mut entries {
        entry.has_past_runs = recorded.contains(entry.rule_id);
    }
    Ok(Catalog {
        entries,
        unknown,
        access: None,
    })
}

/// The latest results behind the catalog, read once for every rule, without describing the
/// rules.
pub(crate) async fn results<'r>(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    sources: &Sources,
    rules: &'r [CatalogRule],
) -> Result<Results<'r>, sqlx::Error> {
    let mut by_rule: BTreeMap<String, Vec<ResultRow>> = BTreeMap::new();
    for row in latest_results(connection, viewer, sources.github_installation, None).await? {
        by_rule.entry(row.rule_id.clone()).or_default().push(row);
    }
    let selected = match viewer.reviewer {
        Some(_) => visible_rules(connection, viewer).await?,
        None => BTreeSet::new(),
    };
    let mut every_account: BTreeMap<String, Vec<ScopeState>> = BTreeMap::new();
    if viewer.reviewer.is_some() {
        // Only a test with a result of theirs can be held back by an account they do not read.
        let shared: Vec<&str> = rules
            .iter()
            .filter(|rule| rule.provider() == Provider::Aws && by_rule.contains_key(rule.rule.id))
            .map(|rule| rule.rule.id)
            .collect();
        for row in workspace_results(connection, viewer, sources, &shared).await? {
            every_account
                .entry(row.rule_id.clone())
                .or_default()
                .push(row.scope(rules));
        }
    }
    let missing = never_read(connection, viewer.workspace, rules.iter()).await?;
    let mut entries = Vec::with_capacity(rules.len());
    for catalog_rule in rules {
        let rows = by_rule.remove(catalog_rule.rule.id).unwrap_or_default();
        let mut scopes: Vec<ScopeState> = if catalog_rule.scheduled() {
            scheduled_results(connection, viewer, rules).await?
        } else {
            let mut scopes = rows.into_iter().map(|row| row.scope(rules)).collect();
            if viewer.reviewer.is_none() {
                add_unread_accounts(&mut scopes, sources, catalog_rule);
            } else {
                let all = every_account
                    .remove(catalog_rule.rule.id)
                    .unwrap_or_default();
                add_unshared_accounts(&mut scopes, all, sources, catalog_rule);
            }
            scopes
        };
        hold_back_unread(&mut scopes);
        if let Some(missing) = missing.get(catalog_rule.rule.id) {
            add_never_read(&mut scopes, missing, viewer, catalog_rule);
        }
        if viewer.reviewer.is_some()
            && scopes.is_empty()
            && !selected.contains(catalog_rule.rule.id)
        {
            continue;
        }
        entries.push(RuleScopes {
            rule: catalog_rule,
            scopes,
        });
    }
    test_exceptions::note(
        connection,
        viewer,
        entries.iter_mut().flat_map(|item| item.scopes.iter_mut()),
    )
    .await?;
    let unknown = by_rule
        .into_iter()
        .filter_map(|(rule_id, rows)| {
            let provider = rows
                .first()
                .and_then(|row| Provider::parse(&row.provider))?;
            Some(UnknownRule {
                rule_id,
                provider,
                scopes: rows.into_iter().map(|row| row.scope(rules)).collect(),
            })
        })
        .collect();
    Ok(Results {
        rules: entries,
        unknown,
    })
}

/// The workspace's controls the rule checks, oldest first: [`intended_controls_of_rules`] for one.
pub(crate) async fn intended_controls(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    catalog_rule: &CatalogRule,
    library: &'static Library,
) -> Result<Vec<IntendedControl>, sqlx::Error> {
    let rules = std::slice::from_ref(catalog_rule);
    let controls = intended_controls_of_rules(connection, viewer, rules, library).await?;
    Ok(controls.into_iter().map(|(_, control)| control).collect())
}

#[derive(FromRow)]
struct AdoptedRow {
    library_entry_id: String,
    control_id: String,
    title: String,
    control_revision: i32,
    rule_version: Option<String>,
}

/// The starter entries that name the rule and that the workspace has not adopted, and the
/// controls it adopted from one whose automated rule it was and whose current revision no longer
/// names it. A connector test of the entry still checks its control, so it is never lost. An adopted
/// entry is never offered again, as the adoption itself refuses it.
pub(crate) async fn starter_and_detached_controls(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    catalog_rule: &CatalogRule,
    library: &'static Library,
) -> Result<(Vec<StarterControl>, Vec<DetachedControl>), sqlx::Error> {
    let entries: Vec<&LibraryEntry> = catalog_rule.starter_entries(library).collect();
    let entry_ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
    let adopted: Vec<AdoptedRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT adopted.library_entry_id, c.id::text AS control_id,
                COALESCE(latest.revision, 1) AS control_revision,
                snapshot.definition->>'title' AS title,
                snapshot.definition->>'automatedRule' AS rule_version
         FROM control_adoption_entries adopted
         JOIN program_controls c ON (c.workspace_id, c.id) = (adopted.workspace_id, adopted.control_id)
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (
             SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition
         ) snapshot
         WHERE adopted.workspace_id = $1 AND adopted.library_entry_id = ANY($2)
         ORDER BY c.id"
    )))
    .bind(viewer.workspace)
    .bind(&entry_ids)
    .fetch_all(connection)
    .await?;
    let connector_tests: HashSet<&str> = entries
        .iter()
        .filter(|entry| {
            let mut tests = entry.connector_tests.iter();
            tests.any(|named| catalog_rule.knows_version(named))
        })
        .map(|entry| entry.id.as_str())
        .collect();
    let starter = entries
        .iter()
        .filter(|entry| !adopted.iter().any(|row| row.library_entry_id == entry.id))
        .map(|entry| StarterControl {
            entry_id: entry.id.clone(),
            title: entry.title.clone(),
        })
        .collect();
    let detached = adopted
        .into_iter()
        .filter(|row| {
            !connector_tests.contains(row.library_entry_id.as_str())
                && !row
                    .rule_version
                    .as_deref()
                    .is_some_and(|version| catalog_rule.knows_version(version))
        })
        .map(|row| DetachedControl {
            control_id: row.control_id,
            title: row.title,
            control_revision: row.control_revision,
        })
        .collect();
    Ok((starter, detached))
}

/// The workspace's controls each of the rules checks, with the rule, oldest first: those whose
/// current revision names any version of it, and those adopted from a starter entry that names it
/// among its connector tests.
pub(crate) async fn intended_controls_of_rules(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rules: &[CatalogRule],
    library: &'static Library,
) -> Result<Vec<(&'static str, IntendedControl)>, sqlx::Error> {
    let rule_of: HashMap<&str, &'static str> = rules
        .iter()
        .flat_map(|rule| {
            let versions = rule.versions.iter();
            versions.map(|known| (known.version, rule.rule.id))
        })
        .collect();
    let versions: Vec<&str> = rule_of.keys().copied().collect();
    let (entries, tests): (Vec<&str>, Vec<&str>) = library
        .entries
        .iter()
        .flat_map(|entry| {
            let tests = entry.connector_tests.iter().map(String::as_str);
            tests.map(|version| (entry.id.as_str(), version))
        })
        .filter(|(_, version)| rule_of.contains_key(version))
        .unzip();
    let rows: Vec<IntendedControl> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id::text AS control_id, COALESCE(latest.revision, 1) AS control_revision,
                snapshot.definition->>'title' AS title, named.rule_version
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (
             SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition
         ) snapshot
         CROSS JOIN LATERAL (
             SELECT snapshot.definition->>'automatedRule' AS rule_version, 0 AS place
             WHERE snapshot.definition->>'automatedRule' = ANY($2)
             UNION ALL
             SELECT shipped.rule_version, 1
             FROM control_adoption_entries adopted
             JOIN unnest($3::text[], $4::text[]) AS shipped(entry_id, rule_version)
               ON shipped.entry_id = adopted.library_entry_id
             WHERE (adopted.workspace_id, adopted.control_id) = (c.workspace_id, c.id)
         ) named
         WHERE c.workspace_id = $1 AND c.retired_at IS NULL
         ORDER BY c.id, named.place, named.rule_version"
    )))
    .bind(viewer.workspace)
    .bind(&versions)
    .bind(&entries)
    .bind(&tests)
    .fetch_all(connection)
    .await?;
    // A control that names the test itself is listed once, with the version it names.
    let mut listed = HashSet::new();
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let rule = *rule_of.get(row.rule_version.as_str())?;
            listed
                .insert((rule, row.control_id.clone()))
                .then_some((rule, row))
        })
        .collect())
}

/// For every rule, the starter entries that name it and that the workspace has not adopted:
/// the starter controls of [`starter_and_detached_controls`] for every rule in one read.
pub(crate) async fn starter_controls_of_rules(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rules: &'static [CatalogRule],
    library: &'static Library,
) -> Result<BTreeMap<&'static str, Vec<StarterControl>>, sqlx::Error> {
    let entry_ids: Vec<&str> = library
        .entries
        .iter()
        .filter(|entry| entry.named_rules().next().is_some())
        .map(|entry| entry.id.as_str())
        .collect();
    let adopted: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT adopted.library_entry_id
         FROM control_adoption_entries adopted
         JOIN program_controls c ON (c.workspace_id, c.id) = (adopted.workspace_id, adopted.control_id)
         WHERE adopted.workspace_id = $1 AND adopted.library_entry_id = ANY($2)",
    )
    .bind(viewer.workspace)
    .bind(&entry_ids)
    .fetch_all(connection)
    .await?
    .into_iter()
    .collect();
    Ok(rules
        .iter()
        .map(|rule| {
            let starter = rule
                .starter_entries(library)
                .filter(|entry| !adopted.contains(&entry.id))
                .map(|entry| StarterControl {
                    entry_id: entry.id.clone(),
                    title: entry.title.clone(),
                })
                .collect();
            (rule.rule.id, starter)
        })
        .collect())
}

#[derive(FromRow)]
struct RunRow {
    check_id: String,
    title: String,
    rule_version: String,
    target_name: String,
    requested_scope: Vec<String>,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    coverage: String,
    coverage_reasons: Vec<String>,
    unset_settings: Vec<String>,
    overlapping_settings: Vec<String>,
    entered_settings: Vec<String>,
}

pub enum DetailError {
    NotFound,
    InvalidCursor,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for DetailError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// One rule's entry, a page of its visible runs newest first, and, for operators,
/// the controls that pin one of its checks, the controls that name it and the starter
/// entries that would add one.
#[allow(clippy::too_many_arguments)]
pub async fn rule(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    sources: &Sources,
    rules: &[CatalogRule],
    library: &'static Library,
    direct: &DirectMappings,
    rule_id: &str,
    after: Option<&str>,
) -> Result<RuleDetail, DetailError> {
    let catalog_rule = find(rules, rule_id).ok_or(DetailError::NotFound)?;
    let mut scopes: Vec<ScopeState> = if catalog_rule.scheduled() {
        scheduled_results(connection, viewer, rules).await?
    } else {
        let mut scopes = latest_results(
            connection,
            viewer,
            sources.github_installation,
            Some(&[rule_id]),
        )
        .await?
        .into_iter()
        .map(|row| row.scope(rules))
        .collect();
        if viewer.reviewer.is_none() {
            add_unread_accounts(&mut scopes, sources, catalog_rule);
        } else {
            let all = workspace_results(connection, viewer, sources, &[rule_id])
                .await?
                .into_iter()
                .map(|row| row.scope(rules))
                .collect();
            add_unshared_accounts(&mut scopes, all, sources, catalog_rule);
        }
        scopes
    };
    hold_back_unread(&mut scopes);
    let missing = never_read(connection, viewer.workspace, std::iter::once(catalog_rule)).await?;
    if let Some(missing) = missing.get(rule_id) {
        add_never_read(&mut scopes, missing, viewer, catalog_rule);
    }
    test_exceptions::note(connection, viewer, scopes.iter_mut()).await?;
    if viewer.reviewer.is_some()
        && scopes.is_empty()
        && !any_visible(connection, viewer, rule_id).await?
    {
        return Err(DetailError::NotFound);
    }
    let cursor = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as::<_, (DateTime<Utc>, String)>(sqlx::AssertSqlSafe(format!(
                "SELECT checks.checked_at, checks.id FROM connector_check_records record
                 JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
                 WHERE {VISIBLE} AND record.target_id NOT LIKE 'prowler:%' AND record.rule_id = $3 AND record.check_id = $4"
            )))
            .bind(viewer.workspace)
            .bind(viewer.reviewer)
            .bind(rule_id)
            .bind(after)
            .fetch_optional(&mut *connection)
            .await?
            .ok_or(DetailError::InvalidCursor)?,
        ),
    };
    let mut rows = sqlx::query_as::<_, RunRow>(sqlx::AssertSqlSafe(format!(
        "SELECT record.check_id, checks.title, record.rule_version, record.target_name,
                ARRAY(SELECT jsonb_array_elements_text(record.record->'run'->'requestedScope'))
                    AS requested_scope,
                checks.status AS result, checks.checked_at, record.coverage, record.coverage_reasons,
                {UNSET_SETTINGS_SQL} AS unset_settings,
                {OVERLAPPING_SETTINGS_SQL} AS overlapping_settings,
                {ENTERED_SETTINGS_SQL} AS entered_settings
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE {VISIBLE} AND record.target_id NOT LIKE 'prowler:%' AND record.rule_id = $3
           AND ($4::timestamptz IS NULL OR (checks.checked_at, checks.id) < ($4, $5))
         ORDER BY checks.checked_at DESC, checks.id DESC
         LIMIT $6"
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_id)
    .bind(cursor.as_ref().map(|(checked_at, _)| *checked_at))
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *connection)
    .await?;
    let next_after = (rows.len() > PAGE_SIZE).then(|| {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.check_id.clone())
    });
    let runs = rows
        .into_iter()
        .map(|row| Run {
            version_known: catalog_rule.knows_version(&row.rule_version),
            pull_request: (catalog_rule.provider() == Provider::Github)
                .then(|| github::pull_request(&row.requested_scope))
                .flatten(),
            check_id: row.check_id,
            title: row.title,
            rule_version: row.rule_version,
            target_name: row.target_name,
            result: row.result,
            checked_at: row.checked_at,
            coverage: coverage(&row.coverage),
            coverage_reasons: reasons(&row.coverage_reasons),
            unset_settings: row.unset_settings,
            overlapping_settings: row.overlapping_settings,
            entered_settings: row.entered_settings,
        })
        .collect();
    let controls = if viewer.reviewer.is_some() {
        Vec::new()
    } else {
        sqlx::query_as::<_, PinnedControl>(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT ON (link.control_id)
                    link.control_id::text AS control_id, link.control_revision, link.check_id,
                    COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'title' AS title
             FROM control_evidence_links link
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = (link.workspace_id, link.check_id)
             JOIN program_controls c ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE link.workspace_id = $1 AND link.removed_at IS NULL AND record.rule_id = $2
               AND record.target_id NOT LIKE 'prowler:%'
               AND c.retired_at IS NULL
             ORDER BY link.control_id, link.linked_at DESC, link.id DESC"
        )))
        .bind(viewer.workspace)
        .bind(rule_id)
        .fetch_all(&mut *connection)
        .await?
    };
    let (intended_controls, starter_controls, detached_controls) = if viewer.reviewer.is_some() {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let (starter_controls, detached_controls) =
            starter_and_detached_controls(connection, viewer, catalog_rule, library).await?;
        (
            intended_controls(connection, viewer, catalog_rule, library).await?,
            starter_controls,
            detached_controls,
        )
    };
    let source_disconnected_at =
        stopped_at(connection, viewer.workspace, catalog_rule.provider()).await?;
    let mut entry = entry(catalog_rule, direct, sources, scopes);
    entry.has_past_runs =
        entry.state == RuleState::NeverRun && any_visible(connection, viewer, rule_id).await?;
    entry.needed = unfollowed_rules(connection, viewer.workspace, &[catalog_rule])
        .await?
        .is_empty();
    let mut applicability =
        test_applicability::of_rule(connection, viewer.workspace, catalog_rule.rule.id).await?;
    entry.not_applicable = applicability.not_applicable;
    let shown: Vec<&str> = entry
        .scopes
        .iter()
        .filter_map(|scope| scope.check_id.as_deref())
        .collect();
    let mut left_out = left_out_resources::of_checks(connection, viewer.workspace, &shown).await?;
    if viewer.reviewer.is_some() {
        people::as_seen_by(Role::Reviewer, &mut applicability.decisions);
        people::as_seen_by(Role::Reviewer, &mut left_out);
    }
    let code_checks = if viewer.reviewer.is_some() {
        Vec::new()
    } else {
        code_checks::of_test(connection, viewer.workspace, rule_id).await?
    };
    Ok(RuleDetail {
        entry,
        applicability,
        left_out,
        code_checks,
        runs,
        next_after: next_after.flatten(),
        controls,
        intended_controls,
        starter_controls,
        detached_controls,
        source_disconnected_at,
        settings: Vec::new(),
        access: None,
    })
}
