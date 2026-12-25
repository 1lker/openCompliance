//! Three checks of an HCP Terraform or Terraform Enterprise organization, as pure functions of
//! what one run observed: production applies wait for a person (`terraform.apply-approval@1`),
//! two-factor sign-in is required (`terraform.two-factor-required@1`) and few people administer
//! the organization (`terraform.admin-count@1`).
//!
//! A stored receipt holds every observed setting (never a token) and replays offline to the same
//! outcome. Recorded checks carry compact judged inputs so portable exports replay offline and
//! reject tampering.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    client::{Data, Organization, Project, Workspace},
    constants::{
        AGENT_EXECUTION, EUROPE_HOST, LOCAL_EXECUTION, NAME_MAX, PASSWORD_POLICY, REMOTE_EXECUTION,
        TWO_FACTOR_POLICY,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// The team's access to the projects whose workspaces are read.
pub const WORKSPACE_PERMISSION: &str = "Terraform project access: Read, with runs Read";
/// What every member of an organization sees, a team token included.
pub const MEMBER_PERMISSION: &str = "Terraform organization member";

pub const APPROVAL_RULE: RuleIdentity = RuleIdentity {
    id: "terraform.apply-approval",
    version: "terraform.apply-approval@1",
    provider: Provider::Terraform,
    permissions: &[WORKSPACE_PERMISSION],
    check_prefix: "terraform-apply-approval",
    record_addressed: true,
    title: "Terraform production applies need approval",
    statement: "Every production workspace waits for a person to confirm a plan before Terraform applies it.",
};

pub const TWO_FACTOR_RULE: RuleIdentity = RuleIdentity {
    id: "terraform.two-factor-required",
    version: "terraform.two-factor-required@1",
    provider: Provider::Terraform,
    permissions: &[MEMBER_PERMISSION],
    check_prefix: "terraform-two-factor-required",
    record_addressed: true,
    title: "Terraform two-factor sign-in required",
    statement: "The Terraform organization requires two-factor authentication from every member.",
};

pub const ADMIN_RULE: RuleIdentity = RuleIdentity {
    id: "terraform.admin-count",
    version: "terraform.admin-count@1",
    provider: Provider::Terraform,
    permissions: &[MEMBER_PERMISSION],
    check_prefix: "terraform-admin-count",
    record_addressed: true,
    title: "Terraform owners and admins within the limit",
    statement: "The number of people who own or administer the Terraform organization must be at most the limit the operator set.",
};

pub const RULES: [RuleIdentity; 3] = [APPROVAL_RULE, TWO_FACTOR_RULE, ADMIN_RULE];

pub const CATALOG: [CatalogRule; 3] = [
    CatalogRule {
        rule: APPROVAL_RULE,
        resource_scope: "The workspaces the operator named as production, by name or by project, among those the token's team can see. A name that matches nothing leaves the result undecided.",
        how_to_fix: "In each listed workspace open Settings > General and turn off auto-apply for both runs and run triggers, and under Destruction and Deletion remove automatic destroy, also from its project. For missing evidence, name the production workspaces or projects in the test's settings and give the token's team custom access with runs set to Read on their projects.",
        versions: &[RuleVersion {
            version: APPROVAL_RULE.version,
            checks: "Pages GET /organizations/{name}/workspaces and /projects, asks GET /projects/{id} where the list leaves out a setting, and reads execution-mode, auto-apply, auto-apply-run-trigger and the auto-destroy settings of the workspace and its project. Runs are not read, because a run can carry variables, so an apply that someone starts from the command line with -auto-approve is not seen.",
            passes_when: "Every page was read, every production name matched, and every production workspace runs in Terraform with both auto-apply settings and automatic destroy off.",
            fails_when: "A production workspace has either auto-apply setting or automatic destroy on.",
            insufficient_when: "No production workspace is named, a name matches nothing the token sees, a workspace runs locally so Terraform does not control its applies, a setting is missing, a project that can hold a production workspace has workspaces the token does not see, or a page was not read, with no confirmed failure.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: TWO_FACTOR_RULE,
        resource_scope: "The sign-in policy of the connected organization.",
        how_to_fix: "As an organization owner open Settings > Authentication and choose Require two-factor. Every owner must have two-factor authentication on first. With single sign-on, require the second factor in the identity provider and keep that provider's own check.",
        versions: &[RuleVersion {
            version: TWO_FACTOR_RULE.version,
            checks: "Reads collaborator-auth-policy and saml-enabled from GET /organizations/{name}.",
            passes_when: "The policy is two_factor_mandatory and the organization is not in HCP Europe.",
            fails_when: "The policy is password and single sign-on is off.",
            insufficient_when: "The policy is password and single sign-on is on, or the organization is in HCP Europe, where another system holds the second factor, or the policy was not read or not stated.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ADMIN_RULE,
        resource_scope: "Members of the owners team and of every other visible team that may manage all workspaces, all projects, membership, teams or organization access. Secret teams are shown only to owners and their own members, so they are not counted.",
        how_to_fix: "Review the listed people, remove those who do not need these rights and set Maximum owners and admins to the approved limit. For missing evidence, set the owners team to Visible in its settings.",
        versions: &[RuleVersion {
            version: ADMIN_RULE.version,
            checks: "Pages GET /organizations/{name}/teams?include=users and counts each person once. Accounts behind team API tokens are listed but not counted.",
            passes_when: "Every page of visible teams was read, the owners team has at least one person and the count does not exceed the limit.",
            fails_when: "The count exceeds the limit.",
            insufficient_when: "The limit is unset, the owners team is not visible to the token, the organization is in HCP Europe, which has groups instead of teams, or a page or a member was not read, with no confirmed failure.",
            ..RuleVersion::BASE
        }],
    },
];

const WORKSPACES: &str = "production_workspaces";
const PROJECTS: &str = "production_projects";
const MAX_ADMINS: &str = "max_admins";

/// The longest workspace name Terraform accepts.
const WORKSPACE_NAME_MAX: usize = 90;

/// A workspace name, or a part of one with `*` for the rest.
fn valid_workspace_pattern(value: &str) -> bool {
    value.len() <= WORKSPACE_NAME_MAX
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*'))
}

fn valid_project_name(value: &str) -> bool {
    value.len() <= NAME_MAX && !value.contains(char::is_control)
}

pub const PARAMETERS: [RuleParameters; 3] = [
    RuleParameters {
        rule_id: APPROVAL_RULE.id,
        parameters: &[
            Parameter {
                key: WORKSPACES,
                label: "Production workspaces",
                description: "Workspaces that change production, by name. Use * for any text, such as *-prod.",
                kind: Kind::Names,
                default: None,
                valid_name: valid_workspace_pattern,
                name_hint: "Terraform workspace name",
                ignore_case: true,
            },
            Parameter {
                key: PROJECTS,
                label: "Production projects",
                description: "Projects whose workspaces all change production, by name.",
                kind: Kind::Names,
                default: None,
                valid_name: valid_project_name,
                name_hint: "Terraform project name",
                ignore_case: true,
            },
        ],
    },
    RuleParameters {
        rule_id: TWO_FACTOR_RULE.id,
        parameters: &[],
    },
    RuleParameters {
        rule_id: ADMIN_RULE.id,
        parameters: &[Parameter {
            key: MAX_ADMINS,
            label: "Maximum owners and admins",
            description: "The most people who may own or administer the Terraform organization.",
            kind: Kind::Count,
            default: None,
            valid_name: test_settings::any_name,
            name_hint: "",
            ignore_case: false,
        }],
    },
];

pub const JUDGES: [Judge; 3] = [
    Judge {
        rule_id: APPROVAL_RULE.id,
        rule_version: APPROVAL_RULE.version,
        judge: judge_approval,
    },
    Judge {
        rule_id: TWO_FACTOR_RULE.id,
        rule_version: TWO_FACTOR_RULE.version,
        judge: judge_two_factor,
    },
    Judge {
        rule_id: ADMIN_RULE.id,
        rule_version: ADMIN_RULE.version,
        judge: judge_admins,
    },
];

pub async fn resolve(
    db: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<[Settings; 3], sqlx::Error> {
    Ok([
        test_settings::resolve(db, workspace, &PARAMETERS[0]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[1]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[2]).await?,
    ])
}

#[derive(Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TerraformParameters)]
pub struct Parameters {
    pub production_workspaces: Vec<String>,
    pub production_projects: Vec<String>,
    #[schema(required = true)]
    pub max_admins: Option<u32>,
}

impl Parameters {
    pub fn from_settings(s: &[Settings; 3]) -> Self {
        Self {
            production_workspaces: s[0].names(WORKSPACES).unwrap_or_default(),
            production_projects: s[0].names(PROJECTS).unwrap_or_default(),
            max_admins: s[2].count(MAX_ADMINS),
        }
    }

    /// The setting a rule cannot decide without. Production is named by workspace, by project or
    /// by both, so only an empty pair is missing.
    pub fn missing(&self, i: usize) -> Vec<String> {
        let missing = match i {
            0 => self.production_workspaces.is_empty() && self.production_projects.is_empty(),
            2 => self.max_admins.is_none(),
            _ => false,
        };
        match PARAMETERS[i].parameters.first() {
            Some(parameter) if missing => vec![parameter.key.to_owned()],
            _ => Vec::new(),
        }
    }
}

/// Why a read did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TerraformSourceError)]
pub enum SourceError {
    /// The token file on the server could not be read or holds no usable token.
    SecretUnreadable,
    /// The certificate file on the server could not be read or holds no certificate.
    CertificateUnreadable,
    /// The address leads to this server itself, a link-local or a cloud metadata address.
    AddressRefused,
    /// Terraform rejected the token (HTTP 401).
    Authentication,
    /// The token may change something in Terraform, so the run read nothing further.
    TokenCanChange,
    /// The token may read variables or state, so the run read nothing further.
    TokenReadsSecrets,
    /// Terraform denied a required read (HTTP 403).
    PermissionDenied,
    /// Terraform does not show the record to the token, or it does not exist (HTTP 404).
    NotFound,
    /// Terraform returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A page was missing, repeated records or did not hold as many as it said.
    PaginationGap,
    /// Terraform was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// Terraform returned malformed JSON or a record without an expected field.
    InvalidResponse,
    /// A response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        // Terraform answers a read the token may not make with 404.
        SourceError::PermissionDenied | SourceError::NotFound => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication
        | SourceError::SecretUnreadable
        | SourceError::TokenCanChange
        | SourceError::TokenReadsSecrets => CoverageReason::CredentialRefused,
        SourceError::CertificateUnreadable
        | SourceError::AddressRefused
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

pub fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => "The Terraform token is unreadable on the server.",
        SourceError::CertificateUnreadable => {
            "The certificate for the Terraform address is unreadable on the server."
        }
        SourceError::AddressRefused => {
            "The Terraform address leads to this server itself or to a link-local address, which is not allowed."
        }
        SourceError::Authentication => "Terraform rejected the token.",
        SourceError::TokenCanChange => {
            "The token can change things in Terraform, so nothing was read with it. Use the token of a team that can only read."
        }
        SourceError::TokenReadsSecrets => {
            "The token can read variables or state, which may hold secrets, so nothing was read with it. Set both to No access for its team."
        }
        SourceError::PermissionDenied => "Terraform denied a required read.",
        SourceError::NotFound => {
            "Terraform does not show this to the token. Check the organization name and what the token's team can see."
        }
        SourceError::RateLimited => "Terraform rate limited the collection.",
        SourceError::PaginationGap => "The Terraform list changed while it was read, or a page was missing or repeated.",
        SourceError::InvalidResponse => "Terraform returned incomplete or invalid fields.",
        SourceError::ResponseTooLarge => "A Terraform response exceeded the size limit.",
        SourceError::Unavailable => "Terraform could not be reached.",
    }
    .to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TerraformOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    fn of(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            // No check here can be not applicable; one that says so decides nothing.
            ContractOutcome::NotApplicable | ContractOutcome::InsufficientEvidence => {
                Self::InsufficientEvidence
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// Everything one run observed.
#[derive(Serialize, Deserialize)]
pub struct Inputs {
    /// The connected organization, as host and name.
    pub target: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub data: Data,
}

impl Inputs {
    /// The name of the organization, without its host.
    pub fn organization(&self) -> &str {
        self.target
            .split_once('/')
            .map_or(self.target.as_str(), |(_, name)| name)
    }

    fn in_europe(&self) -> bool {
        self.target.split('/').next() == Some(EUROPE_HOST)
    }
}

pub fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    let data = &inputs.data;
    [
        data.organization.as_ref().err(),
        data.workspaces.error.as_ref(),
        data.projects.as_ref().err(),
        data.teams.error.as_ref(),
    ]
    .into_iter()
    .flatten()
    .copied()
    .next()
}

/// What the run says when Terraform hides the owners team.
const OWNERS_HIDDEN: &str =
    "The owners team is not visible to the token. Set it to Visible in its settings.";

/// Whether the teams were read without the owners team, which every organization outside HCP
/// Europe has.
fn owners_hidden(inputs: &Inputs) -> bool {
    !inputs.in_europe()
        && inputs.data.teams.error.is_none()
        && !inputs.data.teams.items.iter().any(|team| team.owners)
}

/// What the run says when a project may hold production workspaces that the token does not see.
const PROJECT_PARTLY_VISIBLE: &str =
    "A project may hold production workspaces the token cannot see.";

/// What the token does not see although every read succeeded.
pub fn hidden_part(inputs: &Inputs) -> Option<&'static str> {
    let data = &inputs.data;
    if data.workspaces.error.is_none()
        && let Ok(projects) = &data.projects
        && projects_incomplete(&inputs.parameters, &data.workspaces.items, projects)
    {
        Some(PROJECT_PARTLY_VISIBLE)
    } else if owners_hidden(inputs) {
        Some(OWNERS_HIDDEN)
    } else {
        None
    }
}

/// Whether the token could make each kind of read: the workspaces, then what a member sees.
pub fn permissions_granted(inputs: &Inputs) -> [Option<bool>; 2] {
    let granted = |errors: &[Option<SourceError>]| {
        let mut all = Some(true);
        for error in errors.iter().flatten() {
            match error {
                SourceError::PermissionDenied
                | SourceError::NotFound
                | SourceError::Authentication => return Some(false),
                _ => all = None,
            }
        }
        all
    };
    let data = &inputs.data;
    // The organization answers a member, but shows the owners team only when that team is visible.
    let member = granted(&[data.organization.as_ref().err().copied(), data.teams.error]);
    let access = granted(&[data.workspaces.error, data.projects.as_ref().err().copied()]);
    [
        if hidden_part(inputs) == Some(PROJECT_PARTLY_VISIBLE) {
            Some(false)
        } else {
            access
        },
        if owners_hidden(inputs) {
            Some(false)
        } else {
            member
        },
    ]
}

/// What the approval test established for one production workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TerraformWorkspaceStanding)]
pub enum Standing {
    /// Both auto-apply settings and automatic destroy are off.
    NeedsApproval,
    /// A successful plan is applied on its own, or the resources are destroyed on their own.
    AppliesAutomatically,
    /// Runs happen on people's own computers, outside Terraform's control.
    RunsLocally,
    /// Terraform did not report every setting.
    NotReported,
}

impl Standing {
    fn of(workspace: &Workspace, project: Option<&Project>) -> Self {
        // A period of inactivity the workspace takes over from its project counts like its own.
        let auto_destroy = match workspace.auto_destroy {
            Some(false) if workspace.inherits_auto_destroy != Some(false) => {
                match project.and_then(|project| project.auto_destroy) {
                    // Terraform did not say whether the workspace takes it over.
                    Some(true) if workspace.inherits_auto_destroy.is_none() => None,
                    handed_on => handed_on,
                }
            }
            own => own,
        };
        let automatic = [
            workspace.auto_apply,
            workspace.auto_apply_run_trigger,
            auto_destroy,
        ];
        match workspace.execution.as_deref() {
            Some(LOCAL_EXECUTION) => Self::RunsLocally,
            _ if automatic.contains(&Some(true)) => Self::AppliesAutomatically,
            Some(REMOTE_EXECUTION | AGENT_EXECUTION) if automatic == [Some(false); 3] => {
                Self::NeedsApproval
            }
            _ => Self::NotReported,
        }
    }
}

/// Per-workspace result of the approval test.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TerraformWorkspaceResult)]
pub struct WorkspaceResult {
    pub workspace_id: String,
    pub name: String,
    #[schema(required = true)]
    pub project: Option<String>,
    pub standing: Standing,
}

/// One person or token account that owns or administers the organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TerraformAdministrator)]
pub struct Administrator {
    pub user_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    /// Whether they are in the owners team.
    pub owner: bool,
    /// The teams that give them these rights.
    pub teams: Vec<String>,
    /// The account behind a team's API token, which is not counted as a person.
    pub service_account: bool,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[schema(as = TerraformAssessment)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub rule_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    /// What the run found, or why it could not read the source.
    pub reason: String,
    pub failing_resources: Vec<FailingResource>,
    /// Production workspaces with their result; empty for the other tests.
    pub workspaces: Vec<WorkspaceResult>,
    /// Names of production workspaces and projects that match nothing the token sees; empty for
    /// the other tests.
    pub unmatched_names: Vec<String>,
    /// Owners and admins; empty for the other tests.
    pub administrators: Vec<Administrator>,
}

/// Whether `name` is what `pattern` names, where `*` stands for any text. Case means nothing.
fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_ascii_lowercase(), name.to_ascii_lowercase());
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let Some(last) = parts.next_back() else {
        return rest.is_empty();
    };
    for part in parts {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalFacts {
    /// Whether every page of workspaces was read, and where a project or a part of a name is given,
    /// every project and each of its workspaces.
    read: bool,
    needs_approval: u32,
    automatic: u32,
    undecided: u32,
    /// Production names that match nothing the token sees.
    unmatched: u32,
}

impl ApprovalFacts {
    fn outcome(&self) -> ContractOutcome {
        if self.automatic > 0 {
            ContractOutcome::Failed
        } else if !self.read || self.undecided > 0 || self.unmatched > 0 || self.needs_approval == 0
        {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_approval(j: &Judged<'_>) -> Option<ContractOutcome> {
    if !j.settings.conforms(PARAMETERS[0].parameters) {
        return None;
    }
    let facts: ApprovalFacts = serde_json::from_value(j.judged.clone()).ok()?;
    let named: usize = [WORKSPACES, PROJECTS]
        .iter()
        .filter_map(|key| j.settings.names(key))
        .map(|names| names.len())
        .sum();
    let decided = facts
        .needs_approval
        .checked_add(facts.automatic)?
        .checked_add(facts.undecided)?;
    // Without a named workspace nothing was in scope, and no more names can miss than were given.
    if (named == 0 && decided > 0) || facts.unmatched as usize > named {
        return None;
    }
    Some(facts.outcome())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TwoFactorFacts {
    /// The sign-in policy, when it was read and stated.
    policy: Option<String>,
    sso: Option<bool>,
    /// HashiCorp Cloud Platform signs in the members of an organization in HCP Europe.
    europe: bool,
}

impl TwoFactorFacts {
    fn outcome(&self) -> ContractOutcome {
        match self.policy.as_deref() {
            _ if self.europe => ContractOutcome::InsufficientEvidence,
            Some(TWO_FACTOR_POLICY) => ContractOutcome::Passed,
            Some(PASSWORD_POLICY) if self.sso == Some(false) => ContractOutcome::Failed,
            _ => ContractOutcome::InsufficientEvidence,
        }
    }
}

fn judge_two_factor(j: &Judged<'_>) -> Option<ContractOutcome> {
    let facts: TwoFactorFacts = serde_json::from_value(j.judged.clone()).ok()?;
    j.settings
        .conforms(PARAMETERS[1].parameters)
        .then(|| facts.outcome())
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminFacts {
    /// Whether every visible team and its members were read. The people of a part count too: they
    /// can exceed the limit, but never pass.
    read: bool,
    /// People in the owners team.
    owners: u32,
    /// People who own or administer the organization, owners included.
    people: u32,
}

impl AdminFacts {
    fn outcome(&self, limit: Option<u32>) -> ContractOutcome {
        match limit {
            Some(limit) if self.people > limit => ContractOutcome::Failed,
            Some(_) if self.read && self.owners > 0 => ContractOutcome::Passed,
            _ => ContractOutcome::InsufficientEvidence,
        }
    }
}

fn judge_admins(j: &Judged<'_>) -> Option<ContractOutcome> {
    let facts: AdminFacts = serde_json::from_value(j.judged.clone()).ok()?;
    if !j.settings.conforms(PARAMETERS[2].parameters) || facts.owners > facts.people {
        return None;
    }
    Some(facts.outcome(j.settings.count(MAX_ADMINS)))
}

struct Evaluation {
    judged: serde_json::Value,
    failures: Vec<FailingResource>,
    outcome: ContractOutcome,
    coverage: Coverage,
    summary: String,
    workspaces: Vec<WorkspaceResult>,
    unmatched_names: Vec<String>,
    administrators: Vec<Administrator>,
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Whether a name can stand for workspaces the token does not see: every workspace of a project, or
/// every one that fits a name with `*`. A workspace named in full is there or matches nothing.
fn names_unseen(parameters: &Parameters) -> bool {
    !parameters.production_projects.is_empty() || any_pattern(parameters)
}

fn any_pattern(parameters: &Parameters) -> bool {
    parameters
        .production_workspaces
        .iter()
        .any(|name| name.contains('*'))
}

/// Whether the token may miss a production workspace: a workspace came without a project the token
/// sees, or a project that can hold one has more workspaces than came, or does not say how many.
/// A named project can hold one, and any project can hold one that fits a name with `*`.
fn projects_incomplete(
    parameters: &Parameters,
    workspaces: &[Workspace],
    projects: &BTreeMap<String, Project>,
) -> bool {
    if !names_unseen(parameters) {
        return false;
    }
    let any = any_pattern(parameters);
    workspaces.iter().any(|w| {
        w.project
            .as_ref()
            .is_none_or(|id| !projects.contains_key(id))
    }) || projects.iter().any(|(id, project)| {
        let reached = any
            || parameters
                .production_projects
                .iter()
                .any(|name| project.name.eq_ignore_ascii_case(name));
        let seen = workspaces
            .iter()
            .filter(|w| w.project.as_ref() == Some(id))
            .count();
        reached && project.workspaces.is_none_or(|held| held > seen)
    })
}

/// The production workspaces, and how many of the operator's names match nothing the token sees.
pub(super) fn production<'a>(
    parameters: &Parameters,
    workspaces: &'a [Workspace],
    projects: &BTreeMap<String, Project>,
) -> (Vec<&'a Workspace>, Vec<String>) {
    let in_project = |workspace: &Workspace, name: &str| {
        workspace
            .project
            .as_ref()
            .and_then(|id| projects.get(id))
            .is_some_and(|project| project.name.eq_ignore_ascii_case(name))
    };
    let selected = workspaces
        .iter()
        .filter(|workspace| {
            parameters
                .production_workspaces
                .iter()
                .any(|pattern| matches(pattern, &workspace.name))
                || parameters
                    .production_projects
                    .iter()
                    .any(|name| in_project(workspace, name))
        })
        .collect();
    let unmatched = parameters
        .production_workspaces
        .iter()
        .filter(|pattern| !workspaces.iter().any(|w| matches(pattern, &w.name)))
        .chain(
            parameters
                .production_projects
                .iter()
                .filter(|name| !workspaces.iter().any(|w| in_project(w, name))),
        )
        .cloned()
        .collect();
    (selected, unmatched)
}

fn evaluate_approval(inputs: &Inputs) -> Evaluation {
    let parameters = &inputs.parameters;
    let mut coverage = Coverage::complete();
    let mut facts = ApprovalFacts::default();
    let named =
        !parameters.production_workspaces.is_empty() || !parameters.production_projects.is_empty();
    let workspaces = &inputs.data.workspaces.items;
    let projects = inputs
        .data
        .projects
        .as_ref()
        .unwrap_or(&inputs.data.projects_before_error);
    let (selected, unmatched) = production(parameters, workspaces, projects);
    let rows = rows(&selected, projects);
    let of = |standing| rows.iter().filter(|row| row.standing == standing).count();
    // The projects decide only when a name can stand for workspaces the token does not see.
    let unread = match (inputs.data.workspaces.error, &inputs.data.projects) {
        (Some(error), _) => Some((error, !workspaces.is_empty())),
        (None, Err(error)) if names_unseen(parameters) => Some((*error, true)),
        _ => None,
    };
    let mut unmatched_names = Vec::new();
    let summary = if let Some((error, partial)) = unread {
        coverage = coverage.and(partial, coverage_reason(error));
        let mut summary = source_error_reason(error);
        // What was read before can still fail.
        let automatic = of(Standing::AppliesAutomatically);
        if automatic > 0 {
            summary.push_str(&format!(
                " Production workspaces that apply automatically among those read: {automatic}."
            ));
        }
        summary
    } else if !named {
        facts.read = true;
        "No production workspace is named, so none was checked.".to_owned()
    } else {
        facts.read = true;
        facts.unmatched = count(unmatched.len());
        let mut summary = format!(
            "{} of {} production workspaces wait for approval; {} apply automatically, {} run locally, {} not reported.",
            of(Standing::NeedsApproval),
            rows.len(),
            of(Standing::AppliesAutomatically),
            of(Standing::RunsLocally),
            of(Standing::NotReported),
        );
        if projects_incomplete(parameters, workspaces, projects) {
            facts.read = false;
            coverage = coverage.and(true, CoverageReason::MissingPermission);
            summary.push(' ');
            summary.push_str(PROJECT_PARTLY_VISIBLE);
        }
        if !unmatched.is_empty() {
            // A name can also be misspelled, so this is no gap in the connection.
            coverage = coverage.and(true, CoverageReason::NotStated);
            summary.push_str(&format!(
                " No workspace the token can see matches: {}.",
                unmatched.join(", ")
            ));
            unmatched_names = unmatched;
        }
        summary
    };
    for row in &rows {
        match row.standing {
            Standing::NeedsApproval => facts.needs_approval += 1,
            Standing::AppliesAutomatically => facts.automatic += 1,
            Standing::RunsLocally | Standing::NotReported => facts.undecided += 1,
        }
    }
    if facts.undecided > 0 {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    Evaluation {
        outcome: facts.outcome(),
        judged: serde_json::json!(facts),
        failures: rows
            .iter()
            .filter(|row| row.standing == Standing::AppliesAutomatically)
            .map(|row| FailingResource::new(format!("workspace/{}", row.workspace_id), &row.name))
            .collect(),
        coverage,
        summary,
        workspaces: rows,
        unmatched_names,
        administrators: Vec::new(),
    }
}

fn rows(selected: &[&Workspace], projects: &BTreeMap<String, Project>) -> Vec<WorkspaceResult> {
    selected
        .iter()
        .map(|workspace| {
            let project = workspace.project.as_ref().and_then(|id| projects.get(id));
            WorkspaceResult {
                workspace_id: workspace.id.clone(),
                name: workspace.name.clone(),
                project: project.map(|project| project.name.clone()),
                standing: Standing::of(workspace, project),
            }
        })
        .collect()
}

fn evaluate_two_factor(inputs: &Inputs) -> Evaluation {
    let mut coverage = Coverage::complete();
    let europe = inputs.in_europe();
    let (facts, summary) = match &inputs.data.organization {
        Err(error) => {
            coverage = coverage.and(false, coverage_reason(*error));
            (
                TwoFactorFacts {
                    policy: None,
                    sso: None,
                    europe,
                },
                source_error_reason(*error),
            )
        }
        Ok(Organization {
            sign_in_policy,
            sso,
        }) => {
            let facts = TwoFactorFacts {
                policy: sign_in_policy.clone(),
                sso: *sso,
                europe,
            };
            let summary = match facts.outcome() {
                ContractOutcome::Passed => "The organization requires two-factor sign-in.",
                ContractOutcome::Failed => "The organization does not require two-factor sign-in.",
                _ if europe => {
                    "HashiCorp Cloud Platform signs in the members of this organization, so Terraform does not state their second factor."
                }
                _ if *sso == Some(true) => {
                    "Members sign in with single sign-on, so the identity provider holds the second factor."
                }
                _ => "Terraform did not state the organization's sign-in policy.",
            };
            (facts, summary.to_owned())
        }
    };
    let outcome = facts.outcome();
    if inputs.data.organization.is_ok() && outcome == ContractOutcome::InsufficientEvidence {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }
    Evaluation {
        failures: organization_failure(inputs, outcome),
        outcome,
        judged: serde_json::json!(facts),
        coverage,
        summary,
        workspaces: Vec::new(),
        unmatched_names: Vec::new(),
        administrators: Vec::new(),
    }
}

/// The organization itself, when a rule about it as a whole failed.
fn organization_failure(inputs: &Inputs, outcome: ContractOutcome) -> Vec<FailingResource> {
    (outcome == ContractOutcome::Failed)
        .then(|| {
            FailingResource::new(
                format!("organization/{}", inputs.organization()),
                inputs.organization(),
            )
        })
        .into_iter()
        .collect()
}

fn evaluate_admins(inputs: &Inputs) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut facts = AdminFacts::default();
    let mut administrators: BTreeMap<&str, Administrator> = BTreeMap::new();
    for team in &inputs.data.teams.items {
        for member in &team.members {
            let administrator = administrators
                .entry(&member.id)
                .or_insert_with(|| Administrator {
                    user_id: member.id.clone(),
                    name: member.name.clone(),
                    owner: false,
                    teams: Vec::new(),
                    service_account: member.service_account,
                });
            administrator.owner |= team.owners;
            administrator.teams.push(team.name.clone());
        }
    }
    let people = administrators.values().filter(|a| !a.service_account);
    facts.people = count(people.clone().count());
    facts.owners = count(people.filter(|a| a.owner).count());
    let found = format!(
        "People in the owners team: {}. Other people who administer the organization through a visible team: {}.",
        facts.owners,
        facts.people - facts.owners
    );
    let summary = if let Some(error) = inputs.data.teams.error {
        coverage = coverage.and(facts.people > 0, coverage_reason(error));
        // What was read before can still exceed the limit.
        if facts.people > 0 {
            format!("{} Read before that: {found}", source_error_reason(error))
        } else {
            source_error_reason(error)
        }
    } else if inputs.in_europe() {
        coverage = coverage.and(true, CoverageReason::NotStated);
        "This organization is in HCP Europe, which has groups instead of teams, so Terraform does not state its owners and admins.".to_owned()
    } else {
        facts.read = true;
        if facts.owners == 0 {
            coverage = coverage.and(true, CoverageReason::MissingPermission);
            OWNERS_HIDDEN.to_owned()
        } else {
            found
        }
    };
    let outcome = facts.outcome(inputs.parameters.max_admins);
    Evaluation {
        failures: organization_failure(inputs, outcome),
        outcome,
        judged: serde_json::json!(facts),
        coverage,
        summary,
        workspaces: Vec::new(),
        unmatched_names: Vec::new(),
        administrators: administrators.into_values().collect(),
    }
}

impl Inputs {
    fn evaluate(&self, i: usize) -> Evaluation {
        let mut e = match i {
            0 => evaluate_approval(self),
            1 => evaluate_two_factor(self),
            _ => evaluate_admins(self),
        };
        if !self.parameters.missing(i).is_empty() && e.outcome != ContractOutcome::Failed {
            // An unset setting does not turn a run that read nothing into one that read a part.
            let read = e.coverage.state() != CoverageState::Unknown;
            e.coverage = e.coverage.and(read, CoverageReason::SettingNotSet);
        }
        e
    }

    pub fn assessment(&self, i: usize) -> Assessment {
        let e = self.evaluate(i);
        Assessment {
            rule_id: RULES[i].id.to_owned(),
            outcome: Outcome::of(settle(&e.coverage, e.outcome)),
            coverage: e.coverage.state(),
            coverage_reasons: e.coverage.reasons().to_vec(),
            missing_parameters: self.parameters.missing(i),
            reason: e.summary,
            failing_resources: e.failures,
            workspaces: e.workspaces,
            unmatched_names: e.unmatched_names,
            administrators: e.administrators,
        }
    }

    pub fn result(
        &self,
        workspace: &str,
        i: usize,
        settings: Settings,
        started_at: DateTime<Utc>,
    ) -> CheckResult {
        let e = self.evaluate(i);
        let rule = RULES[i];
        let source = "Terraform API";
        // Keep the all-or-nothing resource list separate from the bounded observation list.
        let resources = (e.coverage.state() == CoverageState::Complete
            && self.parameters.missing(i).is_empty())
        .then(|| e.failures.clone());
        let scope: &[&str] = match i {
            0 => &["workspaces", "projects"],
            1 => &["organization"],
            _ => &["teams", "team_members"],
        };
        let result = portable::fit_check(workspace, e.failures.len().min(100), |keep| {
            let mut facts = vec![Observation {
                key: "summary".into(),
                label: rule.title.into(),
                detail: e.summary.clone(),
                source: source.into(),
                observed_at: self.observed_at,
            }];
            for r in e.failures.iter().take(keep) {
                facts.push(Observation {
                    key: format!("failed-{}", r.id),
                    label: r.name.clone(),
                    detail: rule.statement.into(),
                    source: source.into(),
                    observed_at: self.observed_at,
                });
            }
            CheckResult::new(
                Collection {
                    rule,
                    target: Target {
                        id: self.target.clone(),
                        name: format!("Terraform {}", self.organization()),
                    },
                    run: CollectionRun {
                        requested_scope: scope.iter().map(|s| (*s).to_owned()).collect(),
                        window_from: None,
                        as_of: self.observed_at,
                        collector_version: "terraform-collector@1",
                        started_at,
                        finished_at: self.observed_at,
                    },
                    coverage: e.coverage.clone(),
                },
                e.outcome,
                facts,
                rule.title.into(),
            )
            .with_judged(e.judged.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(self.parameters.missing(i))
        });
        portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
    }
}

#[derive(Serialize, Deserialize)]
pub struct Receipt {
    versions: [String; 3],
    pub inputs: Inputs,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        Self {
            inputs,
            versions: RULES.map(|r| r.version.to_owned()),
        }
    }

    pub fn replay(&self) -> Option<[Assessment; 3]> {
        (self.versions == RULES.map(|r| r.version)).then(|| {
            [
                self.inputs.assessment(0),
                self.inputs.assessment(1),
                self.inputs.assessment(2),
            ]
        })
    }

    pub fn overall_outcome(&self) -> Outcome {
        let Some(results) = self.replay() else {
            return Outcome::InsufficientEvidence;
        };
        if results.iter().any(|r| r.outcome == Outcome::Failed) {
            Outcome::Failed
        } else if results.iter().all(|r| r.outcome == Outcome::Passed) {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        }
    }
}
