//! HCP Terraform and Terraform Enterprise API facts the connector relies on, in one place.

/// Where HCP Terraform answers; Europe and Terraform Enterprise set `OPEN_COMPLIANCE_TERRAFORM_URL`.
pub const DEFAULT_URL: &str = "https://app.terraform.io";

/// HCP Terraform in Europe. HashiCorp Cloud Platform holds its members' sign-in settings.
pub const EUROPE_HOST: &str = "app.eu.terraform.io";

/// HashiCorp's own services. Any other address is a Terraform Enterprise server.
pub const HOSTED: [&str; 2] = ["app.terraform.io", EUROPE_HOST];

/// The path of an organization, before its name.
pub const ORGANIZATIONS_PATH: &str = "/api/v2/organizations";

/// The path of a project, before its ID.
pub const PROJECTS_PATH: &str = "/api/v2/projects";

/// The media type every request asks for.
pub const MEDIA_TYPE: &str = "application/vnd.api+json";

/// The largest page the API gives.
pub const PAGE_SIZE: usize = 100;

/// The most pages one listing reads before the run calls it a pagination gap. Below the shared cap:
/// 20,000 records are far more than one organization holds, and a run keeps them all in memory.
pub const MAX_PAGES: usize = 200;

/// The longest organization, workspace, project, team or user name the connector keeps.
pub const NAME_MAX: usize = 200;

/// The longest ID the connector keeps.
pub const ID_MAX: usize = 128;

/// The middle part of every HCP Terraform and Terraform Enterprise token. A name that carries it
/// looks like a leaked token, so the run refuses it rather than store it.
pub const TOKEN_MARK: &str = ".atlasv1.";

/// The team that owns every organization.
pub const OWNERS_TEAM: &str = "owners";

/// The organization access that administers every workspace, or lets its holder join any visible
/// team and take over that team's rights.
pub const ADMIN_ACCESS: [&str; 5] = [
    "manage-workspaces",
    "manage-projects",
    "manage-membership",
    "manage-teams",
    "manage-organization-access",
];

/// The rights over the organization, a project or a workspace that change something. A token
/// with one of them is refused.
pub const CHANGING_PERMISSIONS: [&str; 31] = [
    "can-create-module",
    "can-create-project",
    "can-create-provider",
    "can-create-state-versions",
    "can-create-team",
    "can-create-workspace",
    "can-destroy",
    "can-force-delete",
    "can-force-unlock",
    "can-lock",
    "can-manage-assessments",
    "can-manage-custom-providers",
    "can-manage-ephemeral-workspaces",
    "can-manage-public-modules",
    "can-manage-public-providers",
    "can-manage-run-tasks",
    "can-manage-sso",
    "can-manage-subscription",
    "can-manage-users",
    "can-manage-varsets",
    "can-queue-apply",
    "can-queue-destroy",
    "can-queue-run",
    "can-unlock",
    "can-update",
    "can-update-agent-pools",
    "can-update-api-token",
    "can-update-oauth",
    "can-update-sentinel",
    "can-update-ssh-keys",
    "can-update-variable",
];

/// The rights over a team that change who holds which access. A token with one is refused. The
/// right to renew the team's own token is not here: Terraform gives it to every team by default.
pub const TEAM_CHANGING_PERMISSIONS: [&str; 4] = [
    "can-destroy",
    "can-update-membership",
    "can-update-organization-access",
    "can-update-visibility",
];

/// The rights over a workspace that show what may hold secrets. A token with one is refused.
/// `can-read-varsets` and `can-manage-tags` of an organization are left out: the documentation does
/// not say whether a team without any organization access has them, and refusing one that every
/// token has would leave nothing to connect with. The connector never asks for variable sets.
pub const SECRET_PERMISSIONS: [&str; 3] = [
    "can-read-state-outputs",
    "can-read-state-versions",
    "can-read-variable",
];

/// A workspace whose runs happen on people's own computers: Terraform keeps only its state.
pub const LOCAL_EXECUTION: &str = "local";

/// The organization's sign-in policy that requires two-factor sign-in, and the one that does not.
pub const TWO_FACTOR_POLICY: &str = "two_factor_mandatory";
pub const PASSWORD_POLICY: &str = "password";

/// Runs on HashiCorp's or the installation's own workers.
pub const REMOTE_EXECUTION: &str = "remote";

/// Runs on agents the organization operates, still under Terraform's control.
pub const AGENT_EXECUTION: &str = "agent";
