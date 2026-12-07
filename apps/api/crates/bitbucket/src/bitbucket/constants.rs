//! Published Bitbucket Cloud API constants, scopes, and validation bounds.
//!
//! Every provider value cites its published Atlassian reference read on 2026-12-04.
//! Organisation-specific policies (emergency title marker, retrospective approval window,
//! approved workspace admins, approved public repositories, approved service accounts, and
//! manual evidence validity period) have no invented defaults: they live in `test_settings`
//! and return insufficient evidence until the operator sets them.

/// Production Bitbucket Cloud REST API 2.0 origin.
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (read 2026-12-04).
pub const API_ORIGIN: &str = "https://api.bitbucket.org";

/// Maximum items per page on Bitbucket Cloud 2.0 paginated endpoints (`pagelen` default 10,
/// maximum 100).
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (read 2026-12-04).
pub const PAGELEN_MAX: &str = "100";

/// Read pull requests, participants, and pull request activity logs (legacy OAuth scope:
/// `pullrequest`). Atlassian describes this scope as viewing pull requests plus commenting;
/// this connector never calls a write or comment operation.
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/> (read 2026-12-04).
pub const SCOPE_PULLREQUEST_READ: &str = "read:pullrequest:bitbucket";

/// Read repositories, branching models, and workspace repository permissions (legacy OAuth
/// scope: `repository`). Does not include `admin:repository:bitbucket`, which is excluded.
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/> (read 2026-12-04).
pub const SCOPE_REPOSITORY_READ: &str = "read:repository:bitbucket";

/// Read workspace metadata, workspace members, and workspace permissions (legacy OAuth scope:
/// `account`).
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/> (read 2026-12-04).
pub const SCOPE_WORKSPACE_READ: &str = "read:workspace:bitbucket";

/// Every read-only scope the connector uses. No admin scope (`admin:repository:bitbucket`,
/// `admin:project:bitbucket`, or workspace admin write scope) is ever requested.
pub const REQUIRED_SCOPES: [&str; 3] = [
    SCOPE_PULLREQUEST_READ,
    SCOPE_REPOSITORY_READ,
    SCOPE_WORKSPACE_READ,
];

/// What each read-only scope lets the connector read, for the connection response and setup doc.
pub const SCOPE_PURPOSES: [(&str, &str); 3] = [
    (
        SCOPE_PULLREQUEST_READ,
        "Read merged pull requests, participants, and activity logs for change-approval checks.",
    ),
    (
        SCOPE_REPOSITORY_READ,
        "List workspace repositories, visibility, branching models, and effective repository permissions (for member 2SV status when the service account is a workspace administrator).",
    ),
    (
        SCOPE_WORKSPACE_READ,
        "Verify the Bitbucket workspace, list workspace members, and list workspace permissions.",
    ),
];

/// Bitbucket Cloud rate-limit response headers (authenticated calls are measured against the
/// user ID over a one-hour rolling window).
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/> (read 2026-12-04).
pub const HEADER_RATELIMIT_LIMIT: &str = "x-ratelimit-limit";
pub const HEADER_RATELIMIT_RESOURCE: &str = "x-ratelimit-resource";
pub const HEADER_RATELIMIT_NEARLIMIT: &str = "x-ratelimit-nearlimit";

/// Bitbucket OAuth/API-token scope headers when returned by the provider.
pub const HEADER_OAUTH_SCOPES: &str = "x-oauth-scopes";
pub const HEADER_ACCEPTED_OAUTH_SCOPES: &str = "x-accepted-oauth-scopes";

/// Maximum API token length accepted, matching the Slack and Google Workspace connectors on main.
pub const MAX_TOKEN_LENGTH: usize = 8192;

/// Maximum out-of-scope reason length, matching `github_repositories::MAX_REASON_CHARS`.
pub const MAX_REASON_CHARS: usize = 1000;

/// Maximum manual evidence title and custodian reference length, matching
/// `control_register::TITLE_MAX` and `manual_evidence::DOCUMENT_REFERENCE_MAX`.
pub const MANUAL_TITLE_MAX: usize = 160;
pub const MANUAL_CUSTODIAN_REF_MAX: usize = 160;

/// Latest UTC offset in use (+14:00), matching `control_register::LATEST_UTC_OFFSET_SECONDS`,
/// so operators east of UTC can record today's manual evidence date.
pub const LATEST_UTC_OFFSET_SECONDS: i32 = 14 * 3600;

/// Access event kinds recorded for Bitbucket Cloud actions.
pub const EVENT_CONNECTED: &str = "bitbucket_connected";
pub const EVENT_DISCONNECTED: &str = "bitbucket_disconnected";
pub const EVENT_COLLECTED: &str = "bitbucket_collected";
pub const EVENT_SCHEDULE_CONFIGURED: &str = "bitbucket_schedule_configured";
pub const EVENT_REPOSITORY_DECIDED: &str = "bitbucket_repository_decided";
pub const EVENT_RETROSPECTIVE_APPROVED: &str = "bitbucket_retrospective_approved";
pub const EVENT_MANUAL_EVIDENCE_RECORDED: &str = "bitbucket_manual_evidence_recorded";

/// Validates a Bitbucket workspace slug or repository slug (printable ASCII slug characters,
/// no whitespace, slashes, or traversal segments).
pub fn valid_slug(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 128
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Validates a Bitbucket repository UUID (e.g., `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`) or
/// non-empty ASCII graphic identifier without path separators.
pub fn valid_uuid(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\' | b'?' | b'#'))
}

/// Validates a Bitbucket repository full name (`workspace/repo_slug`) or UUID.
pub fn valid_repo_name_or_uuid(value: &str) -> bool {
    let value = value.trim();
    if let Some((workspace, repo)) = value.split_once('/') {
        valid_slug(workspace) && valid_slug(repo)
    } else {
        value.starts_with('{') && value.ends_with('}') && valid_uuid(value)
    }
}

/// Validates an operator-provided principal identifier (Bitbucket account UUID, email, or
/// display name without control characters).
pub fn valid_principal_name(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.chars().count() <= 256
        && !value.chars().any(char::is_control)
}

/// Validates a Git branch name for Bitbucket (non-empty, bounded, no control chars or spaces).
pub fn valid_branch_name(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
        && !value.contains("..")
}

/// Validates an optional Atlassian account email for Basic authentication with a scoped API token.
pub fn valid_email(value: &str) -> bool {
    let value = value.trim();
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && value.len() <= 254
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b':' | b' '))
}

/// Normalizes a Bitbucket UUID or identifier for case-insensitive comparison.
pub fn normalize_id(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}
