//! Published Bitbucket Cloud API constants, scopes, and validation bounds.
//!
//! Every provider value cites its published Atlassian reference. Organisation-specific policies
//! (emergency title marker, retrospective approval window, approved workspace admins, approved
//! public repositories, approved service accounts, and manual evidence validity period) have no
//! invented defaults: they live in `test_settings` and return insufficient evidence until the
//! operator sets them.

use crate::{
    connector_contract::schedule::{INTERVAL_HOURS, LEASE_SECONDS},
    evidence_store, valid_id,
};

/// Environment setting naming the private workspace that owns this deployment's Bitbucket
/// Cloud connector.
pub const WORKSPACE_ENV: &str = "OPEN_COMPLIANCE_BITBUCKET_WORKSPACE";

/// Environment setting naming the operator-managed regular file holding the scoped Bitbucket
/// Cloud API token.
pub(crate) const TOKEN_FILE_ENV: &str = "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE";

/// Every deployment setting belonging to the Bitbucket Cloud connector.
pub(crate) const SETTINGS: [&str; 2] = [WORKSPACE_ENV, TOKEN_FILE_ENV];

/// Production Bitbucket Cloud REST API 2.0 origin.
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>.
pub(crate) const API_ORIGIN: &str = "https://api.bitbucket.org";

/// Initial merged pull request lookback window on Run 1 or after a production branch change,
/// bounded by the maximum shared schedule interval (`connector_contract::schedule::INTERVAL_HOURS`,
/// 168 hours / 7 days).
pub(crate) const INITIAL_PR_LOOKBACK_HOURS: i64 = *INTERVAL_HOURS.end() as i64;

/// Clock-skew overlap subtracted from `started_at` when advancing `bitbucket_pr_checkpoints`,
/// derived from the shared scheduler lease (`connector_contract::schedule::LEASE_SECONDS`, 180 s)
/// so minor clock drift between Open Compliance and Bitbucket Cloud never skips PRs merged near
/// the run boundary.
pub(crate) const CHECKPOINT_CLOCK_SKEW_SECONDS: i64 = LEASE_SECONDS as i64;

/// Global maximum items per page on Bitbucket Cloud 2.0 paginated endpoints (`pagelen` default 10,
/// maximum 100 on endpoints such as `/repositories`, `/members`, `/permissions`).
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (paginated schemas).
pub(crate) const PAGELEN_MAX: &str = "100";

/// Maximum items per page accepted by Bitbucket Cloud pull request endpoints
/// (`GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests` and
/// `GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests/{id}/activity`).
/// Bitbucket Cloud rejects `pagelen > 50` on these endpoints with HTTP 400 `Invalid pagelen`.
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>
/// ("Individual APIs may enforce different values") and live Bitbucket Cloud API 2.0 validation.
pub(crate) const PAGELEN_PULLREQUEST_MAX: &str = "50";

/// Maximum email addresses per `q=user.email IN (...)` filter request on
/// `GET /2.0/workspaces/{workspace}/members`.
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>
/// (`/workspaces/{workspace}/members`: "When filtering by email, you can query up to 90 addresses
/// at a time.").
pub(crate) const WORKSPACE_MEMBERS_EMAIL_BATCH_MAX: usize = 90;

/// Maximum response body size read from Bitbucket Cloud, traced to `evidence_store::MAX_OBJECT_BYTES`
/// (8 MiB, matching `github_transport::MAX_BODY` on `main`).
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Read pull requests, participants, and pull request activity logs (legacy OAuth scope:
/// `pullrequest`). Atlassian describes this scope as viewing pull requests plus commenting;
/// this connector never calls a write or comment operation.
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/>.
pub(crate) const SCOPE_PULLREQUEST_READ: &str = "read:pullrequest:bitbucket";

/// Read repositories, visibility, and repository permissions (legacy OAuth scope: `repository`;
/// `x-atlassian-oauth2-scopes` on `/workspaces/{workspace}/permissions/repositories`).
/// Does not include `admin:repository:bitbucket`, which is excluded.
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/> and
/// <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>.
pub(crate) const SCOPE_REPOSITORY_READ: &str = "read:repository:bitbucket";

/// Read workspace metadata, workspace members, and workspace permissions (legacy OAuth scope:
/// `account`, which `swagger.v3.json` also lists in `security.oauth2` on
/// `/workspaces/{workspace}/permissions/repositories`).
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/> and
/// <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>.
pub(crate) const SCOPE_WORKSPACE_READ: &str = "read:workspace:bitbucket";

/// Every Bitbucket Cloud API scope the connector uses. No admin scope (`admin:repository:bitbucket`,
/// `admin:project:bitbucket`, or workspace admin write scope) is ever requested, and the connector
/// issues GET requests only.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const REQUIRED_SCOPES: [&str; 3] = [
    SCOPE_PULLREQUEST_READ,
    SCOPE_REPOSITORY_READ,
    SCOPE_WORKSPACE_READ,
];

/// What each required scope lets the connector access, for the connection response and setup doc.
pub(crate) const SCOPE_PURPOSES: [(&str, &str); 3] = [
    (
        SCOPE_PULLREQUEST_READ,
        "Read merged pull requests, participants, and activity logs for change-approval checks (Atlassian's narrowest PR read scope also permits commenting on pull requests; Open Compliance issues GET requests only).",
    ),
    (
        SCOPE_REPOSITORY_READ,
        "List workspace repositories and visibility, and read repository permissions when scoped API tokens require it.",
    ),
    (
        SCOPE_WORKSPACE_READ,
        "Verify the Bitbucket workspace, list workspace members and permissions, and read effective workspace repository permissions (for member 2SV status when the connector's dedicated Atlassian account is a workspace administrator).",
    ),
];

/// Bitbucket Cloud rate-limit response headers (authenticated calls are measured against the
/// user ID over a one-hour rolling window).
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/>.
pub(crate) const HEADER_RATELIMIT_LIMIT: &str = "x-ratelimit-limit";
pub(crate) const HEADER_RATELIMIT_RESOURCE: &str = "x-ratelimit-resource";
pub(crate) const HEADER_RATELIMIT_NEARLIMIT: &str = "x-ratelimit-nearlimit";

/// Bitbucket OAuth/API-token scope headers when returned by the provider.
pub(crate) const HEADER_OAUTH_SCOPES: &str = "x-oauth-scopes";
pub(crate) const HEADER_ACCEPTED_OAUTH_SCOPES: &str = "x-accepted-oauth-scopes";

/// Maximum API token length accepted, matching the Slack and Google Workspace connectors on main.
pub(crate) const MAX_TOKEN_LENGTH: usize = 8192;

/// Maximum out-of-scope reason length, matching `github_repositories::MAX_REASON_CHARS`.
pub(crate) const MAX_REASON_CHARS: usize = 1000;

/// Maximum manual evidence title and custodian reference length, matching
/// `control_register::TITLE_MAX` and `manual_evidence::DOCUMENT_REFERENCE_MAX`.
pub(crate) const MANUAL_TITLE_MAX: usize = 160;
pub(crate) const MANUAL_CUSTODIAN_REF_MAX: usize = 160;

/// Latest UTC offset in use (+14:00), matching `control_register::LATEST_UTC_OFFSET_SECONDS`,
/// so operators east of UTC can record today's manual evidence date.
pub(crate) const LATEST_UTC_OFFSET_SECONDS: i32 = 14 * 3600;

/// Access event kinds recorded for Bitbucket Cloud actions.
pub(crate) const EVENT_CONNECTED: &str = "bitbucket_connected";
pub(crate) const EVENT_DISCONNECTED: &str = "bitbucket_disconnected";
pub(crate) const EVENT_COLLECTED: &str = "bitbucket_collected";
pub(crate) const EVENT_SCHEDULE_CONFIGURED: &str = "bitbucket_schedule_configured";
pub(crate) const EVENT_REPOSITORY_DECIDED: &str = "bitbucket_repository_decided";
pub(crate) const EVENT_RETROSPECTIVE_APPROVED: &str = "bitbucket_retrospective_approved";
pub(crate) const EVENT_MANUAL_EVIDENCE_RECORDED: &str = "bitbucket_manual_evidence_recorded";

/// Validates a canonical Bitbucket braced UUID: `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (UUID path/object parameters).
pub(crate) fn valid_braced_uuid(value: &str) -> bool {
    let value = value.trim();
    let Some(inner) = value.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let bytes = inner.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(idx, byte)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

/// Validates a Bitbucket Cloud workspace ID (slug) per Atlassian documentation:
/// lowercase ASCII letters, digits, hyphens, and underscores (`[a-z0-9_-]+`, bounded by
/// `core::valid_id`'s 64-byte limit), or a braced workspace UUID `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
/// Rejects dots, slashes, query/fragment delimiters, whitespace, and uppercase letters.
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/change-a-workspace-id/> and
/// <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`/workspaces/{workspace}`).
pub(crate) fn valid_workspace_slug(value: &str) -> bool {
    let value = value.trim();
    valid_id(value) || valid_braced_uuid(value)
}

/// Validates a Bitbucket Cloud repository slug (ASCII alphanumeric, `-`, `_`, `.`, never `.` or
/// `..`) or a braced repository UUID `{...}`.
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`/repositories/{workspace}/{repo_slug}`).
pub(crate) fn valid_repo_slug(value: &str) -> bool {
    let value = value.trim();
    if valid_braced_uuid(value) {
        return true;
    }
    !value.is_empty()
        && value.len() <= 128
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Validates a Bitbucket repository UUID (e.g., `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`) or
/// non-empty ASCII graphic identifier without path separators.
pub(crate) fn valid_uuid(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 128
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\' | b'?' | b'#'))
}

/// Validates a Bitbucket repository full name (`workspace/repo_slug`) or braced UUID.
pub(crate) fn valid_repo_name_or_uuid(value: &str) -> bool {
    let value = value.trim();
    if let Some((workspace, repo)) = value.split_once('/') {
        let workspace_lower = workspace.to_ascii_lowercase();
        valid_workspace_slug(&workspace_lower) && valid_repo_slug(repo)
    } else {
        valid_braced_uuid(value)
    }
}

/// Validates an Atlassian Cloud `account_id` (immutable opaque ID: 1..=128 ASCII letters, digits,
/// `:`, `-`, `_`, never whitespace or display names).
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`user.account_id`).
pub(crate) fn valid_atlassian_account_id(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_'))
}

/// Validates an immutable Bitbucket principal identifier for `approved_workspace_admins` and
/// `approved_service_accounts`: braced Bitbucket user UUID (`{...}`), Atlassian `account_id`, or
/// verified work email address. Refuses mutable display names (spaces / arbitrary text).
pub(crate) fn valid_immutable_principal_id(value: &str) -> bool {
    let value = value.trim();
    valid_braced_uuid(value) || valid_email(value) || valid_atlassian_account_id(value)
}

/// Validates a Git branch name for Bitbucket (non-empty, bounded, no control chars or spaces).
pub(crate) fn valid_branch_name(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
        && !value.contains("..")
}

/// Validates an optional Atlassian account email for Basic authentication with a scoped API token,
/// and for Bitbucket `q=user.email IN (...)` queries (forbids quotes, backslashes, colons, spaces).
pub(crate) fn valid_email(value: &str) -> bool {
    let value = value.trim();
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && value.len() <= open_compliance_core::limits::EMAIL_MAX
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(byte, b':' | b' ' | b'"' | b'\\' | b',' | b'(' | b')')
        })
}

/// Normalizes a Bitbucket UUID or identifier for case-insensitive comparison.
pub(crate) fn normalize_id(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}
