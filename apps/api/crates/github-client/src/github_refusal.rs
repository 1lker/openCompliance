//! Classifies GitHub REST API 403 responses from their documented JSON error body.
//!
//! GitHub answers HTTP 403 for several distinct conditions besides rate limits:
//! - Plan limits on private repositories, such as branch protection and rulesets on GitHub Free:
//!   `{"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."}`
//!   (or GitHub Team / Enterprise for organizations).
//!   https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection
//!   https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch
//! - Features turned off on the repository, such as code scanning, Dependabot alerts, or secret
//!   scanning:
//!   `{"message": "Code scanning is not enabled for this repository"}`
//!   https://docs.github.com/en/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration
//!   https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository
//! - Real permission refusals, such as `"Resource not accessible by integration"` or
//!   `"Must have admin rights to Repository."`, or an unrecognised/empty 403 body.
//!
//! Only a real permission refusal (or an unrecognised 403 body, failing closed) returns `None`
//! so callers record a missing permission.

use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::Value;

use crate::github_transport::SourceError;

/// A documented GitHub HTTP 403 response that is neither a rate limit nor a missing permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForbiddenReason {
    /// The feature requires another GitHub plan for private repositories (or making the
    /// repository public).
    PlanRequired,
    /// Code scanning is not enabled for this repository.
    CodeScanningDisabled,
    /// GitHub Advanced Security / Code Security must be enabled for this repository to use code
    /// scanning.
    AdvancedSecurityRequired,
    /// Dependabot / vulnerability alerts are disabled for this repository.
    DependabotAlertsDisabled,
    /// Secret scanning is disabled for this repository.
    SecretScanningDisabled,
}

/// What a single settings read returned, distinguishing documented 403 refusals (plan limits or
/// disabled features) from real permission refusals (which return `Err(SourceError::ScopeDenied)`).
#[derive(Clone, Debug, PartialEq)]
pub enum SettingAnswer {
    /// 200 with its JSON body.
    Body(Value),
    /// A success without a body, such as 204.
    Empty(StatusCode),
    /// 404: the setting is not on, or the path does not exist.
    NotFound,
    /// 403 with a documented body showing a plan limit or disabled feature.
    Forbidden(ForbiddenReason),
}

/// Failure reading a paginated settings listing, distinguishing documented 403 refusals from
/// source/permission errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsPageError {
    /// 403 with a documented body showing a plan limit or disabled feature.
    Forbidden(ForbiddenReason),
    /// Any source, transport, rate-limit, authentication, or permission error.
    Source(SourceError),
}

#[derive(Deserialize)]
struct ErrorBody {
    message: Option<String>,
}

/// Classifies a non-rate-limited GitHub 403 JSON response body.
/// Returns `None` for real permission refusals, malformed JSON, or empty/unrecognised bodies so
/// callers fail closed as `SourceError::ScopeDenied`.
pub fn classify_forbidden_body(bytes: &[u8]) -> Option<ForbiddenReason> {
    let body: ErrorBody = serde_json::from_slice(bytes).ok()?;
    classify_forbidden_message(body.message.as_deref()?)
}

/// Classifies a GitHub 403 error `message` string.
pub fn classify_forbidden_message(message: &str) -> Option<ForbiddenReason> {
    let normalized = message.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.starts_with("upgrade to github ")
        && normalized.contains("make this repository public to enable this feature")
    {
        return Some(ForbiddenReason::PlanRequired);
    }
    if normalized == "code scanning is not enabled for this repository" {
        return Some(ForbiddenReason::CodeScanningDisabled);
    }
    if (normalized.starts_with("advanced security must be enabled for this repository")
        || normalized.starts_with("github advanced security must be enabled for this repository")
        || normalized.starts_with("code security must be enabled for this repository")
        || normalized.starts_with("github code security must be enabled for this repository"))
        && normalized.contains("code scanning")
    {
        return Some(ForbiddenReason::AdvancedSecurityRequired);
    }
    if normalized == "dependabot alerts are disabled for this repository"
        || normalized == "vulnerability alerts are disabled for this repository"
    {
        return Some(ForbiddenReason::DependabotAlertsDisabled);
    }
    if normalized == "secret scanning is disabled on this repository"
        || normalized == "secret scanning is disabled for this repository"
    {
        return Some(ForbiddenReason::SecretScanningDisabled);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_plan_limit_403_bodies() {
        for body in [
            br#"{"message":"Upgrade to GitHub Pro or make this repository public to enable this feature.","documentation_url":"https://docs.github.com/rest/branches/branch-protection#get-branch-protection","status":"403"}"#.as_slice(),
            br#"{"message":"Upgrade to GitHub Pro or make this repository public to enable this feature.","documentation_url":"https://docs.github.com/rest/repos/rules#get-rules-for-a-branch","status":"403"}"#.as_slice(),
            br#"{"message":"Upgrade to GitHub Team or make this repository public to enable this feature.","documentation_url":"https://docs.github.com/rest/branches/branch-protection#get-branch-protection","status":"403"}"#.as_slice(),
            br#"{"message":"Upgrade to GitHub Enterprise or make this repository public to enable this feature.","status":"403"}"#.as_slice(),
        ] {
            assert_eq!(
                classify_forbidden_body(body),
                Some(ForbiddenReason::PlanRequired),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn classifies_code_scanning_and_feature_disabled_403_bodies() {
        for (body, expected) in [
            (
                br#"{"message":"Code scanning is not enabled for this repository","documentation_url":"https://docs.github.com/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration","status":"403"}"#.as_slice(),
                ForbiddenReason::CodeScanningDisabled,
            ),
            (
                br#"{"message":"Code scanning is not enabled for this repository.","documentation_url":"https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository","status":"403"}"#.as_slice(),
                ForbiddenReason::CodeScanningDisabled,
            ),
            (
                br#"{"message":"Advanced Security must be enabled for this repository to use code scanning.","documentation_url":"https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository","status":"403"}"#.as_slice(),
                ForbiddenReason::AdvancedSecurityRequired,
            ),
            (
                br#"{"message":"GitHub Code Security must be enabled for this repository to use code scanning.","documentation_url":"https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository","status":"403"}"#.as_slice(),
                ForbiddenReason::AdvancedSecurityRequired,
            ),
            (
                br#"{"message":"Dependabot alerts are disabled for this repository.","documentation_url":"https://docs.github.com/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository","status":"403"}"#.as_slice(),
                ForbiddenReason::DependabotAlertsDisabled,
            ),
            (
                br#"{"message":"Secret scanning is disabled on this repository.","documentation_url":"https://docs.github.com/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository","status":"403"}"#.as_slice(),
                ForbiddenReason::SecretScanningDisabled,
            ),
        ] {
            assert_eq!(
                classify_forbidden_body(body),
                Some(expected),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn real_permission_refusals_and_unknown_403_bodies_fail_closed() {
        for body in [
            br#"{"message":"Resource not accessible by integration","documentation_url":"https://docs.github.com/rest/branches/branch-protection#get-branch-protection","status":"403"}"#.as_slice(),
            br#"{"message":"Must have admin rights to Repository.","documentation_url":"https://docs.github.com/rest/branches/branch-protection#get-branch-protection","status":"403"}"#.as_slice(),
            br#"{"message":"Forbidden","status":"403"}"#.as_slice(),
            br#"{}"#.as_slice(),
            b"".as_slice(),
            b"<html>403 Forbidden</html>".as_slice(),
        ] {
            assert_eq!(
                classify_forbidden_body(body),
                None,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }
}
