//! Reads what the settings rules need from GitHub, with a token limited to the read
//! permissions the installation has accepted. A read whose permission is not accepted is
//! not attempted and becomes a gap that names the permission.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    time::Duration,
};

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::{
    alerts::{self, Alert, Family, OpenAlerts},
    code_security, dependabot_feed,
    evaluate::{
        Account, AccountKind, BranchProtection, BranchRules, CodeScanning, CodeScanningState,
        EVERY_ACCOUNT, Gap, INSECURE_TWO_FACTOR, OrganizationFacts, RepositoryFacts, Source,
        TwoFactorAccounts, WITHOUT_TWO_FACTOR,
    },
    linked_people,
    rules::{
        ADMINISTRATION, CONTENTS, ISSUES, MEMBERS, METADATA, ORGANIZATION_ADMINISTRATION,
        REPOSITORY_PERMISSIONS, SECRET_SCANNING_ALERTS, SECURITY_EVENTS, VULNERABILITY_ALERTS,
    },
    security_issues,
};
use crate::{
    connector_contract::{CoverageReason, github::reason},
    github_refusal::{ForbiddenReason, SettingAnswer, SettingsPageError},
    github_transport::{
        AppCredentials, GitHubTransport, Installation, Paging, SourceError, Unlisted,
    },
};

/// Where GitHub looks for a CODEOWNERS file, in its own order:
/// https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners#codeowners-file-location
const CODEOWNERS_PATHS: [&[&str]; 3] = [
    &[".github", "CODEOWNERS"],
    &["CODEOWNERS"],
    &["docs", "CODEOWNERS"],
];

/// The attachment statuses of a code security configuration whose settings are in effect on the
/// repository. Every other status (`attaching`, `updating`, `failed`, `detached`, `removed`,
/// `removed_by_enterprise`) leaves the repository's own statuses as the only evidence:
/// https://docs.github.com/en/rest/code-security/configurations#get-the-code-security-configuration-associated-with-a-repository
const APPLIED_CONFIGURATION: [&str; 3] = ["attached", "enforced", "enterprise_enforced"];

/// The page size of the analyses read: one analysis of the default branch is enough to show that
/// code scanning runs there.
const ONE_ANALYSIS: &str = "1";

/// The organization listings of each kind of account, and the two-factor filters GitHub applies to
/// them: https://docs.github.com/en/rest/orgs/members#list-organization-members and
/// https://docs.github.com/en/rest/orgs/outside-collaborators#list-outside-collaborators-for-an-organization
const ACCOUNT_LISTINGS: [(AccountKind, &str); 2] = [
    (AccountKind::Members, "members"),
    (AccountKind::OutsideCollaborators, "outside_collaborators"),
];

const PLAN_REQUIRED_ANSWER: &str = "not available on this GitHub plan for private repositories. Upgrade the plan or make the repository public";

pub fn gap(error: SourceError) -> Gap {
    match error {
        SourceError::Authentication => Gap::authentication(),
        SourceError::ResponseTooLarge => Gap::response_too_large(),
        other => Gap::because(reason(Some(other))),
    }
}

pub fn forbidden_gap(reason: ForbiddenReason) -> Gap {
    match reason {
        ForbiddenReason::PlanRequired => {
            Gap::answered(CoverageReason::OutOfLicence, PLAN_REQUIRED_ANSWER)
        }
        ForbiddenReason::CodeScanningDisabled => {
            Gap::answered(CoverageReason::NotInUse, "Code scanning is off")
        }
        ForbiddenReason::AdvancedSecurityRequired => Gap::answered(
            CoverageReason::OutOfLicence,
            "GitHub Advanced Security is not enabled for this repository",
        ),
        ForbiddenReason::DependabotAlertsDisabled => {
            Gap::answered(CoverageReason::NotInUse, "Dependabot alerts are off")
        }
        ForbiddenReason::SecretScanningDisabled => {
            Gap::answered(CoverageReason::NotInUse, "Secret scanning is off")
        }
    }
}

pub(super) fn page_gap(error: SettingsPageError) -> Gap {
    match error {
        SettingsPageError::Forbidden(reason) => forbidden_gap(reason),
        SettingsPageError::Source(error) => gap(error),
    }
}

/// Whether the installation has accepted read (or more) on `permission`.
pub fn granted(installation: &Installation, permission: &str) -> bool {
    installation
        .permissions
        .get(permission)
        .is_some_and(|level| level == "read" || level == "write")
}

pub(super) fn require(installation: &Installation, permission: &'static str) -> Result<(), Gap> {
    if granted(installation, permission) {
        Ok(())
    } else {
        Err(Gap::missing(permission))
    }
}

fn status(value: &Value, pointer: &str) -> Option<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Fills the secret scanning statuses the repository did not show from its code security
/// configuration, only when GitHub has applied that configuration to the repository. A status
/// the repository shows itself always wins.
fn with_configuration(
    shown: (Option<String>, Option<String>),
    answer: &Value,
) -> (Option<String>, Option<String>) {
    let applied = answer
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|attachment| APPLIED_CONFIGURATION.contains(&attachment));
    if !applied {
        return shown;
    }
    let (scanning, push) = shown;
    (
        scanning.or_else(|| status(answer, "/configuration/secret_scanning")),
        push.or_else(|| status(answer, "/configuration/secret_scanning_push_protection")),
    )
}

/// Reads one selected repository. `Err` when the repository itself could not be read. Its
/// settings and each kind of alert have `limit` of their own to answer, so a slow alert listing
/// leaves the settings and the other listings read.
pub async fn repository(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    repository_id: NonZeroU64,
    limit: Duration,
) -> Result<RepositoryFacts, Gap> {
    repository_with_issues(
        transport,
        credentials,
        installation,
        repository_id,
        None,
        false,
        limit,
    )
    .await
}

/// Reads one selected repository along with its security issues when `issue_query` is provided.
/// With `dependabot_feed`, it also lists the Dependabot alerts the vulnerability register takes.
/// Its settings, each alert listing, and the security issues listings each have `limit` to answer,
/// so a slow listing leaves the other facts read.
pub async fn repository_with_issues(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    repository_id: NonZeroU64,
    issue_query: Option<(&str, DateTime<Utc>)>,
    dependabot_feed: bool,
    limit: Duration,
) -> Result<RepositoryFacts, Gap> {
    let (mut facts, token) = tokio::time::timeout(
        limit,
        repository_settings(transport, credentials, installation, repository_id),
    )
    .await
    .unwrap_or_else(|_| Err(gap(SourceError::Unavailable)))?;
    // Side by side, so that the register's listing does not make the run longer.
    let (alerts, unfixed) = tokio::join!(
        open_alerts(transport, &token, installation, &facts, limit),
        async {
            if dependabot_feed {
                Some(unfixed_dependabot(transport, &token, installation, &facts, limit).await)
            } else {
                None
            }
        }
    );
    facts.alerts = alerts;
    facts.unfixed_dependabot = unfixed;
    facts.security_issues =
        security_issues_of(transport, &token, installation, &facts, issue_query, limit).await;
    Ok(facts)
}

/// Reads one selected repository's settings, and returns them with the token that read them.
async fn repository_settings(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    repository_id: NonZeroU64,
) -> Result<(RepositoryFacts, String), Gap> {
    require(installation, METADATA)?;
    let permissions: Vec<&str> = REPOSITORY_PERMISSIONS
        .into_iter()
        .filter(|permission| granted(installation, permission))
        .collect();
    let token = transport
        .settings_token(credentials, Some(&[repository_id]), &permissions)
        .await
        .map_err(gap)?;
    let id = repository_id.to_string();
    let described = match transport
        .read_setting(&token, &["repositories", &id], &[])
        .await
    {
        Ok(SettingAnswer::Body(body)) => body,
        Ok(SettingAnswer::Forbidden(reason)) => return Err(forbidden_gap(reason)),
        Ok(_) => return Err(Gap::because(CoverageReason::SourceUnavailable)),
        Err(error) => return Err(gap(error)),
    };
    let (Some(owner), Some(name), Some(branch)) = (
        status(&described, "/owner/login"),
        status(&described, "/name"),
        status(&described, "/default_branch"),
    ) else {
        return Err(Gap::not_stated(
            "the repository's owner, name or default branch",
        ));
    };
    if described.get("id").and_then(Value::as_u64) != Some(repository_id.get()) {
        return Err(Gap::not_stated("the ID of the repository it was asked for"));
    }
    let base = ["repos", owner.as_str(), name.as_str()];
    let administration = require(installation, ADMINISTRATION);

    let protection: Source<BranchProtection> = match administration {
        Err(gap) => Err(gap),
        Ok(()) => {
            let path = [&base[..], &["branches", branch.as_str(), "protection"]].concat();
            match transport.read_setting(&token, &path, &[]).await {
                Ok(SettingAnswer::Body(body)) => Ok(BranchProtection::Protected(body)),
                Ok(SettingAnswer::NotFound) => Ok(BranchProtection::Unprotected),
                Ok(SettingAnswer::Forbidden(ForbiddenReason::PlanRequired)) => {
                    Ok(BranchProtection::UnavailableOnPlan)
                }
                Ok(SettingAnswer::Forbidden(other)) => Err(forbidden_gap(other)),
                Ok(SettingAnswer::Empty(_)) => Err(Gap::because(CoverageReason::SourceUnavailable)),
                Err(error) => Err(gap(error)),
            }
        }
    };

    let rules: Source<BranchRules> = {
        let path = [&base[..], &["rules", "branches", branch.as_str()]].concat();
        match transport.read_setting_pages(&token, &path).await {
            Ok(rules) => Ok(BranchRules::Rules(rules)),
            Err(SettingsPageError::Forbidden(ForbiddenReason::PlanRequired)) => {
                Ok(BranchRules::UnavailableOnPlan)
            }
            Err(error) => Err(page_gap(error)),
        }
    };

    let code_owners_file: Source<bool> = match require(installation, CONTENTS) {
        Err(gap) => Err(gap),
        Ok(()) => {
            let mut found = Ok(false);
            for location in CODEOWNERS_PATHS {
                let path = [&base[..], &["contents"], location].concat();
                match transport
                    .read_setting(&token, &path, &[("ref", branch.as_str())])
                    .await
                {
                    Ok(SettingAnswer::Body(_)) => {
                        found = Ok(true);
                        break;
                    }
                    Ok(SettingAnswer::NotFound) => {}
                    Ok(SettingAnswer::Forbidden(reason)) => found = Err(forbidden_gap(reason)),
                    Ok(SettingAnswer::Empty(_)) => {
                        found = Err(Gap::because(CoverageReason::SourceUnavailable));
                    }
                    Err(error) => found = Err(gap(error)),
                }
            }
            found
        }
    };

    let dependabot_alerts: Source<bool> = match administration {
        Err(gap) => Err(gap),
        Ok(()) => {
            let path = [&base[..], &["vulnerability-alerts"]].concat();
            match transport.read_setting(&token, &path, &[]).await {
                // GitHub answers 204 when alerts are enabled and 404 when they are not:
                // https://docs.github.com/en/rest/repos/repos#check-if-vulnerability-alerts-are-enabled-for-a-repository
                Ok(SettingAnswer::Empty(_)) => Ok(true),
                Ok(SettingAnswer::NotFound)
                | Ok(SettingAnswer::Forbidden(ForbiddenReason::DependabotAlertsDisabled)) => {
                    Ok(false)
                }
                Ok(SettingAnswer::Forbidden(other)) => Err(forbidden_gap(other)),
                Ok(SettingAnswer::Body(_)) => Err(Gap::because(CoverageReason::SourceUnavailable)),
                Err(error) => Err(gap(error)),
            }
        }
    };

    let shown = (
        status(&described, "/security_and_analysis/secret_scanning/status"),
        status(
            &described,
            "/security_and_analysis/secret_scanning_push_protection/status",
        ),
    );
    let secret_scanning = match (&shown, administration) {
        ((Some(_), Some(_)), _) => Ok(shown),
        (_, Err(gap)) => Err(gap),
        (_, Ok(())) => {
            let path = [&base[..], &["code-security-configuration"]].concat();
            match transport.read_setting(&token, &path, &[]).await {
                Ok(SettingAnswer::Body(body)) => Ok(with_configuration(shown, &body)),
                Ok(SettingAnswer::NotFound | SettingAnswer::Empty(_)) => Ok(shown),
                Ok(SettingAnswer::Forbidden(reason)) => {
                    if shown.0.as_deref() == Some("disabled")
                        || shown.1.as_deref() == Some("disabled")
                    {
                        Ok(shown)
                    } else {
                        Err(forbidden_gap(reason))
                    }
                }
                Err(error) => Err(gap(error)),
            }
        }
    };

    let code_scanning = code_scanning(transport, &token, installation, &base, &branch).await;

    let facts = RepositoryFacts {
        protection,
        rules,
        code_owners_file,
        dependabot_alerts,
        secret_scanning,
        code_scanning,
        alerts: OpenAlerts {
            dependabot: None,
            code_scanning: None,
            secret_scanning: None,
        },
        unfixed_dependabot: None,
        archived: described.get("archived") == Some(&Value::Bool(true)),
        visibility: super::visibility::shown(&described),
        has_issues: described.get("has_issues").and_then(Value::as_bool),
        security_issues: None,
        full_name: format!("{owner}/{name}"),
        default_branch: branch,
    };
    Ok((facts, token))
}

/// Lists open security issues (without `since`, so untouched stale open issues are always caught)
/// and closed security issues updated since `since`, skipping pull requests and deduplicating by
/// issue number (preferring the closed record when an issue transitioned between calls).
/// https://docs.github.com/en/rest/issues/issues#list-repository-issues
async fn security_issues_of(
    transport: &GitHubTransport,
    token: &str,
    installation: &Installation,
    facts: &RepositoryFacts,
    issue_query: Option<(&str, DateTime<Utc>)>,
    limit: Duration,
) -> Option<Source<Vec<security_issues::SecurityIssue>>> {
    if facts.has_issues == Some(false) {
        return None;
    }
    if let Err(gap) = require(installation, ISSUES) {
        return Some(Err(gap));
    }
    let (label, since) = issue_query?;
    let Some((owner, name)) = facts.full_name.split_once('/') else {
        return Some(Err(Gap::because(CoverageReason::SourceUnavailable)));
    };
    let path = ["repos", owner, name, "issues"];
    let since_text = since.to_rfc3339();
    // GitHub splits `labels=` on commas (AND of multiple labels); when the configured label
    // itself contains a comma, omit `labels` on the wire and let evaluation filter locally.
    let filter_on_server = !label.contains(',');
    let open_query: Vec<(&str, &str)> = if filter_on_server {
        vec![("state", "open"), ("labels", label)]
    } else {
        vec![("state", "open")]
    };
    let closed_query: Vec<(&str, &str)> = if filter_on_server {
        vec![
            ("state", "closed"),
            ("since", &since_text),
            ("labels", label),
        ]
    } else {
        vec![("state", "closed"), ("since", &since_text)]
    };
    let fetch = async {
        let open_records = read_issue_listing(transport, token, &path, &open_query).await?;
        let closed_records = read_issue_listing(transport, token, &path, &closed_query).await?;
        let mut by_number: BTreeMap<u64, security_issues::SecurityIssue> = BTreeMap::new();
        for record in &open_records {
            if record.get("pull_request").is_some() {
                continue;
            }
            let issue = security_issues::parse_issue(record)
                .ok_or_else(|| Gap::not_stated("a number, state or date of an issue"))?;
            by_number.entry(issue.number).or_insert(issue);
        }
        for record in &closed_records {
            if record.get("pull_request").is_some() {
                continue;
            }
            let issue = security_issues::parse_issue(record)
                .ok_or_else(|| Gap::not_stated("a number, state or date of an issue"))?;
            if by_number
                .get(&issue.number)
                .is_none_or(|existing| existing.state != "closed")
            {
                by_number.insert(issue.number, issue);
            }
        }
        // GitHub answers a label it does not know with an empty list, so nothing found is only
        // an answer once the repository has the label.
        if !by_number
            .values()
            .any(|issue| security_issues::has_label(issue, label))
        {
            let path = ["repos", owner, name, "labels", label];
            match transport.read_setting(token, &path, &[]).await {
                Ok(SettingAnswer::NotFound) => {
                    return Err(Gap {
                        detail: Some(
                            "the repository has no label with the name set as the security issue label",
                        ),
                        ..Gap::because(CoverageReason::NotStated)
                    });
                }
                Ok(SettingAnswer::Body(found)) => match found["name"].as_str() {
                    Some(spelled) if spelled.trim().eq_ignore_ascii_case(label) => {}
                    // The issues are compared with the name as it was set.
                    Some(_) => {
                        return Err(Gap {
                            detail: Some(
                                "the repository spells the security issue label with other capital letters than the setting",
                            ),
                            ..Gap::because(CoverageReason::NotStated)
                        });
                    }
                    None => return Err(gap(SourceError::InvalidResponse)),
                },
                Ok(SettingAnswer::Empty(_) | SettingAnswer::Forbidden(_)) => {
                    return Err(gap(SourceError::Unavailable));
                }
                Err(error) => return Err(gap(error)),
            }
        }
        Ok(by_number.into_values().collect())
    };
    Some(
        tokio::time::timeout(limit, fetch)
            .await
            .unwrap_or_else(|_| Err(gap(SourceError::Unavailable))),
    )
}

/// Lists one state slice of repository issues, following GitHub's `Link` header `rel="next"` URLs
/// as sent (page 1 may carry both `after` and `page`, followed by cursor-only pages):
/// https://docs.github.com/en/rest/issues/issues#list-repository-issues
/// https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api
async fn read_issue_listing(
    transport: &GitHubTransport,
    token: &str,
    path: &[&str],
    query: &[(&str, &str)],
) -> Source<Vec<Value>> {
    match transport
        .read_alert_pages(token, path, query, Paging::CursorOrPage)
        .await
    {
        Ok(records) => Ok(records),
        Err(Unlisted::Gone) => Err(Gap::answered(
            CoverageReason::NotInUse,
            "GitHub answered that Issues is disabled for the repository",
        )),
        Err(Unlisted::Forbidden(reason)) => Err(forbidden_gap(reason)),
        Err(Unlisted::NotFound) => Err(gap(SourceError::ScopeDenied)),
        Err(Unlisted::Failed(error)) => Err(gap(error)),
    }
}

/// GitHub's generic and AI-detected secret types. The alert listing leaves them out unless they
/// are named.
/// https://docs.github.com/en/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository
/// https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns#supported-generic-patterns
const GENERIC_SECRET_TYPES: &str = "ec_private_key,generic_private_key,\
    http_basic_authentication_header,http_bearer_authentication_header,mongodb_connection_string,\
    mysql_connection_url,openssh_private_key,pgp_private_key,postgres_connection_string,\
    rsa_private_key,password";

/// How one kind of alert is listed: the permission, the path below the repository, the query,
/// how GitHub names its next page, and what GitHub documents a 404 of the listing to mean, where
/// it documents one.
struct Listing<'a> {
    family: Family,
    permission: &'static str,
    path: [&'static str; 2],
    /// One listing is read for each query, and their alerts are merged by number.
    queries: &'a [&'a [(&'a str, &'a str)]],
    paging: Paging,
    /// What GitHub's 404 means for this listing, when it documents it.
    not_found: Option<Gap>,
    alert: fn(&Value) -> Option<Alert>,
}

/// The open alerts of each kind, each listed through every page, unless GitHub shows the feature
/// off; each listing has `limit` of its own to answer. GitHub documents cursor paging for
/// Dependabot alerts and both cursor and page number paging for the others. Code scanning alerts
/// are listed for the default branch, and secret scanning alerts with the secrets hidden; no part
/// of a secret is kept.
/// https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository
/// https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository
/// https://docs.github.com/en/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository
async fn open_alerts(
    transport: &GitHubTransport,
    token: &str,
    installation: &Installation,
    facts: &RepositoryFacts,
    limit: Duration,
) -> OpenAlerts {
    let reference = format!("refs/heads/{}", facts.default_branch);
    let listings = [
        Listing {
            family: Family::Dependabot,
            permission: VULNERABILITY_ALERTS,
            path: ["dependabot", "alerts"],
            queries: &[&[("state", "open")]],
            paging: Paging::Cursor,
            not_found: None,
            alert: alerts::dependabot_alert,
        },
        Listing {
            family: Family::CodeScanning,
            permission: SECURITY_EVENTS,
            path: ["code-scanning", "alerts"],
            queries: &[&[("state", "open"), ("ref", reference.as_str())]],
            paging: Paging::CursorOrPage,
            not_found: Some(Gap::answered(
                CoverageReason::NotStated,
                "GitHub answered that the code scanning alerts were not found",
            )),
            alert: alerts::code_scanning_alert,
        },
        Listing {
            family: Family::SecretScanning,
            permission: SECRET_SCANNING_ALERTS,
            path: ["secret-scanning", "alerts"],
            queries: &[
                &[("state", "open"), ("hide_secret", "true")],
                &[
                    ("state", "open"),
                    ("hide_secret", "true"),
                    ("secret_type", GENERIC_SECRET_TYPES),
                ],
            ],
            paging: Paging::CursorOrPage,
            not_found: Some(Gap::answered(
                CoverageReason::NotInUse,
                "GitHub answered that the repository is public or secret scanning is disabled for it",
            )),
            alert: alerts::secret_scanning_alert,
        },
    ];
    let [dependabot, code_scanning, secret_scanning] = &listings;
    let listed = |listing| {
        tokio::time::timeout(
            limit,
            open_alerts_of(transport, token, installation, facts, listing),
        )
    };
    let unanswered = || Some(Err(gap(SourceError::Unavailable)));
    OpenAlerts {
        dependabot: listed(dependabot).await.unwrap_or_else(|_| unanswered()),
        code_scanning: listed(code_scanning).await.unwrap_or_else(|_| unanswered()),
        secret_scanning: listed(secret_scanning)
            .await
            .unwrap_or_else(|_| unanswered()),
    }
}

/// Every Dependabot alert of the repository that is not fixed, those somebody dismissed included.
async fn unfixed_dependabot(
    transport: &GitHubTransport,
    token: &str,
    installation: &Installation,
    facts: &RepositoryFacts,
    limit: Duration,
) -> Source<Vec<Value>> {
    if facts.dependabot_alerts == Ok(false) {
        return Err(forbidden_gap(ForbiddenReason::DependabotAlertsDisabled));
    }
    require(installation, VULNERABILITY_ALERTS)?;
    let Some((owner, name)) = facts.full_name.split_once('/') else {
        return Err(Gap::because(CoverageReason::SourceUnavailable));
    };
    let path = ["repos", owner, name, "dependabot", "alerts"];
    let query = [("state", dependabot_feed::UNFIXED_STATES)];
    match tokio::time::timeout(
        limit,
        transport.read_alert_pages(token, &path, &query, Paging::Cursor),
    )
    .await
    {
        Ok(Ok(alerts)) => Ok(alerts),
        Ok(Err(Unlisted::Forbidden(reason))) => Err(forbidden_gap(reason)),
        // The permission was accepted, as `require` found.
        Ok(Err(Unlisted::Failed(SourceError::ScopeDenied))) if facts.archived => Err(
            Gap::answered(CoverageReason::NotInUse, "The repository is archived"),
        ),
        Ok(Err(Unlisted::NotFound)) => Err(gap(SourceError::ScopeDenied)),
        Ok(Err(Unlisted::Failed(error))) => Err(gap(error)),
        Ok(Err(Unlisted::Gone)) | Err(_) => Err(gap(SourceError::Unavailable)),
    }
}

async fn open_alerts_of(
    transport: &GitHubTransport,
    token: &str,
    installation: &Installation,
    facts: &RepositoryFacts,
    listing: &Listing<'_>,
) -> Option<Source<Vec<Alert>>> {
    if listing.family.on(facts) == Ok(false) {
        return None;
    }
    if let Err(gap) = require(installation, listing.permission) {
        return Some(Err(gap));
    }
    let Some((owner, name)) = facts.full_name.split_once('/') else {
        return Some(Err(Gap::because(CoverageReason::SourceUnavailable)));
    };
    let path = [&["repos", owner, name][..], &listing.path[..]].concat();
    let mut records = Vec::new();
    for query in listing.queries {
        match transport
            .read_alert_pages(token, &path, query, listing.paging)
            .await
        {
            Ok(listed) => records.extend(listed),
            Err(Unlisted::Forbidden(reason)) => return Some(Err(forbidden_gap(reason))),
            Err(Unlisted::NotFound) => {
                return Some(Err(listing
                    .not_found
                    .unwrap_or_else(|| gap(SourceError::ScopeDenied))));
            }
            Err(Unlisted::Gone) => return Some(Err(gap(SourceError::Unavailable))),
            Err(Unlisted::Failed(error)) => return Some(Err(gap(error))),
        }
    }
    let mut seen = BTreeSet::new();
    Some(
        records
            .iter()
            .map(|record| {
                (listing.alert)(record)
                    .ok_or_else(|| Gap::not_stated("a number, severity or date of an alert"))
            })
            // An alert that moved from one page to the next while the pages were read is listed
            // twice; the first answer stands.
            .filter(|alert| match alert {
                Ok(alert) => seen.insert(alert.number),
                Err(_) => true,
            })
            .collect(),
    )
}

/// Whether code scanning runs on the default branch: default setup, read with Administration
/// (read), and, unless default setup is on, any analysis of the branch, as advanced setup uploads
/// them, listed with Code scanning alerts (read). A setup GitHub does not show is never "off".
/// https://docs.github.com/en/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration
/// https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository
/// https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps
async fn code_scanning(
    transport: &GitHubTransport,
    token: &str,
    installation: &Installation,
    base: &[&str],
    branch: &str,
) -> CodeScanning {
    let default_setup = match require(installation, ADMINISTRATION) {
        Err(gap) => Err(gap),
        Ok(()) => {
            let path = [base, &["code-scanning", "default-setup"]].concat();
            match transport.read_setting(token, &path, &[]).await {
                Ok(SettingAnswer::Body(body)) => match status(&body, "/state").as_deref() {
                    Some("configured") => Ok(CodeScanningState::On),
                    Some("not-configured") => Ok(CodeScanningState::Off),
                    _ => Err(Gap::not_stated("whether code scanning default setup is on")),
                },
                Ok(SettingAnswer::NotFound) => Err(Gap::answered(
                    CoverageReason::NotStated,
                    "GitHub answered that code scanning default setup was not found",
                )),
                Ok(SettingAnswer::Forbidden(ForbiddenReason::CodeScanningDisabled)) => {
                    Ok(CodeScanningState::Disabled)
                }
                Ok(SettingAnswer::Forbidden(ForbiddenReason::AdvancedSecurityRequired)) => {
                    Ok(CodeScanningState::AdvancedSecurityDisabled)
                }
                Ok(SettingAnswer::Forbidden(other)) => Err(forbidden_gap(other)),
                Ok(_) => Err(Gap::because(CoverageReason::SourceUnavailable)),
                Err(error) => Err(gap(error)),
            }
        }
    };
    if default_setup == Ok(CodeScanningState::On) {
        return CodeScanning {
            default_setup,
            analyses: None,
        };
    }
    let analyses = match require(installation, SECURITY_EVENTS) {
        Err(gap) => Err(gap),
        Ok(()) => {
            let path = [base, &["code-scanning", "analyses"]].concat();
            let reference = format!("refs/heads/{branch}");
            match transport
                .read_setting(
                    token,
                    &path,
                    &[("ref", reference.as_str()), ("per_page", ONE_ANALYSIS)],
                )
                .await
            {
                Ok(SettingAnswer::Body(Value::Array(analyses))) => Ok(if analyses.is_empty() {
                    CodeScanningState::Off
                } else {
                    CodeScanningState::On
                }),
                // GitHub answers 404 when the repository has no analysis.
                Ok(SettingAnswer::NotFound) => Ok(CodeScanningState::Off),
                Ok(SettingAnswer::Forbidden(ForbiddenReason::CodeScanningDisabled)) => {
                    Ok(CodeScanningState::Disabled)
                }
                Ok(SettingAnswer::Forbidden(ForbiddenReason::AdvancedSecurityRequired)) => {
                    Ok(CodeScanningState::AdvancedSecurityDisabled)
                }
                Ok(SettingAnswer::Forbidden(other)) => Err(forbidden_gap(other)),
                Ok(_) => Err(Gap::because(CoverageReason::SourceUnavailable)),
                Err(error) => Err(gap(error)),
            }
        }
    };
    CodeScanning {
        default_setup,
        analyses: Some(analyses),
    }
}

/// The accounts of one listing page by page; an account without its ID or login makes the
/// listing unreadable.
fn accounts_of(records: &[Value]) -> Source<Vec<Account>> {
    records
        .iter()
        .map(|record| {
            match (
                record.get("id").and_then(Value::as_u64),
                record.get("login").and_then(Value::as_str),
            ) {
                (Some(id), Some(login)) if !login.is_empty() => Ok(Account {
                    id,
                    login: login.to_owned(),
                }),
                _ => Err(Gap::not_stated("an ID or login of an account")),
            }
        })
        .collect()
}

/// Reads the organization's members and outside collaborators: every account of each, then the
/// accounts each two-factor filter returns, every listing through all its pages. Without Members
/// (read) nothing is read and the gap names the permission. The token and each kind of account
/// have `limit` of their own to answer, so a slow listing of one leaves the other read.
pub async fn two_factor_accounts(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    limit: Duration,
) -> Vec<TwoFactorAccounts> {
    let unread = |kind: AccountKind, gap: Gap| TwoFactorAccounts {
        kind,
        all: Err(gap),
        disabled: Err(gap),
        insecure: Err(gap),
    };
    let all_unread = |gap: Gap| -> Vec<TwoFactorAccounts> {
        ACCOUNT_LISTINGS
            .into_iter()
            .map(|(kind, _)| unread(kind, gap))
            .collect()
    };
    if let Err(gap) = require(installation, MEMBERS) {
        return all_unread(gap);
    }
    let token = match tokio::time::timeout(
        limit,
        transport.settings_token(credentials, None, &[MEMBERS]),
    )
    .await
    .unwrap_or(Err(SourceError::Unavailable))
    {
        Ok(token) => token,
        Err(error) => return all_unread(gap(error)),
    };
    let login = installation.account_login.as_str();
    let mut read = Vec::with_capacity(ACCOUNT_LISTINGS.len());
    for (kind, listing) in ACCOUNT_LISTINGS {
        let all = tokio::time::timeout(
            limit,
            accounts(transport, &token, login, listing, EVERY_ACCOUNT),
        )
        .await
        .unwrap_or_else(|_| Err(gap(SourceError::Unavailable)));
        let (disabled, insecure) = tokio::time::timeout(limit, async {
            (
                accounts(transport, &token, login, listing, WITHOUT_TWO_FACTOR).await,
                accounts(transport, &token, login, listing, INSECURE_TWO_FACTOR).await,
            )
        })
        .await
        .unwrap_or_else(|_| {
            (
                Err(gap(SourceError::Unavailable)),
                Err(gap(SourceError::Unavailable)),
            )
        });
        read.push(TwoFactorAccounts {
            kind,
            all,
            disabled,
            insecure,
        });
    }
    read
}

/// Reads the organization's owners (`role=admin`), through all pages. Without Members (read)
/// nothing is read and the gap names the permission.
pub async fn organization_owners(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    limit: Duration,
) -> Source<Vec<Account>> {
    require(installation, MEMBERS)?;
    let token = match tokio::time::timeout(
        limit,
        transport.settings_token(credentials, None, &[MEMBERS]),
    )
    .await
    .unwrap_or(Err(SourceError::Unavailable))
    {
        Ok(token) => token,
        Err(error) => return Err(gap(error)),
    };
    let login = installation.account_login.as_str();
    match tokio::time::timeout(
        limit,
        transport.read_setting_pages_where(
            &token,
            &["orgs", login, "members"],
            &[("role", "admin")],
        ),
    )
    .await
    .unwrap_or(Err(SettingsPageError::Source(SourceError::Unavailable)))
    {
        Err(error) => Err(page_gap(error)),
        Ok(records) => accounts_of(&records),
    }
}

/// Reads the organization's pending invitations (`GET /orgs/{org}/invitations`), through all
/// pages. Without Members (read) nothing is read and the gap names the permission.
pub async fn organization_invitations(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    limit: Duration,
) -> Source<Vec<linked_people::Invitation>> {
    require(installation, MEMBERS)?;
    let token = match tokio::time::timeout(
        limit,
        transport.settings_token(credentials, None, &[MEMBERS]),
    )
    .await
    .unwrap_or(Err(SourceError::Unavailable))
    {
        Ok(token) => token,
        Err(error) => return Err(gap(error)),
    };
    let login = installation.account_login.as_str();
    match tokio::time::timeout(
        limit,
        transport.read_setting_pages(&token, &["orgs", login, "invitations"]),
    )
    .await
    .unwrap_or(Err(SettingsPageError::Source(SourceError::Unavailable)))
    {
        Err(error) => Err(page_gap(error)),
        Ok(records) => records
            .iter()
            .map(|record| {
                linked_people::parse_invitation(record)
                    .ok_or_else(|| Gap::not_stated("a login, role or date of an invitation"))
            })
            .collect(),
    }
}

/// Every account one filtered listing returns, through all its pages.
async fn accounts(
    transport: &GitHubTransport,
    token: &str,
    login: &str,
    listing: &str,
    filter: &str,
) -> Source<Vec<Account>> {
    match transport
        .read_setting_pages_where(token, &["orgs", login, listing], &[("filter", filter)])
        .await
    {
        Err(SettingsPageError::Source(SourceError::ScopeDenied)) if filter != EVERY_ACCOUNT => {
            // Members was already accepted. An owner-only filter can still refuse an App token.
            Err(Gap::answered(
                CoverageReason::MissingPermission,
                "GitHub refused the owner-only two-factor filter despite Members (read)",
            ))
        }
        Err(error) => Err(page_gap(error)),
        Ok(records) => accounts_of(&records),
    }
}

/// Reads the installation's organization. GitHub documents the full organization only for
/// owners, so without Organization administration nothing is read and the gap names the
/// permission, never a failure.
pub async fn organization(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
) -> OrganizationFacts {
    if let Err(gap) = require(installation, ORGANIZATION_ADMINISTRATION) {
        return OrganizationFacts {
            administration: false,
            rest: Err(gap),
            graphql: None,
        };
    }
    let token = match transport
        .settings_token(credentials, None, &[ORGANIZATION_ADMINISTRATION])
        .await
    {
        Ok(token) => token,
        Err(error) => {
            return OrganizationFacts {
                administration: true,
                rest: Err(gap(error)),
                graphql: None,
            };
        }
    };
    let login = installation.account_login.as_str();
    let rest = match transport.read_setting(&token, &["orgs", login], &[]).await {
        Ok(SettingAnswer::Body(body)) => Ok(body
            .get("two_factor_requirement_enabled")
            .and_then(Value::as_bool)),
        Ok(SettingAnswer::Forbidden(reason)) => Err(forbidden_gap(reason)),
        Ok(_) => Err(Gap::because(CoverageReason::SourceUnavailable)),
        Err(error) => Err(gap(error)),
    };
    let graphql = match rest {
        Ok(None) => Some(
            transport
                .organization_requires_two_factor(&token, login)
                .await
                .map_err(gap),
        ),
        _ => None,
    };
    OrganizationFacts {
        administration: true,
        rest,
        graphql,
    }
}

fn code_security_gap(unlisted: Unlisted) -> Gap {
    match unlisted {
        Unlisted::Forbidden(reason) => forbidden_gap(reason),
        Unlisted::NotFound | Unlisted::Gone => Gap::because(CoverageReason::SourceUnavailable),
        Unlisted::Failed(error) => gap(error),
    }
}

/// Reads the organization's default code security configurations, configurations list, and
/// repository attachments across every configuration. Without Organization administration (read)
/// nothing is read and the gap names the permission.
pub async fn code_security_configurations(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    limit: Duration,
) -> code_security::CodeSecurityFacts {
    let unread = |gap: Gap| code_security::CodeSecurityFacts {
        defaults: Err(gap),
        configurations: Err(gap),
        attachments: Err(gap),
    };
    if let Err(gap) = require(installation, ORGANIZATION_ADMINISTRATION) {
        return unread(gap);
    }
    let token = match tokio::time::timeout(
        limit,
        transport.settings_token(credentials, None, &[ORGANIZATION_ADMINISTRATION]),
    )
    .await
    .unwrap_or(Err(SourceError::Unavailable))
    {
        Ok(token) => token,
        Err(error) => return unread(gap(error)),
    };
    let login = installation.account_login.as_str();
    // https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations
    let defaults = match tokio::time::timeout(
        limit,
        transport.read_alert_pages(
            &token,
            &["orgs", login, "code-security", "configurations", "defaults"],
            &[],
            Paging::CursorOrPage,
        ),
    )
    .await
    .unwrap_or(Err(Unlisted::Failed(SourceError::Unavailable)))
    {
        Ok(records) => records
            .iter()
            .map(|record| {
                code_security::parse_default(record).ok_or_else(|| {
                    Gap::not_stated("a field of a default code security configuration")
                })
            })
            .collect::<Source<Vec<_>>>(),
        Err(unlisted) => Err(code_security_gap(unlisted)),
    };
    // Cursor-only pagination (`per_page`, `before`, `after` via `Link`; no `page` parameter):
    // https://docs.github.com/en/rest/code-security/configurations#get-code-security-configurations-for-an-organization
    let configurations = match tokio::time::timeout(
        limit,
        transport.read_alert_pages(
            &token,
            &["orgs", login, "code-security", "configurations"],
            &[],
            Paging::Cursor,
        ),
    )
    .await
    .unwrap_or(Err(Unlisted::Failed(SourceError::Unavailable)))
    {
        Ok(records) => records
            .iter()
            .map(|record| {
                code_security::parse_configuration(record)
                    .ok_or_else(|| Gap::not_stated("a field of a code security configuration"))
            })
            .collect::<Source<Vec<_>>>(),
        Err(unlisted) => Err(code_security_gap(unlisted)),
    };
    let attachments = match (&defaults, &configurations) {
        (Ok(default_list), Ok(config_list)) => {
            let ids: BTreeSet<u64> = config_list
                .iter()
                .map(|cfg| cfg.id)
                .chain(default_list.iter().map(|def| def.configuration.id))
                .collect();
            let mut collected = Vec::new();
            let mut failure = None;
            for id in ids {
                let id_str = id.to_string();
                let path = [
                    "orgs",
                    login,
                    "code-security",
                    "configurations",
                    id_str.as_str(),
                    "repositories",
                ];
                // Cursor-only pagination (`per_page`, `before`, `after` via `Link`; no `page`
                // parameter) with `status=all` to include every attachment state:
                // https://docs.github.com/en/rest/code-security/configurations#get-repositories-associated-with-a-code-security-configuration
                match tokio::time::timeout(
                    limit,
                    transport.read_alert_pages(&token, &path, &[("status", "all")], Paging::Cursor),
                )
                .await
                .unwrap_or(Err(Unlisted::Failed(SourceError::Unavailable)))
                {
                    Ok(records) => {
                        for record in &records {
                            match code_security::parse_attachment(id, record) {
                                Some(attachment) => collected.push(attachment),
                                None => {
                                    failure = Some(Gap::not_stated(
                                        "a field of a repository's code security configuration",
                                    ));
                                    break;
                                }
                            }
                        }
                        if failure.is_some() {
                            break;
                        }
                    }
                    Err(unlisted) => {
                        failure = Some(code_security_gap(unlisted));
                        break;
                    }
                }
            }
            match failure {
                Some(gap) => Err(gap),
                None => Ok(collected),
            }
        }
        (Err(gap), _) | (_, Err(gap)) => Err(*gap),
    };
    code_security::CodeSecurityFacts {
        defaults,
        configurations,
        attachments,
    }
}
