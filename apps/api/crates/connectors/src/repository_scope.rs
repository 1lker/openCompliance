//! Cross-SCM in-scope repository discovery and canonical repository key normalization.
//!
//! Reads selected, active code repositories across connected GitHub, Azure DevOps, Bitbucket
//! Cloud, and GitLab connectors without creating any crate cycle between sibling connector crates.
//! Every query checks deployment-active configuration ([`ActiveScmConfig`]), the SCM connector's
//! own `disconnected_at IS NULL` state (where present), and `connector_inventory.disconnected_at IS NULL`.

use std::{collections::BTreeMap, num::NonZeroU64};

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};

use crate::connector_contract::Provider;

/// Active SCM connector deployment configuration for one workspace.
///
/// Ensures [`selected_repositories`] never includes rows from abandoned GitHub App installations
/// or from SCM tables left behind after a connector was deconfigured from deployment settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveScmConfig {
    pub github_installation_id: Option<NonZeroU64>,
    pub azure_devops_configured: bool,
    pub bitbucket_configured: bool,
    pub gitlab_configured: bool,
    /// Connectors set up for this workspace whose settings were refused at startup. Their
    /// repositories cannot be listed, so a scope built from the connected SCM connectors lacks
    /// them.
    pub refused: Vec<Provider>,
}

/// Deployment-wide workspace ownership of configured SCM connectors.
///
/// Resolved per workspace via [`Self::for_workspace`] so another workspace's configured SCM
/// connectors never leak into this workspace's repository scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScmDeploymentScope {
    pub github: Option<(String, NonZeroU64)>,
    pub azure_devops_workspace: Option<String>,
    pub bitbucket_workspace: Option<String>,
    pub gitlab_workspace: Option<String>,
    /// Each connector whose settings were refused at startup, with the workspace those settings
    /// name. `None` when they name no valid workspace: that connector may hold any workspace's
    /// repositories, so it counts for every workspace.
    pub refused: Vec<(Provider, Option<String>)>,
}

impl ScmDeploymentScope {
    /// Returns the active SCM configuration belonging strictly to `workspace`.
    pub fn for_workspace(&self, workspace: &str) -> ActiveScmConfig {
        ActiveScmConfig {
            github_installation_id: self
                .github
                .as_ref()
                .filter(|(ws, _)| ws == workspace)
                .map(|(_, id)| *id),
            azure_devops_configured: self.azure_devops_workspace.as_deref() == Some(workspace),
            bitbucket_configured: self.bitbucket_workspace.as_deref() == Some(workspace),
            gitlab_configured: self.gitlab_workspace.as_deref() == Some(workspace),
            refused: self
                .refused
                .iter()
                .filter(|(_, owner)| owner.as_deref().is_none_or(|owner| owner == workspace))
                .map(|(provider, _)| *provider)
                .collect(),
        }
    }
}

/// One active in-scope code repository discovered from a connected SCM connector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopedRepository {
    pub provider: Provider,
    pub canonical_slug: String,
    pub display_name: String,
    pub web_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
}

fn strip_scheme(raw: &str) -> Option<&str> {
    let trimmed = if raw
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"git+"))
    {
        &raw[4..]
    } else {
        raw
    };
    let bytes = trimmed.as_bytes();
    for scheme in [b"https://".as_slice(), b"http://", b"ssh://", b"git://"] {
        if bytes
            .get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        {
            return Some(&trimmed[scheme.len()..]);
        }
    }
    None
}

fn strip_query_and_fragment(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or(path)
}

fn parse_host_from_authority(authority: &str) -> Option<String> {
    if authority
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host_port.is_empty() {
        return None;
    }
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        let (inside, _) = rest.split_once(']')?;
        inside
    } else {
        host_port.split_once(':').map_or(host_port, |(h, _)| h)
    };
    let lower = host.to_ascii_lowercase();
    if lower.is_empty() || lower.contains('/') || lower.contains('\\') {
        return None;
    }
    Some(lower)
}

fn split_scp_url(raw: &str) -> Option<(String, &str)> {
    let colon = raw.find(':')?;
    if raw[..colon].contains('/') {
        return None;
    }
    let left = &raw[..colon];
    let right = &raw[colon + 1..];
    if !left.contains('@') && !left.contains('.') && !left.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let host = parse_host_from_authority(left)?;
    Some((host, strip_query_and_fragment(right)))
}

fn strip_git_suffix(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".git") {
        &value[..bytes.len() - 4]
    } else {
        value
    }
}

fn has_unsafe_percent_encoding(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

fn decode_percent_space(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut rest = segment;
    while let Some(pos) = rest.find("%20") {
        out.push_str(&rest[..pos]);
        out.push(' ');
        rest = &rest[pos + 3..];
    }
    out.push_str(rest);
    out
}

fn normalize_segment(raw: &str) -> Option<String> {
    if raw.is_empty() || has_unsafe_percent_encoding(raw) {
        return None;
    }
    let decoded = decode_percent_space(raw);
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.starts_with(' ')
        || decoded.ends_with(' ')
        || decoded.contains("  ")
    {
        return None;
    }
    Some(decoded.to_lowercase())
}

/// Extracts the lowercase host from a repository or base URL (`https://`, `http://`, `ssh://`,
/// `git://`, `git+...`, or SCP `git@host:path`). Returns `None` for plain hostless repository
/// slugs or malformed URLs.
pub fn parse_url_host(url_or_name: &str) -> Option<String> {
    let trimmed = url_or_name.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch == '\\' || (ch.is_whitespace() && ch != ' '))
    {
        return None;
    }
    if let Some(after_scheme) = strip_scheme(trimmed) {
        let authority = match after_scheme.find(['/', '?', '#']) {
            Some(idx) => &after_scheme[..idx],
            None => after_scheme,
        };
        return parse_host_from_authority(authority);
    }
    split_scp_url(trimmed).map(|(host, _)| host)
}

/// Extracts `(host, optional_relative_base_path)` from a scheme-prefixed SCM base URL such as
/// `gitlab_connections.base_url` (for example `"https://git.corp.example/gitlab"` returns
/// `Some(("git.corp.example", Some("gitlab")))`, and `"https://gitlab.com/"` returns
/// `Some(("gitlab.com", None))`).
pub fn parse_base_url_host_and_path(base_url: &str) -> Option<(String, Option<String>)> {
    let trimmed = base_url.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return None;
    }
    let after_scheme = strip_scheme(trimmed)?;
    let (authority, rest) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    let host = parse_host_from_authority(authority)?;
    let raw_path = strip_query_and_fragment(rest).trim_matches('/');
    if raw_path.is_empty() {
        return Some((host, None));
    }
    if has_unsafe_percent_encoding(raw_path) {
        return None;
    }
    let mut segments = Vec::new();
    for segment in raw_path.split('/') {
        segments.push(normalize_segment(segment)?);
    }
    Some((host, Some(segments.join("/"))))
}

fn normalize_azure_devops_segments(host: Option<&str>, segments: Vec<String>) -> Vec<String> {
    let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    match (host, refs.as_slice()) {
        (Some("dev.azure.com"), [org, project, "_git", repo])
        | (None, [org, project, "_git", repo]) => {
            vec![(*org).to_owned(), (*project).to_owned(), (*repo).to_owned()]
        }
        // Azure DevOps default-repository shorthand: project name equals repository name.
        (Some("dev.azure.com"), [org, "_git", repo]) | (None, [org, "_git", repo]) => {
            vec![(*org).to_owned(), (*repo).to_owned(), (*repo).to_owned()]
        }
        (Some("ssh.dev.azure.com" | "vs-ssh.visualstudio.com"), ["v3", org, project, repo]) => {
            vec![(*org).to_owned(), (*project).to_owned(), (*repo).to_owned()]
        }
        (Some(host), slice) => {
            if let Some(org) = host.strip_suffix(".visualstudio.com")
                && !org.is_empty()
                && !org.contains('.')
            {
                match slice {
                    ["defaultcollection", project, "_git", repo] => {
                        return vec![org.to_owned(), (*project).to_owned(), (*repo).to_owned()];
                    }
                    ["defaultcollection", "_git", repo] => {
                        return vec![org.to_owned(), (*repo).to_owned(), (*repo).to_owned()];
                    }
                    [project, "_git", repo] => {
                        return vec![org.to_owned(), (*project).to_owned(), (*repo).to_owned()];
                    }
                    ["_git", repo] => {
                        return vec![org.to_owned(), (*repo).to_owned(), (*repo).to_owned()];
                    }
                    [project, repo] => {
                        return vec![org.to_owned(), (*project).to_owned(), (*repo).to_owned()];
                    }
                    _ => {}
                }
            }
            segments
        }
        _ => segments,
    }
}

/// Normalizes a repository URL or slug into a deterministic Unicode-lowercase canonical key for
/// matching repositories across GitHub, GitLab (SaaS and self-managed), Bitbucket Cloud, Azure
/// DevOps, and Snyk targets.
///
/// Strips URL schemes (`https://`, `http://`, `ssh://`, `git://`, SCP `git@host:path`), optional
/// userinfo and port, query/fragment components, trailing `/` and `.git`, decodes `%20` to ASCII
/// spaces inside segments (allowing single internal ASCII spaces as used in Azure DevOps project
/// and repository names), and normalizes Azure DevOps `/_git/` (including default-repo shorthand
/// `/{org}/_git/{repo}` → `{org}/{repo}/{repo}`), `ssh.dev.azure.com/v3/`, and
/// `*.visualstudio.com` paths to `{org}/{project}/{repo}`. Returns `None` for blank,
/// single-segment, path-traversal, encoded-traversal, or malformed strings.
pub fn normalize_repo_key(url_or_name: &str) -> Option<String> {
    let trimmed = url_or_name.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch == '\\' || (ch.is_whitespace() && ch != ' '))
    {
        return None;
    }

    let (host, raw_path) = if let Some(after_scheme) = strip_scheme(trimmed) {
        let (authority, path) = after_scheme.split_once('/')?;
        let host = parse_host_from_authority(authority)?;
        (Some(host), strip_query_and_fragment(path))
    } else if let Some((host, path)) = split_scp_url(trimmed) {
        (Some(host), path)
    } else {
        if trimmed.contains(':') || trimmed.contains('?') || trimmed.contains('#') {
            return None;
        }
        (None, trimmed)
    };

    if has_unsafe_percent_encoding(raw_path) {
        return None;
    }

    let cleaned = strip_git_suffix(raw_path.trim_matches('/')).trim_matches('/');
    if cleaned.is_empty() {
        return None;
    }

    let mut segments = Vec::new();
    for segment in cleaned.split('/') {
        segments.push(normalize_segment(segment)?);
    }

    let normalized = normalize_azure_devops_segments(host.as_deref(), segments);
    if normalized.len() < 2
        || normalized
            .iter()
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(normalized.join("/"))
}

#[derive(FromRow)]
struct AdoRepoRow {
    organization: String,
    project_name: String,
    name: String,
    web_url: Option<String>,
}

#[derive(FromRow)]
struct GitlabProjectRow {
    base_url: String,
    path_with_namespace: String,
}

/// Discovers active in-scope repositories selected in currently configured, connected SCM
/// connectors (`github`, `azure_devops`, `bitbucket`, `gitlab`) for `workspace_id`, deduplicated
/// by `(provider, host, canonical_slug)` and sorted deterministically.
pub async fn selected_repositories(
    connection: &mut PgConnection,
    workspace_id: &str,
    active_scm: &ActiveScmConfig,
) -> Result<Vec<ScopedRepository>, sqlx::Error> {
    let mut by_key: BTreeMap<(&'static str, Option<String>, String), ScopedRepository> =
        BTreeMap::new();

    // 1. GitHub: selected, non-archived, accessible repositories on the workspace's active
    //    GitHub App installation when GitHub is configured and not disconnected.
    if let Some(installation_id) = active_scm.github_installation_id {
        let github_rows = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT r.full_name
             FROM github_repositories r
             WHERE r.workspace_id = $1
               AND r.installation_id = $2::text::numeric
               AND r.decision = 'selected'
               AND NOT r.archived
               AND r.accessible
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = r.workspace_id
                     AND ci.provider = 'github'
                     AND ci.disconnected_at IS NOT NULL
               )
             ORDER BY r.full_name ASC",
        )
        .bind(workspace_id)
        .bind(installation_id.to_string())
        .fetch_all(&mut *connection)
        .await?;

        for full_name in github_rows {
            if let Some(canonical_slug) = normalize_repo_key(&full_name) {
                let host = Some("github.com".to_owned());
                by_key
                    .entry((
                        Provider::Github.as_str(),
                        host.clone(),
                        canonical_slug.clone(),
                    ))
                    .or_insert_with(|| ScopedRepository {
                        provider: Provider::Github,
                        canonical_slug,
                        web_url: Some(format!("https://github.com/{full_name}")),
                        display_name: full_name,
                        host,
                        base_path: None,
                    });
            }
        }
    }

    // 2. Azure DevOps: selected, accessible, non-disabled repositories when configured and active.
    if active_scm.azure_devops_configured {
        let ado_rows = sqlx::query_as::<_, AdoRepoRow>(
            "SELECT c.organization, r.project_name, r.name, r.web_url
             FROM azure_devops_repositories r
             JOIN azure_devops_connections c
               ON c.workspace_id = r.workspace_id
              AND c.disconnected_at IS NULL
             WHERE r.workspace_id = $1
               AND r.decision = 'selected'
               AND r.accessible
               AND COALESCE(r.is_disabled, false) = false
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = r.workspace_id
                     AND ci.provider = 'azure_devops'
                     AND ci.disconnected_at IS NOT NULL
               )
             ORDER BY c.organization ASC, r.project_name ASC, r.name ASC",
        )
        .bind(workspace_id)
        .fetch_all(&mut *connection)
        .await?;

        for row in ado_rows {
            let display_name = format!("{}/{}/{}", row.organization, row.project_name, row.name);
            let web_url = row
                .web_url
                .map(|url| url.trim().to_owned())
                .filter(|url| !url.is_empty())
                .or_else(|| {
                    Some(format!(
                        "https://dev.azure.com/{}/{}/_git/{}",
                        row.organization, row.project_name, row.name
                    ))
                });
            let slug = web_url
                .as_deref()
                .and_then(normalize_repo_key)
                .or_else(|| normalize_repo_key(&display_name));
            if let Some(canonical_slug) = slug {
                let host = Some("dev.azure.com".to_owned());
                by_key
                    .entry((
                        Provider::AzureDevops.as_str(),
                        host.clone(),
                        canonical_slug.clone(),
                    ))
                    .or_insert_with(|| ScopedRepository {
                        provider: Provider::AzureDevops,
                        canonical_slug,
                        display_name,
                        web_url,
                        host,
                        base_path: None,
                    });
            }
        }
    }

    // 3. Bitbucket Cloud: selected, accessible repositories when configured and active.
    if active_scm.bitbucket_configured {
        let bitbucket_rows = sqlx::query_scalar::<_, String>(
            "SELECT r.full_name
             FROM bitbucket_repositories r
             JOIN bitbucket_connections c
               ON c.workspace_id = r.workspace_id
              AND c.disconnected_at IS NULL
             WHERE r.workspace_id = $1
               AND r.decision = 'selected'
               AND r.accessible
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = r.workspace_id
                     AND ci.provider = 'bitbucket'
                     AND ci.disconnected_at IS NOT NULL
               )
             ORDER BY r.full_name ASC",
        )
        .bind(workspace_id)
        .fetch_all(&mut *connection)
        .await?;

        for full_name in bitbucket_rows {
            if let Some(canonical_slug) = normalize_repo_key(&full_name) {
                let host = Some("bitbucket.org".to_owned());
                by_key
                    .entry((
                        Provider::Bitbucket.as_str(),
                        host.clone(),
                        canonical_slug.clone(),
                    ))
                    .or_insert_with(|| ScopedRepository {
                        provider: Provider::Bitbucket,
                        canonical_slug,
                        web_url: Some(format!("https://bitbucket.org/{full_name}")),
                        display_name: full_name,
                        host,
                        base_path: None,
                    });
            }
        }
    }

    // 4. GitLab: selected, accessible projects when configured and active (SaaS or self-managed).
    if active_scm.gitlab_configured {
        let gitlab_rows = sqlx::query_as::<_, GitlabProjectRow>(
            "SELECT c.base_url, p.path_with_namespace
             FROM gitlab_projects p
             JOIN gitlab_connections c
               ON c.workspace_id = p.workspace_id
              AND c.disconnected_at IS NULL
             WHERE p.workspace_id = $1
               AND p.decision = 'selected'
               AND p.accessible
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = p.workspace_id
                     AND ci.provider = 'gitlab'
                     AND ci.disconnected_at IS NOT NULL
               )
             ORDER BY p.path_with_namespace ASC",
        )
        .bind(workspace_id)
        .fetch_all(&mut *connection)
        .await?;

        for row in gitlab_rows {
            if let Some(canonical_slug) = normalize_repo_key(&row.path_with_namespace) {
                let (host, base_path) = parse_base_url_host_and_path(&row.base_url)
                    .map_or((None, None), |(host, path)| (Some(host), path));
                let web_url = Some(format!(
                    "{}/{}",
                    row.base_url.trim_end_matches('/'),
                    row.path_with_namespace.trim_start_matches('/')
                ));
                by_key
                    .entry((
                        Provider::Gitlab.as_str(),
                        host.clone(),
                        canonical_slug.clone(),
                    ))
                    .or_insert_with(|| ScopedRepository {
                        provider: Provider::Gitlab,
                        canonical_slug,
                        display_name: row.path_with_namespace,
                        web_url,
                        host,
                        base_path,
                    });
            }
        }
    }

    Ok(by_key.into_values().collect())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use chrono::Utc;

    use super::*;

    fn unique_workspace_id(prefix: &str) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        format!("{prefix}-{}-{seq}-{nanos}", std::process::id())
            .chars()
            .take(60)
            .collect()
    }

    #[test]
    fn normalizes_github_bitbucket_and_gitlab_urls_and_slugs() {
        assert_eq!(
            normalize_repo_key("https://github.com/Northwind/Payments-API.git"),
            Some("northwind/payments-api".to_owned())
        );
        assert_eq!(
            normalize_repo_key("https://GITHUB.COM/Northwind/Payments-API/"),
            Some("northwind/payments-api".to_owned())
        );
        assert_eq!(
            normalize_repo_key("git@github.com:Northwind/Payments-API.git"),
            Some("northwind/payments-api".to_owned())
        );
        assert_eq!(
            normalize_repo_key("ssh://git@github.com:22/Northwind/Payments-API.git"),
            Some("northwind/payments-api".to_owned())
        );
        assert_eq!(
            normalize_repo_key("git+https://user:pass@github.com/Northwind/Payments-API?ref=main"),
            Some("northwind/payments-api".to_owned())
        );
        assert_eq!(
            normalize_repo_key("Northwind/Payments-API"),
            Some("northwind/payments-api".to_owned())
        );
        assert_eq!(
            normalize_repo_key("https://bitbucket.org/Northwind-WS/Billing.git"),
            Some("northwind-ws/billing".to_owned())
        );
        assert_eq!(
            normalize_repo_key("https://gitlab.internal.example/Platform/Core/Payments-API.git"),
            Some("platform/core/payments-api".to_owned())
        );
        assert_eq!(
            normalize_repo_key("git@gitlab.com:Northwind/Group/Subgroup/Service.git"),
            Some("northwind/group/subgroup/service".to_owned())
        );
    }

    #[test]
    fn normalizes_azure_devops_urls_and_display_names() {
        let expected = Some("northwind/core/payments-api".to_owned());
        assert_eq!(
            normalize_repo_key("https://dev.azure.com/Northwind/Core/_git/Payments-API"),
            expected
        );
        assert_eq!(
            normalize_repo_key("https://northwind@dev.azure.com/Northwind/Core/_git/Payments-API"),
            expected
        );
        assert_eq!(
            normalize_repo_key("git@ssh.dev.azure.com:v3/Northwind/Core/Payments-API"),
            expected
        );
        assert_eq!(
            normalize_repo_key("ssh://git@ssh.dev.azure.com/v3/Northwind/Core/Payments-API"),
            expected
        );
        assert_eq!(
            normalize_repo_key("https://Northwind.visualstudio.com/Core/_git/Payments-API"),
            expected
        );
        assert_eq!(
            normalize_repo_key(
                "https://Northwind.visualstudio.com/DefaultCollection/Core/_git/Payments-API"
            ),
            expected
        );
        assert_eq!(
            normalize_repo_key("git@vs-ssh.visualstudio.com:v3/Northwind/Core/Payments-API"),
            expected
        );
        assert_eq!(normalize_repo_key("Northwind/Core/Payments-API"), expected);
        assert_eq!(
            normalize_repo_key("Northwind/Core/_git/Payments-API"),
            expected
        );
    }

    #[test]
    fn normalizes_azure_devops_shorthand_and_spaced_names() {
        let default_repo = Some("northwind/payments/payments".to_owned());
        assert_eq!(
            normalize_repo_key("https://dev.azure.com/Northwind/_git/Payments"),
            default_repo
        );
        assert_eq!(normalize_repo_key("Northwind/_git/Payments"), default_repo);
        assert_eq!(
            normalize_repo_key("https://Northwind.visualstudio.com/_git/Payments"),
            default_repo
        );
        assert_eq!(
            normalize_repo_key(
                "https://Northwind.visualstudio.com/DefaultCollection/_git/Payments"
            ),
            default_repo
        );

        let spaced = Some("northwind/core platform/my repo".to_owned());
        assert_eq!(
            normalize_repo_key("https://dev.azure.com/Northwind/Core%20Platform/_git/My%20Repo"),
            spaced
        );
        assert_eq!(
            normalize_repo_key("Northwind/Core Platform/My Repo"),
            spaced
        );
        assert_eq!(
            normalize_repo_key("Northwind/Core Platform/_git/My Repo"),
            spaced
        );
        assert_eq!(
            normalize_repo_key("https://dev.azure.com/Northwind/_git/Core%20Platform"),
            Some("northwind/core platform/core platform".to_owned())
        );
        assert_eq!(
            normalize_repo_key("northwind/payments api"),
            Some("northwind/payments api".to_owned())
        );
    }

    #[test]
    fn rejects_blank_single_segment_traversal_and_malformed_inputs() {
        for bad in [
            "",
            "   ",
            "only-one-segment",
            "https://github.com/",
            "https://github.com/only-owner",
            "northwind//payments-api",
            "northwind/../secret",
            "northwind/./repo",
            "northwind/ payments",
            "northwind /payments",
            "northwind/payments /api",
            "northwind/payments  api",
            "northwind/%20leading",
            "northwind/trailing%20",
            "northwind/payments\tapi",
            "northwind/payments\rapi",
            "northwind/payments\napi",
            "northwind/payments\0api",
            "northwind/payments\u{00a0}api",
            "northwind\\payments-api",
            "northwind/%2e%2e/secret",
            "northwind/%2E%2E/secret",
            "northwind/a%2fb",
            "northwind/a%5cb",
            "northwind/a%00b",
            "https://git hub.com/northwind/api",
            "foo:bar/baz",
            "https://github.com/.git",
        ] {
            assert_eq!(normalize_repo_key(bad), None, "expected None for {bad:?}");
        }
    }

    #[test]
    fn normalize_repo_key_lowercases_unicode_characters() {
        assert_eq!(
            normalize_repo_key("Northwind/CAFÉ"),
            Some("northwind/café".to_owned())
        );
        assert_eq!(
            normalize_repo_key("https://github.com/SOCIÉTÉ/ÉCLAIR.git"),
            Some("société/éclair".to_owned())
        );
    }

    #[test]
    fn normalize_repo_key_handles_multibyte_utf8_without_panicking() {
        assert_eq!(
            normalize_repo_key("société/payments"),
            Some("société/payments".to_owned())
        );
        assert_eq!(
            normalize_repo_key("org/a🔥/repo"),
            Some("org/a🔥/repo".to_owned())
        );
        assert_eq!(
            normalize_repo_key("northwind/société"),
            Some("northwind/société".to_owned())
        );
        assert_eq!(
            normalize_repo_key("https://github.com/northwind/société"),
            Some("northwind/société".to_owned())
        );
        assert_eq!(
            normalize_repo_key("https://github.com/northwind/société.git"),
            Some("northwind/société".to_owned())
        );
        assert_eq!(
            normalize_repo_key("Git+HTTPS://github.com/Northwind/Café12.GIT"),
            Some("northwind/café12".to_owned())
        );
        assert_eq!(
            normalize_repo_key("éééé/repo"),
            Some("éééé/repo".to_owned())
        );
        assert_eq!(
            normalize_repo_key("northwind/café123"),
            Some("northwind/café123".to_owned())
        );
        assert_eq!(
            normalize_repo_key("northwind/café123.git"),
            Some("northwind/café123".to_owned())
        );
    }

    #[test]
    fn scm_deployment_scope_isolates_workspaces_and_parses_hosts_and_base_paths() {
        let scope = ScmDeploymentScope {
            github: Some(("ws-alpha".to_owned(), NonZeroU64::new(42).unwrap())),
            azure_devops_workspace: Some("ws-alpha".to_owned()),
            bitbucket_workspace: Some("ws-beta".to_owned()),
            gitlab_workspace: Some("ws-alpha".to_owned()),
            refused: Vec::new(),
        };
        assert_eq!(
            scope.for_workspace("ws-alpha"),
            ActiveScmConfig {
                github_installation_id: NonZeroU64::new(42),
                azure_devops_configured: true,
                bitbucket_configured: false,
                gitlab_configured: true,
                refused: Vec::new(),
            }
        );
        assert_eq!(
            scope.for_workspace("ws-beta"),
            ActiveScmConfig {
                github_installation_id: None,
                azure_devops_configured: false,
                bitbucket_configured: true,
                gitlab_configured: false,
                refused: Vec::new(),
            }
        );
        assert_eq!(scope.for_workspace("ws-other"), ActiveScmConfig::default());

        assert_eq!(
            parse_base_url_host_and_path("https://gitlab.example.com"),
            Some(("gitlab.example.com".to_owned(), None))
        );
        assert_eq!(
            parse_base_url_host_and_path("https://git.corp.example:8443/Sub/GitLab/"),
            Some(("git.corp.example".to_owned(), Some("sub/gitlab".to_owned())))
        );
        assert_eq!(parse_base_url_host_and_path("not-a-url"), None);

        assert_eq!(
            parse_url_host("https://GITHUB.COM/acme/api.git"),
            Some("github.com".to_owned())
        );
        assert_eq!(
            parse_url_host("git@git.corp.example:platform/api.git"),
            Some("git.corp.example".to_owned())
        );
        assert_eq!(parse_url_host("acme/api"), None);
    }

    #[test]
    fn a_refused_scm_counts_for_the_workspace_its_settings_name_or_for_every_workspace() {
        let scope = ScmDeploymentScope {
            gitlab_workspace: Some("ws-alpha".to_owned()),
            refused: vec![
                (Provider::Bitbucket, Some("ws-beta".to_owned())),
                (Provider::Github, None),
            ],
            ..ScmDeploymentScope::default()
        };
        assert_eq!(
            scope.for_workspace("ws-alpha").refused,
            [Provider::Github],
            "a refusal that names no workspace may hold any workspace's repositories"
        );
        assert_eq!(
            scope.for_workspace("ws-beta").refused,
            [Provider::Bitbucket, Provider::Github]
        );
        assert!(
            ScmDeploymentScope::default()
                .for_workspace("ws-alpha")
                .refused
                .is_empty()
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn selected_repositories_reconciles_all_four_scms_and_excludes_disconnected() {
        let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
        let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
        open_compliance_core::test_support::migrate_once(
            &url,
            &pool,
            &open_compliance_migrations::MIGRATOR,
        )
        .await
        .unwrap();

        let workspace = unique_workspace_id("repo-scope");
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();

        // GitHub: 1 selected accessible active, 1 archived (excluded), 1 inaccessible (excluded)
        sqlx::query(
            "INSERT INTO github_repositories
                 (workspace_id, installation_id, repository_id, full_name, accessible, archived,
                  decision, decided_name, decided_at)
             VALUES
                 ($1, 1, 101, 'Northwind/Payments-API', true, false, 'selected', 'Northwind/Payments-API', now()),
                 ($1, 1, 102, 'Northwind/Archived-Repo', true, true, 'selected', 'Northwind/Archived-Repo', now()),
                 ($1, 1, 103, 'Northwind/Lost-Access', false, false, 'selected', 'Northwind/Lost-Access', now())",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        // Azure DevOps: active connection + 1 selected active + 1 disabled (excluded)
        sqlx::query(
            "INSERT INTO azure_devops_connections
                 (workspace_id, organization, auth_kind, connected_by_member_id)
             VALUES ($1, 'NorthwindOrg', 'entra_managed_identity', 'op-1')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO azure_devops_repositories
                 (workspace_id, repository_id, project_id, project_name, name, is_disabled, web_url, accessible, decision)
             VALUES
                 ($1, 'ado-1', 'proj-1', 'Core', 'Ledger', false, 'https://dev.azure.com/NorthwindOrg/Core/_git/Ledger', true, 'selected'),
                 ($1, 'ado-2', 'proj-1', 'Core', 'DisabledRepo', true, NULL, true, 'selected')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        // Bitbucket: active connection + 1 selected
        sqlx::query(
            "INSERT INTO bitbucket_connections
                 (workspace_id, bb_workspace, sealed_token, connected_by_member_id)
             VALUES ($1, 'northwind-bb', $2, 'op-1')",
        )
        .bind(&workspace)
        .bind(b"sealed".as_slice())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO bitbucket_repositories
                 (workspace_id, repository_uuid, slug, full_name, accessible, decision)
             VALUES ($1, 'bb-1', 'billing', 'Northwind-BB/Billing', true, 'selected')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        // GitLab: active connection + 1 selected + 1 inaccessible (excluded)
        sqlx::query(
            "INSERT INTO gitlab_connections
                 (workspace_id, base_url, sealed_token, connected_by_member_id)
             VALUES ($1, 'https://gitlab.example.com', $2, 'op-1')",
        )
        .bind(&workspace)
        .bind(b"sealed".as_slice())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO gitlab_projects
                 (workspace_id, project_id, path_with_namespace, accessible, decision)
             VALUES
                 ($1, 201, 'platform/web-portal', true, 'selected'),
                 ($1, 202, 'platform/hidden', false, 'selected')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        let all_active = ActiveScmConfig {
            github_installation_id: NonZeroU64::new(1),
            azure_devops_configured: true,
            bitbucket_configured: true,
            gitlab_configured: true,
            refused: Vec::new(),
        };

        let mut conn = pool.acquire().await.unwrap();
        let repos = selected_repositories(&mut conn, &workspace, &all_active)
            .await
            .unwrap();
        let summary: Vec<(&str, Option<&str>, &str)> = repos
            .iter()
            .map(|r| {
                (
                    r.provider.as_str(),
                    r.host.as_deref(),
                    r.canonical_slug.as_str(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    "azure_devops",
                    Some("dev.azure.com"),
                    "northwindorg/core/ledger"
                ),
                ("bitbucket", Some("bitbucket.org"), "northwind-bb/billing"),
                ("github", Some("github.com"), "northwind/payments-api"),
                ("gitlab", Some("gitlab.example.com"), "platform/web-portal"),
            ]
        );

        // Disconnecting GitHub in connector_inventory excludes GitHub repos immediately.
        sqlx::query(
            "INSERT INTO connector_inventory
                 (workspace_id, provider, resources, disconnected_at, disconnected_by_member_id, updated_by_member_id)
             VALUES ($1, 'github', ARRAY['Northwind/Payments-API'], now(), 'op-1', 'op-1')",
        )
        .bind(&workspace)
        .execute(&mut *conn)
        .await
        .unwrap();
        // Disconnecting Bitbucket on its own connection row excludes Bitbucket repos too.
        sqlx::query(
            "UPDATE bitbucket_connections SET disconnected_at = now() WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&mut *conn)
        .await
        .unwrap();

        let after_disconnect = selected_repositories(&mut conn, &workspace, &all_active)
            .await
            .unwrap();
        let after_slugs: Vec<&str> = after_disconnect
            .iter()
            .map(|r| r.canonical_slug.as_str())
            .collect();
        assert_eq!(
            after_slugs,
            vec!["northwindorg/core/ledger", "platform/web-portal"]
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn selected_repositories_excludes_abandoned_github_installation_and_deconfigured_scms() {
        let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
        let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
        open_compliance_core::test_support::migrate_once(
            &url,
            &pool,
            &open_compliance_migrations::MIGRATOR,
        )
        .await
        .unwrap();

        let workspace = unique_workspace_id("repo-active");
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();

        // GitHub: installation 100 is abandoned; installation 200 is active and includes `acme/api`
        // (same slug as self-managed GitLab below).
        sqlx::query(
            "INSERT INTO github_repositories
                 (workspace_id, installation_id, repository_id, full_name, accessible, archived,
                  decision, decided_name, decided_at)
             VALUES
                 ($1, 100, 1001, 'Old-Org/Legacy', true, false, 'selected', 'Old-Org/Legacy', now()),
                 ($1, 200, 2001, 'New-Org/Current', true, false, 'selected', 'New-Org/Current', now()),
                 ($1, 200, 2002, 'Acme/API', true, false, 'selected', 'Acme/API', now())",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        // ADO & Bitbucket rows stay active in DB, but deployment env deconfigured both.
        sqlx::query(
            "INSERT INTO azure_devops_connections
                 (workspace_id, organization, auth_kind, connected_by_member_id)
             VALUES ($1, 'DeconfOrg', 'entra_managed_identity', 'op-1')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO azure_devops_repositories
                 (workspace_id, repository_id, project_id, project_name, name, is_disabled, web_url, accessible, decision)
             VALUES ($1, 'ado-deconf', 'p1', 'Core', 'Ghost', false, NULL, true, 'selected')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO bitbucket_connections
                 (workspace_id, bb_workspace, sealed_token, connected_by_member_id)
             VALUES ($1, 'deconf-bb', $2, 'op-1')",
        )
        .bind(&workspace)
        .bind(b"sealed".as_slice())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO bitbucket_repositories
                 (workspace_id, repository_uuid, slug, full_name, accessible, decision)
             VALUES ($1, 'bb-deconf', 'ghost', 'deconf-bb/ghost', true, 'selected')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        // Self-managed GitLab with relative URL subpath `/gitlab` and the same slug `acme/api`.
        sqlx::query(
            "INSERT INTO gitlab_connections
                 (workspace_id, base_url, sealed_token, connected_by_member_id)
             VALUES ($1, 'https://git.corp.example/gitlab', $2, 'op-1')",
        )
        .bind(&workspace)
        .bind(b"sealed".as_slice())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO gitlab_projects
                 (workspace_id, project_id, path_with_namespace, accessible, decision)
             VALUES ($1, 301, 'Acme/API', true, 'selected')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        let deployment = ScmDeploymentScope {
            github: Some((workspace.clone(), NonZeroU64::new(200).unwrap())),
            azure_devops_workspace: None,
            bitbucket_workspace: Some("other-workspace".to_owned()),
            gitlab_workspace: Some(workspace.clone()),
            refused: Vec::new(),
        };

        let mut conn = pool.acquire().await.unwrap();
        let active = deployment.for_workspace(&workspace);
        let repos = selected_repositories(&mut conn, &workspace, &active)
            .await
            .unwrap();
        let tuples: Vec<(&str, Option<&str>, Option<&str>, &str)> = repos
            .iter()
            .map(|r| {
                (
                    r.provider.as_str(),
                    r.host.as_deref(),
                    r.base_path.as_deref(),
                    r.canonical_slug.as_str(),
                )
            })
            .collect();
        assert_eq!(
            tuples,
            vec![
                ("github", Some("github.com"), None, "acme/api"),
                ("github", Some("github.com"), None, "new-org/current"),
                (
                    "gitlab",
                    Some("git.corp.example"),
                    Some("gitlab"),
                    "acme/api"
                ),
            ]
        );

        // Another workspace receives an empty ActiveScmConfig and discovers nothing.
        let other = deployment.for_workspace("other-workspace-no-match");
        let empty = selected_repositories(&mut conn, &workspace, &other)
            .await
            .unwrap();
        assert!(empty.is_empty());
    }
}
