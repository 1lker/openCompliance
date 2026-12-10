//! Cross-SCM in-scope repository discovery and canonical repository key normalization.
//!
//! Reads selected, active code repositories across connected GitHub, Azure DevOps, Bitbucket
//! Cloud, and GitLab connectors without creating any crate cycle between sibling connector crates.
//! Every query checks both the SCM connector's own `disconnected_at IS NULL` state (where present)
//! and `connector_inventory.disconnected_at IS NULL`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};

use crate::connector_contract::Provider;

/// One active in-scope code repository discovered from a connected SCM connector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopedRepository {
    pub provider: Provider,
    pub canonical_slug: String,
    pub display_name: String,
    pub web_url: Option<String>,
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

fn normalize_azure_devops_segments(host: Option<&str>, segments: Vec<String>) -> Vec<String> {
    let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    match (host, refs.as_slice()) {
        (Some("dev.azure.com"), [org, project, "_git", repo])
        | (None, [org, project, "_git", repo]) => {
            vec![(*org).to_owned(), (*project).to_owned(), (*repo).to_owned()]
        }
        (Some("dev.azure.com"), [org, "_git", repo]) | (None, [org, "_git", repo]) => {
            vec![(*org).to_owned(), (*repo).to_owned()]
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
                        return vec![org.to_owned(), (*repo).to_owned()];
                    }
                    [project, "_git", repo] => {
                        return vec![org.to_owned(), (*project).to_owned(), (*repo).to_owned()];
                    }
                    ["_git", repo] => {
                        return vec![org.to_owned(), (*repo).to_owned()];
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

/// Normalizes a repository URL or slug into a deterministic lowercase canonical key for matching
/// repositories across GitHub, GitLab (SaaS and self-managed), Bitbucket Cloud, Azure DevOps, and
/// Snyk targets.
///
/// Strips URL schemes (`https://`, `http://`, `ssh://`, `git://`, SCP `git@host:path`), optional
/// userinfo and port, query/fragment components, trailing `/` and `.git`, and normalizes Azure
/// DevOps `/_git/`, `ssh.dev.azure.com/v3/`, and `*.visualstudio.com` paths to
/// `{org}/{project}/{repo}`. Returns `None` for blank, single-segment, path-traversal, or
/// malformed strings.
pub fn normalize_repo_key(url_or_name: &str) -> Option<String> {
    let trimmed = url_or_name.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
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

    let cleaned = strip_git_suffix(raw_path.trim_matches('/')).trim_matches('/');
    if cleaned.is_empty() {
        return None;
    }

    let mut segments = Vec::new();
    for segment in cleaned.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
        segments.push(segment.to_ascii_lowercase());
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

/// Discovers active in-scope repositories selected in connected SCM connectors (`github`,
/// `azure_devops`, `bitbucket`, `gitlab`) for `workspace_id`, deduplicated by canonical repository
/// key and sorted deterministically.
pub async fn selected_repositories(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<ScopedRepository>, sqlx::Error> {
    let mut by_slug: BTreeMap<String, ScopedRepository> = BTreeMap::new();

    // 1. GitHub: selected, non-archived, accessible repositories when GitHub is not disconnected.
    let github_rows = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT r.full_name
         FROM github_repositories r
         WHERE r.workspace_id = $1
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
    .fetch_all(&mut *connection)
    .await?;

    for full_name in github_rows {
        if let Some(canonical_slug) = normalize_repo_key(&full_name) {
            by_slug
                .entry(canonical_slug.clone())
                .or_insert_with(|| ScopedRepository {
                    provider: Provider::Github,
                    canonical_slug,
                    web_url: Some(format!("https://github.com/{full_name}")),
                    display_name: full_name,
                });
        }
    }

    // 2. Azure DevOps: selected, accessible, non-disabled repositories on an active connection.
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
            by_slug
                .entry(canonical_slug.clone())
                .or_insert_with(|| ScopedRepository {
                    provider: Provider::AzureDevops,
                    canonical_slug,
                    display_name,
                    web_url,
                });
        }
    }

    // 3. Bitbucket Cloud: selected, accessible repositories on an active connection.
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
            by_slug
                .entry(canonical_slug.clone())
                .or_insert_with(|| ScopedRepository {
                    provider: Provider::Bitbucket,
                    canonical_slug,
                    web_url: Some(format!("https://bitbucket.org/{full_name}")),
                    display_name: full_name,
                });
        }
    }

    // 4. GitLab: selected, accessible projects on an active connection (SaaS or self-managed).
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
            let web_url = Some(format!(
                "{}/{}",
                row.base_url.trim_end_matches('/'),
                row.path_with_namespace.trim_start_matches('/')
            ));
            by_slug
                .entry(canonical_slug.clone())
                .or_insert_with(|| ScopedRepository {
                    provider: Provider::Gitlab,
                    canonical_slug,
                    display_name: row.path_with_namespace,
                    web_url,
                });
        }
    }

    Ok(by_slug.into_values().collect())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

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
            "northwind/payments api",
            "northwind/payments\napi",
            "northwind/payments\0api",
            "northwind\\payments-api",
            "foo:bar/baz",
            "https://github.com/.git",
        ] {
            assert_eq!(normalize_repo_key(bad), None, "expected None for {bad:?}");
        }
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

        let workspace = format!(
            "repo-scope-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        )
        .chars()
        .take(60)
        .collect::<String>();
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

        let mut conn = pool.acquire().await.unwrap();
        let repos = selected_repositories(&mut conn, &workspace).await.unwrap();
        let slugs: Vec<&str> = repos.iter().map(|r| r.canonical_slug.as_str()).collect();
        assert_eq!(
            slugs,
            vec![
                "northwind-bb/billing",
                "northwind/payments-api",
                "northwindorg/core/ledger",
                "platform/web-portal",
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

        let after_disconnect = selected_repositories(&mut conn, &workspace).await.unwrap();
        let after_slugs: Vec<&str> = after_disconnect
            .iter()
            .map(|r| r.canonical_slug.as_str())
            .collect();
        assert_eq!(
            after_slugs,
            vec!["northwindorg/core/ledger", "platform/web-portal"]
        );
    }
}
