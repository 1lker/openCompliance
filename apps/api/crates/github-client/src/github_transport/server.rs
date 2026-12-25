//! Which GitHub a connection reads: github.com, GitHub Enterprise Cloud with data residency, or a
//! company's own GitHub Enterprise Server. The three serve the same API under other addresses.

use open_compliance_core::net_guard::has_forbidden_server_ip;
use reqwest::Certificate;
use url::Url;

/// The web address of github.com, used when no other GitHub is named.
const GITHUB_COM: &str = "https://github.com";
const GITHUB_COM_API: &str = "https://api.github.com/";
/// The domain every GitHub Enterprise Cloud with data residency lives under, as `SUBDOMAIN.ghe.com`,
/// with its API at `api.SUBDOMAIN.ghe.com`:
/// https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/about-github-enterprise-cloud-with-data-residency
const DATA_RESIDENCY_DOMAIN: &str = "ghe.com";
/// The longest host name DNS can resolve.
const MAX_HOST_LENGTH: usize = 253;
/// GitHub's GraphQL endpoint, the same for every query, relative to the API root:
/// https://docs.github.com/en/graphql/guides/forming-calls-with-graphql#the-graphql-endpoint
const GRAPHQL_PATH: &str = "graphql";
/// Where GitHub Enterprise Server serves its REST API and its GraphQL endpoint:
/// https://docs.github.com/en/enterprise-server@latest/graphql/guides/using-graphql-clients
const SERVER_REST_PATH: &str = "api/v3/";
const SERVER_GRAPHQL_PATH: &str = "api/graphql";

/// One GitHub and the addresses it serves its API under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubServer {
    /// The address people open, without a trailing slash: `https://github.example.com`.
    web: String,
    pub(super) api: Url,
    pub(super) graphql: Url,
}

impl GitHubServer {
    pub fn github_com() -> Self {
        Self::at(
            GITHUB_COM,
            Url::parse(GITHUB_COM_API).expect("GitHub API URL is valid"),
        )
    }

    /// github.com with its API served at `api`.
    pub(super) fn github_com_at(api: Url) -> Self {
        Self::at(GITHUB_COM, api)
    }

    fn at(web: &str, api: Url) -> Self {
        let mut graphql = api.clone();
        graphql
            .path_segments_mut()
            .expect("GitHub API is a base URL")
            .pop_if_empty()
            .push(GRAPHQL_PATH);
        Self {
            web: web.to_owned(),
            api,
            graphql,
        }
    }

    /// Reads the address people open their GitHub at: https, a host and at most a port. `None` for
    /// anything else, for a host name longer than DNS allows, for github.com's and ghe.com's other hosts, and for an IP address no GitHub is
    /// read at.
    pub fn parse(raw: &str) -> Option<Self> {
        let url = Url::parse(raw.trim()).ok()?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || url.port() == Some(0)
            || has_forbidden_server_ip(&url)
        {
            return None;
        }
        let host = url.host_str()?;
        // A name with a trailing dot is the same host under another spelling.
        if host.ends_with('.') || host.len() > MAX_HOST_LENGTH {
            return None;
        }
        let web = url.origin().ascii_serialization();
        if host == "github.com" && url.port().is_none() {
            return Some(Self::github_com());
        }
        if host == "github.com" || host.ends_with(".github.com") || host == DATA_RESIDENCY_DOMAIN {
            return None;
        }
        if let Some(subdomain) = host
            .strip_suffix(DATA_RESIDENCY_DOMAIN)
            .and_then(|name| name.strip_suffix('.'))
        {
            if subdomain.contains('.') || url.port().is_some() {
                return None;
            }
            let api = Url::parse(&format!("https://api.{host}/")).ok()?;
            return Some(Self::at(&web, api));
        }
        Some(Self {
            api: url.join(SERVER_REST_PATH).ok()?,
            graphql: url.join(SERVER_GRAPHQL_PATH).ok()?,
            web,
        })
    }

    pub fn is_github_com(&self) -> bool {
        self.web == GITHUB_COM
    }

    /// The address people open, without a trailing slash.
    pub fn web(&self) -> &str {
        &self.web
    }

    /// Its host, with the port when it has one of its own: what tells one GitHub from another.
    pub fn host(&self) -> &str {
        self.web.trim_start_matches("https://")
    }

    /// The canonical address of a GitHub App's page, when `raw` is one on this GitHub:
    /// `/apps/<slug>`, or `/github-apps/<slug>` on GitHub Enterprise Server.
    /// https://docs.github.com/en/enterprise-server@latest/apps/sharing-github-apps/sharing-your-github-app
    pub fn app_page(&self, raw: &str) -> Option<String> {
        if raw.contains("..") {
            return None;
        }
        let parsed = Url::parse(raw).ok()?;
        if parsed.origin().ascii_serialization() != self.web
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return None;
        }
        let path = parsed.path().strip_suffix('/').unwrap_or(parsed.path());
        let slug = path.strip_prefix("/apps/").or_else(|| {
            path.strip_prefix("/github-apps/")
                .filter(|_| !self.is_github_com())
        })?;
        if slug.is_empty()
            || slug.contains('/')
            || !slug
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        Some(format!("{}{path}", self.web))
    }
}

/// The certificates in a PEM file; `None` when it holds none or cannot be read as one.
pub fn certificate_authorities(pem: &[u8]) -> Option<Vec<Certificate>> {
    Certificate::from_pem_bundle(pem)
        .ok()
        .filter(|certificates| !certificates.is_empty())
}
