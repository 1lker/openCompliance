//! The public Trust Center site: one workspace's Trust Center served on its own origin
//! (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`, for example `https://trust.example.com`) and its own
//! listener (`OPEN_COMPLIANCE_TRUST_CENTER_BIND`), apart from the workspace app. The site answers
//! only the published Trust Center page, its document downloads, the web app's assets,
//! `robots.txt` and `sitemap.xml`; sign-in, sessions and every other API route do not exist there.
//!
//! The pages themselves (the Trust Center rendered into the web app's `index.html` for crawlers,
//! `robots.txt`, `sitemap.xml`) come from the feature crate that owns the Trust Center, through a
//! [`PageRenderer`] the router package hands to `route_guard`.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, PoisonError, RwLock},
};

use axum::response::Response;
use url::{Host, Url};

use crate::{AppState, access::DEMO_WORKSPACE, config, valid_id};

const ORIGIN_SETTING: &str = "OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN";
const WORKSPACE_SETTING: &str = "OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE";
const BIND_SETTING: &str = "OPEN_COMPLIANCE_TRUST_CENTER_BIND";
/// The workspace a fresh installation uses, served when the operator names none.
const DEFAULT_WORKSPACE: &str = "default";

/// Which surface a page request arrived on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    /// The workspace app's listener and origin (`APP_ORIGIN`).
    App,
    /// The public Trust Center site's listener and origin.
    TrustCenter,
}

/// A GET for a path outside `/api` that is not a file of the web app.
pub struct PageRequest {
    pub surface: Surface,
    pub path: String,
    pub web_dist: PathBuf,
    pub email_enabled: bool,
}

/// Every page the renderer may answer, by surface, with why it needs no session. `route_guard`
/// hands the renderer no other path, so a new page is one more reviewed line here, as a new
/// public API route is one more line in the route tests' public route list. `{workspace}` and
/// `{token}` are one path segment each.
pub(crate) const PUBLIC_PAGES: &[(Surface, &str, &str)] = &[
    (
        Surface::App,
        "/robots.txt",
        "Crawlers read it before anything else.",
    ),
    (
        Surface::App,
        "/sitemap.xml",
        "Crawlers find the published Trust Centers through it.",
    ),
    (
        Surface::App,
        "/trust/{workspace}",
        "The public Trust Center page, which the public API already serves without a session.",
    ),
    (
        Surface::App,
        "/trust/{workspace}/access/{token}",
        "An approved access link: the web app reads the grant through the public API, which checks the token; the page itself carries nothing and is kept out of search.",
    ),
    (
        Surface::TrustCenter,
        "/",
        "The site's one page: its workspace's public Trust Center.",
    ),
    (
        Surface::TrustCenter,
        "/index.html",
        "The same page under the web app's file name.",
    ),
    (
        Surface::TrustCenter,
        "/access/{token}",
        "An approved access link on the site, for visitors who cannot reach the workspace app.",
    ),
    (
        Surface::TrustCenter,
        "/robots.txt",
        "Crawlers read it before anything else.",
    ),
    (
        Surface::TrustCenter,
        "/sitemap.xml",
        "Crawlers find the site's page through it.",
    ),
];

/// Whether `path` is one of [`PUBLIC_PAGES`] on `surface`.
pub(crate) fn is_public_page(surface: Surface, path: &str) -> bool {
    PUBLIC_PAGES.iter().any(|(page_surface, pattern, _)| {
        *page_surface == surface && {
            let mut wanted = pattern.split('/');
            let mut given = path.split('/');
            loop {
                match (wanted.next(), given.next()) {
                    (None, None) => break true,
                    (Some(want), Some(got)) if want.starts_with('{') && want.ends_with('}') => {
                        if got.is_empty() {
                            break false;
                        }
                    }
                    (Some(want), Some(got)) if want == got => {}
                    _ => break false,
                }
            }
        }
    })
}

/// The public page on the app that `path` names with a trailing slash: `/trust/acme/` is
/// `/trust/acme`. The app sends it there, so crawlers keep one address per Trust Center. Only a
/// workspace ID gets the redirect: `/trust/ACME/` and `/trust/%2e%2e/` name no Trust Center, so
/// the app answers them as it answers any other path.
pub(crate) fn app_page_without_slash(path: &str) -> Option<&str> {
    let page = path.strip_suffix('/')?;
    let workspace = page.strip_prefix("/trust/")?;
    (valid_id(workspace) && is_public_page(Surface::App, page)).then_some(page)
}

/// Renders the pages a surface owns. `None` means the renderer does not own the path: the app
/// then serves the web app's `index.html`, the site answers 404.
pub type PageRenderer = Arc<
    dyn Fn(AppState, PageRequest) -> Pin<Box<dyn Future<Output = Option<Response>> + Send>>
        + Send
        + Sync,
>;

/// The configured public Trust Center site.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustCenterSite {
    origin: String,
    workspace: String,
}

impl TrustCenterSite {
    /// Validates the site's origin (HTTPS, or HTTP on a loopback host, with no path, query,
    /// fragment or credentials, and not the app's own origin) and its workspace.
    pub fn new(origin: &str, workspace: &str, app_origin: &str) -> io::Result<Self> {
        let invalid = |problem: &str| config::invalid_setting(ORIGIN_SETTING, problem);
        let url = Url::parse(origin)
            .map_err(|_| invalid("must be an origin such as https://trust.example.com"))?;
        let loopback = match url.host() {
            Some(Host::Domain("localhost")) => true,
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid(
                "must be an HTTPS origin, or an HTTP origin on a loopback host, with no path",
            ));
        }
        let origin = url.origin().ascii_serialization();
        if origin == app_origin {
            return Err(invalid("must differ from APP_ORIGIN"));
        }
        if !valid_id(workspace) || workspace == DEMO_WORKSPACE {
            return Err(config::invalid_setting(
                WORKSPACE_SETTING,
                "must be a workspace ID (lowercase letters, digits, - and _), not the public demo's",
            ));
        }
        Ok(Self {
            origin,
            workspace: workspace.to_owned(),
        })
    }

    /// The site's origin without a trailing slash, for example `https://trust.example.com`.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The workspace whose Trust Center the site serves.
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The site's page URL, for example `https://trust.example.com/`.
    pub fn page_url(&self) -> String {
        format!("{}/", self.origin)
    }
}

/// Where the site's address comes from.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Source {
    /// This server publishes no site.
    #[default]
    None,
    /// `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`, for as long as the server runs.
    Fixed,
    /// The verified address in a workspace's Trust Center settings.
    Settings,
}

/// The site as it is now. Every copy of the server's access policy shares one cell, so an address
/// chosen in the settings is served from the next request on.
#[derive(Clone, Debug, Default)]
pub(crate) struct SiteCell {
    source: Source,
    site: Arc<RwLock<Option<TrustCenterSite>>>,
}

impl SiteCell {
    pub(crate) fn fixed(site: TrustCenterSite) -> Self {
        Self {
            source: Source::Fixed,
            site: Arc::new(RwLock::new(Some(site))),
        }
    }

    pub(crate) fn from_settings() -> Self {
        Self {
            source: Source::Settings,
            site: Arc::default(),
        }
    }

    pub(crate) fn source(&self) -> Source {
        self.source
    }

    pub(crate) fn current(&self) -> Option<TrustCenterSite> {
        self.site
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn choose(&self, site: Option<TrustCenterSite>) {
        if self.source == Source::Settings {
            *self.site.write().unwrap_or_else(PoisonError::into_inner) = site;
        }
    }
}

/// The site settings read at startup: no origin means no site fixed here.
pub struct Settings {
    pub site: Option<TrustCenterSite>,
    pub bind: Option<SocketAddr>,
}

/// Reads the site settings. A listener without an origin serves the address a workspace chooses
/// in its Trust Center settings, and nothing until one is verified. A workspace without an
/// origin is refused: it names the workspace of a site that does not exist.
pub fn configure(lookup: config::Lookup<'_>, app_origin: &str) -> io::Result<Settings> {
    let origin = lookup(ORIGIN_SETTING);
    let workspace = lookup(WORKSPACE_SETTING);
    let bind = lookup(BIND_SETTING)
        .map(|raw| {
            raw.parse::<SocketAddr>()
                .map_err(|_| config::invalid_setting(BIND_SETTING, "must be an ip:port address"))
        })
        .transpose()?;
    let Some(origin) = origin else {
        if workspace.is_some() {
            return Err(config::invalid_setting(
                ORIGIN_SETTING,
                "is required when OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE is set",
            ));
        }
        return Ok(Settings { site: None, bind });
    };
    let site = TrustCenterSite::new(
        &origin,
        workspace.as_deref().unwrap_or(DEFAULT_WORKSPACE),
        app_origin,
    )?;
    Ok(Settings {
        site: Some(site),
        bind,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const APP: &str = "https://compliance.example.com";

    fn read(values: &[(&str, &str)]) -> io::Result<Settings> {
        let values: HashMap<String, String> = values
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        configure(&|key| values.get(key).cloned(), APP)
    }

    #[test]
    fn no_origin_means_no_site() {
        let settings = read(&[]).unwrap();
        assert!(settings.site.is_none());
        assert!(settings.bind.is_none());
    }

    #[test]
    fn an_origin_alone_serves_the_default_workspace_on_the_app_listener_only() {
        let settings = read(&[(ORIGIN_SETTING, "https://Trust.Example.com:443/")]).unwrap();
        let site = settings.site.unwrap();
        assert_eq!(site.origin(), "https://trust.example.com");
        assert_eq!(site.page_url(), "https://trust.example.com/");
        assert_eq!(site.workspace(), DEFAULT_WORKSPACE);
        assert!(settings.bind.is_none());
    }

    #[test]
    fn the_site_names_its_workspace_and_listener() {
        let settings = read(&[
            (ORIGIN_SETTING, "https://trust.example.com:8443"),
            (WORKSPACE_SETTING, "acme"),
            (BIND_SETTING, "0.0.0.0:3001"),
        ])
        .unwrap();
        let site = settings.site.unwrap();
        assert_eq!(site.origin(), "https://trust.example.com:8443");
        assert_eq!(site.workspace(), "acme");
        assert_eq!(settings.bind.unwrap().port(), 3001);
    }

    #[test]
    fn refuses_origins_that_would_serve_wrong_links() {
        for origin in [
            "trust.example.com",
            "http://trust.example.com",
            "https://trust.example.com/trust",
            "https://trust.example.com/?a=b",
            "https://user@trust.example.com",
            "ftp://trust.example.com",
            APP,
        ] {
            assert!(
                read(&[(ORIGIN_SETTING, origin)]).is_err(),
                "{origin} should be refused"
            );
        }
        assert!(read(&[(ORIGIN_SETTING, "http://127.0.0.1:3001")]).is_ok());
    }

    #[test]
    fn refuses_a_listener_or_workspace_without_an_origin_and_bad_values() {
        let listener_only = read(&[(BIND_SETTING, "0.0.0.0:3001")]).unwrap();
        assert!(listener_only.site.is_none() && listener_only.bind.is_some());
        assert!(read(&[(WORKSPACE_SETTING, "acme")]).is_err());
        assert!(
            read(&[
                (ORIGIN_SETTING, "https://trust.example.com"),
                (BIND_SETTING, "3001")
            ])
            .is_err()
        );
        assert!(
            read(&[
                (ORIGIN_SETTING, "https://trust.example.com"),
                (WORKSPACE_SETTING, "Acme Corp")
            ])
            .is_err()
        );
        assert!(
            read(&[
                (ORIGIN_SETTING, "https://trust.example.com"),
                (WORKSPACE_SETTING, DEMO_WORKSPACE)
            ])
            .is_err()
        );
    }

    #[test]
    fn only_a_workspaces_trust_center_page_has_a_slash_free_address() {
        assert_eq!(app_page_without_slash("/trust/acme/"), Some("/trust/acme"));
        for path in [
            "/trust/acme",
            "/trust/",
            "/trust//",
            "/trust/a/b/",
            "/trust/ACME/",
            "/trust/%2e%2e/",
            "/trust/acme.pdf/",
            "/robots.txt/",
            "/",
            "/controls/",
        ] {
            assert_eq!(app_page_without_slash(path), None, "{path}");
        }
    }

    #[test]
    fn the_renderer_gets_only_the_reviewed_pages() {
        for path in [
            "/robots.txt",
            "/sitemap.xml",
            "/trust/acme",
            "/trust/acme/access/t0k",
        ] {
            assert!(is_public_page(Surface::App, path), "{path}");
        }
        for path in [
            "/",
            "/index.html",
            "/robots.txt",
            "/sitemap.xml",
            "/access/t0k",
        ] {
            assert!(is_public_page(Surface::TrustCenter, path), "{path}");
        }
        for path in [
            "/",
            "/controls",
            "/trust",
            "/trust/",
            "/trust/acme/",
            "/trust/acme/x",
            "/trust/acme/access",
            "/trust/acme/access/",
            "/trust/acme/access/t0k/x",
            "/trust//access/t0k",
        ] {
            assert!(!is_public_page(Surface::App, path), "{path}");
        }
        for path in [
            "/trust/acme",
            "/controls",
            "/index.htm",
            "//",
            "/robots.txt/",
            "/access",
            "/access/",
            "/access/t0k/x",
            "/trust/acme/access/t0k",
        ] {
            assert!(!is_public_page(Surface::TrustCenter, path), "{path}");
        }
    }
}
