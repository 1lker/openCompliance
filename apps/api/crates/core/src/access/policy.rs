use std::{fmt::Write, io};

use axum::http::{HeaderMap, HeaderValue, header};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use url::{Host, Url};

use super::unauthorized;
use crate::{AppError, ErrorCode, errors, oidc_store};

pub const DEMO_WORKSPACE: &str = "demo";
/// The workspace the approval example seeds.
pub const WORKSPACE: &str = "approval-example";
/// How long the browser keeps the session cookie: the longest session a workspace may choose
/// (`workspace_session_settings.max_minutes`). The server ends the session itself, by the
/// workspace's limits (`session_expiry` in the database), usually long before the cookie goes.
pub const SESSION_MAX_AGE_SECONDS: u32 = 30 * 24 * 60 * 60;

#[derive(Clone)]
pub struct AccessPolicy {
    origin: HeaderValue,
    secure: bool,
    pub platform: Option<crate::platform::Platform>,
    pub signup_approval: bool,
    pub signup_open: bool,
    pub signup_mail_per_hour: u32,
    pub multi_workspace: bool,
    pub workspace_requests_per_minute: i32,
    pub public_demo: bool,
    pub approval_example: bool,
    /// The approval example served to the public (`PUBLIC_EXAMPLE`): every route that changes
    /// state refuses with `example_read_only`, except the role switch and sign-out. Set only
    /// once the example's content is seeded, which goes through the same routes.
    pub read_only: bool,
    pub oidc: Option<OidcSessionPolicy>,
    /// The public Trust Center site: fixed by `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`, or the
    /// address a workspace chose in its settings; on a shared installation one for each workspace
    /// that chose one. Read it with [`AccessPolicy::trust_center_of`] for a workspace and
    /// [`AccessPolicy::trust_center_at`] for a request.
    pub(crate) trust_center: crate::trust_center_site::SiteCell,
}

#[derive(Clone)]
pub struct OidcSessionPolicy {
    pub issuer: String,
    pub acr: String,
    pub generation: i64,
}

impl AccessPolicy {
    pub fn signup_enabled(&self) -> bool {
        self.multi_workspace && (self.signup_open || self.signup_approval)
    }

    pub fn new(origin: &str, seed_demo: bool, public_demo: bool) -> io::Result<Self> {
        Self::with_demo(origin, seed_demo, public_demo, false)
    }

    /// Like [`AccessPolicy::new`]. `hosted_demo` (`PUBLIC_DEMO_HOSTED`) lets the public demo,
    /// which only ever holds the seeded sample data, answer on an HTTPS origin as well as on a
    /// loopback one.
    pub fn with_demo(
        origin: &str,
        seed_demo: bool,
        public_demo: bool,
        hosted_demo: bool,
    ) -> io::Result<Self> {
        let valid_origin = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "APP_ORIGIN must be an HTTPS origin or a loopback HTTP origin",
            )
        };
        let url = Url::parse(origin).map_err(|_| valid_origin())?;
        let loopback = match url.host() {
            Some(Host::Domain("localhost")) => true,
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        let secure = url.scheme() == "https";
        if !(secure || (url.scheme() == "http" && loopback))
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(valid_origin());
        }
        if hosted_demo && !public_demo {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PUBLIC_DEMO_HOSTED requires PUBLIC_DEMO",
            ));
        }
        if public_demo && !(seed_demo && (loopback || (hosted_demo && secure))) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PUBLIC_DEMO requires DEMO_DATA and a loopback APP_ORIGIN, \
                 or an HTTPS APP_ORIGIN with PUBLIC_DEMO_HOSTED",
            ));
        }

        Ok(Self {
            origin: HeaderValue::from_str(&url.origin().ascii_serialization())
                .map_err(|_| valid_origin())?,
            secure,
            platform: None,
            signup_approval: false,
            signup_open: false,
            signup_mail_per_hour: crate::signin_throttle::DEFAULT_SIGNUP_MAIL_PER_HOUR,
            multi_workspace: false,
            workspace_requests_per_minute: 1200,
            public_demo,
            approval_example: false,
            read_only: false,
            oidc: None,
            trust_center: crate::trust_center_site::SiteCell::default(),
        })
    }

    pub fn origin(&self) -> &str {
        self.origin.to_str().expect("Configured origin uses ASCII")
    }

    /// The public Trust Center site that serves `workspace` now; none when it has no address.
    pub fn trust_center_of(
        &self,
        workspace: &str,
    ) -> Option<crate::trust_center_site::TrustCenterSite> {
        self.trust_center.of_workspace(workspace)
    }

    /// The public Trust Center site a request for `host` reaches on the site's listener.
    pub(crate) fn trust_center_at(
        &self,
        host: Option<&str>,
    ) -> Option<crate::trust_center_site::TrustCenterSite> {
        self.trust_center.at_host(host)
    }

    /// Every workspace whose Trust Center has a site of its own now.
    pub fn trust_center_workspaces(&self) -> Vec<String> {
        self.trust_center.workspaces()
    }

    /// Where the site's address comes from on this server.
    pub fn trust_center_source(&self) -> crate::trust_center_site::Source {
        self.trust_center.source()
    }

    /// Fixes the site for as long as the server runs (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`).
    pub fn fix_trust_center(&mut self, site: crate::trust_center_site::TrustCenterSite) {
        self.trust_center = crate::trust_center_site::SiteCell::fixed(site);
    }

    /// Lets the settings choose the site's address while the server runs: one workspace's, or
    /// on a shared installation every workspace's own.
    pub fn trust_center_from_settings(&mut self) {
        use crate::trust_center_site::{SiteCell, Source};
        self.trust_center = SiteCell::following(if self.multi_workspace {
            Source::EachWorkspace
        } else {
            Source::Settings
        });
    }

    /// The addresses the settings choose now, on every copy of this policy. Changes nothing on a
    /// server whose address is fixed or that takes none from settings.
    pub fn choose_trust_centers(&self, sites: Vec<crate::trust_center_site::TrustCenterSite>) {
        self.trust_center.choose(sites);
    }

    pub fn secure(&self) -> bool {
        self.secure
    }

    pub fn require_private_mode(&self) -> Result<(), AppError> {
        if self.public_demo {
            Err(errors::not_found())
        } else {
            Ok(())
        }
    }

    /// A workspace administrator can manage installation-wide state only on a
    /// single-company server. A shared installation must not expose these controls.
    pub fn require_single_workspace(&self) -> Result<(), AppError> {
        if self.multi_workspace {
            return Err(errors::not_found());
        }
        Ok(())
    }

    pub fn require_origin(&self, headers: &HeaderMap) -> Result<(), AppError> {
        let mut values = headers.get_all(header::ORIGIN).iter();
        if values.next() == Some(&self.origin) && values.next().is_none() {
            Ok(())
        } else {
            Err(errors::forbidden(ErrorCode::OriginNotAllowed))
        }
    }

    fn cookie_name(&self) -> &'static str {
        if self.secure {
            "__Host-oc_session"
        } else {
            "oc_loopback_session"
        }
    }

    pub fn cookie(&self, value: &str, max_age: u32) -> [(header::HeaderName, HeaderValue); 1] {
        let secure = if self.secure { "; Secure" } else { "" };
        let cookie = format!(
            "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}",
            self.cookie_name(),
        );
        let mut value =
            HeaderValue::from_str(&cookie).expect("Internal session cookie is valid ASCII");
        value.set_sensitive(true);
        [(header::SET_COOKIE, value)]
    }

    fn sign_in_step_cookie_name(&self) -> &'static str {
        if self.secure {
            "__Host-oc_sign_in_step"
        } else {
            "oc_loopback_sign_in_step"
        }
    }

    /// The cookie of a sign-in that has given a password and still owes its second step. It is
    /// never a session: it only names the pending step, for a few minutes.
    pub fn sign_in_step_cookie(&self, value: &str, max_age: u32) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        let mut cookie = HeaderValue::from_str(&format!(
            "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}",
            self.sign_in_step_cookie_name(),
        ))
        .expect("Internal sign-in step cookie is valid ASCII");
        cookie.set_sensitive(true);
        cookie
    }

    pub fn sign_in_step_digest(&self, headers: &HeaderMap) -> Option<[u8; 32]> {
        digest_token(unique_cookie(headers, self.sign_in_step_cookie_name())?)
    }

    pub fn normal_digest(&self, headers: &HeaderMap) -> Option<[u8; 32]> {
        digest_token(unique_cookie(headers, self.cookie_name())?)
    }

    pub fn embed_digest(&self, headers: &HeaderMap) -> Option<[u8; 32]> {
        digest_token(unique_cookie(headers, "__Host-oc_embed")?)
    }

    /// Browser context selects a cookie, never the validity of the other session.
    /// Same-site parents can share a cookie partition with a direct tab.
    pub fn uses_embed_cookie(&self, headers: &HeaderMap) -> bool {
        let dest = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok());
        match dest {
            Some("iframe") => true,
            Some("document") => false,
            _ => {
                headers.get("x-oc-embedded").is_some_and(|v| v == "1")
                    || (dest.is_none()
                        && self.normal_digest(headers).is_none()
                        && self.embed_digest(headers).is_some())
            }
        }
    }

    pub fn session_digest(&self, headers: &HeaderMap) -> Option<[u8; 32]> {
        if self.uses_embed_cookie(headers) {
            self.embed_digest(headers)
        } else {
            self.normal_digest(headers)
        }
    }

    /// Return the normal session first, then remove any stale partitioned credential.
    pub fn session_cookies(&self, value: &str, age: u32) -> HeaderMap {
        let [(name, cookie)] = self.cookie(value, age);
        let mut headers = HeaderMap::new();
        headers.append(name, cookie);
        headers.append(header::SET_COOKIE, self.partitioned_cookie("embed", "", 0));
        headers
    }

    pub fn partitioned_cookie(&self, name: &str, value: &str, age: u32) -> HeaderValue {
        let mut cookie = HeaderValue::from_str(&format!("__Host-oc_{name}={value}; Path=/; Secure; HttpOnly; SameSite=None; Partitioned; Max-Age={age}")).expect("internal cookie");
        cookie.set_sensitive(true);
        cookie
    }
}

pub fn unique_cookie<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter_map(|(name, value)| (name == cookie_name).then_some(value));
    let token = matches.next()?;
    matches.next().is_none().then_some(token)
}

pub fn random_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(token, "{byte:02x}").expect("Formatting into a string cannot fail");
    }
    Ok(token)
}

pub fn digest_token(token: &str) -> Option<[u8; 32]> {
    (token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| Sha256::digest(token.as_bytes()).into())
}

/// Hold the sign-in policy row in share mode until the transaction ends, so a change of
/// sign-in mode cannot commit between the session check and this transaction's writes.
/// Refuses a session issued under a mode that is no longer current.
pub async fn require_current_sign_in(
    connection: &mut PgConnection,
    policy: &AccessPolicy,
) -> Result<(), AppError> {
    if sign_in_is_current(connection, policy)
        .await
        .map_err(errors::database_unavailable)?
    {
        Ok(())
    } else {
        Err(unauthorized())
    }
}

/// The check behind `require_current_sign_in`, for a caller that answers with its own errors.
pub async fn sign_in_is_current(
    connection: &mut PgConnection,
    policy: &AccessPolicy,
) -> Result<bool, sqlx::Error> {
    match &policy.oidc {
        Some(config) => oidc_store::require_current_policy(connection, config.generation).await,
        None => oidc_store::require_preview_policy(connection).await,
    }
}

pub async fn event(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    kind: &str,
    check_id: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, check_id) VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace)
    .bind(member)
    .bind(kind)
    .bind(check_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Membership changes lock the workspace row first, then membership rows. Every path that
/// adds, demotes or removes a member takes this lock, so the last-operator rule is checked
/// against a count no concurrent transaction can change. A membership change that also moves
/// records (a member handover) locks them between the two: the workspace row, the records, then
/// the membership row, the order of the records' own writers.
pub async fn lock_workspace(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}
