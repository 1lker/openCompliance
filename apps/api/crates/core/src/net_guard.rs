//! Shared outbound SSRF guard for HTTP downloads, notification destinations, and UI-configured
//! SMTP relays.
//!
//! Enforces scheme, hostname, public-IP (fail-closed IPv6 `2000::/3` allowlist plus explicit
//! public-IPv4-only exceptions for `::ffff:0:0/96` and RFC 6052 NAT64 `64:ff9b::/96`), bounded
//! DNS resolution ([`CONNECT_TIMEOUT`]), fail-closed DNS pinning (`reqwest::dns::Resolve`), proxy
//! disabling (`.no_proxy()`), and redirect disabling (`reqwest::redirect::Policy::none()`) using
//! the workspace's existing outbound timeouts ([`CONNECT_TIMEOUT`] and [`REQUEST_TIMEOUT`]).

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use tokio::net::TcpStream;
use url::{Host, Url};

use crate::http_defaults::{CONNECT_TIMEOUT, REQUEST_TIMEOUT};

/// TCP mail submission ports accepted for workspace UI-configured SMTP relays.
pub const UI_SMTP_ALLOWED_PORTS: [u16; 3] = [465, 587, 2525];

/// Outbound HTTP notification destination kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationKind {
    Slack,
    Teams,
    Webhook,
}

impl DestinationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::Webhook => "webhook",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "slack" => Some(Self::Slack),
            "teams" => Some(Self::Teams),
            "webhook" => Some(Self::Webhook),
            _ => None,
        }
    }
}

/// Transport security mode for an SMTP relay checked by this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// Implicit TLS from the first byte.
    Tls,
    /// Plain connection upgraded with required STARTTLS.
    Starttls,
    /// Unencrypted SMTP; refused for UI-configured workspace relays.
    Plaintext,
}

impl SmtpSecurity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Starttls => "starttls",
            Self::Plaintext => "none",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tls" => Some(Self::Tls),
            "starttls" => Some(Self::Starttls),
            "none" | "plaintext" => Some(Self::Plaintext),
            _ => None,
        }
    }

    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::Tls | Self::Starttls)
    }
}

/// Policy controlling general outbound HTTP URL validation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HttpGuardPolicy {
    /// Allows `http://` and loopback targets (`127.0.0.0/8`, `::1`, `localhost`) strictly for
    /// local mock testing. Must stay `false` for production destinations.
    pub allow_loopback: bool,
}

/// Typed rejection returned by the outbound SSRF guard.
///
/// Never carries raw URLs, secret paths, query strings, credentials, or internal IP addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetGuardError {
    InvalidUrl,
    EmbeddedCredentials,
    DisallowedScheme,
    DisallowedFragment,
    MissingPort,
    MissingHost,
    InvalidHost,
    DisallowedHost,
    DisallowedDestinationHost(DestinationKind),
    RetiredTeamsWebhook,
    NonPublicIp,
    DnsLookupFailed,
    NoResolvedAddresses,
    ResolvedToNonPublicIp,
    PlaintextSmtpDisallowed,
    DisallowedSmtpPort(u16),
    ClientBuildFailed,
}

impl fmt::Display for NetGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => f.write_str("destination URL is invalid"),
            Self::EmbeddedCredentials => {
                f.write_str("destination URL must not contain embedded credentials")
            }
            Self::DisallowedScheme => f.write_str("destination URL must use https"),
            Self::DisallowedFragment => f.write_str("destination URL must not contain a fragment"),
            Self::MissingPort => f.write_str("destination URL is missing a valid port"),
            Self::MissingHost => f.write_str("destination URL is missing a host"),
            Self::InvalidHost => f.write_str("destination host is invalid"),
            Self::DisallowedHost => {
                f.write_str("destination host must be a public multi-label hostname")
            }
            Self::DisallowedDestinationHost(DestinationKind::Slack) => {
                f.write_str("Slack webhooks must target hooks.slack.com or hooks.slack-gov.com")
            }
            Self::DisallowedDestinationHost(DestinationKind::Teams) => f.write_str(
                "Microsoft Teams webhooks must target a Teams Workflows host (*.logic.azure.com or *.api.powerplatform.com)",
            ),
            Self::DisallowedDestinationHost(DestinationKind::Webhook) => {
                f.write_str("webhook destination host is not allowed")
            }
            Self::RetiredTeamsWebhook => f.write_str(
                "classic Office 365 Connector webhooks (*.webhook.office.com) are retired; use a Microsoft Teams Workflows webhook (*.logic.azure.com or *.api.powerplatform.com)",
            ),
            Self::NonPublicIp => f.write_str("destination targets a non-public IP address"),
            Self::DnsLookupFailed => f.write_str("destination host could not be resolved"),
            Self::NoResolvedAddresses => f.write_str("destination host resolved to no addresses"),
            Self::ResolvedToNonPublicIp => {
                f.write_str("destination host resolves to a non-public IP address")
            }
            Self::PlaintextSmtpDisallowed => f.write_str("workspace SMTP requires TLS or STARTTLS"),
            Self::DisallowedSmtpPort(port) => write!(
                f,
                "workspace SMTP port {port} is not allowed; use 465, 587, or 2525"
            ),
            Self::ClientBuildFailed => f.write_str("outbound HTTP client could not be created"),
        }
    }
}

impl std::error::Error for NetGuardError {}

/// Validated outbound HTTP URL and optional DNS-pinned socket addresses.
///
/// Custom [`fmt::Debug`] omits path, query string, and credentials so bearer webhook URLs
/// (Slack paths, Teams SAS queries, signed S3 URLs) never leak into logs or panic output.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedHttpTarget {
    url: Url,
    pinned_addrs: Option<(String, Vec<SocketAddr>)>,
}

impl fmt::Debug for ValidatedHttpTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedHttpTarget")
            .field("scheme", &self.url.scheme())
            .field("host", &self.url.host_str())
            .field("port", &self.url.port_or_known_default())
            .field("pinned", &self.pinned_addrs.is_some())
            .finish()
    }
}

impl ValidatedHttpTarget {
    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn into_url(self) -> Url {
        self.url
    }

    pub fn pinned_addrs(&self) -> Option<(&str, &[SocketAddr])> {
        self.pinned_addrs
            .as_ref()
            .map(|(host, addrs)| (host.as_str(), addrs.as_slice()))
    }

    /// Builds an outbound `reqwest::Client` with env/system proxies disabled (`.no_proxy()`),
    /// fail-closed DNS pinning to the validated addresses, redirects disabled (`Policy::none()`),
    /// `https_only` matching the validated URL scheme, and shared connect/request timeouts.
    pub fn build_client(&self) -> Result<Client, NetGuardError> {
        build_pinned_http_client(self.url.scheme() == "https", self.pinned_addrs())
    }
}

/// The setting that names the addresses inside the operator's own network a workspace's AI model
/// may have.
pub const PRIVATE_MODEL_SETTING: &str = "OPEN_COMPLIANCE_AI_PRIVATE_ENDPOINTS";

/// Addresses outside the link-local range where a cloud serves its own machines (credentials,
/// configuration, name service). No server of a company stands there, so every guard refuses them:
/// Alibaba Cloud, Volcengine, Oracle Cloud's older address and Azure, whose address lies in a public
/// range.
const PLATFORM_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(100, 96, 0, 96),
    Ipv4Addr::new(192, 0, 0, 192),
    Ipv4Addr::new(168, 63, 129, 16),
];
/// The IPv6 ones: Google Cloud, Oracle Cloud, Scaleway and Akamai. AWS has a whole prefix,
/// [`AWS_PLATFORM_V6`].
const PLATFORM_V6: [Ipv6Addr; 4] = [
    Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
    Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 0x42),
    Ipv6Addr::new(0xfd00, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1),
];
/// `fd00:ec2::/32`: metadata, container credentials, DNS and time on AWS.
const AWS_PLATFORM_V6: [u16; 2] = [0xfd00, 0xec2];

fn is_platform_ipv6(ip: Ipv6Addr) -> bool {
    PLATFORM_V6.contains(&ip) || ip.segments()[..2] == AWS_PLATFORM_V6
}

/// The IPv4 address an ISATAP interface identifier carries (`::0:5efe:a.b.c.d` or
/// `::200:5efe:a.b.c.d` behind any prefix, RFC 5214).
fn isatap_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    match ip.segments() {
        [.., 0 | 0x0200, 0x5efe, hi, lo] => Some(ipv4_from_segments(hi, lo)),
        _ => None,
    }
}

/// Origins inside the operator's own network that a request may go to although the guard refuses
/// every other private address. Only the person who runs the server names them, each with its
/// scheme, host and port, so nobody signed in to the app can point the server at another
/// internal address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivateOrigins(Vec<(String, String, u16)>);

impl PrivateOrigins {
    /// Reads a comma-separated list such as `http://ollama:11434,https://models.corp.example`.
    pub fn parse(list: &str) -> Result<Self, NetGuardError> {
        list.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let url = Url::parse(entry).map_err(|_| NetGuardError::InvalidUrl)?;
                if !url.username().is_empty() || url.password().is_some() {
                    return Err(NetGuardError::EmbeddedCredentials);
                }
                if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
                    return Err(NetGuardError::InvalidUrl);
                }
                Self::origin(&url)
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// The origins the server's environment names. A list that cannot be read admits none.
    pub fn from_env() -> Self {
        crate::config::environment(PRIVATE_MODEL_SETTING).map_or_else(Self::default, |list| {
            Self::parse(&list).unwrap_or_else(|error| {
                tracing::error!(%error, "{PRIVATE_MODEL_SETTING} is invalid, so no private address is allowed");
                Self::default()
            })
        })
    }

    fn origin(url: &Url) -> Result<(String, String, u16), NetGuardError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(NetGuardError::DisallowedScheme);
        }
        let host = url.host_str().ok_or(NetGuardError::MissingHost)?;
        let port = url
            .port_or_known_default()
            .filter(|port| *port > 0)
            .ok_or(NetGuardError::MissingPort)?;
        Ok((url.scheme().to_owned(), host.to_ascii_lowercase(), port))
    }

    /// The parsed URL when its scheme, host and port are exactly one of the named origins.
    pub fn admitted(&self, raw_url: &str) -> Option<Url> {
        if raw_url.chars().any(char::is_control) {
            return None;
        }
        let url = Url::parse(raw_url.trim()).ok()?;
        let named = url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && Self::origin(&url).is_ok_and(|origin| self.0.contains(&origin));
        named.then_some(url)
    }

    /// Resolves an [`admitted`](Self::admitted) URL and pins its addresses. A named host still never
    /// leads to a cloud metadata or other link-local address, and plain HTTP never leaves the
    /// private network.
    pub async fn resolve(url: Url) -> Result<ValidatedHttpTarget, NetGuardError> {
        let port = url
            .port_or_known_default()
            .ok_or(NetGuardError::MissingPort)?;
        let is_encrypted = url.scheme() == "https";
        let allowed = |ip: IpAddr| is_own_network_ip(ip) || (is_encrypted && !is_non_public_ip(ip));
        let literal = match url.host() {
            Some(Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
            Some(Host::Domain(_)) => None,
            None => return Err(NetGuardError::MissingHost),
        };
        if let Some(ip) = literal {
            return if allowed(ip) {
                Ok(ValidatedHttpTarget {
                    url,
                    pinned_addrs: None,
                })
            } else {
                Err(NetGuardError::NonPublicIp)
            };
        }
        let host = url.host_str().ok_or(NetGuardError::MissingHost)?.to_owned();
        let resolved = lookup_host_addrs(host.clone(), port)
            .await
            .map_err(|_| NetGuardError::DnsLookupFailed)?;
        if resolved.is_empty() {
            return Err(NetGuardError::NoResolvedAddresses);
        }
        if !resolved.iter().all(|address| allowed(address.ip())) {
            return Err(NetGuardError::ResolvedToNonPublicIp);
        }
        Ok(ValidatedHttpTarget {
            url,
            pinned_addrs: Some((host, resolved)),
        })
    }
}

/// Whether `ip` is this machine or an address private networks use, and no link-local one.
fn is_own_network_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || (octets[0] == 100
                    && (octets[1] & 0b1100_0000) == 64
                    && !PLATFORM_V4.contains(&v4))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_own_network_ip(IpAddr::V4(v4)),
            None => {
                v6.is_loopback() || ((v6.segments()[0] & 0xfe00) == 0xfc00 && !is_platform_ipv6(v6))
            }
        },
    }
}

/// Validated workspace UI-configured SMTP target separating the TLS server name (for SNI and
/// certificate verification) from the pinned dial addresses (to connect without a second DNS
/// lookup).
///
/// Callers must dial only [`Self::pinned_addrs`] (via [`Self::connect_tcp`] or by passing an
/// IP literal from [`Self::pinned_addrs`] to the SMTP transport) and pass [`Self::tls_server_name`]
/// exclusively to TLS SNI / certificate validation (`TlsParameters::new`). Never pass
/// [`Self::tls_server_name`] to an unpinned dialer that re-resolves DNS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSmtpTarget {
    tls_server_name: String,
    port: u16,
    security: SmtpSecurity,
    pinned_addrs: Vec<SocketAddr>,
}

impl ValidatedSmtpTarget {
    /// Normalized hostname or IP literal to use for TLS SNI and certificate verification only.
    pub fn tls_server_name(&self) -> &str {
        &self.tls_server_name
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn security(&self) -> SmtpSecurity {
        self.security
    }

    /// Validated public socket addresses to dial directly without performing a second DNS lookup.
    pub fn pinned_addrs(&self) -> &[SocketAddr] {
        &self.pinned_addrs
    }

    /// Opens a TCP connection directly to the first reachable address in [`Self::pinned_addrs`],
    /// bounded by [`CONNECT_TIMEOUT`] per address and without performing any DNS lookup.
    pub async fn connect_tcp(&self) -> io::Result<(SocketAddr, TcpStream)> {
        let mut last_err = None;
        for &addr in &self.pinned_addrs {
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => return Ok((addr, stream)),
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "SMTP connect timed out",
                    ));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no pinned SMTP addresses")
        }))
    }
}

/// Returns `true` when `url` targets a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => is_exact_localhost(domain),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Returns `true` when `ip` belongs to any non-public, loopback, private, link-local, CGNAT,
/// benchmarking, documentation, multicast, reserved, or special-purpose IPv4 or IPv6 range, or is
/// one a cloud platform serves its own machines at.
///
/// IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) are unwrapped and checked against the IPv4 rules.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

fn ipv4_from_segments(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo))
}

fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    // RFC 7526: deprecated 6to4 relay anycast (`192.88.99.0/24`).
    let is_deprecated_6to4_relay = octets[0] == 192 && octets[1] == 88 && octets[2] == 99;
    let is_benchmarking = octets[0] == 198 && (octets[1] & 0b1111_1110) == 18;
    let is_reserved = octets[0] >= 240;

    is_this_network
        || v4.is_private()
        || is_cgnat
        || v4.is_loopback()
        || v4.is_link_local()
        || is_ietf_protocol
        || is_deprecated_6to4_relay
        || v4.is_documentation()
        || is_benchmarking
        || v4.is_multicast()
        || is_reserved
        || v4.is_unspecified()
        || v4.is_broadcast()
        || PLATFORM_V4.contains(&v4)
}

fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    // 1. IPv4-mapped IPv6 (`::ffff:0:0/96`): unwrap and apply the IPv4 rules.
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }

    let segments = v6.segments();

    // 2. Explicit exception outside `2000::/3`: RFC 6052 well-known NAT64 prefix (`64:ff9b::/96`)
    //    is admitted only when its embedded IPv4 address is public, so IPv6-only clusters using
    //    DNS64 can still reach public IPv4 destinations while private, loopback, link-local, and
    //    metadata targets remain refused. Local-use NAT64 (`64:ff9b:1::/48`, RFC 8215) stays
    //    outside this prefix and is rejected by the `2000::/3` allowlist below.
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0, 0, 0, 0] {
        return is_non_public_ipv4(ipv4_from_segments(segments[6], segments[7]));
    }

    // 3. Fail-closed allowlist: admit only IANA Global Unicast (`2000::/3`).
    //    Everything outside `2000::/3` is rejected, including unspecified (`::`), loopback (`::1`),
    //    IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), discard (`100::/64`),
    //    local-use NAT64 (`64:ff9b:1::/48`), SRv6 (`5f00::/16`), ULA (`fc00::/7`), link-local
    //    (`fe80::/10`), site-local (`fec0::/10`), IETF-reserved (`fe00::/9`, `4000::/2`,
    //    `8000::/2`, `c000::/2`, `0000::/8`), and multicast (`ff00::/8`).
    if (segments[0] & 0xe000) != 0x2000 {
        return true;
    }

    // 4. Exclude every non-global / special-purpose sub-range inside `2000::/3`:
    //    - `2001::/23`: IETF Protocol Assignments (Teredo `2001::/32`, Benchmarking `2001:2::/48`,
    //      ORCHID `2001:10::/28`, ORCHIDv2 `2001:20::/28`, DRIP `2001:30::/28`, etc.)
    //    - `2001:db8::/32`: RFC 3849 Documentation
    //    - `2002::/16`: Deprecated 6to4 (RFC 3056 / RFC 7526)
    //    - `3fff::/20`: RFC 9637 Documentation
    let is_ietf_protocol_2001 = segments[0] == 0x2001 && (segments[1] & 0xfe00) == 0x0000;
    let is_doc_2001 = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_6to4 = segments[0] == 0x2002;
    let is_doc_3fff = segments[0] == 0x3fff && (segments[1] & 0xf000) == 0x0000;

    is_ietf_protocol_2001
        || is_doc_2001
        || is_6to4
        || is_doc_3fff
        || isatap_ipv4(v6).is_some_and(is_non_public_ipv4)
}

/// Fail-closed `reqwest` DNS resolver that serves only pre-validated pinned addresses and refuses
/// every other hostname instead of falling back to the system resolver (`GaiResolver`).
struct PinnedDnsResolver {
    pinned: Option<(String, Vec<SocketAddr>)>,
}

impl PinnedDnsResolver {
    fn new(pinned_addrs: Option<(&str, &[SocketAddr])>) -> Self {
        Self {
            pinned: pinned_addrs.map(|(host, addrs)| (host.to_owned(), addrs.to_vec())),
        }
    }
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        if let Some((pinned_host, addrs)) = &self.pinned
            && name.as_str().eq_ignore_ascii_case(pinned_host)
        {
            let iter: Addrs = Box::new(addrs.clone().into_iter());
            return Box::pin(std::future::ready(Ok(iter)));
        }
        let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unpinned DNS lookup refused by net_guard",
        ));
        Box::pin(std::future::ready(Err(err)))
    }
}

/// Whether `ip` is refused as the address of a server the company runs itself and an administrator
/// names in the app, such as GitLab or Fleet: this machine, unspecified, link-local, cloud
/// platform, broadcast and multicast addresses, and the IPv6 forms that carry one of them.
/// Private network addresses (RFC 1918 and IPv6 ULA) stay allowed, because such servers often run
/// there.
pub fn is_forbidden_server_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_server_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_server_ipv6(v6),
    }
}

fn is_forbidden_server_ipv4(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || PLATFORM_V4.contains(&ip)
}

fn is_forbidden_server_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_platform_ipv6(ip) {
        return true;
    }
    let segments = ip.segments();
    // fe80::/10 unicast link-local.
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // NAT64, the well-known prefix `64:ff9b::/96` (RFC 6052) and local-use `64:ff9b:1::/48` (RFC
    // 8215): on an IPv6-only network every server with an IPv4 address resolves to one, so the
    // address it carries decides.
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || segments[..3] == [0x0064, 0xff9b, 1] {
        return is_forbidden_server_ipv4(nat64_ipv4(ip));
    }
    // 6to4 `2002::/16` carries its IPv4 address right after the prefix.
    if let [0x20, 0x02, a, b, c, d, ..] = ip.octets() {
        return is_forbidden_server_ipv4(Ipv4Addr::new(a, b, c, d));
    }
    // Teredo `2001::/32` hides the IPv4 address of a client behind it; no server is read there.
    if segments[..2] == [0x2001, 0] {
        return true;
    }
    if let Some(carried) = isatap_ipv4(ip) {
        return is_forbidden_server_ipv4(carried);
    }
    // RFC 2765 / RFC 6052 SIIT IPv4-translated `::ffff:0:0:0/96` and IPv4-mapped `::ffff:0:0/96`.
    if segments[..6] == [0, 0, 0, 0, 0xffff, 0] || segments[..6] == [0, 0, 0, 0, 0, 0xffff] {
        return true;
    }
    // Deprecated IPv4-compatible (`::a.b.c.d`) addresses.
    if let Some(compat) = ip.to_ipv4()
        && !ip.is_unspecified()
        && !ip.is_loopback()
    {
        return is_forbidden_server_ipv4(compat);
    }
    false
}

/// The IPv4 address inside a NAT64 address. A local-use prefix has 48, 56, 64 or 96 bits; behind a
/// shorter one the address starts earlier, skips byte 8 and is followed by zeros (RFC 6052, 2.2).
fn nat64_ipv4(ip: Ipv6Addr) -> Ipv4Addr {
    let [_, _, _, _, _, _, g, h, _, j, k, l, m, n, o, p] = ip.octets();
    match [g, h, j, k, l, m, n, o, p] {
        [a, b, c, d, 0, 0, 0, 0, 0] if a != 0 => Ipv4Addr::new(a, b, c, d),
        [_, a, b, c, d, 0, 0, 0, 0] if a != 0 => Ipv4Addr::new(a, b, c, d),
        [_, _, a, b, c, d, 0, 0, 0] if a != 0 => Ipv4Addr::new(a, b, c, d),
        _ => Ipv4Addr::new(m, n, o, p),
    }
}

/// Whether `url` names a [forbidden](is_forbidden_server_ip) address itself, without a host name to
/// look up.
pub fn has_forbidden_server_ip(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => is_forbidden_server_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_forbidden_server_ip(IpAddr::V6(ip)),
        Some(Host::Domain(_)) | None => false,
    }
}

/// Looks up host names for a client that reads one server the company runs itself. The server's
/// own name is refused when any of its addresses [is forbidden](is_forbidden_server_ip); it is
/// checked at every connection, so a name that is later pointed elsewhere is refused too. Any
/// other name is the outbound proxy's and resolves as usual.
pub struct ServerResolver {
    host: String,
}

impl ServerResolver {
    pub fn new(host: &str) -> Self {
        Self {
            host: host.to_owned(),
        }
    }
}

impl Resolve for ServerResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let is_server = name.as_str().eq_ignore_ascii_case(&self.host);
        Box::pin(async move {
            // The client puts the port of the URL in place of this one.
            let addresses: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if is_server
                && addresses
                    .iter()
                    .any(|address| is_forbidden_server_ip(address.ip()))
            {
                tracing::warn!(
                    host = name.as_str(),
                    "The server's name leads to an address that is not allowed; use the network address of the machine it runs on"
                );
                return Err(NetGuardError::ResolvedToNonPublicIp.into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

/// Whether a request failed because [`ServerResolver`] refused the server's address, and not because
/// the name did not resolve or the server did not answer.
pub fn is_refused_address(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |error| error.source()).any(|error| {
        matches!(
            error.downcast_ref::<NetGuardError>(),
            Some(NetGuardError::ResolvedToNonPublicIp)
        )
    })
}

/// Builds a `reqwest::Client` with env/system proxies disabled (`.no_proxy()`), redirects
/// disabled (`Policy::none()`), shared connect and request timeouts ([`CONNECT_TIMEOUT`],
/// [`REQUEST_TIMEOUT`]), and a fail-closed [`reqwest::dns::Resolve`] implementation that only
/// resolves `pinned_addrs` (refusing any unpinned hostname).
pub fn build_pinned_http_client(
    https_only: bool,
    pinned_addrs: Option<(&str, &[SocketAddr])>,
) -> Result<Client, NetGuardError> {
    Client::builder()
        .https_only(https_only)
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(crate::http_defaults::USER_AGENT)
        .dns_resolver(Arc::new(PinnedDnsResolver::new(pinned_addrs)))
        .build()
        .map_err(|_| NetGuardError::ClientBuildFailed)
}

/// Synchronously validates an outbound notification destination URL (scheme, credentials,
/// fragment, hostname/IP rules, and destination-kind allowlist) without performing DNS lookup.
pub fn validate_destination_url(
    kind: DestinationKind,
    raw_url: &str,
) -> Result<Url, NetGuardError> {
    let parsed = parse_and_validate_http_url(raw_url, HttpGuardPolicy::default())?;
    let host = parsed.host().ok_or(NetGuardError::MissingHost)?;
    validate_destination_host_rule(kind, &host)?;
    Ok(parsed)
}

/// Validates a notification destination URL, resolves DNS via [`tokio::net::lookup_host`], verifies
/// every returned IP address is public, and returns a DNS-pinned [`ValidatedHttpTarget`].
pub async fn resolve_and_validate_destination_url(
    kind: DestinationKind,
    raw_url: &str,
) -> Result<ValidatedHttpTarget, NetGuardError> {
    resolve_and_validate_destination_url_with_lookup(kind, raw_url, lookup_host_addrs).await
}

/// Like [`resolve_and_validate_destination_url`], with an injectable DNS lookup function for tests.
pub async fn resolve_and_validate_destination_url_with_lookup<F, Fut>(
    kind: DestinationKind,
    raw_url: &str,
    lookup: F,
) -> Result<ValidatedHttpTarget, NetGuardError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let parsed = validate_destination_url(kind, raw_url)?;
    resolve_parsed_http_url(parsed, HttpGuardPolicy::default(), lookup).await
}

/// Validates a general outbound HTTP URL under `policy`, resolves DNS via
/// [`tokio::net::lookup_host`], verifies every resolved IP address is allowed, and returns a
/// DNS-pinned [`ValidatedHttpTarget`].
pub async fn resolve_and_validate_http_url(
    raw_url: &str,
    policy: HttpGuardPolicy,
) -> Result<ValidatedHttpTarget, NetGuardError> {
    resolve_and_validate_http_url_with_lookup(raw_url, policy, lookup_host_addrs).await
}

/// Like [`resolve_and_validate_http_url`], with an injectable DNS lookup function for tests.
pub async fn resolve_and_validate_http_url_with_lookup<F, Fut>(
    raw_url: &str,
    policy: HttpGuardPolicy,
    lookup: F,
) -> Result<ValidatedHttpTarget, NetGuardError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let parsed = parse_and_validate_http_url(raw_url, policy)?;
    resolve_parsed_http_url(parsed, policy, lookup).await
}

/// Synchronously validates workspace UI-configured SMTP settings (transport security, port
/// allowlist, and host/IP checks) without performing DNS lookup. Returns the normalized host.
pub fn validate_ui_smtp_config(
    host: &str,
    port: u16,
    security: SmtpSecurity,
) -> Result<String, NetGuardError> {
    let parsed = validate_ui_smtp_host_and_transport(host, port, security)?;
    Ok(match parsed {
        Host::Domain(domain) => domain,
        Host::Ipv4(v4) => v4.to_string(),
        Host::Ipv6(v6) => v6.to_string(),
    })
}

/// Validates workspace UI-configured SMTP settings, resolves DNS via [`tokio::net::lookup_host`],
/// verifies every returned IP address is public, and returns a [`ValidatedSmtpTarget`].
pub async fn resolve_and_validate_ui_smtp(
    host: &str,
    port: u16,
    security: SmtpSecurity,
) -> Result<ValidatedSmtpTarget, NetGuardError> {
    resolve_and_validate_ui_smtp_with_lookup(host, port, security, lookup_host_addrs).await
}

/// Like [`resolve_and_validate_ui_smtp`], with an injectable DNS lookup function for tests.
pub async fn resolve_and_validate_ui_smtp_with_lookup<F, Fut>(
    host: &str,
    port: u16,
    security: SmtpSecurity,
    lookup: F,
) -> Result<ValidatedSmtpTarget, NetGuardError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let parsed = validate_ui_smtp_host_and_transport(host, port, security)?;
    match parsed {
        Host::Ipv4(v4) => Ok(ValidatedSmtpTarget {
            tls_server_name: v4.to_string(),
            port,
            security,
            pinned_addrs: vec![SocketAddr::new(IpAddr::V4(v4), port)],
        }),
        Host::Ipv6(v6) => Ok(ValidatedSmtpTarget {
            tls_server_name: v6.to_string(),
            port,
            security,
            pinned_addrs: vec![SocketAddr::new(IpAddr::V6(v6), port)],
        }),
        Host::Domain(domain) => {
            let resolved = lookup(domain.clone(), port)
                .await
                .map_err(|_| NetGuardError::DnsLookupFailed)?;
            if resolved.is_empty() {
                return Err(NetGuardError::NoResolvedAddresses);
            }
            for socket_addr in &resolved {
                if is_non_public_ip(socket_addr.ip()) {
                    return Err(NetGuardError::ResolvedToNonPublicIp);
                }
            }
            Ok(ValidatedSmtpTarget {
                tls_server_name: domain,
                port,
                security,
                pinned_addrs: resolved,
            })
        }
    }
}

async fn lookup_host_addrs(host: String, port: u16) -> io::Result<Vec<SocketAddr>> {
    lookup_host_addrs_with_timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
}

async fn lookup_host_addrs_with_timeout<Fut, I>(
    timeout: Duration,
    lookup: Fut,
) -> io::Result<Vec<SocketAddr>>
where
    Fut: Future<Output = io::Result<I>>,
    I: IntoIterator<Item = SocketAddr>,
{
    let addrs = tokio::time::timeout(timeout, lookup)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??;
    Ok(addrs.into_iter().collect())
}

/// Validate a stored URL without doing network work. Resolve and pin again before dialing.
pub fn parse_and_validate_http_url(
    raw_url: &str,
    policy: HttpGuardPolicy,
) -> Result<Url, NetGuardError> {
    if raw_url.chars().any(char::is_control) {
        return Err(NetGuardError::InvalidUrl);
    }
    let parsed = Url::parse(raw_url.trim()).map_err(|_| NetGuardError::InvalidUrl)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NetGuardError::EmbeddedCredentials);
    }
    if parsed.fragment().is_some() {
        return Err(NetGuardError::DisallowedFragment);
    }
    match parsed.scheme() {
        "https" => {}
        "http" if policy.allow_loopback && is_loopback_host(&parsed) => {}
        _ => return Err(NetGuardError::DisallowedScheme),
    }
    match parsed.port_or_known_default() {
        Some(port) if port > 0 => {}
        _ => return Err(NetGuardError::MissingPort),
    }
    let host = parsed.host().ok_or(NetGuardError::MissingHost)?;
    match host {
        Host::Ipv4(ip) => {
            let allowed = !is_non_public_ipv4(ip) || (policy.allow_loopback && ip.is_loopback());
            if !allowed {
                return Err(NetGuardError::NonPublicIp);
            }
        }
        Host::Ipv6(ip) => {
            let allowed = !is_non_public_ipv6(ip) || (policy.allow_loopback && ip.is_loopback());
            if !allowed {
                return Err(NetGuardError::NonPublicIp);
            }
        }
        Host::Domain(domain) => {
            validate_domain_name(domain, policy.allow_loopback)?;
        }
    }
    Ok(parsed)
}

/// Validate an address that only a person's browser opens, such as the sign-in page of a company's
/// identity provider. That page may stand in the company's own network, so private addresses and
/// internal names pass. The server must never request the answer: use
/// [`resolve_and_validate_http_url`] for an address it opens itself.
pub fn parse_browser_https_url(raw_url: &str) -> Result<Url, NetGuardError> {
    if raw_url.chars().any(char::is_control) {
        return Err(NetGuardError::InvalidUrl);
    }
    let parsed = Url::parse(raw_url.trim()).map_err(|_| NetGuardError::InvalidUrl)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NetGuardError::EmbeddedCredentials);
    }
    if parsed.fragment().is_some() {
        return Err(NetGuardError::DisallowedFragment);
    }
    if parsed.scheme() != "https" {
        return Err(NetGuardError::DisallowedScheme);
    }
    if parsed.port_or_known_default().is_none_or(|port| port == 0) {
        return Err(NetGuardError::MissingPort);
    }
    let ip = match parsed.host().ok_or(NetGuardError::MissingHost)? {
        Host::Ipv4(ip) => IpAddr::V4(ip),
        Host::Ipv6(ip) => IpAddr::V6(ip).to_canonical(),
        Host::Domain(domain) => {
            let name = domain.strip_suffix('.').unwrap_or(domain);
            if name.split('.').any(str::is_empty) {
                return Err(NetGuardError::InvalidHost);
            }
            let last = name.rsplit('.').next().unwrap_or(name);
            if last.eq_ignore_ascii_case("localhost") {
                return Err(NetGuardError::DisallowedHost);
            }
            return Ok(parsed);
        }
    };
    if ip.is_loopback() || (is_non_public_ip(ip) && !is_own_network_ip(ip)) {
        return Err(NetGuardError::NonPublicIp);
    }
    Ok(parsed)
}

async fn resolve_parsed_http_url<F, Fut>(
    parsed: Url,
    policy: HttpGuardPolicy,
    lookup: F,
) -> Result<ValidatedHttpTarget, NetGuardError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let port = match parsed.port_or_known_default() {
        Some(port) if port > 0 => port,
        _ => return Err(NetGuardError::MissingPort),
    };
    match parsed.host() {
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => Ok(ValidatedHttpTarget {
            url: parsed,
            pinned_addrs: None,
        }),
        Some(Host::Domain(domain)) => {
            let domain_owned = domain.to_owned();
            let is_localhost_domain = is_exact_localhost(domain);
            let resolved = lookup(domain_owned.clone(), port)
                .await
                .map_err(|_| NetGuardError::DnsLookupFailed)?;
            if resolved.is_empty() {
                return Err(NetGuardError::NoResolvedAddresses);
            }

            let allow_resolved_loopback = policy.allow_loopback && is_localhost_domain;
            for socket_addr in &resolved {
                let ip = socket_addr.ip();
                let allowed =
                    !is_non_public_ip(ip) || (allow_resolved_loopback && ip.is_loopback());
                if !allowed {
                    return Err(NetGuardError::ResolvedToNonPublicIp);
                }
            }

            Ok(ValidatedHttpTarget {
                url: parsed,
                pinned_addrs: Some((domain_owned, resolved)),
            })
        }
        None => Err(NetGuardError::MissingHost),
    }
}

fn validate_ui_smtp_host_and_transport(
    host: &str,
    port: u16,
    security: SmtpSecurity,
) -> Result<Host<String>, NetGuardError> {
    if !security.is_encrypted() {
        return Err(NetGuardError::PlaintextSmtpDisallowed);
    }
    if !UI_SMTP_ALLOWED_PORTS.contains(&port) {
        return Err(NetGuardError::DisallowedSmtpPort(port));
    }
    let parsed = parse_smtp_host(host)?;
    match parsed {
        Host::Ipv4(ip) => {
            if is_non_public_ipv4(ip) {
                return Err(NetGuardError::NonPublicIp);
            }
            Ok(Host::Ipv4(ip))
        }
        Host::Ipv6(ip) => {
            if is_non_public_ipv6(ip) {
                return Err(NetGuardError::NonPublicIp);
            }
            Ok(Host::Ipv6(ip))
        }
        Host::Domain(domain) => {
            validate_domain_name(&domain, false)?;
            let normalized = domain.strip_suffix('.').unwrap_or(&domain).to_owned();
            Ok(Host::Domain(normalized))
        }
    }
}

fn parse_smtp_host(raw: &str) -> Result<Host<String>, NetGuardError> {
    if raw.chars().any(char::is_control) {
        return Err(NetGuardError::InvalidHost);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('%') || trimmed.chars().any(char::is_whitespace) {
        return Err(NetGuardError::InvalidHost);
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return Ok(Host::Ipv6(v6));
    }
    Host::parse(trimmed).map_err(|_| NetGuardError::InvalidHost)
}

fn is_exact_localhost(domain: &str) -> bool {
    domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .eq_ignore_ascii_case("localhost")
}

fn validate_domain_name(domain: &str, allow_localhost: bool) -> Result<(), NetGuardError> {
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    if trimmed.is_empty() {
        return Err(NetGuardError::InvalidHost);
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(NetGuardError::InvalidHost);
        }
        label_count += 1;
        last_label = label;
    }

    if trimmed.eq_ignore_ascii_case("localhost") {
        return if allow_localhost {
            Ok(())
        } else {
            Err(NetGuardError::DisallowedHost)
        };
    }

    if label_count < 2
        || last_label.eq_ignore_ascii_case("local")
        || last_label.eq_ignore_ascii_case("internal")
        || last_label.eq_ignore_ascii_case("localhost")
    {
        return Err(NetGuardError::DisallowedHost);
    }

    Ok(())
}

fn is_subdomain_of(host_lower: &str, base_lower: &str) -> bool {
    host_lower
        .strip_suffix(base_lower)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .is_some_and(|prefix| !prefix.is_empty())
}

fn validate_destination_host_rule(
    kind: DestinationKind,
    host: &Host<&str>,
) -> Result<(), NetGuardError> {
    match kind {
        DestinationKind::Webhook => Ok(()),
        DestinationKind::Slack => {
            let Host::Domain(domain) = host else {
                return Err(NetGuardError::DisallowedDestinationHost(kind));
            };
            let normalized = domain
                .strip_suffix('.')
                .unwrap_or(domain)
                .to_ascii_lowercase();
            if normalized == "hooks.slack.com" || normalized == "hooks.slack-gov.com" {
                Ok(())
            } else {
                Err(NetGuardError::DisallowedDestinationHost(kind))
            }
        }
        DestinationKind::Teams => {
            let Host::Domain(domain) = host else {
                return Err(NetGuardError::DisallowedDestinationHost(kind));
            };
            let normalized = domain
                .strip_suffix('.')
                .unwrap_or(domain)
                .to_ascii_lowercase();
            if normalized == "webhook.office.com"
                || is_subdomain_of(&normalized, "webhook.office.com")
            {
                return Err(NetGuardError::RetiredTeamsWebhook);
            }
            if is_subdomain_of(&normalized, "logic.azure.com")
                || is_subdomain_of(&normalized, "api.powerplatform.com")
            {
                Ok(())
            } else {
                Err(NetGuardError::DisallowedDestinationHost(kind))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        Router,
        http::{StatusCode, header},
        response::IntoResponse,
        routing::get,
    };
    use tokio::net::TcpListener;

    use super::*;

    fn sock(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    #[test]
    fn is_non_public_ip_blocks_all_ipv4_special_ranges_and_allows_adjacent_public_ips() {
        for blocked in [
            // 0.0.0.0/8
            "0.0.0.0",
            "0.0.0.1",
            "0.255.255.255",
            // 10.0.0.0/8
            "10.0.0.0",
            "10.0.0.1",
            "10.255.255.255",
            // 100.64.0.0/10 (CGNAT)
            "100.64.0.0",
            "100.64.0.1",
            "100.127.255.254",
            "100.127.255.255",
            // 127.0.0.0/8 (loopback)
            "127.0.0.0",
            "127.0.0.1",
            "127.255.255.255",
            // 169.254.0.0/16 (link-local & cloud metadata)
            "169.254.0.0",
            "169.254.169.254",
            "169.254.255.255",
            // Cloud platform address inside a public range
            "168.63.129.16",
            // 172.16.0.0/12 (RFC 1918)
            "172.16.0.0",
            "172.16.0.1",
            "172.31.255.255",
            // 192.0.0.0/24 (IETF protocol assignments)
            "192.0.0.0",
            "192.0.0.1",
            "192.0.0.255",
            // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (documentation)
            "192.0.2.0",
            "192.0.2.1",
            "192.0.2.255",
            "198.51.100.1",
            "203.0.113.1",
            // 192.88.99.0/24 (RFC 7526 deprecated 6to4 relay anycast)
            "192.88.99.0",
            "192.88.99.1",
            "192.88.99.255",
            // 192.168.0.0/16 (RFC 1918)
            "192.168.0.0",
            "192.168.1.1",
            "192.168.255.255",
            // 198.18.0.0/15 (benchmarking)
            "198.18.0.0",
            "198.18.0.1",
            "198.19.255.254",
            "198.19.255.255",
            // 224.0.0.0/4 (multicast)
            "224.0.0.0",
            "224.0.0.1",
            "239.255.255.255",
            // 240.0.0.0/4 (reserved & broadcast)
            "240.0.0.0",
            "240.0.0.1",
            "255.255.255.254",
            "255.255.255.255",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_non_public_ip(ip),
                "expected IPv4 {blocked} to be classified as non-public"
            );
        }

        for allowed in [
            "1.0.0.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "168.63.129.15",
            "168.63.129.17",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.255",
            "192.0.3.0",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_non_public_ip(ip),
                "expected IPv4 {allowed} to be classified as public"
            );
        }
    }

    #[test]
    fn is_non_public_ip_blocks_ipv6_non_global_and_ipv4_mapped_private_addresses() {
        for blocked in [
            // Unspecified, loopback, deprecated IPv4-compatible (::/96), IPv4-translated
            // (::ffff:0:0:0/96), and unallocated 0000::/8 sub-ranges
            "::",
            "::1",
            "::127.0.0.1",
            "::169.254.169.254",
            "::93.184.216.34",
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:93.184.216.34",
            "0:0:0:0:0:1:a9fe:a9fe",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Outside IANA Global Unicast (2000::/3): SRv6 (5f00::/16), reserved (4000::/2,
            // 8000::/2, c000::/2, fe00::/9)
            "4000::1",
            "5f00::1",
            "8000::1",
            "c000::1",
            "fe00::1",
            // ULA (fc00::/7)
            "fc00::",
            "fc00::1",
            "fd12:3456:789a::1",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Link-local (fe80::/10) and deprecated site-local (fec0::/10)
            "fe80::",
            "fe80::1",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::1",
            // Multicast (ff00::/8)
            "ff00::",
            "ff02::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Discard (100::/64) and local-use NAT64 (64:ff9b:1::/48)
            "100::",
            "100::1",
            "64:ff9b:1::1",
            "64:ff9b:1::93.184.216.34",
            // Well-known NAT64 (64:ff9b::/96) wrapping non-public IPv4
            "64:ff9b::0.0.0.0",
            "64:ff9b::10.0.0.1",
            "64:ff9b::100.64.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::168.63.129.16",
            "64:ff9b::172.16.0.1",
            "64:ff9b::192.88.99.1",
            "64:ff9b::192.168.1.1",
            // Non-global sub-ranges inside 2000::/3: 2001::/23 (Teredo, Benchmarking, ORCHID,
            // ORCHIDv2, DRIP 2001:30::/28), 2001:db8::/32, 2002::/16 (6to4), 3fff::/20
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:30::1",
            "2001:1ff::1",
            "2001:db8::",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
            "2002:5db8:d822::1",
            "3fff::1",
            "3fff:0fff::1",
            "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
            // ISATAP wrapping non-public IPv4
            "2606:4700::5efe:10.0.0.1",
            "2606:4700::200:5efe:169.254.169.254",
            // IPv4-mapped IPv6 (::ffff:0:0/96) wrapping non-public IPv4
            "::ffff:0.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::ffff:172.16.0.1",
            "::ffff:192.0.2.1",
            "::ffff:192.88.99.1",
            "::ffff:192.168.1.1",
            "::ffff:198.18.0.1",
            "::ffff:224.0.0.1",
            "::ffff:240.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_non_public_ip(ip),
                "expected IPv6 {blocked} to be classified as non-public"
            );
        }

        for allowed in [
            "2001:200::1",
            "2001:4860:4860::8888",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2620:fe::fe",
            "3fff:1000::1",
            "2606:4700::5efe:93.184.216.34",
            "::ffff:1.1.1.1",
            "::ffff:93.184.216.34",
            // Explicit NAT64 well-known prefix exception for public embedded IPv4
            "64:ff9b::1.1.1.1",
            "64:ff9b::93.184.216.34",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_non_public_ip(ip),
                "expected IPv6 {allowed} to be classified as public"
            );
        }
    }

    #[test]
    fn destination_url_validation_enforces_scheme_userinfo_fragments_hostnames_and_typed_rules() {
        // Scheme, credentials, fragments, control characters.
        for (kind, url) in [
            (DestinationKind::Webhook, "http://hooks.acme.example/notify"),
            (
                DestinationKind::Slack,
                "http://hooks.slack.com/services/T/B/X",
            ),
            (DestinationKind::Webhook, "ftp://hooks.acme.example/notify"),
        ] {
            assert_eq!(
                validate_destination_url(kind, url),
                Err(NetGuardError::DisallowedScheme),
                "expected scheme rejection for {url}"
            );
        }
        for url in [
            "https://user:pass@hooks.acme.example/notify",
            "https://user@hooks.acme.example/notify",
            "https://:pass@hooks.acme.example/notify",
        ] {
            assert_eq!(
                validate_destination_url(DestinationKind::Webhook, url),
                Err(NetGuardError::EmbeddedCredentials),
                "expected embedded credentials rejection for {url}"
            );
        }
        for url in [
            "https://hooks.acme.example/notify#frag",
            "https://hooks.acme.example/notify#",
            "https://hooks.slack.com/services/T000/B000/XXX#top",
        ] {
            assert_eq!(
                validate_destination_url(DestinationKind::Webhook, url),
                Err(NetGuardError::DisallowedFragment),
                "expected fragment rejection for {url}"
            );
        }
        let crlf_url = "https://hooks.acme.example/notify\r\n";
        assert_eq!(
            validate_destination_url(DestinationKind::Webhook, crlf_url),
            Err(NetGuardError::InvalidUrl)
        );
        assert_eq!(
            validate_destination_url(DestinationKind::Webhook, "https://0177.0.0.08/notify"),
            Err(NetGuardError::InvalidUrl)
        );

        // Port 0 is rejected for both production destinations and loopback-test HTTP URLs.
        for (kind, zero_port_url) in [
            (
                DestinationKind::Webhook,
                "https://hooks.acme.example:0/hook",
            ),
            (DestinationKind::Webhook, "https://93.184.216.34:0/hook"),
            (
                DestinationKind::Slack,
                "https://hooks.slack.com:0/services/T000/B000/XXX",
            ),
        ] {
            assert_eq!(
                validate_destination_url(kind, zero_port_url),
                Err(NetGuardError::MissingPort),
                "expected MissingPort for {zero_port_url}"
            );
        }
        assert_eq!(
            parse_and_validate_http_url(
                "http://127.0.0.1:0/ok",
                HttpGuardPolicy {
                    allow_loopback: true
                }
            ),
            Err(NetGuardError::MissingPort)
        );

        // An address only the browser opens may be inside the company's network, but never this machine.
        for (address, allowed) in [
            ("https://sso.example.com/saml?tenant=1", true),
            ("https://adfs.company.local/adfs/ls", true),
            ("https://keycloak/realms/a", true),
            ("https://10.1.2.3:8443/sso", true),
            ("https://[fd00::12]/sso", true),
            ("http://sso.example.com/saml", false),
            ("https://user@sso.example.com/saml", false),
            ("https://sso.example.com/saml#part", false),
            ("https://sso.example.com/\nsaml", false),
            ("https://localhost/sso", false),
            ("https://app.localhost./sso", false),
            ("https://127.0.0.1/sso", false),
            ("https://[::ffff:127.0.0.1]/sso", false),
            ("https://169.254.169.254/sso", false),
            ("https://[fe80::1]/sso", false),
            ("https://0.0.0.0/sso", false),
        ] {
            assert_eq!(
                parse_browser_https_url(address).is_ok(),
                allowed,
                "{address}"
            );
        }

        // Forbidden suffixes, single-label hosts, malformed dot labels, and non-public literal IPs.
        for host in [
            "localhost",
            "localhost.",
            "app.localhost",
            "printer.local",
            "printer.local.",
            "local",
            "metadata.google.internal",
            "service.internal.",
            "internal",
            "postgres",
            "metadata",
            "redis.",
        ] {
            let url = format!("https://{host}/notify");
            assert_eq!(
                validate_destination_url(DestinationKind::Webhook, &url),
                Err(NetGuardError::DisallowedHost),
                "expected DisallowedHost for {url}"
            );
        }
        for url in [
            "https://.example.com/notify",
            "https://a..b.example/notify",
            "https://example.com../notify",
        ] {
            assert_eq!(
                validate_destination_url(DestinationKind::Webhook, url),
                Err(NetGuardError::InvalidHost),
                "expected InvalidHost for {url}"
            );
        }
        for ip_host in [
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0251.0376.0251.0376",
            "012.0.0.1",
            "0x7f000001",
            "0x7f.0.0.1",
            "0xa9fea9fe",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.88.99.1",
            "192.168.1.1",
            "192.0.2.1",
            "[::1]",
            "[::127.0.0.1]",
            "[::ffff:0:127.0.0.1]",
            "[0:0:0:0:0:1:a9fe:a9fe]",
            "[5f00::1]",
            "[fe00::1]",
            "[4000::1]",
            "[8000::1]",
            "[c000::1]",
            "[2001:30::1]",
            "[fc00::1]",
            "[fe80::1]",
            "[::ffff:169.254.169.254]",
            "[64:ff9b::127.0.0.1]",
            "[64:ff9b::10.0.0.1]",
            "[64:ff9b::169.254.169.254]",
            "[64:ff9b:1::93.184.216.34]",
        ] {
            let url = format!("https://{ip_host}/notify");
            assert_eq!(
                validate_destination_url(DestinationKind::Webhook, &url),
                Err(NetGuardError::NonPublicIp),
                "expected NonPublicIp for {url}"
            );
        }

        // Slack allowlist.
        for valid_slack in [
            "https://hooks.slack.com/services/T000/B000/XXX",
            "https://hooks.slack-gov.com/services/T000/B000/XXX",
            "https://HOOKS.SLACK.COM/services/T000/B000/XXX",
        ] {
            assert!(
                validate_destination_url(DestinationKind::Slack, valid_slack).is_ok(),
                "expected valid Slack URL: {valid_slack}"
            );
        }
        let expected_slack_err = NetGuardError::DisallowedDestinationHost(DestinationKind::Slack);
        for invalid_slack in [
            "https://evil.hooks.slack.com/services/T000/B000/XXX",
            "https://hooks.slack.com.evil.example/services/T000/B000/XXX",
            "https://api.slack.com/services/T000/B000/XXX",
            "https://slack.com/services/T000/B000/XXX",
            "https://93.184.216.34/services/T000/B000/XXX",
        ] {
            assert_eq!(
                validate_destination_url(DestinationKind::Slack, invalid_slack),
                Err(expected_slack_err),
                "expected Slack host rejection for {invalid_slack}"
            );
        }

        // Teams allowlist and explicit retired Office 365 Connector rejection.
        for valid_teams in [
            "https://prod-27.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke",
            "https://default123.ab.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc",
            "https://SUB.LOGIC.AZURE.COM/workflows/abc",
        ] {
            assert!(
                validate_destination_url(DestinationKind::Teams, valid_teams).is_ok(),
                "expected valid Teams Workflows URL: {valid_teams}"
            );
        }
        for retired_teams in [
            "https://contoso.webhook.office.com/webhookb2/abc/IncomingWebhook/def/ghi",
            "https://CONTOSO.WEBHOOK.OFFICE.COM/webhookb2/abc",
            "https://webhook.office.com/webhookb2/abc",
        ] {
            let err = validate_destination_url(DestinationKind::Teams, retired_teams).unwrap_err();
            assert_eq!(err, NetGuardError::RetiredTeamsWebhook);
            assert!(
                err.to_string().contains("Teams Workflows"),
                "expected retired Teams error to mention Teams Workflows, got: {err}"
            );
        }
        let expected_teams_err = NetGuardError::DisallowedDestinationHost(DestinationKind::Teams);
        for invalid_teams in [
            "https://logic.azure.com/workflows/abc",
            "https://api.powerplatform.com/workflows/abc",
            "https://evil-logic.azure.com/workflows/abc",
            "https://prod.logic.azure.com.evil.example/workflows/abc",
            "https://hooks.slack.com/services/T000/B000/XXX",
            "https://93.184.216.34/workflows/abc",
        ] {
            assert_eq!(
                validate_destination_url(DestinationKind::Teams, invalid_teams),
                Err(expected_teams_err),
                "expected Teams host rejection for {invalid_teams}"
            );
        }

        // Generic Webhook accepts any valid public HTTPS host (including NAT64 wrapping a public IPv4).
        for valid_webhook in [
            "https://alerts.acme.example:8443/hooks/compliance",
            "https://93.184.216.34/hook",
            "https://[64:ff9b::93.184.216.34]/hook",
        ] {
            assert!(
                validate_destination_url(DestinationKind::Webhook, valid_webhook).is_ok(),
                "expected valid webhook URL: {valid_webhook}"
            );
        }
    }

    #[tokio::test]
    async fn destination_dns_validation_rejects_empty_failed_and_any_non_public_ip() {
        // A private address is reached only when the server's operator named that exact origin,
        // and a named one still never leads to a metadata address or over plain HTTP to the internet.
        let named = PrivateOrigins::parse(
            "http://127.0.0.1:11434, http://10.0.0.5:8000,http://169.254.169.254,http://203.0.114.9",
        )
        .unwrap();
        for (url, is_admitted) in [
            ("http://10.0.0.5:8000/v1", true),
            ("http://10.0.0.5:8001/v1", false),
            ("https://10.0.0.5:8000/v1", false),
            ("http://10.0.0.6:8000/v1", false),
            ("http://user@10.0.0.5:8000/v1", false),
            ("http://10.0.0.5:8000@10.0.0.6/v1", false),
        ] {
            assert_eq!(named.admitted(url).is_some(), is_admitted, "{url}");
        }
        for (url, is_reached) in [
            ("http://127.0.0.1:11434/v1", true),
            ("http://169.254.169.254/latest", false),
            ("http://203.0.114.9/v1", false),
        ] {
            let url = named.admitted(url).unwrap();
            assert_eq!(
                PrivateOrigins::resolve(url.clone()).await.is_ok(),
                is_reached,
                "{url}"
            );
        }
        assert!(PrivateOrigins::parse("http://10.0.0.5/v1").is_err());
        assert!(
            PrivateOrigins::default()
                .admitted("http://10.0.0.5:8000")
                .is_none()
        );

        // A server the company runs itself may be in a private network, never on this machine.
        let client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(ServerResolver::new("localhost")))
            .build()
            .unwrap();
        let refused = client.get("https://localhost").send().await.unwrap_err();
        assert!(is_refused_address(&refused));
        for (address, refused) in [
            ("10.0.0.5", false),
            ("64:ff9b:1::10.0.0.5", false),
            ("2002:5db8:d822::1", false),
            ("192.0.0.192", true),
            ("64:ff9b:1::169.254.169.254", true),
            ("64:ff9b:1:a00:0:500::", false),
            ("64:ff9b:1:a9fe:a9:fe00::", true),
            ("64:ff9b:1:a9:fe:a9fe::", true),
            ("64:ff9b:1:0:a9:fea9:fe00:0", true),
            ("100.64.0.5", false),
            ("100.100.100.200", true),
            ("100.96.0.96", true),
            ("168.63.129.16", true),
            ("64:ff9b::168.63.129.16", true),
            ("2002:a83f:8110::1", true),
            ("2001:0:a83f:8110::1", true),
            ("fd12:3456::5efe:10.0.0.5", false),
            ("fd12:3456::5efe:169.254.169.254", true),
            ("::ffff:10.0.0.5", true),
            ("fd00::12", false),
            ("fd00:ec2::23", true),
            ("fd00:ec2::253", true),
            ("fd00:c1::a9fe:a9fe", true),
            ("fd00:42::42", true),
            ("fd00:a9fe:a9fe::1", true),
            ("fd20:ce::254", true),
            ("2002:7f00:1::1", true),
        ] {
            assert_eq!(
                is_forbidden_server_ip(address.parse().unwrap()),
                refused,
                "{address}"
            );
        }

        // Static rejections must short-circuit before DNS lookup runs.
        for (kind, bad_url) in [
            (DestinationKind::Webhook, "http://hooks.acme.example/notify"),
            (
                DestinationKind::Webhook,
                "https://metadata.google.internal/notify",
            ),
            (
                DestinationKind::Teams,
                "https://contoso.webhook.office.com/webhookb2/abc",
            ),
            (DestinationKind::Slack, "https://hooks.acme.example/notify"),
        ] {
            let result = resolve_and_validate_destination_url_with_lookup(
                kind,
                bad_url,
                |_host, _port| async move {
                    panic!("DNS lookup must not run for statically rejected URL {bad_url}");
                },
            )
            .await;
            assert!(result.is_err(), "expected static rejection for {bad_url}");
        }

        // DNS failure -> DnsLookupFailed.
        let dns_err = resolve_and_validate_destination_url_with_lookup(
            DestinationKind::Webhook,
            "https://hooks.acme.invalid/notify",
            |_host, _port| async move { Err(io::Error::other("nxdomain")) },
        )
        .await;
        assert_eq!(dns_err, Err(NetGuardError::DnsLookupFailed));

        // Zero addresses -> NoResolvedAddresses.
        let empty_err = resolve_and_validate_destination_url_with_lookup(
            DestinationKind::Webhook,
            "https://hooks.acme.invalid/notify",
            |_host, _port| async move { Ok(Vec::new()) },
        )
        .await;
        assert_eq!(empty_err, Err(NetGuardError::NoResolvedAddresses));

        // Any non-public IP in the resolved set -> ResolvedToNonPublicIp.
        for addrs in [
            vec![sock("127.0.0.1", 443)],
            vec![sock("169.254.169.254", 443)],
            vec![sock("192.88.99.1", 443)],
            vec![sock("::ffff:169.254.169.254", 443)],
            vec![sock("::ffff:0:127.0.0.1", 443)],
            vec![sock("5f00::1", 443)],
            vec![sock("fe00::1", 443)],
            vec![sock("2001:30::1", 443)],
            vec![sock("64:ff9b::127.0.0.1", 443)],
            vec![sock("64:ff9b::10.0.0.1", 443)],
            vec![sock("64:ff9b::169.254.169.254", 443)],
            vec![sock("64:ff9b:1::93.184.216.34", 443)],
            vec![sock("93.184.216.34", 443), sock("10.0.0.5", 443)],
        ] {
            let err = resolve_and_validate_destination_url_with_lookup(
                DestinationKind::Slack,
                "https://hooks.slack.com/services/T000/B000/XXX",
                |_host, _port| async move { Ok(addrs) },
            )
            .await;
            assert_eq!(err, Err(NetGuardError::ResolvedToNonPublicIp));
        }

        // All-public DNS resolution (including NAT64 with public IPv4) pins the validated addresses.
        let public_addrs = vec![
            sock("93.184.216.34", 443),
            sock("2606:2800:220:1:248:1893:25c8:1946", 443),
            sock("64:ff9b::93.184.216.34", 443),
        ];
        let expected_addrs = public_addrs.clone();
        let validated = resolve_and_validate_destination_url_with_lookup(
            DestinationKind::Slack,
            "https://hooks.slack.com/services/T000/B000/XXX",
            |_host, _port| async move { Ok(public_addrs) },
        )
        .await
        .unwrap();
        assert_eq!(
            validated.pinned_addrs(),
            Some(("hooks.slack.com", expected_addrs.as_slice()))
        );
        assert!(validated.build_client().is_ok());
    }

    #[tokio::test]
    async fn validated_http_target_debug_redacts_secret_paths_and_queries() {
        let cases = [
            (
                DestinationKind::Slack,
                "https://hooks.slack.com/services/T000/B000/super-secret-slack-bearer",
                "super-secret-slack-bearer",
                "hooks.slack.com",
            ),
            (
                DestinationKind::Teams,
                "https://prod-27.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sig=super-secret-teams-sas",
                "super-secret-teams-sas",
                "prod-27.westus.logic.azure.com",
            ),
            (
                DestinationKind::Webhook,
                "https://artifacts.s3.amazonaws.com/export.pdf?X-Amz-Signature=deadbeef9876543210",
                "deadbeef9876543210",
                "artifacts.s3.amazonaws.com",
            ),
        ];
        for (kind, url, secret_marker, expected_host) in cases {
            let target = resolve_and_validate_destination_url_with_lookup(
                kind,
                url,
                |_host, port| async move { Ok(vec![sock("93.184.216.34", port)]) },
            )
            .await
            .unwrap();
            let debug_text = format!("{target:?}");
            assert!(
                debug_text.contains(expected_host),
                "expected Debug output to include host {expected_host}: {debug_text}"
            );
            assert!(
                !debug_text.contains(secret_marker),
                "ValidatedHttpTarget Debug leaked secret {secret_marker:?}: {debug_text}"
            );
            assert!(
                !debug_text.contains("/services/")
                    && !debug_text.contains("X-Amz-Signature")
                    && !debug_text.contains("sig="),
                "ValidatedHttpTarget Debug must omit path and query: {debug_text}"
            );
        }
    }

    #[tokio::test]
    async fn pinned_http_client_connects_via_pinned_resolver_refuses_unpinned_and_blocks_redirects()
    {
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits = Arc::new(AtomicUsize::new(0));
        let trap_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits_handler = Arc::clone(&ok_hits);
        let secret_hits_handler = Arc::clone(&secret_hits);
        let trap_hits_handler = Arc::clone(&trap_hits);

        // Separate loopback listener acting as a cross-host redirect target (`127.0.0.1:<trap>`).
        let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap_listener.local_addr().unwrap();
        let trap_app = Router::new().route(
            "/metadata",
            get(move || {
                let hits = Arc::clone(&trap_hits_handler);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "trap-must-never-be-hit"
                }
            }),
        );
        let trap_server = tokio::spawn(async move {
            axum::serve(trap_listener, trap_app).await.unwrap();
        });

        let trap_location = format!("http://{trap_addr}/metadata");
        let app = Router::new()
            .route(
                "/ok",
                get(move || {
                    let hits = Arc::clone(&ok_hits_handler);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        "pinned-ok"
                    }
                }),
            )
            .route(
                "/redirect",
                get(|| async {
                    (StatusCode::FOUND, [(header::LOCATION, "/secret-metadata")]).into_response()
                }),
            )
            .route(
                "/redirect-loopback",
                get(move || {
                    let loc = trap_location.clone();
                    async move { (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response() }
                }),
            )
            .route(
                "/redirect-metadata",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                    )
                        .into_response()
                }),
            )
            .route(
                "/secret-metadata",
                get(move || {
                    let hits = Arc::clone(&secret_hits_handler);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        "must-never-be-followed"
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // `.invalid` never exists in DNS, so reaching `/ok` proves fail-closed pinning.
        let client =
            build_pinned_http_client(false, Some(("pinned-webhook.invalid", &[addr]))).unwrap();
        let ok_url = format!("http://pinned-webhook.invalid:{}/ok", addr.port());
        let ok_response = client.get(ok_url).send().await.unwrap();
        assert_eq!(ok_response.status(), StatusCode::OK);
        assert_eq!(ok_response.text().await.unwrap(), "pinned-ok");
        assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

        // Any unpinned hostname (even `localhost` which system DNS resolves) MUST fail closed.
        let unpinned_err = client
            .get(format!("http://localhost:{}/ok", addr.port()))
            .send()
            .await;
        assert!(
            unpinned_err.is_err(),
            "pinned client must refuse unpinned hostnames instead of falling back to GaiResolver"
        );
        assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

        // Literal-IP client (`pinned_addrs: None`) dials literal IPs directly and refuses domains.
        let literal_client = build_pinned_http_client(false, None).unwrap();
        let literal_ok = literal_client
            .get(format!("http://{addr}/ok"))
            .send()
            .await
            .unwrap();
        assert_eq!(literal_ok.status(), StatusCode::OK);
        assert_eq!(ok_hits.load(Ordering::SeqCst), 2);
        assert!(
            literal_client
                .get(format!("http://localhost:{}/ok", addr.port()))
                .send()
                .await
                .is_err(),
            "literal-IP client must refuse domain lookups"
        );
        assert_eq!(ok_hits.load(Ordering::SeqCst), 2);

        // `Policy::none()` refuses to follow relative 302 redirects.
        let redirect_url = format!("http://pinned-webhook.invalid:{}/redirect", addr.port());
        let redirect_response = client.get(redirect_url).send().await.unwrap();
        assert_eq!(redirect_response.status(), StatusCode::FOUND);
        assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

        // End-to-end `resolve_and_validate_http_url_with_lookup` -> `target.build_client()` must
        // refuse cross-host 302 redirects to both `127.0.0.1` and `169.254.169.254`.
        for path in ["/redirect-loopback", "/redirect-metadata"] {
            let target = resolve_and_validate_http_url_with_lookup(
                &format!("http://localhost:{}{path}", addr.port()),
                HttpGuardPolicy {
                    allow_loopback: true,
                },
                |_host, _port| async move { Ok(vec![addr]) },
            )
            .await
            .unwrap();
            let resp = target
                .build_client()
                .unwrap()
                .get(target.url().clone())
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FOUND,
                "expected 302 not to be followed for {path}"
            );
        }
        assert_eq!(
            trap_hits.load(Ordering::SeqCst),
            0,
            "cross-host 302 redirect to loopback listener must never be followed"
        );

        server.abort();
        trap_server.abort();
    }

    #[tokio::test]
    async fn pinned_http_client_ignores_env_proxies() {
        const CHILD_ENV: &str = "OPEN_COMPLIANCE_NET_GUARD_PROXY_CHILD_TARGETS";
        if let Ok(raw_targets) = std::env::var(CHILD_ENV) {
            let (http_target_str, https_target_str) = raw_targets
                .split_once(',')
                .expect("child target env format");
            let http_target: SocketAddr = http_target_str.parse().unwrap();
            let https_target: SocketAddr = https_target_str.parse().unwrap();

            // 1. Plain HTTP pinned request must reach the pinned target directly, ignoring
            //    `HTTP_PROXY` / `ALL_PROXY`.
            let http_client =
                build_pinned_http_client(false, Some(("pinned-http.invalid", &[http_target])))
                    .unwrap();
            let resp = http_client
                .get(format!(
                    "http://pinned-http.invalid:{}/ok",
                    http_target.port()
                ))
                .send()
                .await
                .expect("pinned HTTP client must bypass HTTP_PROXY and reach pinned target");
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "direct-pinned-ok");

            // 2. HTTPS pinned request must connect directly to `https_target` (triggering TLS
            //    handshake failure against the plain TCP listener) rather than sending CONNECT to
            //    `HTTPS_PROXY` / `ALL_PROXY`.
            let https_client =
                build_pinned_http_client(true, Some(("pinned-https.invalid", &[https_target])))
                    .unwrap();
            let https_res = https_client
                .get(format!(
                    "https://pinned-https.invalid:{}/hook",
                    https_target.port()
                ))
                .send()
                .await;
            assert!(
                https_res.is_err(),
                "plain TCP listener cannot complete TLS handshake"
            );
            return;
        }

        let http_target_hits = Arc::new(AtomicUsize::new(0));
        let http_target_hits_handler = Arc::clone(&http_target_hits);
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_app = Router::new().route(
            "/ok",
            get(move || {
                let hits = Arc::clone(&http_target_hits_handler);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "direct-pinned-ok"
                }
            }),
        );
        let http_server = tokio::spawn(async move {
            axum::serve(http_listener, http_app).await.unwrap();
        });

        let https_target_hits = Arc::new(AtomicUsize::new(0));
        let https_target_hits_task = Arc::clone(&https_target_hits);
        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let https_server = tokio::spawn(async move {
            while let Ok((stream, _)) = https_listener.accept().await {
                https_target_hits_task.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });

        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_task = Arc::clone(&proxy_hits);
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_server = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Ok((mut stream, _)) = proxy_listener.accept().await {
                proxy_hits_task.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let current_exe = std::env::current_exe().unwrap();
        let test_module = module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, rest)| rest);
        let test_name = format!("{test_module}::pinned_http_client_ignores_env_proxies");
        let proxy_url = format!("http://{proxy_addr}");
        let targets_env = format!("{http_addr},{https_addr}");

        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(current_exe)
                .args(["--exact", &test_name, "--nocapture"])
                .env(CHILD_ENV, targets_env)
                .env("HTTP_PROXY", &proxy_url)
                .env("HTTPS_PROXY", &proxy_url)
                .env("ALL_PROXY", &proxy_url)
                .env("http_proxy", &proxy_url)
                .env("https_proxy", &proxy_url)
                .env("all_proxy", &proxy_url)
                .env_remove("NO_PROXY")
                .env_remove("no_proxy")
                .output()
        })
        .await
        .unwrap()
        .unwrap();

        http_server.abort();
        https_server.abort();
        proxy_server.abort();

        assert!(
            output.status.success(),
            "proxy-isolation child test failed (proxy_hits={}, http_hits={}, https_hits={}):\nstdout: {}\nstderr: {}",
            proxy_hits.load(Ordering::SeqCst),
            http_target_hits.load(Ordering::SeqCst),
            https_target_hits.load(Ordering::SeqCst),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "pinned client must never contact HTTP_PROXY / HTTPS_PROXY / ALL_PROXY"
        );
        assert_eq!(http_target_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            https_target_hits.load(Ordering::SeqCst),
            1,
            "pinned HTTPS client must dial the pinned SocketAddr directly instead of HTTPS_PROXY"
        );
    }

    #[tokio::test]
    async fn lookup_host_addrs_timeout_maps_to_dns_lookup_failed() {
        let timed_out = lookup_host_addrs_with_timeout(
            Duration::from_millis(10),
            std::future::pending::<io::Result<Vec<SocketAddr>>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(timed_out.kind(), io::ErrorKind::TimedOut);

        let guard_err = resolve_and_validate_destination_url_with_lookup(
            DestinationKind::Webhook,
            "https://hooks.acme.invalid/notify",
            |_host, _port| async move {
                lookup_host_addrs_with_timeout(
                    Duration::from_millis(10),
                    std::future::pending::<io::Result<Vec<SocketAddr>>>(),
                )
                .await
            },
        )
        .await;
        assert_eq!(guard_err, Err(NetGuardError::DnsLookupFailed));
    }

    #[tokio::test]
    async fn ui_smtp_validation_enforces_security_ports_hostnames_and_public_dns() {
        assert_eq!(UI_SMTP_ALLOWED_PORTS, [465, 587, 2525]);

        // Plaintext security is refused on all allowed ports without calling DNS.
        for port in UI_SMTP_ALLOWED_PORTS {
            let err = resolve_and_validate_ui_smtp_with_lookup(
                "smtp.postmarkapp.com",
                port,
                SmtpSecurity::Plaintext,
                |_host, _port| async move {
                    panic!("DNS lookup must not run for plaintext SMTP");
                },
            )
            .await;
            assert_eq!(err, Err(NetGuardError::PlaintextSmtpDisallowed));
        }

        // Non-submission ports are refused without calling DNS.
        for bad_port in [0, 25, 80, 443, 5432, 6379, 8080, 2526] {
            let err = resolve_and_validate_ui_smtp_with_lookup(
                "smtp.postmarkapp.com",
                bad_port,
                SmtpSecurity::Starttls,
                |_host, _port| async move {
                    panic!("DNS lookup must not run for disallowed port {bad_port}");
                },
            )
            .await;
            assert_eq!(err, Err(NetGuardError::DisallowedSmtpPort(bad_port)));
        }

        // Disallowed hostnames and literal non-public IPs are refused without calling DNS.
        for bad_host in [
            "localhost",
            "localhost.",
            "mail.localhost",
            "relay.local",
            "relay.local.",
            "smtp.internal",
            "metadata.google.internal",
            "postgres",
            "mail",
        ] {
            let err = resolve_and_validate_ui_smtp_with_lookup(
                bad_host,
                587,
                SmtpSecurity::Starttls,
                |_host, _port| async move {
                    panic!("DNS lookup must not run for disallowed host {bad_host}");
                },
            )
            .await;
            assert_eq!(
                err,
                Err(NetGuardError::DisallowedHost),
                "expected DisallowedHost for {bad_host}"
            );
        }

        for private_ip in [
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0251.0376.0251.0376",
            "0x7f000001",
            "0x7f.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.88.99.1",
            "192.168.1.1",
            "::1",
            "[::1]",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "5f00::1",
            "fe00::1",
            "2001:30::1",
            "fc00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "[::ffff:169.254.169.254]",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::93.184.216.34",
        ] {
            let err = resolve_and_validate_ui_smtp_with_lookup(
                private_ip,
                587,
                SmtpSecurity::Starttls,
                |_host, _port| async move {
                    panic!("DNS lookup must not run for non-public IP {private_ip}");
                },
            )
            .await;
            assert_eq!(
                err,
                Err(NetGuardError::NonPublicIp),
                "expected NonPublicIp for {private_ip}"
            );
        }

        for malformed in [
            "",
            "   ",
            "smtp.postmarkapp.com:587",
            "user@smtp.postmarkapp.com",
            "smtp.postmarkapp.com/relay",
            "smtp.postmarkapp.com\r\n",
            "smtp .postmarkapp.com",
            "fe80::1%eth0",
            ".postmarkapp.com",
            "smtp..postmarkapp.com",
            "smtp.postmarkapp.com..",
            "0177.0.0.08",
        ] {
            assert_eq!(
                validate_ui_smtp_config(malformed, 587, SmtpSecurity::Starttls),
                Err(NetGuardError::InvalidHost),
                "expected InvalidHost for {malformed:?}"
            );
        }

        // DNS returning empty or any non-public IP is rejected.
        assert_eq!(
            resolve_and_validate_ui_smtp_with_lookup(
                "smtp.acme.invalid",
                587,
                SmtpSecurity::Starttls,
                |_host, _port| async move { Ok(Vec::new()) },
            )
            .await,
            Err(NetGuardError::NoResolvedAddresses)
        );
        let mixed_smtp_addrs = vec![
            sock("93.184.216.34", 465),
            sock("::ffff:169.254.169.254", 465),
            sock("10.0.0.1", 465),
        ];
        assert_eq!(
            resolve_and_validate_ui_smtp_with_lookup(
                "smtp.acme.invalid",
                465,
                SmtpSecurity::Tls,
                |_host, _port| async move { Ok(mixed_smtp_addrs) },
            )
            .await,
            Err(NetGuardError::ResolvedToNonPublicIp)
        );

        // Allowed ports + TLS / STARTTLS + public DNS resolution succeed, normalizing case and
        // stripping a single trailing dot.
        assert_eq!(
            validate_ui_smtp_config("SMTP.PostmarkApp.COM.", 587, SmtpSecurity::Starttls),
            Ok("smtp.postmarkapp.com".to_owned())
        );
        assert_eq!(
            validate_ui_smtp_config("64:ff9b::93.184.216.34", 587, SmtpSecurity::Starttls),
            Ok("64:ff9b::5db8:d822".to_owned())
        );
        for (port, security) in [
            (465, SmtpSecurity::Tls),
            (587, SmtpSecurity::Starttls),
            (2525, SmtpSecurity::Starttls),
        ] {
            let expected_addr = sock("93.184.216.34", port);
            let validated = resolve_and_validate_ui_smtp_with_lookup(
                "SMTP.PostmarkApp.COM.",
                port,
                security,
                |resolved_host, resolved_port| async move {
                    assert_eq!(resolved_host, "smtp.postmarkapp.com");
                    assert_eq!(resolved_port, port);
                    Ok(vec![expected_addr])
                },
            )
            .await
            .unwrap();
            assert_eq!(validated.tls_server_name(), "smtp.postmarkapp.com");
            assert_eq!(validated.port(), port);
            assert_eq!(validated.security(), security);
            assert_eq!(validated.pinned_addrs(), &[expected_addr]);
        }
    }

    #[tokio::test]
    async fn validated_smtp_target_connects_directly_to_pinned_addr_without_dns() {
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_task = Arc::clone(&accepted);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted_task.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });

        // `.invalid` cannot be resolved by DNS; succeeding proves `connect_tcp` dials the
        // pre-validated `pinned_addrs` directly rather than re-resolving `tls_server_name`.
        let target = ValidatedSmtpTarget {
            tls_server_name: "smtp.rebind.invalid".to_owned(),
            port: listener_addr.port(),
            security: SmtpSecurity::Starttls,
            pinned_addrs: vec![listener_addr],
        };
        let (dialled_addr, stream) = target.connect_tcp().await.unwrap();
        assert_eq!(dialled_addr, listener_addr);
        assert_eq!(stream.peer_addr().unwrap(), listener_addr);
        assert_eq!(target.tls_server_name(), "smtp.rebind.invalid");
        drop(stream);

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        server.abort();
    }
}
