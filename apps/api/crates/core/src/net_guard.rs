//! Shared outbound SSRF guard for HTTP downloads, notification destinations, and UI-configured
//! SMTP relays.
//!
//! Enforces scheme, hostname, public-IP, DNS resolution, DNS pinning (`resolve_to_addrs`), and
//! redirect disabling (`reqwest::redirect::Policy::none()`) using the workspace's existing
//! outbound timeouts ([`CONNECT_TIMEOUT`] and [`REQUEST_TIMEOUT`]).

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::Client;
use reqwest::redirect::Policy;
use url::{Host, Url};

use crate::oidc_provider::{CONNECT_TIMEOUT, REQUEST_TIMEOUT};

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedHttpTarget {
    url: Url,
    pinned_addrs: Option<(String, Vec<SocketAddr>)>,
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

    /// Builds an outbound `reqwest::Client` pinned to the validated addresses, with redirects
    /// disabled (`Policy::none()`), `https_only` matching the validated URL scheme, and shared
    /// connect/request timeouts.
    pub fn build_client(&self) -> Result<Client, NetGuardError> {
        build_pinned_http_client(self.url.scheme() == "https", self.pinned_addrs())
    }
}

/// Validated workspace UI-configured SMTP target with resolved public socket addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSmtpTarget {
    host: String,
    port: u16,
    security: SmtpSecurity,
    resolved_addrs: Vec<SocketAddr>,
}

impl ValidatedSmtpTarget {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn security(&self) -> SmtpSecurity {
        self.security
    }

    pub fn resolved_addrs(&self) -> &[SocketAddr] {
        &self.resolved_addrs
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
/// benchmarking, documentation, multicast, reserved, or special-purpose IPv4 or IPv6 range.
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
    let is_benchmarking = octets[0] == 198 && (octets[1] & 0b1111_1110) == 18;
    let is_reserved = octets[0] >= 240;

    is_this_network
        || v4.is_private()
        || is_cgnat
        || v4.is_loopback()
        || v4.is_link_local()
        || is_ietf_protocol
        || v4.is_documentation()
        || is_benchmarking
        || v4.is_multicast()
        || is_reserved
        || v4.is_unspecified()
        || v4.is_broadcast()
}

fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }

    let segments = v6.segments();
    let is_ipv4_compatible = matches!(segments, [0, 0, 0, 0, 0, 0, _, _]);
    let is_ipv4_translated = matches!(segments, [0, 0, 0, 0, 0xffff, 0, _, _]);
    let is_discard = matches!(segments, [0x0100, 0, 0, 0, _, _, _, _]);
    let is_local_nat64 = matches!(segments, [0x0064, 0xff9b, 0x0001, ..]);
    let nat64_ip = ipv4_from_segments(segments[6], segments[7]);
    let is_non_public_nat64 = segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2..6] == [0, 0, 0, 0]
        && is_non_public_ipv4(nat64_ip);
    let is_teredo = segments[0] == 0x2001 && segments[1] == 0x0000;
    let is_benchmarking = segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000;
    let is_orchid = segments[0] == 0x2001 && matches!(segments[1] & 0xfff0, 0x0010 | 0x0020);
    let is_doc_2001 = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_doc_3fff = segments[0] == 0x3fff && (segments[1] & 0xf000) == 0x0000;
    let ip_6to4 = ipv4_from_segments(segments[1], segments[2]);
    let is_non_public_6to4 = segments[0] == 0x2002 && is_non_public_ipv4(ip_6to4);
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0;

    v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || is_ipv4_compatible
        || is_ipv4_translated
        || is_discard
        || is_local_nat64
        || is_non_public_nat64
        || is_teredo
        || is_benchmarking
        || is_orchid
        || is_doc_2001
        || is_doc_3fff
        || is_non_public_6to4
        || is_unique_local
        || is_link_local
        || is_site_local
}

/// Builds a `reqwest::Client` with redirects disabled (`Policy::none()`), shared connect and
/// request timeouts ([`CONNECT_TIMEOUT`], [`REQUEST_TIMEOUT`]), and optional DNS pinning via
/// [`reqwest::ClientBuilder::resolve_to_addrs`].
pub fn build_pinned_http_client(
    https_only: bool,
    pinned_addrs: Option<(&str, &[SocketAddr])>,
) -> Result<Client, NetGuardError> {
    let mut builder = Client::builder()
        .https_only(https_only)
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent("Open Compliance");
    if let Some((host, addrs)) = pinned_addrs {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder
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
            host: v4.to_string(),
            port,
            security,
            resolved_addrs: vec![SocketAddr::new(IpAddr::V4(v4), port)],
        }),
        Host::Ipv6(v6) => Ok(ValidatedSmtpTarget {
            host: v6.to_string(),
            port,
            security,
            resolved_addrs: vec![SocketAddr::new(IpAddr::V6(v6), port)],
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
                host: domain,
                port,
                security,
                resolved_addrs: resolved,
            })
        }
    }
}

async fn lookup_host_addrs(host: String, port: u16) -> io::Result<Vec<SocketAddr>> {
    let addrs = tokio::net::lookup_host((host.as_str(), port)).await?;
    Ok(addrs.collect())
}

fn parse_and_validate_http_url(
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
    if parsed.port_or_known_default().is_none() {
        return Err(NetGuardError::MissingPort);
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

async fn resolve_parsed_http_url<F, Fut>(
    parsed: Url,
    policy: HttpGuardPolicy,
    lookup: F,
) -> Result<ValidatedHttpTarget, NetGuardError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let port = parsed
        .port_or_known_default()
        .ok_or(NetGuardError::MissingPort)?;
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
    match &parsed {
        Host::Ipv4(ip) => {
            if is_non_public_ipv4(*ip) {
                return Err(NetGuardError::NonPublicIp);
            }
        }
        Host::Ipv6(ip) => {
            if is_non_public_ipv6(*ip) {
                return Err(NetGuardError::NonPublicIp);
            }
        }
        Host::Domain(domain) => {
            validate_domain_name(domain, false)?;
        }
    }
    Ok(parsed)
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
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.255",
            "192.0.3.0",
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
            // Unspecified, loopback, deprecated IPv4-compatible (::/96)
            "::",
            "::1",
            "::169.254.169.254",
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
            // Documentation and special-purpose non-global ranges
            "100::",
            "100::1",
            "64:ff9b:1::1",
            "64:ff9b::169.254.169.254",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
            "3fff::1",
            "3fff:0fff::1",
            // IPv4-mapped IPv6 (::ffff:0:0/96) wrapping non-public IPv4
            "::ffff:0.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:172.16.0.1",
            "::ffff:192.0.2.1",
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
            "2001:4860:4860::8888",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2620:fe::fe",
            "::ffff:1.1.1.1",
            "::ffff:93.184.216.34",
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
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.2.1",
            "[::1]",
            "[fc00::1]",
            "[fe80::1]",
            "[::ffff:169.254.169.254]",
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

        // Generic Webhook accepts any valid public HTTPS host.
        for valid_webhook in [
            "https://alerts.acme.example:8443/hooks/compliance",
            "https://93.184.216.34/hook",
        ] {
            assert!(
                validate_destination_url(DestinationKind::Webhook, valid_webhook).is_ok(),
                "expected valid webhook URL: {valid_webhook}"
            );
        }
    }

    #[tokio::test]
    async fn destination_dns_validation_rejects_empty_failed_and_any_non_public_ip() {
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
            vec![sock("::ffff:169.254.169.254", 443)],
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

        // All-public DNS resolution pins the validated addresses.
        let public_addrs = vec![
            sock("93.184.216.34", 443),
            sock("2606:2800:220:1:248:1893:25c8:1946", 443),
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
    async fn pinned_http_client_connects_via_resolve_to_addrs_and_does_not_follow_redirects() {
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits_handler = Arc::clone(&ok_hits);
        let secret_hits_handler = Arc::clone(&secret_hits);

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

        // `.invalid` never exists in DNS, so reaching `/ok` proves `resolve_to_addrs` pinning.
        let client =
            build_pinned_http_client(false, Some(("pinned-webhook.invalid", &[addr]))).unwrap();
        let ok_url = format!("http://pinned-webhook.invalid:{}/ok", addr.port());
        let ok_response = client.get(ok_url).send().await.unwrap();
        assert_eq!(ok_response.status(), StatusCode::OK);
        assert_eq!(ok_response.text().await.unwrap(), "pinned-ok");
        assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

        // `Policy::none()` refuses to follow 302 redirects to internal/loopback targets.
        let redirect_url = format!("http://pinned-webhook.invalid:{}/redirect", addr.port());
        let redirect_response = client.get(redirect_url).send().await.unwrap();
        assert_eq!(redirect_response.status(), StatusCode::FOUND);
        assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

        server.abort();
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
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "::1",
            "[::1]",
            "fc00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "[::ffff:169.254.169.254]",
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

        // Allowed ports + TLS / STARTTLS + public DNS resolution succeed.
        for (port, security) in [
            (465, SmtpSecurity::Tls),
            (587, SmtpSecurity::Starttls),
            (2525, SmtpSecurity::Starttls),
        ] {
            let expected_addr = sock("93.184.216.34", port);
            let validated = resolve_and_validate_ui_smtp_with_lookup(
                "SMTP.PostmarkApp.COM",
                port,
                security,
                |_host, resolved_port| async move {
                    assert_eq!(resolved_port, port);
                    Ok(vec![expected_addr])
                },
            )
            .await
            .unwrap();
            assert_eq!(validated.host(), "smtp.postmarkapp.com");
            assert_eq!(validated.port(), port);
            assert_eq!(validated.security(), security);
            assert_eq!(validated.resolved_addrs(), &[expected_addr]);
        }
    }
}
