use std::{io, net::SocketAddr, sync::Arc};

use chrono::{DateTime, TimeDelta, Utc};
use rustls::{
    CertificateError, ClientConfig, Error as TlsError, NamedGroup, RootCertStore,
    pki_types::{IpAddr, ServerName},
};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Host, Url};
use x509_cert::{Certificate, der::Decode};

use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

use super::{Probe, ProbeId, Status, Threshold};

const UNREACHABLE: &str = "The HTTPS endpoint could not be reached from this host. Check APP_ORIGIN, DNS, the firewall and that the reverse proxy is running.";

/// Keep the key exchange warning independent of certificate expiry and its threshold.
#[derive(Debug, Serialize)]
pub(super) struct KeyExchange {
    group: &'static str,
    status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

impl From<NamedGroup> for KeyExchange {
    fn from(group: NamedGroup) -> Self {
        let hybrid = matches!(
            group,
            NamedGroup::X25519MLKEM768
                | NamedGroup::secp256r1MLKEM768
                | NamedGroup::secp384r1MLKEM1024
        );
        Self {
            group: group.as_str().unwrap_or("unknown"),
            status: if hybrid { Status::Ok } else { Status::Warning },
            hint: (!hybrid).then_some(
                "The endpoint negotiated a non-hybrid group. Check TLS 1.3 and X25519MLKEM768 support at the proxy, ingress or CDN.",
            ),
        }
    }
}

/// Connects to the configured origin, validates its certificate chain against the public web
/// roots and reports when the served certificate expires.
pub(super) async fn certificate(origin: &str, warning_days: Threshold) -> Probe {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    certificate_trusting(origin, warning_days, roots).await
}

pub(super) async fn certificate_trusting(
    origin: &str,
    warning_days: Threshold,
    roots: RootCertStore,
) -> Probe {
    let Ok(url) = Url::parse(origin) else {
        return Probe::failed(
            ProbeId::TlsCertificate,
            "invalid_origin",
            "APP_ORIGIN is not a valid URL. Set it to the HTTPS address users open.",
        );
    };
    if url.scheme() != "https" {
        return Probe::skipped(
            ProbeId::TlsCertificate,
            "origin_not_https",
            "The origin uses plain HTTP, so there is no certificate to check. Shared workspaces must be served over HTTPS.",
        );
    }
    let Some((name, address)) = endpoint(&url) else {
        return Probe::failed(
            ProbeId::TlsCertificate,
            "invalid_origin",
            "APP_ORIGIN is not a valid URL. Set it to the HTTPS address users open.",
        );
    };
    let Ok(config) = ClientConfig::builder_with_provider(open_compliance_core::tls_provider())
        .with_safe_default_protocol_versions()
    else {
        return Probe::failed(ProbeId::TlsCertificate, "tls_unavailable", UNREACHABLE);
    };
    let connector = TlsConnector::from(Arc::new(
        config.with_root_certificates(roots).with_no_client_auth(),
    ));
    let handshake = async {
        let tcp = match address {
            Address::Socket(address) => TcpStream::connect(address).await?,
            Address::Domain(host, port) => TcpStream::connect((host.as_str(), port)).await?,
        };
        connector.connect(name, tcp).await
    };
    match tokio::time::timeout(REQUEST_TIMEOUT, handshake).await {
        Err(_) => Probe::failed(ProbeId::TlsCertificate, "endpoint_unreachable", UNREACHABLE),
        Ok(Err(error)) => handshake_failure(&error),
        Ok(Ok(stream)) => {
            let leaf = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(|der| expiry(der.as_ref()));
            let mut probe = match leaf {
                Some(expires_at) => assess(expires_at, warning_days),
                None => Probe::failed(
                    ProbeId::TlsCertificate,
                    "certificate_unreadable",
                    "The endpoint served a certificate this check could not read. Reissue the certificate from your certificate authority.",
                ),
            };
            probe.key_exchange = stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name());
            probe
        }
    }
}

enum Address {
    Socket(SocketAddr),
    Domain(String, u16),
}

fn endpoint(url: &Url) -> Option<(ServerName<'static>, Address)> {
    let port = url.port_or_known_default()?;
    match url.host()? {
        Host::Domain(domain) => Some((
            ServerName::try_from(domain.to_owned()).ok()?,
            Address::Domain(domain.to_owned(), port),
        )),
        Host::Ipv4(ip) => Some((
            ServerName::IpAddress(IpAddr::from(ip)),
            Address::Socket(SocketAddr::new(ip.into(), port)),
        )),
        Host::Ipv6(ip) => Some((
            ServerName::IpAddress(IpAddr::from(ip)),
            Address::Socket(SocketAddr::new(ip.into(), port)),
        )),
    }
}

fn expiry(der: &[u8]) -> Option<DateTime<Utc>> {
    let certificate = Certificate::from_der(der).ok()?;
    let not_after = certificate.tbs_certificate().validity().not_after;
    DateTime::from_timestamp(
        i64::try_from(not_after.to_unix_duration().as_secs()).ok()?,
        0,
    )
}

fn handshake_failure(error: &io::Error) -> Probe {
    let tls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TlsError>());
    match tls {
        Some(TlsError::InvalidCertificate(reason)) => match reason {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => Probe::failed(
                ProbeId::TlsCertificate,
                "certificate_expired",
                "The certificate has expired. Renew it at your certificate authority and reload the reverse proxy.",
            ),
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                Probe::failed(
                    ProbeId::TlsCertificate,
                    "certificate_not_yet_valid",
                    "The certificate is not valid yet. Check the host clock and the certificate's start date.",
                )
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                Probe::failed(
                    ProbeId::TlsCertificate,
                    "certificate_name_mismatch",
                    "The certificate does not cover the host in APP_ORIGIN. Reissue it for that name.",
                )
            }
            _ => Probe::failed(
                ProbeId::TlsCertificate,
                "certificate_untrusted",
                "The certificate chain is not trusted. Serve the full chain from a public certificate authority, including intermediates.",
            ),
        },
        Some(_) => Probe::failed(
            ProbeId::TlsCertificate,
            "tls_handshake_failed",
            "The TLS handshake failed. Check the reverse proxy's TLS settings and that it serves HTTPS on this port.",
        ),
        None => Probe::failed(ProbeId::TlsCertificate, "endpoint_unreachable", UNREACHABLE),
    }
}

/// Reports a certificate that is still valid, warning when it expires inside the window.
fn assess(expires_at: DateTime<Utc>, warning_days: Threshold) -> Probe {
    let remaining = expires_at - Utc::now();
    let mut probe = match warning_days {
        Threshold::Invalid => Probe::failed(
            ProbeId::TlsCertificate,
            "invalid_setting",
            "Set OPEN_COMPLIANCE_PREFLIGHT_TLS_WARNING_DAYS to a whole number of days.",
        ),
        Threshold::Value(days) => {
            let window = i64::try_from(days).ok().and_then(TimeDelta::try_days);
            if window.is_none_or(|window| remaining <= window) {
                Probe::warning(
                    ProbeId::TlsCertificate,
                    "certificate_expires_soon",
                    "The certificate expires inside the warning window. Renew it and reload the reverse proxy.",
                )
            } else {
                Probe::ok(ProbeId::TlsCertificate, "certificate_valid")
            }
        }
        Threshold::Unset => Probe::ok(ProbeId::TlsCertificate, "certificate_valid").with_hint(
            "No warning window is set, so the expiry date is shown for information. Set OPEN_COMPLIANCE_PREFLIGHT_TLS_WARNING_DAYS to be warned before it passes.",
        ),
    };
    probe.expires_at = Some(expires_at);
    probe
}
