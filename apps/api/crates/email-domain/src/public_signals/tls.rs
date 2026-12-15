//! The TLS a domain's website serves: one handshake on port 443 against the public web roots,
//! through addresses the outbound guard checked. Only TLS 1.2 and 1.3 are offered, so a server
//! that speaks nothing newer fails the handshake.

use std::{io, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_core::net_guard::{self, HttpGuardPolicy};
use rustls::{
    CertificateError, ClientConfig, Error as TlsError, ProtocolVersion, RootCertStore,
    crypto::ring, pki_types::ServerName,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_cert::{Certificate, der::Decode};

use super::{Lookup, SignalState, TlsSignal, guard_problem};

/// How long the connection and handshake may take together.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(10);

const UNREACHABLE: &str = "The website on port 443 could not be reached.";

pub(super) async fn read(domain: &str, lookup: &Lookup) -> TlsSignal {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    read_trusting(domain, lookup, roots).await
}

pub(super) async fn read_trusting(
    domain: &str,
    lookup: &Lookup,
    roots: RootCertStore,
) -> TlsSignal {
    let target = match net_guard::resolve_and_validate_http_url_with_lookup(
        &format!("https://{domain}/"),
        HttpGuardPolicy::default(),
        |host, port| lookup(host, port),
    )
    .await
    {
        Ok(target) => target,
        Err(error) => return unknown(guard_problem(error)),
    };
    let Some((_, addrs)) = target.pinned_addrs() else {
        return unknown(guard_problem(net_guard::NetGuardError::NoResolvedAddresses));
    };
    let Ok(name) = ServerName::try_from(domain.to_owned()) else {
        return unknown(guard_problem(net_guard::NetGuardError::InvalidHost));
    };
    // rustls 0.23.48 deprecated the ring provider; Open Compliance builds on ring.
    #[allow(deprecated)]
    let Ok(config) = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
    else {
        return unknown(UNREACHABLE.to_owned());
    };
    let connector = TlsConnector::from(Arc::new(
        config.with_root_certificates(roots).with_no_client_auth(),
    ));
    let addrs = addrs.to_vec();
    let handshake = async {
        let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no address");
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(tcp) => return connector.connect(name.clone(), tcp).await,
                Err(error) => last = error,
            }
        }
        Err(last)
    };
    match tokio::time::timeout(HANDSHAKE_BUDGET, handshake).await {
        Err(_) => unknown("The TLS handshake timed out.".to_owned()),
        Ok(Err(error)) => failure(&error),
        Ok(Ok(stream)) => {
            let connection = stream.get_ref().1;
            let protocol = connection.protocol_version().map(protocol_name);
            let expires_at = connection
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(|der| expiry(der.as_ref()));
            TlsSignal {
                state: SignalState::Met,
                protocol,
                certificate_expires_at: expires_at,
                problem: None,
            }
        }
    }
}

fn protocol_name(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_3 => "TLS 1.3".to_owned(),
        ProtocolVersion::TLSv1_2 => "TLS 1.2".to_owned(),
        other => format!("{other:?}"),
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

fn unknown(problem: String) -> TlsSignal {
    TlsSignal {
        state: SignalState::Unknown,
        protocol: None,
        certificate_expires_at: None,
        problem: Some(problem),
    }
}

fn not_met(problem: &str) -> TlsSignal {
    TlsSignal {
        state: SignalState::NotMet,
        protocol: None,
        certificate_expires_at: None,
        problem: Some(problem.to_owned()),
    }
}

/// A failed handshake: a certificate or protocol the server chose is not met; a connection that
/// never got that far is unknown.
fn failure(error: &io::Error) -> TlsSignal {
    let tls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TlsError>());
    match tls {
        Some(TlsError::InvalidCertificate(reason)) => not_met(match reason {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                "The certificate has expired."
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "The certificate is not valid yet."
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "The certificate does not cover this domain."
            }
            CertificateError::Revoked => "The certificate is revoked.",
            _ => "The certificate is not issued by a publicly trusted authority.",
        }),
        Some(
            TlsError::PeerIncompatible(_)
            | TlsError::AlertReceived(_)
            | TlsError::InappropriateHandshakeMessage { .. },
        ) => not_met("The server offers no TLS 1.2 or TLS 1.3 connection."),
        Some(_) => not_met("The TLS handshake failed."),
        None => unknown(UNREACHABLE.to_owned()),
    }
}
