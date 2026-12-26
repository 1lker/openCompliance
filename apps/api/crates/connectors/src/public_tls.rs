//! One TLS handshake with a public website on port 443, judged against the public web roots. The
//! outbound guard checks the addresses first, so a name that leads to a private, loopback or
//! otherwise non-public address is never contacted. Only TLS 1.2 and 1.3 are offered, so a server
//! that speaks nothing newer fails the handshake.
//!
//! The vendors' public signals and the Websites connector both read a website through it.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use chrono::{DateTime, Utc};
use open_compliance_core::net_guard::{self, HttpGuardPolicy, NetGuardError};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, ProtocolVersion,
    RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_cert::{Certificate, der::Decode};

/// How long the connection and handshake may take together.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(10);

/// Resolves a host name to socket addresses. Injected so tests never use the system resolver.
pub type Lookup = Arc<
    dyn Fn(
            String,
            u16,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static>>
        + Send
        + Sync,
>;

/// The operating system's address lookup.
pub fn system_lookup() -> Lookup {
    Arc::new(|host, port| {
        Box::pin(async move {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(Iterator::collect)
        })
    })
}

/// The dates of the certificate a website served, trusted or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// What a website answered on port 443.
#[derive(Clone, Debug)]
pub struct Handshake {
    /// The address that answered.
    pub address: SocketAddr,
    /// The dates of the certificate it served, when it served one that could be read.
    pub certificate: Option<Validity>,
    /// The protocol both sides agreed on, or why there was no trusted connection.
    pub result: Result<ProtocolVersion, Refusal>,
}

/// Why a website that answered did not serve a trusted connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Expired,
    NotValidYet,
    WrongName,
    Revoked,
    /// Not issued by a publicly trusted authority, or served without the whole chain.
    Untrusted,
    /// No TLS 1.2 or TLS 1.3 connection.
    NoModernProtocol,
    Failed,
}

/// Why a website could not be read. It says nothing about the website.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    Guard(NetGuardError),
    TimedOut,
    Unreachable,
}

/// The addresses the outbound guard admits for `host` on `port`.
pub async fn public_addresses(
    host: &str,
    port: u16,
    lookup: &Lookup,
) -> Result<Vec<SocketAddr>, NetGuardError> {
    let target = net_guard::resolve_and_validate_http_url_with_lookup(
        &format!("https://{host}:{port}/"),
        HttpGuardPolicy::default(),
        |host, port| lookup(host, port),
    )
    .await?;
    target
        .pinned_addrs()
        .map(|(_, addresses)| addresses.to_vec())
        .ok_or(NetGuardError::NoResolvedAddresses)
}

/// The authorities browsers trust.
pub fn public_roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

/// Connects to the website through the addresses the guard admits.
pub async fn handshake(
    host: &str,
    lookup: &Lookup,
    roots: RootCertStore,
) -> Result<Handshake, Unread> {
    let addresses = public_addresses(host, HTTPS_PORT, lookup)
        .await
        .map_err(Unread::Guard)?;
    handshake_at(host, &addresses, roots).await
}

/// The port websites serve TLS on.
pub const HTTPS_PORT: u16 = 443;

/// Connects to `host` at the first of `addresses` that answers. The caller has checked them.
pub async fn handshake_at(
    host: &str,
    addresses: &[SocketAddr],
    roots: RootCertStore,
) -> Result<Handshake, Unread> {
    let name = ServerName::try_from(host.to_owned())
        .map_err(|_| Unread::Guard(NetGuardError::InvalidHost))?;
    let provider = open_compliance_core::tls_provider();
    let trust = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .map_err(|_| Unread::Unreachable)?;
    let seen = Arc::new(Seen {
        trust,
        certificate: Mutex::new(None),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Unread::Unreachable)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&seen) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let connect = async {
        for &address in addresses {
            let Ok(tcp) = TcpStream::connect(address).await else {
                continue;
            };
            return Some((address, connector.connect(name.clone(), tcp).await));
        }
        None
    };
    let (address, answer) = tokio::time::timeout(HANDSHAKE_BUDGET, connect)
        .await
        .map_err(|_| Unread::TimedOut)?
        .ok_or(Unread::Unreachable)?;
    let result = match answer {
        Ok(stream) => match stream.get_ref().1.protocol_version() {
            Some(version) => Ok(version),
            None => Err(Refusal::Failed),
        },
        Err(error) => Err(refusal(&error).ok_or(Unread::Unreachable)?),
    };
    let certificate = *seen
        .certificate
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Ok(Handshake {
        address,
        certificate,
        result,
    })
}

/// What a failed handshake says about the website: a certificate or protocol the server chose. None
/// for a connection that never got that far.
fn refusal(error: &io::Error) -> Option<Refusal> {
    let tls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TlsError>())?;
    Some(match tls {
        TlsError::InvalidCertificate(reason) => match reason {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => Refusal::Expired,
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                Refusal::NotValidYet
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                Refusal::WrongName
            }
            CertificateError::Revoked => Refusal::Revoked,
            _ => Refusal::Untrusted,
        },
        TlsError::PeerIncompatible(_)
        | TlsError::AlertReceived(_)
        | TlsError::InappropriateHandshakeMessage { .. } => Refusal::NoModernProtocol,
        _ => Refusal::Failed,
    })
}

/// Judges a certificate exactly as the public web roots do, and keeps its dates, which a refused
/// handshake does not give.
#[derive(Debug)]
struct Seen {
    trust: Arc<WebPkiServerVerifier>,
    certificate: Mutex<Option<Validity>>,
}

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        *self
            .certificate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = validity(end_entity.as_ref());
        self.trust
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.trust
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.trust
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust.supported_verify_schemes()
    }
}

fn validity(der: &[u8]) -> Option<Validity> {
    let certificate = Certificate::from_der(der).ok()?;
    let dates = certificate.tbs_certificate().validity();
    let at = |seconds: u64| DateTime::from_timestamp(i64::try_from(seconds).ok()?, 0);
    Some(Validity {
        not_before: at(dates.not_before.to_unix_duration().as_secs())?,
        not_after: at(dates.not_after.to_unix_duration().as_secs())?,
    })
}

/// The protocol as people name it.
pub fn protocol_name(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_3 => "TLS 1.3".to_owned(),
        ProtocolVersion::TLSv1_2 => "TLS 1.2".to_owned(),
        other => format!("{other:?}"),
    }
}
