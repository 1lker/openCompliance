//! Reads one website as a visitor meets it: a TLS handshake on port 443, two more that offer
//! nothing newer than TLS 1.1 and TLS 1.0, and one plain request on port 80.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use open_compliance_core::net_guard::{self, HttpGuardPolicy, NetGuardError};
use reqwest::{Url, header::LOCATION};
use rustls::RootCertStore;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::public_tls::{self, HTTPS_PORT, Handshake, Lookup, Unread};

/// How long looking up one host name may take.
const LOOKUP_BUDGET: Duration = Duration::from_secs(5);

/// How long one old-protocol handshake or the plain request may take, from connecting on.
const PROBE_BUDGET: Duration = Duration::from_secs(5);

/// The port websites answer unencrypted requests on.
pub(super) const HTTP_PORT: u16 = 80;

/// The longest host name DNS allows.
const NAME_MAX: usize = 253;

/// The host name a member typed, in the form it is stored and read in: lowercase, an international
/// name in its ASCII form. A pasted `https://` and a closing slash are taken off; an address with a
/// port or a path, an IP address and a name that is not public are refused.
pub fn host_name(typed: &str) -> Option<String> {
    let typed = typed.trim();
    let bare = ["https://", "http://"]
        .into_iter()
        .find_map(|scheme| {
            typed
                .get(..scheme.len())
                .filter(|start| start.eq_ignore_ascii_case(scheme))
                .map(|_| &typed[scheme.len()..])
        })
        .unwrap_or(typed);
    let bare = bare.strip_suffix('/').unwrap_or(bare);
    let bare = bare.strip_suffix('.').unwrap_or(bare);
    if bare.contains(['/', '\\', ':', '?', '#', '@', '%']) || bare.contains(char::is_whitespace) {
        return None;
    }
    let url = net_guard::parse_and_validate_http_url(
        &format!("https://{bare}/"),
        HttpGuardPolicy::default(),
    )
    .ok()?;
    let name = url.domain()?.to_owned();
    let labels = name.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    (name.len() <= NAME_MAX && labels).then_some(name)
}

/// What one website answered.
#[derive(Clone, Debug)]
pub struct Reading {
    pub https: Result<Handshake, Unread>,
    /// The answers to a handshake that offers nothing newer than TLS 1.1, and than TLS 1.0. None
    /// when the website could not be read on port 443 at all.
    pub outdated: Option<[(OutdatedTls, Probe); 2]>,
    pub http: Result<Plain, Unread>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutdatedTls {
    Tls11,
    Tls10,
}

impl OutdatedTls {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tls11 => "TLS 1.1",
            Self::Tls10 => "TLS 1.0",
        }
    }

    /// The version on the wire (RFC 4346 section 6.2.1 and RFC 2246 section 6.2.1).
    const fn wire(self) -> [u8; 2] {
        match self {
            Self::Tls11 => [3, 2],
            Self::Tls10 => [3, 1],
        }
    }
}

/// The answer to a handshake that offers only an outdated protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// The server agreed to this protocol.
    Accepted(OutdatedTls),
    /// The server ended the handshake.
    Refused,
    /// Nothing that says either.
    Unclear,
}

/// The first answer to a plain request on port 80. Its address and body are not kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plain {
    /// The connection was refused: nothing listens on the port, or a firewall on the way rejects it.
    Closed,
    /// Redirected to an address that is encrypted, or not.
    Redirect { status: u16, encrypted: bool },
    /// Any other answer.
    Answered { status: u16 },
}

/// Reads a website. Injected so that tests never contact one.
pub trait WebsiteReader: Send + Sync {
    /// `host` is a name [`host_name`] gave.
    fn read<'a>(&'a self, host: &'a str) -> Pin<Box<dyn Future<Output = Reading> + Send + 'a>>;
}

/// Reads websites on the public internet.
pub struct PublicReader {
    lookup: Lookup,
    roots: RootCertStore,
}

/// The reader the server uses: the system's address lookup and the authorities browsers trust.
pub fn public_reader() -> Arc<dyn WebsiteReader> {
    Arc::new(PublicReader {
        lookup: public_tls::system_lookup(),
        roots: public_tls::public_roots(),
    })
}

impl WebsiteReader for PublicReader {
    fn read<'a>(&'a self, host: &'a str) -> Pin<Box<dyn Future<Output = Reading> + Send + 'a>> {
        Box::pin(async move {
            // One lookup for every connection, so that a name which answers with another address the
            // next time cannot lead one of them elsewhere.
            let found = tokio::time::timeout(
                LOOKUP_BUDGET,
                public_tls::public_addresses(host, HTTPS_PORT, &self.lookup),
            )
            .await
            .unwrap_or(Err(NetGuardError::DnsLookupFailed));
            match found {
                Ok(addresses) => read_at(host, &addresses, HTTP_PORT, self.roots.clone()).await,
                Err(error) => Reading {
                    https: Err(Unread::Guard(error)),
                    outdated: None,
                    http: Err(Unread::Guard(error)),
                },
            }
        })
    }
}

/// Reads `host` at `addresses`, which the caller has checked. The old handshakes and the plain
/// request go to the address that answered the first handshake.
async fn read_at(
    host: &str,
    addresses: &[SocketAddr],
    http_port: u16,
    roots: RootCertStore,
) -> Reading {
    let https = public_tls::handshake_at(host, addresses, roots).await;
    let answered = https.as_ref().ok().map(|served| served.address);
    let plain_at: Vec<IpAddr> = match answered {
        Some(address) => vec![address.ip()],
        None => addresses.iter().map(SocketAddr::ip).collect(),
    };
    let outdated = async {
        let address = answered?;
        let (newer, older) = tokio::join!(
            probe(host, address, OutdatedTls::Tls11),
            probe(host, address, OutdatedTls::Tls10),
        );
        Some([(OutdatedTls::Tls11, newer), (OutdatedTls::Tls10, older)])
    };
    let (outdated, http) = tokio::join!(outdated, plain(host, &plain_at, http_port));
    Reading {
        https,
        outdated,
        http,
    }
}

/// One request for the start page. Redirects are not followed.
async fn plain(host: &str, addresses: &[IpAddr], port: u16) -> Result<Plain, Unread> {
    let addresses: Vec<SocketAddr> = addresses
        .iter()
        .map(|&address| SocketAddr::new(address, port))
        .collect();
    let client = net_guard::build_pinned_http_client(false, Some((host, &addresses)))
        .map_err(Unread::Guard)?;
    let page = Url::parse(&format!("http://{host}:{port}/")).map_err(|_| Unread::Unreachable)?;
    let answer = match client.get(page.clone()).timeout(PROBE_BUDGET).send().await {
        Ok(answer) => answer,
        Err(error) if refused_connection(&error) => return Ok(Plain::Closed),
        Err(error) if error.is_timeout() => return Err(Unread::TimedOut),
        Err(_) => return Err(Unread::Unreachable),
    };
    let status = answer.status().as_u16();
    if !REDIRECTS.contains(&status) {
        return Ok(Plain::Answered { status });
    }
    let target = answer
        .headers()
        .get(LOCATION)
        .and_then(|location| location.to_str().ok())
        .and_then(|location| page.join(location).ok());
    Ok(match target {
        Some(target) => Plain::Redirect {
            status,
            encrypted: target.scheme() == "https",
        },
        None => Plain::Answered { status },
    })
}

/// The statuses a browser follows to another address (RFC 9110 section 15.4).
const REDIRECTS: [u16; 5] = [301, 302, 303, 307, 308];

/// Whether the connection was refused, by the address or by a firewall on the way.
fn refused_connection(error: &reqwest::Error) -> bool {
    let mut source = std::error::Error::source(error);
    while let Some(inner) = source {
        if let Some(error) = inner.downcast_ref::<io::Error>()
            && error.kind() == io::ErrorKind::ConnectionRefused
        {
            return true;
        }
        source = inner.source();
    }
    false
}

/// Offers the server a handshake whose newest protocol is `offered`, and reads whether it agrees.
/// The connection ends there. The library that reads the certificate speaks nothing this old, so
/// the first message is written out here.
async fn probe(host: &str, address: SocketAddr, offered: OutdatedTls) -> Probe {
    let answer = tokio::time::timeout(PROBE_BUDGET, async {
        let mut stream = TcpStream::connect(address).await.ok()?;
        stream.write_all(&client_hello(host, offered)).await.ok()?;
        let mut start = [0_u8; ANSWER_LENGTH];
        let mut read = 0;
        while read < ANSWER_LENGTH {
            match stream.read(&mut start[read..]).await {
                Ok(0) => break,
                Ok(count) => read += count,
                Err(error) if ended_by_server(&error) => break,
                Err(_) => return None,
            }
        }
        Some(judge(&start[..read]))
    })
    .await;
    match answer {
        Ok(Some(probe)) => probe,
        Ok(None) | Err(_) => Probe::Unclear,
    }
}

fn ended_by_server(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
    )
}

/// The bytes of an answer that decide it: the record's header, then a server hello up to its
/// protocol version. An alert is shorter.
const ANSWER_LENGTH: usize = 11;

/// TLS record types and message numbers (RFC 5246 sections 6.2.1, 7.2 and 7.4).
const ALERT_RECORD: u8 = 21;
const HANDSHAKE_RECORD: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
/// `handshake_failure`, `protocol_version` and `insufficient_security`: how a server says that it
/// won't speak what was offered.
const REFUSING_ALERTS: [u8; 3] = [40, 70, 71];

/// What the start of a server's answer says. A connection closed without a word is how several
/// servers refuse an old protocol.
fn judge(answer: &[u8]) -> Probe {
    match *answer {
        [] => Probe::Refused,
        [ALERT_RECORD, _, _, _, _, _, alert, ..] if REFUSING_ALERTS.contains(&alert) => {
            Probe::Refused
        }
        [HANDSHAKE_RECORD, _, _, _, _, SERVER_HELLO, _, _, _, 3, 2] => {
            Probe::Accepted(OutdatedTls::Tls11)
        }
        [HANDSHAKE_RECORD, _, _, _, _, SERVER_HELLO, _, _, _, 3, 1] => {
            Probe::Accepted(OutdatedTls::Tls10)
        }
        _ => Probe::Unclear,
    }
}

/// Every cipher suite of TLS 1.0 and 1.1 a server still in use may want: ECDHE, DHE and RSA key
/// exchange with AES, 3DES and RC4, then the signal of RFC 5746 for safe renegotiation.
const OUTDATED_CIPHERS: [u16; 15] = [
    0xc00a, 0xc009, 0xc014, 0xc013, 0x0039, 0x0033, 0x0035, 0x002f, 0xc012, 0xc008, 0x0016, 0x000a,
    0xc011, 0x0005, 0x00ff,
];
/// x25519, secp256r1, secp384r1 and secp521r1.
const GROUPS: [u16; 4] = [0x001d, 0x0017, 0x0018, 0x0019];

/// Extension numbers of the IANA registry.
const SERVER_NAME: u16 = 0;
const SUPPORTED_GROUPS: u16 = 10;
const POINT_FORMATS: u16 = 11;

/// A client hello (RFC 4346 section 7.4.1.2) for `host` with `offered` as its newest protocol.
fn client_hello(host: &str, offered: OutdatedTls) -> Vec<u8> {
    let mut name = vec![0]; // host_name
    prefixed(&mut name, host.as_bytes());
    let mut names = Vec::new();
    prefixed(&mut names, &name);
    let mut groups = Vec::new();
    prefixed(&mut groups, &numbers(&GROUPS));
    let mut extensions = Vec::new();
    for (number, body) in [
        (SERVER_NAME, names.as_slice()),
        (SUPPORTED_GROUPS, groups.as_slice()),
        (POINT_FORMATS, [1, 0].as_slice()), // uncompressed
    ] {
        extensions.extend(number.to_be_bytes());
        prefixed(&mut extensions, body);
    }
    let mut hello = offered.wire().to_vec();
    // The random value protects a session, and none is opened here.
    hello.extend([0x4f; 32]);
    hello.push(0); // no session to resume
    prefixed(&mut hello, &numbers(&OUTDATED_CIPHERS));
    hello.extend([1, 0]); // no compression
    prefixed(&mut hello, &extensions);

    let mut message = vec![CLIENT_HELLO, 0];
    prefixed(&mut message, &hello);
    // A first record says TLS 1.0, which every server reads (RFC 5246 appendix E.1).
    let mut record = vec![HANDSHAKE_RECORD, 3, 1];
    prefixed(&mut record, &message);
    record
}

fn numbers(values: &[u16]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_be_bytes())
        .collect()
}

/// Appends `body` after its length in two bytes. Everything a client hello holds is far shorter
/// than that allows.
fn prefixed(into: &mut Vec<u8>, body: &[u8]) {
    let length = u16::try_from(body.len()).unwrap_or(u16::MAX);
    into.extend(length.to_be_bytes());
    into.extend(body);
}

#[cfg(test)]
mod tests;
