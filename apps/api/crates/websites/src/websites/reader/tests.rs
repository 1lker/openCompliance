use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use chrono::{Datelike, Duration, Utc};
use open_compliance_core::net_guard::NetGuardError;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

use super::{Plain, PublicReader, WebsiteReader, host_name, read_at};
use crate::{
    connector_contract::Outcome,
    public_tls::Unread,
    websites::rules::{ALL, evaluate},
};

const HOST: &str = "www.example.com";

/// Serves TLS 1.2 and 1.3 on a loopback port with `chain`, as often as it is asked.
async fn serve_tls(config: ServerConfig) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(acceptor.accept(stream));
        }
    });
    address
}

/// Answers every plain request with `answer`.
async fn serve_plain(answer: &'static str) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await;
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    port
}

/// A website is contacted only at public addresses, after one lookup, and what it serves there
/// decides its tests: a server that can't be read never passes one.
#[tokio::test]
async fn a_website_is_read_only_at_public_addresses_and_never_passes_unread() {
    for typed in [
        "https://127.0.0.1",
        "10.0.0.5",
        "2130706433",
        "0x7f.1",
        "[::1]",
        "localhost",
        "db.internal",
        "printer.local",
        "www.example.com:8443",
        "www.example.com/admin",
        "user@www.example.com",
        "www.example.com#@10.0.0.5",
        "intranet",
    ] {
        assert_eq!(host_name(typed), None, "{typed}");
    }
    for typed in [
        "WWW.Example.com",
        " https://www.example.com/ ",
        "www.example.com.",
    ] {
        assert_eq!(host_name(typed).as_deref(), Some(HOST), "{typed}");
    }

    let public = IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14));
    for answers in [
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        vec![public, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
    ] {
        let lookups = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&lookups);
        let found = answers.clone();
        let reader = PublicReader {
            lookup: Arc::new(move |_, port| {
                counted.fetch_add(1, Ordering::SeqCst);
                let found = found.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
                Box::pin(async move { Ok(found) })
            }),
            roots: RootCertStore::empty(),
        };
        let reading = reader.read(HOST).await;
        let refused = Unread::Guard(NetGuardError::ResolvedToNonPublicIp);
        assert_eq!(reading.https.as_ref().unwrap_err(), &refused, "{answers:?}");
        assert_eq!(reading.http, Err(refused), "{answers:?}");
        assert_eq!(lookups.load(Ordering::SeqCst), 1);
        for rule in ALL {
            assert_eq!(
                evaluate(rule, HOST, &reading, true, Utc::now()).outcome,
                Outcome::InsufficientEvidence
            );
        }
    }

    let mut authority = CertificateParams::new(Vec::new()).unwrap();
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let authority_key = KeyPair::generate().unwrap();
    let trusted = authority.self_signed(&authority_key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(trusted.der().clone()).unwrap();
    let issuer = Issuer::new(authority, authority_key);
    let midnight = |days: i64| {
        let day = Utc::now() + Duration::days(days);
        date_time_ymd(day.year(), day.month() as u8, day.day() as u8)
    };
    let serve = |name: &str, days_left: i64| {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.not_before = midnight(-90);
        params.not_after = midnight(days_left);
        let key = KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &issuer).unwrap();
        ServerConfig::builder_with_provider(open_compliance_core::tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap()
    };
    let to_https = serve_plain(
        "HTTP/1.1 301 Moved\r\nlocation: https://www.example.com/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await;
    let page =
        serve_plain("HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
    let elsewhere = serve_plain(
        "HTTP/1.1 302 Found\r\nlocation: /home\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await;
    use Outcome::{Failed, Passed};
    for (name, days_left, http_port, expected) in [
        (HOST, 60, to_https, [Passed, Passed, Passed, Passed]),
        (HOST, 13, page, [Passed, Failed, Passed, Failed]),
        (HOST, -1, elsewhere, [Failed, Failed, Passed, Failed]),
        (
            "other.example.com",
            60,
            to_https,
            [Failed, Passed, Passed, Passed],
        ),
    ] {
        let address = serve_tls(serve(name, days_left)).await;
        let reading = read_at(HOST, &[address], http_port, roots.clone()).await;
        let outcomes = ALL.map(|rule| evaluate(rule, HOST, &reading, true, Utc::now()).outcome);
        assert_eq!(outcomes, expected, "{name} {days_left} {reading:?}");
    }

    // Nothing listens on either port, so the website is unread.
    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let closed = free.local_addr().unwrap();
    drop(free);
    let reading = read_at(HOST, &[closed], closed.port(), roots.clone()).await;
    assert_eq!(reading.http, Ok(Plain::Closed));
    assert_eq!(reading.https.as_ref().unwrap_err(), &Unread::Unreachable);
    let later = Utc::now() + Duration::days(1);
    for rule in &ALL[..3] {
        assert_eq!(
            evaluate(*rule, HOST, &reading, false, later).outcome,
            Outcome::InsufficientEvidence
        );
    }

    // Only the plain port refuses: that is the website's doing once another one answered there.
    let address = serve_tls(serve(HOST, 60)).await;
    let reading = read_at(HOST, &[address], closed.port(), roots).await;
    for (plain_port_open, expected) in [(true, Passed), (false, Outcome::InsufficientEvidence)] {
        assert_eq!(
            evaluate(ALL[3], HOST, &reading, plain_port_open, Utc::now()).outcome,
            expected
        );
    }
}
