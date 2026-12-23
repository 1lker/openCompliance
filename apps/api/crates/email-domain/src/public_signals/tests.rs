use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use chrono::{TimeZone, Utc};
use futures_util::future::BoxFuture;

use super::{
    Lookup, PublicSignalReader, SignalState, SystemSignalReader,
    security_txt::{self, Parsed},
};
use crate::email_domain::resolver::{Answer, DnsResolver, Dnssec, Read};

/// TXT answers recorded per name; any other name holds no TXT record.
struct Recorded(HashMap<String, Read>);

impl Recorded {
    fn new(entries: &[(&str, &[&str])]) -> Self {
        Self(
            entries
                .iter()
                .map(|(name, texts)| ((*name).to_owned(), Ok(Answer::texts(texts))))
                .collect(),
        )
    }
}

impl DnsResolver for Recorded {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async move {
            self.0
                .get(name)
                .cloned()
                .unwrap_or_else(|| Ok(Answer::none()))
        })
    }

    fn dnssec<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async { Dnssec::NotSigned })
    }

    fn describe(&self) -> &str {
        "recorded answers"
    }
}

/// An address lookup that answers every name with `ip` and counts its calls.
fn answering(ip: IpAddr, calls: Arc<AtomicUsize>) -> Lookup {
    Arc::new(move |_, port| {
        calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, port)]) })
    })
}

#[tokio::test]
async fn a_domain_that_resolves_to_a_private_address_is_never_contacted() {
    let calls = Arc::new(AtomicUsize::new(0));
    let reader = SystemSignalReader::with_lookup(
        Arc::new(Recorded::new(&[])),
        answering(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), Arc::clone(&calls)),
    );
    let signals = reader.read("internal.example").await;
    let refused = Some("The domain resolves to a non-public address, so it was not contacted.");
    assert_eq!(signals.tls.state, SignalState::Unknown);
    assert_eq!(signals.tls.problem.as_deref(), refused);
    assert_eq!(signals.security_txt.state, SignalState::Unknown);
    assert_eq!(signals.security_txt.problem.as_deref(), refused);
    assert!(signals.website.is_none());
    assert!(signals.breaches.is_none());
    // The handshake, security.txt, website and breach catalogue each refused the private address.
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_loopback_answer_is_refused_like_a_private_one() {
    let reader = SystemSignalReader::with_lookup(
        Arc::new(Recorded::new(&[])),
        answering(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Arc::new(AtomicUsize::new(0)),
        ),
    );
    let signals = reader.read("vendor.example").await;
    assert_eq!(signals.tls.state, SignalState::Unknown);
    assert_eq!(signals.security_txt.state, SignalState::Unknown);
}

#[test]
fn reads_a_signed_security_txt_and_ignores_its_armour_and_comments() {
    let body = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n# Our policy\nContact: mailto:security@vendor.example\ncontact: https://vendor.example/report\nCONTACT: mailto:security@vendor.example\nExpires: 2027-06-30T23:00:00.000Z\nPolicy: https://vendor.example/disclosure\nUnknown: kept out\n-----BEGIN PGP SIGNATURE-----\nContact: mailto:forged@attacker.example\n-----END PGP SIGNATURE-----\n";
    assert_eq!(
        security_txt::parse(body),
        Parsed {
            contacts: vec![
                "mailto:security@vendor.example".to_owned(),
                "https://vendor.example/report".to_owned(),
            ],
            policy: Some("https://vendor.example/disclosure".to_owned()),
            expires: Some(Utc.with_ymd_and_hms(2027, 6, 30, 23, 0, 0).unwrap()),
        }
    );
    // A date the database could not read back is no expiry at all.
    assert_eq!(
        security_txt::parse("Expires: 9999-12-31T23:59:59-01:00").expires,
        None
    );
    super::website::website_findings_keep_provenance_and_exclude_untrusted_targets();
    super::breaches::notices_keep_only_real_breaches_of_the_asked_domain();
}
