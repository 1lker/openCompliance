use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use chrono::{DateTime, TimeZone, Utc};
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

fn at(year: i32, month: u32, day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, 0, 0, 0).unwrap()
}

#[tokio::test]
async fn a_protected_domain_meets_the_email_signal_and_names_each_rule() {
    let dns = Arc::new(Recorded::new(&[
        (
            "vendor.example",
            &["v=spf1 include:_spf.vendor.example -all"],
        ),
        ("_spf.vendor.example", &["v=spf1 ip4:192.0.2.0/24 -all"]),
        (
            "_dmarc.vendor.example",
            &["v=DMARC1; p=reject; rua=mailto:d@vendor.example"],
        ),
    ]));
    let calls = Arc::new(AtomicUsize::new(0));
    let reader = SystemSignalReader::with_lookup(
        dns,
        answering(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), calls),
    );
    let signals = reader.read("vendor.example").await;
    assert_eq!(signals.email.state, SignalState::Met);
    let titles: Vec<_> = signals
        .email
        .checks
        .iter()
        .map(|check| check.title.as_str())
        .collect();
    assert_eq!(
        titles,
        [
            "SPF record published",
            "SPF fails unapproved senders",
            "DMARC record published",
            "DMARC policy set to reject",
        ]
    );
    assert!(
        signals
            .email
            .checks
            .iter()
            .all(|check| check.outcome == "passed")
    );
}

#[tokio::test]
async fn a_domain_without_dmarc_says_so_in_the_words_of_email_domains() {
    let dns = Arc::new(Recorded::new(&[("vendor.example", &["v=spf1 -all"])]));
    let reader = SystemSignalReader::with_lookup(
        dns,
        answering(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            Arc::new(AtomicUsize::new(0)),
        ),
    );
    let signals = reader.read("vendor.example").await;
    assert_eq!(signals.email.state, SignalState::NotMet);
    let dmarc = &signals.email.checks[2];
    assert_eq!(dmarc.title, "DMARC record published");
    assert_eq!(dmarc.outcome, "failed");
    assert_eq!(
        dmarc.summary,
        "No DMARC record is published at vendor.example or any parent domain."
    );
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
    // One lookup for the handshake and one for the file; neither connected.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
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
}

#[test]
fn keeps_only_contacts_a_person_can_use() {
    let parsed = security_txt::parse(
        "Contact: javascript:alert(1)\nContact: http://vendor.example/plain\nContact: tel:+1-201-555-0123\n",
    );
    assert_eq!(parsed.contacts, ["tel:+1-201-555-0123"]);
}

#[test]
fn a_security_txt_needs_a_contact_and_an_expiry_still_ahead() {
    let url = || "https://vendor.example/.well-known/security.txt".to_owned();
    let now = at(2026, 12, 15);
    let contact = || vec!["mailto:security@vendor.example".to_owned()];

    let met = security_txt::judge(
        url(),
        Parsed {
            contacts: contact(),
            policy: None,
            expires: Some(at(2027, 1, 1)),
        },
        now,
    );
    assert_eq!(met.state, SignalState::Met);
    assert_eq!(met.problem, None);

    let expired = security_txt::judge(
        url(),
        Parsed {
            contacts: contact(),
            policy: None,
            expires: Some(at(2026, 1, 1)),
        },
        now,
    );
    assert_eq!(expired.state, SignalState::NotMet);
    assert_eq!(expired.problem.as_deref(), Some("The file has expired."));

    let no_contact = security_txt::judge(
        url(),
        Parsed {
            contacts: Vec::new(),
            policy: None,
            expires: Some(at(2027, 1, 1)),
        },
        now,
    );
    assert_eq!(
        no_contact.problem.as_deref(),
        Some("The file lists no Contact field.")
    );

    let no_expiry = security_txt::judge(
        url(),
        Parsed {
            contacts: contact(),
            policy: None,
            expires: None,
        },
        now,
    );
    assert_eq!(
        no_expiry.problem.as_deref(),
        Some("The file has no valid Expires field.")
    );
}
