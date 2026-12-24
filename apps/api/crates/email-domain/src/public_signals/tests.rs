use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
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

/// An address lookup that answers every name with `ip` and records the names it was asked for.
fn answering(ip: IpAddr, asked: Arc<Mutex<Vec<String>>>) -> Lookup {
    Arc::new(move |host, port| {
        asked.lock().unwrap().push(host);
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, port)]) })
    })
}

#[tokio::test]
async fn a_domain_that_resolves_to_a_private_address_is_never_contacted() {
    let asked = Arc::default();
    let reader = SystemSignalReader::with_lookup(
        Arc::new(Recorded::new(&[])),
        answering(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), Arc::clone(&asked)),
    );
    let signals = reader.read("internal.example").await;
    let refused = Some("The domain resolves to a non-public address, so it was not contacted.");
    assert_eq!(signals.tls.state, SignalState::Unknown);
    assert_eq!(signals.tls.problem.as_deref(), refused);
    assert_eq!(signals.security_txt.state, SignalState::Unknown);
    assert_eq!(signals.security_txt.problem.as_deref(), refused);
    assert!(signals.website.is_none());
    assert!(signals.breaches.is_none());
    assert_eq!(reader.is_public("internal.example").await, Some(false));
    // The breach catalogue was never looked up, so the internal name did not leave for it.
    let asked = asked.lock().unwrap();
    assert!(!asked.is_empty() && asked.iter().all(|host| host == "internal.example"));
}

#[tokio::test]
async fn a_loopback_answer_is_refused_like_a_private_one() {
    let reader = SystemSignalReader::with_lookup(
        Arc::new(Recorded::new(&[])),
        answering(IpAddr::V4(Ipv4Addr::LOCALHOST), Arc::default()),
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
            has_hidden_contact: false,
            policy: Some("https://vendor.example/disclosure".to_owned()),
            expires: Some(Utc.with_ymd_and_hms(2027, 6, 30, 23, 0, 0).unwrap()),
        }
    );
    // The database refuses a whole read over one NUL.
    assert_eq!(
        security_txt::parse("Policy: https://vendor.example/\0").policy,
        None
    );
    // A contact with a hidden character is not shown, and never passes for one that was removed.
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    let hidden = "Contact: mailto:security@\u{202e}vendor.example\n";
    for (file, problem) in [
        (
            format!("{hidden}Expires: 2027-06-30T23:00:00Z"),
            Some(security_txt::HIDDEN_CONTACT),
        ),
        (
            format!("{hidden}Expires: 2026-06-30T23:00:00Z"),
            Some("The file has expired."),
        ),
        (
            format!("{hidden}Contact: tel:+1-201-555-0123\nExpires: 2027-06-30T23:00:00Z"),
            None,
        ),
        (
            "Expires: 2027-06-30T23:00:00Z".to_owned(),
            Some("The file lists no Contact field."),
        ),
    ] {
        let judged = security_txt::judge(String::new(), security_txt::parse(&file), now);
        assert_eq!(judged.problem.as_deref(), problem, "{file}");
        assert_eq!(judged.state == SignalState::Met, problem.is_none());
    }
    // A date the database could not read back is no expiry at all.
    assert_eq!(
        security_txt::parse("Expires: 9999-12-31T23:59:59-01:00").expires,
        None
    );
    super::website::website_findings_keep_provenance_and_exclude_untrusted_targets();
    super::breaches::notices_keep_only_real_breaches_of_the_asked_domain();
}
