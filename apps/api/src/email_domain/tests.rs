use std::{collections::HashMap, path::Path, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

use super::{
    records::{self, Policy},
    resolver::{Answer, DnsResolver, Dnssec, Read, Reason},
    rules::{Domain, Rule},
    run::{deadline, run_domain},
    schedule,
    walk::{self, Step},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{CoverageReason, CoverageState, Outcome, portable},
};

// 1024-bit and 2048-bit RSA public keys, SubjectPublicKeyInfo DER in base64, made for these tests.
const KEY_1024: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDNpVFp7gQRfr2VVdcCjNS61jlTILvNAPtE5B1/YD1+DNilUCw1+kUT3R2ruZ4f8R7Qxw+1HMfn1i1iWd0QBIdO9mtHjCQ+fJZThTT5q+6M9/gAIUvfwWHw3OLsDM4mMA9eK19CIDUSlDftRzaFhwy+m8+XIuDuBlsCR5yCEa4QnQIDAQAB";
const KEY_2048: &str = include_str!("tests/rsa2048.b64");

struct Recorded {
    answers: HashMap<String, Read>,
    dnssec: Dnssec,
}

impl Recorded {
    fn new(entries: &[(&str, &[&str])]) -> Self {
        Self {
            answers: entries
                .iter()
                .map(|(name, texts)| ((*name).to_owned(), Ok(Answer::texts(texts))))
                .collect(),
            dnssec: Dnssec::NotSigned,
        }
    }

    fn failing(mut self, name: &str, reason: Reason) -> Self {
        self.answers.insert(name.to_owned(), Err(reason));
        self
    }

    fn everything_failing(reason: Reason) -> Self {
        let mut recorded = Self::new(&[]);
        for name in [
            "example.com",
            "_dmarc.example.com",
            "google._domainkey.example.com",
            "_spf.google.com",
            "dmarc.example.net._report._dmarc.example.com",
        ] {
            recorded.answers.insert(name.to_owned(), Err(reason));
        }
        recorded
    }

    fn signed(mut self, dnssec: Dnssec) -> Self {
        self.dnssec = dnssec;
        self
    }
}

impl DnsResolver for Recorded {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async move {
            self.answers
                .get(name)
                .cloned()
                .unwrap_or_else(|| Ok(Answer::none()))
        })
    }

    fn dnssec<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async move { self.dnssec })
    }

    fn describe(&self) -> &str {
        "recorded answers"
    }
}

fn key(bits_key: &str) -> String {
    format!("v=DKIM1; k=rsa; p={}", bits_key.trim())
}

const SPF: &str = "v=spf1 include:_spf.google.com ~all";
const GOOGLE_SPF: &str = "v=spf1 ip4:35.190.247.0/24 ~all";
const DMARC: &str =
    "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; ruf=mailto:dmarc@example.com";

fn sending() -> Domain {
    Domain {
        name: "example.com".to_owned(),
        sends_mail: true,
        selectors: vec!["google".to_owned()],
    }
}

fn parked() -> Domain {
    Domain {
        name: "example.com".to_owned(),
        sends_mail: false,
        selectors: Vec::new(),
    }
}

/// A resolver that holds a domain with every record in order.
fn complete() -> Vec<(&'static str, Vec<String>)> {
    vec![
        ("example.com", vec![SPF.to_owned()]),
        ("_spf.google.com", vec![GOOGLE_SPF.to_owned()]),
        ("_dmarc.example.com", vec![DMARC.to_owned()]),
        ("google._domainkey.example.com", vec![key(KEY_2048)]),
    ]
}

fn recorded_with(changes: &[(&str, Option<&str>)]) -> Recorded {
    let mut entries: HashMap<&str, Vec<String>> = complete().into_iter().collect();
    for (name, text) in changes {
        match text {
            Some(text) => entries.insert(name, vec![(*text).to_owned()]),
            None => entries.insert(name, Vec::new()),
        };
    }
    let mut recorded = Recorded::new(&[]);
    for (name, texts) in entries {
        recorded.answers.insert(
            name.to_owned(),
            Ok(Answer {
                texts,
                alias: None,
                nonexistent: false,
            }),
        );
    }
    recorded
}

async fn outcomes(
    domain: Domain,
    resolver: &Recorded,
) -> HashMap<&'static str, (Outcome, CoverageState)> {
    run_domain(resolver, domain, deadline())
        .await
        .results
        .iter()
        .map(|result| {
            (
                result.collection().rule.id,
                (result.outcome(), result.collection().coverage.state()),
            )
        })
        .collect()
}

async fn assert_outcome(domain: Domain, resolver: &Recorded, expected: &[(Rule, Outcome)]) {
    let found = outcomes(domain, resolver).await;
    for (rule, outcome) in expected {
        assert_eq!(
            found[rule.identity().id].0,
            *outcome,
            "{}",
            rule.identity().id
        );
    }
}

#[tokio::test]
async fn a_domain_that_publishes_every_record_passes_every_rule() {
    let found = outcomes(sending(), &recorded_with(&[])).await;
    assert_eq!(found.len(), 11);
    for (rule, (outcome, coverage)) in found {
        assert_eq!(
            (outcome, coverage),
            (Outcome::Passed, CoverageState::Complete),
            "{rule}"
        );
    }
}

#[tokio::test]
async fn spf_is_published_once_or_the_rule_fails() {
    let none = recorded_with(&[("example.com", None)]);
    assert_outcome(
        sending(),
        &none,
        &[
            (Rule::SpfPublished, Outcome::Failed),
            (Rule::SpfFailsUnapproved, Outcome::Failed),
        ],
    )
    .await;
    let mut two = recorded_with(&[]);
    two.answers.insert(
        "example.com".to_owned(),
        Ok(Answer::texts(&[SPF, "v=spf1 -all"])),
    );
    assert_outcome(sending(), &two, &[(Rule::SpfPublished, Outcome::Failed)]).await;
    let timeout = recorded_with(&[]).failing("example.com", Reason::Timeout);
    let found = outcomes(sending(), &timeout).await;
    assert_eq!(
        found[Rule::SpfPublished.identity().id],
        (Outcome::InsufficientEvidence, CoverageState::Unknown)
    );
}

#[tokio::test]
async fn the_final_all_decides_whether_unapproved_senders_fail() {
    for (record, expected) in [
        ("v=spf1 ip4:192.0.2.1 -all", Outcome::Passed),
        ("v=spf1 ip4:192.0.2.1 ~all", Outcome::Passed),
        ("v=spf1 ip4:192.0.2.1 ?all", Outcome::Failed),
        ("v=spf1 ip4:192.0.2.1 +all", Outcome::Failed),
        ("v=spf1 ip4:192.0.2.1 all", Outcome::Failed),
        ("v=spf1 ip4:192.0.2.1", Outcome::Failed),
    ] {
        let resolver = recorded_with(&[("example.com", Some(record))]);
        assert_outcome(
            sending(),
            &resolver,
            &[(Rule::SpfFailsUnapproved, expected)],
        )
        .await;
    }
    let redirected = recorded_with(&[("example.com", Some("v=spf1 redirect=_spf.google.com"))]);
    assert_outcome(
        sending(),
        &redirected,
        &[(Rule::SpfFailsUnapproved, Outcome::Passed)],
    )
    .await;
    let looping = recorded_with(&[("example.com", Some("v=spf1 redirect=example.com"))]);
    assert_outcome(
        sending(),
        &looping,
        &[(Rule::SpfFailsUnapproved, Outcome::InsufficientEvidence)],
    )
    .await;
}

/// The ten include targets `s1` to `s10` of `example.net`, each publishing a policy that needs no
/// further lookups, so only the count decides the limit and no target is a missing record.
fn with_include_targets(changes: &[(&str, Option<&str>)]) -> Recorded {
    let targets: Vec<String> = (1..=10).map(|n| format!("s{n}.example.net")).collect();
    let mut all: Vec<(&str, Option<&str>)> = changes.to_vec();
    all.extend(
        targets
            .iter()
            .map(|name| (name.as_str(), Some("v=spf1 -all"))),
    );
    recorded_with(&all)
}

#[tokio::test]
async fn spf_lookups_are_counted_through_every_include() {
    let ten = (1..=10)
        .map(|n| format!("include:s{n}.example.net"))
        .collect::<Vec<_>>()
        .join(" ");
    let root = format!("v=spf1 {ten} -all");
    let within = with_include_targets(&[("example.com", Some(root.as_str()))]);
    assert_outcome(
        sending(),
        &within,
        &[(Rule::SpfLookupLimit, Outcome::Passed)],
    )
    .await;
    let root = format!("v=spf1 {ten} a -all");
    let over = with_include_targets(&[("example.com", Some(root.as_str()))]);
    assert_outcome(sending(), &over, &[(Rule::SpfLookupLimit, Outcome::Failed)]).await;
    // An include that itself includes others counts them: 1 + 10 nested.
    let nested_root = format!("v=spf1 {ten} -all");
    let nested = with_include_targets(&[
        ("example.com", Some("v=spf1 include:deep.example.net -all")),
        ("deep.example.net", Some(nested_root.as_str())),
    ]);
    assert_outcome(
        sending(),
        &nested,
        &[(Rule::SpfLookupLimit, Outcome::Failed)],
    )
    .await;
    let unreadable =
        recorded_with(&[("example.com", Some("v=spf1 include:down.example.net -all"))])
            .failing("down.example.net", Reason::ServerFailure);
    assert_outcome(
        sending(),
        &unreadable,
        &[(Rule::SpfLookupLimit, Outcome::InsufficientEvidence)],
    )
    .await;
    let no_record = recorded_with(&[("example.com", None)]);
    assert_outcome(
        sending(),
        &no_record,
        &[(Rule::SpfLookupLimit, Outcome::NotApplicable)],
    )
    .await;
}

#[tokio::test]
async fn dkim_keys_must_be_published_present_and_not_in_testing() {
    let name = "google._domainkey.example.com";
    let revoked = recorded_with(&[(name, Some("v=DKIM1; k=rsa; p="))]);
    assert_outcome(
        sending(),
        &revoked,
        &[(Rule::DkimKeyPublished, Outcome::Failed)],
    )
    .await;
    let testing = recorded_with(&[(name, Some(&format!("{}; t=y", key(KEY_2048))))]);
    assert_outcome(
        sending(),
        &testing,
        &[(Rule::DkimKeyPublished, Outcome::Failed)],
    )
    .await;
    let missing = recorded_with(&[(name, None)]);
    assert_outcome(
        sending(),
        &missing,
        &[(Rule::DkimKeyPublished, Outcome::Failed)],
    )
    .await;
    let timeout = recorded_with(&[]).failing(name, Reason::Timeout);
    assert_outcome(
        sending(),
        &timeout,
        &[(Rule::DkimKeyPublished, Outcome::InsufficientEvidence)],
    )
    .await;
    let no_selector = Domain {
        selectors: Vec::new(),
        ..sending()
    };
    assert_outcome(
        no_selector,
        &recorded_with(&[]),
        &[(Rule::DkimKeyPublished, Outcome::InsufficientEvidence)],
    )
    .await;
}

#[tokio::test]
async fn rsa_keys_below_2048_bits_fail_and_key_material_is_never_recorded() {
    let name = "google._domainkey.example.com";
    let weak = recorded_with(&[(name, Some(&key(KEY_1024)))]);
    assert_outcome(
        sending(),
        &weak,
        &[
            (Rule::DkimKeyStrength, Outcome::Failed),
            (Rule::DkimKeyPublished, Outcome::Passed),
        ],
    )
    .await;
    let run = run_domain(&weak, sending(), deadline()).await;
    for result in &run.results {
        for observation in result.observations() {
            assert!(
                !observation.detail.contains(KEY_1024),
                "{}",
                observation.detail
            );
        }
    }
    let strength = run
        .results
        .iter()
        .find(|result| result.collection().rule.id == Rule::DkimKeyStrength.identity().id)
        .unwrap();
    assert!(
        strength
            .observations()
            .iter()
            .any(|observation| observation.detail.contains("1024-bit RSA key"))
    );
    let broken = recorded_with(&[(name, Some("v=DKIM1; k=rsa; p=bm90IGEga2V5"))]);
    assert_outcome(
        sending(),
        &broken,
        &[(Rule::DkimKeyStrength, Outcome::InsufficientEvidence)],
    )
    .await;
    let ed25519 = recorded_with(&[(
        name,
        Some("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="),
    )]);
    // An Ed25519 key has one fixed, sound size: there is nothing below a minimum to find.
    assert_outcome(
        sending(),
        &ed25519,
        &[(Rule::DkimKeyStrength, Outcome::Passed)],
    )
    .await;
    let unknown = recorded_with(&[(name, Some("v=DKIM1; k=future; p=bm90IGEga2V5"))]);
    assert_outcome(
        sending(),
        &unknown,
        &[(Rule::DkimKeyStrength, Outcome::InsufficientEvidence)],
    )
    .await;
}

#[tokio::test]
async fn dmarc_must_apply_and_enforce_reject_in_full() {
    let none = recorded_with(&[("_dmarc.example.com", None)]);
    assert_outcome(
        sending(),
        &none,
        &[
            (Rule::DmarcPublished, Outcome::Failed),
            (Rule::DmarcPolicy, Outcome::Failed),
            (Rule::DmarcSubdomainPolicy, Outcome::NotApplicable),
            (Rule::DmarcAggregateAddress, Outcome::Failed),
            (Rule::DmarcReportAuthorised, Outcome::NotApplicable),
        ],
    )
    .await;
    for (record, policy) in [
        (
            "v=DMARC1; p=quarantine; rua=mailto:a@example.com",
            Outcome::Failed,
        ),
        (
            "v=DMARC1; p=none; rua=mailto:a@example.com",
            Outcome::Failed,
        ),
        (
            "v=DMARC1; p=reject; pct=50; rua=mailto:a@example.com",
            Outcome::Failed,
        ),
        (
            "v=DMARC1; p=reject; pct=100; rua=mailto:a@example.com",
            Outcome::Passed,
        ),
        (
            "v=DMARC1; p=reject; t=y; rua=mailto:a@example.com",
            Outcome::Failed,
        ),
    ] {
        let resolver = recorded_with(&[("_dmarc.example.com", Some(record))]);
        assert_outcome(
            sending(),
            &resolver,
            &[
                (Rule::DmarcPublished, Outcome::Passed),
                (Rule::DmarcPolicy, policy),
            ],
        )
        .await;
    }
    let invalid = recorded_with(&[("_dmarc.example.com", Some("v=DMARC1; p=sometimes"))]);
    assert_outcome(
        sending(),
        &invalid,
        &[(Rule::DmarcPublished, Outcome::Failed)],
    )
    .await;
    let mut two = recorded_with(&[]);
    two.answers.insert(
        "_dmarc.example.com".to_owned(),
        Ok(Answer::texts(&[DMARC, DMARC])),
    );
    assert_outcome(sending(), &two, &[(Rule::DmarcPublished, Outcome::Failed)]).await;
    let timeout = recorded_with(&[]).failing("_dmarc.example.com", Reason::Timeout);
    assert_outcome(
        sending(),
        &timeout,
        &[
            (Rule::DmarcPublished, Outcome::InsufficientEvidence),
            (Rule::DmarcPolicy, Outcome::InsufficientEvidence),
        ],
    )
    .await;
}

#[tokio::test]
async fn a_subdomain_is_covered_by_the_nearest_parent_record_and_its_sp_tag() {
    let subdomain = Domain {
        name: "mail.example.com".to_owned(),
        selectors: Vec::new(),
        ..sending()
    };
    let covered = Recorded::new(&[
        ("mail.example.com", &["v=spf1 -all"]),
        (
            "_dmarc.example.com",
            &["v=DMARC1; p=none; sp=reject; rua=mailto:a@example.com"],
        ),
    ]);
    assert_outcome(
        subdomain.clone(),
        &covered,
        &[
            (Rule::DmarcPublished, Outcome::Passed),
            (Rule::DmarcPolicy, Outcome::Passed),
        ],
    )
    .await;
    let weak = Recorded::new(&[(
        "_dmarc.example.com",
        &["v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.com"],
    )]);
    assert_outcome(
        subdomain,
        &weak,
        &[
            (Rule::DmarcPolicy, Outcome::Failed),
            (Rule::DmarcSubdomainPolicy, Outcome::Failed),
        ],
    )
    .await;
    let np = recorded_with(&[(
        "_dmarc.example.com",
        Some("v=DMARC1; p=reject; np=none; rua=mailto:a@example.com"),
    )]);
    assert_outcome(
        sending(),
        &np,
        &[(Rule::DmarcSubdomainPolicy, Outcome::Failed)],
    )
    .await;
    assert_outcome(
        sending(),
        &recorded_with(&[]),
        &[(Rule::DmarcSubdomainPolicy, Outcome::Passed)],
    )
    .await;
}

#[tokio::test]
async fn report_addresses_are_required_and_outside_ones_must_authorise_the_domain() {
    let without = recorded_with(&[("_dmarc.example.com", Some("v=DMARC1; p=reject"))]);
    assert_outcome(
        sending(),
        &without,
        &[
            (Rule::DmarcAggregateAddress, Outcome::Failed),
            (Rule::DmarcFailureAddress, Outcome::Failed),
            (Rule::DmarcReportAuthorised, Outcome::NotApplicable),
        ],
    )
    .await;
    let outside = "v=DMARC1; p=reject; rua=mailto:reports@dmarc.example.net";
    let missing = recorded_with(&[("_dmarc.example.com", Some(outside))]);
    assert_outcome(
        sending(),
        &missing,
        &[
            (Rule::DmarcAggregateAddress, Outcome::Passed),
            (Rule::DmarcReportAuthorised, Outcome::Failed),
        ],
    )
    .await;
    let mut authorised = recorded_with(&[("_dmarc.example.com", Some(outside))]);
    authorised.answers.insert(
        "example.com._report._dmarc.dmarc.example.net".to_owned(),
        Ok(Answer::texts(&["v=DMARC1"])),
    );
    assert_outcome(
        sending(),
        &authorised,
        &[(Rule::DmarcReportAuthorised, Outcome::Passed)],
    )
    .await;
    let mut wildcard = recorded_with(&[("_dmarc.example.com", Some(outside))]);
    wildcard.answers.insert(
        "*._report._dmarc.dmarc.example.net".to_owned(),
        Ok(Answer::texts(&["v=DMARC1"])),
    );
    assert_outcome(
        sending(),
        &wildcard,
        &[(Rule::DmarcReportAuthorised, Outcome::Passed)],
    )
    .await;
    let unreadable = recorded_with(&[("_dmarc.example.com", Some(outside))]).failing(
        "example.com._report._dmarc.dmarc.example.net",
        Reason::Timeout,
    );
    assert_outcome(
        sending(),
        &unreadable,
        &[(Rule::DmarcReportAuthorised, Outcome::InsufficientEvidence)],
    )
    .await;
}

#[tokio::test]
async fn a_parked_domain_must_refuse_all_mail() {
    let good = Recorded::new(&[
        ("example.com", &["v=spf1 -all"]),
        ("_dmarc.example.com", &["v=DMARC1; p=reject"]),
    ]);
    let found = outcomes(parked(), &good).await;
    assert_eq!(found.len(), 1);
    assert_outcome(parked(), &good, &[(Rule::ParkedDomain, Outcome::Passed)]).await;
    let lists_senders = Recorded::new(&[
        ("example.com", &["v=spf1 include:_spf.google.com -all"]),
        ("_dmarc.example.com", &["v=DMARC1; p=reject"]),
    ]);
    assert_outcome(
        parked(),
        &lists_senders,
        &[(Rule::ParkedDomain, Outcome::Failed)],
    )
    .await;
    let weak = Recorded::new(&[
        ("example.com", &["v=spf1 -all"]),
        ("_dmarc.example.com", &["v=DMARC1; p=none"]),
    ]);
    assert_outcome(parked(), &weak, &[(Rule::ParkedDomain, Outcome::Failed)]).await;
    let timeout = Recorded::new(&[("_dmarc.example.com", &["v=DMARC1; p=reject"])])
        .failing("example.com", Reason::Timeout);
    assert_outcome(
        parked(),
        &timeout,
        &[(Rule::ParkedDomain, Outcome::InsufficientEvidence)],
    )
    .await;
}

#[tokio::test]
async fn a_failed_or_timed_out_lookup_is_never_a_pass() {
    for reason in [
        Reason::Timeout,
        Reason::ServerFailure,
        Reason::Refused,
        Reason::Truncated,
        Reason::Unavailable,
    ] {
        let resolver = Recorded::everything_failing(reason);
        for domain in [sending(), parked()] {
            for (rule, (outcome, coverage)) in outcomes(domain, &resolver).await {
                assert_eq!(outcome, Outcome::InsufficientEvidence, "{rule} {reason:?}");
                assert_ne!(coverage, CoverageState::Complete, "{rule} {reason:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_failed_lookup_keeps_a_failure_found_elsewhere_a_failure() {
    let resolver = recorded_with(&[("example.com", Some("v=spf1 +all"))])
        .failing("_dmarc.example.com", Reason::Timeout);
    let found = outcomes(sending(), &resolver).await;
    assert_eq!(
        found[Rule::SpfFailsUnapproved.identity().id].0,
        Outcome::Failed
    );
    assert_eq!(
        found[Rule::DmarcPolicy.identity().id].0,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        found[Rule::DmarcPolicy.identity().id].1,
        CoverageState::Unknown
    );
}

#[tokio::test]
async fn dnssec_status_is_recorded_and_never_claimed_when_not_determinable() {
    for (status, text) in [
        (Dnssec::Validated, "DNSSEC validated"),
        (Dnssec::NotSigned, "DNSSEC not signed"),
        (Dnssec::NotDeterminable, "DNSSEC not determinable"),
    ] {
        let resolver = recorded_with(&[]).signed(status);
        let run = run_domain(&resolver, sending(), deadline()).await;
        assert_eq!(run.dnssec, status);
        let published = run
            .results
            .iter()
            .find(|result| result.collection().rule.id == Rule::SpfPublished.identity().id)
            .unwrap();
        let note = published
            .observations()
            .iter()
            .find(|observation| observation.key == "dnssec")
            .unwrap();
        assert!(note.detail.starts_with(text), "{}", note.detail);
        assert_eq!(published.outcome(), Outcome::Passed);
    }
}

#[tokio::test]
async fn the_record_as_read_and_where_it_was_read_are_kept_with_the_result() {
    let run = run_domain(&recorded_with(&[]), sending(), deadline()).await;
    let published = run
        .results
        .iter()
        .find(|result| result.collection().rule.id == Rule::SpfPublished.identity().id)
        .unwrap();
    let record = published
        .observations()
        .iter()
        .find(|observation| observation.label == "SPF record")
        .unwrap();
    assert_eq!(record.detail, SPF);
    assert_eq!(
        record.source,
        "DNS TXT example.com through recorded answers"
    );
    assert_eq!(published.collection().target.name, "example.com");
}

#[test]
fn spf_records_are_parsed_by_mechanism() {
    let spf = records::parse_spf("v=spf1 ip4:192.0.2.0/24 include:a.example.net a mx ~all");
    assert_eq!(spf.lookup_terms(), 3);
    assert_eq!(spf.targets(), vec!["a.example.net"]);
    assert_eq!(spf.all(), Some(records::Qualifier::SoftFail));
    assert!(records::is_spf("V=SPF1 -all"));
    assert!(!records::is_spf("v=spf10 -all"));
}

#[test]
fn dmarc_tags_are_read_with_defaults() {
    let dmarc = records::Dmarc::parse(
        "v=DMARC1; p=quarantine; sp=reject; pct=25; rua=mailto:a@example.com,mailto:b@example.net; t=y",
    );
    assert_eq!(dmarc.policy(), Some(Policy::Quarantine));
    assert_eq!(dmarc.subdomain_policy(), Some(Policy::Reject));
    assert_eq!(dmarc.percentage(), Some(25));
    assert!(dmarc.testing());
    assert_eq!(
        dmarc.aggregate_addresses(),
        vec!["a@example.com", "b@example.net"]
    );
    assert!(dmarc.failure_addresses().is_empty());
}

#[test]
fn domains_and_selectors_are_checked_as_dns_names() {
    assert!(records::domain_valid("example.com"));
    assert!(records::domain_valid("mail.example.co.uk"));
    for invalid in [
        "example",
        "Example.com",
        "exa mple.com",
        "-a.example.com",
        "example.123",
        "http://example.com",
        "",
    ] {
        assert!(!records::domain_valid(invalid), "{invalid}");
    }
    assert!(records::selector_valid("google", "example.com"));
    assert!(records::selector_valid("s1.mail", "example.com"));
    assert!(!records::selector_valid("go ogle", "example.com"));
    assert!(!records::selector_valid("", "example.com"));
    // DNS names are at most 253 characters, and the domain's DMARC name adds "_dmarc.".
    let longest = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(50),
    ]
    .join(".")
        + ".com";
    assert!(records::domain_valid(&longest));
    assert!(!records::domain_valid(&format!("e.{longest}")));
}

#[test]
fn the_dmarc_walk_reads_the_names_receivers_read_in_their_order() {
    let names = |list: &[&str]| {
        list.iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        walk::dmarc_candidates("a.b.example.com"),
        names(&["a.b.example.com", "b.example.com", "example.com", "com"])
    );
    // From eight labels or more the walk goes straight to the last seven.
    let seven = [
        "g.f.e.d.c.example.com",
        "f.e.d.c.example.com",
        "e.d.c.example.com",
        "d.c.example.com",
        "c.example.com",
        "example.com",
        "com",
    ];
    for long in [
        "h.g.f.e.d.c.example.com",
        "i.h.g.f.e.d.c.example.com",
        "j.i.h.g.f.e.d.c.example.com",
    ] {
        let mut expected = names(&[long]);
        expected.extend(names(&seven));
        assert_eq!(walk::dmarc_candidates(long), expected, "{long}");
    }
    let reads = walk::Reads::default();
    assert!(
        matches!(walk::dmarc_walk(&reads, "example.com"), Step::Need(name) if name == "_dmarc.example.com")
    );
    assert!(
        matches!(walk::spf_all(&reads, "example.com"), Step::Need(name) if name == "example.com")
    );
}

#[tokio::test]
async fn a_record_at_a_name_receivers_skip_never_decides_the_policy() {
    let domain = Domain {
        name: "i.h.g.f.e.d.c.example.com".to_owned(),
        sends_mail: true,
        selectors: Vec::new(),
    };
    let skipped = Recorded::new(&[(
        "_dmarc.h.g.f.e.d.c.example.com",
        &["v=DMARC1; p=reject; rua=mailto:d@example.com"],
    )]);
    let found = outcomes(domain.clone(), &skipped).await;
    assert_eq!(found[Rule::DmarcPublished.identity().id].0, Outcome::Failed);
    assert_ne!(found[Rule::DmarcPolicy.identity().id].0, Outcome::Passed);
    let read = Recorded::new(&[(
        "_dmarc.g.f.e.d.c.example.com",
        &["v=DMARC1; p=reject; rua=mailto:d@example.com"],
    )]);
    let found = outcomes(domain, &read).await;
    assert_eq!(found[Rule::DmarcPublished.identity().id].0, Outcome::Passed);
    assert_eq!(found[Rule::DmarcPolicy.identity().id].0, Outcome::Passed);
}

const DMARC_RULES: [Rule; 6] = [
    Rule::DmarcPublished,
    Rule::DmarcPolicy,
    Rule::DmarcSubdomainPolicy,
    Rule::DmarcAggregateAddress,
    Rule::DmarcFailureAddress,
    Rule::DmarcReportAuthorised,
];

fn domain_named(name: &str) -> Domain {
    Domain {
        name: name.to_owned(),
        sends_mail: true,
        selectors: Vec::new(),
    }
}

/// The TXT answer of `_dmarc.bank` as read on 4 Dec 2026.
const BANK_SUFFIX_DMARC: &str = "v=DMARC1; p=reject; sp=none; np=reject; psd=y; rua=mailto:dmarcrpts@fTLD.com,mailto:04bd0f9f9f@rua.easydmarc.us";

#[tokio::test]
async fn a_public_suffix_record_never_counts_as_the_domains_own() {
    let bank = Recorded::new(&[
        ("example.bank", &["v=spf1 -all"]),
        ("_dmarc.bank", &[BANK_SUFFIX_DMARC]),
    ]);
    let suffix_reject = Recorded::new(&[
        ("a.example.com", &["v=spf1 -all"]),
        (
            "_dmarc.com",
            &["v=DMARC1; p=reject; sp=reject; psd=y; rua=mailto:reports@registry.com"],
        ),
    ]);
    for (name, resolver) in [("example.bank", &bank), ("a.example.com", &suffix_reject)] {
        let found = outcomes(domain_named(name), resolver).await;
        for rule in DMARC_RULES {
            assert_ne!(
                found[rule.identity().id].0,
                Outcome::Passed,
                "{name} {rule:?}"
            );
        }
        assert_eq!(found[Rule::DmarcPublished.identity().id].0, Outcome::Failed);
        assert_eq!(
            found[Rule::DmarcAggregateAddress.identity().id].0,
            Outcome::Failed
        );
    }
    // Below a public suffix, the Organizational Domain's own record applies.
    let organisation = Recorded::new(&[
        ("a.example.com", &["v=spf1 -all"]),
        (
            "_dmarc.example.com",
            &["v=DMARC1; p=reject; sp=reject; rua=mailto:d@example.com"],
        ),
        ("_dmarc.com", &["v=DMARC1; p=none; sp=none; psd=y"]),
    ]);
    let found = outcomes(domain_named("a.example.com"), &organisation).await;
    for rule in [
        Rule::DmarcPublished,
        Rule::DmarcPolicy,
        Rule::DmarcAggregateAddress,
        Rule::DmarcReportAuthorised,
    ] {
        assert_eq!(found[rule.identity().id].0, Outcome::Passed, "{rule:?}");
    }
    // A public suffix's own reports at a name under it go to another organisation.
    let suffix_itself = Recorded::new(&[
        ("registry.example", &["v=spf1 -all"]),
        (
            "_dmarc.registry.example",
            &["v=DMARC1; p=reject; psd=y; rua=mailto:r@customer.registry.example"],
        ),
    ]);
    let found = outcomes(domain_named("registry.example"), &suffix_itself).await;
    assert_eq!(
        found[Rule::DmarcReportAuthorised.identity().id].0,
        Outcome::Failed
    );
}

#[tokio::test]
async fn the_organisational_domain_record_applies_over_one_between_it_and_the_domain() {
    let between = |record: &'static str| {
        Recorded::new(&[
            ("a.b.example.com", &["v=spf1 -all"]),
            ("_dmarc.b.example.com", &[record]),
            ("_dmarc.example.com", &["v=DMARC1; p=reject; sp=none"]),
        ])
    };
    // No psd tag: the record with the fewest labels names the Organizational Domain.
    let found = outcomes(
        domain_named("a.b.example.com"),
        &between("v=DMARC1; p=reject; sp=reject"),
    )
    .await;
    assert_eq!(found[Rule::DmarcPublished.identity().id].0, Outcome::Passed);
    assert_eq!(found[Rule::DmarcPolicy.identity().id].0, Outcome::Failed);
    // psd=n names its own domain the Organizational Domain, and the walk stops there.
    let found = outcomes(
        domain_named("a.b.example.com"),
        &between("v=DMARC1; p=reject; sp=reject; psd=n"),
    )
    .await;
    assert_eq!(found[Rule::DmarcPolicy.identity().id].0, Outcome::Passed);
}

#[tokio::test]
async fn several_records_at_one_name_are_discarded_and_the_walk_goes_on() {
    let several: &[&str] = &["v=DMARC1; p=none", "v=DMARC1; p=quarantine"];
    let parent = Recorded::new(&[
        ("a.example.com", &["v=spf1 -all"]),
        ("_dmarc.a.example.com", several),
        ("_dmarc.example.com", &["v=DMARC1; p=reject; sp=reject"]),
    ]);
    let found = outcomes(domain_named("a.example.com"), &parent).await;
    assert_eq!(found[Rule::DmarcPublished.identity().id].0, Outcome::Passed);
    assert_eq!(found[Rule::DmarcPolicy.identity().id].0, Outcome::Passed);
    let alone = Recorded::new(&[
        ("a.example.com", &["v=spf1 -all"]),
        ("_dmarc.a.example.com", several),
    ]);
    let found = outcomes(domain_named("a.example.com"), &alone).await;
    assert_eq!(found[Rule::DmarcPublished.identity().id].0, Outcome::Failed);
}

/// Answers the recorded names at once and never answers an outside report address's
/// authorisation name, as a resolver that waits out its own timeout on each.
struct SlowAuthorisations {
    inner: Recorded,
    reads: std::sync::atomic::AtomicUsize,
}

impl DnsResolver for SlowAuthorisations {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if name.contains("._report._dmarc.") {
            return Box::pin(std::future::pending::<Read>());
        }
        self.inner.txt(name)
    }

    fn dnssec<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Dnssec> {
        self.inner.dnssec(name)
    }

    fn describe(&self) -> &str {
        "recorded answers"
    }
}

#[tokio::test]
async fn report_address_lookups_stop_when_the_run_budget_ends() {
    let addresses: Vec<String> = (0..200)
        .map(|index| format!("mailto:reports@d{index}.example.net"))
        .collect();
    let dmarc = format!("v=DMARC1; p=reject; rua={}", addresses.join(","));
    let resolver = SlowAuthorisations {
        inner: Recorded::new(&[
            ("example.com", &["v=spf1 -all"]),
            ("_dmarc.example.com", &[dmarc.as_str()]),
        ]),
        reads: std::sync::atomic::AtomicUsize::new(0),
    };
    let budget = tokio::time::Instant::now() + Duration::from_millis(200);
    let run = tokio::time::timeout(
        Duration::from_secs(10),
        run_domain(
            &resolver,
            Domain {
                name: "example.com".to_owned(),
                sends_mail: true,
                selectors: Vec::new(),
            },
            budget,
        ),
    )
    .await
    .expect("the run ends with its budget");
    let found: HashMap<_, _> = run
        .results
        .iter()
        .map(|result| {
            (
                result.collection().rule.id,
                (result.outcome(), result.collection().coverage.state()),
            )
        })
        .collect();
    let authorised = &found[Rule::DmarcReportAuthorised.identity().id];
    assert_eq!(authorised.0, Outcome::InsufficientEvidence);
    assert_ne!(authorised.1, CoverageState::Complete);
    assert_eq!(found[Rule::DmarcPolicy.identity().id].0, Outcome::Passed);
    assert!(resolver.reads.load(std::sync::atomic::Ordering::SeqCst) < addresses.len());
}

// The routes and the schedule, against the database.

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";

struct Fixture {
    pool: sqlx::PgPool,
    router: Router,
    resolver: Arc<dyn DnsResolver>,
    workspace: String,
    operator: String,
}

async fn fixture(resolver: Recorded) -> Fixture {
    fixture_with(Arc::new(resolver)).await
}

/// A fixture whose lookups wait for the returned gate, so a run stays in progress while the test acts.
async fn held_fixture(inner: Recorded) -> (Fixture, Arc<Gated>) {
    let gate = Arc::new(Gated::new(inner));
    (fixture_with(gate.clone()).await, gate)
}

async fn fixture_with(resolver: Arc<dyn DnsResolver>) -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let router = crate::app(state, Path::new("unused")).layer(Extension(resolver.clone()));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    Fixture {
        pool,
        router,
        resolver,
        workspace,
        operator,
    }
}

async fn session(
    pool: &sqlx::PgPool,
    router: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = send(
        router,
        "",
        Method::POST,
        "/api/session",
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn send(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> axum::response::Response {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json");
    router
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn call(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = send(router, cookie, method, path, body).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn add(test: &Fixture, name: &str, selectors: &[&str]) -> (StatusCode, Value) {
    call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains",
        Some(json!({"name": name, "sendsMail": true, "selectors": selectors})),
    )
    .await
}

/// Waits, at most ten seconds, until a run has ended and its results are listed. The state is
/// read once more after that, so every part of it was read after the run recorded.
async fn finished(test: &Fixture) -> Value {
    let read = || {
        call(
            &test.router,
            &test.operator,
            Method::GET,
            "/api/email-domains",
            None,
        )
    };
    for _ in 0..1000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (_, state) = read().await;
        if state["running"] == json!(false) && state["lastRun"] != Value::Null {
            return read().await.1;
        }
    }
    panic!("the run did not end");
}

fn result(domain: &Value, rule: Rule) -> &Value {
    domain["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|result| result["ruleId"] == rule.identity().id)
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn adding_a_domain_and_running_it_shows_each_rules_result() {
    let (test, gate) = held_fixture(
        recorded_with(&[("_dmarc.example.com", Some("v=DMARC1; p=none"))])
            .signed(Dnssec::Validated),
    )
    .await;
    let (status, state) = add(&test, "Example.com.", &["google"]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["domains"][0]["name"], "example.com");
    assert_eq!(state["domains"][0]["results"], json!([]));
    assert_eq!(
        state["schedule"],
        Value::Null,
        "the first domain starts no schedule"
    );
    assert_eq!(add(&test, "example.com", &[]).await.0, StatusCode::CONFLICT);

    let (status, started) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(started["running"], true);
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    gate.open.add_permits(tokio::sync::Semaphore::MAX_PERMITS);
    let state = finished(&test).await;
    let domain = &state["domains"][0];
    assert_eq!(domain["dnssec"], "validated");
    assert_eq!(domain["results"].as_array().unwrap().len(), 11);
    assert_eq!(result(domain, Rule::SpfPublished)["outcome"], "passed");
    assert_eq!(result(domain, Rule::DmarcPolicy)["outcome"], "failed");
    assert_eq!(
        result(domain, Rule::DmarcPolicy)["observations"][0]["detail"],
        "v=DMARC1; p=none"
    );
    assert_eq!(state["lastRun"]["complete"], true);
    assert_eq!(state["resolver"], "recorded answers");
    assert_eq!(state["schedule"], Value::Null, "Run now starts no schedule");
    let unscheduled: bool = sqlx::query_scalar("SELECT interval_hours IS NULL AND next_due_at IS NULL AND lease_expires_at IS NULL FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace).fetch_one(&test.pool).await.unwrap();
    assert!(
        unscheduled,
        "a manual run leaves no interval and no due time, and releases its lease"
    );
    let (status, saved) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 12})),
    )
    .await;
    assert_eq!(
        (status, saved["schedule"]["intervalHours"].clone()),
        (StatusCode::OK, json!(12))
    );
    let counted_from_the_last_run: bool = sqlx::query_scalar("SELECT next_due_at > statement_timestamp() + interval '11 hours' FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace).fetch_one(&test.pool).await.unwrap();
    assert!(counted_from_the_last_run);
    let health = crate::connector_contract::health::current(
        &mut test.pool.acquire().await.unwrap(),
        &test.workspace,
        crate::connector_contract::Provider::EmailDomain,
    )
    .await
    .unwrap();
    assert_eq!(
        health,
        crate::connector_contract::health::HealthState::Verified
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_dns_failure_is_recorded_as_insufficient_evidence_and_degrades_health() {
    let test =
        fixture(Recorded::everything_failing(Reason::Timeout).signed(Dnssec::NotDeterminable))
            .await;
    add(&test, "example.com", &["google"]).await;
    call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    let state = finished(&test).await;
    let domain = &state["domains"][0];
    for result in domain["results"].as_array().unwrap() {
        assert_eq!(
            result["outcome"], "insufficient_evidence",
            "{}",
            result["ruleId"]
        );
        assert_ne!(result["coverage"], "complete");
    }
    assert_eq!(domain["dnssec"], "not_determinable");
    assert_eq!(state["lastRun"]["complete"], false);
    let health = crate::connector_contract::health::current(
        &mut test.pool.acquire().await.unwrap(),
        &test.workspace,
        crate::connector_contract::Provider::EmailDomain,
    )
    .await
    .unwrap();
    assert_eq!(
        health,
        crate::connector_contract::health::HealthState::Degraded
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn only_operators_reach_the_routes_and_each_workspace_sees_only_its_domains() {
    let test = fixture(recorded_with(&[])).await;
    add(&test, "example.com", &["google"]).await;
    call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 12})),
    )
    .await;
    let routes = [
        (Method::GET, "/api/email-domains", None),
        (
            Method::POST,
            "/api/email-domains",
            Some(json!({"name": "other.example", "sendsMail": true, "selectors": []})),
        ),
        (
            Method::PUT,
            "/api/email-domains/schedule",
            Some(json!({"intervalHours": 12})),
        ),
        (Method::DELETE, "/api/email-domains/schedule", None),
        (Method::POST, "/api/email-domains/run", None),
        (Method::DELETE, "/api/email-domains/example.com", None),
    ];
    // The route guard refuses every role but the operator with its one answer for a wrong role.
    for (member, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = session(&test.pool, &test.router, &test.workspace, member, role).await;
        for (method, path, body) in routes.clone() {
            let (status, answer) = call(&test.router, &cookie, method, path, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{member} {path}");
            assert_eq!(answer["error"], "role_not_allowed", "{member} {path}");
        }
    }
    let anonymous = call(&test.router, "", Method::GET, "/api/email-domains", None).await;
    assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
    let foreign_workspace = access::random_token().unwrap();
    let foreign = session(
        &test.pool,
        &test.router,
        &foreign_workspace,
        "operator",
        Role::Operator,
    )
    .await;
    let (status, state) = call(
        &test.router,
        &foreign,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["domains"], json!([]));
    assert_eq!(
        call(
            &test.router,
            &foreign,
            Method::DELETE,
            "/api/email-domains/example.com",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &test.router,
            &foreign,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    // Another workspace's operator turns off their own schedule only.
    let (status, theirs) = call(
        &test.router,
        &foreign,
        Method::DELETE,
        "/api/email-domains/schedule",
        None,
    )
    .await;
    assert_eq!(
        (status, theirs["schedule"].clone()),
        (StatusCode::OK, Value::Null)
    );
    let (_, mine) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(mine["domains"].as_array().unwrap().len(), 1);
    assert_eq!(
        mine["schedule"]["intervalHours"],
        json!(12),
        "the refused roles and another workspace left this workspace's schedule on"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn invalid_requests_are_refused_and_a_removed_domain_is_no_longer_listed() {
    let test = fixture(recorded_with(&[])).await;
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    for name in ["example", "http://example.com", "exa mple.com", ""] {
        assert_eq!(
            add(&test, name, &[]).await.0,
            StatusCode::BAD_REQUEST,
            "{name}"
        );
    }
    assert_eq!(
        add(&test, "example.com", &["bad selector"]).await.0,
        StatusCode::BAD_REQUEST
    );
    let parked_with_selector = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains",
        Some(json!({"name": "example.com", "sendsMail": false, "selectors": ["google"]})),
    )
    .await;
    assert_eq!(parked_with_selector.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        add(&test, "example.com", &["Google", "google"]).await.1["domains"][0]["selectors"],
        json!(["google"])
    );
    for hours in [0, 169, -1] {
        let (status, _) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            "/api/email-domains/schedule",
            Some(json!({"intervalHours": hours})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
    }
    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 6})),
    )
    .await;
    assert_eq!(
        (status, state["schedule"]["intervalHours"].clone()),
        (StatusCode::OK, json!(6))
    );
    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::DELETE,
        "/api/email-domains/example.com",
        None,
    )
    .await;
    assert_eq!(
        (status, state["domains"].clone()),
        (StatusCode::OK, json!([]))
    );
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::DELETE,
            "/api/email-domains/example.com",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind LIKE 'email_domain_%' ORDER BY id",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "email_domain_added",
            "email_domain_schedule_changed",
            "email_domain_removed"
        ]
    );
    let wrong_origin = Request::builder()
        .method(Method::POST)
        .uri("/api/email-domains")
        .header(header::ORIGIN, "http://evil.example")
        .header(header::COOKIE, &test.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": "example.org", "sendsMail": true, "selectors": []}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        test.router
            .clone()
            .oneshot(wrong_origin)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_due_schedule_runs_once_and_is_set_ahead_by_its_interval() {
    let test = fixture(recorded_with(&[])).await;
    add(&test, "example.com", &["google"]).await;
    call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 4})),
    )
    .await;
    sqlx::query("UPDATE email_domain_schedules SET next_due_at = statement_timestamp() - interval '1 minute' WHERE workspace_id = $1")
        .bind(&test.workspace).execute(&test.pool).await.unwrap();
    // Other workspaces' due schedules are in the same table: take only until ours has run.
    for _ in 0..50 {
        if schedule::run_once(&test.pool, test.resolver.as_ref())
            .await
            .unwrap()
        {
            let ran: Option<bool> = sqlx::query_scalar("SELECT complete FROM email_domain_runs WHERE workspace_id = $1 AND trigger = 'scheduled'")
                .bind(&test.workspace).fetch_optional(&test.pool).await.unwrap();
            if ran.is_some() {
                break;
            }
        }
    }
    let (_, state) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(state["domains"][0]["results"].as_array().unwrap().len(), 11);
    let ahead: bool = sqlx::query_scalar("SELECT next_due_at > statement_timestamp() + interval '3 hours' FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace).fetch_one(&test.pool).await.unwrap();
    assert!(ahead);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn turning_the_schedule_off_clears_its_due_time_and_keeps_the_domains() {
    let test = fixture(recorded_with(&[])).await;
    add(&test, "example.com", &["google"]).await;
    call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 4})),
    )
    .await;
    let saved: bool = sqlx::query_scalar("SELECT interval_hours = 4 AND next_due_at IS NOT NULL FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace).fetch_one(&test.pool).await.unwrap();
    assert!(saved);

    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::DELETE,
        "/api/email-domains/schedule",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["schedule"], Value::Null);
    assert_eq!(state["domains"].as_array().unwrap().len(), 1);
    let off: bool = sqlx::query_scalar("SELECT interval_hours IS NULL AND next_due_at IS NULL FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace).fetch_one(&test.pool).await.unwrap();
    assert!(off, "the saved interval and due time are cleared");

    // Run now still reads the listed domains, and a finished run leaves no due time behind.
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let state = finished(&test).await;
    assert_eq!(state["domains"][0]["results"].as_array().unwrap().len(), 11);
    assert_eq!(state["schedule"], Value::Null);
    let still_off: bool = sqlx::query_scalar("SELECT interval_hours IS NULL AND next_due_at IS NULL FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace).fetch_one(&test.pool).await.unwrap();
    assert!(still_off);

    // Turning it off again changes nothing and is not recorded twice; turning it on works again.
    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::DELETE,
        "/api/email-domains/schedule",
        None,
    )
    .await;
    assert_eq!(
        (status, state["schedule"].clone()),
        (StatusCode::OK, Value::Null)
    );
    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 12})),
    )
    .await;
    assert_eq!(
        (status, state["schedule"]["intervalHours"].clone()),
        (StatusCode::OK, json!(12))
    );
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind LIKE 'email_domain_%' ORDER BY id",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "email_domain_added",
            "email_domain_schedule_changed",
            "email_domain_schedule_changed",
            "email_domain_schedule_changed",
        ]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_public_demo_has_no_email_domains() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let state = AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
        oidc: None,
        github: None,
    };
    let dns: Arc<dyn DnsResolver> = Arc::new(Recorded::new(&[]));
    let router = crate::app(state, Path::new("unused")).layer(Extension(dns));
    for (method, path) in [
        (Method::GET, "/api/email-domains"),
        (Method::POST, "/api/email-domains/run"),
    ] {
        assert_eq!(
            call(&router, "", method, path, None).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

/// Holds every lookup until the test opens the gate, so a run is still reading while the test
/// acts.
struct Gated {
    inner: Recorded,
    open: tokio::sync::Semaphore,
    entered: tokio::sync::watch::Sender<bool>,
}

impl Gated {
    fn new(inner: Recorded) -> Self {
        let (entered, _rx) = tokio::sync::watch::channel(false);
        Self {
            inner,
            open: tokio::sync::Semaphore::new(0),
            entered,
        }
    }
}

impl DnsResolver for Gated {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async move {
            self.entered.send_replace(true);
            let _permit = self.open.acquire().await.unwrap();
            self.inner.txt(name).await
        })
    }

    fn dnssec<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Dnssec> {
        self.inner.dnssec(name)
    }

    fn describe(&self) -> &str {
        "recorded answers"
    }
}

struct GatedFixture {
    pool: sqlx::PgPool,
    router: Router,
    gate: Arc<Gated>,
    workspace: String,
    operator: String,
}

async fn gated_fixture(inner: Recorded) -> GatedFixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let gate = Arc::new(Gated::new(inner));
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let dns: Arc<dyn DnsResolver> = gate.clone();
    let router = crate::app(state, Path::new("unused")).layer(Extension(dns));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    let body = json!({"name": "example.com", "sendsMail": true, "selectors": ["google"]});
    let (status, _) = call(
        &router,
        &operator,
        Method::POST,
        "/api/email-domains",
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    GatedFixture {
        pool,
        router,
        gate,
        workspace,
        operator,
    }
}

impl GatedFixture {
    async fn run_now(&self) -> StatusCode {
        call(
            &self.router,
            &self.operator,
            Method::POST,
            "/api/email-domains/run",
            None,
        )
        .await
        .0
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&self.workspace)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn wait_until_reading(&self) {
        let mut rx = self.gate.entered.subscribe();
        rx.wait_for(|&seen| seen).await.unwrap();
    }

    async fn wait_for_runs(&self, runs: i64) {
        for _ in 0..1000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if self.count(RUNS).await >= runs {
                return;
            }
        }
        panic!("expected {runs} runs to finish");
    }

    /// Opens the gate and waits, at most ten seconds, until `runs` runs are recorded; then
    /// waits as long again for any further run that should not record.
    async fn release_and_settle(&self, runs: i64) {
        self.gate
            .open
            .add_permits(tokio::sync::Semaphore::MAX_PERMITS);
        for _ in 0..1000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if self.count(RUNS).await >= runs {
                break;
            }
        }
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self.count(RUNS).await > runs {
                break;
            }
        }
    }
}

const RUNS: &str = "SELECT count(*) FROM email_domain_runs WHERE workspace_id = $1";
const CHECK_RECORDS: &str = "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND target_id = 'example.com'";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_run_that_outlives_its_lease_records_nothing_once_another_run_takes_it() {
    let test = gated_fixture(recorded_with(&[])).await;
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    assert_eq!(test.run_now().await, StatusCode::CONFLICT);
    // A run that died holds Run now off no longer than the shared lease.
    let within_lease: bool = sqlx::query_scalar(
        "SELECT lease_expires_at <= statement_timestamp() + make_interval(secs => $2)
         FROM email_domain_schedules WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .bind(f64::from(
        crate::connector_contract::schedule::LEASE_SECONDS,
    ))
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert!(within_lease);
    // The first run is still reading when its lease ends.
    sqlx::query(
        "UPDATE email_domain_schedules SET lease_expires_at = statement_timestamp() - interval '1 second'
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    test.release_and_settle(1).await;
    assert_eq!(test.count(RUNS).await, 1);
    let rules = super::rules::ALL
        .iter()
        .filter(|rule| rule.applies(&sending()))
        .count();
    assert_eq!(
        test.count(CHECK_RECORDS).await,
        i64::try_from(rules).unwrap()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn removing_a_domain_during_a_run_records_nothing_for_it() {
    let test = gated_fixture(recorded_with(&[])).await;
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::DELETE,
        "/api/email-domains/example.com",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["domains"], json!([]));
    test.release_and_settle(1).await;
    assert_eq!(test.count(RUNS).await, 1);
    assert_eq!(test.count(CHECK_RECORDS).await, 0);
    let health = crate::connector_contract::health::current(
        &mut test.pool.acquire().await.unwrap(),
        &test.workspace,
        crate::connector_contract::Provider::EmailDomain,
    )
    .await
    .unwrap();
    assert_eq!(
        health,
        crate::connector_contract::health::HealthState::NotConfigured
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn updating_a_domain_during_a_run_records_nothing_for_it() {
    let test = gated_fixture(
        recorded_with(&[
            ("example.com", Some("v=spf1 ip4:192.0.2.1 -all")),
            ("_dmarc.example.com", Some("v=DMARC1; p=reject")),
            (
                "selector2._domainkey.example.com",
                Some("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="),
            ),
            ("steady.example", Some("v=spf1 ip4:192.0.2.1 -all")),
            ("_dmarc.steady.example", Some("v=DMARC1; p=reject")),
            (
                "selector2._domainkey.steady.example",
                Some("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="),
            ),
        ])
        .signed(Dnssec::Validated),
    )
    .await;
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains",
        Some(json!({"name": "steady.example", "sendsMail": true, "selectors": ["selector2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    test.wait_until_reading().await;

    // While the run is reading example.com with selector "google", update it to "selector2".
    let (status, updated) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/example.com",
        Some(json!({"sendsMail": true, "selectors": ["selector2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");

    test.release_and_settle(1).await;
    assert_eq!(test.count(RUNS).await, 1);
    assert_eq!(test.count(CHECK_RECORDS).await, 0);

    let (status, after_first) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let domains = after_first["domains"].as_array().unwrap();
    let edited = domains.iter().find(|d| d["name"] == "example.com").unwrap();
    let steady = domains
        .iter()
        .find(|d| d["name"] == "steady.example")
        .unwrap();
    assert_eq!(edited["selectors"], json!(["selector2"]));
    assert_eq!(edited["lastCheckedAt"], Value::Null);
    assert_eq!(edited["dnssec"], Value::Null);
    assert_eq!(edited["results"], json!([]));
    assert_ne!(steady["lastCheckedAt"], Value::Null);
    assert_eq!(steady["results"].as_array().unwrap().len(), 11);
    assert_eq!(result(steady, Rule::DkimKeyPublished)["outcome"], "passed");

    // The next run reads example.com with the updated selector and records its results.
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    test.wait_for_runs(2).await;
    assert_eq!(test.count(RUNS).await, 2);
    assert_eq!(test.count(CHECK_RECORDS).await, 11);

    let (status, after_second) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let edited_after = after_second["domains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "example.com")
        .unwrap();
    assert_ne!(edited_after["lastCheckedAt"], Value::Null);
    assert_eq!(edited_after["results"].as_array().unwrap().len(), 11);
    assert_eq!(
        result(edited_after, Rule::DkimKeyPublished)["outcome"],
        "passed"
    );
}

async fn schedule_fence(test: &GatedFixture) -> i64 {
    sqlx::query_scalar("SELECT claim_fence FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace)
        .fetch_one(&test.pool)
        .await
        .unwrap()
}

const SCHEDULED_RUNS: &str =
    "SELECT count(*) FROM email_domain_runs WHERE workspace_id = $1 AND trigger = 'scheduled'";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_scheduled_claim_waits_for_a_live_lease_and_takes_an_expired_one() {
    // Run now reads failing answers, which would degrade health if that run recorded.
    let test = gated_fixture(Recorded::everything_failing(Reason::Timeout)).await;
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    sqlx::query("UPDATE email_domain_schedules SET interval_hours = 24, next_due_at = statement_timestamp() - interval '1 second' WHERE workspace_id = $1")
        .bind(&test.workspace).execute(&test.pool).await.unwrap();
    let fence = schedule_fence(&test).await;
    let healthy = recorded_with(&[]);
    // Other workspaces' due schedules are in the same table: claim until none is left.
    for _ in 0..50 {
        if !schedule::run_once(&test.pool, &healthy).await.unwrap() {
            break;
        }
    }
    assert_eq!(schedule_fence(&test).await, fence);
    assert_eq!(test.count(SCHEDULED_RUNS).await, 0);
    sqlx::query("UPDATE email_domain_schedules SET lease_expires_at = statement_timestamp() - interval '1 second' WHERE workspace_id = $1")
        .bind(&test.workspace).execute(&test.pool).await.unwrap();
    for _ in 0..50 {
        if !schedule::run_once(&test.pool, &healthy).await.unwrap()
            || test.count(SCHEDULED_RUNS).await > 0
        {
            break;
        }
    }
    assert_eq!(schedule_fence(&test).await, fence + 1);
    assert_eq!(test.count(SCHEDULED_RUNS).await, 1);
    // The fenced-out Run now run ends and records nothing.
    test.release_and_settle(1).await;
    assert_eq!(test.count(RUNS).await, 1);
    let rules = super::rules::ALL
        .iter()
        .filter(|rule| rule.applies(&sending()))
        .count();
    assert_eq!(
        test.count(CHECK_RECORDS).await,
        i64::try_from(rules).unwrap()
    );
    let health = crate::connector_contract::health::current(
        &mut test.pool.acquire().await.unwrap(),
        &test.workspace,
        crate::connector_contract::Provider::EmailDomain,
    )
    .await
    .unwrap();
    assert_eq!(
        health,
        crate::connector_contract::health::HealthState::Verified
    );
}

/// Whether Connector coverage counts the email domain DMARC record test, and how many SOC 2
/// requirements it names.
async fn dmarc_test_coverage(test: &Fixture) -> (bool, usize) {
    let dmarc = dmarc_test(test).await;
    (
        dmarc["covers"] == json!(true),
        dmarc["requirements"].as_array().unwrap().len(),
    )
}

/// The email domain DMARC record test as Connector coverage lists it.
async fn dmarc_test(test: &Fixture) -> Value {
    email_test(test, Rule::DmarcPublished).await
}

/// An email domain test as Connector coverage lists it.
async fn email_test(test: &Fixture, rule: Rule) -> Value {
    let (status, view) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let connector = view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "email_domain")
        .unwrap();
    let listed = connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == rule.identity().id)
        .unwrap();
    listed.clone()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn connector_coverage_counts_an_email_domain_test_only_when_every_domain_was_read_whole() {
    // example.com answers every lookup; example.org's DMARC lookup times out.
    let test = fixture(recorded_with(&[]).failing("_dmarc.example.org", Reason::Timeout)).await;
    activate_soc2(&test).await;
    add(&test, "example.com", &["google"]).await;
    add(&test, "example.org", &["google"]).await;
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    finished(&test).await;
    let dmarc = dmarc_test(&test).await;
    assert_eq!(dmarc["covers"], false);
    assert!(dmarc["lastCompleteRunAt"].is_string());
    assert!(!dmarc["partialReasons"].as_array().unwrap().is_empty());

    // Once the domain whose lookup failed is removed it no longer holds the count back.
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::DELETE,
        "/api/email-domains/example.org",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dmarc = dmarc_test(&test).await;
    assert_eq!(dmarc["covers"], true);
    assert_eq!(dmarc["partialReasons"], json!([]));
}

async fn activate_soc2(test: &Fixture) {
    activate(test, "aicpa-soc2-security/2017").await;
}

async fn activate(test: &Fixture, pack: &str) {
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/framework-packs/shipped/{pack}/activation"),
        Some(json!({
            "workspaceId": test.workspace, "memberId": "priya",
            "requestId": access::random_token().unwrap(), "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn connector_coverage_counts_an_email_domain_test_once_its_latest_run_read_its_whole_scope() {
    let test = fixture(recorded_with(&[])).await;
    activate_soc2(&test).await;
    let (covers, requirements) = dmarc_test_coverage(&test).await;
    assert!(!covers);
    assert!(requirements > 0);
    add(&test, "example.com", &["google"]).await;
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    finished(&test).await;
    assert_eq!(dmarc_test_coverage(&test).await, (true, requirements));

    // A run whose lookups failed read only part of its scope: the test does not count.
    let partial = fixture(Recorded::everything_failing(Reason::Timeout)).await;
    activate_soc2(&partial).await;
    add(&partial, "example.com", &["google"]).await;
    let (status, _) = call(
        &partial.router,
        &partial.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    finished(&partial).await;
    assert!(!dmarc_test_coverage(&partial).await.0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn with_only_the_email_domain_connected_covered_counts_only_what_its_tests_map_to_directly() {
    let packs = [
        ("aicpa-soc2-security", "2017"),
        ("iso-iec-27001", "2022"),
        ("eu-gdpr", "2016-679"),
    ];
    let test = fixture(recorded_with(&[])).await;
    for (framework, edition) in packs {
        activate(&test, &format!("{framework}/{edition}")).await;
    }
    let direct = crate::test_catalog::direct::shipped().unwrap_or_else(|_| panic!("mappings"));

    // The configuration management starter control names every email domain test. Mapped to CC1.1
    // as well, it puts those tests on a requirement their research does not name, as a starter
    // control once put them on Essential Eight application control.
    let library = crate::control_register::starter_controls::library::require_valid().unwrap();
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/starter-controls/adoptions",
        Some(json!({
            "workspaceId": test.workspace, "memberId": "priya", "requestId": "adopt-configuration",
            "libraryVersion": library.version,
            "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
            "entryIds": ["configuration-management"], "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let control = body["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/mappings",
        Some(json!({
            "workspaceId": test.workspace, "memberId": "priya", "requestId": "map-cc1-1",
            "requirementIdentifier": "CC1.1", "controlId": control
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let coverage = |test: &Fixture| {
        let router = test.router.clone();
        let operator = test.operator.clone();
        async move {
            let (status, view) = call(
                &router,
                &operator,
                Method::GET,
                "/api/connector-coverage",
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{view}");
            view
        }
    };
    let count = |view: &Value, framework: &str, field: &str| -> i64 {
        view["frameworks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["framework"] == framework)
            .unwrap()[field]
            .as_i64()
            .unwrap()
    };

    // With no connector, every pack has tests mapped to it directly and nothing is covered.
    let before = coverage(&test).await;
    for (framework, edition) in packs {
        let mapped: std::collections::BTreeSet<&str> = crate::test_catalog::SHIPPED
            .iter()
            .flat_map(|rule| direct.of(rule.rule.id))
            .filter(|supported| (supported.framework, supported.edition) == (framework, edition))
            .map(|supported| supported.identifier)
            .collect();
        assert_eq!(
            count(&before, framework, "withTest"),
            mapped.len() as i64,
            "{framework}"
        );
        assert_eq!(count(&before, framework, "covered"), 0, "{framework}");
    }

    add(&test, "example.com", &["google"]).await;
    add_parked(&test, "example.org").await;
    run_now(&test).await;
    let after = coverage(&test).await;
    let email = after["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "email_domain")
        .unwrap();
    let mut covering = std::collections::BTreeSet::new();
    for listed in email["tests"].as_array().unwrap() {
        let rule = listed["ruleId"].as_str().unwrap();
        // Each email domain test lists exactly the requirements of the active packs it maps to
        // directly.
        let listed_codes: Vec<(String, String)> = listed["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|requirement| {
                (
                    requirement["framework"].as_str().unwrap().to_owned(),
                    requirement["identifier"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let named: Vec<(String, String)> = direct
            .of(rule)
            .iter()
            .filter(|supported| packs.contains(&(supported.framework, supported.edition)))
            .map(|supported| {
                (
                    supported.framework.to_owned(),
                    supported.identifier.to_owned(),
                )
            })
            .collect();
        assert_eq!(listed_codes, named, "{rule}");
        if listed["covers"] == json!(true) {
            covering.extend(named);
        }
    }
    assert!(!covering.is_empty());
    for (framework, _) in packs {
        // Covered is exactly what the counting email domain tests map to; the other number stays.
        let expected = covering.iter().filter(|(of, _)| of == framework).count() as i64;
        assert_eq!(count(&after, framework, "covered"), expected, "{framework}");
        assert_eq!(
            count(&after, framework, "withTest"),
            count(&before, framework, "withTest"),
            "{framework}"
        );
    }
    assert!(count(&after, "aicpa-soc2-security", "covered") > 0);

    // CC1.1 is not covered, and its detail lists the email domain tests as tests of the mapped
    // control, apart from its own.
    let cc1_1 = ("aicpa-soc2-security".to_owned(), "CC1.1".to_owned());
    assert!(!covering.contains(&cc1_1));
    // Nor is what the configuration management control also covers and no DNS check reads:
    // software installation, unauthorised software and operating procedures.
    for (framework, code) in [
        ("iso-iec-27001", "A.8.19"),
        ("aicpa-soc2-security", "CC6.8"),
        ("iso-iec-27001", "A.5.37"),
    ] {
        assert!(
            !covering.contains(&(framework.to_owned(), code.to_owned())),
            "{code}"
        );
    }
    let (status, listed) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/requirements/CC1.1/control-tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let checking: Vec<&str> = listed["tests"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|listed| listed["controls"][0]["controlId"] == control.as_str())
        .map(|listed| listed["ruleId"].as_str().unwrap())
        .collect();
    for listed in email["tests"].as_array().unwrap() {
        let rule = listed["ruleId"].as_str().unwrap();
        assert!(checking.contains(&rule), "{rule}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn with_only_the_email_domain_connected_no_essential_eight_application_control_requirement_reads_covered()
 {
    const ESSENTIAL_EIGHT: &str = "au-essential-eight/2023-11-ism-2026.09.4";
    let pack = format!("/api/framework-packs/shipped/{ESSENTIAL_EIGHT}");
    let test = fixture(recorded_with(&[])).await;
    activate_soc2(&test).await;
    activate(&test, ESSENTIAL_EIGHT).await;
    let (status, gaps) = call(
        &test.router,
        &test.operator,
        Method::GET,
        &format!("{pack}/requirements"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gaps}");
    let application_control: Vec<&str> = gaps["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|requirement| requirement["parent"] == "E8-AC")
        .map(|requirement| requirement["identifier"].as_str().unwrap())
        .collect();
    assert!(
        application_control.contains(&"ISM-0843"),
        "{application_control:?}"
    );

    // The configuration management starter control names every email domain test. Mapped to
    // application control on workstations, it puts those tests on that requirement, as the
    // starter library's mappings once did.
    let library = crate::control_register::starter_controls::library::require_valid().unwrap();
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/starter-controls/adoptions",
        Some(json!({
            "workspaceId": test.workspace, "memberId": "priya", "requestId": "adopt-configuration",
            "libraryVersion": library.version,
            "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
            "entryIds": ["configuration-management"], "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let control = body["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("{pack}/mappings"),
        Some(json!({
            "workspaceId": test.workspace, "memberId": "priya", "requestId": "map-ism-0843",
            "requirementIdentifier": "ISM-0843", "controlId": control
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    add(&test, "example.com", &["google"]).await;
    add_parked(&test, "example.org").await;
    run_now(&test).await;
    let (status, view) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let email = view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "email_domain")
        .unwrap();
    let mut covering = std::collections::BTreeSet::new();
    for listed in email["tests"].as_array().unwrap() {
        if listed["covers"] == json!(true) {
            covering.extend(
                listed["requirements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|requirement| {
                        (
                            requirement["framework"].as_str().unwrap().to_owned(),
                            requirement["identifier"].as_str().unwrap().to_owned(),
                        )
                    }),
            );
        }
    }
    let covered = |name: &str| -> i64 {
        view["frameworks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["framework"] == name)
            .unwrap()["covered"]
            .as_i64()
            .unwrap()
    };
    // The run counts: the email domain tests cover what they map to directly.
    assert!(covered("aicpa-soc2-security") > 0, "{view}");
    // No application control requirement is covered, and the Essential Eight counts only what a
    // covering test maps to there directly.
    for code in &application_control {
        assert!(
            !covering.contains(&("au-essential-eight".to_owned(), (*code).to_owned())),
            "{code}"
        );
    }
    assert_eq!(
        covered("au-essential-eight"),
        covering
            .iter()
            .filter(|(of, _)| of == "au-essential-eight")
            .count() as i64,
        "{view}"
    );

    // ISM-0843's detail lists the email domain tests as tests of its mapped control, apart from
    // its own.
    let (status, listed) = call(
        &test.router,
        &test.operator,
        Method::GET,
        &format!("{pack}/requirements/ISM-0843/control-tests"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let checking: Vec<&str> = listed["tests"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|listed| listed["controls"][0]["controlId"] == control.as_str())
        .map(|listed| listed["ruleId"].as_str().unwrap())
        .collect();
    for listed in email["tests"].as_array().unwrap() {
        let rule = listed["ruleId"].as_str().unwrap();
        assert!(checking.contains(&rule), "{rule}");
    }
}

/// Lists a parked domain: it never sends mail, so no selector signs for it.
async fn add_parked(test: &Fixture, name: &str) {
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains",
        Some(json!({"name": name, "sendsMail": false, "selectors": []})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn remove(test: &Fixture, name: &str) {
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::DELETE,
        &format!("/api/email-domains/{name}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Runs every listed domain and waits until the run has ended.
async fn run_now(test: &Fixture) {
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    finished(test).await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn connector_coverage_does_not_count_an_email_domain_test_until_a_run_reads_a_domain_added_after_it()
 {
    let test = fixture(recorded_with(&[])).await;
    activate_soc2(&test).await;
    add(&test, "example.com", &["google"]).await;
    run_now(&test).await;
    assert_eq!(dmarc_test(&test).await["covers"], true);

    // A second domain is listed and no run has read it: the first domain's result does not
    // stand for it.
    add(&test, "example.org", &["google"]).await;
    let dmarc = dmarc_test(&test).await;
    assert_eq!(dmarc["covers"], false, "{dmarc}");
    assert_eq!(dmarc["partialReasons"], json!([]));
    assert!(dmarc["lastCompleteRunAt"].is_string());

    run_now(&test).await;
    assert_eq!(dmarc_test(&test).await["covers"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_domain_that_stopped_sending_mail_no_longer_holds_back_the_tests_of_the_domains_that_send()
 {
    // While example.org sends mail, its DMARC lookup times out.
    let test = fixture(recorded_with(&[]).failing("_dmarc.example.org", Reason::Timeout)).await;
    activate_soc2(&test).await;
    add(&test, "example.com", &["google"]).await;
    add(&test, "example.org", &["google"]).await;
    run_now(&test).await;
    let dmarc = dmarc_test(&test).await;
    assert_eq!(dmarc["covers"], false, "{dmarc}");
    assert!(!dmarc["partialReasons"].as_array().unwrap().is_empty());

    // It is listed again as a parked domain. The DMARC test never reads a parked domain, so
    // its old partial result is not of a scope the test applies to.
    remove(&test, "example.org").await;
    add_parked(&test, "example.org").await;
    run_now(&test).await;
    let dmarc = dmarc_test(&test).await;
    assert_eq!(dmarc["covers"], true, "{dmarc}");
    assert_eq!(dmarc["partialReasons"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_domain_that_stopped_sending_mail_is_read_by_the_parked_domain_test_and_by_no_other() {
    let test = fixture(recorded_with(&[])).await;
    activate_soc2(&test).await;
    add(&test, "example.com", &["google"]).await;
    run_now(&test).await;
    assert_eq!(dmarc_test(&test).await["covers"], true);
    assert_eq!(email_test(&test, Rule::ParkedDomain).await["covers"], false);

    // The domain is listed again as a parked one, and no domain sends mail any more: the
    // sending tests keep a result of the domain as it was, which is no longer one of theirs.
    remove(&test, "example.com").await;
    add_parked(&test, "example.com").await;
    run_now(&test).await;
    let dmarc = dmarc_test(&test).await;
    assert_eq!(dmarc["covers"], false, "{dmarc}");
    let parked = email_test(&test, Rule::ParkedDomain).await;
    assert_eq!(parked["covers"], true, "{parked}");
}

#[tokio::test]
async fn sending_domain_without_dkim_selectors_records_setting_not_set_and_stays_complete() {
    let no_selectors = Domain {
        selectors: Vec::new(),
        ..sending()
    };
    let run = run_domain(&recorded_with(&[]), no_selectors, deadline()).await;
    assert!(
        run.complete(),
        "unset DKIM selectors are not a DNS or connection gap"
    );

    for rule in [Rule::DkimKeyPublished, Rule::DkimKeyStrength] {
        let id = rule.identity().id;
        let check = run
            .results
            .iter()
            .find(|result| result.collection().rule.id == id)
            .unwrap_or_else(|| panic!("missing result for {id}"));
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{id}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Partial,
            "{id}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet],
            "{id}"
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::UnconfirmedRoster),
            "{id}"
        );
        assert_eq!(check.blocking_settings(), ["DKIM selectors"], "{id}");
        let verified = portable::export("northwind", check)
            .unwrap()
            .replay_judged([rule.identity()], &[])
            .unwrap();
        assert_eq!(verified.outcome, Outcome::InsufficientEvidence, "{id}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn sending_domain_without_dkim_selectors_keeps_run_complete_and_exposes_unset_settings() {
    let test = fixture(recorded_with(&[])).await;
    let (status, _) = add(&test, "example.com", &[]).await;
    assert_eq!(status, StatusCode::OK);
    run_now(&test).await;

    let (status, email_state) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{email_state}");
    assert_eq!(email_state["lastRun"]["complete"], true, "{email_state}");

    let db_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM email_domain_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert!(db_complete);

    let health = crate::connector_contract::health::current(
        &mut test.pool.acquire().await.unwrap(),
        &test.workspace,
        crate::connector_contract::Provider::EmailDomain,
    )
    .await
    .unwrap();
    assert_eq!(
        health,
        crate::connector_contract::health::HealthState::Verified
    );

    let (status, catalog) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/test-catalog",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog}");

    let domain = &email_state["domains"][0];
    for rule in [Rule::DkimKeyPublished, Rule::DkimKeyStrength] {
        let rule_id = rule.identity().id;
        assert_eq!(result(domain, rule)["outcome"], "insufficient_evidence");
        assert_eq!(result(domain, rule)["coverage"], "partial");

        let listed = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from test catalog"));
        let scope = &listed["scopes"][0];
        assert_eq!(scope["coverageReasons"], json!(["setting_not_set"]));
        assert_eq!(scope["unsetSettings"], json!(["DKIM selectors"]));

        let check_id = scope["checkId"].as_str().unwrap();
        let (status, check_detail) = call(
            &test.router,
            &test.operator,
            Method::GET,
            &format!("/api/checks/{check_id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check_detail}");
        assert_eq!(check_detail["check"]["status"], "insufficient_evidence");
        assert_eq!(
            check_detail["check"]["source"]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(
            check_detail["check"]["source"]["unsetSettings"],
            json!(["DKIM selectors"])
        );
        assert!(
            check_detail["check"]["source"].get("ruleId").is_none(),
            "non-RuleParameters email-domain check must omit source.ruleId: {check_detail}"
        );

        let (status, rule_detail) = call(
            &test.router,
            &test.operator,
            Method::GET,
            &format!("/api/test-catalog/{rule_id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_detail}");
        assert_eq!(
            rule_detail["entry"]["scopes"][0]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(
            rule_detail["entry"]["scopes"][0]["unsetSettings"],
            json!(["DKIM selectors"])
        );
        assert_eq!(
            rule_detail["runs"][0]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(
            rule_detail["runs"][0]["unsetSettings"],
            json!(["DKIM selectors"])
        );
    }
}

async fn finished_run(test: &Fixture, expected_runs: i64) -> Value {
    for _ in 0..1000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let runs: i64 = sqlx::query_scalar(RUNS)
            .bind(&test.workspace)
            .fetch_one(&test.pool)
            .await
            .unwrap();
        if runs >= expected_runs {
            let (_, state) = call(
                &test.router,
                &test.operator,
                Method::GET,
                "/api/email-domains",
                None,
            )
            .await;
            if state["running"] == json!(false) {
                return state;
            }
        }
    }
    panic!("run {expected_runs} did not end");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn updating_a_domain_changes_selectors_and_parked_status_in_place() {
    let test = fixture(
        recorded_with(&[
            ("example.com", Some("v=spf1 ip4:192.0.2.1 -all")),
            ("_dmarc.example.com", Some("v=DMARC1; p=reject")),
            (
                "selector2._domainkey.example.com",
                Some("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="),
            ),
        ])
        .signed(Dnssec::Validated),
    )
    .await;
    assert_eq!(
        add(&test, "example.com", &["google"]).await.0,
        StatusCode::OK
    );

    // Update selectors with whitespace, mixed case and duplicates: normalized in place.
    let (status, updated) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/example.com",
        Some(json!({"sendsMail": true, "selectors": [" Selector2 ", "selector2", ""]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["domains"][0]["name"], "example.com");
    assert_eq!(updated["domains"][0]["sendsMail"], true);
    assert_eq!(updated["domains"][0]["selectors"], json!(["selector2"]));

    // A no-op update succeeds without recording another email_domain_updated event.
    let (status, noop) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/example.com",
        Some(json!({"sendsMail": true, "selectors": [" SELECTOR2 ", "selector2", ""]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{noop}");
    assert_eq!(noop["domains"][0]["selectors"], json!(["selector2"]));

    // Run 1 evaluates the 11 sending rules with the updated DKIM selector.
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let after_first_run = finished_run(&test, 1).await;
    assert_eq!(
        after_first_run["domains"][0]["results"]
            .as_array()
            .unwrap()
            .len(),
        11
    );
    assert_eq!(
        result(&after_first_run["domains"][0], Rule::DkimKeyPublished)["outcome"],
        "passed"
    );

    // Mark the domain as parked: sending rules no longer apply in routes::read, while historical
    // check records stay intact in connector_check_records.
    let (status, parked) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/example.com",
        Some(json!({"sendsMail": false, "selectors": []})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{parked}");
    assert_eq!(parked["domains"][0]["sendsMail"], false);
    assert_eq!(parked["domains"][0]["selectors"], json!([]));
    assert_eq!(parked["domains"][0]["results"], json!([]));
    let stored_after_toggle: i64 = sqlx::query_scalar(CHECK_RECORDS)
        .bind(&test.workspace)
        .fetch_one(&test.pool)
        .await
        .unwrap();
    assert_eq!(stored_after_toggle, 11);

    // Run 2 evaluates the single parked-domain rule (failing because SPF lists a sender);
    // routes::read returns only that 1 rule and drops the 11 prior sending results.
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let after_parked_run = finished_run(&test, 2).await;
    let parked_results = after_parked_run["domains"][0]["results"]
        .as_array()
        .unwrap();
    assert_eq!(parked_results.len(), 1);
    assert_eq!(
        parked_results[0]["ruleId"],
        Rule::ParkedDomain.identity().id
    );
    assert_eq!(parked_results[0]["outcome"], "failed");

    // Toggle back to sending mail and run again: the obsolete parked-domain failure is dropped
    // from routes::read while historical check records stay preserved.
    let (status, sending_again) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/example.com",
        Some(json!({"sendsMail": true, "selectors": ["selector2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sending_again}");
    let sending_before_run = sending_again["domains"][0]["results"].as_array().unwrap();
    assert_eq!(sending_before_run.len(), 11);
    assert!(
        sending_before_run
            .iter()
            .all(|entry| entry["ruleId"] != Rule::ParkedDomain.identity().id)
    );

    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let after_sending_run = finished_run(&test, 3).await;
    let sending_results = after_sending_run["domains"][0]["results"]
        .as_array()
        .unwrap();
    assert_eq!(sending_results.len(), 11);
    assert!(
        sending_results
            .iter()
            .all(|entry| entry["ruleId"] != Rule::ParkedDomain.identity().id)
    );
    assert_eq!(
        result(&after_sending_run["domains"][0], Rule::DkimKeyPublished)["outcome"],
        "passed"
    );
    let total_historical_records: i64 = sqlx::query_scalar(CHECK_RECORDS)
        .bind(&test.workspace)
        .fetch_one(&test.pool)
        .await
        .unwrap();
    assert_eq!(total_historical_records, 23);

    // Only the three real changes recorded email_domain_updated; never connector_scope_changed.
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events
         WHERE workspace_id = $1 AND kind IN ('email_domain_updated', 'connector_scope_changed')
         ORDER BY id",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "email_domain_updated",
            "email_domain_updated",
            "email_domain_updated",
        ]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn updating_a_domain_validates_input_and_isolates_workspaces() {
    let test = fixture(Recorded::new(&[])).await;
    assert_eq!(
        add(&test, "example.com", &["google"]).await.0,
        StatusCode::OK
    );

    let long_selector = "a".repeat(250);
    for body in [
        json!({"sendsMail": false, "selectors": ["google"]}),
        json!({"sendsMail": true, "selectors": ["bad selector!"]}),
        json!({"sendsMail": true, "selectors": [long_selector]}),
    ] {
        let (status, reply) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            "/api/email-domains/example.com",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert_eq!(reply["error"], "invalid_domain");
    }

    // Stored domain remains unchanged after rejected updates.
    let (_, current) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(current["domains"][0]["sendsMail"], true);
    assert_eq!(current["domains"][0]["selectors"], json!(["google"]));

    // Non-operator role is refused with 403.
    let reviewer = session(
        &test.pool,
        &test.router,
        &test.workspace,
        "sam",
        Role::Reviewer,
    )
    .await;
    let (status, _) = call(
        &test.router,
        &reviewer,
        Method::PUT,
        "/api/email-domains/example.com",
        Some(json!({"sendsMail": false, "selectors": []})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another workspace's domain answers byte-identically to a missing domain (404).
    let other_workspace = access::random_token().unwrap();
    let other_operator = session(
        &test.pool,
        &test.router,
        &other_workspace,
        "alex",
        Role::Operator,
    )
    .await;
    let body = Some(json!({"sendsMail": false, "selectors": []}));
    let missing_resp = send(
        &test.router,
        &other_operator,
        Method::PUT,
        "/api/email-domains/missing.example",
        body.clone(),
    )
    .await;
    let other_resp = send(
        &test.router,
        &other_operator,
        Method::PUT,
        "/api/email-domains/example.com",
        body,
    )
    .await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(other_resp.status(), StatusCode::NOT_FOUND);
    let missing_bytes = to_bytes(missing_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let other_bytes = to_bytes(other_resp.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(missing_bytes, other_bytes);
}

#[tokio::test]
async fn failed_spf_inherited_dmarc_and_dnssec_source_report_plain_reasons() {
    let mut resolver =
        Recorded::new(&[("_dmarc.example.com", &["v=DMARC1; p=reject; sp=reject;"])])
            .signed(Dnssec::NotSigned);
    resolver.answers.insert(
        "sub.example.com".to_owned(),
        Ok(Answer {
            texts: Vec::new(),
            nonexistent: true,
            alias: None,
        }),
    );
    resolver.answers.insert(
        "_dmarc.sub.example.com".to_owned(),
        Ok(Answer {
            texts: Vec::new(),
            nonexistent: true,
            alias: None,
        }),
    );
    let domain = Domain {
        name: "sub.example.com".to_owned(),
        sends_mail: true,
        selectors: Vec::new(),
    };
    let report = run_domain(&resolver, domain, deadline()).await;

    let find = |rule: Rule| {
        report
            .results
            .iter()
            .find(|result| result.collection().rule.id == rule.identity().id)
            .expect("rule result present")
    };

    // Failed SPF must state why it failed, never a passing claim.
    let spf = find(Rule::SpfPublished);
    assert_eq!(spf.outcome(), Outcome::Failed);
    assert!(
        spf.description()
            .contains("No SPF record is published at sub.example.com"),
        "unexpected SPF failure description: {}",
        spf.description()
    );
    assert!(
        !spf.description().starts_with("SPF record published"),
        "failed SPF printed passing claim: {}",
        spf.description()
    );
    let dnssec = spf
        .observations()
        .iter()
        .find(|obs| obs.label == "DNSSEC")
        .expect("DNSSEC observation");
    assert_ne!(
        dnssec.source, "Open Compliance domain settings",
        "DNSSEC must be attributed to the DNS resolver"
    );
    assert!(
        dnssec.source.contains("recorded answers"),
        "unexpected DNSSEC source: {}",
        dnssec.source
    );

    // Inherited DMARC passes with an explicit parent-domain explanation, not NXDOMAIN.
    let dmarc = find(Rule::DmarcPublished);
    assert_eq!(dmarc.outcome(), Outcome::Passed);
    assert!(
        dmarc
            .description()
            .contains("Inherited DMARC record from example.com"),
        "unexpected inherited DMARC description: {}",
        dmarc.description()
    );
    assert!(
        !dmarc.description().contains("NXDOMAIN"),
        "passed DMARC description must not print NXDOMAIN: {}",
        dmarc.description()
    );

    // Missing rua on inherited DMARC states the exact failing reason and attributes the parsed
    // DMARC report address note to the governing DNS TXT record, not domain settings.
    let rua = find(Rule::DmarcAggregateAddress);
    assert_eq!(rua.outcome(), Outcome::Failed);
    assert!(
        rua.description()
            .contains("Inherited DMARC record from example.com")
            && rua.description().contains("no aggregate report (rua)"),
        "unexpected rua failure description: {}",
        rua.description()
    );
    let report_obs = rua
        .observations()
        .iter()
        .find(|obs| obs.label == "DMARC report address")
        .expect("DMARC report address observation");
    assert_ne!(
        report_obs.source, "Open Compliance domain settings",
        "parsed DNS notes must attribute to the DNS record, not domain settings"
    );
    assert!(
        report_obs.source.contains("DNS TXT _dmarc.example.com"),
        "expected governing DMARC TXT record source, got: {}",
        report_obs.source
    );

    // DKIM selector note still attributes to Open Compliance domain settings.
    let dkim = find(Rule::DkimKeyPublished);
    let selector_obs = dkim
        .observations()
        .iter()
        .find(|obs| obs.label == "DKIM selectors")
        .expect("DKIM selectors observation");
    assert_eq!(selector_obs.source, "Open Compliance domain settings");
}
