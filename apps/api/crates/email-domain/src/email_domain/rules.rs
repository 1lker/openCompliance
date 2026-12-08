//! What each email domain rule decides from the records a run read. Pure: the same reads
//! always give the same result, so recorded DNS answers test every outcome.

use chrono::{DateTime, Utc};

use super::{
    ACCEPTED_ALL_QUALIFIERS, MAX_SPF_LOOKUPS, MIN_DKIM_KEY_BITS, MIN_DMARC_PERCENTAGE,
    MINIMUM_DMARC_POLICY, catalog,
    records::{self, DkimKey, Policy},
    resolver::{Dnssec, Reason},
    walk::{self, Authorisation, DmarcLookup, Entry, Reads, SpfAll, SpfCount, Step, spf_records},
};
use crate::connector_contract::{
    Coverage, CoverageReason, CoverageState, Observation, Outcome, RuleIdentity,
};

/// One domain an operator listed, as the rules read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub name: String,
    /// False for a parked domain, which never sends mail.
    pub sends_mail: bool,
    pub selectors: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    SpfPublished,
    SpfFailsUnapproved,
    SpfLookupLimit,
    DkimKeyPublished,
    DkimKeyStrength,
    DmarcPublished,
    DmarcPolicy,
    DmarcSubdomainPolicy,
    DmarcAggregateAddress,
    DmarcFailureAddress,
    DmarcReportAuthorised,
    ParkedDomain,
}

pub const ALL: [Rule; 12] = [
    Rule::SpfPublished,
    Rule::SpfFailsUnapproved,
    Rule::SpfLookupLimit,
    Rule::DkimKeyPublished,
    Rule::DkimKeyStrength,
    Rule::DmarcPublished,
    Rule::DmarcPolicy,
    Rule::DmarcSubdomainPolicy,
    Rule::DmarcAggregateAddress,
    Rule::DmarcFailureAddress,
    Rule::DmarcReportAuthorised,
    Rule::ParkedDomain,
];

impl Rule {
    pub fn identity(self) -> RuleIdentity {
        catalog::identity(self)
    }

    /// The rules of the research that read a domain that sends mail, and the one that reads
    /// a parked domain.
    pub fn applies(self, domain: &Domain) -> bool {
        self.reads(domain.sends_mail)
    }

    /// Whether the rule reads a domain that sends mail (`true`) or a parked one (`false`).
    pub fn reads(self, sends_mail: bool) -> bool {
        (self == Self::ParkedDomain) != sends_mail
    }
}

/// A rule's decision for one domain, with the records it rests on.
pub(crate) struct Evaluation {
    pub(crate) outcome: Outcome,
    pub(crate) coverage: Coverage,
    pub(crate) observations: Vec<Observation>,
    pub(crate) summary: String,
    pub(crate) blocking_settings: Vec<String>,
}

/// What a run knows when it decides: the reads, the resolver's name, the moment the run
/// finished, and the domain's DNSSEC status.
pub(crate) struct Context<'a> {
    pub(crate) reads: &'a Reads,
    pub(crate) resolver: &'a str,
    pub(crate) at: DateTime<Utc>,
    pub(crate) dnssec: Dnssec,
}

/// Collects observations as a rule reads names, and counts the reads that failed so the
/// result's coverage says so.
struct Tally<'a> {
    context: &'a Context<'a>,
    observations: Vec<Observation>,
    blocking_settings: Vec<String>,
    succeeded: bool,
    failed: bool,
}

impl<'a> Tally<'a> {
    fn new(context: &'a Context<'a>) -> Self {
        Self {
            context,
            observations: Vec::new(),
            blocking_settings: Vec::new(),
            succeeded: false,
            failed: false,
        }
    }

    fn push(
        &mut self,
        key: String,
        label: &str,
        detail: String,
        source: String,
        at: DateTime<Utc>,
    ) {
        self.observations.push(Observation {
            key,
            label: label.to_owned(),
            detail,
            source,
            observed_at: at,
        });
    }

    /// Records what a name held, shown by `render`, and notes a failed read.
    fn read(&mut self, label: &str, name: &str, render: impl Fn(&[String]) -> String) {
        let Some(Entry { read, at }) = self.context.reads.get(name) else {
            self.failed = true;
            self.push(
                format!("read-{name}"),
                label,
                "The name was not read.".to_owned(),
                format!("DNS TXT {name}"),
                self.context.at,
            );
            return;
        };
        let detail = match read {
            Ok(answer) => {
                self.succeeded = true;
                let mut detail = if answer.texts.is_empty() {
                    if answer.nonexistent {
                        "The name does not exist (NXDOMAIN).".to_owned()
                    } else {
                        "The name has no TXT record.".to_owned()
                    }
                } else {
                    render(&answer.texts)
                };
                if let Some(alias) = &answer.alias {
                    detail = format!("{detail} (alias of {alias})");
                }
                detail
            }
            Err(reason) => {
                self.failed = true;
                format!("Could not be read: {}.", reason.describe())
            }
        };
        self.push(
            format!("read-{name}"),
            label,
            detail,
            format!("DNS TXT {name} through {}", self.context.resolver),
            *at,
        );
    }

    fn note(&mut self, key: &str, label: &str, detail: String) {
        self.push(
            key.to_owned(),
            label,
            detail,
            "Open Compliance domain settings".to_owned(),
            self.context.at,
        );
    }

    fn finish(self, outcome: Outcome, summary: String) -> Evaluation {
        let mut coverage = if self.failed {
            Coverage::interrupted(self.succeeded, CoverageReason::SourceUnavailable)
        } else {
            Coverage::complete()
        };
        if !self.blocking_settings.is_empty() && outcome == Outcome::InsufficientEvidence {
            let observed = coverage.state() != CoverageState::Unknown;
            coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        }
        Evaluation {
            outcome,
            coverage,
            observations: self.observations,
            summary,
            blocking_settings: self.blocking_settings,
        }
    }
}

fn joined(texts: &[String]) -> String {
    texts.join(" | ")
}

fn dnssec_text(status: Dnssec) -> &'static str {
    match status {
        Dnssec::Validated => {
            "DNSSEC validated: the answers are signed and the signatures check out."
        }
        Dnssec::NotSigned => "DNSSEC not signed: the zone does not publish signed answers.",
        Dnssec::NotDeterminable => {
            "DNSSEC not determinable: the resolver could not say whether the zone is signed."
        }
    }
}

pub(crate) fn evaluate(rule: Rule, domain: &Domain, context: &Context<'_>) -> Evaluation {
    let mut tally = Tally::new(context);
    let name = domain.name.as_str();
    let (outcome, summary) = match rule {
        Rule::SpfPublished => spf_published(&mut tally, name),
        Rule::SpfFailsUnapproved => spf_fails_unapproved(&mut tally, name),
        Rule::SpfLookupLimit => spf_lookup_limit(&mut tally, name),
        Rule::DkimKeyPublished => dkim_key_published(&mut tally, domain),
        Rule::DkimKeyStrength => dkim_key_strength(&mut tally, domain),
        Rule::DmarcPublished => dmarc_published(&mut tally, name),
        Rule::DmarcPolicy => dmarc_policy(&mut tally, name),
        Rule::DmarcSubdomainPolicy => dmarc_subdomain_policy(&mut tally, name),
        Rule::DmarcAggregateAddress => dmarc_address(&mut tally, name, true),
        Rule::DmarcFailureAddress => dmarc_address(&mut tally, name, false),
        Rule::DmarcReportAuthorised => dmarc_report_authorised(&mut tally, name),
        Rule::ParkedDomain => parked_domain(&mut tally, name),
    };
    if matches!(rule, Rule::SpfPublished | Rule::DmarcPublished) {
        tally.note("dnssec", "DNSSEC", dnssec_text(context.dnssec).to_owned());
    }
    tally.finish(outcome, summary)
}

fn unreadable(name: &str, reason: Reason) -> String {
    format!("{name} could not be read: {}.", reason.describe())
}

fn spf_published(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    tally.read("SPF record", domain, |texts| {
        let spf: Vec<String> = texts
            .iter()
            .filter(|text| records::is_spf(text))
            .cloned()
            .collect();
        if spf.is_empty() {
            format!("No SPF record among {} text records.", texts.len())
        } else {
            joined(&spf)
        }
    });
    let outcome = match tally.context.reads.get(domain).map(|entry| &entry.read) {
        Some(Ok(answer)) => match spf_records(answer).len() {
            1 => Outcome::Passed,
            _ => Outcome::Failed,
        },
        _ => Outcome::InsufficientEvidence,
    };
    (outcome, format!("SPF record published at {domain}."))
}

fn spf_fails_unapproved(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let summary = format!("SPF final all mechanism of {domain}.");
    let result = match walk::spf_all(tally.context.reads, domain) {
        Step::Done(result) => result,
        Step::Need(name) => {
            tally.read("SPF record", &name, joined);
            return (Outcome::InsufficientEvidence, summary);
        }
    };
    let names: Vec<String> = match &result {
        SpfAll::Qualifier(_, names) => names.clone(),
        SpfAll::NoAll(name)
        | SpfAll::NoRecord(name)
        | SpfAll::Several(name)
        | SpfAll::Unreadable(name, _) => vec![name.clone()],
        SpfAll::Unresolvable(_) => vec![domain.to_owned()],
    };
    for name in &names {
        tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
    }
    let outcome = match result {
        SpfAll::Qualifier(qualifier, _) => {
            if ACCEPTED_ALL_QUALIFIERS.contains(&qualifier) {
                Outcome::Passed
            } else {
                Outcome::Failed
            }
        }
        SpfAll::NoAll(_) | SpfAll::NoRecord(_) | SpfAll::Several(_) => Outcome::Failed,
        SpfAll::Unreadable(..) => Outcome::InsufficientEvidence,
        SpfAll::Unresolvable(target) => {
            tally.note(
                "redirect",
                "SPF redirect",
                format!("The redirect to {target} loops, is too long or uses a macro, so it cannot be followed."),
            );
            Outcome::InsufficientEvidence
        }
    };
    (outcome, summary)
}

fn spf_only(texts: &[String]) -> Vec<String> {
    texts
        .iter()
        .filter(|text| records::is_spf(text))
        .cloned()
        .collect()
}

fn spf_lookup_limit(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let summary = format!("SPF DNS lookups needed by {domain}.");
    let result = match walk::spf_lookups(tally.context.reads, domain) {
        Step::Done(result) => result,
        Step::Need(name) => {
            tally.read("SPF record", &name, joined);
            return (Outcome::InsufficientEvidence, summary);
        }
    };
    let outcome = match &result {
        SpfCount::Within(count) => {
            tally.read("SPF record", domain, |texts| joined(&spf_only(texts)));
            tally.note(
                "lookups",
                "SPF DNS lookups",
                format!("{count} of {MAX_SPF_LOOKUPS} allowed."),
            );
            Outcome::Passed
        }
        SpfCount::Over(count) => {
            tally.read("SPF record", domain, |texts| joined(&spf_only(texts)));
            tally.note(
                "lookups",
                "SPF DNS lookups",
                format!("At least {count}, more than the {MAX_SPF_LOOKUPS} allowed."),
            );
            Outcome::Failed
        }
        SpfCount::NoRecord => {
            tally.read("SPF record", domain, |texts| joined(&spf_only(texts)));
            tally.note(
                "lookups",
                "SPF DNS lookups",
                "The domain publishes no SPF record, so there is nothing to count.".to_owned(),
            );
            Outcome::NotApplicable
        }
        SpfCount::MissingTarget(name) | SpfCount::Several(name) => {
            tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
            tally.note(
                "lookups",
                "SPF DNS lookups",
                format!("{name} does not publish exactly one SPF record, so receivers return a permanent error."),
            );
            Outcome::Failed
        }
        SpfCount::Unreadable(name, reason) => {
            tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
            tally.note("lookups", "SPF DNS lookups", unreadable(name, *reason));
            Outcome::InsufficientEvidence
        }
        SpfCount::Unexpandable(name) => {
            tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
            tally.note(
                "lookups",
                "SPF DNS lookups",
                format!("The record at {name} names an include through a macro, which cannot be expanded."),
            );
            Outcome::InsufficientEvidence
        }
    };
    (outcome, summary)
}

pub(crate) fn dkim_name(selector: &str, domain: &str) -> String {
    format!("{selector}._domainkey.{domain}")
}

/// A key record shown without its key material beyond the size.
fn key_summary(text: &str) -> String {
    let key = records::parse_dkim(text);
    let tags: Vec<String> = records::tags(text)
        .into_iter()
        .map(|(name, value)| {
            if name == "p" {
                match key.rsa_bits() {
                    Some(bits) => format!("p=[{bits}-bit RSA key]"),
                    None if key.public_key.is_empty() => "p=[revoked]".to_owned(),
                    None => "p=[key]".to_owned(),
                }
            } else {
                format!("{name}={value}")
            }
        })
        .collect();
    tags.join("; ")
}

/// A selector's key records, or why there are none.
enum Keys {
    Found(Vec<(DkimKey, String)>),
    None,
    Unreadable,
}

fn keys(reads: &Reads, selector: &str, domain: &str) -> Keys {
    match reads
        .get(&dkim_name(selector, domain))
        .map(|entry| &entry.read)
    {
        Some(Ok(answer)) => {
            let found: Vec<(DkimKey, String)> = answer
                .texts
                .iter()
                .filter(|text| records::is_dkim(text))
                .map(|text| (records::parse_dkim(text), text.clone()))
                .collect();
            if found.is_empty() {
                Keys::None
            } else {
                Keys::Found(found)
            }
        }
        _ => Keys::Unreadable,
    }
}

fn read_selectors(tally: &mut Tally<'_>, domain: &Domain) {
    for selector in &domain.selectors {
        tally.read("DKIM key", &dkim_name(selector, &domain.name), |texts| {
            let found: Vec<String> = texts
                .iter()
                .filter(|text| records::is_dkim(text))
                .map(|text| key_summary(text))
                .collect();
            if found.is_empty() {
                format!("No DKIM key record among {} text records.", texts.len())
            } else {
                joined(&found)
            }
        });
    }
}

fn no_selector(tally: &mut Tally<'_>, domain: &str) {
    tally.blocking_settings.push("DKIM selectors".to_owned());
    tally.note(
        "selectors",
        "DKIM selectors",
        format!("No selector is set for {domain}. DNS cannot list selectors, so add the ones the domain signs with."),
    );
}

fn dkim_key_published(tally: &mut Tally<'_>, domain: &Domain) -> (Outcome, String) {
    let summary = format!("DKIM keys published for {}.", domain.name);
    if domain.selectors.is_empty() {
        no_selector(tally, &domain.name);
        return (Outcome::InsufficientEvidence, summary);
    }
    read_selectors(tally, domain);
    let (mut failed, mut unreadable) = (false, false);
    for selector in &domain.selectors {
        match keys(tally.context.reads, selector, &domain.name) {
            Keys::Unreadable => unreadable = true,
            Keys::None => failed = true,
            Keys::Found(found) => match found.as_slice() {
                [(key, _)] => {
                    failed |= !key.version_valid || key.public_key.is_empty() || key.testing;
                }
                _ => failed = true,
            },
        }
    }
    let outcome = if failed {
        Outcome::Failed
    } else if unreadable {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    (outcome, summary)
}

fn dkim_key_strength(tally: &mut Tally<'_>, domain: &Domain) -> (Outcome, String) {
    let summary = format!("DKIM key strength for {}.", domain.name);
    if domain.selectors.is_empty() {
        no_selector(tally, &domain.name);
        return (Outcome::InsufficientEvidence, summary);
    }
    read_selectors(tally, domain);
    let (mut seen, mut weak, mut undecodable, mut unreadable) = (false, false, false, false);
    for selector in &domain.selectors {
        match keys(tally.context.reads, selector, &domain.name) {
            Keys::Unreadable => unreadable = true,
            Keys::None => {}
            Keys::Found(found) => {
                for (key, _) in found.iter().filter(|(key, _)| !key.public_key.is_empty()) {
                    seen = true;
                    if key.fixed_strength() {
                        continue;
                    }
                    match key.rsa_bits() {
                        Some(bits) => weak |= bits < MIN_DKIM_KEY_BITS,
                        None => undecodable = true,
                    }
                }
            }
        }
    }
    let outcome = if weak {
        Outcome::Failed
    } else if !seen || undecodable || unreadable {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    (outcome, summary)
}

fn read_dmarc(tally: &mut Tally<'_>, lookup: &DmarcLookup) {
    let names = match lookup {
        DmarcLookup::Found { read, .. }
        | DmarcLookup::Several { read, .. }
        | DmarcLookup::Missing { read, .. }
        | DmarcLookup::Unreadable { read, .. } => read,
    };
    for name in names {
        tally.read("DMARC record", name, |texts| {
            let dmarc: Vec<String> = texts
                .iter()
                .filter(|text| records::is_dmarc(text))
                .cloned()
                .collect();
            if dmarc.is_empty() {
                format!("No DMARC record among {} text records.", texts.len())
            } else {
                joined(&dmarc)
            }
        });
    }
}

fn dmarc_lookup(tally: &mut Tally<'_>, domain: &str) -> Option<DmarcLookup> {
    match walk::dmarc_walk(tally.context.reads, domain) {
        Step::Done(lookup) => {
            read_dmarc(tally, &lookup);
            Some(lookup)
        }
        Step::Need(name) => {
            tally.read("DMARC record", &name, joined);
            None
        }
    }
}

fn dmarc_published(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let summary = format!("DMARC record covering {domain}.");
    let outcome = match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { record, .. }) => {
            if record.policy().is_some() {
                Outcome::Passed
            } else {
                tally.note(
                    "policy",
                    "DMARC policy",
                    "The record has no valid p tag.".to_owned(),
                );
                Outcome::Failed
            }
        }
        Some(DmarcLookup::Several { at, .. }) => {
            tally.note(
                "several",
                "DMARC record",
                format!("{at} publishes several DMARC records, so receivers discard all of them."),
            );
            Outcome::Failed
        }
        Some(DmarcLookup::Missing { suffix, .. }) => {
            let detail = match suffix {
                Some(suffix) => format!(
                    "Neither {domain} nor its organisation's domain publishes a DMARC record. The record at {suffix} is the public suffix's own, not {domain}'s."
                ),
                None => format!("Neither {domain} nor any parent domain publishes a DMARC record."),
            };
            tally.note("missing", "DMARC record", detail);
            Outcome::Failed
        }
        Some(DmarcLookup::Unreadable { .. }) | None => Outcome::InsufficientEvidence,
    };
    (outcome, summary)
}

/// The policy that governs the domain: the record's `p`, or its `sp` when the record was
/// found at a parent and has one.
fn governing_policy(record: &records::Dmarc, at: &str, domain: &str) -> Option<Policy> {
    if at == domain {
        record.policy()
    } else {
        record.subdomain_policy().or_else(|| record.policy())
    }
}

fn dmarc_policy(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let summary = format!("DMARC policy applying to {domain}.");
    let outcome = match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { at, record, .. }) => {
            let policy = governing_policy(&record, &at, domain);
            let weak = policy.is_none_or(|policy| policy < MINIMUM_DMARC_POLICY);
            let partial = record
                .percentage()
                .is_some_and(|percentage| percentage < MIN_DMARC_PERCENTAGE);
            let detail = format!(
                "Policy {}, percentage {}, testing flag {}.",
                policy.map_or("missing", Policy::as_str),
                record
                    .percentage()
                    .map_or_else(|| "absent".to_owned(), |value| value.to_string()),
                if record.testing() { "set" } else { "not set" },
            );
            tally.note("policy", "DMARC policy", detail);
            if weak || partial || record.testing() {
                Outcome::Failed
            } else {
                Outcome::Passed
            }
        }
        Some(DmarcLookup::Several { .. }) | Some(DmarcLookup::Missing { .. }) => Outcome::Failed,
        Some(DmarcLookup::Unreadable { .. }) | None => Outcome::InsufficientEvidence,
    };
    (outcome, summary)
}

fn dmarc_subdomain_policy(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let summary = format!("DMARC subdomain policy of {domain}.");
    let outcome = match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { record, .. }) => {
            let weaker =
                |policy: Option<Policy>| policy.is_some_and(|policy| policy < MINIMUM_DMARC_POLICY);
            tally.note(
                "subdomain",
                "DMARC subdomain policy",
                format!(
                    "sp {}, np {}.",
                    record.subdomain_policy().map_or("absent", Policy::as_str),
                    record
                        .non_existent_policy()
                        .map_or("absent", Policy::as_str),
                ),
            );
            if weaker(record.subdomain_policy()) || weaker(record.non_existent_policy()) {
                Outcome::Failed
            } else {
                Outcome::Passed
            }
        }
        Some(DmarcLookup::Several { .. }) | Some(DmarcLookup::Missing { .. }) => {
            tally.note(
                "subdomain",
                "DMARC subdomain policy",
                "No DMARC record applies, so there is no subdomain policy to compare.".to_owned(),
            );
            Outcome::NotApplicable
        }
        Some(DmarcLookup::Unreadable { .. }) | None => Outcome::InsufficientEvidence,
    };
    (outcome, summary)
}

fn dmarc_address(tally: &mut Tally<'_>, domain: &str, aggregate: bool) -> (Outcome, String) {
    let (kind, tag) = if aggregate {
        ("aggregate", "rua")
    } else {
        ("failure", "ruf")
    };
    let summary = format!("DMARC {kind} report address of {domain}.");
    let outcome = match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { record, .. }) => {
            let addresses = if aggregate {
                record.aggregate_addresses()
            } else {
                record.failure_addresses()
            };
            let detail = if addresses.is_empty() {
                format!("The record has no valid {tag} mailto address.")
            } else {
                format!("{tag}: {}.", addresses.join(", "))
            };
            tally.note(tag, "DMARC report address", detail);
            if addresses.is_empty() {
                Outcome::Failed
            } else {
                Outcome::Passed
            }
        }
        Some(DmarcLookup::Several { .. }) | Some(DmarcLookup::Missing { .. }) => {
            tally.note(
                tag,
                "DMARC report address",
                format!("No DMARC record applies, so there is no {tag} address."),
            );
            Outcome::Failed
        }
        Some(DmarcLookup::Unreadable { .. }) | None => Outcome::InsufficientEvidence,
    };
    (outcome, summary)
}

fn dmarc_report_authorised(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let summary = format!("DMARC report destinations of {domain}.");
    let Some(lookup) = dmarc_lookup(tally, domain) else {
        return (Outcome::InsufficientEvidence, summary);
    };
    let outcome = match &lookup {
        DmarcLookup::Unreadable { .. } => Outcome::InsufficientEvidence,
        DmarcLookup::Several { .. } | DmarcLookup::Missing { .. } => {
            tally.note(
                "destinations",
                "DMARC report destinations",
                "No DMARC record applies, so there are no report addresses to authorise."
                    .to_owned(),
            );
            Outcome::NotApplicable
        }
        DmarcLookup::Found { .. } => {
            let destinations = match walk::destinations(tally.context.reads, &lookup) {
                Step::Done(destinations) => destinations,
                Step::Need(name) => {
                    tally.read("Report authorisation", &name, joined);
                    return (Outcome::InsufficientEvidence, summary);
                }
            };
            if destinations.is_empty() {
                tally.note(
                    "destinations",
                    "DMARC report destinations",
                    "The record names no report address.".to_owned(),
                );
                return (Outcome::NotApplicable, summary);
            }
            let (mut missing, mut unreadable) = (false, false);
            for destination in &destinations {
                for name in &destination.names {
                    tally.read("Report authorisation", name, joined);
                }
                let detail = match &destination.status {
                    Authorisation::Internal => {
                        format!("{} is on the policy domain.", destination.address)
                    }
                    Authorisation::Authorised => {
                        format!("{} authorises these reports.", destination.address)
                    }
                    Authorisation::Missing => {
                        missing = true;
                        format!(
                            "{} has no authorisation record, so receivers do not send it reports.",
                            destination.address
                        )
                    }
                    Authorisation::Unreadable(reason) => {
                        unreadable = true;
                        format!(
                            "{} could not be checked: {}.",
                            destination.address,
                            reason.describe()
                        )
                    }
                };
                tally.note(
                    &format!("destination-{}", destination.address),
                    "Report destination",
                    detail,
                );
            }
            if missing {
                Outcome::Failed
            } else if unreadable {
                Outcome::InsufficientEvidence
            } else {
                Outcome::Passed
            }
        }
    };
    (outcome, summary)
}

/// The record of a domain that never sends mail: exactly `v=spf1 -all`.
fn parked_spf(text: &str) -> bool {
    let words: Vec<String> = text
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    words == ["v=spf1", "-all"]
}

fn parked_domain(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let summary = format!("Parked domain {domain} refuses mail.");
    tally.read("SPF record", domain, |texts| joined(&spf_only(texts)));
    let spf = match tally.context.reads.get(domain).map(|entry| &entry.read) {
        Some(Ok(answer)) => Some(match spf_records(answer).as_slice() {
            [one] => parked_spf(one),
            _ => false,
        }),
        _ => None,
    };
    let dmarc = dmarc_lookup(tally, domain);
    let dmarc_ok = match &dmarc {
        Some(DmarcLookup::Found { at, record, .. }) => Some(
            governing_policy(record, at, domain)
                .is_some_and(|policy| policy >= MINIMUM_DMARC_POLICY),
        ),
        Some(DmarcLookup::Several { .. }) | Some(DmarcLookup::Missing { .. }) => Some(false),
        Some(DmarcLookup::Unreadable { .. }) | None => None,
    };
    let outcome = match (spf, dmarc_ok) {
        (Some(false), _) | (_, Some(false)) => Outcome::Failed,
        (Some(true), Some(true)) => Outcome::Passed,
        _ => Outcome::InsufficientEvidence,
    };
    (outcome, summary)
}

/// Whether the walks over `reads` for a domain are complete: none still needs a name read.
pub(crate) fn missing(reads: &Reads, domain: &Domain) -> Option<String> {
    let name = domain.name.as_str();
    if domain.sends_mail {
        if let Step::Need(name) = walk::spf_all(reads, name) {
            return Some(name);
        }
        if let Step::Need(name) = walk::spf_lookups(reads, name) {
            return Some(name);
        }
        for selector in &domain.selectors {
            let key = dkim_name(selector, name);
            if !reads.contains(&key) {
                return Some(key);
            }
        }
    } else if !reads.contains(name) {
        return Some(name.to_owned());
    }
    let lookup = match walk::dmarc_walk(reads, name) {
        Step::Need(name) => return Some(name),
        Step::Done(lookup) => lookup,
    };
    if let Step::Need(name) = walk::destinations(reads, &lookup) {
        return Some(name);
    }
    None
}
