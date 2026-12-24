//! What each email domain rule decides from the records a run read. Pure: the same reads
//! always give the same result, so recorded DNS answers test every outcome.

use chrono::{DateTime, Utc};

use super::{
    ACCEPTED_ALL_QUALIFIERS, MAX_SPF_LOOKUPS, MIN_DKIM_KEY_BITS, MIN_DMARC_PERCENTAGE,
    MINIMUM_DMARC_POLICY, catalog,
    records::{self, DkimKey, Policy, Qualifier},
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

    fn dns_note(&mut self, key: &str, label: &str, name: &str, detail: String) {
        self.push(
            key.to_owned(),
            label,
            detail,
            format!("DNS TXT {name} through {}", self.context.resolver),
            self.context.at,
        );
    }

    fn resolver_note(&mut self, key: &str, label: &str, detail: String) {
        self.push(
            key.to_owned(),
            label,
            detail,
            format!("DNSSEC check through {}", self.context.resolver),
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

/// What stands between the text records of one name in an observation.
pub(super) const TEXT_SEPARATOR: &str = " | ";

fn joined(texts: &[String]) -> String {
    texts.join(TEXT_SEPARATOR)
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
        tally.resolver_note("dnssec", "DNSSEC", dnssec_text(context.dnssec).to_owned());
    }
    tally.finish(outcome, summary)
}

fn qualifier_all(qualifier: Qualifier) -> &'static str {
    match qualifier {
        Qualifier::Pass => "+all",
        Qualifier::Fail => "-all",
        Qualifier::SoftFail => "~all",
        Qualifier::Neutral => "?all",
    }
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
    match tally.context.reads.get(domain).map(|entry| &entry.read) {
        Some(Ok(answer)) => match spf_records(answer).len() {
            1 => (
                Outcome::Passed,
                format!("One SPF record is published at {domain}."),
            ),
            0 if answer.nonexistent => (
                Outcome::Failed,
                format!("No SPF record is published at {domain} (the DNS name does not exist)."),
            ),
            0 if answer.texts.is_empty() => (
                Outcome::Failed,
                format!("No SPF record is published at {domain}."),
            ),
            0 => (
                Outcome::Failed,
                format!(
                    "No SPF record is published among the {} TXT records at {domain}.",
                    answer.texts.len()
                ),
            ),
            count => (
                Outcome::Failed,
                format!("{domain} publishes {count} SPF records; receivers require exactly one."),
            ),
        },
        Some(Err(reason)) => (
            Outcome::InsufficientEvidence,
            format!(
                "Could not read the SPF record for {domain}: {}.",
                reason.describe()
            ),
        ),
        None => (
            Outcome::InsufficientEvidence,
            format!("Could not read the SPF record for {domain}."),
        ),
    }
}

fn spf_fails_unapproved(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let result = match walk::spf_all(tally.context.reads, domain) {
        Step::Done(result) => result,
        Step::Need(name) => {
            tally.read("SPF record", &name, joined);
            return (
                Outcome::InsufficientEvidence,
                format!("Could not finish reading the SPF record at {name}."),
            );
        }
    };
    let names: Vec<String> = match &result {
        SpfAll::Qualifier(_, names) => names.clone(),
        SpfAll::NoAll(name)
        | SpfAll::NoRecord(name)
        | SpfAll::Several(name)
        | SpfAll::Invalid(name, _)
        | SpfAll::Unreadable(name, _) => vec![name.clone()],
        SpfAll::Unresolvable(_) => vec![domain.to_owned()],
    };
    for name in &names {
        tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
    }
    match result {
        SpfAll::Qualifier(qualifier, _) => {
            let term = qualifier_all(qualifier);
            if ACCEPTED_ALL_QUALIFIERS.contains(&qualifier) {
                (
                    Outcome::Passed,
                    format!("SPF record at {domain} ends in {term}, failing unapproved senders."),
                )
            } else {
                (
                    Outcome::Failed,
                    format!(
                        "SPF record at {domain} ends in {term} instead of -all or ~all, so unapproved senders are not rejected."
                    ),
                )
            }
        }
        SpfAll::NoAll(name) => (
            Outcome::Failed,
            format!("SPF record at {name} has no all mechanism to fail unapproved senders."),
        ),
        SpfAll::NoRecord(name) => (
            Outcome::Failed,
            format!(
                "No SPF record is published at {name}, so unapproved senders are not rejected."
            ),
        ),
        SpfAll::Several(name) => (
            Outcome::Failed,
            format!("{name} publishes multiple SPF records; receivers require exactly one."),
        ),
        SpfAll::Invalid(name, term) => (Outcome::Failed, invalid_spf(&name, &term)),
        SpfAll::Unreadable(name, reason) => (
            Outcome::InsufficientEvidence,
            format!(
                "Could not read the SPF record at {name}: {}.",
                reason.describe()
            ),
        ),
        SpfAll::Unresolvable(target) => {
            tally.dns_note(
                "redirect",
                "SPF redirect",
                domain,
                format!("The redirect to {target} loops, is too long or uses a macro, so it cannot be followed."),
            );
            (
                Outcome::InsufficientEvidence,
                format!("SPF redirect to {target} could not be followed."),
            )
        }
    }
}

fn invalid_spf(name: &str, term: &str) -> String {
    format!(
        "SPF record at {name} holds the term {term}, which is not valid SPF, so receivers return a permanent error."
    )
}

fn spf_only(texts: &[String]) -> Vec<String> {
    texts
        .iter()
        .filter(|text| records::is_spf(text))
        .cloned()
        .collect()
}

fn spf_lookup_limit(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let result = match walk::spf_lookups(tally.context.reads, domain) {
        Step::Done(result) => result,
        Step::Need(name) => {
            tally.read("SPF record", &name, joined);
            return (
                Outcome::InsufficientEvidence,
                format!("Could not finish reading SPF lookups at {name}."),
            );
        }
    };
    match &result {
        SpfCount::Within(count) => {
            tally.read("SPF record", domain, |texts| joined(&spf_only(texts)));
            tally.dns_note(
                "lookups",
                "SPF DNS lookups",
                domain,
                format!("{count} of {MAX_SPF_LOOKUPS} allowed."),
            );
            (
                Outcome::Passed,
                format!(
                    "SPF record at {domain} uses {count} of {MAX_SPF_LOOKUPS} allowed DNS lookups."
                ),
            )
        }
        SpfCount::Over(count) => {
            tally.read("SPF record", domain, |texts| joined(&spf_only(texts)));
            tally.dns_note(
                "lookups",
                "SPF DNS lookups",
                domain,
                format!("At least {count}, more than the {MAX_SPF_LOOKUPS} allowed."),
            );
            (
                Outcome::Failed,
                format!(
                    "SPF record at {domain} needs at least {count} DNS lookups, exceeding the limit of {MAX_SPF_LOOKUPS}."
                ),
            )
        }
        SpfCount::NoRecord => {
            tally.read("SPF record", domain, |texts| joined(&spf_only(texts)));
            tally.dns_note(
                "lookups",
                "SPF DNS lookups",
                domain,
                "The domain publishes no SPF record, so there is nothing to count.".to_owned(),
            );
            (
                Outcome::NotApplicable,
                format!(
                    "No SPF record is published at {domain}, so there are no DNS lookups to count."
                ),
            )
        }
        SpfCount::MissingTarget(name) | SpfCount::Several(name) => {
            tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
            tally.dns_note(
                "lookups",
                "SPF DNS lookups",
                name,
                format!("{name} does not publish exactly one SPF record, so receivers return a permanent error."),
            );
            (
                Outcome::Failed,
                format!(
                    "Included SPF target {name} does not publish exactly one SPF record, so receivers return a permanent error."
                ),
            )
        }
        SpfCount::Invalid(name, term) => {
            tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
            (Outcome::Failed, invalid_spf(name, term))
        }
        SpfCount::Unreadable(name, reason) => {
            tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
            tally.dns_note(
                "lookups",
                "SPF DNS lookups",
                name,
                unreadable(name, *reason),
            );
            (
                Outcome::InsufficientEvidence,
                format!(
                    "Could not read SPF record at {name}: {}.",
                    reason.describe()
                ),
            )
        }
        SpfCount::Unexpandable(name) => {
            tally.read("SPF record", name, |texts| joined(&spf_only(texts)));
            tally.dns_note(
                "lookups",
                "SPF DNS lookups",
                name,
                format!("The record at {name} names an include through a macro, which cannot be expanded."),
            );
            (
                Outcome::InsufficientEvidence,
                format!("SPF record at {name} uses an include macro that cannot be counted."),
            )
        }
    }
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
    if domain.selectors.is_empty() {
        no_selector(tally, &domain.name);
        return (
            Outcome::InsufficientEvidence,
            format!(
                "No DKIM selector is configured for {}; add the selectors the domain signs with.",
                domain.name
            ),
        );
    }
    read_selectors(tally, domain);
    let mut problems: Vec<String> = Vec::new();
    let mut unreadable = false;
    for selector in &domain.selectors {
        match keys(tally.context.reads, selector, &domain.name) {
            Keys::Unreadable => unreadable = true,
            Keys::None => problems.push(format!("selector {selector} has no DKIM key record")),
            Keys::Found(found) => match found.as_slice() {
                [(key, _)] => {
                    if !key.version_valid {
                        problems.push(format!("selector {selector} has an invalid DKIM version"));
                    } else if key.public_key.is_empty() {
                        problems.push(format!("selector {selector} publishes a revoked key"));
                    } else if key.testing {
                        problems.push(format!("selector {selector} is in testing mode (t=y)"));
                    }
                }
                _ => problems.push(format!(
                    "selector {selector} publishes multiple DKIM records"
                )),
            },
        }
    }
    if !problems.is_empty() {
        (
            Outcome::Failed,
            format!(
                "DKIM key check failed for {}: {}.",
                domain.name,
                problems.join("; ")
            ),
        )
    } else if unreadable {
        (
            Outcome::InsufficientEvidence,
            format!("Could not read DKIM DNS records for {}.", domain.name),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "Every configured DKIM selector for {} publishes an active public key.",
                domain.name
            ),
        )
    }
}

fn dkim_key_strength(tally: &mut Tally<'_>, domain: &Domain) -> (Outcome, String) {
    if domain.selectors.is_empty() {
        no_selector(tally, &domain.name);
        return (
            Outcome::InsufficientEvidence,
            format!(
                "No DKIM selector is configured for {}, so key strength could not be checked.",
                domain.name
            ),
        );
    }
    read_selectors(tally, domain);
    let (mut seen, mut undecodable, mut unreadable) = (false, false, false);
    let mut weak: Vec<String> = Vec::new();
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
                        Some(bits) if bits < MIN_DKIM_KEY_BITS => {
                            weak.push(format!("selector {selector} uses a {bits}-bit RSA key"));
                        }
                        Some(_) => {}
                        None => undecodable = true,
                    }
                }
            }
        }
    }
    if !weak.is_empty() {
        (
            Outcome::Failed,
            format!(
                "DKIM key strength for {} is below {MIN_DKIM_KEY_BITS} bits: {}.",
                domain.name,
                weak.join("; ")
            ),
        )
    } else if unreadable {
        (
            Outcome::InsufficientEvidence,
            format!("Could not read DKIM DNS records for {}.", domain.name),
        )
    } else if undecodable {
        (
            Outcome::InsufficientEvidence,
            format!(
                "Published DKIM key for {} could not be decoded to measure RSA bit length.",
                domain.name
            ),
        )
    } else if !seen {
        (
            Outcome::InsufficientEvidence,
            format!(
                "No active DKIM public key is published for {} to measure.",
                domain.name
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "Every RSA DKIM key for {} is at least {MIN_DKIM_KEY_BITS} bits.",
                domain.name
            ),
        )
    }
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
    match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { at, record, .. }) => {
            if let Some(policy) = record.policy() {
                let summary = if at == domain {
                    format!(
                        "DMARC record published at {domain} (p={}).",
                        policy.as_str()
                    )
                } else {
                    format!(
                        "Inherited DMARC record from {at} (p={}) — no record at {domain}.",
                        policy.as_str()
                    )
                };
                (Outcome::Passed, summary)
            } else {
                tally.dns_note(
                    "policy",
                    "DMARC policy",
                    &walk::dmarc_name(&at),
                    "The record has no valid p tag.".to_owned(),
                );
                (
                    Outcome::Failed,
                    format!("DMARC record at {at} has no valid policy (p) tag."),
                )
            }
        }
        Some(DmarcLookup::Several { at, .. }) => {
            tally.dns_note(
                "several",
                "DMARC record",
                &walk::dmarc_name(&at),
                format!("{at} publishes several DMARC records, so receivers discard all of them."),
            );
            (
                Outcome::Failed,
                format!("{at} publishes multiple DMARC records; receivers discard all of them."),
            )
        }
        Some(DmarcLookup::Missing { suffix, .. }) => {
            let (detail, summary) = match suffix {
                Some(suffix) => (
                    format!(
                        "Neither {domain} nor its organisation's domain publishes a DMARC record. The record at {suffix} is the public suffix's own, not {domain}'s."
                    ),
                    format!(
                        "No DMARC record covers {domain} (the record at {suffix} belongs to the public suffix)."
                    ),
                ),
                None => (
                    format!("Neither {domain} nor any parent domain publishes a DMARC record."),
                    format!("No DMARC record is published at {domain} or any parent domain."),
                ),
            };
            tally.dns_note("missing", "DMARC record", &walk::dmarc_name(domain), detail);
            (Outcome::Failed, summary)
        }
        Some(DmarcLookup::Unreadable { .. }) | None => (
            Outcome::InsufficientEvidence,
            format!("Could not read DMARC DNS records for {domain}."),
        ),
    }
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

/// What keeps receivers from applying a record's policy to every message: a `pct` below 100, the
/// testing flag, or an `sp` or `np` that is not a policy. Each counts for `p`, `sp` and `np` alike.
fn enforcement_gaps(record: &records::Dmarc) -> Vec<String> {
    let mut gaps = Vec::new();
    if let Some(percentage) = record
        .percentage()
        .filter(|percentage| *percentage < MIN_DMARC_PERCENTAGE)
    {
        gaps.push(format!("pct is {percentage} instead of 100"));
    }
    if record.testing() {
        gaps.push("testing flag t=y is set".to_owned());
    }
    for name in record.invalid_subdomain_tags() {
        gaps.push(format!(
            "the {name} tag is not none, quarantine or reject, so receivers do not enforce the record"
        ));
    }
    gaps
}

fn dmarc_policy(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { at, record, .. }) => {
            let policy = governing_policy(&record, &at, domain);
            let weak = policy.is_none_or(|policy| policy < MINIMUM_DMARC_POLICY);
            let gaps = enforcement_gaps(&record);
            let detail = format!(
                "Policy {}, percentage {}, testing flag {}.",
                policy.map_or("missing", Policy::as_str),
                record
                    .percentage()
                    .map_or_else(|| "absent".to_owned(), |value| value.to_string()),
                if record.testing() { "set" } else { "not set" },
            );
            tally.dns_note("policy", "DMARC policy", &walk::dmarc_name(&at), detail);
            let origin = if at == domain {
                format!("DMARC record at {domain}")
            } else {
                format!("Inherited DMARC record from {at}")
            };
            if weak || !gaps.is_empty() {
                let mut causes = Vec::new();
                if weak {
                    match policy {
                        Some(p) => {
                            causes.push(format!("policy is {} instead of reject", p.as_str()))
                        }
                        None => causes.push("policy tag is missing".to_owned()),
                    }
                }
                causes.extend(gaps);
                (
                    Outcome::Failed,
                    format!("{origin} fails: {}.", causes.join(", ")),
                )
            } else {
                (Outcome::Passed, format!("{origin} enforces reject."))
            }
        }
        Some(DmarcLookup::Several { at, .. }) => (
            Outcome::Failed,
            format!(
                "{at} publishes multiple DMARC records, so no reject policy applies to {domain}."
            ),
        ),
        Some(DmarcLookup::Missing { .. }) => (
            Outcome::Failed,
            format!("No DMARC record covers {domain}, so no reject policy applies."),
        ),
        Some(DmarcLookup::Unreadable { .. }) | None => (
            Outcome::InsufficientEvidence,
            format!("Could not read the DMARC policy for {domain}."),
        ),
    }
}

fn dmarc_subdomain_policy(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { at, record, .. }) => {
            let invalid = record.invalid_subdomain_tags();
            let subdomain_tag = |name: &str, policy: Option<Policy>| {
                let unset = if invalid.contains(&name) {
                    "not valid"
                } else {
                    "absent"
                };
                policy.map_or(unset, Policy::as_str)
            };
            // Without sp the policy p applies to subdomains, and without np the one of sp.
            let existing = record.subdomain_policy().or_else(|| record.policy());
            tally.dns_note(
                "subdomain",
                "DMARC subdomain policy",
                &walk::dmarc_name(&at),
                format!(
                    "p {}, sp {}, np {}.",
                    record.policy().map_or("missing", Policy::as_str),
                    subdomain_tag("sp", record.subdomain_policy()),
                    subdomain_tag("np", record.non_existent_policy()),
                ),
            );
            let origin = if at == domain {
                format!("DMARC record at {domain}")
            } else {
                format!("Inherited DMARC record from {at}")
            };
            let mut causes = Vec::new();
            match existing {
                None => causes.push("the policy tag is missing".to_owned()),
                Some(policy) if policy < MINIMUM_DMARC_POLICY => {
                    let tag = if record.subdomain_policy().is_some() {
                        "sp"
                    } else {
                        "no sp, so p"
                    };
                    causes.push(format!("{tag}={}", policy.as_str()));
                }
                Some(_) => {}
            }
            if let Some(np) = record
                .non_existent_policy()
                .filter(|p| *p < MINIMUM_DMARC_POLICY)
            {
                causes.push(format!("np={}", np.as_str()));
            }
            causes.extend(enforcement_gaps(&record));
            if !causes.is_empty() {
                (
                    Outcome::Failed,
                    format!(
                        "{origin} does not enforce reject for subdomains ({}).",
                        causes.join(", ")
                    ),
                )
            } else if let Some(sp) = record.subdomain_policy() {
                (
                    Outcome::Passed,
                    format!("{origin} sets subdomain policy to {}.", sp.as_str()),
                )
            } else {
                (
                    Outcome::Passed,
                    format!("{origin} has no sp tag, so its reject policy covers subdomains."),
                )
            }
        }
        Some(DmarcLookup::Several { .. }) | Some(DmarcLookup::Missing { .. }) => {
            tally.dns_note(
                "subdomain",
                "DMARC subdomain policy",
                &walk::dmarc_name(domain),
                "No DMARC record applies, so there is no subdomain policy to compare.".to_owned(),
            );
            (
                Outcome::NotApplicable,
                format!(
                    "No DMARC record covers {domain}, so there is no subdomain policy to check."
                ),
            )
        }
        Some(DmarcLookup::Unreadable { .. }) | None => (
            Outcome::InsufficientEvidence,
            format!("Could not read the DMARC subdomain policy for {domain}."),
        ),
    }
}

fn dmarc_address(tally: &mut Tally<'_>, domain: &str, aggregate: bool) -> (Outcome, String) {
    let (kind, tag) = if aggregate {
        ("aggregate", "rua")
    } else {
        ("failure", "ruf")
    };
    match dmarc_lookup(tally, domain) {
        Some(DmarcLookup::Found { at, record, .. }) => {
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
            tally.dns_note(tag, "DMARC report address", &walk::dmarc_name(&at), detail);
            let origin = if at == domain {
                format!("DMARC record at {domain}")
            } else {
                format!("Inherited DMARC record from {at}")
            };
            if addresses.is_empty() {
                (
                    Outcome::Failed,
                    format!("{origin} has no {kind} report ({tag}) mailto address."),
                )
            } else {
                (
                    Outcome::Passed,
                    format!("{origin} sets {tag} to {}.", addresses.join(", ")),
                )
            }
        }
        Some(DmarcLookup::Several { .. }) | Some(DmarcLookup::Missing { .. }) => {
            tally.dns_note(
                tag,
                "DMARC report address",
                &walk::dmarc_name(domain),
                format!("No DMARC record applies, so there is no {tag} address."),
            );
            (
                Outcome::Failed,
                format!(
                    "No DMARC record covers {domain}, so no {kind} report ({tag}) address is set."
                ),
            )
        }
        Some(DmarcLookup::Unreadable { .. }) | None => (
            Outcome::InsufficientEvidence,
            format!("Could not read the DMARC {kind} report address for {domain}."),
        ),
    }
}

fn dmarc_report_authorised(tally: &mut Tally<'_>, domain: &str) -> (Outcome, String) {
    let Some(lookup) = dmarc_lookup(tally, domain) else {
        return (
            Outcome::InsufficientEvidence,
            format!("Could not read DMARC report destinations for {domain}."),
        );
    };
    match &lookup {
        DmarcLookup::Unreadable { .. } => (
            Outcome::InsufficientEvidence,
            format!("Could not read DMARC report destinations for {domain}."),
        ),
        DmarcLookup::Several { .. } | DmarcLookup::Missing { .. } => {
            tally.dns_note(
                "destinations",
                "DMARC report destinations",
                &walk::dmarc_name(domain),
                "No DMARC record applies, so there are no report addresses to authorise."
                    .to_owned(),
            );
            (
                Outcome::NotApplicable,
                format!(
                    "No DMARC record covers {domain}, so there are no report destinations to authorise."
                ),
            )
        }
        DmarcLookup::Found { at, .. } => {
            let destinations = match walk::destinations(tally.context.reads, &lookup) {
                Step::Done(destinations) => destinations,
                Step::Need(name) => {
                    tally.read("Report authorisation", &name, joined);
                    return (
                        Outcome::InsufficientEvidence,
                        format!("Could not finish checking DMARC report authorisation at {name}."),
                    );
                }
            };
            if destinations.is_empty() {
                tally.dns_note(
                    "destinations",
                    "DMARC report destinations",
                    &walk::dmarc_name(at),
                    "The record names no report address.".to_owned(),
                );
                let origin = if at == domain {
                    format!("DMARC record at {domain}")
                } else {
                    format!("Inherited DMARC record from {at}")
                };
                return (
                    Outcome::NotApplicable,
                    format!("{origin} names no report address to authorise."),
                );
            }
            let mut missing_addresses = Vec::new();
            let mut unreadable = false;
            for destination in &destinations {
                for name in &destination.names {
                    tally.read("Report authorisation", name, joined);
                }
                let detail = match &destination.status {
                    Authorisation::Internal => {
                        format!(
                            "{} is on a domain of the same organisation.",
                            destination.address
                        )
                    }
                    Authorisation::Authorised => {
                        format!("{} authorises these reports.", destination.address)
                    }
                    Authorisation::Missing => {
                        missing_addresses.push(destination.address.clone());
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
                let dmarc_source = walk::dmarc_name(at);
                let source_name = destination
                    .names
                    .first()
                    .map(String::as_str)
                    .unwrap_or(&dmarc_source);
                tally.dns_note(
                    &format!("destination-{}", destination.address),
                    "Report destination",
                    source_name,
                    detail,
                );
            }
            if !missing_addresses.is_empty() {
                (
                    Outcome::Failed,
                    format!(
                        "DMARC report destination {} has no authorisation record.",
                        missing_addresses.join(", ")
                    ),
                )
            } else if unreadable {
                (
                    Outcome::InsufficientEvidence,
                    format!(
                        "Could not verify DMARC report destination authorisation for {domain}."
                    ),
                )
            } else {
                (
                    Outcome::Passed,
                    format!("Every DMARC report destination for {domain} is authorised."),
                )
            }
        }
    }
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
                .is_some_and(|policy| policy >= MINIMUM_DMARC_POLICY)
                && enforcement_gaps(record).is_empty(),
        ),
        Some(DmarcLookup::Several { .. }) | Some(DmarcLookup::Missing { .. }) => Some(false),
        Some(DmarcLookup::Unreadable { .. }) | None => None,
    };
    match (spf, dmarc_ok) {
        (Some(false), Some(false)) => (
            Outcome::Failed,
            format!(
                "Parked domain {domain} is missing both v=spf1 -all and an enforced DMARC reject policy."
            ),
        ),
        (Some(false), _) => (
            Outcome::Failed,
            format!("Parked domain {domain} does not publish v=spf1 -all."),
        ),
        (_, Some(false)) => (
            Outcome::Failed,
            format!("Parked domain {domain} does not have an enforced DMARC reject policy."),
        ),
        (Some(true), Some(true)) => (
            Outcome::Passed,
            format!(
                "Parked domain {domain} publishes v=spf1 -all and an enforced DMARC reject policy."
            ),
        ),
        _ => (
            Outcome::InsufficientEvidence,
            format!("Could not read DNS records for parked domain {domain}."),
        ),
    }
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
