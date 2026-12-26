//! What each website rule decides from what a run read. Pure: the same reading at the same moment
//! always gives the same result.

use chrono::{DateTime, Duration, Utc};
use open_compliance_core::net_guard::NetGuardError;

use super::{
    RENEWAL_DAYS, RENEWAL_LIFETIME_PARTS, catalog,
    reader::{Plain, Probe, Reading},
};
use crate::{
    connector_contract::{
        Coverage, CoverageReason, Observation, Outcome, RuleIdentity, format_when,
    },
    public_tls::{self, Handshake, Refusal, Unread, Validity},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    CertificateValid,
    CertificateRenewed,
    OutdatedTlsRefused,
    HttpRedirects,
}

pub const ALL: [Rule; 4] = [
    Rule::CertificateValid,
    Rule::CertificateRenewed,
    Rule::OutdatedTlsRefused,
    Rule::HttpRedirects,
];

impl Rule {
    pub fn identity(self) -> RuleIdentity {
        catalog::identity(self)
    }
}

/// A rule's decision for one website, with what it rests on.
pub(crate) struct Evaluation {
    pub(crate) outcome: Outcome,
    pub(crate) coverage: Coverage,
    pub(crate) observations: Vec<Observation>,
    pub(crate) summary: String,
}

/// One fact read: what it is called, what it says, and where it was read.
struct Fact {
    key: &'static str,
    label: &'static str,
    detail: String,
    source: String,
}

/// An outcome, the gap in what was read if there is one, and the sentence that says it.
type Decision = (Outcome, Option<CoverageReason>, String);

/// `plain_port_open`: some listed website answered this server on port 80 in the same run
/// ([`answered_plainly`]).
pub(crate) fn evaluate(
    rule: Rule,
    host: &str,
    reading: &Reading,
    plain_port_open: bool,
    at: DateTime<Utc>,
) -> Evaluation {
    let ((outcome, gap, summary), facts) = match rule {
        Rule::CertificateValid => certificate_valid(host, reading),
        Rule::CertificateRenewed => certificate_renewed(host, reading, at),
        Rule::OutdatedTlsRefused => outdated_tls_refused(host, reading),
        Rule::HttpRedirects => http_redirects(host, reading, plain_port_open),
    };
    let coverage = match gap {
        Some(reason) => Coverage::interrupted(reading.https.is_ok(), reason),
        None => Coverage::complete(),
    };
    Evaluation {
        outcome,
        coverage,
        observations: facts
            .into_iter()
            .map(|fact| Observation {
                key: fact.key.to_owned(),
                label: fact.label.to_owned(),
                detail: fact.detail,
                source: fact.source,
                observed_at: at,
            })
            .collect(),
        summary,
    }
}

/// Where a handshake was made.
fn handshake_source(host: &str, reading: &Reading) -> String {
    match &reading.https {
        Ok(served) => format!("TLS handshake with {host} at {}", served.address),
        Err(_) => format!(
            "TLS handshake with {host} on port {}",
            public_tls::HTTPS_PORT
        ),
    }
}

/// Why a website could not be read, as a sentence.
fn unread_text(host: &str, unread: Unread, port: u16) -> String {
    match unread {
        // One sentence for all of them: a different one for an address that is not public would tell
        // the reader which internal names exist.
        Unread::Guard(
            NetGuardError::ResolvedToNonPublicIp
            | NetGuardError::NonPublicIp
            | NetGuardError::DnsLookupFailed
            | NetGuardError::NoResolvedAddresses,
        ) => {
            format!(
                "{host} could not be looked up or leads to an address that is not public, so it was not contacted. Only websites on the public internet can be tested."
            )
        }
        Unread::Guard(_) => format!("{host} is not a public host name, so it was not contacted."),
        Unread::TimedOut => format!("{host} did not answer on port {port} in time."),
        Unread::Unreachable => format!("{host} could not be reached on port {port}."),
    }
}

fn unread(host: &str, unread: Unread, port: u16) -> Decision {
    (
        Outcome::InsufficientEvidence,
        Some(CoverageReason::SourceUnavailable),
        unread_text(host, unread, port),
    )
}

fn refusal_text(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::Expired => "The certificate has expired.",
        Refusal::NotValidYet => "The certificate is not valid yet.",
        Refusal::WrongName => "The certificate does not cover this host name.",
        Refusal::Revoked => "The certificate is revoked.",
        Refusal::Untrusted => {
            "The certificate does not lead to an authority browsers trust, or its chain is incomplete."
        }
        Refusal::NoModernProtocol => "The server refused a TLS 1.2 or TLS 1.3 connection.",
        Refusal::Failed => "The handshake broke off.",
    }
}

fn connection_fact(host: &str, reading: &Reading) -> Fact {
    Fact {
        key: "connection",
        label: "Connection",
        detail: match &reading.https {
            Ok(Handshake {
                result: Ok(version),
                ..
            }) => format!(
                "{} with a trusted certificate.",
                public_tls::protocol_name(*version)
            ),
            Ok(Handshake {
                result: Err(refusal),
                ..
            }) => refusal_text(*refusal).to_owned(),
            Err(reason) => unread_text(host, *reason, public_tls::HTTPS_PORT),
        },
        source: handshake_source(host, reading),
    }
}

fn dates_fact(host: &str, reading: &Reading, dates: Validity) -> Fact {
    Fact {
        key: "certificate-dates",
        label: "Certificate dates",
        detail: format!(
            "Valid from {} to {}.",
            when(dates.not_before),
            when(dates.not_after)
        ),
        source: handshake_source(host, reading),
    }
}

fn when(at: DateTime<Utc>) -> String {
    format_when(Some(at), "")
}

fn certificate_valid(host: &str, reading: &Reading) -> (Decision, Vec<Fact>) {
    let mut facts = vec![connection_fact(host, reading)];
    let served = match &reading.https {
        Ok(served) => served,
        Err(reason) => return (unread(host, *reason, public_tls::HTTPS_PORT), facts),
    };
    facts.extend(
        served
            .certificate
            .map(|dates| dates_fact(host, reading, dates)),
    );
    let decision = match served.result {
        Ok(version) => (
            Outcome::Passed,
            None,
            format!(
                "{host} serves a trusted certificate over {}.",
                public_tls::protocol_name(version)
            ),
        ),
        // The server answered, but with nothing that says what a browser would get.
        Err(Refusal::Failed) => (
            Outcome::InsufficientEvidence,
            Some(CoverageReason::NotStated),
            format!("The connection to {host} broke off before it could be judged."),
        ),
        Err(refusal) => (
            Outcome::Failed,
            None,
            format!(
                "{host} does not open a trusted connection. {}",
                refusal_text(refusal)
            ),
        ),
    };
    (decision, facts)
}

/// How long before its end a certificate must have been replaced.
fn renewal_margin(dates: Validity) -> Duration {
    Duration::days(RENEWAL_DAYS).min((dates.not_after - dates.not_before) / RENEWAL_LIFETIME_PARTS)
}

fn certificate_renewed(host: &str, reading: &Reading, at: DateTime<Utc>) -> (Decision, Vec<Fact>) {
    let served = match &reading.https {
        Ok(served) => served,
        Err(reason) => {
            return (
                unread(host, *reason, public_tls::HTTPS_PORT),
                vec![connection_fact(host, reading)],
            );
        }
    };
    let Some(dates) = served.certificate else {
        return (
            (
                Outcome::InsufficientEvidence,
                Some(CoverageReason::NotStated),
                format!("{host} served no certificate that could be read."),
            ),
            vec![connection_fact(host, reading)],
        );
    };
    let end = when(dates.not_after);
    let left = dates.not_after - at;
    let decision = if left <= Duration::zero() {
        (
            Outcome::Failed,
            None,
            format!("The certificate of {host} ended on {end}."),
        )
    } else if left < renewal_margin(dates) {
        (
            Outcome::Failed,
            None,
            format!(
                "The certificate of {host} ends on {end}, in {}, and has not been renewed.",
                span(left)
            ),
        )
    } else {
        (
            Outcome::Passed,
            None,
            format!(
                "The certificate of {host} is valid for {} more, until {end}.",
                span(left)
            ),
        )
    };
    (decision, vec![dates_fact(host, reading, dates)])
}

/// A time left, in whole days, or in whole hours below two days.
fn span(left: Duration) -> String {
    let (count, unit) = if left >= Duration::days(2) {
        (left.num_days(), "day")
    } else {
        (left.num_hours(), "hour")
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

fn outdated_tls_refused(host: &str, reading: &Reading) -> (Decision, Vec<Fact>) {
    let source = handshake_source(host, reading);
    let (Some(outdated), Ok(_)) = (&reading.outdated, &reading.https) else {
        let reason = match &reading.https {
            Err(reason) => *reason,
            Ok(_) => Unread::Unreachable,
        };
        return (
            unread(host, reason, public_tls::HTTPS_PORT),
            vec![connection_fact(host, reading)],
        );
    };
    let facts = outdated
        .iter()
        .map(|(offered, probe)| Fact {
            key: offered.name(),
            label: offered.name(),
            detail: match probe {
                Probe::Accepted(version) => {
                    format!("The server accepted a {} connection.", version.name())
                }
                Probe::Refused => "The server refused the connection.".to_owned(),
                Probe::Unclear => {
                    "The server neither accepted nor refused the connection.".to_owned()
                }
            },
            source: format!("{source}, offering nothing newer than {}", offered.name()),
        })
        .collect();
    let mut accepted: Vec<&str> = outdated
        .iter()
        .filter_map(|(_, probe)| match probe {
            Probe::Accepted(version) => Some(version.name()),
            Probe::Refused | Probe::Unclear => None,
        })
        .collect();
    accepted.dedup();
    let unclear = outdated.iter().any(|(_, probe)| *probe == Probe::Unclear);
    let gap = unclear.then_some(CoverageReason::NotStated);
    let decision = if !accepted.is_empty() {
        (
            Outcome::Failed,
            gap,
            format!("{host} still accepts {}.", accepted.join(" and ")),
        )
    } else if unclear {
        (
            Outcome::InsufficientEvidence,
            gap,
            format!("{host} did not say whether it refuses TLS 1.0 and TLS 1.1."),
        )
    } else {
        (
            Outcome::Passed,
            None,
            format!("{host} refuses TLS 1.0 and TLS 1.1."),
        )
    };
    (decision, facts)
}

/// The port the plain request goes to, as the sentences name it.
const PLAIN_PORT: u16 = super::reader::HTTP_PORT;

/// Whether a website answered on port 80, which proves that this server can reach that port.
pub(super) fn answered_plainly(reading: &Reading) -> bool {
    matches!(
        reading.http,
        Ok(Plain::Redirect { .. } | Plain::Answered { .. })
    )
}

fn http_redirects(host: &str, reading: &Reading, plain_port_open: bool) -> (Decision, Vec<Fact>) {
    let detail = match &reading.http {
        Err(reason) => unread_text(host, *reason, PLAIN_PORT),
        Ok(Plain::Closed) => format!("The connection to port {PLAIN_PORT} was refused."),
        Ok(Plain::Redirect {
            status,
            encrypted: true,
        }) => format!("Status {status}, a redirect to an https:// address."),
        Ok(Plain::Redirect { status, .. }) => {
            format!("Status {status}, a redirect to an address that is not encrypted.")
        }
        Ok(Plain::Answered { status }) => format!("Status {status}, with no redirect."),
    };
    let facts = vec![Fact {
        key: "plain-request",
        label: "First answer without encryption",
        detail,
        source: format!("GET http://{host}/"),
    }];
    let decision = match &reading.http {
        Err(reason) => unread(host, *reason, PLAIN_PORT),
        Ok(Plain::Redirect {
            encrypted: true, ..
        }) => (
            Outcome::Passed,
            None,
            format!("{host} redirects visitors to HTTPS."),
        ),
        Ok(Plain::Redirect { .. }) => (
            Outcome::Failed,
            None,
            format!("{host} redirects visitors to an address that is not encrypted."),
        ),
        Ok(Plain::Closed) => match &reading.https {
            Ok(_) if plain_port_open => (
                Outcome::Passed,
                None,
                format!("{host} serves nothing without encryption: port {PLAIN_PORT} is closed."),
            ),
            // A firewall in front of this server that rejects the port looks the same.
            Ok(_) => (
                Outcome::InsufficientEvidence,
                Some(CoverageReason::NotStated),
                format!(
                    "The connection to {host} on port {PLAIN_PORT} was refused. No listed website answered this server on that port in this run, so its own network may be blocking the port. Redirect port {PLAIN_PORT} to HTTPS, or list another website that answers there."
                ),
            ),
            // Closed on one port and silent on the other: the website may simply be down.
            Err(reason) => unread(host, *reason, public_tls::HTTPS_PORT),
        },
        Ok(Plain::Answered { status }) if SERVED.contains(status) => (
            Outcome::Failed,
            None,
            format!("{host} serves visitors a page without encryption."),
        ),
        Ok(Plain::Answered { status }) => (
            Outcome::InsufficientEvidence,
            Some(CoverageReason::NotStated),
            format!(
                "{host} answered without encryption with status {status}, which does not say what visitors get."
            ),
        ),
    };
    (decision, facts)
}

/// The statuses that deliver a page.
const SERVED: std::ops::RangeInclusive<u16> = 200..=299;
