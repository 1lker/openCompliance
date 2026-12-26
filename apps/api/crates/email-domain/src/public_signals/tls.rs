//! The TLS a domain's website serves, as a signal of a vendor.

use open_compliance_connectors::public_tls::{self, Refusal, Unread};

use super::{Lookup, SignalState, TlsSignal, guard_problem};

/// The problem of an expired certificate; the comparison of two reads tells it from other losses.
pub const EXPIRED: &str = "The certificate has expired.";

pub(super) async fn read(domain: &str, lookup: &Lookup) -> TlsSignal {
    let signal = |state, problem: Option<String>| TlsSignal {
        state,
        protocol: None,
        certificate_expires_at: None,
        problem,
    };
    match public_tls::handshake(domain, lookup, public_tls::public_roots()).await {
        Err(unread) => signal(
            SignalState::Unknown,
            Some(match unread {
                Unread::Guard(error) => guard_problem(error),
                Unread::TimedOut => "The TLS handshake timed out.".to_owned(),
                Unread::Unreachable => "The website on port 443 could not be reached.".to_owned(),
            }),
        ),
        Ok(served) => match served.result {
            Ok(version) => TlsSignal {
                protocol: Some(public_tls::protocol_name(version)),
                certificate_expires_at: served.certificate.map(|dates| dates.not_after),
                ..signal(SignalState::Met, None)
            },
            Err(refusal) => signal(SignalState::NotMet, Some(problem(refusal).to_owned())),
        },
    }
}

fn problem(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::Expired => EXPIRED,
        Refusal::NotValidYet => "The certificate is not valid yet.",
        Refusal::WrongName => "The certificate does not cover this domain.",
        Refusal::Revoked => "The certificate is revoked.",
        Refusal::Untrusted => "The certificate is not issued by a publicly trusted authority.",
        Refusal::NoModernProtocol => "The server offers no TLS 1.2 or TLS 1.3 connection.",
        Refusal::Failed => "The TLS handshake failed.",
    }
}
