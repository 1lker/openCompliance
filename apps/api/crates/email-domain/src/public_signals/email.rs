//! Email-domain protection of another organisation's domain: the SPF and DMARC rules of Email
//! domains, read the same way and worded the same way. DKIM is left out: its keys sit under
//! selectors that only the domain's owner knows.

use chrono::Utc;
use tokio::time::Instant;

use super::{EmailCheck, EmailSignal, SignalState};
use crate::connector_contract::Outcome;
use crate::email_domain::{
    gather::gather,
    resolver::DnsResolver,
    rules::{self, Context, Domain, Rule},
};

/// The rules read for a vendor's domain, in the order Email domains lists them.
pub(crate) const RULES: [Rule; 4] = [
    Rule::SpfPublished,
    Rule::SpfFailsUnapproved,
    Rule::DmarcPublished,
    Rule::DmarcPolicy,
];

/// The domain as the email rules read it: a domain that sends mail, with no DKIM selectors.
pub(crate) fn domain(name: &str) -> Domain {
    Domain {
        name: name.to_owned(),
        sends_mail: true,
        selectors: Vec::new(),
    }
}

pub(super) async fn read(resolver: &dyn DnsResolver, name: &str, deadline: Instant) -> EmailSignal {
    let domain = domain(name);
    let (reads, dnssec) = gather(resolver, &domain, deadline).await;
    judge(
        &domain,
        &Context {
            reads: &reads,
            resolver: resolver.describe(),
            at: Utc::now(),
            dnssec,
        },
    )
}

/// Decides the rules over finished reads.
pub(crate) fn judge(domain: &Domain, context: &Context<'_>) -> EmailSignal {
    let decided: Vec<(Outcome, EmailCheck)> = RULES
        .iter()
        .map(|rule| {
            let evaluation = rules::evaluate(*rule, domain, context);
            (
                evaluation.outcome,
                EmailCheck {
                    title: rule.identity().title.to_owned(),
                    outcome: evaluation.outcome.as_str().to_owned(),
                    summary: evaluation.summary,
                },
            )
        })
        .collect();
    EmailSignal {
        state: state(decided.iter().map(|(outcome, _)| *outcome)),
        checks: decided.into_iter().map(|(_, check)| check).collect(),
    }
}

/// Met when every rule passed, not met when any failed, otherwise unknown: a rule that could not
/// be read never counts either way.
fn state(outcomes: impl Iterator<Item = Outcome> + Clone) -> SignalState {
    if outcomes.clone().any(|outcome| outcome == Outcome::Failed) {
        SignalState::NotMet
    } else if outcomes
        .into_iter()
        .all(|outcome| outcome == Outcome::Passed)
    {
        SignalState::Met
    } else {
        SignalState::Unknown
    }
}

/// One record of the server's own sending domain, as Settings shows it next to the email relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SenderRecord {
    /// `spf`, `dmarc` or `dkim`.
    pub record: &'static str,
    /// passed, failed or insufficient_evidence.
    pub outcome: &'static str,
}

/// The records receiving servers look at before they trust mail from `name`: an SPF record, a
/// DMARC record and, when the mail provider's selectors are known, its DKIM keys. Reads public
/// DNS only, within ten seconds.
pub async fn read_sender(
    resolver: &dyn DnsResolver,
    name: &str,
    selectors: &[&str],
) -> Vec<SenderRecord> {
    let domain = Domain {
        name: name.to_owned(),
        sends_mail: true,
        selectors: selectors
            .iter()
            .map(|&selector| selector.to_owned())
            .collect(),
    };
    let deadline = Instant::now() + super::EMAIL_BUDGET;
    let (reads, dnssec) = gather(resolver, &domain, deadline).await;
    let context = Context {
        reads: &reads,
        resolver: resolver.describe(),
        at: Utc::now(),
        dnssec,
    };
    let mut rules = vec![("spf", Rule::SpfPublished), ("dmarc", Rule::DmarcPublished)];
    if !selectors.is_empty() {
        rules.push(("dkim", Rule::DkimKeyPublished));
    }
    rules
        .into_iter()
        .map(|(record, rule)| SenderRecord {
            record,
            outcome: rules::evaluate(rule, &domain, &context).outcome.as_str(),
        })
        .collect()
}
