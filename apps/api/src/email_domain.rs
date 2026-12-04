//! Email domains: the operator lists the organisation's domains and the DKIM selectors each
//! signs with, and the platform reads their public DNS records on a schedule to say whether
//! each publishes a valid SPF record, DKIM keys and an enforcing DMARC policy. No credentials:
//! the records are public and are read through the system resolver.

mod catalog;
mod gather;
mod records;
mod resolver;
pub(crate) mod routes;
mod rules;
mod run;
mod schedule;
mod store;
mod walk;

#[cfg(test)]
mod tests;

pub(crate) use catalog::CATALOG;
pub(crate) use resolver::system_resolver;
pub(crate) use schedule::run as run_scheduled;

use records::{Policy, Qualifier};

/// DNS-lookup terms an SPF evaluation may need: RFC 7208 section 4.6.4 (maxSpfDnsLookups).
pub(super) const MAX_SPF_LOOKUPS: usize = 10;

/// Smallest RSA key a published DKIM key may use: Google Workspace Help, "Set up DKIM"
/// advises 2048 bits (minDkimKeyBits).
pub(super) const MIN_DKIM_KEY_BITS: u32 = 2048;

/// The weakest DMARC policy that passes: SCuBA GWS.GMAIL.4.2v1 and MS.EXO.4.2v1 require
/// reject (dmarcMinimumPolicy).
pub(super) const MINIMUM_DMARC_POLICY: Policy = Policy::Reject;

/// The lowest `pct` a DMARC record may carry: Microsoft Learn, "Set up DMARC"
/// (minDmarcPercentage).
pub(super) const MIN_DMARC_PERCENTAGE: u32 = 100;

/// `_dmarc` names read for one domain, the domain and its parents: the tree walk of
/// RFC 9989 reads at most eight.
pub(super) const DMARC_TREE_WALK_QUERIES: usize = 8;

/// Final `all` qualifiers that pass, `-all` and `~all`: SCuBA GWS.GMAIL.3.1v1
/// (spfAcceptedAllQualifiers).
pub(super) const ACCEPTED_ALL_QUALIFIERS: [Qualifier; 2] = [Qualifier::Fail, Qualifier::SoftFail];

/// Hours between scheduled runs until the operator changes it, and the bounds of the
/// choice: the same range as the GitHub schedule.
pub(super) const DEFAULT_INTERVAL_HOURS: i32 = 24;
pub(super) const INTERVAL_HOURS: std::ops::RangeInclusive<i32> = 1..=168;

/// The version of the reader recorded with every result.
pub(super) const COLLECTOR_VERSION: &str = "email-domain-reader-1";
