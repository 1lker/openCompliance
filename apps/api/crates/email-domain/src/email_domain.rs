//! Email domains: the operator lists the organisation's domains and the DKIM selectors each
//! signs with, and the platform reads their public DNS records on a schedule to say whether
//! each publishes a valid SPF record, DKIM keys and an enforcing DMARC policy. No credentials:
//! the records are public and are read through the system resolver.

mod catalog;
pub(crate) mod gather;
pub mod records;
pub mod resolver;
pub mod routes;
pub mod rules;
pub mod run;
pub mod schedule;
mod store;
pub mod walk;

/// The connection signal used by the Email domains row before any DNS run.
pub async fn has_domains(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    Ok(!store::domains(connection, workspace).await?.is_empty())
}

/// Each listed domain that sends mail with the other domains its SPF record lets send it, as last
/// read, for vendor suggestions; `None` for a domain whose record was never read.
pub async fn spf_targets(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Vec<(String, Option<Vec<String>>)>, sqlx::Error> {
    store::spf_targets(connection, workspace).await
}

pub use catalog::CATALOG;
pub use resolver::system_resolver;
pub use schedule::run as run_scheduled;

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

/// The version of the reader recorded with every result.
pub(super) const COLLECTOR_VERSION: &str = "email-domain-reader-1";
