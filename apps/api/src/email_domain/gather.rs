//! Reads the names one domain's rules need, in the order the walks ask for them.

use chrono::Utc;
use futures_util::future::join;
use tokio::time::{Instant, timeout_at};

use super::{
    resolver::{DnsResolver, Dnssec},
    rules::{self, Domain},
    walk::Reads,
};

/// Reads every name the rules need for a domain, then its DNSSEC status, until the run's
/// deadline. Each name is read once; a rule that needs a name nobody has read asks for it, so
/// what is fetched is what is judged. A name left unread at the deadline is a failed read, and
/// a DNSSEC status not known by then is not determinable.
pub(crate) async fn gather(
    resolver: &dyn DnsResolver,
    domain: &Domain,
    deadline: Instant,
) -> (Reads, Dnssec) {
    let records = async {
        let mut reads = Reads::default();
        while let Some(name) = rules::missing(&reads, domain) {
            if reads.contains(&name) {
                break;
            }
            let Ok(read) = timeout_at(deadline, resolver.txt(&name)).await else {
                break;
            };
            reads.insert(name, read, Utc::now());
        }
        reads
    };
    let dnssec = async {
        timeout_at(deadline, resolver.dnssec(&domain.name))
            .await
            .unwrap_or(Dnssec::NotDeterminable)
    };
    join(records, dnssec).await
}
