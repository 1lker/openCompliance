//! Reads the names one domain's rules need, in the order the walks ask for them.

use chrono::Utc;
use futures_util::future::join;

use super::{
    resolver::{DnsResolver, Dnssec},
    rules::{self, Domain},
    walk::Reads,
};

/// Reads every name the rules need for a domain, then its DNSSEC status. Each name is read
/// once; a rule that needs a name nobody has read asks for it, so what is fetched is what is
/// judged.
pub(crate) async fn gather(resolver: &dyn DnsResolver, domain: &Domain) -> (Reads, Dnssec) {
    let records = async {
        let mut reads = Reads::default();
        while let Some(name) = rules::missing(&reads, domain) {
            if reads.contains(&name) {
                break;
            }
            let read = resolver.txt(&name).await;
            reads.insert(name, read, Utc::now());
        }
        reads
    };
    join(records, resolver.dnssec(&domain.name)).await
}
