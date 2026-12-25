//! Public security signals of another organisation's domain, read the way anyone on the internet
//! could read them: its email-domain protection from public DNS (the same SPF and DMARC rules as
//! Email domains), the TLS its main website serves, and its `security.txt` file (RFC 9116).
//!
//! Nothing here needs credentials or a scoring service. The only requests are public DNS lookups,
//! one TLS handshake with the domain, bounded HTTPS reads of its website and `security.txt`, and
//! one read of Have I Been Pwned's public breach catalogue for the domain ([`breaches`]). Every
//! address is resolved and checked through the shared outbound guard first, so a domain that
//! resolves to a private, loopback or otherwise non-public address is never contacted, and the
//! catalogue is never asked about it.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use futures_util::future::{BoxFuture, join5};
use open_compliance_core::{
    net_guard::{self, HttpGuardPolicy, NetGuardError},
    validation::{hides_or_reorders, seen_label},
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use utoipa::ToSchema;

use crate::email_domain::resolver::DnsResolver;

pub mod breaches;
pub mod email;
pub mod security_txt;
mod tls;
mod website;
pub use breaches::BreachNotice;
pub use security_txt::HIDDEN_CONTACT;
pub use tls::EXPIRED as TLS_EXPIRED;
pub use website::{WebsiteFinding, WebsiteKind, covers as covers_page};

/// How long the email-domain lookups of one domain may take.
const EMAIL_BUDGET: Duration = Duration::from_secs(10);

/// The most of one text a read keeps, in characters: a DNS record can be far longer.
const MAX_STORED_TEXT: usize = 1000;

/// The longest address a read keeps, in bytes: the database takes no longer source address.
const MAX_STORED_ADDRESS: usize = 2000;

/// The version of the reader recorded with every read.
pub const READER_VERSION: &str = "public-signals-reader-2";

/// Whether a signal holds for the domain. `Unknown` is never read as met or as not met: the
/// domain could not be read, so nothing is claimed about it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignalState {
    Met,
    NotMet,
    Unknown,
}

/// One email-domain rule's result, worded as Email domains words it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailCheck {
    /// The rule's title, as the test catalog names it.
    pub title: String,
    /// passed, failed or insufficient_evidence.
    pub outcome: String,
    /// What the records showed, in the rule's own words.
    pub summary: String,
}

/// Email-domain protection: SPF published and failing unapproved senders, and a DMARC record
/// with a reject policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailSignal {
    pub state: SignalState,
    pub checks: Vec<EmailCheck>,
}

/// The TLS the domain's website serves on port 443.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TlsSignal {
    pub state: SignalState,
    /// The negotiated protocol, such as `TLS 1.3`, when the handshake succeeded.
    #[schema(required = true)]
    pub protocol: Option<String>,
    /// When the served certificate expires, when it could be read.
    #[schema(required = true)]
    pub certificate_expires_at: Option<DateTime<Utc>>,
    /// Why the signal is not met or not known, in a sentence.
    #[schema(required = true)]
    pub problem: Option<String>,
}

/// The domain's `security.txt` file and the security contacts it lists.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityTxtSignal {
    pub state: SignalState,
    /// The address the file was read from, when one answered.
    #[schema(required = true)]
    pub url: Option<String>,
    /// The `Contact` fields: mailto, https or tel addresses.
    pub contacts: Vec<String>,
    /// The `Policy` field, when the file has one.
    #[schema(required = true)]
    pub policy: Option<String>,
    /// The `Expires` field.
    #[schema(required = true)]
    pub expires_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub problem: Option<String>,
}

/// Everything read for one domain at one time.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DomainSignals {
    pub email: EmailSignal,
    pub tls: TlsSignal,
    pub security_txt: SecurityTxtSignal,
    /// Links and certification mentions found at readAt. Absent for legacy or failed reads.
    #[serde(default)]
    pub website: Option<Vec<WebsiteFinding>>,
    /// Breaches the public catalogue listed for the domain at readAt; empty when it listed none that
    /// could be read, so `breachesUnreadable` says whether it listed others.
    /// Absent when the catalogue could not be read, is switched off, or the read is older.
    #[serde(default)]
    pub breaches: Option<Vec<BreachNotice>>,
    /// How many breaches the catalogue lists for the domain that could not be read, so they are
    /// not among `breaches`. Absent when there are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaches_unreadable: Option<u32>,
    /// When `breaches` was read, set only when a later read could not read the catalogue and the
    /// stored notices were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaches_read_at: Option<DateTime<Utc>>,
    pub read_at: DateTime<Utc>,
}

impl DomainSignals {
    /// The same signals as the record may keep them. Much of the text comes from the domain
    /// itself, and one control character would make the database refuse the whole read: they are
    /// dropped with the characters that hide or reorder text, long text is cut and an address too long to keep is left out.
    pub fn storable(&self) -> Self {
        let mut kept = self.clone();
        for check in &mut kept.email.checks {
            check.summary = clean(&check.summary);
        }
        kept.tls.protocol = kept.tls.protocol.as_deref().map(clean);
        kept.tls.problem = kept.tls.problem.as_deref().map(clean);
        let file = &mut kept.security_txt;
        file.url = file.url.take().filter(|url| address_fits(url));
        file.policy = file.policy.take().filter(|url| address_fits(url));
        file.contacts.retain(|contact| address_fits(contact));
        file.problem = file.problem.as_deref().map(clean);
        for finding in kept.website.iter_mut() {
            finding.retain(|item| address_fits(&item.url) && address_fits(&item.source_url));
        }
        for notice in kept.breaches.iter_mut().flatten() {
            notice.title = clean(&notice.title);
            for class in &mut notice.data_classes {
                *class = clean(class);
            }
        }
        kept
    }
}

/// Whether text holds neither a control character nor one that hides or reorders what is around it.
fn is_plain(text: &str) -> bool {
    !text.chars().any(char::is_control) && !hides_or_reorders(text)
}

/// The text made [plain](is_plain), at most `maximum` characters long.
fn plain(text: &str, maximum: usize) -> String {
    seen_label(text)
        .chars()
        .filter(|character| !character.is_control())
        .take(maximum)
        .collect()
}

fn clean(text: &str) -> String {
    plain(text, MAX_STORED_TEXT)
}

fn address_fits(address: &str) -> bool {
    address.len() <= MAX_STORED_ADDRESS && is_plain(address)
}

/// Reads a domain's public signals. Behind a trait so route tests answer from recorded results
/// and never reach the network.
pub trait PublicSignalReader: Send + Sync {
    /// `domain` is a lowercased name that [`crate::email_domain::records::domain_valid`] accepts.
    fn read<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, DomainSignals>;

    /// Whether `domain` is a public host name with public addresses only, or `None` when the
    /// lookup found no address, as while the network is down. Asked before the server lists a
    /// domain nobody typed in, and answered by the server's own address lookup alone.
    fn is_public<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Option<bool>>;

    /// Whether `page`, an address on `domain`, is still there: `false` only when the website
    /// answers that it does not exist, and `None` when it did not say or lies elsewhere.
    fn page_exists<'a>(&'a self, domain: &'a str, page: &'a str) -> BoxFuture<'a, Option<bool>> {
        let _ = (domain, page);
        Box::pin(std::future::ready(None))
    }
}

/// Resolves a host name to socket addresses. Injected so tests never use the system resolver.
pub type Lookup =
    Arc<dyn Fn(String, u16) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> + Send + Sync>;

/// The reader the server uses: public DNS through `dns` for the email rules, and the system's
/// address lookup, checked by the outbound guard, for the TLS handshake and the HTTPS fetch.
pub struct SystemSignalReader {
    dns: Arc<dyn DnsResolver>,
    lookup: Lookup,
    breaches: bool,
}

impl SystemSignalReader {
    pub fn new(dns: Arc<dyn DnsResolver>) -> Self {
        Self::with_lookup(
            dns,
            Arc::new(|host, port| {
                Box::pin(async move {
                    tokio::net::lookup_host((host.as_str(), port))
                        .await
                        .map(Iterator::collect)
                })
            }),
        )
    }

    pub fn with_lookup(dns: Arc<dyn DnsResolver>, lookup: Lookup) -> Self {
        Self {
            dns,
            lookup,
            breaches: true,
        }
    }

    /// The same reader, never asking the breach catalogue: no vendor domain leaves for it.
    pub fn without_breach_notices(mut self) -> Self {
        self.breaches = false;
        self
    }
}

/// Whether the outbound guard admits the domain's website: a public name whose every address is
/// public. `None` when the lookup found no address.
async fn is_public(domain: &str, lookup: &Lookup) -> Option<bool> {
    let checked = net_guard::resolve_and_validate_http_url_with_lookup(
        &format!("https://{domain}/"),
        HttpGuardPolicy::default(),
        |host, port| lookup(host, port),
    )
    .await;
    match checked {
        Ok(_) => Some(true),
        Err(NetGuardError::DnsLookupFailed | NetGuardError::NoResolvedAddresses) => None,
        Err(_) => Some(false),
    }
}

impl PublicSignalReader for SystemSignalReader {
    fn is_public<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(is_public(domain, &self.lookup))
    }

    fn page_exists<'a>(&'a self, domain: &'a str, page: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(website::exists(domain, page, &self.lookup))
    }

    fn read<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, DomainSignals> {
        Box::pin(async move {
            let (email, tls, security_txt, website, breaches) = join5(
                email::read(&*self.dns, domain, Instant::now() + EMAIL_BUDGET),
                tls::read(domain, &self.lookup),
                security_txt::read(domain, &self.lookup),
                website::read(domain, &self.lookup),
                async {
                    if self.breaches {
                        breaches::read(domain, &self.lookup).await
                    } else {
                        None
                    }
                },
            )
            .await;
            let breaches_unreadable = breaches
                .as_ref()
                .map(|listing| listing.unreadable)
                .filter(|unreadable| *unreadable > 0);
            DomainSignals {
                email,
                tls,
                security_txt,
                website,
                breaches: breaches.map(|listing| listing.notices),
                breaches_unreadable,
                breaches_read_at: None,
                read_at: Utc::now(),
            }
        })
    }
}

/// The reader for a server whose DNS is `dns`. With `breach_notices` off it never asks the
/// public breach catalogue.
pub fn system_signal_reader(
    dns: Arc<dyn DnsResolver>,
    breach_notices: bool,
) -> Arc<dyn PublicSignalReader> {
    let reader = SystemSignalReader::new(dns);
    Arc::new(if breach_notices {
        reader
    } else {
        reader.without_breach_notices()
    })
}

/// Why the outbound guard refused or could not resolve a domain, as a sentence for the record.
fn guard_problem(error: open_compliance_core::net_guard::NetGuardError) -> String {
    use open_compliance_core::net_guard::NetGuardError as E;
    match error {
        E::NonPublicIp | E::ResolvedToNonPublicIp => {
            "The domain resolves to a non-public address, so it was not contacted.".to_owned()
        }
        E::DnsLookupFailed | E::NoResolvedAddresses => {
            "The domain has no address that could be looked up.".to_owned()
        }
        _ => "The domain is not a public host name, so it was not contacted.".to_owned(),
    }
}

#[cfg(test)]
mod tests;
