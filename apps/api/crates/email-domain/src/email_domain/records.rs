//! Reads of the three kinds of text record an email domain publishes: SPF (RFC 7208),
//! DKIM keys (RFC 6376) and DMARC policies (RFC 9989).

use std::net::{Ipv4Addr, Ipv6Addr};

use base64::{Engine, engine::general_purpose::STANDARD};
use x509_cert::{
    der::{Decode, Reader, SliceReader, asn1::UintRef},
    spki::SubjectPublicKeyInfoRef,
};

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const DOMAIN_MAX: usize = 253;
const LABEL_MAX: usize = 63;

/// A domain or selector name as DNS allows it: dot-separated labels of letters, digits and
/// hyphens, none starting or ending with a hyphen. International names are written in their
/// punycode form.
fn labels_valid(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|label| {
            (1..=LABEL_MAX).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// The prefix of the longest name read for a domain itself: its DMARC record.
pub(super) const DMARC_PREFIX: &str = "_dmarc.";

/// A lowercase domain of at least two labels whose last label is not a number, short enough
/// that its DMARC name still fits a DNS name.
pub fn domain_valid(name: &str) -> bool {
    DMARC_PREFIX.len() + name.len() <= DOMAIN_MAX
        && name.contains('.')
        && labels_valid(name)
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
}

/// A DKIM selector: one or more labels, which together with `._domainkey.` and the domain
/// still fit a DNS name.
pub fn selector_valid(selector: &str, domain: &str) -> bool {
    labels_valid(selector) && selector.len() + "._domainkey.".len() + domain.len() <= DOMAIN_MAX
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qualifier {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mechanism {
    pub(crate) qualifier: Qualifier,
    pub(crate) name: String,
    pub(crate) argument: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spf {
    pub(crate) mechanisms: Vec<Mechanism>,
    pub(crate) redirect: Option<String>,
    /// The first term that is not valid SPF. Receivers then return a permanent error for the
    /// whole record, wherever the term stands (RFC 7208 section 4.6).
    pub(crate) invalid: Option<String>,
}

/// The version section every SPF record starts with.
const SPF_VERSION: &str = "v=spf1";

/// Whether a text record is an SPF record: it begins with exactly `v=spf1`, then a space or the
/// end (RFC 7208 section 4.5). Receivers discard any other, also one with a space in front.
pub fn is_spf(text: &str) -> bool {
    text.get(..SPF_VERSION.len())
        .is_some_and(|version| version.eq_ignore_ascii_case(SPF_VERSION))
        && matches!(text.as_bytes().get(SPF_VERSION.len()), None | Some(b' '))
}

/// A domain an SPF term names, without the dot that may end it.
fn spf_target(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Whether a mechanism is one RFC 7208 section 5 defines, with the argument it needs.
fn mechanism_valid(name: &str, rest: &str) -> bool {
    let argument = rest.strip_prefix(':').filter(|value| !value.is_empty());
    let address = argument.map(|value| value.split('/').next().unwrap_or(value));
    match name {
        "all" => rest.is_empty(),
        "include" | "exists" => argument.is_some(),
        "ip4" => address.is_some_and(|value| value.parse::<Ipv4Addr>().is_ok()),
        "ip6" => address.is_some_and(|value| value.parse::<Ipv6Addr>().is_ok()),
        "a" | "mx" | "ptr" => rest != ":",
        _ => false,
    }
}

/// Reads an SPF record's terms. Mechanisms after `all` are left out: receivers ignore them
/// (RFC 7208 section 5.1).
pub fn parse_spf(text: &str) -> Spf {
    let mut spf = Spf {
        mechanisms: Vec::new(),
        redirect: None,
        invalid: None,
    };
    for term in text[SPF_VERSION.len()..].split_whitespace() {
        let name_end = term.find([':', '/', '=']).unwrap_or(term.len());
        if term[name_end..].starts_with('=') {
            if !term.starts_with(|first: char| first.is_ascii_alphabetic()) {
                spf.invalid.get_or_insert_with(|| term.to_owned());
            }
            if term[..name_end].eq_ignore_ascii_case("redirect") {
                spf.redirect = Some(spf_target(&term[name_end + 1..]));
            }
            continue;
        }
        let (qualifier, rest) = match term.as_bytes().first() {
            Some(b'+') => (Qualifier::Pass, &term[1..]),
            Some(b'-') => (Qualifier::Fail, &term[1..]),
            Some(b'~') => (Qualifier::SoftFail, &term[1..]),
            Some(b'?') => (Qualifier::Neutral, &term[1..]),
            _ => (Qualifier::Pass, term),
        };
        let name_end = rest.find([':', '/']).unwrap_or(rest.len());
        let name = rest[..name_end].to_ascii_lowercase();
        if !mechanism_valid(&name, &rest[name_end..]) {
            spf.invalid.get_or_insert_with(|| term.to_owned());
        }
        if spf.all().is_some() {
            continue;
        }
        spf.mechanisms.push(Mechanism {
            qualifier,
            name,
            argument: rest[name_end..].strip_prefix(':').map(spf_target),
        });
    }
    spf
}

impl Spf {
    /// The qualifier of the final `all` mechanism, when there is one.
    pub fn all(&self) -> Option<Qualifier> {
        self.mechanisms
            .iter()
            .find(|mechanism| mechanism.name == "all")
            .map(|mechanism| mechanism.qualifier)
    }

    /// The domains this record asks the receiver to read next: each `include`, and the
    /// `redirect` modifier, which a receiver ignores when the record has an `all`.
    pub fn targets(&self) -> Vec<&str> {
        let includes = self
            .mechanisms
            .iter()
            .filter(|mechanism| mechanism.name == "include")
            .filter_map(|mechanism| mechanism.argument.as_deref());
        let redirect = self.redirect.as_deref().filter(|_| self.all().is_none());
        includes.chain(redirect).collect()
    }

    /// The terms that make a receiver query DNS (RFC 7208 section 4.6.4): `include`, `a`,
    /// `mx`, `ptr`, `exists` and the `redirect` modifier a receiver evaluates.
    pub fn lookup_terms(&self) -> usize {
        let mechanisms = self
            .mechanisms
            .iter()
            .filter(|mechanism| {
                matches!(
                    mechanism.name.as_str(),
                    "include" | "a" | "mx" | "ptr" | "exists"
                )
            })
            .count();
        mechanisms + usize::from(self.redirect.is_some() && self.all().is_none())
    }
}

/// The `tag=value` pairs of a DKIM or DMARC record, names lowercased, in order.
pub(crate) fn tags(text: &str) -> Vec<(String, String)> {
    text.split(';')
        .filter_map(|part| {
            let (name, value) = part.split_once('=')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect()
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(candidate, _)| candidate == name)
        .map(|(_, value)| value.as_str())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Policy {
    None,
    Quarantine,
    Reject,
}

impl Policy {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value.to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "quarantine" => Self::Quarantine,
            "reject" => Self::Reject,
            _ => return None,
        })
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dmarc {
    tags: Vec<(String, String)>,
}

/// Whether a text record is a DMARC record: its first tag is `v=DMARC1`.
pub(crate) fn is_dmarc(text: &str) -> bool {
    tags(text)
        .first()
        .is_some_and(|(name, value)| name == "v" && value == "DMARC1")
}

impl Dmarc {
    pub fn parse(text: &str) -> Self {
        Self { tags: tags(text) }
    }

    /// The policy for the domain itself; `None` when the tag is missing or not a policy.
    pub fn policy(&self) -> Option<Policy> {
        tag(&self.tags, "p").and_then(Policy::parse)
    }

    /// The policy for existing subdomains; a missing `sp` leaves them under `p`.
    pub fn subdomain_policy(&self) -> Option<Policy> {
        tag(&self.tags, "sp").and_then(Policy::parse)
    }

    /// The policy for subdomains that do not exist (RFC 9989 `np`).
    pub(crate) fn non_existent_policy(&self) -> Option<Policy> {
        tag(&self.tags, "np").and_then(Policy::parse)
    }

    /// The subdomain policy tags whose value is not a policy. A record with one is applied as
    /// `p=none`, or not at all (RFC 9989 section 4.10.1).
    pub(crate) fn invalid_subdomain_tags(&self) -> Vec<&'static str> {
        ["sp", "np"]
            .into_iter()
            .filter(|name| {
                tag(&self.tags, name).is_some_and(|value| Policy::parse(value).is_none())
            })
            .collect()
    }

    /// The legacy percentage tag, when present and a number.
    pub fn percentage(&self) -> Option<u32> {
        tag(&self.tags, "pct").and_then(|value| value.parse().ok())
    }

    /// The testing flag of RFC 9989: `t=y` asks receivers to treat the policy as a test.
    pub fn testing(&self) -> bool {
        tag(&self.tags, "t").is_some_and(|value| value.eq_ignore_ascii_case("y"))
    }

    /// Whether the record is a public suffix's (RFC 9989 `psd=y`).
    pub(crate) fn public_suffix(&self) -> bool {
        tag(&self.tags, "psd").is_some_and(|value| value.eq_ignore_ascii_case("y"))
    }

    /// Whether the record names its domain as an Organizational Domain (RFC 9989 `psd=n`).
    pub(crate) fn organisational(&self) -> bool {
        tag(&self.tags, "psd").is_some_and(|value| value.eq_ignore_ascii_case("n"))
    }

    pub fn aggregate_addresses(&self) -> Vec<String> {
        addresses(tag(&self.tags, "rua"))
    }

    pub fn failure_addresses(&self) -> Vec<String> {
        addresses(tag(&self.tags, "ruf"))
    }
}

/// The valid `mailto:` addresses of a `rua` or `ruf` value: comma-separated URIs, each with
/// an optional `!size` limit after the address.
fn addresses(value: Option<&str>) -> Vec<String> {
    value
        .into_iter()
        .flat_map(|value| value.split(','))
        .filter_map(|uri| {
            let uri = uri.trim();
            let address = uri
                .get(.."mailto:".len())
                .filter(|scheme| scheme.eq_ignore_ascii_case("mailto:"))
                .map(|_| &uri["mailto:".len()..])?;
            let address = address.split('!').next()?;
            let (local, domain) = address.split_once('@')?;
            let domain = domain.to_ascii_lowercase();
            (!local.is_empty() && !local.contains('@') && domain_valid(&domain))
                .then(|| format!("{local}@{domain}"))
        })
        .collect()
}

/// The domain part of an address from [`Dmarc::aggregate_addresses`].
pub(crate) fn address_domain(address: &str) -> &str {
    address
        .rsplit_once('@')
        .map_or(address, |(_, domain)| domain)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DkimKey {
    /// The `v` tag, when present, is `DKIM1` and comes first.
    pub(crate) version_valid: bool,
    /// The key type; RSA when the `k` tag is absent.
    pub(crate) key_type: String,
    /// The `p` tag: empty means the key was revoked.
    pub(crate) public_key: String,
    /// The `t` tag lists `y`: the domain is testing DKIM and receivers treat mail as unsigned.
    pub(crate) testing: bool,
}

pub(crate) fn parse_dkim(text: &str) -> DkimKey {
    let tags = tags(text);
    let version_valid = match tags.iter().position(|(name, _)| name == "v") {
        None => true,
        Some(position) => position == 0 && tags[position].1 == "DKIM1",
    };
    DkimKey {
        version_valid,
        key_type: tag(&tags, "k").map_or_else(|| "rsa".to_owned(), str::to_ascii_lowercase),
        public_key: tag(&tags, "p")
            .map(|value| value.split_whitespace().collect::<String>())
            .unwrap_or_default(),
        testing: tag(&tags, "t").is_some_and(|value| {
            value
                .split(':')
                .any(|flag| flag.trim().eq_ignore_ascii_case("y"))
        }),
    }
}

/// Whether a text record is a DKIM key record: it has a `p` tag, or starts with `v=DKIM1`.
pub(crate) fn is_dkim(text: &str) -> bool {
    let tags = tags(text);
    tag(&tags, "p").is_some()
        || tags
            .first()
            .is_some_and(|(name, value)| name == "v" && value == "DKIM1")
}

impl DkimKey {
    /// The RSA modulus size in bits, or `None` when the key is not RSA or cannot be decoded.
    pub(crate) fn rsa_bits(&self) -> Option<u32> {
        if self.key_type != "rsa" {
            return None;
        }
        let der = STANDARD.decode(&self.public_key).ok()?;
        let info = SubjectPublicKeyInfoRef::from_der(&der).ok()?;
        if info.algorithm.oid.to_string() != RSA_ENCRYPTION {
            return None;
        }
        let mut reader = SliceReader::new(info.subject_public_key.as_bytes()?).ok()?;
        let modulus = reader
            .sequence(|sequence| {
                let modulus = UintRef::decode(sequence)?;
                UintRef::decode(sequence)?;
                Ok::<_, x509_cert::der::Error>(modulus.as_bytes().to_vec())
            })
            .ok()?;
        let first = *modulus.first()?;
        let bits = (modulus.len() - 1) * 8 + (8 - first.leading_zeros() as usize);
        u32::try_from(bits).ok()
    }

    /// Whether the key type has one fixed strength that is sound by design (RFC 8463), so
    /// there is no size to measure.
    pub(crate) fn fixed_strength(&self) -> bool {
        self.key_type == "ed25519"
    }
}
