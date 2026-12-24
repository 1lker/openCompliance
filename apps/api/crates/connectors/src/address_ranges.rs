//! Whether the source addresses of a firewall rule open it to the public internet, however the
//! provider writes them.

use std::net::{IpAddr, Ipv4Addr};

/// The ranges that hold every IPv4 and every IPv6 address.
pub const EVERY_ADDRESS: [&str; 2] = ["0.0.0.0/0", "::/0"];

/// The first and last address of a range.
type Span = (IpAddr, IpAddr);

fn span(range: &str) -> Option<Span> {
    let (address, prefix) = range.trim().split_once('/')?;
    let prefix: u32 = prefix.trim().parse().ok()?;
    match address.trim().parse().ok()? {
        IpAddr::V4(address) => {
            let host = u32::MAX.checked_shr(prefix).unwrap_or(0);
            (prefix <= u32::BITS).then(|| {
                let first = address.to_bits() & !host;
                (IpAddr::V4(first.into()), IpAddr::V4((first | host).into()))
            })
        }
        IpAddr::V6(address) => {
            let host = u128::MAX.checked_shr(prefix).unwrap_or(0);
            (prefix <= u128::BITS).then(|| {
                let first = address.to_bits() & !host;
                (IpAddr::V6(first.into()), IpAddr::V6((first | host).into()))
            })
        }
    }
}

fn next(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(address) => address
            .to_bits()
            .checked_add(1)
            .map(|n| IpAddr::V4(n.into())),
        IpAddr::V6(address) => address
            .to_bits()
            .checked_add(1)
            .map(|n| IpAddr::V6(n.into())),
    }
}

/// Whether `spans` together hold every address of `wanted`.
fn cover(mut spans: Vec<Span>, wanted: Span) -> bool {
    spans.retain(|(first, _)| first.is_ipv4() == wanted.0.is_ipv4());
    spans.sort_unstable();
    let mut from = wanted.0;
    for (first, last) in spans {
        if first > from {
            return false;
        }
        if last >= wanted.1 {
            return true;
        }
        if last >= from {
            let Some(after) = next(last) else {
                return true;
            };
            from = after;
        }
    }
    false
}

/// The first and last IPv4 address that can come from the internet: `0.0.0.0/8` and everything from
/// `224.0.0.0` are never a client's address there.
const INTERNET_IPV4: Span = (
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 0)),
    IpAddr::V4(Ipv4Addr::new(223, 255, 255, 255)),
);

/// Whether ranges a provider writes as a first and a last address (Azure SQL) together let every
/// internet IPv4 address in. A range that does not parse counts as none.
pub fn ranges_hold_internet<'a>(ranges: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
    let spans = ranges
        .into_iter()
        .filter_map(|(first, last)| Some((first.trim().parse().ok()?, last.trim().parse().ok()?)))
        .filter(|(first, last): &Span| first <= last)
        .collect();
    cover(spans, INTERNET_IPV4)
}

/// The `sources` of one rule that reach a value of `public`: a source with the same name (case
/// ignored), one whose range holds a whole public range, or, when only several together hold one
/// (`0.0.0.0/1` and `128.0.0.0/1`), all sources of that address family. Empty when the rule
/// reaches none.
pub fn public_sources<'a>(sources: &[&'a str], public: &[impl AsRef<str>]) -> Vec<&'a str> {
    let alone: Vec<&str> = sources
        .iter()
        .copied()
        .filter(|source| {
            public.iter().map(AsRef::as_ref).any(|public| {
                source.trim().eq_ignore_ascii_case(public.trim())
                    || span(source)
                        .zip(span(public))
                        .is_some_and(|(source, public)| cover(vec![source], public))
            })
        })
        .collect();
    if !alone.is_empty() {
        return alone;
    }
    let spans: Vec<Span> = sources.iter().filter_map(|source| span(source)).collect();
    public
        .iter()
        .filter_map(|public| span(public.as_ref()))
        .find(|public| cover(spans.clone(), *public))
        .map_or_else(Vec::new, |public| {
            sources
                .iter()
                .copied()
                .filter(|source| {
                    span(source).is_some_and(|(first, _)| first.is_ipv4() == public.0.is_ipv4())
                })
                .collect()
        })
}
