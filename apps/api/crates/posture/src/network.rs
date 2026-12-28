//! Which ports an inbound firewall rule opens to the whole internet.

use std::net::IpAddr;

/// The remote administration ports of Security Hub CSPM EC2.53 (IPv4) and EC2.54 (IPv6), a
/// default Security Hub does not let the user change.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-53
pub const ADMIN_PORTS: &[i32] = &[22, 3389];
/// The high-risk ports of Security Hub CSPM EC2.19 (`blockedPorts`), a default Security Hub
/// does not let the user change.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19
pub const HIGH_RISK_PORTS: &[i32] = &[
    20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500,
    5601, 8080, 8088, 8888, 9200, 9300,
];
/// The source ranges that mean the whole internet.
pub const ANYWHERE_IPV4: &str = "0.0.0.0/0";
const ANYWHERE_IPV6: &str = "::/0";
/// The protocol value of a rule that allows every protocol and every port.
pub const EVERY_PROTOCOL: &str = "-1";
/// TCP and UDP, by name and by protocol number.
const PORT_PROTOCOLS: &[&str] = &["tcp", "udp", "6", "17"];

/// One inbound security group rule, as far as its reach depends on it.
#[derive(Clone, Copy, Debug)]
pub struct InboundRule<'a> {
    pub protocol: &'a str,
    pub from_port: Option<i32>,
    pub to_port: Option<i32>,
    pub cidr_ipv4: Option<&'a str>,
    pub cidr_ipv6: Option<&'a str>,
}

/// The ports of `watched` an inbound rule opens to the whole internet. A rule without a port
/// range opens every port.
pub fn open_ports(rule: InboundRule<'_>, watched: &[i32]) -> Vec<i32> {
    let anywhere = rule.cidr_ipv4 == Some(ANYWHERE_IPV4) || rule.cidr_ipv6 == Some(ANYWHERE_IPV6);
    let every_protocol = rule.protocol == EVERY_PROTOCOL;
    if !anywhere || !(every_protocol || PORT_PROTOCOLS.contains(&rule.protocol)) {
        return Vec::new();
    }
    watched
        .iter()
        .copied()
        .filter(|port| {
            every_protocol
                || match (rule.from_port, rule.to_port) {
                    (Some(from), Some(to)) if from >= 0 && to >= 0 => from <= *port && *port <= to,
                    _ => true,
                }
        })
        .collect()
}

/// The ranges no address of the internet is in: private, reserved, for documentation or for
/// multicast. Public IPv6 addresses are all in `2000::/3`, whose half `3000::/4` is given to nobody.
/// https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml
/// https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xhtml
/// https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xhtml
const NOT_PUBLIC: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/3",
    "2001:db8::/32",
    "3000::/4",
    "4000::/2",
    "8000::/1",
];

/// Whether ranges, taken together, hold every public IPv4 or every public IPv6 address, as
/// `0.0.0.0/1` and `128.0.0.0/1` do, or `2000::/4` alone. A text that is not a range holds nothing.
pub fn cover_internet(ranges: &[&str]) -> bool {
    let mut held: [Vec<(u128, u128)>; 2] = Default::default();
    for range in ranges.iter().chain(NOT_PUBLIC) {
        let Some((address, prefix)) = range.trim().split_once('/') else {
            continue;
        };
        let (Ok(address), Ok(prefix)) = (address.parse::<IpAddr>(), prefix.parse::<u32>()) else {
            continue;
        };
        let (family, bits, first) = match address {
            IpAddr::V4(address) => (0, u32::BITS, u32::from(address).into()),
            IpAddr::V6(address) => (1, u128::BITS, u128::from(address)),
        };
        if prefix > bits {
            continue;
        }
        let rest = last_address(bits - prefix);
        held[family].push((first & !rest, first | rest));
    }
    [u32::BITS, u128::BITS]
        .iter()
        .zip(held)
        .any(|(bits, mut held)| {
            held.sort_unstable();
            // The first address that no range so far holds.
            let mut next = 0;
            for (first, last) in held {
                if first > next {
                    return false;
                }
                if last >= last_address(*bits) {
                    return true;
                }
                next = next.max(last + 1);
            }
            false
        })
}

/// The highest number that `bits` bits hold.
fn last_address(bits: u32) -> u128 {
    1u128.checked_shl(bits).map_or(u128::MAX, |size| size - 1)
}

/// One value of a rule that infrastructure code describes.
#[derive(Clone, Copy, Debug)]
pub enum Part<T> {
    Known(T),
    Unset,
    /// It exists only once the code is applied, or must not be read.
    Unknown,
}

/// One inbound rule and one of its source ranges, as infrastructure code describes them.
#[derive(Clone, Copy, Debug)]
pub struct DescribedRule<'a> {
    pub protocol: Part<&'a str>,
    pub from_port: Part<i32>,
    pub to_port: Part<i32>,
    pub source: Part<&'a str>,
}

/// What a described rule opens to the whole internet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opens {
    /// None of the watched ports, whatever the unknown values become.
    Nothing,
    Ports(Vec<i32>),
    /// It may open a watched port, depending on a source that is not known.
    UnknownSource,
    /// It is open to the whole internet, and which ports it opens is not known.
    UnknownPorts,
}

/// Judges a described rule with [`open_ports`], first with everything unknown taken as wide open:
/// only a rule that opens nothing even then opens nothing for sure.
pub fn described_opens(rule: DescribedRule<'_>, watched: &[i32]) -> Opens {
    let source = match rule.source {
        Part::Known(range) => whole_internet(range),
        Part::Unset => None,
        Part::Unknown => Some(ANYWHERE_IPV4),
    };
    let protocol = match rule.protocol {
        Part::Known(protocol) if protocol.eq_ignore_ascii_case("all") => EVERY_PROTOCOL.to_owned(),
        Part::Known(protocol) => protocol.to_ascii_lowercase(),
        Part::Unset | Part::Unknown => EVERY_PROTOCOL.to_owned(),
    };
    let port = |part: Part<i32>| match part {
        Part::Known(port) => Some(port),
        Part::Unset | Part::Unknown => None,
    };
    let ports = open_ports(
        InboundRule {
            protocol: &protocol,
            from_port: port(rule.from_port),
            to_port: port(rule.to_port),
            cidr_ipv4: source,
            cidr_ipv6: source,
        },
        watched,
    );
    if ports.is_empty() {
        Opens::Nothing
    } else if matches!(rule.source, Part::Unknown) {
        Opens::UnknownSource
    } else if matches!(rule.protocol, Part::Unknown)
        || protocol != EVERY_PROTOCOL
            && [rule.from_port, rule.to_port]
                .iter()
                .any(|part| matches!(part, Part::Unknown))
    {
        Opens::UnknownPorts
    } else {
        Opens::Ports(ports)
    }
}

/// The usual spelling of a range that holds every address, None for any other range.
pub fn whole_internet(range: &str) -> Option<&'static str> {
    let (address, prefix) = range.trim().split_once('/')?;
    if prefix.parse() != Ok(0u8) {
        return None;
    }
    match address.parse().ok()? {
        IpAddr::V4(_) => Some(ANYWHERE_IPV4),
        IpAddr::V6(_) => Some(ANYWHERE_IPV6),
    }
}
