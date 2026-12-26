//! Which ports an inbound firewall rule opens to the whole internet.

use std::net::IpAddr;

/// The remote administration ports of Security Hub CSPM EC2.53 (IPv4) and EC2.54 (IPv6), a
/// default Security Hub does not let the user change.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-53
pub const ADMIN_PORTS: &[i32] = &[22, 3389];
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
