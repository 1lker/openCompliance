//! Which ports inbound firewall rules open to the whole internet when they apply together.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use crate::network::{ANYWHERE_IPV4, EVERY_PROTOCOL, InboundRule, cover_internet, open_ports};

/// The protocols that have ports, each by name and by protocol number. Ranges that only
/// together hold the whole internet open a port when they admit the same one.
const PORT_PROTOCOLS: [[&str; 2]; 2] = [["tcp", "6"], ["udp", "17"]];

/// One inbound rule of a set.
#[derive(Clone, Copy, Debug)]
pub struct SetRule<'a> {
    pub protocol: &'a str,
    pub from_port: Option<i32>,
    pub to_port: Option<i32>,
    /// The address ranges it admits, none for a rule that admits only other firewall groups;
    /// `None` when they are not known.
    pub sources: Option<&'a [&'a str]>,
}

impl SetRule<'_> {
    /// The ports of `watched` the rule admits its sources to.
    fn admits(&self, watched: &[i32]) -> Vec<i32> {
        open_ports(
            InboundRule {
                protocol: self.protocol,
                from_port: self.from_port,
                to_port: self.to_port,
                cidr_ipv4: Some(ANYWHERE_IPV4),
                cidr_ipv6: None,
            },
            watched,
        )
    }
}

/// What a set of inbound rules opens to the whole internet. Each rule is named by its place in
/// the set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// The rules that open ports, with those ports: one rule that does it alone, or several
    /// whose ranges only together hold the whole internet.
    pub open: BTreeMap<Vec<usize>, BTreeSet<i32>>,
    /// The rules on a watched port whose sources are not known, so nobody can say what they open.
    pub undecided: BTreeSet<usize>,
}

/// The ports of `watched` that rules which apply together open to the whole internet.
pub fn reach(rules: &[SetRule<'_>], watched: &[i32]) -> Reach {
    let mut reach = Reach::default();
    for protocol in PORT_PROTOCOLS {
        let mut by_port: BTreeMap<i32, Vec<(usize, &[&str])>> = BTreeMap::new();
        for (place, rule) in rules.iter().enumerate() {
            if rule.protocol != EVERY_PROTOCOL && !protocol.contains(&rule.protocol) {
                continue;
            }
            for port in rule.admits(watched) {
                match rule.sources {
                    Some(ranges) => by_port.entry(port).or_default().push((place, ranges)),
                    None => {
                        reach.undecided.insert(place);
                    }
                }
            }
        }
        for (port, admitted) in by_port {
            for opening in openings(admitted) {
                reach.open.entry(opening).or_default().insert(port);
            }
        }
    }
    reach
}

/// Every rule that admits the whole internet alone or, when none does, the rules that do it
/// together, without the ones that are not needed for it.
fn openings(mut rules: Vec<(usize, &[&str])>) -> Vec<Vec<usize>> {
    let alone: Vec<Vec<usize>> = rules
        .iter()
        .filter(|(_, ranges)| cover_internet(ranges))
        .map(|(place, _)| vec![*place])
        .collect();
    let together = |rules: &[(usize, &[&str])]| {
        let ranges: Vec<&str> = rules
            .iter()
            .flat_map(|(_, ranges)| *ranges)
            .copied()
            .collect();
        cover_internet(&ranges)
    };
    if !alone.is_empty() || !together(&rules) {
        return alone;
    }
    let mut place = 0;
    while place < rules.len() {
        let rule = rules.remove(place);
        if !together(&rules) {
            rules.insert(place, rule);
            place += 1;
        }
    }
    vec![rules.into_iter().map(|(place, _)| place).collect()]
}

/// Whether a text is an address range. [`cover_internet`] takes any other text to hold nothing,
/// so a source that is not one must count as not known.
pub fn is_range(text: &str) -> bool {
    text.trim()
        .split_once('/')
        .is_some_and(|(address, prefix)| {
            let bits = match address.parse() {
                Ok(IpAddr::V4(_)) => u32::BITS,
                Ok(IpAddr::V6(_)) => u128::BITS,
                Err(_) => return false,
            };
            prefix.parse::<u32>().is_ok_and(|prefix| prefix <= bits)
        })
}
