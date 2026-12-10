//! The join of CrowdStrike Falcon hosts to the managed computers of the workspace's device roster
//! that the sensor coverage and EDR telemetry coverage tests share: an exact normalized serial
//! number first, an exact normalized hostname for a computer without a serial match, then a check
//! that no two computers resolved to the same host.

use std::collections::{BTreeMap, BTreeSet};

use super::rules::{Host, MatchedBy};
use crate::device_roster;

/// A roster computer the join tries to match, with its normalized match keys.
pub(super) struct NormalizedComputer<'a> {
    pub(super) device: &'a device_roster::Device,
    pub(super) norm_serial: Option<String>,
    pub(super) norm_hostname: Option<String>,
}

/// What the join resolved one computer to.
#[derive(Clone, Copy)]
pub(super) enum MatchCandidate<'a> {
    Matched(&'a Host, MatchedBy),
    Ambiguous(&'static str),
    NoMatchKey,
    Unmatched,
}

/// Resolves each of `computers` to one of `hosts`, in order. `roster` is every latest device of
/// the roster, whether the test keeps it in scope or not: a host whose serial number belongs to any
/// of them is never matched to another computer by hostname.
pub(super) fn match_computers<'a>(
    hosts: &[&'a Host],
    roster: &[&'a device_roster::Device],
    computers: &[NormalizedComputer<'a>],
) -> Vec<MatchCandidate<'a>> {
    let mut host_serials: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut hosts_by_serial: BTreeMap<String, Vec<&'a Host>> = BTreeMap::new();
    let mut hosts_by_hostname: BTreeMap<String, Vec<&'a Host>> = BTreeMap::new();
    for &host in hosts {
        let serial = host
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial);
        if let Some(serial_key) = &serial {
            hosts_by_serial
                .entry(serial_key.clone())
                .or_default()
                .push(host);
        }
        host_serials.insert(host.device_id.as_str(), serial);
        if let Some(hostname_key) = host
            .hostname
            .as_deref()
            .and_then(device_roster::normalize_hostname)
        {
            hosts_by_hostname
                .entry(hostname_key)
                .or_default()
                .push(host);
        }
    }

    let mut roster_serials: BTreeSet<String> = BTreeSet::new();
    for &device in roster {
        if let Some(serial) = device
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial)
        {
            roster_serials.insert(serial);
        }
    }

    // Reserve every Falcon host whose normalized serial matches ANY roster device (including
    // excluded, ambiguous, Platform::Other and non-computer devices) so Pass 2 hostname fallback
    // can never steal another roster device's host.
    let mut serial_claimed_hosts: BTreeSet<&str> = BTreeSet::new();
    for serial in &roster_serials {
        if let Some(matched) = hosts_by_serial.get(serial) {
            for host in matched {
                serial_claimed_hosts.insert(host.device_id.as_str());
            }
        }
    }

    // Pass 1: primary exact normalized serial-number matching.
    let mut tentative: Vec<Option<MatchCandidate<'a>>> = vec![None; computers.len()];
    for (index, computer) in computers.iter().enumerate() {
        if let Some(serial) = &computer.norm_serial
            && let Some(matched) = hosts_by_serial.get(serial)
        {
            if matched.len() == 1 {
                tentative[index] = Some(MatchCandidate::Matched(matched[0], MatchedBy::Serial));
            } else {
                tentative[index] = Some(MatchCandidate::Ambiguous(
                    "Multiple CrowdStrike Falcon hosts share this serial number.",
                ));
            }
        }
    }

    // Pass 2: exact normalized hostname fallback for computers without a serial match.
    for (index, computer) in computers.iter().enumerate() {
        if tentative[index].is_some() {
            continue;
        }
        if let Some(hostname) = &computer.norm_hostname {
            let matching_hosts: Vec<&'a Host> = hosts_by_hostname
                .get(hostname)
                .into_iter()
                .flatten()
                .copied()
                .filter(|host| {
                    if serial_claimed_hosts.contains(host.device_id.as_str()) {
                        return false;
                    }
                    let host_serial = host_serials
                        .get(host.device_id.as_str())
                        .and_then(Option::as_deref);
                    !matches!(
                        (computer.norm_serial.as_deref(), host_serial),
                        (Some(comp_serial), Some(falcon_serial)) if comp_serial != falcon_serial
                    )
                })
                .collect();
            tentative[index] = Some(match matching_hosts.as_slice() {
                [host] => MatchCandidate::Matched(host, MatchedBy::Hostname),
                [] => MatchCandidate::Unmatched,
                _ => MatchCandidate::Ambiguous(
                    "Multiple CrowdStrike Falcon hosts share this hostname.",
                ),
            });
        } else if computer.norm_serial.is_none() {
            tentative[index] = Some(MatchCandidate::NoMatchKey);
        } else {
            tentative[index] = Some(MatchCandidate::Unmatched);
        }
    }

    // Pass 3: cross-computer collision detection (two roster computers resolving to one host).
    let mut host_match_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in tentative.iter().flatten() {
        if let MatchCandidate::Matched(host, _) = *entry {
            *host_match_counts
                .entry(host.device_id.as_str())
                .or_default() += 1;
        }
    }
    for slot in &mut tentative {
        if let Some(MatchCandidate::Matched(host, _)) = *slot
            && host_match_counts
                .get(host.device_id.as_str())
                .copied()
                .unwrap_or(0)
                > 1
        {
            *slot = Some(MatchCandidate::Ambiguous(
                "Multiple managed computers matched the same CrowdStrike Falcon host.",
            ));
        }
    }

    tentative
        .into_iter()
        .map(|resolved| resolved.unwrap_or(MatchCandidate::Unmatched))
        .collect()
}
