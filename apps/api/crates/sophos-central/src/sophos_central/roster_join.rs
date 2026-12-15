//! The join of Sophos Central endpoints to the managed computers of the workspace's device
//! roster: an exact normalized serial number match first (when the endpoint carries a serial
//! number), an exact normalized hostname fallback for a computer without a serial match, then a
//! check that no two computers resolved to the same Sophos endpoint.

use std::collections::{BTreeMap, BTreeSet};

use super::rules::{Endpoint, MatchedBy};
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
    Matched(&'a Endpoint, MatchedBy),
    Ambiguous(&'static str),
    NoMatchKey,
    Unmatched,
}

/// Resolves each of `computers` to one of `endpoints`, in order. `roster` is every latest device
/// of the roster, whether the test keeps it in scope or not: an endpoint whose serial number
/// belongs to any of them is never matched to another computer by hostname.
pub(super) fn match_computers<'a>(
    endpoints: &[&'a Endpoint],
    roster: &[&'a device_roster::Device],
    computers: &[NormalizedComputer<'a>],
) -> Vec<MatchCandidate<'a>> {
    let mut endpoint_serials: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut endpoints_by_serial: BTreeMap<String, Vec<&'a Endpoint>> = BTreeMap::new();
    let mut endpoints_by_hostname: BTreeMap<String, Vec<&'a Endpoint>> = BTreeMap::new();
    for &endpoint in endpoints {
        let serial = endpoint
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial);
        if let Some(serial_key) = &serial {
            endpoints_by_serial
                .entry(serial_key.clone())
                .or_default()
                .push(endpoint);
        }
        endpoint_serials.insert(endpoint.id.as_str(), serial);
        if let Some(hostname_key) = endpoint
            .hostname
            .as_deref()
            .and_then(device_roster::normalize_hostname)
        {
            endpoints_by_hostname
                .entry(hostname_key)
                .or_default()
                .push(endpoint);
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

    // Reserve every Sophos endpoint whose normalized serial matches ANY roster device (including
    // excluded, ambiguous, Platform::Other and non-computer devices) so Pass 2 hostname fallback
    // can never steal another roster device's endpoint.
    let mut serial_claimed_endpoints: BTreeSet<&str> = BTreeSet::new();
    for serial in &roster_serials {
        if let Some(matched) = endpoints_by_serial.get(serial) {
            for endpoint in matched {
                serial_claimed_endpoints.insert(endpoint.id.as_str());
            }
        }
    }

    // Pass 1: primary exact normalized serial-number matching.
    let mut tentative: Vec<Option<MatchCandidate<'a>>> = vec![None; computers.len()];
    for (index, computer) in computers.iter().enumerate() {
        if let Some(serial) = &computer.norm_serial
            && let Some(matched) = endpoints_by_serial.get(serial)
        {
            if matched.len() == 1 {
                tentative[index] = Some(MatchCandidate::Matched(matched[0], MatchedBy::Serial));
            } else {
                tentative[index] = Some(MatchCandidate::Ambiguous(
                    "Multiple Sophos Central endpoints share this serial number.",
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
            let matching_endpoints: Vec<&'a Endpoint> = endpoints_by_hostname
                .get(hostname)
                .into_iter()
                .flatten()
                .copied()
                .filter(|endpoint| {
                    if serial_claimed_endpoints.contains(endpoint.id.as_str()) {
                        return false;
                    }
                    let endpoint_serial = endpoint_serials
                        .get(endpoint.id.as_str())
                        .and_then(Option::as_deref);
                    !matches!(
                        (computer.norm_serial.as_deref(), endpoint_serial),
                        (Some(comp_serial), Some(ep_serial)) if comp_serial != ep_serial
                    )
                })
                .collect();
            tentative[index] = Some(match matching_endpoints.as_slice() {
                [endpoint] => MatchCandidate::Matched(endpoint, MatchedBy::Hostname),
                [] => MatchCandidate::Unmatched,
                _ => MatchCandidate::Ambiguous(
                    "Multiple Sophos Central endpoints share this hostname.",
                ),
            });
        } else if computer.norm_serial.is_none() {
            tentative[index] = Some(MatchCandidate::NoMatchKey);
        } else {
            tentative[index] = Some(MatchCandidate::Unmatched);
        }
    }

    // Pass 3: cross-computer collision detection (two roster computers resolving to one endpoint).
    let mut endpoint_match_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in tentative.iter().flatten() {
        if let MatchCandidate::Matched(endpoint, _) = *entry {
            *endpoint_match_counts
                .entry(endpoint.id.as_str())
                .or_default() += 1;
        }
    }
    for slot in &mut tentative {
        if let Some(MatchCandidate::Matched(endpoint, _)) = *slot
            && endpoint_match_counts
                .get(endpoint.id.as_str())
                .copied()
                .unwrap_or(0)
                > 1
        {
            *slot = Some(MatchCandidate::Ambiguous(
                "Multiple managed computers matched the same Sophos Central endpoint.",
            ));
        }
    }

    tentative
        .into_iter()
        .map(|resolved| resolved.unwrap_or(MatchCandidate::Unmatched))
        .collect()
}
