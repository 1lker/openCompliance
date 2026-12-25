//! The EC2 tests, per selected Region: security group rules open to the whole internet,
//! encryption of attached EBS volumes, and public snapshots and AMIs.

use super::Failure;
use std::collections::BTreeMap;

use tokio::time::Instant;

use super::{Evaluation, Gap, RegionVerdict, all_pages, by, regional};
use crate::aws_connector::{
    left_out, rules,
    source::{BlockPublicAccess, CallError, NetworkInterface, SecurityGroupRule, Source, Volume},
};

/// The remote administration ports of Security Hub CSPM EC2.53 (IPv4) and EC2.54 (IPv6), a
/// default Security Hub does not let the user change.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-53
const ADMIN_PORTS: &[i32] = &[22, 3389];
/// The high-risk ports of Security Hub CSPM EC2.19 (`blockedPorts`), a default Security Hub
/// does not let the user change.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19
const HIGH_RISK_PORTS: &[i32] = &[
    20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500,
    5601, 8080, 8088, 8888, 9200, 9300,
];
/// The source ranges that mean the whole internet.
const ANYWHERE_IPV4: &str = "0.0.0.0/0";
const ANYWHERE_IPV6: &str = "::/0";
/// The protocol value of a rule that allows every protocol and every port.
const EVERY_PROTOCOL: &str = "-1";
/// TCP and UDP, by name and by protocol number.
const PORT_PROTOCOLS: &[&str] = &["tcp", "udp", "6", "17"];

pub(super) const RULES_CALL: &str = "EC2 DescribeSecurityGroupRules";
const INTERFACES_CALL: &str = "EC2 DescribeNetworkInterfaces";
const VOLUMES_CALL: &str = "EC2 DescribeVolumes";

/// Every selected Region's security group rules, read once for the two tests that use them.
pub(crate) type GroupRules = Vec<(String, Result<Vec<SecurityGroupRule>, CallError>)>;

pub(crate) async fn group_rules<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> GroupRules {
    let mut read = Vec::new();
    for region in regions {
        let rules = by(
            deadline,
            all_pages(|token| source.security_group_rules(region, token)),
        )
        .await;
        read.push((region.clone(), rules));
    }
    read
}

/// The ports of `watched` an inbound rule opens to the whole internet. A rule without a port
/// range opens every port.
fn open_ports(rule: &SecurityGroupRule, watched: &[i32]) -> Vec<i32> {
    let anywhere = rule.cidr_ipv4.as_deref() == Some(ANYWHERE_IPV4)
        || rule.cidr_ipv6.as_deref() == Some(ANYWHERE_IPV6);
    let every_protocol = rule.protocol == EVERY_PROTOCOL;
    if rule.egress
        || !anywhere
        || !(every_protocol || PORT_PROTOCOLS.contains(&rule.protocol.as_str()))
    {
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

fn ports_text(ports: &[i32]) -> String {
    ports
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The open rules of one Region, by security group: each rule with the ports it opens.
pub(super) fn open_rules(
    rules: &[SecurityGroupRule],
    watched: &[i32],
) -> BTreeMap<String, Vec<String>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rule in rules {
        let ports = open_ports(rule, watched);
        if ports.is_empty() {
            continue;
        }
        let protocol = if rule.protocol == EVERY_PROTOCOL {
            "every protocol".to_owned()
        } else {
            rule.protocol.clone()
        };
        let source = rule
            .cidr_ipv4
            .as_deref()
            .filter(|range| *range == ANYWHERE_IPV4)
            .or(rule.cidr_ipv6.as_deref())
            .unwrap_or(ANYWHERE_IPV4);
        groups
            .entry(rule.group_id.clone())
            .or_default()
            .push(format!(
                "rule {} allows {protocol} port {} from {source}",
                rule.rule_id,
                ports_text(&ports)
            ));
    }
    groups
}

fn interfaces_text(interfaces: &[NetworkInterface]) -> String {
    if interfaces.is_empty() {
        return "no network interface uses it".to_owned();
    }
    let used: Vec<String> = interfaces
        .iter()
        .map(|interface| match &interface.instance {
            Some(instance) => format!("{} (instance {instance})", interface.id),
            None => interface.id.clone(),
        })
        .collect();
    format!("used by {}", used.join(", "))
}

pub(crate) async fn admin_ports<S: Source>(source: &S, rules: &GroupRules) -> Evaluation {
    let mut verdicts = Vec::new();
    for (region, read) in rules {
        let verdict = match read {
            Err(error) => RegionVerdict::Unread(*error, RULES_CALL.to_owned()),
            Ok(rules) => {
                let open = open_rules(rules, ADMIN_PORTS);
                if open.is_empty() {
                    RegionVerdict::Pass(format!(
                        "No security group rule allows port {} from the whole internet.",
                        ports_text(ADMIN_PORTS)
                    ))
                } else {
                    let mut groups = Vec::new();
                    let mut gaps = Vec::new();
                    for (group, found) in open {
                        let used =
                            match all_pages(|token| source.group_interfaces(region, &group, token))
                                .await
                            {
                                Ok(interfaces) => interfaces_text(&interfaces),
                                Err(error) => {
                                    let gap = Gap::call(INTERFACES_CALL, error);
                                    if !gaps.contains(&gap) {
                                        gaps.push(gap);
                                    }
                                    "its network interfaces could not be read".to_owned()
                                }
                            };
                        groups.push(Failure::of(
                            format!("ec2-security-group/{region}/{group}"),
                            format!("Security group {group} ({region})"),
                            format!("Security group {group}: {}; {used}.", found.join("; ")),
                        ));
                    }
                    RegionVerdict::Findings {
                        failures: groups,
                        unproven: Vec::new(),
                        read: true,
                        gaps,
                    }
                }
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Remote administration ports",
        "Amazon EC2 DescribeSecurityGroupRules and DescribeNetworkInterfaces",
        verdicts,
    )
}

pub(crate) fn high_risk_ports(rules: &GroupRules) -> Evaluation {
    let verdicts = rules
        .iter()
        .map(|(region, read)| {
            let verdict = match read {
                Err(error) => RegionVerdict::Unread(*error, RULES_CALL.to_owned()),
                Ok(rules) => {
                    let open = open_rules(rules, HIGH_RISK_PORTS);
                    if open.is_empty() {
                        RegionVerdict::Pass(
                            "No security group rule allows a high-risk port from the whole internet."
                                .to_owned(),
                        )
                    } else {
                        RegionVerdict::Findings {
                            failures: open.into_iter().map(|(group, found)| {
                                Failure::regional("ec2-security-group", region, &group,
                                    format!("Security group {group}: {}.", found.join("; ")))
                            }).collect(),
                            unproven: Vec::new(), read: true, gaps: Vec::new(),
                        }
                    }
                }
            };
            (region.clone(), verdict)
        })
        .collect();
    regional(
        "High-risk ports",
        "Amazon EC2 DescribeSecurityGroupRules",
        verdicts,
    )
}

pub(crate) async fn volumes_encrypted<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let verdict = match all_pages(|token| source.volumes(region, token)).await {
            Err(error) => RegionVerdict::Unread(error, VOLUMES_CALL.to_owned()),
            Ok(volumes) => {
                // The volumes of a server left out go with it, but not one it shares.
                let left_out = source.left_out();
                let holds = |id: &String| left_out.holds(left_out::SERVERS, region, id);
                let attached_any = volumes.iter().any(|volume| volume.in_use);
                let volumes: Vec<Volume> = volumes
                    .into_iter()
                    .filter(|volume| match volume.instances.as_slice() {
                        [_, ..] if volume.in_use && volume.instances.iter().all(holds) => {
                            // One that would fail is noted by its ID: it may have failed on another
                            // server before.
                            let part = (volume.encrypted != Some(true))
                                .then(|| format!("ebs-volume/{region}/{}", volume.id));
                            for server in &volume.instances {
                                left_out.meet(
                                    &[rules::VOLUMES_ENCRYPTED],
                                    (left_out::SERVERS, region),
                                    server,
                                    part.clone(),
                                );
                                left_out.belongs(
                                    &[rules::VOLUMES_ENCRYPTED],
                                    (left_out::SERVERS, region),
                                    server,
                                    &format!("ebs-volume/{region}/{}", volume.id),
                                );
                            }
                            false
                        }
                        _ => true,
                    })
                    .collect();
                let attached: Vec<_> = volumes.iter().filter(|volume| volume.in_use).collect();
                let describe = |volume: &&Volume| {
                    if volume.instances.is_empty() {
                        volume.id.clone()
                    } else {
                        format!("{} (instance {})", volume.id, volume.instances.join(", "))
                    }
                };
                let plain: Vec<Failure> = attached
                    .iter()
                    .filter(|volume| volume.encrypted == Some(false))
                    .map(|volume| {
                        Failure::of(
                            format!("ebs-volume/{region}/{}", volume.id),
                            format!("EBS volume {} ({region})", volume.id),
                            format!("Attached and not encrypted: {}.", describe(volume)),
                        )
                    })
                    .collect();
                let unknown: Vec<String> = attached
                    .iter()
                    .filter(|volume| volume.encrypted.is_none())
                    .map(describe)
                    .collect();
                if !unknown.is_empty() || !plain.is_empty() {
                    RegionVerdict::Findings {
                        failures: plain,
                        unproven: Vec::new(),
                        read: true,
                        gaps: if unknown.is_empty() {
                            Vec::new()
                        } else {
                            vec![Gap::unreadable(format!(
                                "{VOLUMES_CALL} did not say whether these attached volumes are encrypted: {}.",
                                unknown.join(", ")
                            ))]
                        },
                    }
                } else if attached.is_empty() {
                    RegionVerdict::Empty(format!(
                        "No {}EBS volume is attached.",
                        if attached_any { "other " } else { "" }
                    ))
                } else {
                    RegionVerdict::Pass(format!(
                        "All {} attached volume{} encrypted.",
                        attached.len(),
                        if attached.len() == 1 { " is" } else { "s are" }
                    ))
                }
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Attached EBS volumes",
        "Amazon EC2 DescribeVolumes",
        verdicts,
    )
}

/// What one Region's public listing and block public access state show together. A failure
/// either read shows stands, and each read that failed or answered with a state EC2 does
/// not document is a gap of its own.
fn exposure(
    listed: Result<Vec<String>, CallError>,
    list_call: &str,
    state: Result<BlockPublicAccess, CallError>,
    state_call: &str,
    resource: (&str, &str, &str),
    blocked: fn(&BlockPublicAccess) -> Option<&'static str>,
    passes: &str,
) -> RegionVerdict {
    let (kind, region, public) = resource;
    let mut failures = Vec::new();
    let mut gaps = Vec::new();
    let mut read = false;
    match listed {
        Ok(ids) => {
            read = true;
            failures.extend(
                ids.into_iter()
                    .map(|id| Failure::regional(kind, region, &id, format!("{public}: {id}."))),
            );
        }
        Err(error) => gaps.push(Gap::call(list_call, error)),
    }
    match state {
        Ok(BlockPublicAccess::Unknown(value)) => {
            read = true;
            gaps.push(Gap::unreadable(format!(
                "{state_call} reported a state that is not documented: {value}."
            )));
        }
        Ok(state) => {
            read = true;
            if let Some(problem) = blocked(&state) {
                failures.push(Failure::from(problem.to_owned()));
            }
        }
        Err(error) => gaps.push(Gap::call(state_call, error)),
    }
    if failures.is_empty() && gaps.is_empty() {
        RegionVerdict::Pass(passes.to_owned())
    } else {
        RegionVerdict::Findings {
            failures,
            unproven: Vec::new(),
            read,
            gaps,
        }
    }
}

/// The snapshot state that keeps every snapshot private; block-new-sharing leaves snapshots
/// shared earlier public.
fn snapshot_blocked(state: &BlockPublicAccess) -> Option<&'static str> {
    match state {
        BlockPublicAccess::BlockAllSharing | BlockPublicAccess::Unknown(_) => None,
        BlockPublicAccess::BlockNewSharing => Some(
            "Snapshot block public access blocks only new sharing, so snapshots shared earlier stay public.",
        ),
        BlockPublicAccess::Unblocked => Some("Snapshot block public access is off."),
    }
}

/// For AMIs, block-new-sharing is the setting that is on.
fn image_blocked(state: &BlockPublicAccess) -> Option<&'static str> {
    match state {
        BlockPublicAccess::BlockAllSharing
        | BlockPublicAccess::BlockNewSharing
        | BlockPublicAccess::Unknown(_) => None,
        BlockPublicAccess::Unblocked => Some("AMI block public access is off."),
    }
}

pub(crate) async fn public_snapshots<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let listed = all_pages(|token| source.public_snapshots(region, token)).await;
        let state = source.snapshot_block_public_access(region).await;
        verdicts.push((
            region.clone(),
            exposure(
                listed,
                "EC2 DescribeSnapshots",
                state,
                "EC2 GetSnapshotBlockPublicAccessState",
                ("ebs-snapshot", region, "Restorable by every AWS account"),
                snapshot_blocked,
                "No snapshot of the account is public, and block public access blocks all sharing.",
            ),
        ));
    }
    regional(
        "Public EBS snapshots",
        "Amazon EC2 DescribeSnapshots and GetSnapshotBlockPublicAccessState",
        verdicts,
    )
}

pub(crate) async fn public_images<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let listed = all_pages(|token| source.public_images(region, token)).await;
        let state = source.image_block_public_access(region).await;
        verdicts.push((
            region.clone(),
            exposure(
                listed,
                "EC2 DescribeImages",
                state,
                "EC2 GetImageBlockPublicAccessState",
                ("ami", region, "Public AMIs"),
                image_blocked,
                "No AMI of the account is public, and AMI block public access is on.",
            ),
        ));
    }
    regional(
        "Public AMIs",
        "Amazon EC2 DescribeImages and GetImageBlockPublicAccessState",
        verdicts,
    )
}
