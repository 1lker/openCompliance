//! The EC2 tests, per selected Region: security group rules open to the whole internet,
//! encryption of attached EBS volumes, and public snapshots and AMIs.

use super::Failure;
use std::collections::{BTreeMap, BTreeSet};

use futures_util::future::join_all;
use open_compliance_posture::{
    network::{ADMIN_PORTS, EVERY_PROTOCOL},
    rule_set::{self, SetRule},
};
use tokio::time::Instant;

use super::{Evaluation, Gap, RegionVerdict, all_pages, by, regional};
use crate::aws_connector::{
    left_out, rules,
    source::{BlockPublicAccess, CallError, NetworkInterface, SecurityGroupRule, Source, Volume},
};

/// The high-risk ports of Security Hub CSPM EC2.19 (`blockedPorts`), a default Security Hub
/// does not let the user change.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19
const HIGH_RISK_PORTS: &[i32] = &[
    20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500,
    5601, 8080, 8088, 8888, 9200, 9300,
];
pub(super) const RULES_CALL: &str = "EC2 DescribeSecurityGroupRules";
const ENTRIES_CALL: &str = "EC2 GetManagedPrefixListEntries";
/// Gives the version of a prefix list too long for one page.
const LISTS_CALL: &str = "EC2 DescribeManagedPrefixLists";
const INTERFACES_CALL: &str = "EC2 DescribeNetworkInterfaces";
const VOLUMES_CALL: &str = "EC2 DescribeVolumes";

/// How many prefix lists of a Region are read at once.
const PREFIX_LISTS_AT_ONCE: usize = 8;

/// The entries of the prefix lists a Region's inbound rules name as their source, by list.
type PrefixLists = BTreeMap<String, Result<Vec<String>, UnreadList>>;

/// Why nobody can say what a prefix list holds.
#[derive(Clone, Copy)]
enum UnreadList {
    /// The call that did not give the list.
    Call(&'static str, CallError),
    /// An entry is not an address range.
    Entry,
}

/// A Region's security group rules, and the prefix lists they name.
pub(crate) struct RegionRules {
    pub(super) rules: Vec<SecurityGroupRule>,
    lists: PrefixLists,
}

/// Every selected Region's security group rules, read once for the three tests that use them.
pub(crate) type GroupRules = Vec<(String, Result<RegionRules, CallError>)>;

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
        let rules = match rules {
            Ok(rules) => Ok(RegionRules {
                lists: prefix_lists(source, region, &rules, deadline).await,
                rules,
            }),
            Err(error) => Err(error),
        };
        read.push((region.clone(), rules));
    }
    read
}

/// Reads every prefix list an inbound rule names. AWS's own lists are read like the account's: EC2
/// answers with the entries of both, so none is trusted for its owner or its name.
/// https://docs.aws.amazon.com/vpc/latest/userguide/work-with-cust-managed-prefix-lists.html
async fn prefix_lists<S: Source>(
    source: &S,
    region: &str,
    rules: &[SecurityGroupRule],
    deadline: Instant,
) -> PrefixLists {
    let named: BTreeSet<&String> = rules
        .iter()
        .filter(|rule| !rule.egress)
        .filter_map(|rule| rule.prefix_list.as_ref())
        .collect();
    let named: Vec<&String> = named.into_iter().collect();
    let mut lists = PrefixLists::new();
    for some in named.chunks(PREFIX_LISTS_AT_ONCE) {
        lists.extend(
            join_all(some.iter().map(|&list| async move {
                let entries = prefix_list(source, region, list, deadline).await;
                (list.clone(), entries)
            }))
            .await,
        );
    }
    lists
}

/// Every entry of one prefix list. A list of more than one page is read again at one version, so
/// a change in between cannot mix the entries of two.
async fn prefix_list<S: Source>(
    source: &S,
    region: &str,
    list: &str,
    deadline: Instant,
) -> Result<Vec<String>, UnreadList> {
    let unread = |call| move |error| UnreadList::Call(call, error);
    let first = by(
        deadline,
        source.prefix_list_entries(region, list, None, None),
    )
    .await
    .map_err(unread(ENTRIES_CALL))?;
    let entries = if first.next.is_none() {
        first.items
    } else {
        let version = by(deadline, source.prefix_list_version(region, list))
            .await
            .map_err(unread(LISTS_CALL))?;
        by(
            deadline,
            all_pages(|token| source.prefix_list_entries(region, list, version, token)),
        )
        .await
        .map_err(unread(ENTRIES_CALL))?
    };
    if entries.iter().all(|entry| rule_set::is_range(entry)) {
        Ok(entries)
    } else {
        Err(UnreadList::Entry)
    }
}

/// The address ranges a rule admits, or the gap that names what could not be read of them.
fn sources<'a>(rule: &'a SecurityGroupRule, lists: &'a PrefixLists) -> Result<Vec<&'a str>, Gap> {
    let mut ranges: Vec<&str> = rule
        .cidr_ipv4
        .iter()
        .chain(&rule.cidr_ipv6)
        .map(String::as_str)
        .collect();
    let rule_name = || format!("rule {} of security group {}", rule.rule_id, rule.group_id);
    if !ranges.iter().all(|range| rule_set::is_range(range)) {
        return Err(Gap::unreadable_for(
            RULES_CALL,
            format!(
                "{RULES_CALL} gave {} a source this test cannot read.",
                rule_name()
            ),
        ));
    }
    let Some(list) = &rule.prefix_list else {
        return Ok(ranges);
    };
    let subject = || format!("the prefix list {list}, the source of {},", rule_name());
    match lists.get(list) {
        Some(Ok(entries)) => {
            ranges.extend(entries.iter().map(String::as_str));
            Ok(ranges)
        }
        Some(Err(UnreadList::Entry)) => Err(Gap::unreadable_for(
            ENTRIES_CALL,
            format!(
                "{ENTRIES_CALL} for {} gave an entry this test cannot read.",
                subject()
            ),
        )),
        // A deleted list, or one no longer shared, answers with an error of its own.
        Some(Err(UnreadList::Call(call, CallError::Unavailable))) => Err(Gap::unreadable_for(
            call,
            format!("{call}: {} could not be read.", subject()),
        )),
        Some(Err(UnreadList::Call(call, error))) => Err(Gap::call_for(call, &subject(), *error)),
        None => Err(Gap::call_for(
            ENTRIES_CALL,
            &subject(),
            CallError::Unavailable,
        )),
    }
}

fn ports_text<'a>(ports: impl IntoIterator<Item = &'a i32>) -> String {
    ports
        .into_iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What rules that apply together open to the whole internet, one text for each opening, and a
/// gap for each rule on a watched port whose source could not be read. An outbound rule opens
/// nothing.
pub(super) fn openings(
    region: &RegionRules,
    rules: &[&SecurityGroupRule],
    watched: &[i32],
) -> (Vec<String>, Vec<Gap>) {
    let (rules, sources): (Vec<_>, Vec<_>) = rules
        .iter()
        .filter(|rule| !rule.egress)
        .map(|rule| (*rule, sources(rule, &region.lists)))
        .unzip();
    let inbound: Vec<_> = rules
        .iter()
        .zip(&sources)
        .map(|(rule, sources)| SetRule {
            protocol: &rule.protocol,
            from_port: rule.from_port,
            to_port: rule.to_port,
            sources: sources.as_deref().ok(),
        })
        .collect();
    let reach = rule_set::reach(&inbound, watched);
    let open = reach
        .open
        .iter()
        .map(|(places, ports)| {
            let ports = ports_text(ports);
            if let [place] = places[..] {
                return opened_alone(rules[place], &ports);
            }
            let named: Vec<&str> = places
                .iter()
                .map(|place| rules[*place].rule_id.as_str())
                .collect();
            format!(
                "rules {} together allow port {ports} from the whole internet",
                named.join(", ")
            )
        })
        .collect();
    let gaps = reach
        .undecided
        .iter()
        .filter_map(|place| sources[*place].as_ref().err().cloned())
        .collect();
    (open, gaps)
}

/// The text of a rule that opens ports without the help of another.
fn opened_alone(rule: &SecurityGroupRule, ports: &str) -> String {
    let protocol = if rule.protocol == EVERY_PROTOCOL {
        "every protocol"
    } else {
        &rule.protocol
    };
    let source = match (&rule.prefix_list, &rule.cidr_ipv4, &rule.cidr_ipv6) {
        (Some(list), ..) => format!("the prefix list {list}, which holds the whole internet"),
        (None, Some(range), _) | (None, None, Some(range)) => range.clone(),
        (None, None, None) => "the whole internet".to_owned(),
    };
    format!(
        "rule {} allows {protocol} port {ports} from {source}",
        rule.rule_id
    )
}

/// What each security group of a Region opens, by group, and the gaps of all of them.
fn open_groups(region: &RegionRules, watched: &[i32]) -> (BTreeMap<String, Vec<String>>, Vec<Gap>) {
    let mut groups: BTreeMap<&String, Vec<&SecurityGroupRule>> = BTreeMap::new();
    for rule in &region.rules {
        groups.entry(&rule.group_id).or_default().push(rule);
    }
    let mut open = BTreeMap::new();
    let mut gaps = Vec::new();
    for (group, rules) in groups {
        let (found, unread) = openings(region, &rules, watched);
        if !found.is_empty() {
            open.insert(group.clone(), found);
        }
        gaps.extend(unread);
    }
    (open, gaps)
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
                let (open, mut gaps) = open_groups(rules, ADMIN_PORTS);
                let mut failures = Vec::new();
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
                    failures.push(Failure::of(
                        format!("ec2-security-group/{region}/{group}"),
                        format!("Security group {group} ({region})"),
                        format!("Security group {group}: {}; {used}.", found.join("; ")),
                    ));
                }
                RegionVerdict::found(
                    failures,
                    gaps,
                    format!(
                        "No security group allows port {} from the whole internet.",
                        ports_text(ADMIN_PORTS)
                    ),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Remote administration ports",
        "Amazon EC2 DescribeSecurityGroupRules, GetManagedPrefixListEntries, DescribeManagedPrefixLists and DescribeNetworkInterfaces",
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
                    let (open, gaps) = open_groups(rules, HIGH_RISK_PORTS);
                    let failures = open
                        .into_iter()
                        .map(|(group, found)| {
                            Failure::regional(
                                "ec2-security-group",
                                region,
                                &group,
                                format!("Security group {group}: {}.", found.join("; ")),
                            )
                        })
                        .collect();
                    RegionVerdict::found(
                        failures,
                        gaps,
                        "No security group allows a high-risk port from the whole internet."
                            .to_owned(),
                    )
                }
            };
            (region.clone(), verdict)
        })
        .collect();
    regional(
        "High-risk ports",
        "Amazon EC2 DescribeSecurityGroupRules, GetManagedPrefixListEntries and DescribeManagedPrefixLists",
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
