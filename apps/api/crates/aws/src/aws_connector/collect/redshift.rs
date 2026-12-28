//! The provisioned Redshift clusters of every selected Region, read once, and the tests that
//! find a cluster open to the internet: one that is publicly accessible, and one whose cluster
//! port a security group allows from the whole internet; and the test that finds a Redshift
//! Serverless workgroup that is publicly accessible.

use super::Failure;
use std::collections::BTreeSet;

use tokio::time::Instant;

use super::{
    Evaluation, Gap, RegionVerdict, all_pages, by,
    ec2::{GroupRules, RULES_CALL, RegionRules, openings},
    empty_or,
    rds::counted,
    regional,
};
use crate::aws_connector::{
    rules,
    source::{CallError, RedshiftCluster, SecurityGroupRule, Source, Workgroup},
};

pub(super) const CLUSTERS_CALL: &str = "Redshift DescribeClusters";
const WORKGROUPS_CALL: &str = "Redshift Serverless ListWorkgroups";
/// The protocols of a rule that can admit a client to a cluster port: TCP, by name and by
/// protocol number, and every protocol. Clients reach a cluster over TCP/IP on its port, so a
/// UDP rule does not open it.
/// https://docs.aws.amazon.com/redshift/latest/mgmt/connecting-refusal-failure-issues.html
const CLUSTER_PROTOCOLS: &[&str] = &["tcp", "6", "-1"];

/// Every selected Region's provisioned Redshift clusters, read once for the three tests that
/// judge them.
pub(crate) type Clusters = Vec<(String, Result<Vec<RedshiftCluster>, CallError>)>;

/// Reads every selected Region's clusters to the last page by the run's deadline.
/// https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeClusters.html
pub(crate) async fn clusters<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Clusters {
    let mut read = Vec::new();
    for region in regions {
        let clusters = by(
            deadline,
            all_pages(|token| source.redshift_clusters(region, token)),
        )
        .await
        .map(|listed| {
            source.left_out().keep(
                &[
                    rules::REDSHIFT_ENCRYPTED,
                    rules::REDSHIFT_NOT_PUBLIC,
                    rules::REDSHIFT_PORT_NOT_OPEN,
                ],
                ("Redshift", region),
                listed,
                |cluster| &cluster.id,
            )
        });
        read.push((region.clone(), clusters));
    }
    read
}

/// `aws-redshift-not-public`: the `PubliclyAccessible` setting of every provisioned cluster,
/// in every selected Region (Security Hub CSPM Redshift.1).
pub(crate) fn not_public(clusters: &Clusters) -> Evaluation {
    let verdicts = clusters
        .iter()
        .map(|(region, read)| {
            let verdict = match read {
                Err(error) => RegionVerdict::Unread(*error, CLUSTERS_CALL.to_owned()),
                Ok(clusters) => {
                    let mut failures = Vec::new();
                    let mut gaps = Vec::new();
                    for cluster in clusters {
                        match cluster.public {
                            Some(false) => {}
                            Some(true) => failures.push(Failure::of(format!("redshift-cluster/{region}/{}", cluster.id), format!("Redshift cluster {} ({region})", cluster.id), format!(
                                "The cluster {} is publicly accessible.",
                                cluster.id
                            ))),
                            None => gaps.push(Gap::unreadable_for(
                                CLUSTERS_CALL,
                                format!(
                                    "{CLUSTERS_CALL} did not say whether the cluster {} is publicly accessible.",
                                    cluster.id
                                ),
                            )),
                        }
                    }
                    let passes = if clusters.is_empty() {
                        "No cluster.".to_owned()
                    } else {
                        format!(
                            "{} read; none is publicly accessible.",
                            counted(clusters.len(), "cluster")
                        )
                    };
                    empty_or(RegionVerdict::found(failures, gaps, passes), clusters.is_empty())
                }
            };
            (region.clone(), verdict)
        })
        .collect();
    regional(
        "Redshift public access",
        "Amazon Redshift DescribeClusters",
        verdicts,
    )
}

/// What the security groups of one cluster allow on its port from the whole internet, as
/// failures and gaps: a cluster without its port, without a security group or with one
/// Redshift did not name is a gap, and so is one whose Region's security group rules could not
/// be read.
fn cluster_port(
    region: &str,
    cluster: &RedshiftCluster,
    rules: Option<&Result<RegionRules, CallError>>,
    failures: &mut Vec<Failure>,
    gaps: &mut Vec<Gap>,
) {
    let name = format!("cluster {}", cluster.id);
    let Some(port) = cluster.port else {
        gaps.push(Gap::unreadable_for(
            CLUSTERS_CALL,
            format!("{CLUSTERS_CALL} did not give the port of the {name}."),
        ));
        return;
    };
    let Some(groups) = &cluster.security_groups else {
        gaps.push(Gap::unreadable_for(
            CLUSTERS_CALL,
            format!("{CLUSTERS_CALL} listed a VPC security group of the {name} without its ID."),
        ));
        return;
    };
    if groups.is_empty() {
        gaps.push(Gap::unreadable_for(
            CLUSTERS_CALL,
            format!("{CLUSTERS_CALL} named no VPC security group of the {name}."),
        ));
        return;
    }
    match rules {
        Some(Ok(rules)) => {
            let attached: Vec<&SecurityGroupRule> = rules
                .rules
                .iter()
                .filter(|rule| {
                    groups.contains(&rule.group_id)
                        && CLUSTER_PROTOCOLS.contains(&rule.protocol.as_str())
                })
                .collect();
            let mut fail = |through: String, found: Vec<String>| {
                failures.push(Failure::of(
                    format!("redshift-cluster/{region}/{}", cluster.id),
                    format!("Redshift cluster {} ({region})", cluster.id),
                    format!(
                        "The {name} accepts its port {port} from the whole internet through {through}: {}.",
                        found.join("; ")
                    ),
                ));
            };
            let named: BTreeSet<&str> = groups.iter().map(String::as_str).collect();
            let mut alone = false;
            for group in &named {
                let of_group: Vec<_> = attached
                    .iter()
                    .copied()
                    .filter(|rule| rule.group_id == *group)
                    .collect();
                let (found, _) = openings(rules, &of_group, &[port]);
                if !found.is_empty() {
                    alone = true;
                    fail(format!("security group {group}"), found);
                }
            }
            // The rules of every group of the cluster apply together.
            let (found, unread) = openings(rules, &attached, &[port]);
            if !alone && !found.is_empty() {
                let named: Vec<&str> = named.into_iter().collect();
                fail(
                    format!("its security groups {} together", named.join(", ")),
                    found,
                );
            }
            gaps.extend(unread);
        }
        Some(Err(error)) => gaps.push(Gap::call_for(RULES_CALL, &name, *error)),
        None => gaps.push(Gap::call_for(RULES_CALL, &name, CallError::Unavailable)),
    }
}

/// `aws-redshift-port-not-open-to-internet`: the inbound rules of every VPC security group of
/// every provisioned cluster, against the cluster's port, in every selected Region (Security
/// Hub CSPM Redshift.15). The rules are the Region's DescribeSecurityGroupRules read that the
/// EC2 port tests use; only a TCP rule or a rule for every protocol can admit a client, and a
/// rule for every protocol, or without a port range, covers the port.
pub(crate) fn port_not_open(clusters: &Clusters, rules: &GroupRules) -> Evaluation {
    let verdicts = clusters
        .iter()
        .map(|(region, read)| {
            let verdict = match read {
                Err(error) => RegionVerdict::Unread(*error, CLUSTERS_CALL.to_owned()),
                Ok(clusters) => {
                    let region_rules = rules
                        .iter()
                        .find(|(listed, _)| listed == region)
                        .map(|(_, read)| read);
                    let mut failures = Vec::new();
                    let mut gaps = Vec::new();
                    for cluster in clusters {
                        cluster_port(region, cluster, region_rules, &mut failures, &mut gaps);
                    }
                    let passes = if clusters.is_empty() {
                        "No cluster.".to_owned()
                    } else {
                        format!(
                            "{} read; no security group of one allows its port from the whole internet.",
                            counted(clusters.len(), "cluster")
                        )
                    };
                    empty_or(RegionVerdict::found(failures, gaps, passes), clusters.is_empty())
                }
            };
            (region.clone(), verdict)
        })
        .collect();
    regional(
        "Redshift cluster ports",
        "Amazon Redshift DescribeClusters, and Amazon EC2 DescribeSecurityGroupRules, GetManagedPrefixListEntries and DescribeManagedPrefixLists",
        verdicts,
    )
}

/// `aws-redshiftserverless-not-public`: the `publiclyAccessible` setting of every Redshift
/// Serverless workgroup, in every selected Region (Security Hub CSPM RedshiftServerless.3).
/// https://docs.aws.amazon.com/redshift-serverless/latest/APIReference/API_ListWorkgroups.html
pub(crate) async fn workgroups_not_public<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let listing: Result<Vec<Workgroup>, CallError> = by(
            deadline,
            all_pages(|token| source.workgroups(region, token)),
        )
        .await;
        let verdict = match listing {
            Err(error) => RegionVerdict::Unread(error, WORKGROUPS_CALL.to_owned()),
            Ok(workgroups) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for workgroup in &workgroups {
                    match workgroup.public {
                        Some(false) => {}
                        Some(true) => failures.push(Failure::of(format!("redshift-serverless-workgroup/{region}/{}", workgroup.name), format!("Redshift Serverless workgroup {} ({region})", workgroup.name), format!(
                            "The workgroup {} is publicly accessible.",
                            workgroup.name
                        ))),
                        None => gaps.push(Gap::unreadable_for(
                            WORKGROUPS_CALL,
                            format!(
                                "{WORKGROUPS_CALL} did not say whether the workgroup {} is publicly accessible.",
                                workgroup.name
                            ),
                        )),
                    }
                }
                let passes = if workgroups.is_empty() {
                    "No workgroup.".to_owned()
                } else {
                    format!(
                        "{} read; none is publicly accessible.",
                        counted(workgroups.len(), "workgroup")
                    )
                };
                empty_or(
                    RegionVerdict::found(failures, gaps, passes),
                    workgroups.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Redshift Serverless public access",
        "Amazon Redshift Serverless ListWorkgroups",
        verdicts,
    )
}
