//! `aws-ec2-imdsv2-required`: whether each EC2 instance answers metadata requests only with a
//! session token (IMDSv2), per selected Region.

use super::{
    Evaluation, Failure, Gap, RegionVerdict, critical::findings_verdict, empty_as,
    essential_eight::RegionalEc2, rds::counted, regional,
};
use crate::aws_connector::source::{Ec2Instance, MetadataService};

const INSTANCES_CALL: &str = "EC2 DescribeInstances";

/// Stopped instances count too: their setting is in force as soon as they start.
pub(crate) fn tokens_required(instances: &RegionalEc2) -> Evaluation {
    let verdicts = instances
        .iter()
        .map(|(region, listed)| {
            let verdict = match listed {
                Err(error) => RegionVerdict::Unread(*error, INSTANCES_CALL.to_owned()),
                Ok(listed) => region_verdict(region, listed),
            };
            (region.clone(), verdict)
        })
        .collect();
    regional(
        "EC2 instance metadata",
        "Amazon EC2 DescribeInstances",
        verdicts,
    )
}

fn region_verdict(region: &str, listed: &[Ec2Instance]) -> RegionVerdict {
    let mut judged = 0;
    let (mut failures, mut gaps) = (Vec::new(), Vec::new());
    for instance in listed {
        if instance.left_out || instance.metadata == MetadataService::Terminated {
            continue;
        }
        judged += 1;
        let id = &instance.id;
        match instance.metadata {
            MetadataService::TokensRequired
            | MetadataService::Off
            | MetadataService::Terminated => {}
            MetadataService::TokensOptional => failures.push(Failure::regional(
                "ec2-instance",
                region,
                id,
                format!("{id} also answers metadata requests without a token (IMDSv1)."),
            )),
            MetadataService::Unread => gaps.push(Gap::unreadable_for(
                INSTANCES_CALL,
                format!("{INSTANCES_CALL} did not settle the metadata options of {id}."),
            )),
        }
    }
    empty_as(
        findings_verdict(
            failures,
            Vec::new(),
            gaps,
            true,
            format!(
                "{} read; each requires IMDSv2 or has its metadata service off.",
                counted(judged, "EC2 instance")
            ),
        ),
        judged == 0,
        "No EC2 instance to judge.".to_owned(),
    )
}
