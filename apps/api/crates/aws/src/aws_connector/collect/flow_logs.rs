//! `aws-vpc-flow-logs-enabled`: a working flow log for every VPC in use, per selected Region.

use tokio::time::Instant;

use super::{
    Evaluation, Failure, Gap, RegionVerdict, all_pages, by, empty_as, rds::counted, regional,
};
use crate::aws_connector::source::{FlowLog, Source};

const VPCS_CALL: &str = "EC2 DescribeVpcs";
const FLOW_LOGS_CALL: &str = "EC2 DescribeFlowLogs";
const INTERFACES_CALL: &str = "EC2 DescribeNetworkInterfaces";

/// What one flow log of a VPC proves.
enum Recording {
    Works,
    /// It does not record what the test asks for, and why.
    Falls(String),
    Unread(String),
}

/// A flow log counts when it is active, records at least the rejected traffic, as Security Hub
/// CSPM EC2.6 asks, and is delivered.
fn recording(log: &FlowLog) -> Recording {
    let id = &log.id;
    let unread = |field: &str, value: &Option<String>| {
        Recording::Unread(match value {
            Some(value) => {
                format!(
                    "{FLOW_LOGS_CALL} reported a {field} this test does not know for {id}: {value}."
                )
            }
            None => format!("{FLOW_LOGS_CALL} did not report the {field} of {id}."),
        })
    };
    if log.status.as_deref() != Some("ACTIVE") {
        return unread("status", &log.status);
    }
    match log.traffic.as_deref() {
        Some("ALL" | "REJECT") => {}
        Some("ACCEPT") => {
            return Recording::Falls(format!("{id} records only accepted traffic"));
        }
        _ => return unread("traffic type", &log.traffic),
    }
    match log.delivery.as_deref() {
        Some("SUCCESS") => Recording::Works,
        Some("FAILED") => Recording::Falls(match log.delivery_error.as_deref() {
            Some(error) => format!("{id} is not delivered in full ({error})"),
            None => format!("{id} is not delivered in full"),
        }),
        _ => unread("delivery status", &log.delivery),
    }
}

pub(crate) async fn enabled<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        verdicts.push((
            region.clone(),
            region_verdict(source, region, deadline).await,
        ));
    }
    regional(
        "VPC flow logs",
        "Amazon EC2 DescribeVpcs, DescribeFlowLogs and DescribeNetworkInterfaces",
        verdicts,
    )
}

async fn region_verdict<S: Source>(source: &S, region: &str, deadline: Instant) -> RegionVerdict {
    let vpcs = match by(deadline, all_pages(|token| source.vpcs(region, token))).await {
        Ok(vpcs) => vpcs,
        Err(error) => return RegionVerdict::Unread(error, VPCS_CALL.to_owned()),
    };
    if vpcs.is_empty() {
        return RegionVerdict::Empty("No VPC.".to_owned());
    }
    let logs = match by(deadline, all_pages(|token| source.flow_logs(region, token))).await {
        Ok(logs) => logs,
        Err(error) => return RegionVerdict::Unread(error, FLOW_LOGS_CALL.to_owned()),
    };
    let (mut judged, mut shared, mut unused) = (0, 0, 0);
    let mut failures = Vec::new();
    let mut gaps = Vec::new();
    for vpc in &vpcs {
        let id = &vpc.id;
        match vpc.owner.as_deref() {
            Some(owner) if owner == source.account_id() => {}
            Some(_) => {
                shared += 1;
                continue;
            }
            None => {
                gaps.push(Gap::unreadable_for(
                    VPCS_CALL,
                    format!("{VPCS_CALL} did not report the owner of {id}."),
                ));
                continue;
            }
        }
        let found: Vec<Recording> = logs
            .iter()
            .filter(|log| log.resource.as_deref() == Some(id.as_str()))
            .map(recording)
            .collect();
        if found.iter().any(|log| matches!(log, Recording::Works)) {
            judged += 1;
            continue;
        }
        // Only a VPC that holds a network interface carries traffic.
        match by(
            deadline,
            all_pages(|token| source.vpc_interfaces(region, id, token)),
        )
        .await
        {
            Err(error) => {
                gaps.push(Gap::call_for(INTERFACES_CALL, id, error));
                continue;
            }
            Ok(interfaces) if interfaces.is_empty() => {
                unused += 1;
                continue;
            }
            Ok(_) => judged += 1,
        }
        let mut reasons = Vec::new();
        let mut unread = Vec::new();
        for log in found {
            match log {
                Recording::Works => {}
                Recording::Falls(why) => reasons.push(why),
                Recording::Unread(why) => unread.push(why),
            }
        }
        if !unread.is_empty() {
            gaps.push(Gap::unreadable_for(FLOW_LOGS_CALL, unread.join(" ")));
            continue;
        }
        failures.push(Failure::regional(
            "vpc",
            region,
            id,
            if reasons.is_empty() {
                format!("{id} has no flow log.")
            } else {
                format!("{id} has no working flow log: {}.", reasons.join("; "))
            },
        ));
    }
    // A flow log that does not say what it records may be the one a VPC seems to lack.
    let nameless = logs.iter().filter(|log| log.resource.is_none()).count();
    if nameless > 0 && !failures.is_empty() {
        failures.clear();
        gaps.push(Gap::unreadable_for(
            FLOW_LOGS_CALL,
            format!(
                "{FLOW_LOGS_CALL} did not report what {} records.",
                counted(nameless, "flow log")
            ),
        ));
    }
    let mut left_out = String::new();
    if unused > 0 {
        left_out.push_str(&format!(
            " {} without a network interface left out.",
            counted(unused, "VPC")
        ));
    }
    if shared > 0 {
        left_out.push_str(&format!(
            " {} of another account left out.",
            counted(shared, "shared VPC")
        ));
    }
    empty_as(
        super::critical::findings_verdict(
            failures,
            Vec::new(),
            gaps,
            true,
            format!(
                "{} read; each has a working flow log.{left_out}",
                counted(judged, "VPC")
            ),
        ),
        judged == 0,
        format!("No VPC to judge.{left_out}"),
    )
}
