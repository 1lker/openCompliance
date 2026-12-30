//! Which running resource a resource of the plan is, in the words of the AWS connector's results.
//! An exception approved for a running account names it in the same way.

use open_compliance_posture::code_tests::{METADATA_TOKENS, VOLUMES_ENCRYPTED};
use serde_json::Value;

use super::plan::Resource;

/// The part of a connector's resource ID that stands for a service without Regions.
const GLOBAL: &str = "global";
/// The parts of `arn:aws:rds:eu-central-1:123456789012:db:main`.
const ARN_PARTS: usize = 6;

pub struct Identity {
    /// The account it runs in. An S3 bucket does not say it, and its name exists only once.
    pub account: Option<String>,
    /// The IDs a failing result of the test names it by. Empty when that is not known.
    pub resources: Vec<String>,
}

struct Arn<'a> {
    region: &'a str,
    account: &'a str,
    resource: &'a str,
}

fn arn(text: &str) -> Option<Arn<'_>> {
    let parts: Vec<&str> = text.splitn(ARN_PARTS, ':').collect();
    match parts[..] {
        ["arn", _, _, region, account, resource] if !account.is_empty() => Some(Arn {
            region,
            account,
            resource,
        }),
        _ => None,
    }
}

impl Identity {
    /// None for a resource that does not run yet, or that this plan replaces.
    pub fn of(resource: &Resource, test: &str) -> Option<Self> {
        let text = |name: &str| resource.kept(name).and_then(Value::as_str);
        if resource.created {
            return None;
        }
        if resource.kind.starts_with("aws_s3_bucket") {
            return Some(Self {
                account: None,
                resources: vec![format!("s3-bucket/{}", text("bucket")?)],
            });
        }
        let whole = match resource.kind {
            "aws_lambda_function_url" => text("function_arn")?,
            _ => text("arn")?,
        };
        let Arn {
            region,
            account,
            resource: name,
        } = arn(whole)?;
        let regional = |kind: &str, id: &str| Some(format!("{kind}/{region}/{id}"));
        let database = |kind: &str, id: &str| {
            let id = format!("{kind} {} ({})", text(id)?, text("engine")?);
            regional("rds", &id)
        };
        let id = match resource.kind {
            "aws_security_group" | "aws_default_security_group" => {
                regional("ec2-security-group", text("id")?)
            }
            "aws_vpc_security_group_ingress_rule" => {
                regional("ec2-security-group", text("security_group_id")?)
            }
            "aws_db_instance"
            | "aws_rds_cluster_instance"
            | "aws_neptune_cluster_instance"
            | "aws_docdb_cluster_instance" => database("DB instance", "identifier"),
            "aws_rds_cluster" | "aws_neptune_cluster" | "aws_docdb_cluster" => {
                database("DB cluster", "cluster_identifier")
            }
            "aws_iam_policy" => Some(whole.to_owned()),
            "aws_sqs_queue" => regional("queue", text("url")?),
            "aws_sns_topic" => regional("topic", whole),
            "aws_instance" if test == METADATA_TOKENS => regional("ec2-instance", text("id")?),
            "aws_ebs_volume" => regional("ebs-volume", text("id")?),
            "aws_efs_file_system" => regional("efs-file-system", text("id")?),
            "aws_kms_key" => regional("kms-key", text("key_id")?),
            "aws_cloudfront_distribution" => {
                Some(format!("cloudfront-distribution/{GLOBAL}/{}", text("id")?))
            }
            // The rest is the function's name, with an alias behind it.
            "aws_lambda_function_url" => name
                .strip_prefix("function:")
                .and_then(|name| regional("lambda-function", name)),
            _ => None,
        };
        let resources = if resource.kind == "aws_instance" && test == VOLUMES_ENCRYPTED {
            plain_disks(resource)
                .unwrap_or_default()
                .iter()
                .filter_map(|disk| regional("ebs-volume", disk))
                .collect()
        } else {
            id.into_iter().collect()
        };
        Some(Self {
            account: Some(account.to_owned()),
            resources,
        })
    }
}

/// The disks of a running server that are not encrypted. None when one of them has no ID, or when
/// this plan changes or hides one of the blocks: an exception for one disk must not cover another.
fn plain_disks<'a>(resource: &Resource<'a>) -> Option<Vec<&'a str>> {
    let mut plain = Vec::new();
    for block in ["root_block_device", "ebs_block_device"] {
        if !resource.states(block) {
            continue;
        }
        for disk in resource.kept(block)?.as_array()? {
            if disk["encrypted"] != true {
                plain.push(disk["volume_id"].as_str().filter(|id| !id.is_empty())?);
            }
        }
    }
    Some(plain)
}
