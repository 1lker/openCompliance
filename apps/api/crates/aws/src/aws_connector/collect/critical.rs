//! Evaluators for the 13 remaining critical AWS tests (IAN-212):
//! - `aws-s3-buckets-not-public`
//! - `aws-autoscaling-launchconfig-no-public-ip`
//! - `aws-bedrockagentcore-runtime-vpc`
//! - `aws-bedrockagentcore-gateway-authorizer`
//! - `aws-bedrockagentcore-browser-vpc`
//! - `aws-bedrockagentcore-code-interpreter-private`
//! - `aws-codebuild-no-plaintext-aws-credentials`
//! - `aws-dms-replication-instance-not-public`
//! - `aws-emr-primary-node-no-public-ip`
//! - `aws-emr-block-public-access`
//! - `aws-opensearch-in-vpc`
//! - `aws-msk-not-public`
//! - `aws-sagemaker-notebook-no-direct-internet`

use std::{collections::BTreeSet, future::Future};

use tokio::time::Instant;

use super::{
    Evaluation, Failure, Gap, RegionVerdict, account_findings, all_pages, by, cached_s3_buckets,
    empty_or, rds::counted, regional, storage,
};
use crate::aws_connector::{
    rules,
    source::{
        CallError, EmrInstanceCollection, Page, PublicAccessBlock, RegionalService, S3Bucket,
        S3BucketAclGrant, S3BucketAclRead, S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead,
        Source,
    },
};

const ACCOUNT_BPA_CALL: &str = "S3 Control GetPublicAccessBlock";
const S3_LIST_BUCKETS_CALL: &str = "S3 ListAllMyBuckets";
const S3_BUCKET_BPA_CALL: &str = "S3 GetPublicAccessBlock";
const S3_POLICY_STATUS_CALL: &str = "S3 GetBucketPolicyStatus";
const S3_ACL_CALL: &str = "S3 GetBucketAcl";
const S3_PUBLIC_SOURCE: &str = "Amazon S3 ListAllMyBuckets, GetPublicAccessBlock, GetBucketPolicyStatus and GetBucketAcl, and S3 Control GetPublicAccessBlock";

const LAUNCH_CONFIGS_CALL: &str = "EC2 Auto Scaling DescribeLaunchConfigurations";
const AGENT_RUNTIMES_CALL: &str = "Bedrock AgentCore ListAgentRuntimes";
const AGENT_RUNTIME_CALL: &str = "Bedrock AgentCore GetAgentRuntime";
const AGENT_GATEWAYS_CALL: &str = "Bedrock AgentCore ListGateways";
const AGENT_GATEWAY_CALL: &str = "Bedrock AgentCore GetGateway";
const AGENT_BROWSERS_CALL: &str = "Bedrock AgentCore ListBrowsers";
const AGENT_BROWSER_CALL: &str = "Bedrock AgentCore GetBrowser";
const AGENT_CODE_INTERPRETERS_CALL: &str = "Bedrock AgentCore ListCodeInterpreters";
const AGENT_CODE_INTERPRETER_CALL: &str = "Bedrock AgentCore GetCodeInterpreter";
const CODEBUILD_LIST_CALL: &str = "CodeBuild ListProjects";
const CODEBUILD_BATCH_CALL: &str = "CodeBuild BatchGetProjects";
const DMS_INSTANCES_CALL: &str = "DMS DescribeReplicationInstances";
const EMR_CLUSTERS_CALL: &str = "EMR ListClusters";
const EMR_DESCRIBE_CLUSTER_CALL: &str = "EMR DescribeCluster";
const EMR_LIST_INSTANCES_CALL: &str = "EMR ListInstances";
const EMR_BPA_CALL: &str = "EMR GetBlockPublicAccessConfiguration";
const MSK_CLUSTERS_CALL: &str = "MSK ListClustersV2";
const SAGEMAKER_LIST_CALL: &str = "SageMaker ListNotebookInstances";
const SAGEMAKER_DESCRIBE_CALL: &str = "SageMaker DescribeNotebookInstance";

/// Maximum number of project names accepted by one `codebuild:BatchGetProjects` call (1..=100).
/// https://docs.aws.amazon.com/codebuild/latest/APIReference/API_BatchGetProjects.html
const CODEBUILD_BATCH_MAX: usize = 100;

/// Plain observation recorded when Bedrock AgentCore is not deployed in a Region.
const AGENTCORE_NOT_AVAILABLE_IN_REGION: &str =
    "Amazon Bedrock AgentCore is not available in this Region.";

/// Reads all pages of a regional AWS service that may not be deployed in every Region.
/// Returns `NotAvailableInRegion` only on the first page; a later page reporting it fails closed.
pub(crate) async fn all_regional_service_pages<T, F, Fut>(
    mut call: F,
) -> Result<RegionalService<Vec<T>>, CallError>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: Future<Output = Result<RegionalService<Page<T>>, CallError>>,
{
    let mut items = Vec::new();
    let mut token = None;
    let mut seen = Vec::new();
    loop {
        let page = match call(token.clone()).await? {
            RegionalService::NotAvailableInRegion if token.is_none() => {
                return Ok(RegionalService::NotAvailableInRegion);
            }
            RegionalService::NotAvailableInRegion => return Err(CallError::Unavailable),
            RegionalService::Available(page) => page,
        };
        items.extend(page.items);
        match page.next {
            None => return Ok(RegionalService::Available(items)),
            Some(next) if seen.contains(&next) => return Err(CallError::Unavailable),
            Some(next) => {
                seen.push(next.clone());
                token = Some(next);
            }
        }
    }
}

/// S3 predefined group URIs that represent public access (AllUsers or AuthenticatedUsers).
/// `LogDelivery` is intentionally excluded.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#specifying-grantee
fn public_acl_group_label(uri: &str) -> Option<&'static str> {
    match uri.trim() {
        "http://acs.amazonaws.com/groups/global/AllUsers"
        | "https://acs.amazonaws.com/groups/global/AllUsers" => Some("AllUsers"),
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
        | "https://acs.amazonaws.com/groups/global/AuthenticatedUsers" => {
            Some("AuthenticatedUsers")
        }
        _ => None,
    }
}

fn public_acl_grants(grants: &[S3BucketAclGrant]) -> Vec<String> {
    let mut found = Vec::new();
    for grant in grants {
        let Some(uri) = grant.grantee_uri.as_deref() else {
            continue;
        };
        let Some(group) = public_acl_group_label(uri) else {
            continue;
        };
        let perm = grant
            .permission
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .unwrap_or("unspecified");
        found.push(format!("{group} ({perm})"));
    }
    found
}

/// S3 applies the most restrictive combination of account-level and bucket-level Block Public
/// Access settings: true at either level blocks public access, false at both levels leaves it
/// unblocked, and any unread side leaves the effective setting unknown unless the other side is
/// already true.
fn effective_bpa(account: Option<bool>, bucket: Option<bool>) -> Option<bool> {
    match (account, bucket) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

fn bucket_label(bucket: &S3Bucket) -> String {
    match bucket
        .region
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        Some(region) => format!("S3 bucket {} ({region})", bucket.name),
        None => format!("S3 bucket {}", bucket.name),
    }
}

fn sg_suffix(groups: &[String]) -> String {
    if groups.is_empty() {
        String::new()
    } else {
        format!(", security groups: {}", groups.join(", "))
    }
}

pub(super) fn findings_verdict(
    failures: Vec<Failure>,
    unproven: Vec<String>,
    gaps: Vec<Gap>,
    read: bool,
    passes: String,
) -> RegionVerdict {
    if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
        RegionVerdict::Pass(passes)
    } else {
        RegionVerdict::Findings {
            failures,
            unproven,
            read,
            gaps,
        }
    }
}

/// `aws-s3-buckets-not-public`: checks every general purpose S3 bucket's effective public access
/// from account and bucket Block Public Access, bucket policy status (`IsPublic`), and bucket ACL
/// grants (`AllUsers` / `AuthenticatedUsers`) (Security Hub CSPM S3.2 and S3.3).
///
/// No separate allow-list is maintained: every effectively public bucket fails with its name,
/// Region, and exact reasons (policy, ACL, and bucket-level Block Public Access being off), and
/// operators record a check exception with its reason for any intentionally public bucket.
pub(crate) async fn s3_buckets_not_public<S: Source>(
    source: &S,
    account_bpa: &Result<Option<PublicAccessBlock>, CallError>,
    s3_buckets_cache: &mut Option<Result<Vec<S3Bucket>, CallError>>,
    deadline: Instant,
) -> Evaluation {
    let mut failures = Vec::new();
    let mut unproven = Vec::new();
    let mut gaps = Vec::new();
    let mut read_any = false;

    let (acct_ignore, acct_restrict) = match account_bpa {
        Ok(Some(bpa)) => {
            read_any = true;
            (
                Some(bpa.ignore_public_acls),
                Some(bpa.restrict_public_buckets),
            )
        }
        Ok(None) => {
            read_any = true;
            (Some(false), Some(false))
        }
        Err(error) => {
            gaps.push(Gap::call(ACCOUNT_BPA_CALL, *error));
            (None, None)
        }
    };

    let buckets = match cached_s3_buckets(source, s3_buckets_cache, deadline).await {
        Ok(buckets) => {
            read_any = true;
            source.left_out().keep(
                &[rules::S3_BUCKETS_NOT_PUBLIC],
                ("S3", ""),
                buckets.clone(),
                |bucket| &bucket.name,
            )
        }
        Err(error) => {
            gaps.push(Gap::call(S3_LIST_BUCKETS_CALL, *error));
            Vec::new()
        }
    };

    let mut public = Vec::new();
    let mut uncertain = Vec::new();
    for bucket in &buckets {
        let before = (gaps.len(), unproven.len());
        let label = bucket_label(bucket);
        let region_opt = bucket
            .region
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty());

        let (bkt_ignore, bkt_restrict, bkt_bpa_state) = match by(
            deadline,
            source.s3_bucket_public_access_block(&bucket.name, region_opt),
        )
        .await
        {
            Ok(S3BucketPublicAccessBlockRead::Configured(bpa)) => {
                read_any = true;
                (
                    Some(bpa.ignore_public_acls),
                    Some(bpa.restrict_public_buckets),
                    Some(Some(bpa)),
                )
            }
            Ok(S3BucketPublicAccessBlockRead::NotConfigured) => {
                read_any = true;
                (Some(false), Some(false), Some(None))
            }
            Ok(S3BucketPublicAccessBlockRead::BucketNotFound) => {
                read_any = true;
                unproven.push(format!(
                    "The {label} returned NoSuchBucket when reading Block Public Access."
                ));
                (None, None, None)
            }
            Err(error) => {
                gaps.push(Gap::call_for(S3_BUCKET_BPA_CALL, &label, error));
                (None, None, None)
            }
        };

        let policy_is_public = match by(
            deadline,
            source.s3_bucket_policy_status(&bucket.name, region_opt),
        )
        .await
        {
            Ok(S3BucketPolicyStatusRead::Status { is_public }) => {
                read_any = true;
                Some(is_public)
            }
            Ok(S3BucketPolicyStatusRead::NoPolicy) => {
                read_any = true;
                Some(false)
            }
            Ok(S3BucketPolicyStatusRead::BucketNotFound) => {
                read_any = true;
                unproven.push(format!(
                    "The {label} returned NoSuchBucket when reading bucket policy status."
                ));
                None
            }
            Err(error) => {
                gaps.push(Gap::call_for(S3_POLICY_STATUS_CALL, &label, error));
                None
            }
        };

        let acl_public = match by(deadline, source.s3_bucket_acl(&bucket.name, region_opt)).await {
            Ok(S3BucketAclRead::Grants(grants)) => {
                read_any = true;
                Some(public_acl_grants(&grants))
            }
            Ok(S3BucketAclRead::BucketNotFound) => {
                read_any = true;
                unproven.push(format!(
                    "The {label} returned NoSuchBucket when reading bucket ACL."
                ));
                None
            }
            Err(error) => {
                gaps.push(Gap::call_for(S3_ACL_CALL, &label, error));
                None
            }
        };

        let eff_restrict = effective_bpa(acct_restrict, bkt_restrict);
        let eff_ignore = effective_bpa(acct_ignore, bkt_ignore);

        let public_by_policy = policy_is_public == Some(true) && eff_restrict == Some(false);
        let public_acl_list = acl_public
            .as_deref()
            .filter(|grants| !grants.is_empty() && eff_ignore == Some(false));

        if public_by_policy || public_acl_list.is_some() {
            public.push(bucket.name.clone());
            let mut reasons = Vec::new();
            if public_by_policy {
                reasons.push("its bucket policy is public (IsPublic=true)".to_owned());
            }
            if let Some(grants) = public_acl_list {
                reasons.push(format!(
                    "its bucket ACL grants public access to {}",
                    grants.join(", ")
                ));
            }
            match bkt_bpa_state {
                Some(None) => reasons.push(
                    "bucket-level Block Public Access is not configured (and account-level Block Public Access does not override it)"
                        .to_owned(),
                ),
                Some(Some(bpa)) => {
                    let mut off = Vec::new();
                    if public_by_policy && !bpa.restrict_public_buckets {
                        off.push("RestrictPublicBuckets");
                    }
                    if public_acl_list.is_some() && !bpa.ignore_public_acls {
                        off.push("IgnorePublicAcls");
                    }
                    if public_by_policy && !bpa.block_public_policy {
                        off.push("BlockPublicPolicy");
                    }
                    if public_acl_list.is_some() && !bpa.block_public_acls {
                        off.push("BlockPublicAcls");
                    }
                    reasons.push(format!(
                        "bucket-level Block Public Access has {} off (and account-level Block Public Access does not override it)",
                        off.join(", ")
                    ));
                }
                None => {}
            }
            failures.push(Failure::of(
                format!("s3-bucket/{}", bucket.name),
                label.clone(),
                format!("The {label} is public: {}.", reasons.join("; ")),
            ));
        } else if (gaps.len(), unproven.len()) != before {
            uncertain.push(bucket.name.clone());
        }
    }

    if buckets.is_empty() && failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
        return Evaluation::account(
            crate::connector_contract::Outcome::NotApplicable,
            vec![super::fact(
                "s3-buckets-public-access",
                "S3 bucket public access",
                "No S3 bucket.",
                S3_PUBLIC_SOURCE,
            )],
        );
    }
    let passes = if buckets.is_empty() {
        "No S3 bucket.".to_owned()
    } else {
        format!(
            "{} read; none allows public read or write access.",
            counted(buckets.len(), "S3 bucket")
        )
    };
    let mut evaluation = account_findings(
        "s3-buckets-public-access",
        "S3 bucket public access",
        S3_PUBLIC_SOURCE,
        read_any,
        failures,
        unproven,
        gaps,
        passes,
    );
    evaluation.finding = Some(super::CheckFinding::new(
        super::FindingUnit::Bucket,
        buckets.len(),
        if public.is_empty() {
            &uncertain
        } else {
            &public
        },
    ));
    evaluation
}

/// `aws-autoscaling-launchconfig-no-public-ip`: `AssociatePublicIpAddress` of every EC2 Auto
/// Scaling launch configuration in every selected Region (Security Hub CSPM Autoscaling.5).
pub(crate) async fn autoscaling_launchconfig_no_public_ip<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_pages(|token| source.launch_configurations(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, LAUNCH_CONFIGS_CALL.to_owned()),
            Ok(configs) => {
                let mut failures = Vec::new();
                let mut unproven = Vec::new();
                for cfg in &configs {
                    let sgs = sg_suffix(&cfg.security_groups);
                    match cfg.associate_public_ip_address {
                        Some(false) => {}
                        Some(true) => failures.push(Failure::of(format!("autoscaling-launch-configuration/{region}/{}", cfg.name), format!("Launch configuration {} ({region})", cfg.name), format!(
                            "Launch configuration {} assigns public IP addresses (AssociatePublicIpAddress=true{sgs}).",
                            cfg.name
                        ))),
                        None => unproven.push(format!(
                            "Launch configuration {} omits AssociatePublicIpAddress, so the subnet default applies and public IP assignment cannot be ruled out{sgs}.",
                            cfg.name
                        )),
                    }
                }
                let passes = if configs.is_empty() {
                    "No launch configuration.".to_owned()
                } else {
                    format!(
                        "{} read; none assigns a public IP address.",
                        counted(configs.len(), "launch configuration")
                    )
                };
                empty_or(
                    findings_verdict(failures, unproven, Vec::new(), true, passes),
                    configs.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Auto Scaling launch configurations",
        "Amazon EC2 Auto Scaling DescribeLaunchConfigurations",
        verdicts,
    )
}

/// `aws-bedrockagentcore-runtime-vpc`: `networkConfiguration.networkMode` of every in-scope
/// Bedrock AgentCore runtime (capacity-provider runtimes are out of scope per BedrockAgentCore.1).
pub(crate) async fn bedrock_agentcore_runtime_vpc<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_regional_service_pages(|token| source.agent_runtimes(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, AGENT_RUNTIMES_CALL.to_owned()),
            Ok(RegionalService::NotAvailableInRegion) => {
                RegionVerdict::Empty(AGENTCORE_NOT_AVAILABLE_IN_REGION.to_owned())
            }
            Ok(RegionalService::Available(runtimes)) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                let mut in_scope = 0usize;
                let mut skipped_capacity_provider = 0usize;
                for summary in &runtimes {
                    let subject = format!("AgentCore runtime {} ({})", summary.name, summary.id);
                    match by(deadline, source.agent_runtime(region, &summary.id)).await {
                        Err(error) => gaps.push(Gap::call_for(AGENT_RUNTIME_CALL, &subject, error)),
                        Ok(details) => {
                            if details.has_capacity_provider {
                                skipped_capacity_provider += 1;
                                continue;
                            }
                            in_scope += 1;
                            let version_part = if details.version.is_empty() {
                                String::new()
                            } else {
                                format!(", version {}", details.version)
                            };
                            match details.network_mode.as_deref() {
                                Some("VPC") => {}
                                Some("PUBLIC") => failures.push(Failure::of(format!("agentcore-runtime/{region}/{}", details.id), format!("AgentCore runtime {} ({region})", details.name), format!(
                                    "AgentCore runtime {} ({}{version_part}) uses PUBLIC network mode instead of VPC.",
                                    details.name, details.id
                                ))),
                                Some(other) => gaps.push(Gap::unreadable_for(
                                    AGENT_RUNTIME_CALL,
                                    format!(
                                        "{AGENT_RUNTIME_CALL} reported undocumented networkMode '{other}' for AgentCore runtime {} ({}).",
                                        details.name, details.id
                                    ),
                                )),
                                None => gaps.push(Gap::unreadable_for(
                                    AGENT_RUNTIME_CALL,
                                    format!(
                                        "{AGENT_RUNTIME_CALL} omitted networkConfiguration.networkMode for AgentCore runtime {} ({}).",
                                        details.name, details.id
                                    ),
                                )),
                            }
                        }
                    }
                }
                let passes = match (in_scope, skipped_capacity_provider) {
                    (0, 0) => "No AgentCore runtime.".to_owned(),
                    (0, skipped) => format!(
                        "No in-scope AgentCore runtime ({} backed by a capacity provider skipped).",
                        counted(skipped, "runtime")
                    ),
                    (count, 0) => format!(
                        "{} read; each uses VPC network mode.",
                        counted(count, "AgentCore runtime")
                    ),
                    (count, skipped) => format!(
                        "{} read; each uses VPC network mode ({} backed by a capacity provider skipped).",
                        counted(count, "in-scope AgentCore runtime"),
                        counted(skipped, "runtime")
                    ),
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    in_scope == 0,
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Bedrock AgentCore runtimes",
        "Amazon Bedrock AgentCore ListAgentRuntimes and GetAgentRuntime",
        verdicts,
    )
}

/// `aws-bedrockagentcore-gateway-authorizer`: `authorizerType` of every Bedrock AgentCore gateway
/// (Security Hub CSPM BedrockAgentCore.2).
pub(crate) async fn bedrock_agentcore_gateway_authorizer<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_regional_service_pages(|token| source.agent_gateways(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, AGENT_GATEWAYS_CALL.to_owned()),
            Ok(RegionalService::NotAvailableInRegion) => {
                RegionVerdict::Empty(AGENTCORE_NOT_AVAILABLE_IN_REGION.to_owned())
            }
            Ok(RegionalService::Available(gateways)) => {
                let mut failures = Vec::new();
                let mut unproven = Vec::new();
                let mut gaps = Vec::new();
                for summary in &gateways {
                    let subject = format!("AgentCore gateway {} ({})", summary.name, summary.id);
                    match by(deadline, source.agent_gateway(region, &summary.id)).await {
                        Err(error) => gaps.push(Gap::call_for(AGENT_GATEWAY_CALL, &subject, error)),
                        Ok(gw) => {
                            let url_part = match gw.gateway_url.as_deref() {
                                Some(url) => format!(", URL {url}"),
                                None => String::new(),
                            };
                            match gw.authorizer_type.as_str() {
                                "CUSTOM_JWT" | "AWS_IAM" => {}
                                "NONE" => failures.push(Failure::of(format!("agentcore-gateway/{region}/{}", gw.id), format!("AgentCore gateway {} ({region})", gw.name), format!(
                                    "AgentCore gateway {} ({}, protocol {}{url_part}) has authorizerType NONE.",
                                    gw.name, gw.id, gw.protocol_type
                                ))),
                                "AUTHENTICATE_ONLY" => unproven.push(format!(
                                    "AgentCore gateway {} ({}, protocol {}{url_part}) uses authorizerType AUTHENTICATE_ONLY, which requires review because AWS does not document authorization enforcement for it.",
                                    gw.name, gw.id, gw.protocol_type
                                )),
                                other => gaps.push(Gap::unreadable_for(
                                    AGENT_GATEWAY_CALL,
                                    format!(
                                        "{AGENT_GATEWAY_CALL} reported undocumented authorizerType '{other}' for AgentCore gateway {} ({}).",
                                        gw.name, gw.id
                                    ),
                                )),
                            }
                        }
                    }
                }
                let passes = if gateways.is_empty() {
                    "No AgentCore gateway.".to_owned()
                } else {
                    format!(
                        "{} read; each enforces inbound authorization (CUSTOM_JWT or AWS_IAM).",
                        counted(gateways.len(), "AgentCore gateway")
                    )
                };
                empty_or(
                    findings_verdict(failures, unproven, gaps, true, passes),
                    gateways.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Bedrock AgentCore gateways",
        "Amazon Bedrock AgentCore ListGateways and GetGateway",
        verdicts,
    )
}

/// `aws-bedrockagentcore-browser-vpc`: `networkConfiguration.networkMode` of every custom Bedrock
/// AgentCore browser (`type=CUSTOM`, Security Hub CSPM BedrockAgentCore.5).
pub(crate) async fn bedrock_agentcore_browser_vpc<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_regional_service_pages(|token| source.agent_browsers(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, AGENT_BROWSERS_CALL.to_owned()),
            Ok(RegionalService::NotAvailableInRegion) => {
                RegionVerdict::Empty(AGENTCORE_NOT_AVAILABLE_IN_REGION.to_owned())
            }
            Ok(RegionalService::Available(browsers)) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for summary in &browsers {
                    let subject = match summary.name.as_deref() {
                        Some(name) => format!("AgentCore browser {name} ({})", summary.id),
                        None => format!("AgentCore browser {}", summary.id),
                    };
                    match by(deadline, source.agent_browser(region, &summary.id)).await {
                        Err(error) => gaps.push(Gap::call_for(AGENT_BROWSER_CALL, &subject, error)),
                        Ok(browser) => match browser.network_mode.as_deref() {
                            Some("VPC") => {}
                            Some("PUBLIC") => failures.push(Failure::of(format!("agentcore-browser/{region}/{}", browser.id), format!("AgentCore browser {} ({region})", browser.name), format!(
                                "AgentCore custom browser {} ({}) uses PUBLIC network mode instead of VPC.",
                                browser.name, browser.id
                            ))),
                            Some(other) => gaps.push(Gap::unreadable_for(
                                AGENT_BROWSER_CALL,
                                format!(
                                    "{AGENT_BROWSER_CALL} reported undocumented networkMode '{other}' for AgentCore custom browser {} ({}).",
                                    browser.name, browser.id
                                ),
                            )),
                            None => gaps.push(Gap::unreadable_for(
                                AGENT_BROWSER_CALL,
                                format!(
                                    "{AGENT_BROWSER_CALL} omitted networkConfiguration.networkMode for AgentCore custom browser {} ({}).",
                                    browser.name, browser.id
                                ),
                            )),
                        },
                    }
                }
                let passes = if browsers.is_empty() {
                    "No custom AgentCore browser.".to_owned()
                } else {
                    format!(
                        "{} read; each uses VPC network mode.",
                        counted(browsers.len(), "custom AgentCore browser")
                    )
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    browsers.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Bedrock AgentCore custom browsers",
        "Amazon Bedrock AgentCore ListBrowsers and GetBrowser",
        verdicts,
    )
}

/// `aws-bedrockagentcore-code-interpreter-private`: `networkConfiguration.networkMode` of every
/// custom Bedrock AgentCore code interpreter (`type=CUSTOM`, Security Hub CSPM
/// BedrockAgentCore.7). Both `PUBLIC` and `SANDBOX` fail.
pub(crate) async fn bedrock_agentcore_code_interpreter_private<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_regional_service_pages(|token| source.agent_code_interpreters(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, AGENT_CODE_INTERPRETERS_CALL.to_owned()),
            Ok(RegionalService::NotAvailableInRegion) => {
                RegionVerdict::Empty(AGENTCORE_NOT_AVAILABLE_IN_REGION.to_owned())
            }
            Ok(RegionalService::Available(interpreters)) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for summary in &interpreters {
                    let subject = match summary.name.as_deref() {
                        Some(name) => format!("AgentCore code interpreter {name} ({})", summary.id),
                        None => format!("AgentCore code interpreter {}", summary.id),
                    };
                    match by(deadline, source.agent_code_interpreter(region, &summary.id)).await {
                        Err(error) => {
                            gaps.push(Gap::call_for(AGENT_CODE_INTERPRETER_CALL, &subject, error))
                        }
                        Ok(ci) => match ci.network_mode.as_deref() {
                            Some("VPC") => {}
                            Some(mode @ ("PUBLIC" | "SANDBOX")) => failures.push(Failure::of(format!("agentcore-code-interpreter/{region}/{}", ci.id), format!("AgentCore code interpreter {} ({region})", ci.name), format!(
                                "AgentCore custom code interpreter {} ({}) uses {mode} network mode instead of VPC.",
                                ci.name, ci.id
                            ))),
                            Some(other) => gaps.push(Gap::unreadable_for(
                                AGENT_CODE_INTERPRETER_CALL,
                                format!(
                                    "{AGENT_CODE_INTERPRETER_CALL} reported undocumented networkMode '{other}' for AgentCore custom code interpreter {} ({}).",
                                    ci.name, ci.id
                                ),
                            )),
                            None => gaps.push(Gap::unreadable_for(
                                AGENT_CODE_INTERPRETER_CALL,
                                format!(
                                    "{AGENT_CODE_INTERPRETER_CALL} omitted networkConfiguration.networkMode for AgentCore custom code interpreter {} ({}).",
                                    ci.name, ci.id
                                ),
                            )),
                        },
                    }
                }
                let passes = if interpreters.is_empty() {
                    "No custom AgentCore code interpreter.".to_owned()
                } else {
                    format!(
                        "{} read; each uses VPC network mode.",
                        counted(interpreters.len(), "custom AgentCore code interpreter")
                    )
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    interpreters.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Bedrock AgentCore custom code interpreters",
        "Amazon Bedrock AgentCore ListCodeInterpreters and GetCodeInterpreter",
        verdicts,
    )
}

/// `aws-codebuild-no-plaintext-aws-credentials`: checks every CodeBuild project's environment
/// variables for `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` stored as `PLAINTEXT` (including
/// omitted type, which defaults to `PLAINTEXT`) (Security Hub CSPM CodeBuild.2). Never reads or
/// records variable values.
pub(crate) async fn codebuild_no_plaintext_aws_credentials<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_pages(|token| source.codebuild_project_names(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, CODEBUILD_LIST_CALL.to_owned()),
            Ok(names) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for chunk in names.chunks(CODEBUILD_BATCH_MAX) {
                    match by(deadline, source.codebuild_projects(region, chunk)).await {
                        Err(error) => gaps.push(Gap::call(CODEBUILD_BATCH_CALL, error)),
                        Ok(batch) => {
                            let mut accounted: BTreeSet<&str> = BTreeSet::new();
                            for missing in &batch.projects_not_found {
                                accounted.insert(missing.as_str());
                                gaps.push(Gap::unreadable_for(
                                    CODEBUILD_BATCH_CALL,
                                    format!(
                                        "{CODEBUILD_BATCH_CALL} reported project {missing} in projectsNotFound."
                                    ),
                                ));
                            }
                            for project in &batch.projects {
                                accounted.insert(project.name.as_str());
                                let Some(vars) = &project.environment_variables else {
                                    gaps.push(Gap::unreadable_for(
                                        CODEBUILD_BATCH_CALL,
                                        format!(
                                            "{CODEBUILD_BATCH_CALL} omitted environment for CodeBuild project {}.",
                                            project.name
                                        ),
                                    ));
                                    continue;
                                };
                                for var in vars {
                                    let trimmed = var.name.trim();
                                    if !trimmed.eq_ignore_ascii_case("AWS_ACCESS_KEY_ID")
                                        && !trimmed.eq_ignore_ascii_case("AWS_SECRET_ACCESS_KEY")
                                    {
                                        continue;
                                    }
                                    match var.var_type.as_deref().map(str::trim) {
                                        None => failures.push(Failure::of(format!("codebuild-project/{region}/{}", project.name), format!("CodeBuild project {} ({region})", project.name), format!(
                                            "CodeBuild project {} defines {trimmed} with omitted environment variable type (defaults to PLAINTEXT).",
                                            project.name
                                        ))),
                                        Some(kind) if kind.eq_ignore_ascii_case("PLAINTEXT") => {
                                            failures.push(Failure::of(format!("codebuild-project/{region}/{}", project.name), format!("CodeBuild project {} ({region})", project.name), format!(
                                                "CodeBuild project {} defines {trimmed} as a PLAINTEXT environment variable.",
                                                project.name
                                            )));
                                        }
                                        Some(kind)
                                            if kind.eq_ignore_ascii_case("PARAMETER_STORE")
                                                || kind.eq_ignore_ascii_case("SECRETS_MANAGER") => {}
                                        Some(other) => gaps.push(Gap::unreadable_for(
                                            CODEBUILD_BATCH_CALL,
                                            format!(
                                                "{CODEBUILD_BATCH_CALL} reported undocumented environment variable type '{other}' for {trimmed} in CodeBuild project {}.",
                                                project.name
                                            ),
                                        )),
                                    }
                                }
                            }
                            for requested in chunk {
                                if !accounted.contains(requested.as_str()) {
                                    gaps.push(Gap::unreadable_for(
                                        CODEBUILD_BATCH_CALL,
                                        format!(
                                            "{CODEBUILD_BATCH_CALL} omitted CodeBuild project {requested}."
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                let passes = if names.is_empty() {
                    "No CodeBuild project.".to_owned()
                } else {
                    format!(
                        "{} read; none stores AWS access keys as PLAINTEXT environment variables.",
                        counted(names.len(), "CodeBuild project")
                    )
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    names.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "CodeBuild project credentials",
        "AWS CodeBuild ListProjects and BatchGetProjects",
        verdicts,
    )
}

/// `aws-dms-replication-instance-not-public`: `PubliclyAccessible` of every DMS replication
/// instance in every selected Region (Security Hub CSPM DMS.1).
pub(crate) async fn dms_replication_instance_not_public<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_pages(|token| source.dms_replication_instances(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, DMS_INSTANCES_CALL.to_owned()),
            Ok(instances) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for inst in &instances {
                    match inst.publicly_accessible {
                        Some(false) => {}
                        Some(true) => {
                            let mut details = Vec::new();
                            if let Some(class) = inst.class.as_deref() {
                                details.push(format!("class {class}"));
                            }
                            if let Some(status) = inst.status.as_deref() {
                                details.push(format!("status {status}"));
                            }
                            if let Some(vpc) = inst.vpc_id.as_deref() {
                                details.push(format!("VPC {vpc}"));
                            }
                            if !inst.security_groups.is_empty() {
                                details.push(format!(
                                    "security groups {}",
                                    inst.security_groups.join(", ")
                                ));
                            }
                            let suffix = if details.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", details.join(", "))
                            };
                            failures.push(Failure::of(format!("dms-replication-instance/{region}/{}", inst.id), format!("DMS replication instance {} ({region})", inst.id), format!(
                                "DMS replication instance {}{suffix} is publicly accessible.",
                                inst.id
                            )));
                        }
                        None => gaps.push(Gap::unreadable_for(
                            DMS_INSTANCES_CALL,
                            format!(
                                "{DMS_INSTANCES_CALL} omitted PubliclyAccessible for DMS replication instance {}.",
                                inst.id
                            ),
                        )),
                    }
                }
                let passes = if instances.is_empty() {
                    "No DMS replication instance.".to_owned()
                } else {
                    format!(
                        "{} read; none is publicly accessible.",
                        counted(instances.len(), "DMS replication instance")
                    )
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    instances.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "DMS replication instances",
        "AWS DMS DescribeReplicationInstances",
        verdicts,
    )
}

/// `aws-emr-primary-node-no-public-ip`: `PublicIpAddress` of every non-terminated primary
/// (master) node of every RUNNING or WAITING EMR cluster in every selected Region (Security Hub
/// CSPM EMR.1).
pub(crate) async fn emr_primary_node_no_public_ip<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_pages(|token| source.emr_clusters(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, EMR_CLUSTERS_CALL.to_owned()),
            Ok(clusters) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for cluster in &clusters {
                    let cluster_label = match cluster.name.as_deref() {
                        Some(name) => format!("cluster {} ({name})", cluster.id),
                        None => format!("cluster {}", cluster.id),
                    };
                    let details = match by(deadline, source.emr_cluster(region, &cluster.id)).await
                    {
                        Ok(details) => details,
                        Err(error) => {
                            gaps.push(Gap::call_for(
                                EMR_DESCRIBE_CLUSTER_CALL,
                                &cluster_label,
                                error,
                            ));
                            continue;
                        }
                    };
                    let collection = match details.instance_collection_type.as_deref() {
                        Some("INSTANCE_GROUP") => EmrInstanceCollection::InstanceGroup,
                        Some("INSTANCE_FLEET") => EmrInstanceCollection::InstanceFleet,
                        Some(other) => {
                            gaps.push(Gap::unreadable_for(
                                EMR_DESCRIBE_CLUSTER_CALL,
                                format!(
                                    "{EMR_DESCRIBE_CLUSTER_CALL} reported undocumented InstanceCollectionType '{other}' for EMR {cluster_label}."
                                ),
                            ));
                            continue;
                        }
                        None => {
                            gaps.push(Gap::unreadable_for(
                                EMR_DESCRIBE_CLUSTER_CALL,
                                format!(
                                    "{EMR_DESCRIBE_CLUSTER_CALL} omitted InstanceCollectionType for EMR {cluster_label}."
                                ),
                            ));
                            continue;
                        }
                    };
                    let instances = match by(
                        deadline,
                        all_pages(|token| {
                            source.emr_primary_instances(region, &cluster.id, collection, token)
                        }),
                    )
                    .await
                    {
                        Ok(instances) => instances,
                        Err(error) => {
                            gaps.push(Gap::call_for(
                                EMR_LIST_INSTANCES_CALL,
                                &cluster_label,
                                error,
                            ));
                            continue;
                        }
                    };
                    // A running or waiting cluster has a primary node, so an empty listing is
                    // no evidence about its address.
                    if instances.is_empty() {
                        gaps.push(Gap::unreadable_for(
                            EMR_LIST_INSTANCES_CALL,
                            format!(
                                "{EMR_LIST_INSTANCES_CALL} named no primary node of EMR {cluster_label}."
                            ),
                        ));
                    }
                    for inst in instances {
                        if inst
                            .state
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case("TERMINATED"))
                        {
                            continue;
                        }
                        if let Some(ip) = inst
                            .public_ip_address
                            .as_deref()
                            .map(str::trim)
                            .filter(|ip| !ip.is_empty())
                        {
                            failures.push(Failure::of(format!("emr-cluster/{region}/{}", cluster.id), format!("EMR {cluster_label} ({region})"), format!(
                                "Primary node {} of EMR {cluster_label} has public IP address {ip}.",
                                inst.id
                            )));
                        }
                    }
                }
                let passes = if clusters.is_empty() {
                    "No running or waiting EMR cluster.".to_owned()
                } else {
                    format!(
                        "{} read; no non-terminated primary node has a public IP address.",
                        counted(clusters.len(), "EMR cluster")
                    )
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    clusters.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "EMR primary nodes",
        "Amazon EMR ListClusters, DescribeCluster and ListInstances",
        verdicts,
    )
}

/// `aws-emr-block-public-access`: `BlockPublicSecurityGroupRules` and
/// `PermittedPublicSecurityGroupRuleRanges` in every selected Region (Security Hub CSPM EMR.2).
pub(crate) async fn emr_block_public_access<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(deadline, source.emr_block_public_access(region)).await {
            Err(error) => RegionVerdict::Unread(error, EMR_BPA_CALL.to_owned()),
            Ok(cfg) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                if !cfg.has_configuration {
                    gaps.push(Gap::unreadable_for(
                        EMR_BPA_CALL,
                        format!("{EMR_BPA_CALL} omitted BlockPublicAccessConfiguration."),
                    ));
                } else {
                    match cfg.block_public_security_group_rules {
                        Some(true) => {}
                        Some(false) => failures.push(Failure::from(
                            "EMR block public access is off (BlockPublicSecurityGroupRules=false)."
                                .to_owned(),
                        )),
                        None => gaps.push(Gap::unreadable_for(
                            EMR_BPA_CALL,
                            format!("{EMR_BPA_CALL} omitted BlockPublicSecurityGroupRules."),
                        )),
                    }
                    for range in &cfg.permitted_ranges {
                        match (range.min_range, range.max_range) {
                            (Some(22), None | Some(22)) => {}
                            (Some(min), Some(max)) if min == max => failures.push(Failure::from(format!(
                                "EMR block public access permits public security group rule port {min} (only port 22 is allowed)."
                            ))),
                            (Some(min), Some(max)) => failures.push(Failure::from(format!(
                                "EMR block public access permits public security group rule ports {min}-{max} (only port 22 is allowed)."
                            ))),
                            (Some(min), None) => failures.push(Failure::from(format!(
                                "EMR block public access permits public security group rule port {min} (only port 22 is allowed)."
                            ))),
                            (None, _) => gaps.push(Gap::unreadable_for(
                                EMR_BPA_CALL,
                                format!(
                                    "{EMR_BPA_CALL} returned a permitted public security group rule range without MinRange."
                                ),
                            )),
                        }
                    }
                }
                let passes = "EMR block public access is on and permits no public security group rule ports other than port 22.".to_owned();
                findings_verdict(failures, Vec::new(), gaps, true, passes)
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "EMR block public access",
        "Amazon EMR GetBlockPublicAccessConfiguration",
        verdicts,
    )
}

/// `aws-opensearch-in-vpc`: `VPCOptions` of every OpenSearch and Elasticsearch domain in every
/// selected Region (Security Hub CSPM Opensearch.2 and ES.2). Reuses the hoisted OpenSearch
/// listing and `DescribeDomain` reads shared with `aws-opensearch-encrypted-at-rest`.
pub(crate) fn opensearch_in_vpc(domains: &storage::RegionalDomains) -> Evaluation {
    let mut verdicts = Vec::with_capacity(domains.len());
    for (region, region_read) in domains {
        let verdict = match region_read {
            Err(error) => RegionVerdict::Unread(*error, storage::DOMAINS_CALL.to_owned()),
            Ok(entries) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for (listed, details_res) in entries {
                    let name = storage::domain_label(listed);
                    match details_res {
                        Err(error) => gaps.push(Gap::call_for(storage::DOMAIN_CALL, &name, *error)),
                        Ok(details) => {
                            if !details.has_status {
                                gaps.push(Gap::unreadable_for(
                                    storage::DOMAIN_CALL,
                                    format!(
                                        "{} omitted DomainStatus for the {name}.",
                                        storage::DOMAIN_CALL
                                    ),
                                ));
                            } else if !details.has_vpc_options {
                                failures.push(Failure::of(format!("opensearch-domain/{region}/{}", listed.name), format!("OpenSearch {name} ({region})"), format!(
                                    "The {name} is not inside a VPC (no VPCOptions; public endpoint)."
                                )));
                            } else if details.vpc_id.is_none() {
                                gaps.push(Gap::unreadable_for(
                                    storage::DOMAIN_CALL,
                                    format!(
                                        "{} reported VPCOptions without a VPCId for the {name}.",
                                        storage::DOMAIN_CALL
                                    ),
                                ));
                            }
                        }
                    }
                }
                let passes = if entries.is_empty() {
                    "No domain.".to_owned()
                } else {
                    format!(
                        "{} read; each is inside a VPC.",
                        counted(entries.len(), "domain")
                    )
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    entries.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "OpenSearch VPC placement",
        "Amazon OpenSearch Service ListDomainNames and DescribeDomain",
        verdicts,
    )
}

/// `aws-msk-not-public`: `Provisioned.BrokerNodeGroupInfo.ConnectivityInfo.PublicAccess.Type` of
/// every provisioned Amazon MSK cluster in every selected Region; serverless clusters are out of
/// scope (Security Hub CSPM MSK.4).
pub(crate) async fn msk_not_public<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_pages(|token| source.msk_clusters(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, MSK_CLUSTERS_CALL.to_owned()),
            Ok(clusters) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                let mut provisioned = 0usize;
                let mut serverless = 0usize;
                for cluster in &clusters {
                    match cluster.cluster_type.as_deref() {
                        Some("SERVERLESS") => serverless += 1,
                        Some("PROVISIONED") => {
                            provisioned += 1;
                            let sgs = sg_suffix(&cluster.security_groups);
                            match cluster.public_access_type.as_deref() {
                                Some("DISABLED") => {}
                                Some("SERVICE_PROVIDED_EIPS") => failures.push(Failure::of(format!("msk-cluster/{region}/{}", cluster.name), format!("MSK cluster {} ({region})", cluster.name), format!(
                                    "MSK provisioned cluster {} has public access enabled (PublicAccess.Type=SERVICE_PROVIDED_EIPS{sgs}).",
                                    cluster.name
                                ))),
                                Some(other) => gaps.push(Gap::unreadable_for(
                                    MSK_CLUSTERS_CALL,
                                    format!(
                                        "{MSK_CLUSTERS_CALL} reported undocumented PublicAccess.Type '{other}' for MSK provisioned cluster {}.",
                                        cluster.name
                                    ),
                                )),
                                None => gaps.push(Gap::unreadable_for(
                                    MSK_CLUSTERS_CALL,
                                    format!(
                                        "{MSK_CLUSTERS_CALL} omitted PublicAccess.Type for MSK provisioned cluster {}.",
                                        cluster.name
                                    ),
                                )),
                            }
                        }
                        Some(other) => gaps.push(Gap::unreadable_for(
                            MSK_CLUSTERS_CALL,
                            format!(
                                "{MSK_CLUSTERS_CALL} reported undocumented ClusterType '{other}' for MSK cluster {}.",
                                cluster.name
                            ),
                        )),
                        None => gaps.push(Gap::unreadable_for(
                            MSK_CLUSTERS_CALL,
                            format!(
                                "{MSK_CLUSTERS_CALL} omitted ClusterType for MSK cluster {}.",
                                cluster.name
                            ),
                        )),
                    }
                }
                let passes = match (provisioned, serverless) {
                    (0, 0) => "No MSK cluster.".to_owned(),
                    (0, s) => format!(
                        "No provisioned MSK cluster ({} skipped as not applicable).",
                        counted(s, "serverless cluster")
                    ),
                    (p, 0) => format!(
                        "{} read; each has public access disabled.",
                        counted(p, "provisioned MSK cluster")
                    ),
                    (p, s) => format!(
                        "{} read; each has public access disabled ({} skipped as not applicable).",
                        counted(p, "provisioned MSK cluster"),
                        counted(s, "serverless cluster")
                    ),
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    provisioned == 0,
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "MSK cluster public access",
        "Amazon MSK ListClustersV2",
        verdicts,
    )
}

/// `aws-sagemaker-notebook-no-direct-internet`: `DirectInternetAccess` of every Amazon SageMaker
/// notebook instance in every selected Region (Security Hub CSPM SageMaker.1).
pub(crate) async fn sagemaker_notebook_no_direct_internet<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let verdict = match by(
            deadline,
            all_pages(|token| source.sagemaker_notebook_names(region, token)),
        )
        .await
        {
            Err(error) => RegionVerdict::Unread(error, SAGEMAKER_LIST_CALL.to_owned()),
            Ok(names) => {
                let mut failures = Vec::new();
                let mut gaps = Vec::new();
                for name in &names {
                    let subject = format!("notebook instance {name}");
                    match by(deadline, source.sagemaker_notebook(region, name)).await {
                        Err(error) => {
                            gaps.push(Gap::call_for(SAGEMAKER_DESCRIBE_CALL, &subject, error))
                        }
                        Ok(details) => match details.direct_internet_access.as_deref() {
                            Some("Disabled") => {}
                            Some("Enabled") => failures.push(Failure::of(format!("sagemaker-notebook/{region}/{}", details.name), format!("SageMaker notebook instance {} ({region})", details.name), format!(
                                "SageMaker notebook instance {} has DirectInternetAccess Enabled.",
                                details.name
                            ))),
                            Some(other) => gaps.push(Gap::unreadable_for(
                                SAGEMAKER_DESCRIBE_CALL,
                                format!(
                                    "{SAGEMAKER_DESCRIBE_CALL} reported undocumented DirectInternetAccess '{other}' for notebook instance {}.",
                                    details.name
                                ),
                            )),
                            None => gaps.push(Gap::unreadable_for(
                                SAGEMAKER_DESCRIBE_CALL,
                                format!(
                                    "{SAGEMAKER_DESCRIBE_CALL} omitted DirectInternetAccess for notebook instance {}.",
                                    details.name
                                ),
                            )),
                        },
                    }
                }
                let passes = if names.is_empty() {
                    "No SageMaker notebook instance.".to_owned()
                } else {
                    format!(
                        "{} read; each has DirectInternetAccess Disabled.",
                        counted(names.len(), "SageMaker notebook instance")
                    )
                };
                empty_or(
                    findings_verdict(failures, Vec::new(), gaps, true, passes),
                    names.is_empty(),
                )
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "SageMaker notebook instances",
        "Amazon SageMaker ListNotebookInstances and DescribeNotebookInstance",
        verdicts,
    )
}
