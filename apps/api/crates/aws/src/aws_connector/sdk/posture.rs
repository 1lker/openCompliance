//! The live reads and permission probes of four tests that judge what an account runs:
//! - KMS key rotation (`kms:DescribeKey`, `kms:GetKeyRotationStatus`)
//! - VPC flow logs (`ec2:DescribeVpcs`, `ec2:DescribeFlowLogs`, `ec2:DescribeNetworkInterfaces`)
//! - ACM certificates (`acm:ListCertificates`, AWS JSON 1.1, no `aws-sdk-*` crate)
//! - CloudFront distributions (`cloudfront:ListDistributions`, REST-XML, no `aws-sdk-*` crate)

use aws_sdk_ec2::types::Filter;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    NETWORK_INTERFACES_PAGE, Session, classify, granted_by_dry_run, named, next_page,
    resources::{PROBE_KEY, PROBE_PAGE, granted_or_not_found, missing},
    sigv4::{self, AwsHttpError, JsonPost},
    xml,
};
use crate::aws_connector::{
    collect::policy_match::{COMMERCIAL_PARTITION, aws_partition},
    source::{
        CallError, Certificate, CertificateRoots, Distribution, FlowLog, KmsKey, Page,
        RegionalService, Vpc,
    },
};

/// The largest page DescribeVpcs documents for MaxResults ("Minimum value of 5. Maximum value of
/// 1000").
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVpcs.html
const VPCS_PAGE: i32 = 1000;
/// The page size DescribeFlowLogs is asked for. Its API Reference page gives no range; EC2 allows
/// up to 1000 for the listings that state one.
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeFlowLogs.html
const FLOW_LOGS_PAGE: i32 = 1000;

/// The largest page ListCertificates documents for MaxItems ("Minimum value of 1. Maximum value
/// of 1000").
/// https://docs.aws.amazon.com/acm/latest/APIReference/API_ListCertificates.html
const CERTIFICATES_PAGE: i32 = 1000;
/// The signing name and the host prefix of ACM.
const ACM_SERVICE: &str = "acm";
const LIST_CERTIFICATES: &str = "CertificateManager.ListCertificates";
const AMZ_JSON_1_1: &str = "application/x-amz-json-1.1";
/// Every key type ACM documents. Without them ListCertificates leaves most types out.
/// https://docs.aws.amazon.com/acm/latest/APIReference/API_Filters.html
const KEY_TYPES: [&str; 7] = [
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
];
/// The root hierarchies ListCertificates leaves out unless they are asked for.
const AMAZON_N2_ROOTS: [&str; 2] = ["N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"];
/// What ACM answers to a filter value it does not know.
const INVALID_REQUEST: &str = "ValidationException";
const EXPORT_ENABLED: &str = "ENABLED";

/// The CloudFront API version.
/// https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ListDistributions.html
const DISTRIBUTIONS_PATH: &str = "/2020-05-31/distribution";
/// The largest page ListDistributions returns.
const DISTRIBUTIONS_PAGE: i32 = 100;
const CLOUDFRONT_SERVICE: &str = "cloudfront";
/// The path pattern of the default cache behavior.
const DEFAULT_BEHAVIOR: &str = "*";
/// The connection mode of a distribution that serves tenants.
const TENANT_ONLY: &str = "tenant-only";

/// The harmless read that probes one action of these tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PostureProbe {
    KeyRotation,
    Vpcs,
    FlowLogs,
    Certificates,
    Distributions,
}

impl PostureProbe {
    pub(super) fn of(action: &str) -> Option<Self> {
        Some(match action {
            "kms:GetKeyRotationStatus" => Self::KeyRotation,
            "ec2:DescribeVpcs" => Self::Vpcs,
            "ec2:DescribeFlowLogs" => Self::FlowLogs,
            "acm:ListCertificates" => Self::Certificates,
            "cloudfront:ListDistributions" => Self::Distributions,
            _ => return None,
        })
    }
}

pub(super) async fn probe(
    session: &Session,
    probe: PostureProbe,
    region: &str,
) -> Result<(), CallError> {
    let config = session.regional(region);
    match probe {
        PostureProbe::KeyRotation => aws_sdk_kms::Client::new(&config)
            .get_key_rotation_status()
            .key_id(PROBE_KEY)
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::KEY)),
        PostureProbe::Vpcs => granted_by_dry_run(
            aws_sdk_ec2::Client::new(&config)
                .describe_vpcs()
                .dry_run(true)
                .send()
                .await,
        ),
        PostureProbe::FlowLogs => granted_by_dry_run(
            aws_sdk_ec2::Client::new(&config)
                .describe_flow_logs()
                .dry_run(true)
                .send()
                .await,
        ),
        PostureProbe::Certificates => list_certificates(
            session,
            region,
            &certificates_request(CertificateRoots::Default, PROBE_PAGE, None),
        )
        .await
        .map(drop)
        .map_err(|error| error.classify()),
        PostureProbe::Distributions => list_distributions(session, PROBE_PAGE, None)
            .await
            .map(drop),
    }
}

/// What the tests need of the metadata DescribeKey returns.
pub(super) fn described_key(metadata: &aws_sdk_kms::types::KeyMetadata) -> KmsKey {
    KmsKey {
        manager: metadata
            .key_manager()
            .map(|value| value.as_str().to_owned()),
        spec: metadata.key_spec().map(|value| value.as_str().to_owned()),
        origin: metadata.origin().map(|value| value.as_str().to_owned()),
        state: metadata.key_state().map(|value| value.as_str().to_owned()),
    }
}

/// Asks KMS only for a key this run has not described yet.
pub(super) async fn kms_key(
    session: &Session,
    region: &str,
    key: &str,
) -> Result<KmsKey, CallError> {
    if let Some(described) = session.described_keys.get(region, key) {
        return Ok(described);
    }
    let output = aws_sdk_kms::Client::new(&session.regional(region))
        .describe_key()
        .key_id(key)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    output
        .key_metadata()
        .map(described_key)
        .ok_or(CallError::Unavailable)
}

pub(super) async fn kms_key_rotation(
    session: &Session,
    region: &str,
    key: &str,
) -> Result<bool, CallError> {
    aws_sdk_kms::Client::new(&session.regional(region))
        .get_key_rotation_status()
        .key_id(key)
        .send()
        .await
        .map(|output| output.key_rotation_enabled())
        .map_err(|error| classify(&error))
}

pub(super) async fn vpcs(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<Vpc>, CallError> {
    let output = aws_sdk_ec2::Client::new(&session.regional(region))
        .describe_vpcs()
        .max_results(VPCS_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(Page {
        items: output
            .vpcs()
            .iter()
            .map(|vpc| {
                Ok(Vpc {
                    id: named(vpc.vpc_id())?,
                    owner: vpc.owner_id().map(str::to_owned),
                })
            })
            .collect::<Result<_, CallError>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn flow_logs(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<FlowLog>, CallError> {
    let output = aws_sdk_ec2::Client::new(&session.regional(region))
        .describe_flow_logs()
        .max_results(FLOW_LOGS_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(Page {
        items: output
            .flow_logs()
            .iter()
            .map(|log| {
                Ok(FlowLog {
                    id: named(log.flow_log_id())?,
                    resource: log.resource_id().map(str::to_owned),
                    status: log.flow_log_status().map(str::to_owned),
                    traffic: log.traffic_type().map(|value| value.as_str().to_owned()),
                    delivery: log.deliver_logs_status().map(str::to_owned),
                    delivery_error: log.deliver_logs_error_message().map(str::to_owned),
                })
            })
            .collect::<Result<_, CallError>>()?,
        next: next_page(output.next_token()),
    })
}

/// Interfaces AWS services manage are asked for too: EC2 may hide them otherwise.
pub(super) async fn vpc_interfaces(
    session: &Session,
    region: &str,
    vpc: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = aws_sdk_ec2::Client::new(&session.regional(region))
        .describe_network_interfaces()
        .filters(Filter::builder().name("vpc-id").values(vpc).build())
        .include_managed_resources(true)
        .max_results(NETWORK_INTERFACES_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(Page {
        items: output
            .network_interfaces()
            .iter()
            .map(|interface| named(interface.network_interface_id()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

fn certificates_request(roots: CertificateRoots, page: i32, token: Option<&str>) -> Value {
    let mut request = json!({ "MaxItems": page, "Includes": { "keyTypes": KEY_TYPES } });
    if roots == CertificateRoots::AmazonN2 {
        request["RootHierarchyTypes"] = json!(AMAZON_N2_ROOTS);
    }
    if let Some(token) = token {
        request["NextToken"] = token.into();
    }
    request
}

async fn list_certificates(
    session: &Session,
    region: &str,
    request: &Value,
) -> Result<Value, AwsHttpError> {
    let unsent = || AwsHttpError {
        status: 0,
        code: None,
    };
    if !sigv4::is_valid_aws_region(region) {
        return Err(unsent());
    }
    let url = Url::parse(&format!(
        "https://{ACM_SERVICE}.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| unsent())?;
    let post = JsonPost {
        url: &url,
        region,
        service: ACM_SERVICE,
        content_type: AMZ_JSON_1_1,
        amz_target: Some(LIST_CERTIFICATES),
    };
    sigv4::post_json_with_retry(session, &post, request).await
}

/// A partition without Amazon N2 roots refuses the filter that asks for them, and holds none. The
/// commercial partition has them, so there a refusal is a gap.
pub(super) async fn certificates(
    session: &Session,
    region: &str,
    roots: CertificateRoots,
    token: Option<String>,
) -> Result<Page<Certificate>, CallError> {
    let request = certificates_request(roots, CERTIFICATES_PAGE, token.as_deref());
    match list_certificates(session, region, &request).await {
        Ok(body) => certificates_page(&body),
        Err(error)
            if roots == CertificateRoots::AmazonN2
                && token.is_none()
                && aws_partition(region) != COMMERCIAL_PARTITION
                && error.code.as_deref() == Some(INVALID_REQUEST) =>
        {
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        }
        Err(error) => Err(error.classify()),
    }
}

/// A field that is absent is None; one of another type makes the page unreadable.
fn field<'a, T>(
    record: &'a Map<String, Value>,
    key: &str,
    read: impl Fn(&'a Value) -> Option<T>,
) -> Result<Option<T>, CallError> {
    match record.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => read(value).map(Some).ok_or(CallError::Unavailable),
    }
}

/// AWS JSON 1.1 writes a time as seconds since 1970, with a fraction or without.
fn epoch_seconds(value: &Value) -> Option<DateTime<Utc>> {
    let seconds = value.as_i64().or_else(|| {
        value
            .as_f64()
            .filter(|seconds| seconds.is_finite())
            .map(|seconds| seconds.floor() as i64)
    })?;
    DateTime::from_timestamp(seconds, 0)
}

pub(crate) fn certificates_page(body: &Value) -> Result<Page<Certificate>, CallError> {
    let body = body.as_object().ok_or(CallError::Unavailable)?;
    let listed = body
        .get("CertificateSummaryList")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    Ok(Page {
        items: listed
            .iter()
            .map(|entry| {
                let entry = entry.as_object().ok_or(CallError::Unavailable)?;
                let text =
                    |key| field(entry, key, Value::as_str).map(|value| value.map(str::to_owned));
                Ok(Certificate {
                    arn: named(field(entry, "CertificateArn", Value::as_str)?)?,
                    domain: text("DomainName")?,
                    status: text("Status")?,
                    in_use: field(entry, "InUse", Value::as_bool)?,
                    exportable: field(entry, "Exported", Value::as_bool)? == Some(true)
                        || field(entry, "ExportOption", Value::as_str)? == Some(EXPORT_ENABLED),
                    not_after: field(entry, "NotAfter", epoch_seconds)?,
                })
            })
            .collect::<Result<_, CallError>>()?,
        next: next_page(field(body, "NextToken", Value::as_str)?),
    })
}

/// The host of CloudFront and the Region its requests are signed for; None in a partition that
/// does not offer it.
/// https://docs.aws.amazon.com/general/latest/gr/cf_region.html
fn cloudfront_endpoint(home_region: &str) -> Option<(&'static str, &'static str)> {
    match aws_partition(home_region) {
        "aws" => Some(("cloudfront.amazonaws.com", "us-east-1")),
        "aws-cn" => Some((
            "cloudfront.cn-northwest-1.amazonaws.com.cn",
            "cn-northwest-1",
        )),
        "aws-eusc" => Some(("cloudfront.amazonaws.eu", "eusc-de-east-1")),
        _ => None,
    }
}

async fn list_distributions(
    session: &Session,
    page: i32,
    token: Option<&str>,
) -> Result<RegionalService<Page<Distribution>>, CallError> {
    let Some((host, region)) = cloudfront_endpoint(session.home_region()) else {
        return Ok(RegionalService::NotAvailableInRegion);
    };
    let mut url = Url::parse(&format!("https://{host}{DISTRIBUTIONS_PATH}"))
        .map_err(|_| CallError::Unavailable)?;
    url.query_pairs_mut()
        .append_pair("MaxItems", &page.to_string());
    if let Some(token) = token {
        url.query_pairs_mut().append_pair("Marker", token);
    }
    let credentials = session.signing_credentials().await?;
    let body = sigv4::execute_with_retry(
        || {
            sigv4::get_text(
                session.http(),
                &url,
                region,
                CLOUDFRONT_SERVICE,
                &credentials,
            )
        },
        tokio::time::sleep,
    )
    .await
    .map_err(|error| error.classify())?;
    distributions_page(&body)
        .map(RegionalService::Available)
        .map_err(|()| CallError::Unavailable)
}

pub(super) async fn distributions(
    session: &Session,
    token: Option<String>,
) -> Result<RegionalService<Page<Distribution>>, CallError> {
    list_distributions(session, DISTRIBUTIONS_PAGE, token.as_deref()).await
}

/// The members of a CloudFront list, whose `Quantity` must match what it holds.
fn members<'a>(list: &'a str, tag: &str) -> Result<Vec<&'a str>, ()> {
    let quantity: usize = xml::unique_direct_text(list, "Quantity")?
        .ok_or(())?
        .parse()
        .map_err(|_| ())?;
    let mut found = Vec::new();
    for items in xml::direct_children(list, "Items")?.into_iter().flatten() {
        for member in xml::direct_children(items, tag)? {
            found.push(member.ok_or(())?);
        }
    }
    if found.len() == quantity {
        Ok(found)
    } else {
        Err(())
    }
}

/// One page of ListDistributions. A truncated page without a marker is a listing that stops
/// early, never the last page.
pub(crate) fn distributions_page(body: &str) -> Result<Page<Distribution>, ()> {
    let list = xml::single_direct_child(body, "DistributionList")?.ok_or(())?;
    let truncated = xml::unique_direct_text(list, "IsTruncated")?.ok_or(())?;
    let next = if xml::parse_bool_strict(&truncated)? {
        Some(xml::direct_raw_token(list, "NextMarker")?.ok_or(())?)
    } else {
        None
    };
    Ok(Page {
        items: members(list, "DistributionSummary")?
            .into_iter()
            .map(distribution)
            .collect::<Result<_, _>>()?,
        next,
    })
}

fn distribution(summary: &str) -> Result<Distribution, ()> {
    let default = xml::single_direct_child(summary, "DefaultCacheBehavior")?.ok_or(())?;
    let mut viewer_policies = vec![(
        DEFAULT_BEHAVIOR.to_owned(),
        xml::unique_direct_text(default, "ViewerProtocolPolicy")?,
    )];
    let behaviors = xml::single_direct_child(summary, "CacheBehaviors")?.ok_or(())?;
    for behavior in members(behaviors, "CacheBehavior")? {
        viewer_policies.push((
            xml::unique_direct_text(behavior, "PathPattern")?.ok_or(())?,
            xml::unique_direct_text(behavior, "ViewerProtocolPolicy")?,
        ));
    }
    let aliases = xml::single_direct_child(summary, "Aliases")?.ok_or(())?;
    let alias = members(aliases, "CNAME")?
        .first()
        .map(|name| xml::leaf_text(name))
        .transpose()?;
    let web_acl = if xml::direct_children(summary, "WebACLId")?.is_empty() {
        None
    } else {
        Some(xml::unique_direct_text(summary, "WebACLId")?.unwrap_or_default())
    };
    Ok(Distribution {
        id: xml::unique_direct_text(summary, "Id")?.ok_or(())?,
        domain: xml::unique_direct_text(summary, "DomainName")?.ok_or(())?,
        alias,
        enabled: xml::unique_direct_text(summary, "Enabled")?
            .map(|value| xml::parse_bool_strict(&value))
            .transpose()?,
        multi_tenant: xml::unique_direct_text(summary, "ConnectionMode")?.as_deref()
            == Some(TENANT_ONLY),
        web_acl,
        viewer_policies,
    })
}
