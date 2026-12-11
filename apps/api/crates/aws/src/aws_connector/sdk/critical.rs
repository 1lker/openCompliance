//! Live AWS SigV4 reads and harmless permission probes for the remaining critical AWS checks
//! (no dedicated `aws-sdk-*` crates):
//! - EC2 Auto Scaling launch configurations (`autoscaling:DescribeLaunchConfigurations`, Query XML)
//! - Amazon Bedrock AgentCore runtimes, gateways, custom browsers, and custom code interpreters
//!   (`bedrock-agentcore:*`, REST-JSON)
//! - AWS CodeBuild projects (`codebuild:ListProjects`, `codebuild:BatchGetProjects`, AWS JSON 1.1)
//! - AWS DMS replication instances (`dms:DescribeReplicationInstances`, AWS JSON 1.1)
//! - Amazon EMR clusters, primary nodes, and block public access (`elasticmapreduce:*`, AWS JSON 1.1)
//! - Amazon MSK clusters (`kafka:ListClustersV2`, REST-JSON)
//! - Amazon SageMaker notebook instances (`sagemaker:ListNotebookInstances`,
//!   `sagemaker:DescribeNotebookInstance`, AWS JSON 1.1)

use std::future::Future;

use reqwest::Method;
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    PROBE_NAME, Session,
    sigv4::{self, AwsRequestError, JsonRequest},
    xml,
};
use crate::{
    aws_connector::source::{
        AgentBrowserDetails, AgentBrowserSummary, AgentCodeInterpreterDetails,
        AgentCodeInterpreterSummary, AgentGatewayDetails, AgentGatewaySummary, AgentRuntimeDetails,
        AgentRuntimeSummary, CallError, CodeBuildBatch, CodeBuildEnvVar, CodeBuildProject,
        DmsReplicationInstance, EmrBlockPublicAccess, EmrClusterDetails, EmrClusterSummary,
        EmrInstance, EmrInstanceCollection, EmrPortRange, LaunchConfiguration, MskCluster, Page,
        RegionalService, SageMakerNotebookDetails,
    },
    oidc_provider::REQUEST_TIMEOUT,
};

/// AWS JSON 1.1 content type used by CodeBuild, DMS, EMR, and SageMaker.
const AMZ_JSON_1_1: &str = "application/x-amz-json-1.1";

/// AWS Query API version for EC2 Auto Scaling.
/// https://docs.aws.amazon.com/autoscaling/ec2/APIReference/Welcome.html
const AUTOSCALING_API_VERSION: &str = "2011-01-01";

/// SigV4 service signing names (verified against AWS botocore service models).
const AUTOSCALING_SERVICE: &str = "autoscaling";
const AGENTCORE_SERVICE: &str = "bedrock-agentcore";
const CODEBUILD_SERVICE: &str = "codebuild";
const DMS_SERVICE: &str = "dms";
const EMR_SERVICE: &str = "elasticmapreduce";
const MSK_SERVICE: &str = "kafka";
const SAGEMAKER_SERVICE: &str = "sagemaker";

/// AWS JSON 1.1 `X-Amz-Target` prefixes.
const CODEBUILD_TARGET_PREFIX: &str = "CodeBuild_20161006";
const DMS_TARGET_PREFIX: &str = "AmazonDMSv20160101";
const EMR_TARGET_PREFIX: &str = "ElasticMapReduce";
const SAGEMAKER_TARGET_PREFIX: &str = "SageMaker";

/// Smallest valid page size used by bounded list permission probes.
const PROBE_PAGE: u32 = 1;

/// Largest page size documented for `autoscaling:DescribeLaunchConfigurations` (`MaxRecords`:
/// default 50, max 100).
/// https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DescribeLaunchConfigurations.html
const LAUNCH_CONFIGURATIONS_PAGE: u32 = 100;

/// Largest page size documented for `bedrock-agentcore:ListAgentRuntimes` (`maxResults`: 1..=100).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListAgentRuntimes.html
const AGENT_RUNTIMES_PAGE: u32 = 100;

/// Largest page size documented for `bedrock-agentcore:ListGateways` (`maxResults`: 1..=1000).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListGateways.html
const AGENT_GATEWAYS_PAGE: u32 = 1000;

/// Largest page size documented for `bedrock-agentcore:ListBrowsers` (`maxResults`: default 10,
/// maximum 50).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListBrowsers.html
const AGENT_BROWSERS_PAGE: u32 = 50;

/// Largest page size documented for `bedrock-agentcore:ListCodeInterpreters`
/// (`maxResults`: 1..=100).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListCodeInterpreters.html
const AGENT_CODE_INTERPRETERS_PAGE: u32 = 100;

/// Largest page size documented for `dms:DescribeReplicationInstances` (`MaxRecords`: 20..=100).
/// https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeReplicationInstances.html
const DMS_REPLICATION_INSTANCES_PAGE: u32 = 100;

/// Largest page size documented for `kafka:ListClustersV2` (`maxResults`: 1..=100).
/// https://docs.aws.amazon.com/cli/latest/reference/kafka/list-clusters-v2.html
const MSK_CLUSTERS_PAGE: u32 = 100;

/// Largest page size documented for `sagemaker:ListNotebookInstances` (`MaxResults`: 1..=100).
/// https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListNotebookInstances.html
const SAGEMAKER_NOTEBOOKS_PAGE: u32 = 100;

/// Synthetic Bedrock AgentCore runtime/browser/code-interpreter ID matching AWS's documented
/// pattern `[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}` so permission probes receive
/// `ResourceNotFoundException` rather than `ValidationException`.
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GetAgentRuntime.html
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GetBrowser.html
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GetCodeInterpreter.html
const AGENTCORE_UNDERSCORE_PROBE_ID: &str = "oc_permission_probe-0000000000";

/// Synthetic Bedrock AgentCore gateway ID matching AWS's documented pattern
/// `([0-9a-z][-]?){1,100}-[0-9a-z]{10}`.
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GetGateway.html
const AGENTCORE_GATEWAY_PROBE_ID: &str = "oc-permission-probe-0000000000";

/// Synthetic EMR cluster ID in the documented `j-...` format so `DescribeCluster` and
/// `ListInstances` permission probes receive `InvalidRequestException` when granted.
/// https://docs.aws.amazon.com/emr/latest/APIReference/API_DescribeCluster.html
/// https://docs.aws.amazon.com/emr/latest/APIReference/API_ListInstances.html
const EMR_CLUSTER_PROBE_ID: &str = "j-0000000000000";

/// Documented not-found error codes accepted by harmless named-resource permission probes.
mod missing {
    /// Bedrock AgentCore `GetAgentRuntime`, `GetGateway`, `GetBrowser`, `GetCodeInterpreter`.
    pub(super) const AGENTCORE: &[&str] = &["ResourceNotFoundException"];
    /// DMS `DescribeReplicationInstances` filtered by a non-existent `replication-instance-id`.
    /// https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeReplicationInstances.html
    pub(super) const DMS_REPLICATION_INSTANCE: &[&str] = &["ResourceNotFoundFault"];
    /// EMR `DescribeCluster` and `ListInstances` for a non-existent cluster ID.
    /// https://docs.aws.amazon.com/emr/latest/APIReference/API_DescribeCluster.html
    /// https://docs.aws.amazon.com/emr/latest/APIReference/API_ListInstances.html
    pub(super) const EMR_CLUSTER: &[&str] = &["InvalidRequestException"];
}

/// Harmless read probe for each action added by the remaining critical AWS checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CriticalProbe {
    LaunchConfigurations,
    AgentRuntimes,
    AgentRuntime,
    AgentGateways,
    AgentGateway,
    AgentBrowsers,
    AgentBrowser,
    AgentCodeInterpreters,
    AgentCodeInterpreter,
    CodeBuildProjects,
    CodeBuildBatchGetProjects,
    DmsReplicationInstances,
    EmrClusters,
    EmrCluster,
    EmrInstances,
    EmrBlockPublicAccess,
    MskClusters,
    SageMakerNotebooks,
    SageMakerNotebook,
}

impl CriticalProbe {
    pub(super) fn of(action: &str) -> Option<Self> {
        Some(match action {
            "autoscaling:DescribeLaunchConfigurations" => Self::LaunchConfigurations,
            "bedrock-agentcore:ListAgentRuntimes" => Self::AgentRuntimes,
            "bedrock-agentcore:GetAgentRuntime" => Self::AgentRuntime,
            "bedrock-agentcore:ListGateways" => Self::AgentGateways,
            "bedrock-agentcore:GetGateway" => Self::AgentGateway,
            "bedrock-agentcore:ListBrowsers" => Self::AgentBrowsers,
            "bedrock-agentcore:GetBrowser" => Self::AgentBrowser,
            "bedrock-agentcore:ListCodeInterpreters" => Self::AgentCodeInterpreters,
            "bedrock-agentcore:GetCodeInterpreter" => Self::AgentCodeInterpreter,
            "codebuild:ListProjects" => Self::CodeBuildProjects,
            "codebuild:BatchGetProjects" => Self::CodeBuildBatchGetProjects,
            "dms:DescribeReplicationInstances" => Self::DmsReplicationInstances,
            "elasticmapreduce:ListClusters" => Self::EmrClusters,
            "elasticmapreduce:DescribeCluster" => Self::EmrCluster,
            "elasticmapreduce:ListInstances" => Self::EmrInstances,
            "elasticmapreduce:GetBlockPublicAccessConfiguration" => Self::EmrBlockPublicAccess,
            "kafka:ListClustersV2" => Self::MskClusters,
            "sagemaker:ListNotebookInstances" => Self::SageMakerNotebooks,
            "sagemaker:DescribeNotebookInstance" => Self::SageMakerNotebook,
            _ => return None,
        })
    }
}

// ---------------------------------------------------------------------------
// Shared endpoint and strict JSON parsing helpers
// ---------------------------------------------------------------------------

fn service_url(host_prefix: &str, region: &str, path: &str) -> Result<Url, CallError> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://{host_prefix}.{region}.{}{path}",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn require_object(body: &Value) -> Result<&Map<String, Value>, CallError> {
    body.as_object().ok_or(CallError::Unavailable)
}

fn require_non_empty_string(obj: &Map<String, Value>, key: &str) -> Result<String, CallError> {
    match obj.get(key) {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Err(CallError::Unavailable)
            } else {
                Ok(trimmed.to_owned())
            }
        }
        _ => Err(CallError::Unavailable),
    }
}

fn optional_trimmed_string(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        _ => Err(CallError::Unavailable),
    }
}

/// Preserves exact pagination token bytes (`NextToken`, `nextToken`, `Marker`) when non-blank.
fn optional_token(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok((!s.trim().is_empty()).then(|| s.clone())),
        _ => Err(CallError::Unavailable),
    }
}

fn optional_bool(obj: &Map<String, Value>, key: &str) -> Result<Option<bool>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        _ => Err(CallError::Unavailable),
    }
}

fn optional_i32(obj: &Map<String, Value>, key: &str) -> Result<Option<i32>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(num)) => {
            let raw = num.as_i64().ok_or(CallError::Unavailable)?;
            let parsed = i32::try_from(raw).map_err(|_| CallError::Unavailable)?;
            Ok(Some(parsed))
        }
        _ => Err(CallError::Unavailable),
    }
}

fn optional_array<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items.as_slice()),
        _ => Err(CallError::Unavailable),
    }
}

fn optional_object<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a Map<String, Value>>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        _ => Err(CallError::Unavailable),
    }
}

fn parse_string_list(list: &[Value]) -> Result<Vec<String>, CallError> {
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        match entry {
            Value::String(s) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    items.push(trimmed.to_owned());
                }
            }
            _ => return Err(CallError::Unavailable),
        }
    }
    Ok(items)
}

async fn post_amz_json(
    session: &Session,
    host_prefix: &str,
    region: &str,
    service: &str,
    target: &str,
    payload: &Value,
) -> Result<Value, AwsRequestError> {
    let url =
        service_url(host_prefix, region, "/").map_err(|_| AwsRequestError::transport(false))?;
    let request = JsonRequest {
        method: Method::POST,
        url: &url,
        region,
        service,
        content_type: Some(AMZ_JSON_1_1),
        amz_target: Some(target),
    };
    sigv4::send_json_detailed_with_retry(session, &request, Some(payload)).await
}

// ---------------------------------------------------------------------------
// EC2 Auto Scaling launch configurations (Query XML)
// ---------------------------------------------------------------------------

fn autoscaling_url(region: &str) -> Result<Url, CallError> {
    service_url("autoscaling", region, "/")
}

fn build_describe_launch_configurations_form(
    max_records: Option<u32>,
    names: Option<&[&str]>,
    next_token: Option<&str>,
) -> String {
    let mut parts = vec![
        "Action=DescribeLaunchConfigurations".to_owned(),
        format!("Version={AUTOSCALING_API_VERSION}"),
    ];
    if let Some(names) = names {
        for (idx, name) in names.iter().enumerate() {
            parts.push(format!(
                "LaunchConfigurationNames.member.{}={}",
                idx + 1,
                sigv4::aws_uri_encode(name, true)
            ));
        }
    }
    if let Some(limit) = max_records {
        parts.push(format!("MaxRecords={limit}"));
    }
    if let Some(token) = next_token {
        parts.push(format!("NextToken={}", sigv4::aws_uri_encode(token, true)));
    }
    parts.join("&")
}

fn parse_describe_launch_configurations_xml(
    xml_body: &str,
) -> Result<Page<LaunchConfiguration>, CallError> {
    let Some(response_inner) =
        xml::single_direct_child(xml_body, "DescribeLaunchConfigurationsResponse")
            .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let Some(result_inner) =
        xml::single_direct_child(response_inner, "DescribeLaunchConfigurationsResult")
            .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };

    let next =
        xml::direct_raw_token(result_inner, "NextToken").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::new();
    for list_xml in xml::direct_children(result_inner, "LaunchConfigurations")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(list_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(member_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            let name = xml::direct_text(member_xml, "LaunchConfigurationName")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            let associate_public_ip_address =
                match xml::direct_text(member_xml, "AssociatePublicIpAddress")
                    .map_err(|()| CallError::Unavailable)?
                {
                    None => None,
                    Some(raw) => {
                        Some(xml::parse_bool_strict(&raw).map_err(|()| CallError::Unavailable)?)
                    }
                };
            let mut security_groups = Vec::new();
            for sgs_xml in xml::direct_children(member_xml, "SecurityGroups")
                .map_err(|()| CallError::Unavailable)?
                .into_iter()
                .flatten()
            {
                for sg_opt in
                    xml::direct_children(sgs_xml, "member").map_err(|()| CallError::Unavailable)?
                {
                    let Some(sg_inner) = sg_opt else {
                        continue;
                    };
                    let decoded = xml::leaf_text(sg_inner).map_err(|()| CallError::Unavailable)?;
                    let trimmed = decoded.trim();
                    if !trimmed.is_empty() {
                        security_groups.push(trimmed.to_owned());
                    }
                }
            }
            items.push(LaunchConfiguration {
                name,
                associate_public_ip_address,
                security_groups,
            });
        }
    }
    Ok(Page { items, next })
}

pub(super) async fn launch_configurations(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<LaunchConfiguration>, CallError> {
    let url = autoscaling_url(region)?;
    let form = build_describe_launch_configurations_form(
        Some(LAUNCH_CONFIGURATIONS_PAGE),
        None,
        token.as_deref(),
    );
    let xml_body = sigv4::post_form_with_retry(session, &url, region, AUTOSCALING_SERVICE, &form)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_launch_configurations_xml(&xml_body)
}

// ---------------------------------------------------------------------------
// Amazon Bedrock AgentCore Control Plane (REST-JSON)
// ---------------------------------------------------------------------------

fn append_aws_query(url: &mut Url, query: &[(&str, &str)]) {
    if query.is_empty() {
        return;
    }
    let encoded = query
        .iter()
        .map(|&(k, v)| {
            format!(
                "{}={}",
                sigv4::aws_uri_encode(k, true),
                sigv4::aws_uri_encode(v, true)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    url.set_query(Some(&encoded));
}

/// Operations called on the Amazon Bedrock AgentCore Control Plane (`bedrock-agentcore-control`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum AgentCoreOp {
    ListAgentRuntimes = 0,
    GetAgentRuntime = 1,
    ListGateways = 2,
    GetGateway = 3,
    ListBrowsers = 4,
    GetBrowser = 5,
    ListCodeInterpreters = 6,
    GetCodeInterpreter = 7,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AgentCoreRoute {
    op: AgentCoreOp,
    method: Method,
    request_uri: &'static str,
}

/// Exact HTTP method and `requestUri` template for all 8 Amazon Bedrock AgentCore Control Plane
/// operations used by Open Compliance.
///
/// Source: AWS botocore service model
/// `botocore/data/bedrock-agentcore-control/2023-06-05/service-2.json`
/// (model format `2.0`, `apiVersion` `2023-06-05`, `uid` `bedrock-agentcore-control-2023-06-05`).
static AGENTCORE_ROUTES: [AgentCoreRoute; 8] = [
    AgentCoreRoute {
        op: AgentCoreOp::ListAgentRuntimes,
        method: Method::POST,
        request_uri: "/runtimes/",
    },
    AgentCoreRoute {
        op: AgentCoreOp::GetAgentRuntime,
        method: Method::GET,
        request_uri: "/runtimes/{agentRuntimeId}/",
    },
    AgentCoreRoute {
        op: AgentCoreOp::ListGateways,
        method: Method::GET,
        request_uri: "/gateways/",
    },
    AgentCoreRoute {
        op: AgentCoreOp::GetGateway,
        method: Method::GET,
        request_uri: "/gateways/{gatewayIdentifier}/",
    },
    AgentCoreRoute {
        op: AgentCoreOp::ListBrowsers,
        method: Method::POST,
        request_uri: "/browsers",
    },
    AgentCoreRoute {
        op: AgentCoreOp::GetBrowser,
        method: Method::GET,
        request_uri: "/browsers/{browserId}",
    },
    AgentCoreRoute {
        op: AgentCoreOp::ListCodeInterpreters,
        method: Method::POST,
        request_uri: "/code-interpreters",
    },
    AgentCoreRoute {
        op: AgentCoreOp::GetCodeInterpreter,
        method: Method::GET,
        request_uri: "/code-interpreters/{codeInterpreterId}",
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
struct AgentCoreRequest {
    method: Method,
    url: Url,
}

fn agentcore_route(op: AgentCoreOp) -> &'static AgentCoreRoute {
    let route = &AGENTCORE_ROUTES[op as usize];
    debug_assert_eq!(route.op, op);
    route
}

fn agentcore_path(route: &AgentCoreRoute, resource_id: Option<&str>) -> Result<String, CallError> {
    if let Some((prefix, rest)) = route.request_uri.split_once('{') {
        let Some((_, suffix)) = rest.split_once('}') else {
            return Err(CallError::Unavailable);
        };
        let Some(trimmed) = resource_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(CallError::Unavailable);
        };
        Ok(format!(
            "{prefix}{}{suffix}",
            sigv4::aws_uri_encode(trimmed, true)
        ))
    } else if resource_id.is_some() {
        Err(CallError::Unavailable)
    } else {
        Ok(route.request_uri.to_owned())
    }
}

fn agentcore_request(
    op: AgentCoreOp,
    region: &str,
    resource_id: Option<&str>,
    query: &[(&str, &str)],
) -> Result<AgentCoreRequest, CallError> {
    let route = agentcore_route(op);
    let path = agentcore_path(route, resource_id)?;
    let mut url = service_url("bedrock-agentcore-control", region, &path)?;
    append_aws_query(&mut url, query);
    Ok(AgentCoreRequest {
        method: route.method.clone(),
        url,
    })
}

async fn send_agentcore(
    session: &Session,
    req: &AgentCoreRequest,
    region: &str,
) -> Result<Value, AwsRequestError> {
    let request = JsonRequest {
        method: req.method.clone(),
        url: &req.url,
        region,
        service: AGENTCORE_SERVICE,
        content_type: None,
        amz_target: None,
    };
    sigv4::send_json_detailed_with_retry(session, &request, None).await
}

fn agent_runtimes_request(
    region: &str,
    max_results: u32,
    token: Option<&str>,
) -> Result<AgentCoreRequest, CallError> {
    let limit = max_results.to_string();
    let mut query = vec![("maxResults", limit.as_str())];
    if let Some(next) = token {
        query.push(("nextToken", next));
    }
    agentcore_request(AgentCoreOp::ListAgentRuntimes, region, None, &query)
}

fn agent_runtime_request(region: &str, runtime_id: &str) -> Result<AgentCoreRequest, CallError> {
    agentcore_request(AgentCoreOp::GetAgentRuntime, region, Some(runtime_id), &[])
}

fn agent_gateways_request(
    region: &str,
    max_results: u32,
    token: Option<&str>,
) -> Result<AgentCoreRequest, CallError> {
    let limit = max_results.to_string();
    let mut query = vec![("maxResults", limit.as_str())];
    if let Some(next) = token {
        query.push(("nextToken", next));
    }
    agentcore_request(AgentCoreOp::ListGateways, region, None, &query)
}

fn agent_gateway_request(region: &str, gateway_id: &str) -> Result<AgentCoreRequest, CallError> {
    agentcore_request(AgentCoreOp::GetGateway, region, Some(gateway_id), &[])
}

fn agent_browsers_request(
    region: &str,
    max_results: u32,
    token: Option<&str>,
) -> Result<AgentCoreRequest, CallError> {
    let limit = max_results.to_string();
    let mut query = vec![("maxResults", limit.as_str()), ("type", "CUSTOM")];
    if let Some(next) = token {
        query.push(("nextToken", next));
    }
    agentcore_request(AgentCoreOp::ListBrowsers, region, None, &query)
}

fn agent_browser_request(region: &str, browser_id: &str) -> Result<AgentCoreRequest, CallError> {
    agentcore_request(AgentCoreOp::GetBrowser, region, Some(browser_id), &[])
}

fn agent_code_interpreters_request(
    region: &str,
    max_results: u32,
    token: Option<&str>,
) -> Result<AgentCoreRequest, CallError> {
    let limit = max_results.to_string();
    let mut query = vec![("maxResults", limit.as_str()), ("type", "CUSTOM")];
    if let Some(next) = token {
        query.push(("nextToken", next));
    }
    agentcore_request(AgentCoreOp::ListCodeInterpreters, region, None, &query)
}

fn agent_code_interpreter_request(
    region: &str,
    code_interpreter_id: &str,
) -> Result<AgentCoreRequest, CallError> {
    agentcore_request(
        AgentCoreOp::GetCodeInterpreter,
        region,
        Some(code_interpreter_id),
        &[],
    )
}

/// Returns true iff AWS explicitly returned a documented unsupported-Region error code (never
/// matching access denials, throttling, or credential/signing errors).
fn is_unsupported_region_http_error(err: &AwsRequestError) -> bool {
    err.http.classify() == CallError::Unavailable
        && matches!(
            err.http.code.as_deref(),
            Some("UnsupportedRegionException" | "InvalidRegionException")
        )
}

/// Verifies that local DNS works and `region` itself is a live AWS Region by resolving the
/// universal regional EC2 endpoint (`ec2.<region>.<suffix>:443`). This separates an endpoint
/// absent in an unsupported Region (`bedrock-agentcore-control.<region>` NXDOMAIN while
/// `ec2.<region>` resolves) from a general DNS/network outage (where `ec2.<region>` also fails
/// to resolve and the call must fail closed).
async fn region_baseline_dns_resolves(region: &str) -> bool {
    if !sigv4::is_valid_aws_region(region) {
        return false;
    }
    let host = format!("ec2.{region}.{}", sigv4::dns_suffix(region));
    match tokio::time::timeout(
        REQUEST_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    {
        Ok(Ok(mut addrs)) => addrs.next().is_some(),
        _ => false,
    }
}

/// Classifies a failed Bedrock AgentCore request into either `NotAvailableInRegion` (when the
/// service is not deployed in `region`) or a fail-closed [`CallError`] (auth, throttling, or
/// genuine network/service failure).
async fn classify_agentcore_error_with<T, F, Fut>(
    err: &AwsRequestError,
    region_dns_ok: F,
) -> Result<RegionalService<T>, CallError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = bool>,
{
    if is_unsupported_region_http_error(err) {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    if err.dns_not_found && region_dns_ok().await {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    Err(err.classify())
}

/// Classifies a failed Bedrock AgentCore permission probe into `Available(())` (documented
/// not-found on a `Get*` probe), `NotAvailableInRegion` (service not deployed in `region`), or
/// a fail-closed [`CallError`].
async fn classify_agentcore_probe_error_with<F, Fut>(
    err: &AwsRequestError,
    not_found: &[&str],
    region_dns_ok: F,
) -> Result<RegionalService<()>, CallError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = bool>,
{
    if is_unsupported_region_http_error(err) {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    if err.dns_not_found && region_dns_ok().await {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    if !not_found.is_empty() {
        return sigv4::http_granted_or_not_found(&err.http, not_found)
            .map(|()| RegionalService::Available(()));
    }
    Err(err.classify())
}

fn parse_agent_runtimes_page(body: &Value) -> Result<Page<AgentRuntimeSummary>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "agentRuntimes")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let rt = require_object(entry)?;
        items.push(AgentRuntimeSummary {
            id: require_non_empty_string(rt, "agentRuntimeId")?,
            name: require_non_empty_string(rt, "agentRuntimeName")?,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "nextToken")?,
    })
}

fn parse_agent_runtime_details(body: &Value) -> Result<AgentRuntimeDetails, CallError> {
    let obj = require_object(body)?;
    let network_mode = match optional_object(obj, "networkConfiguration")? {
        Some(net) => optional_trimmed_string(net, "networkMode")?,
        None => None,
    };
    let has_capacity_provider = obj
        .get("capacityProviderConfiguration")
        .is_some_and(|v| !v.is_null());
    Ok(AgentRuntimeDetails {
        id: require_non_empty_string(obj, "agentRuntimeId")?,
        name: require_non_empty_string(obj, "agentRuntimeName")?,
        version: optional_trimmed_string(obj, "agentRuntimeVersion")?.unwrap_or_default(),
        network_mode,
        has_capacity_provider,
    })
}

pub(super) async fn agent_runtimes(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<RegionalService<Page<AgentRuntimeSummary>>, CallError> {
    if token.is_none() && session.is_agentcore_unavailable_in(region) {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    let req = agent_runtimes_request(region, AGENT_RUNTIMES_PAGE, token.as_deref())?;
    match send_agentcore(session, &req, region).await {
        Ok(body) => Ok(RegionalService::Available(parse_agent_runtimes_page(
            &body,
        )?)),
        Err(err) if token.is_none() => {
            let outcome =
                classify_agentcore_error_with(&err, || region_baseline_dns_resolves(region))
                    .await?;
            if matches!(outcome, RegionalService::NotAvailableInRegion) {
                session.mark_agentcore_unavailable_in(region);
            }
            Ok(outcome)
        }
        Err(err) => Err(err.classify()),
    }
}

pub(super) async fn agent_runtime(
    session: &Session,
    region: &str,
    runtime_id: &str,
) -> Result<AgentRuntimeDetails, CallError> {
    let req = agent_runtime_request(region, runtime_id)?;
    let body = send_agentcore(session, &req, region)
        .await
        .map_err(|err| err.classify())?;
    parse_agent_runtime_details(&body)
}

fn parse_agent_gateways_page(body: &Value) -> Result<Page<AgentGatewaySummary>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "items")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let gw = require_object(entry)?;
        items.push(AgentGatewaySummary {
            id: require_non_empty_string(gw, "gatewayId")?,
            name: require_non_empty_string(gw, "name")?,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "nextToken")?,
    })
}

fn parse_agent_gateway_details(body: &Value) -> Result<AgentGatewayDetails, CallError> {
    let obj = require_object(body)?;
    Ok(AgentGatewayDetails {
        id: require_non_empty_string(obj, "gatewayId")?,
        name: require_non_empty_string(obj, "name")?,
        authorizer_type: require_non_empty_string(obj, "authorizerType")?,
        protocol_type: optional_trimmed_string(obj, "protocolType")?.unwrap_or_default(),
        gateway_url: optional_trimmed_string(obj, "gatewayUrl")?,
    })
}

pub(super) async fn agent_gateways(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<RegionalService<Page<AgentGatewaySummary>>, CallError> {
    if token.is_none() && session.is_agentcore_unavailable_in(region) {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    let req = agent_gateways_request(region, AGENT_GATEWAYS_PAGE, token.as_deref())?;
    match send_agentcore(session, &req, region).await {
        Ok(body) => Ok(RegionalService::Available(parse_agent_gateways_page(
            &body,
        )?)),
        Err(err) if token.is_none() => {
            let outcome =
                classify_agentcore_error_with(&err, || region_baseline_dns_resolves(region))
                    .await?;
            if matches!(outcome, RegionalService::NotAvailableInRegion) {
                session.mark_agentcore_unavailable_in(region);
            }
            Ok(outcome)
        }
        Err(err) => Err(err.classify()),
    }
}

pub(super) async fn agent_gateway(
    session: &Session,
    region: &str,
    gateway_id: &str,
) -> Result<AgentGatewayDetails, CallError> {
    let req = agent_gateway_request(region, gateway_id)?;
    let body = send_agentcore(session, &req, region)
        .await
        .map_err(|err| err.classify())?;
    parse_agent_gateway_details(&body)
}

fn parse_agent_browsers_page(body: &Value) -> Result<Page<AgentBrowserSummary>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "browserSummaries")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let browser = require_object(entry)?;
        items.push(AgentBrowserSummary {
            id: require_non_empty_string(browser, "browserId")?,
            name: optional_trimmed_string(browser, "name")?,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "nextToken")?,
    })
}

fn parse_agent_browser_details(body: &Value) -> Result<AgentBrowserDetails, CallError> {
    let obj = require_object(body)?;
    let network_mode = match optional_object(obj, "networkConfiguration")? {
        Some(net) => optional_trimmed_string(net, "networkMode")?,
        None => None,
    };
    Ok(AgentBrowserDetails {
        id: require_non_empty_string(obj, "browserId")?,
        name: require_non_empty_string(obj, "name")?,
        network_mode,
    })
}

pub(super) async fn agent_browsers(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<RegionalService<Page<AgentBrowserSummary>>, CallError> {
    if token.is_none() && session.is_agentcore_unavailable_in(region) {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    let req = agent_browsers_request(region, AGENT_BROWSERS_PAGE, token.as_deref())?;
    match send_agentcore(session, &req, region).await {
        Ok(body) => Ok(RegionalService::Available(parse_agent_browsers_page(
            &body,
        )?)),
        Err(err) if token.is_none() => {
            let outcome =
                classify_agentcore_error_with(&err, || region_baseline_dns_resolves(region))
                    .await?;
            if matches!(outcome, RegionalService::NotAvailableInRegion) {
                session.mark_agentcore_unavailable_in(region);
            }
            Ok(outcome)
        }
        Err(err) => Err(err.classify()),
    }
}

pub(super) async fn agent_browser(
    session: &Session,
    region: &str,
    browser_id: &str,
) -> Result<AgentBrowserDetails, CallError> {
    let req = agent_browser_request(region, browser_id)?;
    let body = send_agentcore(session, &req, region)
        .await
        .map_err(|err| err.classify())?;
    parse_agent_browser_details(&body)
}

fn parse_agent_code_interpreters_page(
    body: &Value,
) -> Result<Page<AgentCodeInterpreterSummary>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "codeInterpreterSummaries")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let ci = require_object(entry)?;
        items.push(AgentCodeInterpreterSummary {
            id: require_non_empty_string(ci, "codeInterpreterId")?,
            name: optional_trimmed_string(ci, "name")?,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "nextToken")?,
    })
}

fn parse_agent_code_interpreter_details(
    body: &Value,
) -> Result<AgentCodeInterpreterDetails, CallError> {
    let obj = require_object(body)?;
    let network_mode = match optional_object(obj, "networkConfiguration")? {
        Some(net) => optional_trimmed_string(net, "networkMode")?,
        None => None,
    };
    Ok(AgentCodeInterpreterDetails {
        id: require_non_empty_string(obj, "codeInterpreterId")?,
        name: require_non_empty_string(obj, "name")?,
        network_mode,
    })
}

pub(super) async fn agent_code_interpreters(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<RegionalService<Page<AgentCodeInterpreterSummary>>, CallError> {
    if token.is_none() && session.is_agentcore_unavailable_in(region) {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    let req =
        agent_code_interpreters_request(region, AGENT_CODE_INTERPRETERS_PAGE, token.as_deref())?;
    match send_agentcore(session, &req, region).await {
        Ok(body) => Ok(RegionalService::Available(
            parse_agent_code_interpreters_page(&body)?,
        )),
        Err(err) if token.is_none() => {
            let outcome =
                classify_agentcore_error_with(&err, || region_baseline_dns_resolves(region))
                    .await?;
            if matches!(outcome, RegionalService::NotAvailableInRegion) {
                session.mark_agentcore_unavailable_in(region);
            }
            Ok(outcome)
        }
        Err(err) => Err(err.classify()),
    }
}

pub(super) async fn agent_code_interpreter(
    session: &Session,
    region: &str,
    code_interpreter_id: &str,
) -> Result<AgentCodeInterpreterDetails, CallError> {
    let req = agent_code_interpreter_request(region, code_interpreter_id)?;
    let body = send_agentcore(session, &req, region)
        .await
        .map_err(|err| err.classify())?;
    parse_agent_code_interpreter_details(&body)
}

fn agentcore_probe_request(
    probe: CriticalProbe,
    region: &str,
) -> Result<(AgentCoreRequest, &'static [&'static str]), CallError> {
    let (req, not_found): (AgentCoreRequest, &'static [&'static str]) = match probe {
        CriticalProbe::AgentRuntimes => (agent_runtimes_request(region, PROBE_PAGE, None)?, &[]),
        CriticalProbe::AgentRuntime => (
            agent_runtime_request(region, AGENTCORE_UNDERSCORE_PROBE_ID)?,
            missing::AGENTCORE,
        ),
        CriticalProbe::AgentGateways => (agent_gateways_request(region, PROBE_PAGE, None)?, &[]),
        CriticalProbe::AgentGateway => (
            agent_gateway_request(region, AGENTCORE_GATEWAY_PROBE_ID)?,
            missing::AGENTCORE,
        ),
        CriticalProbe::AgentBrowsers => (agent_browsers_request(region, PROBE_PAGE, None)?, &[]),
        CriticalProbe::AgentBrowser => (
            agent_browser_request(region, AGENTCORE_UNDERSCORE_PROBE_ID)?,
            missing::AGENTCORE,
        ),
        CriticalProbe::AgentCodeInterpreters => (
            agent_code_interpreters_request(region, PROBE_PAGE, None)?,
            &[],
        ),
        CriticalProbe::AgentCodeInterpreter => (
            agent_code_interpreter_request(region, AGENTCORE_UNDERSCORE_PROBE_ID)?,
            missing::AGENTCORE,
        ),
        _ => return Err(CallError::Unavailable),
    };
    Ok((req, not_found))
}

/// Probes one Bedrock AgentCore permission in `region`, returning `NotAvailableInRegion` when the
/// service is not deployed there, `Available(())` when granted, or `Err(CallError)` on genuine
/// denial, throttling, or availability failures.
pub(super) async fn probe_bedrock_agentcore(
    session: &Session,
    probe: CriticalProbe,
    region: &str,
) -> Result<RegionalService<()>, CallError> {
    if session.is_agentcore_unavailable_in(region) {
        return Ok(RegionalService::NotAvailableInRegion);
    }
    let (req, not_found) = agentcore_probe_request(probe, region)?;
    match send_agentcore(session, &req, region).await {
        Ok(_) => Ok(RegionalService::Available(())),
        Err(err) => {
            let outcome = classify_agentcore_probe_error_with(&err, not_found, || {
                region_baseline_dns_resolves(region)
            })
            .await?;
            if matches!(outcome, RegionalService::NotAvailableInRegion) {
                session.mark_agentcore_unavailable_in(region);
            }
            Ok(outcome)
        }
    }
}

// ---------------------------------------------------------------------------
// AWS CodeBuild projects (AWS JSON 1.1)
// ---------------------------------------------------------------------------

fn codebuild_list_projects_payload(token: Option<&str>) -> Value {
    match token {
        Some(next) => json!({ "nextToken": next }),
        None => json!({}),
    }
}

fn parse_codebuild_project_names_page(body: &Value) -> Result<Page<String>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "projects")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        match entry {
            Value::String(name) if !name.trim().is_empty() => items.push(name.trim().to_owned()),
            _ => return Err(CallError::Unavailable),
        }
    }
    Ok(Page {
        items,
        next: optional_token(obj, "nextToken")?,
    })
}

/// `ListProjects` returns up to 100 project names per response and accepts only `nextToken` (no
/// page size parameter).
/// https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ListProjects.html
pub(super) async fn codebuild_project_names(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let payload = codebuild_list_projects_payload(token.as_deref());
    let body = post_amz_json(
        session,
        "codebuild",
        region,
        CODEBUILD_SERVICE,
        &format!("{CODEBUILD_TARGET_PREFIX}.ListProjects"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_codebuild_project_names_page(&body)
}

/// Maps `BatchGetProjects` JSON, reading only variable names and types and intentionally never
/// reading or retaining `value`.
fn parse_codebuild_projects_batch(body: &Value) -> Result<CodeBuildBatch, CallError> {
    let obj = require_object(body)?;
    let projects_list = optional_array(obj, "projects")?;
    let mut projects = Vec::with_capacity(projects_list.len());
    for entry in projects_list {
        let project = require_object(entry)?;
        let name = require_non_empty_string(project, "name")?;
        let environment_variables = match optional_object(project, "environment")? {
            None => None,
            Some(env) => {
                let vars_list = optional_array(env, "environmentVariables")?;
                let mut vars = Vec::with_capacity(vars_list.len());
                for var_entry in vars_list {
                    let var = require_object(var_entry)?;
                    let var_name = match var.get("name") {
                        Some(Value::String(s)) => s.clone(),
                        _ => return Err(CallError::Unavailable),
                    };
                    let var_type = optional_trimmed_string(var, "type")?;
                    vars.push(CodeBuildEnvVar {
                        name: var_name,
                        var_type,
                    });
                }
                Some(vars)
            }
        };
        projects.push(CodeBuildProject {
            name,
            environment_variables,
        });
    }
    let projects_not_found = parse_string_list(optional_array(obj, "projectsNotFound")?)?;
    Ok(CodeBuildBatch {
        projects,
        projects_not_found,
    })
}

pub(super) async fn codebuild_projects(
    session: &Session,
    region: &str,
    names: &[String],
) -> Result<CodeBuildBatch, CallError> {
    let payload = json!({ "names": names });
    let body = post_amz_json(
        session,
        "codebuild",
        region,
        CODEBUILD_SERVICE,
        &format!("{CODEBUILD_TARGET_PREFIX}.BatchGetProjects"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_codebuild_projects_batch(&body)
}

// ---------------------------------------------------------------------------
// AWS DMS replication instances (AWS JSON 1.1)
// ---------------------------------------------------------------------------

fn dms_describe_payload(max_records: u32, token: Option<&str>) -> Value {
    let mut payload = json!({ "MaxRecords": max_records });
    if let Some(marker) = token {
        payload["Marker"] = Value::String(marker.to_owned());
    }
    payload
}

fn dms_probe_payload() -> Value {
    json!({
        "Filters": [{
            "Name": "replication-instance-id",
            "Values": [PROBE_NAME],
        }]
    })
}

fn parse_dms_replication_instances_page(
    body: &Value,
) -> Result<Page<DmsReplicationInstance>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "ReplicationInstances")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let inst = require_object(entry)?;
        let id = require_non_empty_string(inst, "ReplicationInstanceIdentifier")?;
        let class = optional_trimmed_string(inst, "ReplicationInstanceClass")?;
        let status = optional_trimmed_string(inst, "ReplicationInstanceStatus")?;
        let publicly_accessible = optional_bool(inst, "PubliclyAccessible")?;
        let vpc_id = match optional_object(inst, "ReplicationSubnetGroup")? {
            Some(grp) => optional_trimmed_string(grp, "VpcId")?,
            None => None,
        };
        let mut security_groups = Vec::new();
        for sg_entry in optional_array(inst, "VpcSecurityGroups")? {
            let sg = require_object(sg_entry)?;
            if let Some(sg_id) = optional_trimmed_string(sg, "VpcSecurityGroupId")? {
                security_groups.push(sg_id);
            }
        }
        items.push(DmsReplicationInstance {
            id,
            class,
            status,
            publicly_accessible,
            vpc_id,
            security_groups,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "Marker")?,
    })
}

pub(super) async fn dms_replication_instances(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<DmsReplicationInstance>, CallError> {
    let payload = dms_describe_payload(DMS_REPLICATION_INSTANCES_PAGE, token.as_deref());
    let body = post_amz_json(
        session,
        "dms",
        region,
        DMS_SERVICE,
        &format!("{DMS_TARGET_PREFIX}.DescribeReplicationInstances"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_dms_replication_instances_page(&body)
}

// ---------------------------------------------------------------------------
// Amazon EMR clusters, primary nodes, and block public access (AWS JSON 1.1)
// ---------------------------------------------------------------------------

fn emr_list_clusters_payload(states: &[&str], token: Option<&str>) -> Value {
    let mut payload = json!({ "ClusterStates": states });
    if let Some(marker) = token {
        payload["Marker"] = Value::String(marker.to_owned());
    }
    payload
}

fn parse_emr_clusters_page(body: &Value) -> Result<Page<EmrClusterSummary>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "Clusters")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let cluster = require_object(entry)?;
        items.push(EmrClusterSummary {
            id: require_non_empty_string(cluster, "Id")?,
            name: optional_trimmed_string(cluster, "Name")?,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "Marker")?,
    })
}

/// `ListClusters` returns at most 50 clusters per call and accepts no page size parameter.
/// https://docs.aws.amazon.com/emr/latest/APIReference/API_ListClusters.html
pub(super) async fn emr_clusters(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<EmrClusterSummary>, CallError> {
    let payload = emr_list_clusters_payload(&["RUNNING", "WAITING"], token.as_deref());
    let body = post_amz_json(
        session,
        "elasticmapreduce",
        region,
        EMR_SERVICE,
        &format!("{EMR_TARGET_PREFIX}.ListClusters"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_emr_clusters_page(&body)
}

fn parse_emr_cluster_details(body: &Value) -> Result<EmrClusterDetails, CallError> {
    let obj = require_object(body)?;
    let cluster = optional_object(obj, "Cluster")?.ok_or(CallError::Unavailable)?;
    Ok(EmrClusterDetails {
        instance_collection_type: optional_trimmed_string(cluster, "InstanceCollectionType")?,
    })
}

pub(super) async fn emr_cluster(
    session: &Session,
    region: &str,
    cluster_id: &str,
) -> Result<EmrClusterDetails, CallError> {
    let payload = json!({ "ClusterId": cluster_id });
    let body = post_amz_json(
        session,
        "elasticmapreduce",
        region,
        EMR_SERVICE,
        &format!("{EMR_TARGET_PREFIX}.DescribeCluster"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_emr_cluster_details(&body)
}

/// `ListInstances` takes `InstanceGroupTypes=["MASTER"]` for `INSTANCE_GROUP` clusters or
/// `InstanceFleetType="MASTER"` for `INSTANCE_FLEET` clusters, and pages via `Marker`.
/// https://docs.aws.amazon.com/emr/latest/APIReference/API_ListInstances.html
fn emr_list_instances_payload(
    cluster_id: &str,
    collection: EmrInstanceCollection,
    token: Option<&str>,
) -> Value {
    let mut payload = match collection {
        EmrInstanceCollection::InstanceGroup => json!({
            "ClusterId": cluster_id,
            "InstanceGroupTypes": ["MASTER"],
        }),
        EmrInstanceCollection::InstanceFleet => json!({
            "ClusterId": cluster_id,
            "InstanceFleetType": "MASTER",
        }),
    };
    if let Some(marker) = token {
        payload["Marker"] = Value::String(marker.to_owned());
    }
    payload
}

fn parse_emr_instances_page(body: &Value) -> Result<Page<EmrInstance>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "Instances")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let inst = require_object(entry)?;
        let id = match optional_trimmed_string(inst, "Ec2InstanceId")? {
            Some(id) => id,
            None => require_non_empty_string(inst, "Id")?,
        };
        let public_ip_address = optional_trimmed_string(inst, "PublicIpAddress")?;
        let state = match optional_object(inst, "Status")? {
            Some(status) => optional_trimmed_string(status, "State")?,
            None => None,
        };
        items.push(EmrInstance {
            id,
            public_ip_address,
            state,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "Marker")?,
    })
}

pub(super) async fn emr_primary_instances(
    session: &Session,
    region: &str,
    cluster_id: &str,
    collection: EmrInstanceCollection,
    token: Option<String>,
) -> Result<Page<EmrInstance>, CallError> {
    let payload = emr_list_instances_payload(cluster_id, collection, token.as_deref());
    let body = post_amz_json(
        session,
        "elasticmapreduce",
        region,
        EMR_SERVICE,
        &format!("{EMR_TARGET_PREFIX}.ListInstances"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_emr_instances_page(&body)
}

/// Parses `GetBlockPublicAccessConfiguration`, intentionally ignoring
/// `BlockPublicAccessConfigurationMetadata` (including `CreatedByArn`).
fn parse_emr_block_public_access(body: &Value) -> Result<EmrBlockPublicAccess, CallError> {
    let obj = require_object(body)?;
    let Some(cfg) = optional_object(obj, "BlockPublicAccessConfiguration")? else {
        return Ok(EmrBlockPublicAccess {
            has_configuration: false,
            block_public_security_group_rules: None,
            permitted_ranges: Vec::new(),
        });
    };
    let block_public_security_group_rules = optional_bool(cfg, "BlockPublicSecurityGroupRules")?;
    let mut permitted_ranges = Vec::new();
    for entry in optional_array(cfg, "PermittedPublicSecurityGroupRuleRanges")? {
        let range = require_object(entry)?;
        permitted_ranges.push(EmrPortRange {
            min_range: optional_i32(range, "MinRange")?,
            max_range: optional_i32(range, "MaxRange")?,
        });
    }
    Ok(EmrBlockPublicAccess {
        has_configuration: true,
        block_public_security_group_rules,
        permitted_ranges,
    })
}

pub(super) async fn emr_block_public_access(
    session: &Session,
    region: &str,
) -> Result<EmrBlockPublicAccess, CallError> {
    let body = post_amz_json(
        session,
        "elasticmapreduce",
        region,
        EMR_SERVICE,
        &format!("{EMR_TARGET_PREFIX}.GetBlockPublicAccessConfiguration"),
        &json!({}),
    )
    .await
    .map_err(|err| err.classify())?;
    parse_emr_block_public_access(&body)
}

// ---------------------------------------------------------------------------
// Amazon MSK clusters (REST-JSON)
// ---------------------------------------------------------------------------

fn msk_clusters_url(
    region: &str,
    max_results: u32,
    cluster_name_filter: Option<&str>,
    token: Option<&str>,
) -> Result<Url, CallError> {
    let mut url = service_url("kafka", region, "/api/v2/clusters")?;
    let limit = max_results.to_string();
    let mut query = Vec::with_capacity(3);
    if let Some(filter) = cluster_name_filter {
        query.push(("clusterNameFilter", filter));
    }
    query.push(("maxResults", limit.as_str()));
    if let Some(next) = token {
        query.push(("nextToken", next));
    }
    append_aws_query(&mut url, &query);
    Ok(url)
}

fn parse_msk_clusters_page(body: &Value) -> Result<Page<MskCluster>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "clusterInfoList")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let cluster = require_object(entry)?;
        let name = require_non_empty_string(cluster, "clusterName")?;
        let cluster_type = optional_trimmed_string(cluster, "clusterType")?;
        let broker_info = match optional_object(cluster, "provisioned")? {
            Some(prov) => optional_object(prov, "brokerNodeGroupInfo")?,
            None => None,
        };
        let public_access_type = match broker_info {
            Some(info) => match optional_object(info, "connectivityInfo")? {
                Some(conn) => match optional_object(conn, "publicAccess")? {
                    Some(pa) => optional_trimmed_string(pa, "type")?,
                    None => None,
                },
                None => None,
            },
            None => None,
        };
        let security_groups = match broker_info {
            Some(info) => parse_string_list(optional_array(info, "securityGroups")?)?,
            None => Vec::new(),
        };
        items.push(MskCluster {
            name,
            cluster_type,
            public_access_type,
            security_groups,
        });
    }
    Ok(Page {
        items,
        next: optional_token(obj, "nextToken")?,
    })
}

pub(super) async fn msk_clusters(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<MskCluster>, CallError> {
    let url = msk_clusters_url(region, MSK_CLUSTERS_PAGE, None, token.as_deref())?;
    let request = JsonRequest {
        method: Method::GET,
        url: &url,
        region,
        service: MSK_SERVICE,
        content_type: None,
        amz_target: None,
    };
    let body = sigv4::send_json_detailed_with_retry(session, &request, None)
        .await
        .map_err(|err| err.classify())?;
    parse_msk_clusters_page(&body)
}

// ---------------------------------------------------------------------------
// Amazon SageMaker notebook instances (AWS JSON 1.1)
// ---------------------------------------------------------------------------

fn sagemaker_list_notebooks_payload(
    max_results: u32,
    name_contains: Option<&str>,
    token: Option<&str>,
) -> Value {
    let mut payload = json!({ "MaxResults": max_results });
    if let Some(filter) = name_contains {
        payload["NameContains"] = Value::String(filter.to_owned());
    }
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next.to_owned());
    }
    payload
}

fn parse_sagemaker_notebooks_page(body: &Value) -> Result<Page<String>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "NotebookInstances")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let summary = require_object(entry)?;
        items.push(require_non_empty_string(summary, "NotebookInstanceName")?);
    }
    Ok(Page {
        items,
        next: optional_token(obj, "NextToken")?,
    })
}

pub(super) async fn sagemaker_notebook_names(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let payload =
        sagemaker_list_notebooks_payload(SAGEMAKER_NOTEBOOKS_PAGE, None, token.as_deref());
    let body = post_amz_json(
        session,
        "api.sagemaker",
        region,
        SAGEMAKER_SERVICE,
        &format!("{SAGEMAKER_TARGET_PREFIX}.ListNotebookInstances"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_sagemaker_notebooks_page(&body)
}

fn parse_sagemaker_notebook_details(
    fallback_name: &str,
    body: &Value,
) -> Result<SageMakerNotebookDetails, CallError> {
    let obj = require_object(body)?;
    let name = optional_trimmed_string(obj, "NotebookInstanceName")?
        .unwrap_or_else(|| fallback_name.to_owned());
    let direct_internet_access = optional_trimmed_string(obj, "DirectInternetAccess")?;
    Ok(SageMakerNotebookDetails {
        name,
        direct_internet_access,
    })
}

pub(super) async fn sagemaker_notebook(
    session: &Session,
    region: &str,
    name: &str,
) -> Result<SageMakerNotebookDetails, CallError> {
    let payload = json!({ "NotebookInstanceName": name });
    let body = post_amz_json(
        session,
        "api.sagemaker",
        region,
        SAGEMAKER_SERVICE,
        &format!("{SAGEMAKER_TARGET_PREFIX}.DescribeNotebookInstance"),
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_sagemaker_notebook_details(name, &body)
}

/// Evaluates an error from `sagemaker:DescribeNotebookInstance` against [`PROBE_NAME`].
/// SageMaker reports a missing notebook instance with `ValidationException` whose message
/// includes `"RecordNotFound"` (or `ResourceNotFound`). Refusals and throttling always take
/// precedence and are never treated as granted.
fn sagemaker_notebook_probe_result(err: &AwsRequestError) -> Result<(), CallError> {
    let classified = err.classify();
    if classified != CallError::Unavailable {
        return Err(classified);
    }
    match err.http.code.as_deref() {
        Some("ResourceNotFound") => Ok(()),
        Some("ValidationException")
            if err
                .message
                .as_deref()
                .is_some_and(|msg| msg.contains("RecordNotFound")) =>
        {
            Ok(())
        }
        _ => Err(CallError::Unavailable),
    }
}

// ---------------------------------------------------------------------------
// Permission probe dispatcher
// ---------------------------------------------------------------------------

pub(super) async fn probe(
    session: &Session,
    probe: CriticalProbe,
    region: &str,
) -> Result<(), CallError> {
    match probe {
        CriticalProbe::LaunchConfigurations => {
            let url = autoscaling_url(region)?;
            let form = build_describe_launch_configurations_form(None, Some(&[PROBE_NAME]), None);
            sigv4::post_form_with_retry(session, &url, region, AUTOSCALING_SERVICE, &form)
                .await
                .map(drop)
                .map_err(|err| err.classify())
        }
        CriticalProbe::AgentRuntimes
        | CriticalProbe::AgentRuntime
        | CriticalProbe::AgentGateways
        | CriticalProbe::AgentGateway
        | CriticalProbe::AgentBrowsers
        | CriticalProbe::AgentBrowser
        | CriticalProbe::AgentCodeInterpreters
        | CriticalProbe::AgentCodeInterpreter => {
            match probe_bedrock_agentcore(session, probe, region).await? {
                RegionalService::Available(()) => Ok(()),
                RegionalService::NotAvailableInRegion => Err(CallError::Unavailable),
            }
        }
        CriticalProbe::CodeBuildProjects => post_amz_json(
            session,
            "codebuild",
            region,
            CODEBUILD_SERVICE,
            &format!("{CODEBUILD_TARGET_PREFIX}.ListProjects"),
            &codebuild_list_projects_payload(None),
        )
        .await
        .map(drop)
        .map_err(|err| err.classify()),
        CriticalProbe::CodeBuildBatchGetProjects => post_amz_json(
            session,
            "codebuild",
            region,
            CODEBUILD_SERVICE,
            &format!("{CODEBUILD_TARGET_PREFIX}.BatchGetProjects"),
            &json!({ "names": [PROBE_NAME] }),
        )
        .await
        .map(drop)
        .map_err(|err| err.classify()),
        CriticalProbe::DmsReplicationInstances => post_amz_json(
            session,
            "dms",
            region,
            DMS_SERVICE,
            &format!("{DMS_TARGET_PREFIX}.DescribeReplicationInstances"),
            &dms_probe_payload(),
        )
        .await
        .map(drop)
        .or_else(|err| {
            sigv4::http_granted_or_not_found(&err.http, missing::DMS_REPLICATION_INSTANCE)
        }),
        CriticalProbe::EmrClusters => post_amz_json(
            session,
            "elasticmapreduce",
            region,
            EMR_SERVICE,
            &format!("{EMR_TARGET_PREFIX}.ListClusters"),
            &emr_list_clusters_payload(&["RUNNING"], None),
        )
        .await
        .map(drop)
        .map_err(|err| err.classify()),
        CriticalProbe::EmrCluster => post_amz_json(
            session,
            "elasticmapreduce",
            region,
            EMR_SERVICE,
            &format!("{EMR_TARGET_PREFIX}.DescribeCluster"),
            &json!({ "ClusterId": EMR_CLUSTER_PROBE_ID }),
        )
        .await
        .map(drop)
        .or_else(|err| sigv4::http_granted_or_not_found(&err.http, missing::EMR_CLUSTER)),
        CriticalProbe::EmrInstances => post_amz_json(
            session,
            "elasticmapreduce",
            region,
            EMR_SERVICE,
            &format!("{EMR_TARGET_PREFIX}.ListInstances"),
            &json!({ "ClusterId": EMR_CLUSTER_PROBE_ID }),
        )
        .await
        .map(drop)
        .or_else(|err| sigv4::http_granted_or_not_found(&err.http, missing::EMR_CLUSTER)),
        CriticalProbe::EmrBlockPublicAccess => post_amz_json(
            session,
            "elasticmapreduce",
            region,
            EMR_SERVICE,
            &format!("{EMR_TARGET_PREFIX}.GetBlockPublicAccessConfiguration"),
            &json!({}),
        )
        .await
        .map(drop)
        .map_err(|err| err.classify()),
        CriticalProbe::MskClusters => {
            let url = msk_clusters_url(region, PROBE_PAGE, Some(PROBE_NAME), None)?;
            let request = JsonRequest {
                method: Method::GET,
                url: &url,
                region,
                service: MSK_SERVICE,
                content_type: None,
                amz_target: None,
            };
            sigv4::send_json_detailed_with_retry(session, &request, None)
                .await
                .map(drop)
                .map_err(|err| err.classify())
        }
        CriticalProbe::SageMakerNotebooks => post_amz_json(
            session,
            "api.sagemaker",
            region,
            SAGEMAKER_SERVICE,
            &format!("{SAGEMAKER_TARGET_PREFIX}.ListNotebookInstances"),
            &sagemaker_list_notebooks_payload(PROBE_PAGE, Some(PROBE_NAME), None),
        )
        .await
        .map(drop)
        .map_err(|err| err.classify()),
        CriticalProbe::SageMakerNotebook => post_amz_json(
            session,
            "api.sagemaker",
            region,
            SAGEMAKER_SERVICE,
            &format!("{SAGEMAKER_TARGET_PREFIX}.DescribeNotebookInstance"),
            &json!({ "NotebookInstanceName": PROBE_NAME }),
        )
        .await
        .map(drop)
        .or_else(|err| sagemaker_notebook_probe_result(&err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws_connector::sdk::sigv4::AwsHttpError;

    #[test]
    fn critical_probe_resolves_all_19_new_sdk_actions() {
        let actions = [
            (
                "autoscaling:DescribeLaunchConfigurations",
                CriticalProbe::LaunchConfigurations,
            ),
            (
                "bedrock-agentcore:ListAgentRuntimes",
                CriticalProbe::AgentRuntimes,
            ),
            (
                "bedrock-agentcore:GetAgentRuntime",
                CriticalProbe::AgentRuntime,
            ),
            (
                "bedrock-agentcore:ListGateways",
                CriticalProbe::AgentGateways,
            ),
            ("bedrock-agentcore:GetGateway", CriticalProbe::AgentGateway),
            (
                "bedrock-agentcore:ListBrowsers",
                CriticalProbe::AgentBrowsers,
            ),
            ("bedrock-agentcore:GetBrowser", CriticalProbe::AgentBrowser),
            (
                "bedrock-agentcore:ListCodeInterpreters",
                CriticalProbe::AgentCodeInterpreters,
            ),
            (
                "bedrock-agentcore:GetCodeInterpreter",
                CriticalProbe::AgentCodeInterpreter,
            ),
            ("codebuild:ListProjects", CriticalProbe::CodeBuildProjects),
            (
                "codebuild:BatchGetProjects",
                CriticalProbe::CodeBuildBatchGetProjects,
            ),
            (
                "dms:DescribeReplicationInstances",
                CriticalProbe::DmsReplicationInstances,
            ),
            ("elasticmapreduce:ListClusters", CriticalProbe::EmrClusters),
            (
                "elasticmapreduce:DescribeCluster",
                CriticalProbe::EmrCluster,
            ),
            (
                "elasticmapreduce:ListInstances",
                CriticalProbe::EmrInstances,
            ),
            (
                "elasticmapreduce:GetBlockPublicAccessConfiguration",
                CriticalProbe::EmrBlockPublicAccess,
            ),
            ("kafka:ListClustersV2", CriticalProbe::MskClusters),
            (
                "sagemaker:ListNotebookInstances",
                CriticalProbe::SageMakerNotebooks,
            ),
            (
                "sagemaker:DescribeNotebookInstance",
                CriticalProbe::SageMakerNotebook,
            ),
        ];
        for (action, expected) in actions {
            assert_eq!(CriticalProbe::of(action), Some(expected));
        }
        assert_eq!(CriticalProbe::of("unknown:Action"), None);
    }

    #[test]
    fn agent_browsers_page_size_matches_documented_cap_of_50() {
        assert_eq!(AGENT_BROWSERS_PAGE, 50);
        let req =
            agent_browsers_request("us-east-1", AGENT_BROWSERS_PAGE, Some("tok+1/2")).unwrap();
        assert_eq!(req.method, Method::POST);
        assert_eq!(
            req.url.as_str(),
            "https://bedrock-agentcore-control.us-east-1.amazonaws.com/browsers?maxResults=50&type=CUSTOM&nextToken=tok%2B1%2F2"
        );
        let probe_req = agent_browsers_request("us-east-1", PROBE_PAGE, None).unwrap();
        assert_eq!(probe_req.method, Method::POST);
        assert_eq!(
            probe_req.url.as_str(),
            "https://bedrock-agentcore-control.us-east-1.amazonaws.com/browsers?maxResults=1&type=CUSTOM"
        );
    }

    #[test]
    fn autoscaling_xml_parser_handles_true_false_omitted_and_rejects_malformed() {
        assert_eq!(
            build_describe_launch_configurations_form(
                Some(LAUNCH_CONFIGURATIONS_PAGE),
                None,
                Some("tok/1")
            ),
            "Action=DescribeLaunchConfigurations&Version=2011-01-01&MaxRecords=100&NextToken=tok%2F1"
        );
        assert_eq!(
            build_describe_launch_configurations_form(None, Some(&[PROBE_NAME]), None),
            format!(
                "Action=DescribeLaunchConfigurations&Version=2011-01-01&LaunchConfigurationNames.member.1={PROBE_NAME}"
            )
        );
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<DescribeLaunchConfigurationsResponse xmlns="http://autoscaling.amazonaws.com/doc/2011-01-01/">
  <DescribeLaunchConfigurationsResult>
    <LaunchConfigurations>
      <member>
        <LaunchConfigurationName>private-lc</LaunchConfigurationName>
        <AssociatePublicIpAddress>false</AssociatePublicIpAddress>
        <SecurityGroups><member>sg-111</member></SecurityGroups>
      </member>
      <member>
        <LaunchConfigurationName>public-lc</LaunchConfigurationName>
        <AssociatePublicIpAddress>true</AssociatePublicIpAddress>
        <SecurityGroups><member>sg-222</member><member>sg-333</member></SecurityGroups>
      </member>
      <member>
        <LaunchConfigurationName>omitted-lc</LaunchConfigurationName>
        <SecurityGroups/>
      </member>
    </LaunchConfigurations>
    <NextToken>page-2</NextToken>
  </DescribeLaunchConfigurationsResult>
</DescribeLaunchConfigurationsResponse>"#;
        let page = parse_describe_launch_configurations_xml(xml).unwrap();
        assert_eq!(page.next.as_deref(), Some("page-2"));
        assert_eq!(
            page.items,
            vec![
                LaunchConfiguration {
                    name: "private-lc".to_owned(),
                    associate_public_ip_address: Some(false),
                    security_groups: vec!["sg-111".to_owned()],
                },
                LaunchConfiguration {
                    name: "public-lc".to_owned(),
                    associate_public_ip_address: Some(true),
                    security_groups: vec!["sg-222".to_owned(), "sg-333".to_owned()],
                },
                LaunchConfiguration {
                    name: "omitted-lc".to_owned(),
                    associate_public_ip_address: None,
                    security_groups: Vec::new(),
                },
            ]
        );
        assert_eq!(
            parse_describe_launch_configurations_xml("<WrongRoot/>"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_describe_launch_configurations_xml(
                "<DescribeLaunchConfigurationsResponse><DescribeLaunchConfigurationsResult><LaunchConfigurations><member><LaunchConfigurationName>bad</LaunchConfigurationName><AssociatePublicIpAddress>maybe</AssociatePublicIpAddress></member></LaunchConfigurations></DescribeLaunchConfigurationsResult></DescribeLaunchConfigurationsResponse>"
            ),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn bedrock_agentcore_json_parsers_read_all_four_resources() {
        let runtimes = parse_agent_runtimes_page(&json!({
            "agentRuntimes": [{
                "agentRuntimeId": "support_agent-0123456789",
                "agentRuntimeName": "support-agent",
                "agentRuntimeVersion": "1"
            }],
            "nextToken": "rt-2"
        }))
        .unwrap();
        assert_eq!(runtimes.next.as_deref(), Some("rt-2"));
        assert_eq!(
            runtimes.items,
            vec![AgentRuntimeSummary {
                id: "support_agent-0123456789".to_owned(),
                name: "support-agent".to_owned(),
            }]
        );

        let runtime = parse_agent_runtime_details(&json!({
            "agentRuntimeId": "support_agent-0123456789",
            "agentRuntimeName": "support-agent",
            "agentRuntimeVersion": "2",
            "networkConfiguration": { "networkMode": "VPC" },
            "capacityProviderConfiguration": { "capacityProviderArn": "arn:aws:..." }
        }))
        .unwrap();
        assert_eq!(
            runtime,
            AgentRuntimeDetails {
                id: "support_agent-0123456789".to_owned(),
                name: "support-agent".to_owned(),
                version: "2".to_owned(),
                network_mode: Some("VPC".to_owned()),
                has_capacity_provider: true,
            }
        );

        let gateways = parse_agent_gateways_page(&json!({
            "items": [{ "gatewayId": "gw-0123456789", "name": "tools-gw" }]
        }))
        .unwrap();
        assert_eq!(
            gateways.items,
            vec![AgentGatewaySummary {
                id: "gw-0123456789".to_owned(),
                name: "tools-gw".to_owned(),
            }]
        );
        let gateway = parse_agent_gateway_details(&json!({
            "gatewayId": "gw-0123456789",
            "name": "tools-gw",
            "authorizerType": "AWS_IAM",
            "protocolType": "MCP",
            "gatewayUrl": "https://gw-0123456789.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
        }))
        .unwrap();
        assert_eq!(gateway.authorizer_type, "AWS_IAM");
        assert_eq!(gateway.protocol_type, "MCP");

        let browsers = parse_agent_browsers_page(&json!({
            "browserSummaries": [{ "browserId": "br_1-0123456789", "name": "custom-browser" }]
        }))
        .unwrap();
        assert_eq!(browsers.items.len(), 1);
        let browser = parse_agent_browser_details(&json!({
            "browserId": "br_1-0123456789",
            "name": "custom-browser",
            "networkConfiguration": { "networkMode": "VPC" }
        }))
        .unwrap();
        assert_eq!(browser.network_mode.as_deref(), Some("VPC"));

        let cis = parse_agent_code_interpreters_page(&json!({
            "codeInterpreterSummaries": [{ "codeInterpreterId": "ci_1-0123456789", "name": "custom-ci" }]
        }))
        .unwrap();
        assert_eq!(cis.items.len(), 1);
        let ci = parse_agent_code_interpreter_details(&json!({
            "codeInterpreterId": "ci_1-0123456789",
            "name": "custom-ci",
            "networkConfiguration": { "networkMode": "SANDBOX" }
        }))
        .unwrap();
        assert_eq!(ci.network_mode.as_deref(), Some("SANDBOX"));
    }

    #[tokio::test]
    async fn agentcore_error_classification_detects_unsupported_region_and_fails_closed_otherwise()
    {
        // Authoritative DNS NXDOMAIN while the Region's EC2 DNS resolves -> NotAvailableInRegion.
        let dns_err = AwsRequestError::transport(true);
        assert_eq!(
            classify_agentcore_error_with::<(), _, _>(&dns_err, || async { true }).await,
            Ok(RegionalService::NotAvailableInRegion)
        );
        // DNS NXDOMAIN when baseline EC2 DNS also fails (general DNS outage) -> fails closed.
        assert_eq!(
            classify_agentcore_error_with::<(), _, _>(&dns_err, || async { false }).await,
            Err(CallError::Unavailable)
        );
        // Non-DNS transport failure (timeout, TCP reset, TLS error) -> fails closed.
        let timeout_err = AwsRequestError::transport(false);
        assert_eq!(
            classify_agentcore_error_with::<(), _, _>(&timeout_err, || async { true }).await,
            Err(CallError::Unavailable)
        );
        // Documented UnsupportedRegionException HTTP error -> NotAvailableInRegion.
        let unsupported_http = AwsRequestError {
            http: AwsHttpError {
                status: 400,
                code: Some("UnsupportedRegionException".to_owned()),
            },
            message: Some("Service not supported in this region".to_owned()),
            dns_not_found: false,
        };
        assert_eq!(
            classify_agentcore_error_with::<(), _, _>(&unsupported_http, || async { false }).await,
            Ok(RegionalService::NotAvailableInRegion)
        );
        // Genuine IAM denial and throttling still fail closed.
        let denied = AwsRequestError {
            http: AwsHttpError {
                status: 403,
                code: Some("AccessDeniedException".to_owned()),
            },
            message: None,
            dns_not_found: false,
        };
        assert_eq!(
            classify_agentcore_error_with::<(), _, _>(&denied, || async { true }).await,
            Err(CallError::Denied)
        );
        let throttled = AwsRequestError {
            http: AwsHttpError {
                status: 429,
                code: Some("ThrottlingException".to_owned()),
            },
            message: None,
            dns_not_found: false,
        };
        assert_eq!(
            classify_agentcore_error_with::<(), _, _>(&throttled, || async { true }).await,
            Err(CallError::Throttled)
        );
        // Get* probe: ResourceNotFoundException -> Available(()), DNS NXDOMAIN in live Region -> NotAvailableInRegion.
        let not_found = AwsRequestError {
            http: AwsHttpError {
                status: 404,
                code: Some("ResourceNotFoundException".to_owned()),
            },
            message: None,
            dns_not_found: false,
        };
        assert_eq!(
            classify_agentcore_probe_error_with(&not_found, missing::AGENTCORE, || async { true })
                .await,
            Ok(RegionalService::Available(()))
        );
        assert_eq!(
            classify_agentcore_probe_error_with(&dns_err, missing::AGENTCORE, || async { true })
                .await,
            Ok(RegionalService::NotAvailableInRegion)
        );
        assert_eq!(
            classify_agentcore_probe_error_with(&denied, missing::AGENTCORE, || async { true })
                .await,
            Err(CallError::Denied)
        );
    }

    #[test]
    fn codebuild_batch_keeps_names_and_types_and_never_stores_values() {
        let names = parse_codebuild_project_names_page(&json!({
            "projects": ["deploy-app"],
            "nextToken": "cb-2"
        }))
        .unwrap();
        assert_eq!(names.items, vec!["deploy-app".to_owned()]);
        assert_eq!(names.next.as_deref(), Some("cb-2"));

        let batch = parse_codebuild_projects_batch(&json!({
            "projects": [{
                "name": "deploy-app",
                "environment": {
                    "type": "LINUX_CONTAINER",
                    "environmentVariables": [
                        {
                            "name": "AWS_ACCESS_KEY_ID",
                            "value": "AKIAIOSFODNN7EXAMPLE",
                            "type": "PLAINTEXT"
                        },
                        {
                            "name": "AWS_SECRET_ACCESS_KEY",
                            "value": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                            "type": "SECRETS_MANAGER"
                        },
                        {
                            "name": "AWS_ACCESS_KEY_ID",
                            "value": "ANOTHERSECRET"
                        }
                    ]
                }
            }],
            "projectsNotFound": ["gone-project"]
        }))
        .unwrap();
        let serialized = format!("{batch:?}");
        assert!(!serialized.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!serialized.contains("wJalrXUtnFEMI"));
        assert!(!serialized.contains("ANOTHERSECRET"));
        assert_eq!(batch.projects.len(), 1);
        assert_eq!(batch.projects_not_found, vec!["gone-project".to_owned()]);
        assert_eq!(
            batch.projects[0].environment_variables,
            Some(vec![
                CodeBuildEnvVar {
                    name: "AWS_ACCESS_KEY_ID".to_owned(),
                    var_type: Some("PLAINTEXT".to_owned()),
                },
                CodeBuildEnvVar {
                    name: "AWS_SECRET_ACCESS_KEY".to_owned(),
                    var_type: Some("SECRETS_MANAGER".to_owned()),
                },
                CodeBuildEnvVar {
                    name: "AWS_ACCESS_KEY_ID".to_owned(),
                    var_type: None,
                },
            ])
        );
    }

    #[test]
    fn dms_parser_preserves_omitted_publicly_accessible_as_none() {
        let page = parse_dms_replication_instances_page(&json!({
            "ReplicationInstances": [
                {
                    "ReplicationInstanceIdentifier": "private-dms",
                    "ReplicationInstanceClass": "dms.t3.medium",
                    "ReplicationInstanceStatus": "available",
                    "PubliclyAccessible": false,
                    "ReplicationSubnetGroup": { "VpcId": "vpc-111" },
                    "VpcSecurityGroups": [{ "VpcSecurityGroupId": "sg-111" }]
                },
                {
                    "ReplicationInstanceIdentifier": "omitted-dms"
                }
            ],
            "Marker": "dms-2"
        }))
        .unwrap();
        assert_eq!(page.next.as_deref(), Some("dms-2"));
        assert_eq!(page.items[0].publicly_accessible, Some(false));
        assert_eq!(page.items[0].vpc_id.as_deref(), Some("vpc-111"));
        assert_eq!(page.items[0].security_groups, vec!["sg-111".to_owned()]);
        assert_eq!(page.items[1].id, "omitted-dms");
        assert_eq!(page.items[1].publicly_accessible, None);

        assert_eq!(
            sigv4::http_granted_or_not_found(
                &AwsHttpError {
                    status: 400,
                    code: Some("ResourceNotFoundFault".to_owned()),
                },
                missing::DMS_REPLICATION_INSTANCE
            ),
            Ok(())
        );
    }

    #[test]
    fn emr_parsers_read_clusters_instances_and_bpa_while_dropping_creator_arn() {
        let clusters = parse_emr_clusters_page(&json!({
            "Clusters": [{ "Id": "j-1111111111111", "Name": "analytics" }],
            "Marker": "emr-2"
        }))
        .unwrap();
        assert_eq!(clusters.next.as_deref(), Some("emr-2"));
        assert_eq!(
            clusters.items,
            vec![EmrClusterSummary {
                id: "j-1111111111111".to_owned(),
                name: Some("analytics".to_owned()),
            }]
        );

        let details = parse_emr_cluster_details(&json!({
            "Cluster": { "InstanceCollectionType": "INSTANCE_FLEET" }
        }))
        .unwrap();
        assert_eq!(
            details,
            EmrClusterDetails {
                instance_collection_type: Some("INSTANCE_FLEET".to_owned()),
            }
        );

        assert_eq!(
            emr_list_instances_payload("j-1", EmrInstanceCollection::InstanceGroup, None),
            json!({ "ClusterId": "j-1", "InstanceGroupTypes": ["MASTER"] })
        );
        assert_eq!(
            emr_list_instances_payload("j-1", EmrInstanceCollection::InstanceFleet, Some("m1")),
            json!({ "ClusterId": "j-1", "InstanceFleetType": "MASTER", "Marker": "m1" })
        );

        let instances = parse_emr_instances_page(&json!({
            "Instances": [{
                "Id": "ci-1",
                "Ec2InstanceId": "i-0emr123",
                "PublicIpAddress": "198.51.100.7",
                "Status": { "State": "RUNNING" }
            }]
        }))
        .unwrap();
        assert_eq!(
            instances.items,
            vec![EmrInstance {
                id: "i-0emr123".to_owned(),
                public_ip_address: Some("198.51.100.7".to_owned()),
                state: Some("RUNNING".to_owned()),
            }]
        );

        let parsed = parse_emr_block_public_access(&json!({
            "BlockPublicAccessConfiguration": {
                "BlockPublicSecurityGroupRules": true,
                "PermittedPublicSecurityGroupRuleRanges": [{ "MinRange": 22, "MaxRange": 22 }]
            },
            "BlockPublicAccessConfigurationMetadata": {
                "CreationDateTime": 1_700_000_000,
                "CreatedByArn": "arn:aws:iam::111122223333:role/Admin"
            }
        }))
        .unwrap();
        assert!(parsed.has_configuration);
        assert_eq!(parsed.block_public_security_group_rules, Some(true));
        assert_eq!(
            parsed.permitted_ranges,
            vec![EmrPortRange {
                min_range: Some(22),
                max_range: Some(22),
            }]
        );
        assert!(!format!("{parsed:?}").contains("111122223333"));
    }

    #[test]
    fn msk_clusters_listing_reads_provisioned_and_serverless_and_classifies_forbidden() {
        assert_eq!(
            msk_clusters_url("us-east-1", MSK_CLUSTERS_PAGE, None, Some("page-2"))
                .unwrap()
                .as_str(),
            "https://kafka.us-east-1.amazonaws.com/api/v2/clusters?maxResults=100&nextToken=page-2"
        );
        let page = parse_msk_clusters_page(&json!({
            "clusterInfoList": [
                {
                    "clusterName": "events",
                    "clusterType": "PROVISIONED",
                    "provisioned": {
                        "brokerNodeGroupInfo": {
                            "securityGroups": ["sg-123"],
                            "connectivityInfo": {
                                "publicAccess": { "type": "SERVICE_PROVIDED_EIPS" }
                            }
                        }
                    }
                },
                {
                    "clusterName": "serverless-bus",
                    "clusterType": "SERVERLESS"
                }
            ],
            "nextToken": "page-2"
        }))
        .unwrap();
        assert_eq!(page.next.as_deref(), Some("page-2"));
        assert_eq!(
            page.items,
            vec![
                MskCluster {
                    name: "events".to_owned(),
                    cluster_type: Some("PROVISIONED".to_owned()),
                    public_access_type: Some("SERVICE_PROVIDED_EIPS".to_owned()),
                    security_groups: vec!["sg-123".to_owned()],
                },
                MskCluster {
                    name: "serverless-bus".to_owned(),
                    cluster_type: Some("SERVERLESS".to_owned()),
                    public_access_type: None,
                    security_groups: Vec::new(),
                },
            ]
        );

        assert_eq!(
            sigv4::classify_http_error(403, Some("ForbiddenException")),
            CallError::Denied
        );
        assert_eq!(
            sigv4::classify_http_error(401, Some("UnauthorizedException")),
            CallError::Denied
        );
    }

    #[test]
    fn sagemaker_notebook_probe_and_details_classify_strictly() {
        assert_eq!(
            service_url("api.sagemaker", "us-east-1", "/")
                .unwrap()
                .as_str(),
            "https://api.sagemaker.us-east-1.amazonaws.com/"
        );
        let list = parse_sagemaker_notebooks_page(&json!({
            "NotebookInstances": [{ "NotebookInstanceName": "nb-1" }],
            "NextToken": "sm-2"
        }))
        .unwrap();
        assert_eq!(list.items, vec!["nb-1".to_owned()]);
        assert_eq!(list.next.as_deref(), Some("sm-2"));

        let details = parse_sagemaker_notebook_details(
            "nb-1",
            &json!({
                "NotebookInstanceName": "nb-1",
                "DirectInternetAccess": "Disabled"
            }),
        )
        .unwrap();
        assert_eq!(
            details,
            SageMakerNotebookDetails {
                name: "nb-1".to_owned(),
                direct_internet_access: Some("Disabled".to_owned()),
            }
        );

        let record_not_found = AwsRequestError {
            http: AwsHttpError {
                status: 400,
                code: Some("ValidationException".to_owned()),
            },
            message: Some("RecordNotFound".to_owned()),
            dns_not_found: false,
        };
        assert_eq!(sagemaker_notebook_probe_result(&record_not_found), Ok(()));

        let resource_not_found = AwsRequestError {
            http: AwsHttpError {
                status: 400,
                code: Some("ResourceNotFound".to_owned()),
            },
            message: None,
            dns_not_found: false,
        };
        assert_eq!(sagemaker_notebook_probe_result(&resource_not_found), Ok(()));

        let bad_validation = AwsRequestError {
            http: AwsHttpError {
                status: 400,
                code: Some("ValidationException".to_owned()),
            },
            message: Some("Invalid notebook name".to_owned()),
            dns_not_found: false,
        };
        assert_eq!(
            sagemaker_notebook_probe_result(&bad_validation),
            Err(CallError::Unavailable)
        );

        let denied = AwsRequestError {
            http: AwsHttpError {
                status: 403,
                code: Some("AccessDeniedException".to_owned()),
            },
            message: Some("RecordNotFound".to_owned()),
            dns_not_found: false,
        };
        assert_eq!(
            sagemaker_notebook_probe_result(&denied),
            Err(CallError::Denied)
        );
    }

    #[test]
    fn sigv4_signs_all_seven_critical_services_across_partitions() {
        use super::sigv4::{SignInput, SigningCredentials, sign_headers, test_signing_time};

        let creds = SigningCredentials {
            access_key_id: "TESTACCESSKEY".to_owned(),
            secret_access_key: "test-secret-key-for-unit-test".to_owned(),
            session_token: Some("test-session-token".to_owned()),
        };
        let now = test_signing_time();

        // Pin all 8 Amazon Bedrock AgentCore Control Plane operations (HTTP method and exact
        // `requestUri` path, including trailing `/` where declared) against AWS botocore service
        // model `botocore/data/bedrock-agentcore-control/2023-06-05/service-2.json`
        // (model format `2.0`, `apiVersion` `2023-06-05`, `uid`
        // `bedrock-agentcore-control-2023-06-05`).
        let agentcore_requests = [
            (
                "ListAgentRuntimes",
                agent_runtimes_request("us-east-1", AGENT_RUNTIMES_PAGE, Some("a b+c")).unwrap(),
                Method::POST,
                "/runtimes/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/runtimes/?maxResults=100&nextToken=a%20b%2Bc",
            ),
            (
                "GetAgentRuntime",
                agent_runtime_request("us-east-1", "support_agent-0123456789").unwrap(),
                Method::GET,
                "/runtimes/support_agent-0123456789/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/runtimes/support_agent-0123456789/",
            ),
            (
                "ListGateways",
                agent_gateways_request("us-east-1", AGENT_GATEWAYS_PAGE, Some("gw+1")).unwrap(),
                Method::GET,
                "/gateways/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/gateways/?maxResults=1000&nextToken=gw%2B1",
            ),
            (
                "GetGateway",
                agent_gateway_request("us-east-1", "tools-gw-0123456789").unwrap(),
                Method::GET,
                "/gateways/tools-gw-0123456789/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/gateways/tools-gw-0123456789/",
            ),
            (
                "ListBrowsers",
                agent_browsers_request("us-east-1", AGENT_BROWSERS_PAGE, Some("a b+c")).unwrap(),
                Method::POST,
                "/browsers",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/browsers?maxResults=50&type=CUSTOM&nextToken=a%20b%2Bc",
            ),
            (
                "GetBrowser",
                agent_browser_request("us-east-1", "br_1-0123456789").unwrap(),
                Method::GET,
                "/browsers/br_1-0123456789",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/browsers/br_1-0123456789",
            ),
            (
                "ListCodeInterpreters",
                agent_code_interpreters_request(
                    "us-east-1",
                    AGENT_CODE_INTERPRETERS_PAGE,
                    Some("ci/2"),
                )
                .unwrap(),
                Method::POST,
                "/code-interpreters",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/code-interpreters?maxResults=100&type=CUSTOM&nextToken=ci%2F2",
            ),
            (
                "GetCodeInterpreter",
                agent_code_interpreter_request("us-east-1", "ci_1-0123456789").unwrap(),
                Method::GET,
                "/code-interpreters/ci_1-0123456789",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/code-interpreters/ci_1-0123456789",
            ),
        ];
        assert_eq!(agentcore_requests.len(), AGENTCORE_ROUTES.len());
        for (op_name, req, expected_method, expected_path, expected_url) in &agentcore_requests {
            assert_eq!(&req.method, expected_method, "{op_name} method");
            assert_eq!(req.url.path(), *expected_path, "{op_name} path");
            assert_eq!(req.url.as_str(), *expected_url, "{op_name} url");
            let agent_headers = sign_headers(
                &SignInput {
                    method: req.method.as_str(),
                    url: &req.url,
                    region: "us-east-1",
                    service: AGENTCORE_SERVICE,
                    body: b"",
                    extra_headers: &[],
                },
                &creds,
                now,
            )
            .unwrap();
            let auth = agent_headers["authorization"].to_str().unwrap();
            assert!(
                auth.starts_with(
                    "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20261211/us-east-1/bedrock-agentcore/aws4_request,"
                ),
                "{op_name}: {auth}"
            );
        }

        // SigV4 canonical URI must commit the trailing slash so `/runtimes/` and `/runtimes`
        // produce distinct signatures.
        let runtimes_with_slash = &agentcore_requests[0].1;
        let runtimes_without_slash = Url::parse(
            "https://bedrock-agentcore-control.us-east-1.amazonaws.com/runtimes?maxResults=100&nextToken=a%20b%2Bc",
        )
        .unwrap();
        let signed_with_slash = sign_headers(
            &SignInput {
                method: runtimes_with_slash.method.as_str(),
                url: &runtimes_with_slash.url,
                region: "us-east-1",
                service: AGENTCORE_SERVICE,
                body: b"",
                extra_headers: &[],
            },
            &creds,
            now,
        )
        .unwrap();
        let signed_without_slash = sign_headers(
            &SignInput {
                method: "POST",
                url: &runtimes_without_slash,
                region: "us-east-1",
                service: AGENTCORE_SERVICE,
                body: b"",
                extra_headers: &[],
            },
            &creds,
            now,
        )
        .unwrap();
        assert_ne!(
            signed_with_slash["authorization"], signed_without_slash["authorization"],
            "SigV4 canonical URI must distinguish trailing-slash routes"
        );

        // Pin all 8 Verify-connection permission probes against the same service model routes.
        let agentcore_probes = [
            (
                CriticalProbe::AgentRuntimes,
                Method::POST,
                "/runtimes/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/runtimes/?maxResults=1",
                &[][..],
            ),
            (
                CriticalProbe::AgentRuntime,
                Method::GET,
                "/runtimes/oc_permission_probe-0000000000/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/runtimes/oc_permission_probe-0000000000/",
                missing::AGENTCORE,
            ),
            (
                CriticalProbe::AgentGateways,
                Method::GET,
                "/gateways/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/gateways/?maxResults=1",
                &[][..],
            ),
            (
                CriticalProbe::AgentGateway,
                Method::GET,
                "/gateways/oc-permission-probe-0000000000/",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/gateways/oc-permission-probe-0000000000/",
                missing::AGENTCORE,
            ),
            (
                CriticalProbe::AgentBrowsers,
                Method::POST,
                "/browsers",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/browsers?maxResults=1&type=CUSTOM",
                &[][..],
            ),
            (
                CriticalProbe::AgentBrowser,
                Method::GET,
                "/browsers/oc_permission_probe-0000000000",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/browsers/oc_permission_probe-0000000000",
                missing::AGENTCORE,
            ),
            (
                CriticalProbe::AgentCodeInterpreters,
                Method::POST,
                "/code-interpreters",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/code-interpreters?maxResults=1&type=CUSTOM",
                &[][..],
            ),
            (
                CriticalProbe::AgentCodeInterpreter,
                Method::GET,
                "/code-interpreters/oc_permission_probe-0000000000",
                "https://bedrock-agentcore-control.us-east-1.amazonaws.com/code-interpreters/oc_permission_probe-0000000000",
                missing::AGENTCORE,
            ),
        ];
        for (probe, expected_method, expected_path, expected_url, expected_missing) in
            agentcore_probes
        {
            let (req, not_found) = agentcore_probe_request(probe, "us-east-1").unwrap();
            assert_eq!(req.method, expected_method, "{probe:?} method");
            assert_eq!(req.url.path(), expected_path, "{probe:?} path");
            assert_eq!(req.url.as_str(), expected_url, "{probe:?} url");
            assert_eq!(not_found, expected_missing, "{probe:?} not_found");
        }
        assert_eq!(
            agent_runtime_request("us-east-1", "id/1")
                .unwrap()
                .url
                .path(),
            "/runtimes/id%2F1/"
        );
        assert_eq!(
            agent_runtime_request("us-east-1", "   "),
            Err(CallError::Unavailable)
        );

        let sm_url = service_url("api.sagemaker", "eusc-de-east-1", "/").unwrap();
        assert_eq!(
            sm_url.as_str(),
            "https://api.sagemaker.eusc-de-east-1.amazonaws.eu/"
        );
        let sm_target = format!("{SAGEMAKER_TARGET_PREFIX}.ListNotebookInstances");
        let sm_headers = sign_headers(
            &SignInput {
                method: "POST",
                url: &sm_url,
                region: "eusc-de-east-1",
                service: SAGEMAKER_SERVICE,
                body: br#"{"MaxResults":100}"#,
                extra_headers: &[("content-type", AMZ_JSON_1_1), ("x-amz-target", &sm_target)],
            },
            &creds,
            now,
        )
        .unwrap();
        assert_eq!(
            sm_headers["x-amz-target"].to_str().unwrap(),
            "SageMaker.ListNotebookInstances"
        );
        assert!(sm_headers["authorization"]
            .to_str()
            .unwrap()
            .starts_with(
                "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20261211/eusc-de-east-1/sagemaker/aws4_request,"
            ));

        let cases = [
            (
                "POST",
                autoscaling_url("us-gov-west-1").unwrap(),
                "us-gov-west-1",
                AUTOSCALING_SERVICE,
            ),
            (
                "POST",
                service_url("codebuild", "us-east-1", "/").unwrap(),
                "us-east-1",
                CODEBUILD_SERVICE,
            ),
            (
                "POST",
                service_url("dms", "cn-north-1", "/").unwrap(),
                "cn-north-1",
                DMS_SERVICE,
            ),
            (
                "POST",
                service_url("elasticmapreduce", "us-west-2", "/").unwrap(),
                "us-west-2",
                EMR_SERVICE,
            ),
            (
                "GET",
                msk_clusters_url("eu-west-1", MSK_CLUSTERS_PAGE, None, None).unwrap(),
                "eu-west-1",
                MSK_SERVICE,
            ),
        ];
        for (method, url, region, service) in cases {
            let headers = sign_headers(
                &SignInput {
                    method,
                    url: &url,
                    region,
                    service,
                    body: b"",
                    extra_headers: &[],
                },
                &creds,
                now,
            )
            .unwrap();
            let auth = headers["authorization"].to_str().unwrap();
            assert!(
                auth.starts_with(&format!(
                    "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20261211/{region}/{service}/aws4_request,"
                )),
                "{service}: {auth}"
            );
        }
    }
}
