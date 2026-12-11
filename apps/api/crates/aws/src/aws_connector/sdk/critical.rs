//! Live AWS SDK reads and harmless permission probes for the remaining critical AWS checks:
//! - EC2 Auto Scaling launch configurations (`autoscaling:DescribeLaunchConfigurations`)
//! - Amazon Bedrock AgentCore runtimes, gateways, custom browsers, and custom code interpreters
//!   (`bedrock-agentcore:*`)
//! - AWS CodeBuild projects (`codebuild:ListProjects`, `codebuild:BatchGetProjects`)
//! - AWS DMS replication instances (`dms:DescribeReplicationInstances`)
//! - Amazon EMR clusters, primary nodes, and block public access (`elasticmapreduce:*`)
//! - Amazon MSK clusters (`kafka:ListClustersV2`)
//! - Amazon SageMaker notebook instances (`sagemaker:ListNotebookInstances`,
//!   `sagemaker:DescribeNotebookInstance`)

use aws_config::SdkConfig;
use aws_sdk_autoscaling::operation::describe_launch_configurations::{
    DescribeLaunchConfigurationsOutput, builders::DescribeLaunchConfigurationsFluentBuilder,
};
use aws_sdk_bedrockagentcorecontrol::{
    operation::{
        get_agent_runtime::{GetAgentRuntimeOutput, builders::GetAgentRuntimeFluentBuilder},
        get_browser::{GetBrowserOutput, builders::GetBrowserFluentBuilder},
        get_code_interpreter::{
            GetCodeInterpreterOutput, builders::GetCodeInterpreterFluentBuilder,
        },
        get_gateway::{GetGatewayOutput, builders::GetGatewayFluentBuilder},
        list_agent_runtimes::{ListAgentRuntimesOutput, builders::ListAgentRuntimesFluentBuilder},
        list_browsers::{ListBrowsersOutput, builders::ListBrowsersFluentBuilder},
        list_code_interpreters::{
            ListCodeInterpretersOutput, builders::ListCodeInterpretersFluentBuilder,
        },
        list_gateways::{ListGatewaysOutput, builders::ListGatewaysFluentBuilder},
    },
    types::ResourceType,
};
use aws_sdk_codebuild::operation::{
    batch_get_projects::{BatchGetProjectsOutput, builders::BatchGetProjectsFluentBuilder},
    list_projects::{ListProjectsOutput, builders::ListProjectsFluentBuilder},
};
use aws_sdk_databasemigration::{
    operation::describe_replication_instances::{
        DescribeReplicationInstancesOutput, builders::DescribeReplicationInstancesFluentBuilder,
    },
    types::Filter as DmsFilter,
};
use aws_sdk_emr::{
    operation::{
        describe_cluster::{DescribeClusterOutput, builders::DescribeClusterFluentBuilder},
        get_block_public_access_configuration::GetBlockPublicAccessConfigurationOutput,
        list_clusters::{ListClustersOutput, builders::ListClustersFluentBuilder},
        list_instances::{ListInstancesOutput, builders::ListInstancesFluentBuilder},
    },
    types::{ClusterState, InstanceFleetType, InstanceGroupType},
};
use aws_sdk_kafka::operation::list_clusters_v2::{
    ListClustersV2Output, builders::ListClustersV2FluentBuilder,
};
use aws_sdk_sagemaker::operation::{
    describe_notebook_instance::{
        DescribeNotebookInstanceOutput, builders::DescribeNotebookInstanceFluentBuilder,
    },
    list_notebook_instances::{
        ListNotebookInstancesOutput, builders::ListNotebookInstancesFluentBuilder,
    },
};
use aws_sdk_sts::error::ProvideErrorMetadata;
use chrono::DateTime;

use super::{
    PROBE_NAME, Session, classify, named, next_page,
    resources::{PROBE_PAGE, granted_or_not_found},
};
use crate::aws_connector::source::{
    AgentBrowserDetails, AgentBrowserSummary, AgentCodeInterpreterDetails,
    AgentCodeInterpreterSummary, AgentGatewayDetails, AgentGatewaySummary, AgentRuntimeDetails,
    AgentRuntimeSummary, CallError, CodeBuildBatch, CodeBuildEnvVar, CodeBuildProject,
    DmsReplicationInstance, EmrBlockPublicAccess, EmrClusterDetails, EmrClusterSummary,
    EmrInstance, EmrInstanceCollection, EmrPortRange, LaunchConfiguration, MskCluster, Page,
    SageMakerNotebookDetails,
};

/// Largest page size documented for `autoscaling:DescribeLaunchConfigurations` (`MaxRecords`:
/// default 50, max 100).
/// https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DescribeLaunchConfigurations.html
const LAUNCH_CONFIGURATIONS_PAGE: i32 = 100;

/// Largest page size documented for `bedrock-agentcore:ListAgentRuntimes` (`maxResults`: 1..=100).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListAgentRuntimes.html
const AGENT_RUNTIMES_PAGE: i32 = 100;

/// Largest page size documented for `bedrock-agentcore:ListGateways` (`maxResults`: 1..=1000).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListGateways.html
const AGENT_GATEWAYS_PAGE: i32 = 1000;

/// Largest page size documented for `bedrock-agentcore:ListBrowsers` (`maxResults`: 1..=100).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListBrowsers.html
const AGENT_BROWSERS_PAGE: i32 = 100;

/// Largest page size documented for `bedrock-agentcore:ListCodeInterpreters`
/// (`maxResults`: 1..=100).
/// https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListCodeInterpreters.html
const AGENT_CODE_INTERPRETERS_PAGE: i32 = 100;

/// Largest page size documented for `dms:DescribeReplicationInstances` (`MaxRecords`: 20..=100).
/// https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeReplicationInstances.html
const DMS_REPLICATION_INSTANCES_PAGE: i32 = 100;

/// Largest page size documented for `kafka:ListClustersV2` (`MaxResults`: 1..=100).
/// https://docs.aws.amazon.com/cli/latest/reference/kafka/list-clusters-v2.html
const MSK_CLUSTERS_PAGE: i32 = 100;

/// Largest page size documented for `sagemaker:ListNotebookInstances` (`MaxResults`: 1..=100).
/// https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListNotebookInstances.html
const SAGEMAKER_NOTEBOOKS_PAGE: i32 = 100;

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

fn non_empty_trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn clean_ids(ids: &[String]) -> Vec<String> {
    ids.iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

// ---------------------------------------------------------------------------
// EC2 Auto Scaling launch configurations
// ---------------------------------------------------------------------------

fn launch_configurations_page(
    client: &aws_sdk_autoscaling::Client,
    token: Option<String>,
) -> DescribeLaunchConfigurationsFluentBuilder {
    client
        .describe_launch_configurations()
        .max_records(LAUNCH_CONFIGURATIONS_PAGE)
        .set_next_token(token)
}

fn launch_configurations_probe(
    client: &aws_sdk_autoscaling::Client,
) -> DescribeLaunchConfigurationsFluentBuilder {
    client
        .describe_launch_configurations()
        .launch_configuration_names(PROBE_NAME)
}

fn launch_configurations_listing(
    output: &DescribeLaunchConfigurationsOutput,
) -> Result<Page<LaunchConfiguration>, CallError> {
    Ok(Page {
        items: output
            .launch_configurations()
            .iter()
            .map(|cfg| {
                Ok(LaunchConfiguration {
                    name: named(cfg.launch_configuration_name())?,
                    associate_public_ip_address: cfg.associate_public_ip_address(),
                    security_groups: clean_ids(cfg.security_groups()),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn launch_configurations(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<LaunchConfiguration>, CallError> {
    let output = launch_configurations_page(&aws_sdk_autoscaling::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    launch_configurations_listing(&output)
}

// ---------------------------------------------------------------------------
// Amazon Bedrock AgentCore Control Plane
// ---------------------------------------------------------------------------

fn agent_runtimes_page(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    token: Option<String>,
) -> ListAgentRuntimesFluentBuilder {
    client
        .list_agent_runtimes()
        .max_results(AGENT_RUNTIMES_PAGE)
        .set_next_token(token)
}

fn agent_runtimes_probe(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
) -> ListAgentRuntimesFluentBuilder {
    client.list_agent_runtimes().max_results(PROBE_PAGE)
}

fn agent_runtimes_listing(
    output: &ListAgentRuntimesOutput,
) -> Result<Page<AgentRuntimeSummary>, CallError> {
    Ok(Page {
        items: output
            .agent_runtimes()
            .iter()
            .map(|rt| {
                Ok(AgentRuntimeSummary {
                    id: named(Some(rt.agent_runtime_id()))?,
                    name: named(Some(rt.agent_runtime_name()))?,
                    version: rt.agent_runtime_version().trim().to_owned(),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn agent_runtimes(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<AgentRuntimeSummary>, CallError> {
    let output = agent_runtimes_page(&aws_sdk_bedrockagentcorecontrol::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    agent_runtimes_listing(&output)
}

fn agent_runtime_read(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    runtime_id: &str,
) -> GetAgentRuntimeFluentBuilder {
    client.get_agent_runtime().agent_runtime_id(runtime_id)
}

fn agent_runtime_details(output: &GetAgentRuntimeOutput) -> Result<AgentRuntimeDetails, CallError> {
    let net = output.network_configuration();
    let vpc = net.and_then(|cfg| cfg.network_mode_config());
    Ok(AgentRuntimeDetails {
        id: named(Some(output.agent_runtime_id()))?,
        name: named(Some(output.agent_runtime_name()))?,
        version: output.agent_runtime_version().trim().to_owned(),
        network_mode: net.map(|cfg| cfg.network_mode().as_str().to_owned()),
        subnets: vpc.map(|v| clean_ids(v.subnets())).unwrap_or_default(),
        security_groups: vpc
            .map(|v| clean_ids(v.security_groups()))
            .unwrap_or_default(),
        has_capacity_provider: output.capacity_provider_configuration().is_some(),
    })
}

pub(super) async fn agent_runtime(
    config: &SdkConfig,
    runtime_id: &str,
) -> Result<AgentRuntimeDetails, CallError> {
    let output = agent_runtime_read(
        &aws_sdk_bedrockagentcorecontrol::Client::new(config),
        runtime_id,
    )
    .send()
    .await
    .map_err(|error| classify(&error))?;
    agent_runtime_details(&output)
}

fn agent_gateways_page(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    token: Option<String>,
) -> ListGatewaysFluentBuilder {
    client
        .list_gateways()
        .max_results(AGENT_GATEWAYS_PAGE)
        .set_next_token(token)
}

fn agent_gateways_probe(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
) -> ListGatewaysFluentBuilder {
    client.list_gateways().max_results(PROBE_PAGE)
}

fn agent_gateways_listing(
    output: &ListGatewaysOutput,
) -> Result<Page<AgentGatewaySummary>, CallError> {
    Ok(Page {
        items: output
            .items()
            .iter()
            .map(|gw| {
                Ok(AgentGatewaySummary {
                    id: named(Some(gw.gateway_id()))?,
                    name: named(Some(gw.name()))?,
                    authorizer_type: gw.authorizer_type().as_str().to_owned(),
                    protocol_type: gw.protocol_type().as_str().to_owned(),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn agent_gateways(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<AgentGatewaySummary>, CallError> {
    let output = agent_gateways_page(&aws_sdk_bedrockagentcorecontrol::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    agent_gateways_listing(&output)
}

fn agent_gateway_read(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    gateway_id: &str,
) -> GetGatewayFluentBuilder {
    client.get_gateway().gateway_identifier(gateway_id)
}

fn agent_gateway_details(output: &GetGatewayOutput) -> Result<AgentGatewayDetails, CallError> {
    Ok(AgentGatewayDetails {
        id: named(Some(output.gateway_id()))?,
        name: named(Some(output.name()))?,
        authorizer_type: output.authorizer_type().as_str().to_owned(),
        protocol_type: output.protocol_type().as_str().to_owned(),
        gateway_url: non_empty_trimmed(output.gateway_url()),
    })
}

pub(super) async fn agent_gateway(
    config: &SdkConfig,
    gateway_id: &str,
) -> Result<AgentGatewayDetails, CallError> {
    let output = agent_gateway_read(
        &aws_sdk_bedrockagentcorecontrol::Client::new(config),
        gateway_id,
    )
    .send()
    .await
    .map_err(|error| classify(&error))?;
    agent_gateway_details(&output)
}

fn agent_browsers_page(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    token: Option<String>,
) -> ListBrowsersFluentBuilder {
    client
        .list_browsers()
        .r#type(ResourceType::Custom)
        .max_results(AGENT_BROWSERS_PAGE)
        .set_next_token(token)
}

fn agent_browsers_probe(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
) -> ListBrowsersFluentBuilder {
    client
        .list_browsers()
        .r#type(ResourceType::Custom)
        .max_results(PROBE_PAGE)
}

fn agent_browsers_listing(
    output: &ListBrowsersOutput,
) -> Result<Page<AgentBrowserSummary>, CallError> {
    Ok(Page {
        items: output
            .browser_summaries()
            .iter()
            .map(|browser| {
                Ok(AgentBrowserSummary {
                    id: named(Some(browser.browser_id()))?,
                    name: non_empty_trimmed(browser.name()),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn agent_browsers(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<AgentBrowserSummary>, CallError> {
    let output = agent_browsers_page(&aws_sdk_bedrockagentcorecontrol::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    agent_browsers_listing(&output)
}

fn agent_browser_read(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    browser_id: &str,
) -> GetBrowserFluentBuilder {
    client.get_browser().browser_id(browser_id)
}

fn agent_browser_details(output: &GetBrowserOutput) -> Result<AgentBrowserDetails, CallError> {
    let net = output.network_configuration();
    let vpc = net.and_then(|cfg| cfg.vpc_config());
    Ok(AgentBrowserDetails {
        id: named(Some(output.browser_id()))?,
        name: named(Some(output.name()))?,
        network_mode: net.map(|cfg| cfg.network_mode().as_str().to_owned()),
        subnets: vpc.map(|v| clean_ids(v.subnets())).unwrap_or_default(),
        security_groups: vpc
            .map(|v| clean_ids(v.security_groups()))
            .unwrap_or_default(),
    })
}

pub(super) async fn agent_browser(
    config: &SdkConfig,
    browser_id: &str,
) -> Result<AgentBrowserDetails, CallError> {
    let output = agent_browser_read(
        &aws_sdk_bedrockagentcorecontrol::Client::new(config),
        browser_id,
    )
    .send()
    .await
    .map_err(|error| classify(&error))?;
    agent_browser_details(&output)
}

fn agent_code_interpreters_page(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    token: Option<String>,
) -> ListCodeInterpretersFluentBuilder {
    client
        .list_code_interpreters()
        .r#type(ResourceType::Custom)
        .max_results(AGENT_CODE_INTERPRETERS_PAGE)
        .set_next_token(token)
}

fn agent_code_interpreters_probe(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
) -> ListCodeInterpretersFluentBuilder {
    client
        .list_code_interpreters()
        .r#type(ResourceType::Custom)
        .max_results(PROBE_PAGE)
}

fn agent_code_interpreters_listing(
    output: &ListCodeInterpretersOutput,
) -> Result<Page<AgentCodeInterpreterSummary>, CallError> {
    Ok(Page {
        items: output
            .code_interpreter_summaries()
            .iter()
            .map(|ci| {
                Ok(AgentCodeInterpreterSummary {
                    id: named(Some(ci.code_interpreter_id()))?,
                    name: non_empty_trimmed(ci.name()),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn agent_code_interpreters(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<AgentCodeInterpreterSummary>, CallError> {
    let output =
        agent_code_interpreters_page(&aws_sdk_bedrockagentcorecontrol::Client::new(config), token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
    agent_code_interpreters_listing(&output)
}

fn agent_code_interpreter_read(
    client: &aws_sdk_bedrockagentcorecontrol::Client,
    code_interpreter_id: &str,
) -> GetCodeInterpreterFluentBuilder {
    client
        .get_code_interpreter()
        .code_interpreter_id(code_interpreter_id)
}

fn agent_code_interpreter_details(
    output: &GetCodeInterpreterOutput,
) -> Result<AgentCodeInterpreterDetails, CallError> {
    let net = output.network_configuration();
    let vpc = net.and_then(|cfg| cfg.vpc_config());
    Ok(AgentCodeInterpreterDetails {
        id: named(Some(output.code_interpreter_id()))?,
        name: named(Some(output.name()))?,
        network_mode: net.map(|cfg| cfg.network_mode().as_str().to_owned()),
        subnets: vpc.map(|v| clean_ids(v.subnets())).unwrap_or_default(),
        security_groups: vpc
            .map(|v| clean_ids(v.security_groups()))
            .unwrap_or_default(),
    })
}

pub(super) async fn agent_code_interpreter(
    config: &SdkConfig,
    code_interpreter_id: &str,
) -> Result<AgentCodeInterpreterDetails, CallError> {
    let output = agent_code_interpreter_read(
        &aws_sdk_bedrockagentcorecontrol::Client::new(config),
        code_interpreter_id,
    )
    .send()
    .await
    .map_err(|error| classify(&error))?;
    agent_code_interpreter_details(&output)
}

// ---------------------------------------------------------------------------
// AWS CodeBuild projects
// ---------------------------------------------------------------------------

/// `ListProjects` returns up to 100 project names per response and accepts only `nextToken` (no
/// page size parameter).
/// https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ListProjects.html
fn codebuild_project_names_page(
    client: &aws_sdk_codebuild::Client,
    token: Option<String>,
) -> ListProjectsFluentBuilder {
    client.list_projects().set_next_token(token)
}

fn codebuild_project_names_listing(output: &ListProjectsOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .projects()
            .iter()
            .map(|name| named(Some(name.as_str())))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn codebuild_project_names(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = codebuild_project_names_page(&aws_sdk_codebuild::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    codebuild_project_names_listing(&output)
}

fn codebuild_projects_request(
    client: &aws_sdk_codebuild::Client,
    names: &[String],
) -> BatchGetProjectsFluentBuilder {
    client.batch_get_projects().set_names(Some(names.to_vec()))
}

fn codebuild_projects_probe(client: &aws_sdk_codebuild::Client) -> BatchGetProjectsFluentBuilder {
    client.batch_get_projects().names(PROBE_NAME)
}

/// Maps `BatchGetProjectsOutput`, reading only variable names and types and intentionally never
/// reading or retaining `EnvironmentVariable::value()`.
fn codebuild_projects_batch(output: &BatchGetProjectsOutput) -> Result<CodeBuildBatch, CallError> {
    let projects = output
        .projects()
        .iter()
        .map(|project| {
            let environment_variables = project.environment().map(|env| {
                env.environment_variables()
                    .iter()
                    .map(|var| CodeBuildEnvVar {
                        name: var.name().to_owned(),
                        var_type: var.r#type().map(|t| t.as_str().to_owned()),
                    })
                    .collect()
            });
            Ok(CodeBuildProject {
                name: named(project.name())?,
                environment_variables,
            })
        })
        .collect::<Result<Vec<_>, CallError>>()?;
    let projects_not_found = output
        .projects_not_found()
        .iter()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect();
    Ok(CodeBuildBatch {
        projects,
        projects_not_found,
    })
}

pub(super) async fn codebuild_projects(
    config: &SdkConfig,
    names: &[String],
) -> Result<CodeBuildBatch, CallError> {
    let output = codebuild_projects_request(&aws_sdk_codebuild::Client::new(config), names)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    codebuild_projects_batch(&output)
}

// ---------------------------------------------------------------------------
// AWS DMS replication instances
// ---------------------------------------------------------------------------

fn dms_replication_instances_page(
    client: &aws_sdk_databasemigration::Client,
    token: Option<String>,
) -> DescribeReplicationInstancesFluentBuilder {
    client
        .describe_replication_instances()
        .max_records(DMS_REPLICATION_INSTANCES_PAGE)
        .set_marker(token)
}

fn dms_replication_instances_probe(
    client: &aws_sdk_databasemigration::Client,
) -> Result<DescribeReplicationInstancesFluentBuilder, CallError> {
    let filter = DmsFilter::builder()
        .name("replication-instance-id")
        .values(PROBE_NAME)
        .build()
        .map_err(|_| CallError::Unavailable)?;
    Ok(client.describe_replication_instances().filters(filter))
}

fn dms_replication_instances_listing(
    output: &DescribeReplicationInstancesOutput,
) -> Result<Page<DmsReplicationInstance>, CallError> {
    Ok(Page {
        items: output
            .replication_instances()
            .iter()
            .map(|inst| {
                let security_groups = inst
                    .vpc_security_groups()
                    .iter()
                    .filter_map(|sg| non_empty_trimmed(sg.vpc_security_group_id()))
                    .collect();
                Ok(DmsReplicationInstance {
                    id: named(inst.replication_instance_identifier())?,
                    class: non_empty_trimmed(inst.replication_instance_class()),
                    status: non_empty_trimmed(inst.replication_instance_status()),
                    publicly_accessible: inst.publicly_accessible(),
                    vpc_id: inst
                        .replication_subnet_group()
                        .and_then(|grp| non_empty_trimmed(grp.vpc_id())),
                    security_groups,
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.marker()),
    })
}

pub(super) async fn dms_replication_instances(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<DmsReplicationInstance>, CallError> {
    let output =
        dms_replication_instances_page(&aws_sdk_databasemigration::Client::new(config), token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
    dms_replication_instances_listing(&output)
}

// ---------------------------------------------------------------------------
// Amazon EMR clusters, primary nodes, and block public access
// ---------------------------------------------------------------------------

/// `ListClusters` returns at most 50 clusters per call and accepts no page size parameter.
/// https://docs.aws.amazon.com/emr/latest/APIReference/API_ListClusters.html
fn emr_clusters_page(
    client: &aws_sdk_emr::Client,
    token: Option<String>,
) -> ListClustersFluentBuilder {
    client
        .list_clusters()
        .cluster_states(ClusterState::Running)
        .cluster_states(ClusterState::Waiting)
        .set_marker(token)
}

fn emr_clusters_probe(client: &aws_sdk_emr::Client) -> ListClustersFluentBuilder {
    client.list_clusters().cluster_states(ClusterState::Running)
}

fn emr_clusters_listing(output: &ListClustersOutput) -> Result<Page<EmrClusterSummary>, CallError> {
    Ok(Page {
        items: output
            .clusters()
            .iter()
            .map(|cluster| {
                Ok(EmrClusterSummary {
                    id: named(cluster.id())?,
                    name: non_empty_trimmed(cluster.name()),
                    state: cluster
                        .status()
                        .and_then(|s| s.state())
                        .map(|s| s.as_str().to_owned()),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.marker()),
    })
}

pub(super) async fn emr_clusters(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<EmrClusterSummary>, CallError> {
    let output = emr_clusters_page(&aws_sdk_emr::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    emr_clusters_listing(&output)
}

fn emr_cluster_read(
    client: &aws_sdk_emr::Client,
    cluster_id: &str,
) -> DescribeClusterFluentBuilder {
    client.describe_cluster().cluster_id(cluster_id)
}

fn emr_cluster_details(output: &DescribeClusterOutput) -> Result<EmrClusterDetails, CallError> {
    let cluster = output.cluster().ok_or(CallError::Unavailable)?;
    Ok(EmrClusterDetails {
        id: named(cluster.id())?,
        name: non_empty_trimmed(cluster.name()),
        instance_collection_type: cluster
            .instance_collection_type()
            .map(|kind| kind.as_str().to_owned()),
    })
}

pub(super) async fn emr_cluster(
    config: &SdkConfig,
    cluster_id: &str,
) -> Result<EmrClusterDetails, CallError> {
    let output = emr_cluster_read(&aws_sdk_emr::Client::new(config), cluster_id)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    emr_cluster_details(&output)
}

/// `ListInstances` takes `InstanceGroupTypes=MASTER` for `INSTANCE_GROUP` clusters or
/// `InstanceFleetType=MASTER` for `INSTANCE_FLEET` clusters, and pages via `Marker`.
/// https://docs.aws.amazon.com/emr/latest/APIReference/API_ListInstances.html
fn emr_primary_instances_page(
    client: &aws_sdk_emr::Client,
    cluster_id: &str,
    collection: EmrInstanceCollection,
    token: Option<String>,
) -> ListInstancesFluentBuilder {
    let builder = client
        .list_instances()
        .cluster_id(cluster_id)
        .set_marker(token);
    match collection {
        EmrInstanceCollection::InstanceGroup => {
            builder.instance_group_types(InstanceGroupType::Master)
        }
        EmrInstanceCollection::InstanceFleet => {
            builder.instance_fleet_type(InstanceFleetType::Master)
        }
    }
}

fn emr_instances_probe(client: &aws_sdk_emr::Client) -> ListInstancesFluentBuilder {
    client.list_instances().cluster_id(EMR_CLUSTER_PROBE_ID)
}

fn emr_instances_listing(output: &ListInstancesOutput) -> Result<Page<EmrInstance>, CallError> {
    Ok(Page {
        items: output
            .instances()
            .iter()
            .map(|inst| {
                let id = non_empty_trimmed(inst.ec2_instance_id())
                    .or_else(|| non_empty_trimmed(inst.id()))
                    .ok_or(CallError::Unavailable)?;
                Ok(EmrInstance {
                    id,
                    public_ip_address: non_empty_trimmed(inst.public_ip_address()),
                    state: inst
                        .status()
                        .and_then(|s| s.state())
                        .map(|s| s.as_str().to_owned()),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.marker()),
    })
}

pub(super) async fn emr_primary_instances(
    config: &SdkConfig,
    cluster_id: &str,
    collection: EmrInstanceCollection,
    token: Option<String>,
) -> Result<Page<EmrInstance>, CallError> {
    let output = emr_primary_instances_page(
        &aws_sdk_emr::Client::new(config),
        cluster_id,
        collection,
        token,
    )
    .send()
    .await
    .map_err(|error| classify(&error))?;
    emr_instances_listing(&output)
}

fn emr_block_public_access_details(
    output: &GetBlockPublicAccessConfigurationOutput,
) -> EmrBlockPublicAccess {
    let created_at = output
        .block_public_access_configuration_metadata()
        .and_then(|meta| meta.creation_date_time())
        .and_then(|dt| DateTime::from_timestamp(dt.secs(), dt.subsec_nanos()));
    let Some(cfg) = output.block_public_access_configuration() else {
        return EmrBlockPublicAccess {
            has_configuration: false,
            block_public_security_group_rules: None,
            permitted_ranges: Vec::new(),
            created_at,
        };
    };
    EmrBlockPublicAccess {
        has_configuration: true,
        block_public_security_group_rules: cfg.block_public_security_group_rules(),
        permitted_ranges: cfg
            .permitted_public_security_group_rule_ranges()
            .iter()
            .map(|range| EmrPortRange {
                min_range: range.min_range(),
                max_range: range.max_range(),
            })
            .collect(),
        created_at,
    }
}

pub(super) async fn emr_block_public_access(
    config: &SdkConfig,
) -> Result<EmrBlockPublicAccess, CallError> {
    let output = aws_sdk_emr::Client::new(config)
        .get_block_public_access_configuration()
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(emr_block_public_access_details(&output))
}

// ---------------------------------------------------------------------------
// Amazon MSK clusters
// ---------------------------------------------------------------------------

fn msk_clusters_page(
    client: &aws_sdk_kafka::Client,
    token: Option<String>,
) -> ListClustersV2FluentBuilder {
    client
        .list_clusters_v2()
        .max_results(MSK_CLUSTERS_PAGE)
        .set_next_token(token)
}

fn msk_clusters_probe(client: &aws_sdk_kafka::Client) -> ListClustersV2FluentBuilder {
    client
        .list_clusters_v2()
        .cluster_name_filter(PROBE_NAME)
        .max_results(PROBE_PAGE)
}

fn msk_clusters_listing(output: &ListClustersV2Output) -> Result<Page<MskCluster>, CallError> {
    Ok(Page {
        items: output
            .cluster_info_list()
            .iter()
            .map(|cluster| {
                let broker_info = cluster
                    .provisioned()
                    .and_then(|prov| prov.broker_node_group_info());
                let public_access_type = broker_info
                    .and_then(|info| info.connectivity_info())
                    .and_then(|conn| conn.public_access())
                    .and_then(|pa| non_empty_trimmed(pa.r#type()));
                let security_groups = broker_info
                    .map(|info| clean_ids(info.security_groups()))
                    .unwrap_or_default();
                Ok(MskCluster {
                    name: named(cluster.cluster_name())?,
                    cluster_type: cluster.cluster_type().map(|t| t.as_str().to_owned()),
                    public_access_type,
                    security_groups,
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn msk_clusters(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<MskCluster>, CallError> {
    let output = msk_clusters_page(&aws_sdk_kafka::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    msk_clusters_listing(&output)
}

// ---------------------------------------------------------------------------
// Amazon SageMaker notebook instances
// ---------------------------------------------------------------------------

fn sagemaker_notebooks_page(
    client: &aws_sdk_sagemaker::Client,
    token: Option<String>,
) -> ListNotebookInstancesFluentBuilder {
    client
        .list_notebook_instances()
        .max_results(SAGEMAKER_NOTEBOOKS_PAGE)
        .set_next_token(token)
}

fn sagemaker_notebooks_probe(
    client: &aws_sdk_sagemaker::Client,
) -> ListNotebookInstancesFluentBuilder {
    client
        .list_notebook_instances()
        .name_contains(PROBE_NAME)
        .max_results(PROBE_PAGE)
}

fn sagemaker_notebooks_listing(
    output: &ListNotebookInstancesOutput,
) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .notebook_instances()
            .iter()
            .map(|summary| named(summary.notebook_instance_name()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn sagemaker_notebook_names(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = sagemaker_notebooks_page(&aws_sdk_sagemaker::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    sagemaker_notebooks_listing(&output)
}

fn sagemaker_notebook_read(
    client: &aws_sdk_sagemaker::Client,
    name: &str,
) -> DescribeNotebookInstanceFluentBuilder {
    client
        .describe_notebook_instance()
        .notebook_instance_name(name)
}

fn sagemaker_notebook_details(
    fallback_name: &str,
    output: &DescribeNotebookInstanceOutput,
) -> SageMakerNotebookDetails {
    SageMakerNotebookDetails {
        name: non_empty_trimmed(output.notebook_instance_name())
            .unwrap_or_else(|| fallback_name.to_owned()),
        direct_internet_access: output
            .direct_internet_access()
            .map(|mode| mode.as_str().to_owned()),
    }
}

pub(super) async fn sagemaker_notebook(
    config: &SdkConfig,
    name: &str,
) -> Result<SageMakerNotebookDetails, CallError> {
    let output = sagemaker_notebook_read(&aws_sdk_sagemaker::Client::new(config), name)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(sagemaker_notebook_details(name, &output))
}

/// Evaluates an error from `sagemaker:DescribeNotebookInstance` against [`PROBE_NAME`].
/// SageMaker reports a missing notebook instance with `ValidationException` whose message
/// includes `"RecordNotFound"` (or `ResourceNotFound`). Refusals and throttling always take
/// precedence and are never treated as granted.
fn sagemaker_notebook_probe_result(error: &impl ProvideErrorMetadata) -> Result<(), CallError> {
    let classified = classify(error);
    if classified != CallError::Unavailable {
        return Err(classified);
    }
    match error.code() {
        Some("ResourceNotFound") => Ok(()),
        Some("ValidationException")
            if error
                .message()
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
    let config = session.regional(region);
    match probe {
        CriticalProbe::LaunchConfigurations => {
            launch_configurations_probe(&aws_sdk_autoscaling::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::AgentRuntimes => {
            agent_runtimes_probe(&aws_sdk_bedrockagentcorecontrol::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::AgentRuntime => agent_runtime_read(
            &aws_sdk_bedrockagentcorecontrol::Client::new(&config),
            AGENTCORE_UNDERSCORE_PROBE_ID,
        )
        .send()
        .await
        .map(drop)
        .or_else(|error| granted_or_not_found(&error, missing::AGENTCORE)),
        CriticalProbe::AgentGateways => {
            agent_gateways_probe(&aws_sdk_bedrockagentcorecontrol::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::AgentGateway => agent_gateway_read(
            &aws_sdk_bedrockagentcorecontrol::Client::new(&config),
            AGENTCORE_GATEWAY_PROBE_ID,
        )
        .send()
        .await
        .map(drop)
        .or_else(|error| granted_or_not_found(&error, missing::AGENTCORE)),
        CriticalProbe::AgentBrowsers => {
            agent_browsers_probe(&aws_sdk_bedrockagentcorecontrol::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::AgentBrowser => agent_browser_read(
            &aws_sdk_bedrockagentcorecontrol::Client::new(&config),
            AGENTCORE_UNDERSCORE_PROBE_ID,
        )
        .send()
        .await
        .map(drop)
        .or_else(|error| granted_or_not_found(&error, missing::AGENTCORE)),
        CriticalProbe::AgentCodeInterpreters => {
            agent_code_interpreters_probe(&aws_sdk_bedrockagentcorecontrol::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::AgentCodeInterpreter => agent_code_interpreter_read(
            &aws_sdk_bedrockagentcorecontrol::Client::new(&config),
            AGENTCORE_UNDERSCORE_PROBE_ID,
        )
        .send()
        .await
        .map(drop)
        .or_else(|error| granted_or_not_found(&error, missing::AGENTCORE)),
        CriticalProbe::CodeBuildProjects => {
            codebuild_project_names_page(&aws_sdk_codebuild::Client::new(&config), None)
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::CodeBuildBatchGetProjects => {
            codebuild_projects_probe(&aws_sdk_codebuild::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::DmsReplicationInstances => {
            dms_replication_instances_probe(&aws_sdk_databasemigration::Client::new(&config))?
                .send()
                .await
                .map(drop)
                .or_else(|error| granted_or_not_found(&error, missing::DMS_REPLICATION_INSTANCE))
        }
        CriticalProbe::EmrClusters => emr_clusters_probe(&aws_sdk_emr::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        CriticalProbe::EmrCluster => {
            emr_cluster_read(&aws_sdk_emr::Client::new(&config), EMR_CLUSTER_PROBE_ID)
                .send()
                .await
                .map(drop)
                .or_else(|error| granted_or_not_found(&error, missing::EMR_CLUSTER))
        }
        CriticalProbe::EmrInstances => emr_instances_probe(&aws_sdk_emr::Client::new(&config))
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::EMR_CLUSTER)),
        CriticalProbe::EmrBlockPublicAccess => aws_sdk_emr::Client::new(&config)
            .get_block_public_access_configuration()
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        CriticalProbe::MskClusters => msk_clusters_probe(&aws_sdk_kafka::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        CriticalProbe::SageMakerNotebooks => {
            sagemaker_notebooks_probe(&aws_sdk_sagemaker::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
        CriticalProbe::SageMakerNotebook => {
            sagemaker_notebook_read(&aws_sdk_sagemaker::Client::new(&config), PROBE_NAME)
                .send()
                .await
                .map(drop)
                .or_else(|error| sagemaker_notebook_probe_result(&error))
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_codebuild::types::{
        EnvironmentVariable, EnvironmentVariableType, Project, ProjectEnvironment,
    };
    use aws_sdk_emr::types::{
        BlockPublicAccessConfiguration, BlockPublicAccessConfigurationMetadata, PortRange,
    };
    use aws_sdk_kafka::{
        error::ErrorMetadata as KafkaErrorMetadata,
        operation::list_clusters_v2::ListClustersV2Error,
        types::{
            BrokerNodeGroupInfo, Cluster as KafkaCluster, ClusterType, ConnectivityInfo,
            Provisioned, PublicAccess,
        },
    };
    use aws_sdk_sagemaker::{
        error::ErrorMetadata as SageMakerErrorMetadata,
        operation::describe_notebook_instance::DescribeNotebookInstanceError,
        types::DirectInternetAccess,
    };

    use super::*;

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
    fn codebuild_batch_keeps_names_and_types_and_never_stores_values() {
        let env = ProjectEnvironment::builder()
            .r#type(aws_sdk_codebuild::types::EnvironmentType::LinuxContainer)
            .image("aws/codebuild/standard:7.0")
            .compute_type(aws_sdk_codebuild::types::ComputeType::BuildGeneral1Small)
            .environment_variables(
                EnvironmentVariable::builder()
                    .name("AWS_ACCESS_KEY_ID")
                    .value("AKIAIOSFODNN7EXAMPLE")
                    .r#type(EnvironmentVariableType::Plaintext)
                    .build()
                    .unwrap(),
            )
            .environment_variables(
                EnvironmentVariable::builder()
                    .name("AWS_SECRET_ACCESS_KEY")
                    .value("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
                    .r#type(EnvironmentVariableType::SecretsManager)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        let output = BatchGetProjectsOutput::builder()
            .projects(
                Project::builder()
                    .name("deploy-app")
                    .environment(env)
                    .build(),
            )
            .projects_not_found("gone-project")
            .build();
        let batch = codebuild_projects_batch(&output).unwrap();
        let serialized = format!("{batch:?}");
        assert!(!serialized.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!serialized.contains("wJalrXUtnFEMI"));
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
            ])
        );
    }

    #[test]
    fn emr_block_public_access_parses_ranges_and_drops_creator_arn() {
        let output = GetBlockPublicAccessConfigurationOutput::builder()
            .block_public_access_configuration(
                BlockPublicAccessConfiguration::builder()
                    .block_public_security_group_rules(true)
                    .permitted_public_security_group_rule_ranges(
                        PortRange::builder().min_range(22).max_range(22).build(),
                    )
                    .build(),
            )
            .block_public_access_configuration_metadata(
                BlockPublicAccessConfigurationMetadata::builder()
                    .creation_date_time(aws_sdk_emr::primitives::DateTime::from_secs(1_700_000_000))
                    .created_by_arn("arn:aws:iam::111122223333:role/Admin")
                    .build(),
            )
            .build();
        let parsed = emr_block_public_access_details(&output);
        assert!(parsed.has_configuration);
        assert_eq!(parsed.block_public_security_group_rules, Some(true));
        assert_eq!(
            parsed.permitted_ranges,
            vec![EmrPortRange {
                min_range: Some(22),
                max_range: Some(22),
            }]
        );
        assert!(parsed.created_at.is_some());
        assert!(!format!("{parsed:?}").contains("111122223333"));
    }

    #[test]
    fn msk_clusters_listing_reads_provisioned_and_serverless_and_classifies_forbidden() {
        let output = ListClustersV2Output::builder()
            .cluster_info_list(
                KafkaCluster::builder()
                    .cluster_name("events")
                    .cluster_type(ClusterType::Provisioned)
                    .provisioned(
                        Provisioned::builder()
                            .broker_node_group_info(
                                BrokerNodeGroupInfo::builder()
                                    .security_groups("sg-123")
                                    .connectivity_info(
                                        ConnectivityInfo::builder()
                                            .public_access(
                                                PublicAccess::builder()
                                                    .r#type("SERVICE_PROVIDED_EIPS")
                                                    .build(),
                                            )
                                            .build(),
                                    )
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .cluster_info_list(
                KafkaCluster::builder()
                    .cluster_name("serverless-bus")
                    .cluster_type(ClusterType::Serverless)
                    .build(),
            )
            .next_token("page-2")
            .build();
        let page = msk_clusters_listing(&output).unwrap();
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

        let forbidden = ListClustersV2Error::generic(
            KafkaErrorMetadata::builder()
                .code("ForbiddenException")
                .build(),
        );
        assert_eq!(classify(&forbidden), CallError::Denied);
        let unauthorized = ListClustersV2Error::generic(
            KafkaErrorMetadata::builder()
                .code("UnauthorizedException")
                .build(),
        );
        assert_eq!(classify(&unauthorized), CallError::Denied);
    }

    #[test]
    fn sagemaker_notebook_probe_and_details_classify_strictly() {
        let details = sagemaker_notebook_details(
            "nb-1",
            &DescribeNotebookInstanceOutput::builder()
                .notebook_instance_name("nb-1")
                .direct_internet_access(DirectInternetAccess::Disabled)
                .build(),
        );
        assert_eq!(
            details,
            SageMakerNotebookDetails {
                name: "nb-1".to_owned(),
                direct_internet_access: Some("Disabled".to_owned()),
            }
        );

        let record_not_found = DescribeNotebookInstanceError::generic(
            SageMakerErrorMetadata::builder()
                .code("ValidationException")
                .message("RecordNotFound")
                .build(),
        );
        assert_eq!(sagemaker_notebook_probe_result(&record_not_found), Ok(()));

        let resource_not_found = DescribeNotebookInstanceError::generic(
            SageMakerErrorMetadata::builder()
                .code("ResourceNotFound")
                .build(),
        );
        assert_eq!(sagemaker_notebook_probe_result(&resource_not_found), Ok(()));

        let bad_validation = DescribeNotebookInstanceError::generic(
            SageMakerErrorMetadata::builder()
                .code("ValidationException")
                .message("Invalid notebook name")
                .build(),
        );
        assert_eq!(
            sagemaker_notebook_probe_result(&bad_validation),
            Err(CallError::Unavailable)
        );

        let denied = DescribeNotebookInstanceError::generic(
            SageMakerErrorMetadata::builder()
                .code("AccessDeniedException")
                .message("RecordNotFound")
                .build(),
        );
        assert_eq!(
            sagemaker_notebook_probe_result(&denied),
            Err(CallError::Denied)
        );
    }
}
