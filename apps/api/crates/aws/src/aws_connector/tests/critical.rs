//! Contract tests for the 13 remaining critical AWS tests (IAN-212).

use super::{
    AgentBrowserDetails, AgentBrowserSummary, AgentCodeInterpreterDetails,
    AgentCodeInterpreterSummary, AgentGatewayDetails, AgentGatewaySummary, AgentRuntimeDetails,
    AgentRuntimeSummary, CLOUDTRAIL_BUCKET, CodeBuildBatch, CodeBuildEnvVar, CodeBuildProject,
    DmsReplicationInstance, EmrBlockPublicAccess, EmrClusterDetails, EmrClusterSummary,
    EmrInstance, EmrInstanceCollection, EmrPortRange, Fake, LaunchConfiguration, MskCluster,
    PublicAccessBlock, S3BucketAclGrant, S3BucketAclRead, S3BucketPolicyStatusRead,
    S3BucketPublicAccessBlockRead, SageMakerNotebookDetails, available_page, page,
};

const BACKUP_BUCKET: &str = "northwind-immutable-backups";

fn all_on_bpa() -> PublicAccessBlock {
    PublicAccessBlock {
        block_public_acls: true,
        ignore_public_acls: true,
        block_public_policy: true,
        restrict_public_buckets: true,
    }
}

fn private_acl() -> S3BucketAclRead {
    S3BucketAclRead::Grants(vec![S3BucketAclGrant {
        grantee_uri: None,
        permission: Some("FULL_CONTROL".to_owned()),
    }])
}

pub(super) fn healthy_account(fake: &mut Fake) {
    for bucket in [BACKUP_BUCKET, CLOUDTRAIL_BUCKET] {
        fake.s3_bucket_public_access_block
            .entry(bucket.to_owned())
            .or_insert(Ok(S3BucketPublicAccessBlockRead::Configured(all_on_bpa())));
        fake.s3_bucket_policy_status
            .entry(bucket.to_owned())
            .or_insert(Ok(S3BucketPolicyStatusRead::NoPolicy));
        fake.s3_bucket_acl
            .entry(bucket.to_owned())
            .or_insert_with(|| Ok(private_acl()));
    }
}

pub(super) fn healthy_region(fake: &mut Fake, region: &str) {
    let r = region.to_owned();
    fake.launch_configurations.insert(
        (r.clone(), None),
        page(vec![LaunchConfiguration {
            name: "app-lc".to_owned(),
            associate_public_ip_address: Some(false),
            security_groups: vec!["sg-0123456789abcdef0".to_owned()],
        }]),
    );
    fake.agent_runtimes.insert(
        (r.clone(), None),
        available_page(vec![AgentRuntimeSummary {
            id: "support_agent-0123456789".to_owned(),
            name: "support-agent".to_owned(),
        }]),
    );
    fake.agent_runtime.insert(
        (r.clone(), "support_agent-0123456789".to_owned()),
        Ok(AgentRuntimeDetails {
            id: "support_agent-0123456789".to_owned(),
            name: "support-agent".to_owned(),
            version: "1".to_owned(),
            network_mode: Some("VPC".to_owned()),
            has_capacity_provider: false,
        }),
    );
    fake.agent_gateways.insert(
        (r.clone(), None),
        available_page(vec![AgentGatewaySummary {
            id: "tools-gw-0123456789".to_owned(),
            name: "tools-gw".to_owned(),
        }]),
    );
    fake.agent_gateway.insert(
        (r.clone(), "tools-gw-0123456789".to_owned()),
        Ok(AgentGatewayDetails {
            id: "tools-gw-0123456789".to_owned(),
            name: "tools-gw".to_owned(),
            authorizer_type: "AWS_IAM".to_owned(),
            protocol_type: "MCP".to_owned(),
            gateway_url: Some(format!(
                "https://tools-gw-0123456789.gateway.bedrock-agentcore.{region}.amazonaws.com/mcp"
            )),
        }),
    );
    fake.agent_browsers.insert(
        (r.clone(), None),
        available_page(vec![AgentBrowserSummary {
            id: "custom_browser-0123456789".to_owned(),
            name: Some("custom-browser".to_owned()),
        }]),
    );
    fake.agent_browser.insert(
        (r.clone(), "custom_browser-0123456789".to_owned()),
        Ok(AgentBrowserDetails {
            id: "custom_browser-0123456789".to_owned(),
            name: "custom-browser".to_owned(),
            network_mode: Some("VPC".to_owned()),
        }),
    );
    fake.agent_code_interpreters.insert(
        (r.clone(), None),
        available_page(vec![AgentCodeInterpreterSummary {
            id: "custom_ci-0123456789".to_owned(),
            name: Some("custom-ci".to_owned()),
        }]),
    );
    fake.agent_code_interpreter.insert(
        (r.clone(), "custom_ci-0123456789".to_owned()),
        Ok(AgentCodeInterpreterDetails {
            id: "custom_ci-0123456789".to_owned(),
            name: "custom-ci".to_owned(),
            network_mode: Some("VPC".to_owned()),
        }),
    );
    fake.codebuild_project_names
        .insert((r.clone(), None), page(vec!["api-build".to_owned()]));
    fake.codebuild_projects.insert(
        (r.clone(), vec!["api-build".to_owned()]),
        Ok(CodeBuildBatch {
            projects: vec![CodeBuildProject {
                name: "api-build".to_owned(),
                environment_variables: Some(vec![
                    CodeBuildEnvVar {
                        name: "RUST_LOG".to_owned(),
                        var_type: Some("PLAINTEXT".to_owned()),
                    },
                    CodeBuildEnvVar {
                        name: "AWS_ACCESS_KEY_ID".to_owned(),
                        var_type: Some("SECRETS_MANAGER".to_owned()),
                    },
                ]),
            }],
            projects_not_found: Vec::new(),
        }),
    );
    fake.dms_replication_instances.insert(
        (r.clone(), None),
        page(vec![DmsReplicationInstance {
            id: "orders-dms".to_owned(),
            class: Some("dms.t3.medium".to_owned()),
            status: Some("available".to_owned()),
            publicly_accessible: Some(false),
            vpc_id: Some("vpc-111".to_owned()),
            security_groups: vec!["sg-111".to_owned()],
        }]),
    );
    fake.emr_clusters.insert(
        (r.clone(), None),
        page(vec![EmrClusterSummary {
            id: "j-1111111111111".to_owned(),
            name: Some("analytics".to_owned()),
        }]),
    );
    fake.emr_cluster.insert(
        (r.clone(), "j-1111111111111".to_owned()),
        Ok(EmrClusterDetails {
            instance_collection_type: Some("INSTANCE_GROUP".to_owned()),
        }),
    );
    fake.emr_primary_instances.insert(
        (
            r.clone(),
            "j-1111111111111".to_owned(),
            EmrInstanceCollection::InstanceGroup,
            None,
        ),
        page(vec![EmrInstance {
            id: "i-0emrmaster0000001".to_owned(),
            public_ip_address: None,
            state: Some("RUNNING".to_owned()),
        }]),
    );
    fake.emr_block_public_access.insert(
        r.clone(),
        Ok(EmrBlockPublicAccess {
            has_configuration: true,
            block_public_security_group_rules: Some(true),
            permitted_ranges: vec![EmrPortRange {
                min_range: Some(22),
                max_range: Some(22),
            }],
        }),
    );
    fake.msk_clusters.insert(
        (r.clone(), None),
        page(vec![MskCluster {
            name: "events".to_owned(),
            cluster_type: Some("PROVISIONED".to_owned()),
            public_access_type: Some("DISABLED".to_owned()),
            security_groups: vec!["sg-111".to_owned()],
        }]),
    );
    fake.sagemaker_notebook_names
        .insert((r.clone(), None), page(vec!["ml-notebook".to_owned()]));
    fake.sagemaker_notebook.insert(
        (r, "ml-notebook".to_owned()),
        Ok(SageMakerNotebookDetails {
            name: "ml-notebook".to_owned(),
            direct_internet_access: Some("Disabled".to_owned()),
        }),
    );
}
