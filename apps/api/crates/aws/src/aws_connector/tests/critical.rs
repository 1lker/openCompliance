//! Contract tests for the 13 remaining critical AWS tests (IAN-212).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use super::{
    ACCOUNT, AgentBrowserDetails, AgentBrowserSummary, AgentCodeInterpreterDetails,
    AgentCodeInterpreterSummary, AgentGatewayDetails, AgentGatewaySummary, AgentRuntimeDetails,
    AgentRuntimeSummary, CLOUDTRAIL_BUCKET, CallError, CodeBuildBatch, CodeBuildEnvVar,
    CodeBuildProject, CoverageReason, CoverageState, DmsReplicationInstance, Domain, DomainDetails,
    EU, EmrBlockPublicAccess, EmrClusterDetails, EmrClusterSummary, EmrInstance,
    EmrInstanceCollection, EmrPortRange, Fake, LaunchConfiguration, MskCluster, Outcome, Page,
    PublicAccessBlock, RegionalService, S3Bucket, S3BucketAclGrant, S3BucketAclRead,
    S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead, SageMakerNotebookDetails, US,
    available_page, collect, essential_eight, evaluated, healthy, identity_center, lease, page,
    region_fact, regions, rules, settled,
};
use crate::{
    aws_connector::{
        PasswordStandard,
        essential_eight_settings::EssentialEightSettings,
        routes::{PermissionProbe, verify_with},
        run_health,
        source::{
            IdentityCenterInstance, IdentityCenterInstanceDetails, IdentityCenterInstanceStatus,
        },
    },
    connector_contract::health::{HealthChange, HealthState},
};

const BACKUP_BUCKET: &str = "northwind-immutable-backups";
const PUBLIC_BUCKET: &str = "northwind-public-assets";

fn all_on_bpa() -> PublicAccessBlock {
    PublicAccessBlock {
        block_public_acls: true,
        ignore_public_acls: true,
        block_public_policy: true,
        restrict_public_buckets: true,
    }
}

fn all_off_bpa() -> PublicAccessBlock {
    PublicAccessBlock {
        block_public_acls: false,
        ignore_public_acls: false,
        block_public_policy: false,
        restrict_public_buckets: false,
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

pub(super) fn failing_account(fake: &mut Fake) {
    // 1. S3 public bucket (account BPA off + bucket BPA off + public bucket policy).
    fake.public_access = Ok(Some(all_off_bpa()));
    if let Some(Ok(p)) = fake.s3_buckets.get_mut(&None) {
        p.items.push(S3Bucket {
            name: PUBLIC_BUCKET.to_owned(),
            region: Some(US.to_owned()),
        });
    }
    fake.s3_bucket_public_access_block.insert(
        PUBLIC_BUCKET.to_owned(),
        Ok(S3BucketPublicAccessBlockRead::Configured(all_off_bpa())),
    );
    fake.s3_bucket_policy_status.insert(
        PUBLIC_BUCKET.to_owned(),
        Ok(S3BucketPolicyStatusRead::Status { is_public: true }),
    );
    fake.s3_bucket_acl
        .insert(PUBLIC_BUCKET.to_owned(), Ok(private_acl()));

    // 2. Auto Scaling launch config with AssociatePublicIpAddress = true.
    fake.launch_configurations.insert(
        (US.to_owned(), None),
        page(vec![LaunchConfiguration {
            name: "public-lc".to_owned(),
            associate_public_ip_address: Some(true),
            security_groups: vec!["sg-pub".to_owned()],
        }]),
    );

    // 3-6. Bedrock AgentCore failing runtime, gateway, browser, code interpreter.
    fake.agent_runtime.insert(
        (US.to_owned(), "support_agent-0123456789".to_owned()),
        Ok(AgentRuntimeDetails {
            id: "support_agent-0123456789".to_owned(),
            name: "support-agent".to_owned(),
            version: "1".to_owned(),
            network_mode: Some("PUBLIC".to_owned()),
            has_capacity_provider: false,
        }),
    );
    fake.agent_gateway.insert(
        (US.to_owned(), "tools-gw-0123456789".to_owned()),
        Ok(AgentGatewayDetails {
            id: "tools-gw-0123456789".to_owned(),
            name: "tools-gw".to_owned(),
            authorizer_type: "NONE".to_owned(),
            protocol_type: "MCP".to_owned(),
            gateway_url: None,
        }),
    );
    fake.agent_browser.insert(
        (US.to_owned(), "custom_browser-0123456789".to_owned()),
        Ok(AgentBrowserDetails {
            id: "custom_browser-0123456789".to_owned(),
            name: "custom-browser".to_owned(),
            network_mode: Some("PUBLIC".to_owned()),
        }),
    );
    fake.agent_code_interpreter.insert(
        (US.to_owned(), "custom_ci-0123456789".to_owned()),
        Ok(AgentCodeInterpreterDetails {
            id: "custom_ci-0123456789".to_owned(),
            name: "custom-ci".to_owned(),
            network_mode: Some("SANDBOX".to_owned()),
        }),
    );

    // 7. CodeBuild plaintext AWS credential.
    fake.codebuild_projects.insert(
        (US.to_owned(), vec!["api-build".to_owned()]),
        Ok(CodeBuildBatch {
            projects: vec![CodeBuildProject {
                name: "api-build".to_owned(),
                environment_variables: Some(vec![CodeBuildEnvVar {
                    name: "AWS_SECRET_ACCESS_KEY".to_owned(),
                    var_type: Some("PLAINTEXT".to_owned()),
                }]),
            }],
            projects_not_found: Vec::new(),
        }),
    );

    // 8. DMS public replication instance.
    fake.dms_replication_instances.insert(
        (US.to_owned(), None),
        page(vec![DmsReplicationInstance {
            id: "public-dms".to_owned(),
            class: Some("dms.t3.medium".to_owned()),
            status: Some("available".to_owned()),
            publicly_accessible: Some(true),
            vpc_id: Some("vpc-111".to_owned()),
            security_groups: vec!["sg-111".to_owned()],
        }]),
    );

    // 9. EMR primary node public IP.
    fake.emr_primary_instances.insert(
        (
            US.to_owned(),
            "j-1111111111111".to_owned(),
            EmrInstanceCollection::InstanceGroup,
            None,
        ),
        page(vec![EmrInstance {
            id: "i-0emrpublic0000001".to_owned(),
            public_ip_address: Some("198.51.100.42".to_owned()),
            state: Some("RUNNING".to_owned()),
        }]),
    );

    // 10. EMR block public access off.
    fake.emr_block_public_access.insert(
        US.to_owned(),
        Ok(EmrBlockPublicAccess {
            has_configuration: true,
            block_public_security_group_rules: Some(false),
            permitted_ranges: Vec::new(),
        }),
    );

    // 11. OpenSearch public domain (no VPCOptions) alongside storage::failing_account's unencrypted domain.
    fake.domain_details.insert(
        (US.to_owned(), "legacy-logs".to_owned()),
        Ok(DomainDetails {
            has_status: true,
            encrypted_at_rest: Some(false),
            has_vpc_options: false,
            vpc_id: None,
        }),
    );

    // 12. MSK public access enabled.
    fake.msk_clusters.insert(
        (US.to_owned(), None),
        page(vec![MskCluster {
            name: "public-kafka".to_owned(),
            cluster_type: Some("PROVISIONED".to_owned()),
            public_access_type: Some("SERVICE_PROVIDED_EIPS".to_owned()),
            security_groups: vec!["sg-pub".to_owned()],
        }]),
    );

    // 13. SageMaker notebook direct internet enabled.
    fake.sagemaker_notebook.insert(
        (US.to_owned(), "ml-notebook".to_owned()),
        Ok(SageMakerNotebookDetails {
            name: "ml-notebook".to_owned(),
            direct_internet_access: Some("Enabled".to_owned()),
        }),
    );
}

pub(super) fn denied_account(fake: &mut Fake) {
    fake.s3_bucket_acl
        .insert(BACKUP_BUCKET.to_owned(), Err(CallError::Denied));
}

pub(super) fn denied_region(fake: &mut Fake, region: &str) {
    let r = region.to_owned();
    fake.launch_configurations
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.agent_runtimes
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.agent_gateways
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.agent_browsers
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.agent_code_interpreters
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.codebuild_project_names
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.dms_replication_instances
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.emr_clusters
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.emr_block_public_access
        .insert(r.clone(), Err(CallError::Denied));
    fake.msk_clusters
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.sagemaker_notebook_names
        .insert((r, None), Err(CallError::Denied));
}

#[tokio::test]
async fn s3_buckets_not_public_evaluates_effective_bpa_policy_acl_and_gaps() {
    // 1. Account-level BPA overrides public policy and public ACL -> passes.
    let mut overridden = healthy();
    overridden.s3_bucket_public_access_block.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketPublicAccessBlockRead::NotConfigured),
    );
    overridden.s3_bucket_policy_status.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketPolicyStatusRead::Status { is_public: true }),
    );
    overridden.s3_bucket_acl.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketAclRead::Grants(vec![S3BucketAclGrant {
            grantee_uri: Some("http://acs.amazonaws.com/groups/global/AllUsers".to_owned()),
            permission: Some("READ".to_owned()),
        }])),
    );
    assert_eq!(
        settled(&overridden, rules::S3_BUCKETS_NOT_PUBLIC).await.0,
        Outcome::Passed
    );

    // 2. Account BPA off, bucket BPA off, only LogDelivery ACL grant and private policy -> passes.
    let mut log_delivery_only = healthy();
    log_delivery_only.public_access = Ok(None);
    log_delivery_only.s3_bucket_public_access_block.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketPublicAccessBlockRead::NotConfigured),
    );
    log_delivery_only.s3_bucket_acl.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketAclRead::Grants(vec![S3BucketAclGrant {
            grantee_uri: Some("http://acs.amazonaws.com/groups/s3/LogDelivery".to_owned()),
            permission: Some("WRITE".to_owned()),
        }])),
    );
    assert_eq!(
        settled(&log_delivery_only, rules::S3_BUCKETS_NOT_PUBLIC)
            .await
            .0,
        Outcome::Passed
    );

    // 3. Account BPA off, bucket BPA off, both public policy and AuthenticatedUsers ACL -> fails naming all reasons.
    let mut public_both = healthy();
    public_both.public_access = Ok(Some(all_off_bpa()));
    public_both.s3_bucket_public_access_block.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketPublicAccessBlockRead::Configured(all_off_bpa())),
    );
    public_both.s3_bucket_policy_status.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketPolicyStatusRead::Status { is_public: true }),
    );
    public_both.s3_bucket_acl.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketAclRead::Grants(vec![S3BucketAclGrant {
            grantee_uri: Some(
                "https://acs.amazonaws.com/groups/global/AuthenticatedUsers".to_owned(),
            ),
            permission: Some("WRITE".to_owned()),
        }])),
    );
    let eval = evaluated(&public_both, rules::S3_BUCKETS_NOT_PUBLIC).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let detail = &eval.facts[0].detail;
    assert!(detail.contains(BACKUP_BUCKET), "{detail}");
    assert!(detail.contains(US), "{detail}");
    assert!(detail.contains("IsPublic=true"), "{detail}");
    assert!(detail.contains("AuthenticatedUsers (WRITE)"), "{detail}");
    assert!(detail.contains("RestrictPublicBuckets"), "{detail}");
    assert!(detail.contains("IgnorePublicAcls"), "{detail}");

    // 4. Bucket-level BPA overrides off account BPA -> passes.
    let mut bucket_bpa_override = public_both.clone();
    bucket_bpa_override.s3_bucket_public_access_block.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketPublicAccessBlockRead::Configured(all_on_bpa())),
    );
    assert_eq!(
        settled(&bucket_bpa_override, rules::S3_BUCKETS_NOT_PUBLIC)
            .await
            .0,
        Outcome::Passed
    );

    // 5. NoSuchBucket mid-run -> InsufficientEvidence (unproven).
    let mut disappeared = healthy();
    disappeared.s3_bucket_acl.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3BucketAclRead::BucketNotFound),
    );
    assert_eq!(
        settled(&disappeared, rules::S3_BUCKETS_NOT_PUBLIC).await.0,
        Outcome::InsufficientEvidence
    );

    // 6. Denied s3:GetBucketAcl -> InsufficientEvidence with MissingPermission gap.
    let mut denied_acl = healthy();
    denied_acl
        .s3_bucket_acl
        .insert(BACKUP_BUCKET.to_owned(), Err(CallError::Denied));
    let (outcome, _, reasons) = settled(&denied_acl, rules::S3_BUCKETS_NOT_PUBLIC).await;
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert!(reasons.contains(&CoverageReason::MissingPermission));
}

#[tokio::test]
async fn autoscaling_launchconfig_distinguishes_false_true_and_omitted_subnet_default() {
    let mut fake = healthy();
    fake.launch_configurations.insert(
        (EU.to_owned(), None),
        Ok(Page {
            items: vec![LaunchConfiguration {
                name: "private-lc".to_owned(),
                associate_public_ip_address: Some(false),
                security_groups: Vec::new(),
            }],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.launch_configurations.insert(
        (EU.to_owned(), Some("page-2".to_owned())),
        page(vec![LaunchConfiguration {
            name: "subnet-default-lc".to_owned(),
            associate_public_ip_address: None,
            security_groups: vec!["sg-1".to_owned()],
        }]),
    );
    let eval = evaluated(&fake, rules::AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(eval.coverage.state(), CoverageState::Complete);
    assert!(region_fact(&eval, EU).contains("subnet-default-lc"));

    // Adding a `Some(true)` config turns outcome into Failed.
    fake.launch_configurations.insert(
        (US.to_owned(), None),
        page(vec![LaunchConfiguration {
            name: "public-lc".to_owned(),
            associate_public_ip_address: Some(true),
            security_groups: vec!["sg-2".to_owned()],
        }]),
    );
    let eval = evaluated(&fake, rules::AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(region_fact(&eval, US).contains("public-lc"));
}

#[tokio::test]
async fn bedrock_agentcore_rules_enforce_vpc_auth_capacity_provider_and_sandbox() {
    // Runtime backed by capacity provider is out of scope even if network_mode is PUBLIC.
    let mut cap = healthy();
    cap.agent_runtime.insert(
        (US.to_owned(), "support_agent-0123456789".to_owned()),
        Ok(AgentRuntimeDetails {
            id: "support_agent-0123456789".to_owned(),
            name: "support-agent".to_owned(),
            version: "2".to_owned(),
            network_mode: Some("PUBLIC".to_owned()),
            has_capacity_provider: true,
        }),
    );
    let eval = evaluated(&cap, rules::BEDROCK_AGENTCORE_RUNTIME_VPC).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(region_fact(&eval, US).contains("capacity provider"));

    // Gateway with AUTHENTICATE_ONLY is InsufficientEvidence with Complete coverage for review.
    let mut auth_only = healthy();
    auth_only.agent_gateway.insert(
        (US.to_owned(), "tools-gw-0123456789".to_owned()),
        Ok(AgentGatewayDetails {
            id: "tools-gw-0123456789".to_owned(),
            name: "tools-gw".to_owned(),
            authorizer_type: "AUTHENTICATE_ONLY".to_owned(),
            protocol_type: "MCP".to_owned(),
            gateway_url: None,
        }),
    );
    let eval = evaluated(&auth_only, rules::BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(eval.coverage.state(), CoverageState::Complete);
    assert!(region_fact(&eval, US).contains("AUTHENTICATE_ONLY"));

    // Gateway with CUSTOM_JWT passes.
    auth_only.agent_gateway.insert(
        (US.to_owned(), "tools-gw-0123456789".to_owned()),
        Ok(AgentGatewayDetails {
            id: "tools-gw-0123456789".to_owned(),
            name: "tools-gw".to_owned(),
            authorizer_type: "CUSTOM_JWT".to_owned(),
            protocol_type: "MCP".to_owned(),
            gateway_url: None,
        }),
    );
    assert_eq!(
        settled(&auth_only, rules::BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER)
            .await
            .0,
        Outcome::Passed
    );

    // Custom browser omitting networkMode -> InsufficientEvidence gap.
    let mut browser_gap = healthy();
    browser_gap.agent_browser.insert(
        (US.to_owned(), "custom_browser-0123456789".to_owned()),
        Ok(AgentBrowserDetails {
            id: "custom_browser-0123456789".to_owned(),
            name: "custom-browser".to_owned(),
            network_mode: None,
        }),
    );
    assert_eq!(
        settled(&browser_gap, rules::BEDROCK_AGENTCORE_BROWSER_VPC)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Custom code interpreter fails on both PUBLIC and SANDBOX.
    for bad_mode in ["PUBLIC", "SANDBOX"] {
        let mut ci = healthy();
        ci.agent_code_interpreter.insert(
            (US.to_owned(), "custom_ci-0123456789".to_owned()),
            Ok(AgentCodeInterpreterDetails {
                id: "custom_ci-0123456789".to_owned(),
                name: "custom-ci".to_owned(),
                network_mode: Some(bad_mode.to_owned()),
            }),
        );
        let eval = evaluated(&ci, rules::BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE).await;
        assert_eq!(eval.outcome, Outcome::Failed, "{bad_mode}");
        assert!(region_fact(&eval, US).contains(bad_mode));
    }
}

#[tokio::test]
async fn codebuild_batches_100_projects_fails_omitted_type_and_reports_not_found() {
    // 1. Omitted var_type defaults to PLAINTEXT and fails.
    let mut omitted_type = healthy();
    omitted_type.codebuild_projects.insert(
        (US.to_owned(), vec!["api-build".to_owned()]),
        Ok(CodeBuildBatch {
            projects: vec![CodeBuildProject {
                name: "api-build".to_owned(),
                environment_variables: Some(vec![CodeBuildEnvVar {
                    name: "AWS_ACCESS_KEY_ID".to_owned(),
                    var_type: None,
                }]),
            }],
            projects_not_found: Vec::new(),
        }),
    );
    let eval = evaluated(&omitted_type, rules::CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(region_fact(&eval, US).contains("defaults to PLAINTEXT"));

    // 2. projectsNotFound -> InsufficientEvidence gap.
    let mut not_found = healthy();
    not_found.codebuild_projects.insert(
        (US.to_owned(), vec!["api-build".to_owned()]),
        Ok(CodeBuildBatch {
            projects: Vec::new(),
            projects_not_found: vec!["api-build".to_owned()],
        }),
    );
    let (outcome, state, _) =
        settled(&not_found, rules::CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS).await;
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(state, CoverageState::Partial);
    let eval = evaluated(&not_found, rules::CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS).await;
    assert!(region_fact(&eval, US).contains("projectsNotFound"));

    // 3. 125 projects are fetched in batches of 100 and 25.
    let mut many = healthy();
    let names: Vec<String> = (0..125).map(|i| format!("proj-{i:03}")).collect();
    many.codebuild_project_names
        .insert((US.to_owned(), None), page(names.clone()));
    for chunk in names.chunks(100) {
        many.codebuild_projects.insert(
            (US.to_owned(), chunk.to_vec()),
            Ok(CodeBuildBatch {
                projects: chunk
                    .iter()
                    .map(|name| CodeBuildProject {
                        name: name.clone(),
                        environment_variables: Some(Vec::new()),
                    })
                    .collect(),
                projects_not_found: Vec::new(),
            }),
        );
    }
    assert_eq!(
        settled(&many, rules::CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS)
            .await
            .0,
        Outcome::Passed
    );
    let sizes = many.codebuild_batch_sizes.lock().unwrap().clone();
    assert!(sizes.contains(&100) && sizes.contains(&25), "{sizes:?}");
}

#[tokio::test]
async fn dms_emr_opensearch_msk_and_sagemaker_cover_edge_cases() {
    // DMS public instance fails naming class, status, VPC, and security groups.
    let mut dms_pub = healthy();
    dms_pub.dms_replication_instances.insert(
        (EU.to_owned(), None),
        page(vec![DmsReplicationInstance {
            id: "legacy-dms".to_owned(),
            class: Some("dms.r5.large".to_owned()),
            status: Some("available".to_owned()),
            publicly_accessible: Some(true),
            vpc_id: Some("vpc-999".to_owned()),
            security_groups: vec!["sg-999".to_owned()],
        }]),
    );
    let eval = evaluated(&dms_pub, rules::DMS_REPLICATION_INSTANCE_NOT_PUBLIC).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let eu_detail = region_fact(&eval, EU);
    assert!(eu_detail.contains("legacy-dms"));
    assert!(eu_detail.contains("vpc-999"));

    // DMS omitted PubliclyAccessible fails closed as InsufficientEvidence.
    let mut dms_omitted = healthy();
    dms_omitted.dms_replication_instances.insert(
        (EU.to_owned(), None),
        page(vec![DmsReplicationInstance {
            id: "omitted-dms".to_owned(),
            class: Some("dms.t3.medium".to_owned()),
            status: Some("available".to_owned()),
            publicly_accessible: None,
            vpc_id: Some("vpc-999".to_owned()),
            security_groups: Vec::new(),
        }]),
    );
    assert_eq!(
        settled(&dms_omitted, rules::DMS_REPLICATION_INSTANCE_NOT_PUBLIC)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // EMR primary node: INSTANCE_FLEET works and TERMINATED primary nodes with public IP are ignored.
    let mut emr_fleet = healthy();
    emr_fleet.emr_cluster.insert(
        (US.to_owned(), "j-1111111111111".to_owned()),
        Ok(EmrClusterDetails {
            instance_collection_type: Some("INSTANCE_FLEET".to_owned()),
        }),
    );
    emr_fleet.emr_primary_instances.insert(
        (
            US.to_owned(),
            "j-1111111111111".to_owned(),
            EmrInstanceCollection::InstanceFleet,
            None,
        ),
        page(vec![EmrInstance {
            id: "i-0terminated00001".to_owned(),
            public_ip_address: Some("203.0.113.10".to_owned()),
            state: Some("TERMINATED".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&emr_fleet, rules::EMR_PRIMARY_NODE_NO_PUBLIC_IP)
            .await
            .0,
        Outcome::Passed
    );

    // EMR missing InstanceCollectionType -> InsufficientEvidence gap.
    emr_fleet.emr_cluster.insert(
        (US.to_owned(), "j-1111111111111".to_owned()),
        Ok(EmrClusterDetails {
            instance_collection_type: None,
        }),
    );
    assert_eq!(
        settled(&emr_fleet, rules::EMR_PRIMARY_NODE_NO_PUBLIC_IP)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // EMR Block Public Access fails when any port other than 22 is permitted.
    let mut emr_bpa = healthy();
    emr_bpa.emr_block_public_access.insert(
        EU.to_owned(),
        Ok(EmrBlockPublicAccess {
            has_configuration: true,
            block_public_security_group_rules: Some(true),
            permitted_ranges: vec![EmrPortRange {
                min_range: Some(22),
                max_range: Some(80),
            }],
        }),
    );
    let eval = evaluated(&emr_bpa, rules::EMR_BLOCK_PUBLIC_ACCESS).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(region_fact(&eval, EU).contains("22-80"));

    // OpenSearch in VPC: VPCOptions without VPCId -> InsufficientEvidence.
    let mut os_gap = healthy();
    os_gap.domains.insert(
        US.to_owned(),
        Ok(vec![Domain {
            name: "search".to_owned(),
            engine: Some("OpenSearch".to_owned()),
        }]),
    );
    os_gap.domain_details.insert(
        (US.to_owned(), "search".to_owned()),
        Ok(DomainDetails {
            has_status: true,
            encrypted_at_rest: Some(true),
            has_vpc_options: true,
            vpc_id: None,
        }),
    );
    assert_eq!(
        settled(&os_gap, rules::OPENSEARCH_IN_VPC).await.0,
        Outcome::InsufficientEvidence
    );

    // MSK serverless clusters are skipped as not applicable; provisioned without PublicAccess.Type is gap.
    let mut msk = healthy();
    msk.msk_clusters.insert(
        (EU.to_owned(), None),
        page(vec![MskCluster {
            name: "serverless-only".to_owned(),
            cluster_type: Some("SERVERLESS".to_owned()),
            public_access_type: None,
            security_groups: Vec::new(),
        }]),
    );
    let eval = evaluated(&msk, rules::MSK_NOT_PUBLIC).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(region_fact(&eval, EU).contains("not applicable"));

    msk.msk_clusters.insert(
        (US.to_owned(), None),
        page(vec![MskCluster {
            name: "unknown-pa".to_owned(),
            cluster_type: Some("PROVISIONED".to_owned()),
            public_access_type: None,
            security_groups: Vec::new(),
        }]),
    );
    assert_eq!(
        settled(&msk, rules::MSK_NOT_PUBLIC).await.0,
        Outcome::InsufficientEvidence
    );

    // SageMaker missing DirectInternetAccess -> InsufficientEvidence gap.
    let mut sm = healthy();
    sm.sagemaker_notebook.insert(
        (US.to_owned(), "ml-notebook".to_owned()),
        Ok(SageMakerNotebookDetails {
            name: "ml-notebook".to_owned(),
            direct_internet_access: None,
        }),
    );
    assert_eq!(
        settled(&sm, rules::SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn bedrock_agentcore_unsupported_region_alongside_supported_region_is_not_a_gap() {
    let agentcore_rules = [
        rules::BEDROCK_AGENTCORE_RUNTIME_VPC,
        rules::BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER,
        rules::BEDROCK_AGENTCORE_BROWSER_VPC,
        rules::BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE,
    ];

    // 1. Unsupported Region (EU) alongside a healthy supported Region (US): all four AgentCore
    // rules pass with Complete coverage, zero unread Regions, plain "not available in this Region"
    // observations, and overall connector run_health stays Verified.
    let mut fake = healthy();
    fake.agent_runtimes.insert(
        (EU.to_owned(), None),
        Ok(RegionalService::NotAvailableInRegion),
    );
    fake.agent_gateways.insert(
        (EU.to_owned(), None),
        Ok(RegionalService::NotAvailableInRegion),
    );
    fake.agent_browsers.insert(
        (EU.to_owned(), None),
        Ok(RegionalService::NotAvailableInRegion),
    );
    fake.agent_code_interpreters.insert(
        (EU.to_owned(), None),
        Ok(RegionalService::NotAvailableInRegion),
    );

    let (evaluations, finished_at) = collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    assert_eq!(
        run_health(None, &evaluations),
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        "an unsupported Bedrock AgentCore Region must not degrade connector health"
    );

    for rule in agentcore_rules {
        let (_, eval) = evaluations
            .iter()
            .find(|(id, _)| id.id == rule.id)
            .expect("agentcore evaluation");
        let check = collect::result(
            ACCOUNT,
            &regions(),
            rule,
            eval.clone(),
            fake.now_utc,
            finished_at,
        );
        assert_eq!(check.outcome(), Outcome::Passed, "{}", rule.id);
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Complete,
            "{}",
            rule.id
        );
        assert!(
            check.collection().coverage.reasons().is_empty(),
            "{}",
            rule.id
        );
        assert!(eval.unread.is_empty(), "{}", rule.id);
        assert!(
            region_fact(eval, EU).contains("not available in this Region"),
            "{}: {}",
            rule.id,
            region_fact(eval, EU)
        );
    }

    // 2. Unsupported Region (EU) alongside a failing resource in supported Region (US): each rule
    // still evaluates US and reports Failed with Complete coverage while recording EU cleanly.
    fake.agent_runtime.insert(
        (US.to_owned(), "support_agent-0123456789".to_owned()),
        Ok(AgentRuntimeDetails {
            id: "support_agent-0123456789".to_owned(),
            name: "support-agent".to_owned(),
            version: "1".to_owned(),
            network_mode: Some("PUBLIC".to_owned()),
            has_capacity_provider: false,
        }),
    );
    fake.agent_gateway.insert(
        (US.to_owned(), "tools-gw-0123456789".to_owned()),
        Ok(AgentGatewayDetails {
            id: "tools-gw-0123456789".to_owned(),
            name: "tools-gw".to_owned(),
            authorizer_type: "NONE".to_owned(),
            protocol_type: "MCP".to_owned(),
            gateway_url: None,
        }),
    );
    fake.agent_browser.insert(
        (US.to_owned(), "custom_browser-0123456789".to_owned()),
        Ok(AgentBrowserDetails {
            id: "custom_browser-0123456789".to_owned(),
            name: "custom-browser".to_owned(),
            network_mode: Some("PUBLIC".to_owned()),
        }),
    );
    fake.agent_code_interpreter.insert(
        (US.to_owned(), "custom_ci-0123456789".to_owned()),
        Ok(AgentCodeInterpreterDetails {
            id: "custom_ci-0123456789".to_owned(),
            name: "custom-ci".to_owned(),
            network_mode: Some("SANDBOX".to_owned()),
        }),
    );

    for rule in agentcore_rules {
        let eval = evaluated(&fake, rule).await;
        assert_eq!(eval.outcome, Outcome::Failed, "{}", rule.id);
        assert_eq!(
            eval.coverage.state(),
            CoverageState::Complete,
            "{}",
            rule.id
        );
        assert!(eval.unread.is_empty(), "{}", rule.id);
        assert!(region_fact(&eval, EU).contains("not available in this Region"));
    }
}

#[tokio::test]
async fn bedrock_agentcore_real_failure_in_supported_region_still_fails_closed() {
    let agentcore_rules = [
        rules::BEDROCK_AGENTCORE_RUNTIME_VPC,
        rules::BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER,
        rules::BEDROCK_AGENTCORE_BROWSER_VPC,
        rules::BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE,
    ];

    for (error, expected_reason) in [
        (CallError::Unavailable, CoverageReason::SourceUnavailable),
        (CallError::Denied, CoverageReason::MissingPermission),
        (CallError::Throttled, CoverageReason::RateLimit),
    ] {
        let mut fake = healthy();
        // EU does not deploy the service, while US is supported and suffers a genuine failure.
        fake.agent_runtimes.insert(
            (EU.to_owned(), None),
            Ok(RegionalService::NotAvailableInRegion),
        );
        fake.agent_gateways.insert(
            (EU.to_owned(), None),
            Ok(RegionalService::NotAvailableInRegion),
        );
        fake.agent_browsers.insert(
            (EU.to_owned(), None),
            Ok(RegionalService::NotAvailableInRegion),
        );
        fake.agent_code_interpreters.insert(
            (EU.to_owned(), None),
            Ok(RegionalService::NotAvailableInRegion),
        );

        fake.agent_runtimes
            .insert((US.to_owned(), None), Err(error));
        fake.agent_gateways
            .insert((US.to_owned(), None), Err(error));
        fake.agent_browsers
            .insert((US.to_owned(), None), Err(error));
        fake.agent_code_interpreters
            .insert((US.to_owned(), None), Err(error));

        let (evaluations, finished_at) = collect::run_all(
            &fake,
            &regions(),
            &PasswordStandard::default(),
            &essential_eight::healthy_settings(),
            &identity_center::healthy_settings(),
            &identity_center::healthy_roster(),
            fake.now_utc,
            lease(),
        )
        .await;
        assert_eq!(
            run_health(None, &evaluations),
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(expected_reason),
            },
            "{error:?} in a supported Region must degrade connector health"
        );

        for rule in agentcore_rules {
            let (_, eval) = evaluations
                .iter()
                .find(|(id, _)| id.id == rule.id)
                .expect("agentcore evaluation");
            let check = collect::result(
                ACCOUNT,
                &regions(),
                rule,
                eval.clone(),
                fake.now_utc,
                finished_at,
            );
            assert_eq!(
                check.outcome(),
                Outcome::InsufficientEvidence,
                "{}",
                rule.id
            );
            assert_eq!(
                check.collection().coverage.state(),
                CoverageState::Partial,
                "{}",
                rule.id
            );
            assert_eq!(
                check.collection().coverage.reasons(),
                &[expected_reason],
                "{}",
                rule.id
            );
            assert_eq!(eval.unread, vec![US.to_owned()], "{}", rule.id);
        }
    }
}

#[tokio::test]
async fn verify_connection_handles_unsupported_bedrock_agentcore_region_without_false_failure() {
    struct AgentCoreRegionProbe {
        regions: Vec<String>,
        unsupported_regions: BTreeSet<String>,
        agentcore_errors: BTreeMap<(String, String), CallError>,
        probed_agentcore: Mutex<Vec<(String, String)>>,
    }

    impl PermissionProbe for AgentCoreRegionProbe {
        fn home_region(&self) -> &str {
            &self.regions[0]
        }

        fn regions(&self) -> Vec<String> {
            self.regions.clone()
        }

        async fn probe(&self, _action: &str) -> Option<CallError> {
            None
        }

        async fn probe_bedrock_agentcore(
            &self,
            action: &str,
            region: &str,
        ) -> Result<RegionalService<()>, CallError> {
            self.probed_agentcore
                .lock()
                .unwrap()
                .push((region.to_owned(), action.to_owned()));
            if self.unsupported_regions.contains(region) {
                return Ok(RegionalService::NotAvailableInRegion);
            }
            if let Some(&err) = self
                .agentcore_errors
                .get(&(region.to_owned(), action.to_owned()))
            {
                return Err(err);
            }
            Ok(RegionalService::Available(()))
        }

        async fn probe_ssm_parameter(&self, _parameter: &str) -> Result<Option<String>, CallError> {
            Ok(None)
        }

        async fn probe_filter_log_events(&self, _log_group: &str) -> Option<CallError> {
            None
        }

        async fn probe_sso_list_instances(&self) -> Result<Vec<IdentityCenterInstance>, CallError> {
            Ok(Vec::new())
        }

        async fn probe_sso_describe_instance(
            &self,
            region: &str,
            instance_arn: &str,
        ) -> Result<IdentityCenterInstanceDetails, CallError> {
            Ok(IdentityCenterInstanceDetails {
                arn: instance_arn.to_owned(),
                identity_store_id: "d-9067000001".to_owned(),
                status: IdentityCenterInstanceStatus::Active,
                permission_sets_enabled: Some(true),
                primary_region: Some(region.to_owned()),
                regions: Vec::new(),
            })
        }

        async fn probe_identity_center_action(
            &self,
            _action: &str,
            _region: &str,
            _instance_arn: &str,
            _identity_store_id: &str,
        ) -> Option<CallError> {
            None
        }
    }

    let cw_unset = EssentialEightSettings::defaults().cw_app_control_logging;

    // 1. home_region lacks Bedrock AgentCore (ap-northeast-3), secondary Region hosts it
    // (us-east-1): Verify probes AgentCore in us-east-1, reports all 8 actions granted, zero
    // missing, zero AgentCore warnings, and Verified health.
    let mixed = AgentCoreRegionProbe {
        regions: vec!["ap-northeast-3".to_owned(), "us-east-1".to_owned()],
        unsupported_regions: BTreeSet::from(["ap-northeast-3".to_owned()]),
        agentcore_errors: BTreeMap::new(),
        probed_agentcore: Mutex::new(Vec::new()),
    };
    let mixed_outcome = verify_with(&mixed, &cw_unset).await;
    assert!(
        mixed_outcome.missing.is_empty(),
        "{:?}",
        mixed_outcome.missing
    );
    assert_eq!(
        mixed_outcome.health,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );
    let ac_perms: Vec<_> = mixed_outcome
        .permissions
        .iter()
        .filter(|p| p.action.starts_with("bedrock-agentcore:"))
        .collect();
    assert_eq!(ac_perms.len(), 8);
    assert!(ac_perms.iter().all(|p| p.granted));
    assert!(
        !mixed_outcome
            .not_checked
            .iter()
            .any(|p| p.action.starts_with("bedrock-agentcore:"))
    );
    let probed = mixed.probed_agentcore.lock().unwrap().clone();
    assert!(probed.iter().any(|(r, _)| r == "ap-northeast-3"));
    assert_eq!(probed.iter().filter(|(r, _)| r == "us-east-1").count(), 8);

    // 2. Real denial/failure in the supported Region still fails closed and degrades health.
    let denied_in_supported = AgentCoreRegionProbe {
        regions: vec!["ap-northeast-3".to_owned(), "us-east-1".to_owned()],
        unsupported_regions: BTreeSet::from(["ap-northeast-3".to_owned()]),
        agentcore_errors: BTreeMap::from([(
            (
                "us-east-1".to_owned(),
                "bedrock-agentcore:GetGateway".to_owned(),
            ),
            CallError::Denied,
        )]),
        probed_agentcore: Mutex::new(Vec::new()),
    };
    let denied_outcome = verify_with(&denied_in_supported, &cw_unset).await;
    assert_eq!(denied_outcome.missing, vec!["bedrock-agentcore:GetGateway"]);
    assert_eq!(
        denied_outcome.health,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );

    // 3. Only unsupported Region(s) selected: Verify must not fail or warn; AgentCore actions are
    // recorded in not_checked with a plain availability reason and health stays Verified.
    let unsupported_only = AgentCoreRegionProbe {
        regions: vec!["ap-northeast-3".to_owned()],
        unsupported_regions: BTreeSet::from(["ap-northeast-3".to_owned()]),
        agentcore_errors: BTreeMap::new(),
        probed_agentcore: Mutex::new(Vec::new()),
    };
    let only_outcome = verify_with(&unsupported_only, &cw_unset).await;
    assert!(
        only_outcome.missing.is_empty(),
        "{:?}",
        only_outcome.missing
    );
    assert_eq!(
        only_outcome.health,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );
    let ac_not_checked: Vec<_> = only_outcome
        .not_checked
        .iter()
        .filter(|p| p.action.starts_with("bedrock-agentcore:"))
        .collect();
    assert_eq!(ac_not_checked.len(), 8);
    assert!(
        ac_not_checked
            .iter()
            .all(|p| p.reason.contains("not available"))
    );
}
