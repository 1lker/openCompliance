//! Contract and offline-replay fixture tests for `aws-guardduty-runtime-and-server-coverage`
//! (`ISM-1906` and `ISM-1907`).

use chrono::Duration as ChronoDuration;

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, EU, Ec2Instance, GuardDutyAdditionalConfig,
    GuardDutyCoverageResource, GuardDutyDetector, GuardDutyDetectorFeature, Outcome, Page,
    RuleIdentity, US, collect, details, eval_rule, eval_rule_in, healthy, page, regions,
    replay_eval, replay_eval_in, replayed, rules, settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::EssentialEightSettings, connector_contract::portable,
};

const RULE: RuleIdentity = rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE;
const LINUX_INSTANCE_ID: &str = "i-0lnx123456789abcd";
const WIN_INSTANCE_ID: &str = "i-0win123456789abcd";

fn detector_with_runtime_configs(
    id: &str,
    flow: &str,
    dns: &str,
    runtime: &str,
    additional: &[(&str, &str)],
) -> GuardDutyDetector {
    let additional_configuration = additional
        .iter()
        .map(|(name, status)| GuardDutyAdditionalConfig {
            name: (*name).to_owned(),
            status: Some((*status).to_owned()),
        })
        .collect();
    GuardDutyDetector {
        id: id.to_owned(),
        status: Some("ENABLED".to_owned()),
        features: vec![
            GuardDutyDetectorFeature {
                name: "FLOW_LOGS".to_owned(),
                status: Some(flow.to_owned()),
                additional_configuration: Vec::new(),
            },
            GuardDutyDetectorFeature {
                name: "DNS_LOGS".to_owned(),
                status: Some(dns.to_owned()),
                additional_configuration: Vec::new(),
            },
            GuardDutyDetectorFeature {
                name: "RUNTIME_MONITORING".to_owned(),
                status: Some(runtime.to_owned()),
                additional_configuration,
            },
        ],
    }
}

fn detector_with_features(
    id: &str,
    flow: &str,
    dns: &str,
    runtime: &str,
    ec2_agent_mgmt: Option<&str>,
) -> GuardDutyDetector {
    match ec2_agent_mgmt {
        Some(status) => detector_with_runtime_configs(
            id,
            flow,
            dns,
            runtime,
            &[("EC2_AGENT_MANAGEMENT", status)],
        ),
        None => detector_with_runtime_configs(id, flow, dns, runtime, &[]),
    }
}

#[tokio::test]
async fn guardduty_runtime_passes_with_healthy_internet_internal_ec2_and_clusters_and_replays() {
    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![
            GuardDutyCoverageResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.2".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.2".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: "prod-eks".to_owned(),
                resource_type: Some("EKS".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.6.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: "prod-ecs".to_owned(),
                resource_type: Some("ECS".to_owned()),
                ecs_is_fargate: true,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: None,
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );

    let (eval, finished_at) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let text = details(&eval);
    assert!(text.contains(&us_det), "missing detector ID: {text}");
    assert!(
        text.contains("FLOW_LOGS=ENABLED"),
        "missing FLOW_LOGS: {text}"
    );
    assert!(
        text.contains("DNS_LOGS=ENABLED"),
        "missing DNS_LOGS: {text}"
    );
    assert!(
        text.contains("RUNTIME_MONITORING=ENABLED"),
        "missing RUNTIME_MONITORING: {text}"
    );
    assert!(
        text.contains("EC2_AGENT_MANAGEMENT=ENABLED"),
        "missing EC2_AGENT_MANAGEMENT: {text}"
    );
    assert!(
        text.contains("internet-facing (ISM-1906)")
            && text.contains("non-internet-facing (ISM-1907)"),
        "exposure split must distinguish ISM-1906 and ISM-1907: {text}"
    );
    assert!(
        text.contains(LINUX_INSTANCE_ID)
            && text.contains(WIN_INSTANCE_ID)
            && text.contains("prod-eks")
            && text.contains("prod-ecs")
            && text.contains("agentVersion=1.9.2"),
        "missing per-server coverage evidence: {text}"
    );

    let check = collect::result(ACCOUNT, &regions(), RULE, eval, fake.now_utc, finished_at);
    let record = serde_json::to_value(&check).unwrap();
    let verified = replayed(record, RULE.check_prefix).unwrap();
    assert_eq!(verified.outcome, Outcome::Passed);

    // Tampering with the exported portable bundle's outcome must fail digest verification.
    let mut bundle = portable::export("northwind", &check).unwrap();
    bundle.record["outcome"] = serde_json::Value::String("failed".to_owned());
    assert!(bundle.replay_judged(rules::ALL, &rules::JUDGES).is_err());
}

#[tokio::test]
async fn guardduty_runtime_fails_when_required_features_or_ec2_agent_management_disabled() {
    let us_det = format!("detector-{US}");

    // Acceptance 1(b): RUNTIME_MONITORING disabled -> Failed.
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_features(
            &us_det,
            "ENABLED",
            "ENABLED",
            "DISABLED",
            Some("ENABLED"),
        )),
    );
    let (eval, finished_at) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains("RUNTIME_MONITORING") && text.contains("disabled"),
        "{text}"
    );
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    // FLOW_LOGS disabled -> Failed.
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_features(
            &us_det,
            "DISABLED",
            "ENABLED",
            "ENABLED",
            Some("ENABLED"),
        )),
    );
    assert_eq!(
        settled_with(
            &fake,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await
        .0,
        Outcome::Failed
    );

    // DNS_LOGS disabled -> Failed.
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_features(
            &us_det,
            "ENABLED",
            "DISABLED",
            "ENABLED",
            Some("ENABLED"),
        )),
    );
    assert_eq!(
        settled_with(
            &fake,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await
        .0,
        Outcome::Failed
    );

    // EC2_AGENT_MANAGEMENT disabled while EC2 instances run -> Failed.
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_features(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            Some("DISABLED"),
        )),
    );
    assert_eq!(
        settled_with(
            &fake,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await
        .0,
        Outcome::Failed
    );

    // EC2_AGENT_MANAGEMENT disabled when zero EC2 instances run (EKS-only Region with
    // EKS_ADDON_MANAGEMENT enabled) -> Passed.
    let mut fake = healthy();
    fake.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![Ec2Instance {
            id: "i-0stopped000000000".to_owned(),
            running: false,
            public_ip: false,
            is_windows: false,
        }]),
    );
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_runtime_configs(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            &[
                ("EC2_AGENT_MANAGEMENT", "DISABLED"),
                ("EKS_ADDON_MANAGEMENT", "ENABLED"),
            ],
        )),
    );
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det, None),
        page(vec![GuardDutyCoverageResource {
            resource_id: "eks-only".to_owned(),
            resource_type: Some("EKS".to_owned()),
            ecs_is_fargate: false,
            coverage_status: Some("HEALTHY".to_owned()),
            agent_version: Some("1.6.0".to_owned()),
            issue: None,
            updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
        }]),
    );
    assert_eq!(
        settled_with(&fake, RULE, &EssentialEightSettings::defaults()).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn guardduty_runtime_fails_on_unhealthy_or_uncovered_running_servers_and_clusters() {
    let us_det = format!("detector-{US}");

    // Acceptance 1(c): UNHEALTHY running internet-facing EC2 instance with issue text -> Failed.
    let mut fake = healthy();
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![
            GuardDutyCoverageResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("UNHEALTHY".to_owned()),
                agent_version: Some("1.7.0".to_owned()),
                issue: Some("SSM agent offline".to_owned()),
                updated_at: Some(fake.now_utc - ChronoDuration::hours(2)),
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );
    let (eval, _) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains(LINUX_INSTANCE_ID)
            && text.contains("internet-facing (ISM-1906)")
            && text.contains("UNHEALTHY")
            && text.contains("SSM agent offline"),
        "{text}"
    );

    // Acceptance 1(c): Running internal EC2 instance absent from ListCoverage -> Failed.
    let mut fake = healthy();
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![GuardDutyCoverageResource {
            resource_id: LINUX_INSTANCE_ID.to_owned(),
            resource_type: Some("EC2".to_owned()),
            ecs_is_fargate: false,
            coverage_status: Some("HEALTHY".to_owned()),
            agent_version: Some("1.9.0".to_owned()),
            issue: None,
            updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
        }]),
    );
    let (eval, _) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains(WIN_INSTANCE_ID)
            && text.contains("non-internet-facing (ISM-1907)")
            && text.contains("absent from GuardDuty ListCoverage"),
        "{text}"
    );

    // UNHEALTHY EKS cluster -> Failed.
    let mut fake = healthy();
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det, None),
        page(vec![
            GuardDutyCoverageResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: "staging-eks".to_owned(),
                resource_type: Some("EKS".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("UNHEALTHY".to_owned()),
                agent_version: Some("1.4.0".to_owned()),
                issue: Some("DaemonSet pending".to_owned()),
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );
    let (eval, _) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(details(&eval).contains("staging-eks"));
}

#[tokio::test]
async fn guardduty_runtime_disabled_detector_and_errors_yield_insufficient_evidence_never_pass() {
    let us_det = format!("detector-{US}");

    // Acceptance 1(d): No GuardDuty detector in a Region (paid service) -> InsufficientEvidence.
    let mut fake = healthy();
    fake.detectors
        .insert((US.to_owned(), None), page(Vec::new()));
    let (eval, finished_at) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    // Detector explicitly DISABLED -> InsufficientEvidence (never Failed).
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(GuardDutyDetector {
            id: us_det.clone(),
            status: Some("DISABLED".to_owned()),
            features: Vec::new(),
        }),
    );
    assert_eq!(
        settled_with(
            &fake,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );

    // Acceptance 2: Denied GuardDuty ListCoverage -> InsufficientEvidence with MissingPermission.
    let mut fake = healthy();
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        Err(CallError::Denied),
    );
    let (outcome, state, reasons) = settled_with(
        &fake,
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        &EssentialEightSettings::defaults(),
    )
    .await;
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(state, CoverageState::Partial);
    assert_eq!(reasons, vec![CoverageReason::MissingPermission]);

    // Acceptance 2: HTTP 429 throttled GetDetector -> InsufficientEvidence with RateLimit.
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (EU.to_owned(), format!("detector-{EU}")),
        Err(CallError::Throttled),
    );
    let (outcome, state, reasons) = settled_with(
        &fake,
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        &EssentialEightSettings::defaults(),
    )
    .await;
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(state, CoverageState::Partial);
    assert_eq!(reasons, vec![CoverageReason::RateLimit]);

    // Acceptance 2: Incomplete ListCoverage pagination (page 2 fails) -> InsufficientEvidence.
    let mut fake = healthy();
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        Ok(Page {
            items: vec![GuardDutyCoverageResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            }],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), Some("page-2".to_owned())),
        Err(CallError::Unavailable),
    );
    let (eval, _) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        eval,
        fake.now_utc,
        fake.now_utc,
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert!(
        check
            .observations()
            .iter()
            .any(|o| o.detail.contains("GuardDuty ListCoverage"))
    );
    // Relabelling an incomplete-coverage record to Passed must fail offline replay.
    let mut relabelled = serde_json::to_value(&check).unwrap();
    relabelled["outcome"] = serde_json::json!("passed");
    assert!(
        replayed(
            relabelled,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE.check_prefix,
        )
        .is_err()
    );

    // Acceptance 2: Unreadable EC2 DescribeInstances leaves exposure unclassified -> InsufficientEvidence.
    let mut fake = healthy();
    fake.ec2_instances
        .insert((US.to_owned(), None), Err(CallError::Denied));
    let (outcome, state, reasons) = settled_with(
        &fake,
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        &EssentialEightSettings::defaults(),
    )
    .await;
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(state, CoverageState::Partial);
    assert_eq!(reasons, vec![CoverageReason::MissingPermission]);

    // Undocumented coverageStatus -> InsufficientEvidence (never silently passes).
    let mut fake = healthy();
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det, None),
        page(vec![
            GuardDutyCoverageResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("PENDING_FUTURE_STATE".to_owned()),
                agent_version: None,
                issue: None,
                updated_at: None,
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: None,
            },
        ]),
    );
    assert_eq!(
        settled_with(&fake, RULE, &EssentialEightSettings::defaults())
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn guardduty_runtime_scopes_features_to_active_workloads_and_checks_eks_ecs_agent_management()
{
    let defaults = EssentialEightSettings::defaults();

    // Case B: Multi-Region account with active ap-southeast-2 (EC2 + all features enabled +
    // healthy) and idle us-west-2 (enabled detector, 0 running EC2, 0 EKS/ECS,
    // RUNTIME_MONITORING/FLOW_LOGS/DNS_LOGS DISABLED) -> Passed.
    let active_region = "ap-southeast-2";
    let idle_region = "us-west-2";
    let custom_regions = vec![active_region.to_owned(), idle_region.to_owned()];
    let mut multi = healthy();
    let active_det = format!("detector-{active_region}");
    let idle_det = format!("detector-{idle_region}");

    multi.ec2_instances.insert(
        (active_region.to_owned(), None),
        page(vec![
            Ec2Instance {
                id: LINUX_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: true,
                is_windows: false,
            },
            Ec2Instance {
                id: WIN_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: false,
                is_windows: true,
            },
        ]),
    );
    multi.detectors.insert(
        (active_region.to_owned(), None),
        page(vec![active_det.clone()]),
    );
    multi.guardduty_detector.insert(
        (active_region.to_owned(), active_det.clone()),
        Ok(detector_with_runtime_configs(
            &active_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            &[("EC2_AGENT_MANAGEMENT", "ENABLED")],
        )),
    );
    multi.guardduty_coverage.insert(
        (active_region.to_owned(), active_det, None),
        page(vec![
            GuardDutyCoverageResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(multi.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(multi.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );

    multi
        .ec2_instances
        .insert((idle_region.to_owned(), None), page(Vec::new()));
    multi
        .detectors
        .insert((idle_region.to_owned(), None), page(vec![idle_det.clone()]));
    multi.guardduty_detector.insert(
        (idle_region.to_owned(), idle_det.clone()),
        Ok(detector_with_runtime_configs(
            &idle_det,
            "DISABLED",
            "DISABLED",
            "DISABLED",
            &[("EC2_AGENT_MANAGEMENT", "DISABLED")],
        )),
    );
    multi
        .guardduty_coverage
        .insert((idle_region.to_owned(), idle_det, None), page(Vec::new()));

    let (eval, finished_at) = eval_rule_in(&multi, &custom_regions, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(
        replay_eval_in(&multi, &custom_regions, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    let us_det = format!("detector-{US}");

    // Case A (EKS): Region with EKS cluster and EKS_ADDON_MANAGEMENT=DISABLED -> Failed;
    // enabling EKS_ADDON_MANAGEMENT -> Passed (even with EC2_AGENT_MANAGEMENT=DISABLED and 0 EC2).
    let mut eks_fake = healthy();
    eks_fake
        .ec2_instances
        .insert((US.to_owned(), None), page(Vec::new()));
    eks_fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![GuardDutyCoverageResource {
            resource_id: "prod-eks".to_owned(),
            resource_type: Some("EKS".to_owned()),
            ecs_is_fargate: false,
            coverage_status: Some("HEALTHY".to_owned()),
            agent_version: Some("1.6.0".to_owned()),
            issue: None,
            updated_at: Some(eks_fake.now_utc - ChronoDuration::hours(1)),
        }]),
    );
    eks_fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_runtime_configs(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            &[
                ("EC2_AGENT_MANAGEMENT", "DISABLED"),
                ("EKS_ADDON_MANAGEMENT", "DISABLED"),
            ],
        )),
    );
    let (eval, finished_at) = eval_rule(&eks_fake, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(details(&eval).contains("EKS_ADDON_MANAGEMENT"));
    assert_eq!(
        replay_eval(&eks_fake, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    eks_fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_runtime_configs(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            &[
                ("EC2_AGENT_MANAGEMENT", "DISABLED"),
                ("EKS_ADDON_MANAGEMENT", "ENABLED"),
            ],
        )),
    );
    assert_eq!(
        settled_with(&eks_fake, RULE, &defaults).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Case A (ECS Fargate): Region with Fargate ECS cluster (ecs_is_fargate: true) and
    // ECS_FARGATE_AGENT_MANAGEMENT=DISABLED -> Failed; enabled -> Passed.
    let mut fargate_fake = healthy();
    fargate_fake
        .ec2_instances
        .insert((US.to_owned(), None), page(Vec::new()));
    fargate_fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![GuardDutyCoverageResource {
            resource_id: "fargate-ecs".to_owned(),
            resource_type: Some("ECS".to_owned()),
            ecs_is_fargate: true,
            coverage_status: Some("HEALTHY".to_owned()),
            agent_version: None,
            issue: None,
            updated_at: Some(fargate_fake.now_utc - ChronoDuration::hours(1)),
        }]),
    );
    fargate_fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_runtime_configs(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            &[
                ("EC2_AGENT_MANAGEMENT", "DISABLED"),
                ("ECS_FARGATE_AGENT_MANAGEMENT", "DISABLED"),
            ],
        )),
    );
    let (eval, finished_at) = eval_rule(&fargate_fake, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(details(&eval).contains("ECS_FARGATE_AGENT_MANAGEMENT"));
    assert_eq!(
        replay_eval(&fargate_fake, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    fargate_fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_runtime_configs(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            &[
                ("EC2_AGENT_MANAGEMENT", "DISABLED"),
                ("ECS_FARGATE_AGENT_MANAGEMENT", "ENABLED"),
            ],
        )),
    );
    let (eval, finished_at) = eval_rule(&fargate_fake, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(details(&eval).contains("launchType=Fargate"));
    assert_eq!(
        replay_eval(&fargate_fake, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // Case A (EC2-backed ECS): Region with EC2-backed ECS cluster (ecs_is_fargate: false) and
    // ECS_FARGATE_AGENT_MANAGEMENT=DISABLED -> Passed (both with 0 EC2 and with running EC2 +
    // EC2_AGENT_MANAGEMENT=ENABLED).
    let mut ec2_ecs_fake = healthy();
    ec2_ecs_fake
        .ec2_instances
        .insert((US.to_owned(), None), page(Vec::new()));
    ec2_ecs_fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![GuardDutyCoverageResource {
            resource_id: "ec2-backed-ecs".to_owned(),
            resource_type: Some("ECS".to_owned()),
            ecs_is_fargate: false,
            coverage_status: Some("HEALTHY".to_owned()),
            agent_version: None,
            issue: None,
            updated_at: Some(ec2_ecs_fake.now_utc - ChronoDuration::hours(1)),
        }]),
    );
    ec2_ecs_fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_runtime_configs(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            &[
                ("EC2_AGENT_MANAGEMENT", "DISABLED"),
                ("ECS_FARGATE_AGENT_MANAGEMENT", "DISABLED"),
            ],
        )),
    );
    assert_eq!(
        settled_with(&ec2_ecs_fake, RULE, &defaults).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Case C: Region with enabled detector, RUNTIME_MONITORING=DISABLED, 0 observed workloads,
    // and DescribeInstances (or ListCoverage) Err(Denied) -> InsufficientEvidence (NO spurious Failed).
    let mut ec2_denied = healthy();
    ec2_denied
        .ec2_instances
        .insert((US.to_owned(), None), Err(CallError::Denied));
    ec2_denied
        .guardduty_coverage
        .insert((US.to_owned(), us_det.clone(), None), page(Vec::new()));
    ec2_denied.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(detector_with_runtime_configs(
            &us_det,
            "DISABLED",
            "DISABLED",
            "DISABLED",
            &[],
        )),
    );
    assert_eq!(
        settled_with(&ec2_denied, RULE, &defaults).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let (eval, finished_at) = eval_rule(&ec2_denied, &defaults, RULE).await;
    assert_ne!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.coverage.state(), CoverageState::Partial);
    assert!(
        !details(&eval).contains("has required feature"),
        "unread EC2 inventory must not emit spurious disabled-feature failure"
    );
    assert_eq!(
        replay_eval(&ec2_denied, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    let mut cov_denied = healthy();
    cov_denied
        .ec2_instances
        .insert((US.to_owned(), None), page(Vec::new()));
    cov_denied.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        Err(CallError::Denied),
    );
    cov_denied.guardduty_detector.insert(
        (US.to_owned(), us_det),
        Ok(detector_with_runtime_configs(
            &format!("detector-{US}"),
            "DISABLED",
            "DISABLED",
            "DISABLED",
            &[],
        )),
    );
    assert_eq!(
        settled_with(&cov_denied, RULE, &defaults).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn guardduty_runtime_failing_receipt_never_leaks_injected_secrets_or_tokens() {
    const SYNTHETIC_KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
    const SYNTHETIC_TEMP_KEY_ID: &str = "ASIAIOSFODNN7EXAMPLE";
    const SYNTHETIC_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const SYNTHETIC_TOKEN: &str = "x-amz-security-token=FwoGZXIvYXdzEXAMPLE";

    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    let disabled_det = format!("det-disabled-{SYNTHETIC_TEMP_KEY_ID}");
    fake.detectors.insert(
        (US.to_owned(), None),
        page(vec![us_det.clone(), disabled_det.clone()]),
    );
    // Failing enabled detector (RUNTIME_MONITORING=DISABLED) with injected secret material on
    // non-required features and extra additional configurations, plus a DISABLED secondary
    // detector and a stopped EC2 instance carrying synthetic tokens/secrets.
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(GuardDutyDetector {
            id: us_det.clone(),
            status: Some("ENABLED".to_owned()),
            features: vec![
                GuardDutyDetectorFeature {
                    name: "FLOW_LOGS".to_owned(),
                    status: Some("ENABLED".to_owned()),
                    additional_configuration: Vec::new(),
                },
                GuardDutyDetectorFeature {
                    name: "DNS_LOGS".to_owned(),
                    status: Some("ENABLED".to_owned()),
                    additional_configuration: Vec::new(),
                },
                GuardDutyDetectorFeature {
                    name: "RUNTIME_MONITORING".to_owned(),
                    status: Some("DISABLED".to_owned()),
                    additional_configuration: vec![
                        GuardDutyAdditionalConfig {
                            name: "EC2_AGENT_MANAGEMENT".to_owned(),
                            status: Some("ENABLED".to_owned()),
                        },
                        GuardDutyAdditionalConfig {
                            name: format!("EXTRA_{SYNTHETIC_KEY_ID}"),
                            status: Some(SYNTHETIC_SECRET.to_owned()),
                        },
                    ],
                },
                GuardDutyDetectorFeature {
                    name: format!("S3_DATA_EVENTS_{SYNTHETIC_KEY_ID}"),
                    status: Some(SYNTHETIC_TOKEN.to_owned()),
                    additional_configuration: Vec::new(),
                },
            ],
        }),
    );
    fake.guardduty_detector.insert(
        (US.to_owned(), disabled_det),
        Ok(GuardDutyDetector {
            id: format!("det-disabled-{SYNTHETIC_TEMP_KEY_ID}"),
            status: Some("DISABLED".to_owned()),
            features: vec![GuardDutyDetectorFeature {
                name: format!("SECRET_{SYNTHETIC_SECRET}"),
                status: Some(SYNTHETIC_TOKEN.to_owned()),
                additional_configuration: Vec::new(),
            }],
        }),
    );
    let stopped_secret_id = format!("i-stopped-{SYNTHETIC_KEY_ID}");
    fake.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![
            Ec2Instance {
                id: LINUX_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: true,
                is_windows: false,
            },
            Ec2Instance {
                id: stopped_secret_id.clone(),
                running: false,
                public_ip: false,
                is_windows: false,
            },
        ]),
    );
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det, None),
        page(vec![
            GuardDutyCoverageResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: stopped_secret_id,
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("UNHEALTHY".to_owned()),
                agent_version: None,
                issue: Some(format!("{SYNTHETIC_TOKEN} {SYNTHETIC_SECRET}")),
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );
    // Simulate a failed HTTP/SDK coverage call in EU whose raw error body/headers are discarded
    // at the SDK boundary into fieldless CallError.
    fake.guardduty_coverage.insert(
        (EU.to_owned(), format!("detector-{EU}"), None),
        Err(CallError::Unavailable),
    );

    let (eval, finished_at) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let obs = details(&eval);
    assert!(
        obs.contains("RUNTIME_MONITORING") && obs.contains("GuardDuty ListCoverage"),
        "expected failing feature and EU coverage error in observations: {obs}"
    );

    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        RULE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &check));

    let bundle = portable::export("northwind", &check).unwrap();
    let serialized = serde_json::to_string(&bundle).unwrap();
    for secret in [
        SYNTHETIC_KEY_ID,
        SYNTHETIC_TEMP_KEY_ID,
        SYNTHETIC_SECRET,
        SYNTHETIC_TOKEN,
        "AKIA",
        "ASIA",
        "x-amz-security-token",
        "aws_secret",
    ] {
        assert!(
            !serialized.contains(secret),
            "exported failing receipt must not leak {secret}"
        );
    }
    assert_eq!(
        replayed(serde_json::to_value(&check).unwrap(), RULE.check_prefix)
            .unwrap()
            .outcome,
        Outcome::Failed
    );
}
