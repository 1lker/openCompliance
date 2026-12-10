//! Contract and offline-replay fixture tests for `aws-guardduty-runtime-and-server-coverage`
//! (IAN-499, `ISM-1906` and `ISM-1907`).

use chrono::{DateTime, Duration as ChronoDuration, Utc};

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, EU, Ec2Instance, Fake,
    GuardDutyAdditionalConfig, GuardDutyCoverageResource, GuardDutyDetector,
    GuardDutyDetectorFeature, Outcome, Page, PasswordStandard, US, collect, details, healthy,
    lease, page, regions, replayed, rules, settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::EssentialEightSettings, connector_contract::portable,
};

const LINUX_INSTANCE_ID: &str = "i-0lnx123456789abcd";
const WIN_INSTANCE_ID: &str = "i-0win123456789abcd";

async fn evaluated(fake: &Fake) -> (collect::Evaluation, DateTime<Utc>) {
    let (evaluations, finished_at) = collect::run_all(
        fake,
        &regions(),
        &PasswordStandard::default(),
        &EssentialEightSettings::defaults(),
        &super::identity_center::healthy_settings(),
        &super::identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let eval = evaluations
        .into_iter()
        .find(|(identity, _)| identity.id == rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE.id)
        .unwrap()
        .1;
    (eval, finished_at)
}

fn detector_with_features(
    id: &str,
    flow: &str,
    dns: &str,
    runtime: &str,
    ec2_agent_mgmt: Option<&str>,
) -> GuardDutyDetector {
    let additional_configuration = ec2_agent_mgmt
        .map(|status| {
            vec![GuardDutyAdditionalConfig {
                name: "EC2_AGENT_MANAGEMENT".to_owned(),
                status: Some(status.to_owned()),
            }]
        })
        .unwrap_or_default();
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
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.2".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.2".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: "prod-eks".to_owned(),
                resource_type: Some("EKS".to_owned()),
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.6.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: "prod-ecs".to_owned(),
                resource_type: Some("ECS".to_owned()),
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: None,
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );

    let (eval, finished_at) = evaluated(&fake).await;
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

    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    let record = serde_json::to_value(&check).unwrap();
    let serialized = record.to_string();
    assert!(!serialized.contains("AKIA") && !serialized.contains("aws_secret"));
    let verified = replayed(
        record,
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE.check_prefix,
    )
    .unwrap();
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
    let (eval, finished_at) = evaluated(&fake).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains("RUNTIME_MONITORING") && text.contains("disabled"),
        "{text}"
    );
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE.check_prefix,
        )
        .unwrap()
        .outcome,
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

    // EC2_AGENT_MANAGEMENT disabled when zero EC2 instances run (EKS-only Region) -> Passed.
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
        Ok(detector_with_features(
            &us_det,
            "ENABLED",
            "ENABLED",
            "ENABLED",
            Some("DISABLED"),
        )),
    );
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det, None),
        page(vec![GuardDutyCoverageResource {
            resource_id: "eks-only".to_owned(),
            resource_type: Some("EKS".to_owned()),
            coverage_status: Some("HEALTHY".to_owned()),
            agent_version: Some("1.6.0".to_owned()),
            issue: None,
            updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
        }]),
    );
    assert_eq!(
        settled_with(
            &fake,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await,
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
                coverage_status: Some("UNHEALTHY".to_owned()),
                agent_version: Some("1.7.0".to_owned()),
                issue: Some("SSM agent offline".to_owned()),
                updated_at: Some(fake.now_utc - ChronoDuration::hours(2)),
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );
    let (eval, _) = evaluated(&fake).await;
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
            coverage_status: Some("HEALTHY".to_owned()),
            agent_version: Some("1.9.0".to_owned()),
            issue: None,
            updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
        }]),
    );
    let (eval, _) = evaluated(&fake).await;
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
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: "staging-eks".to_owned(),
                resource_type: Some("EKS".to_owned()),
                coverage_status: Some("UNHEALTHY".to_owned()),
                agent_version: Some("1.4.0".to_owned()),
                issue: Some("DaemonSet pending".to_owned()),
                updated_at: Some(fake.now_utc - ChronoDuration::hours(1)),
            },
        ]),
    );
    let (eval, _) = evaluated(&fake).await;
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
    let (eval, finished_at) = evaluated(&fake).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE.check_prefix,
        )
        .unwrap()
        .outcome,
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
    let (eval, _) = evaluated(&fake).await;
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
                coverage_status: Some("PENDING_FUTURE_STATE".to_owned()),
                agent_version: None,
                issue: None,
                updated_at: None,
            },
            GuardDutyCoverageResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("EC2".to_owned()),
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: None,
            },
        ]),
    );
    assert_eq!(
        settled_with(
            &fake,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await
        .0,
        Outcome::InsufficientEvidence
    );
}
