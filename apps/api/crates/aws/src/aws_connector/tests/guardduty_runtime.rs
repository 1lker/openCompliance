//! Contract and offline-replay fixture tests for `aws-guardduty-runtime-and-server-coverage`
//! (`ISM-1906` and `ISM-1907`).

use chrono::Duration as ChronoDuration;

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, EU, ElbTarget, GuardDutyAdditionalConfig,
    GuardDutyDetector, GuardDutyDetectorFeature, Outcome, Page, RuleIdentity, US, collect, details,
    eval_rule, eval_rule_in,
    fixtures::{
        LINUX_INSTANCE_ID, WIN_INSTANCE_ID, classic_lb, ec2_instance, elb_v2_lb, elb_v2_tg,
        gd_cluster_coverage, gd_ec2_coverage,
        guardduty_detector_with_configs as detector_with_runtime_configs,
        guardduty_detector_with_features as detector_with_features, recorded_check,
        running_ec2_with_private_ips, wire_elb_v2_targets,
    },
    healthy, page, regions, replay_eval, replay_eval_in, replayed, rules, settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::EssentialEightSettings, connector_contract::portable,
};

const RULE: RuleIdentity = rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE;

#[tokio::test]
async fn guardduty_runtime_passes_with_healthy_internet_internal_ec2_and_clusters_and_replays() {
    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![
            gd_ec2_coverage(
                LINUX_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.2"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
            gd_ec2_coverage(
                WIN_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.2"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
            gd_cluster_coverage(
                "prod-eks",
                "EKS",
                false,
                "HEALTHY",
                Some("1.6.0"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
            gd_cluster_coverage(
                "prod-ecs",
                "ECS",
                true,
                "HEALTHY",
                None,
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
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
        page(vec![ec2_instance(
            "i-0stopped000000000",
            false,
            false,
            false,
        )]),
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
        page(vec![gd_cluster_coverage(
            "eks-only",
            "EKS",
            false,
            "HEALTHY",
            Some("1.6.0"),
            None,
            Some(fake.now_utc - ChronoDuration::hours(1)),
        )]),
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
            gd_ec2_coverage(
                LINUX_INSTANCE_ID,
                "UNHEALTHY",
                Some("1.7.0"),
                Some("SSM agent offline"),
                Some(fake.now_utc - ChronoDuration::hours(2)),
            ),
            gd_ec2_coverage(
                WIN_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.0"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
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
        page(vec![gd_ec2_coverage(
            LINUX_INSTANCE_ID,
            "HEALTHY",
            Some("1.9.0"),
            None,
            Some(fake.now_utc - ChronoDuration::hours(1)),
        )]),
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
            gd_ec2_coverage(
                LINUX_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.0"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
            gd_ec2_coverage(
                WIN_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.0"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
            gd_cluster_coverage(
                "staging-eks",
                "EKS",
                false,
                "UNHEALTHY",
                Some("1.4.0"),
                Some("DaemonSet pending"),
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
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
            items: vec![gd_ec2_coverage(
                LINUX_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.0"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            )],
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
            gd_ec2_coverage(LINUX_INSTANCE_ID, "PENDING_FUTURE_STATE", None, None, None),
            gd_ec2_coverage(WIN_INSTANCE_ID, "HEALTHY", Some("1.9.0"), None, None),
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
            ec2_instance(LINUX_INSTANCE_ID, true, true, false),
            ec2_instance(WIN_INSTANCE_ID, true, false, true),
        ]),
    );
    multi
        .elb_v2_load_balancers
        .insert((active_region.to_owned(), None), page(Vec::new()));
    multi
        .classic_load_balancers
        .insert((active_region.to_owned(), None), page(Vec::new()));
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
            gd_ec2_coverage(
                LINUX_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.0"),
                None,
                Some(multi.now_utc - ChronoDuration::hours(1)),
            ),
            gd_ec2_coverage(
                WIN_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.0"),
                None,
                Some(multi.now_utc - ChronoDuration::hours(1)),
            ),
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
        page(vec![gd_cluster_coverage(
            "prod-eks",
            "EKS",
            false,
            "HEALTHY",
            Some("1.6.0"),
            None,
            Some(eks_fake.now_utc - ChronoDuration::hours(1)),
        )]),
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
        page(vec![gd_cluster_coverage(
            "fargate-ecs",
            "ECS",
            true,
            "HEALTHY",
            None,
            None,
            Some(fargate_fake.now_utc - ChronoDuration::hours(1)),
        )]),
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
        page(vec![gd_cluster_coverage(
            "ec2-backed-ecs",
            "ECS",
            false,
            "HEALTHY",
            None,
            None,
            Some(ec2_ecs_fake.now_utc - ChronoDuration::hours(1)),
        )]),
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
            ec2_instance(LINUX_INSTANCE_ID, true, true, false),
            ec2_instance(&stopped_secret_id, false, false, false),
        ]),
    );
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_det, None),
        page(vec![
            gd_ec2_coverage(
                LINUX_INSTANCE_ID,
                "HEALTHY",
                Some("1.9.0"),
                None,
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
            gd_ec2_coverage(
                &stopped_secret_id,
                "UNHEALTHY",
                None,
                Some(&format!("{SYNTHETIC_TOKEN} {SYNTHETIC_SECRET}")),
                Some(fake.now_utc - ChronoDuration::hours(1)),
            ),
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

    let check = recorded_check(&fake, RULE, eval, finished_at);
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

#[tokio::test]
async fn guardduty_runtime_classifies_alb_nlb_classic_and_internal_load_balancer_targets() {
    let defaults = EssentialEightSettings::defaults();

    // 1. Internet-facing ALB target (instance) promotes private WIN_INSTANCE_ID to ISM-1906.
    let mut alb = healthy();
    wire_elb_v2_targets(
        &mut alb,
        US,
        elb_v2_lb(
            US,
            "public-alb",
            Some("internet-facing"),
            Some("application"),
        ),
        elb_v2_tg(US, "web-tg", Some("instance")),
        &[WIN_INSTANCE_ID],
    );
    let (eval, finished_at) = eval_rule(&alb, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let text = details(&eval);
    assert!(
        text.contains(&format!("{WIN_INSTANCE_ID} (internet-facing (ISM-1906))"))
            && text.contains(
                "running EC2: 2 internet-facing (ISM-1906), 0 non-internet-facing (ISM-1907)"
            ),
        "ALB target must classify WIN_INSTANCE_ID as ISM-1906: {text}"
    );
    assert_eq!(
        replay_eval(&alb, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // 2. Internet-facing NLB target (IP target matching ENI private IP) promotes private EC2.
    let mut nlb_ip = healthy();
    wire_elb_v2_targets(
        &mut nlb_ip,
        US,
        elb_v2_lb(US, "edge-nlb", Some("internet-facing"), Some("network")),
        elb_v2_tg(US, "edge-ip-tg", Some("ip")),
        &["10.0.1.20"],
    );
    let (eval, finished_at) = eval_rule(&nlb_ip, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(
        details(&eval).contains(&format!("{WIN_INSTANCE_ID} (internet-facing (ISM-1906))")),
        "NLB IP target must classify WIN_INSTANCE_ID as ISM-1906: {}",
        details(&eval)
    );
    assert_eq!(
        replay_eval(&nlb_ip, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // 3. Internet-facing NLB -> internal ALB (TargetType=alb) transitive target promotes EC2.
    let mut nlb_alb = healthy();
    let edge_nlb = elb_v2_lb(US, "edge-nlb", Some("internet-facing"), Some("network"));
    let int_alb = elb_v2_lb(US, "int-alb", Some("internal"), Some("application"));
    let nlb_tg = elb_v2_tg(US, "nlb-alb-tg", Some("alb"));
    let alb_tg = elb_v2_tg(US, "alb-inst-tg", Some("instance"));
    nlb_alb.elb_v2_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![edge_nlb.clone(), int_alb.clone()]),
    );
    nlb_alb.elb_v2_target_groups.insert(
        (US.to_owned(), edge_nlb.arn, None),
        page(vec![nlb_tg.clone()]),
    );
    nlb_alb.elb_v2_target_health.insert(
        (US.to_owned(), nlb_tg.arn),
        Ok(vec![ElbTarget {
            id: int_alb.arn.clone(),
        }]),
    );
    nlb_alb.elb_v2_target_groups.insert(
        (US.to_owned(), int_alb.arn, None),
        page(vec![alb_tg.clone()]),
    );
    nlb_alb.elb_v2_target_health.insert(
        (US.to_owned(), alb_tg.arn),
        Ok(vec![ElbTarget {
            id: WIN_INSTANCE_ID.to_owned(),
        }]),
    );
    let (eval, _) = eval_rule(&nlb_alb, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(
        details(&eval).contains(&format!("{WIN_INSTANCE_ID} (internet-facing (ISM-1906))")),
        "NLB -> internal ALB transitive target must classify WIN_INSTANCE_ID as ISM-1906: {}",
        details(&eval)
    );

    // 4. Internet-facing Classic Load Balancer promotes private EC2 (and tags failure as ISM-1906).
    let mut classic = healthy();
    classic.classic_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![classic_lb(
            "public-classic",
            Some("internet-facing"),
            &[WIN_INSTANCE_ID],
        )]),
    );
    let us_det = format!("detector-{US}");
    classic.guardduty_coverage.insert(
        (US.to_owned(), us_det, None),
        page(vec![gd_ec2_coverage(
            LINUX_INSTANCE_ID,
            "HEALTHY",
            Some("1.9.0"),
            None,
            Some(classic.now_utc - ChronoDuration::hours(1)),
        )]),
    );
    let (eval, finished_at) = eval_rule(&classic, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains(WIN_INSTANCE_ID)
            && text.contains("internet-facing (ISM-1906)")
            && text.contains("absent from GuardDuty ListCoverage"),
        "uncovered Classic-LB target must be reported under ISM-1906: {text}"
    );
    assert_eq!(
        replay_eval(&classic, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    // 5. Internal ALB, NLB, and Classic LB keep private-IP EC2 classified as ISM-1907.
    let mut internal_only = healthy();
    internal_only.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![running_ec2_with_private_ips(
            WIN_INSTANCE_ID,
            &["10.0.1.20"],
            true,
        )]),
    );
    internal_only.elb_v2_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![
            elb_v2_lb(US, "int-alb", Some("internal"), Some("application")),
            elb_v2_lb(US, "int-nlb", Some("internal"), Some("network")),
        ]),
    );
    internal_only.classic_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![classic_lb(
            "int-classic",
            Some("internal"),
            &[WIN_INSTANCE_ID],
        )]),
    );
    let (eval, finished_at) = eval_rule(&internal_only, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let text = details(&eval);
    assert!(
        text.contains(&format!(
            "{WIN_INSTANCE_ID} (non-internet-facing (ISM-1907))"
        )) && text.contains(
            "running EC2: 0 internet-facing (ISM-1906), 1 non-internet-facing (ISM-1907)"
        ),
        "internal load balancers must keep private EC2 as ISM-1907: {text}"
    );
    assert_eq!(
        replay_eval(&internal_only, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn guardduty_runtime_elb_read_failure_yields_insufficient_evidence_never_pass() {
    let defaults = EssentialEightSettings::defaults();

    // 1. ELBv2 DescribeLoadBalancers denied -> InsufficientEvidence, never Pass.
    let mut denied = healthy();
    denied
        .elb_v2_load_balancers
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(&denied, RULE, &defaults).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let (eval, finished_at) = eval_rule(&denied, &defaults, RULE).await;
    assert_eq!(
        replay_eval(&denied, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    // 2. Classic DescribeLoadBalancers throttled -> InsufficientEvidence (RateLimit).
    let mut throttled = healthy();
    throttled
        .classic_load_balancers
        .insert((US.to_owned(), None), Err(CallError::Throttled));
    assert_eq!(
        settled_with(&throttled, RULE, &defaults).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    // 3. DescribeTargetHealth unavailable on an internet-facing ALB -> InsufficientEvidence.
    let mut health_err = healthy();
    let alb = elb_v2_lb(
        US,
        "public-alb",
        Some("internet-facing"),
        Some("application"),
    );
    let tg = elb_v2_tg(US, "web-tg", Some("instance"));
    health_err
        .elb_v2_load_balancers
        .insert((US.to_owned(), None), page(vec![alb.clone()]));
    health_err
        .elb_v2_target_groups
        .insert((US.to_owned(), alb.arn, None), page(vec![tg.clone()]));
    health_err
        .elb_v2_target_health
        .insert((US.to_owned(), tg.arn), Err(CallError::Unavailable));
    assert_eq!(
        settled_with(&health_err, RULE, &defaults).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );

    // 4. Truncated ELB pagination (page 2 fails) -> InsufficientEvidence.
    let mut truncated = healthy();
    truncated.elb_v2_load_balancers.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-2".to_owned()),
        }),
    );
    truncated.elb_v2_load_balancers.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled_with(&truncated, RULE, &defaults).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
}

#[tokio::test]
async fn guardduty_runtime_empty_target_group_keeps_read_complete_and_exposes_no_instance() {
    let defaults = EssentialEightSettings::defaults();
    let mut fake = healthy();
    fake.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![running_ec2_with_private_ips(
            WIN_INSTANCE_ID,
            &["10.0.1.20"],
            true,
        )]),
    );
    wire_elb_v2_targets(
        &mut fake,
        US,
        elb_v2_lb(
            US,
            "public-empty-alb",
            Some("internet-facing"),
            Some("application"),
        ),
        elb_v2_tg(US, "empty-tg", Some("instance")),
        &[],
    );

    assert_eq!(
        settled_with(&fake, RULE, &defaults).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let (eval, finished_at) = eval_rule(&fake, &defaults, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(eval.coverage.state(), CoverageState::Complete);
    let text = details(&eval);
    assert!(
        text.contains(&format!(
            "{WIN_INSTANCE_ID} (non-internet-facing (ISM-1907))"
        )) && text.contains(
            "running EC2: 0 internet-facing (ISM-1906), 1 non-internet-facing (ISM-1907)"
        ),
        "empty target group must expose no instance and keep read complete: {text}"
    );
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );
}
