//! Contract and offline-replay fixture tests for `aws-guardduty-runtime-and-server-coverage`
//! (`ISM-1906` and `ISM-1907`).

use chrono::Duration as ChronoDuration;

use super::{
    CallError, EU, GuardDutyAdditionalConfig, GuardDutyDetector, GuardDutyDetectorFeature, Outcome,
    RuleIdentity, US, details, eval_rule,
    fixtures::{LINUX_INSTANCE_ID, ec2_instance, gd_ec2_coverage, recorded_check},
    healthy, page, replayed, rules,
};
use crate::{
    aws_connector::essential_eight_settings::EssentialEightSettings, connector_contract::portable,
};

const RULE: RuleIdentity = rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE;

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
    let (complete, _) = eval_rule(&fake, &EssentialEightSettings::defaults(), RULE).await;
    let resources = complete.failing_resources.unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(
        resources[0].id,
        format!("guardduty-detector/{US}/detector-{US}")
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
    assert!(check.failing_resources().is_empty());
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
