//! Contract, fixture, and offline replay tests for `aws-inspector-scanning-coverage@2`
//! (EC2 hybrid discovery mode and `@1` backward replay preservation).

use chrono::{DateTime, Duration as ChronoDuration, Utc};

use super::{
    EU, Fake, InspectorAccountStatus, InspectorConfiguration, InspectorCoveredResource, Outcome,
    US, collect,
    essential_eight::healthy_settings,
    eval_rule,
    fixtures::{
        LINUX_INSTANCE_ID, WIN_INSTANCE_ID, ec2_instance,
        export_and_verify_judged_all_versions as export_and_verify_judged, fixed_now,
        inspector_ec2_coverage, recorded_check,
    },
    healthy, page, rules,
};
use crate::{
    aws_connector::essential_eight_settings::EssentialEightSettings, connector_contract::portable,
};

fn hybrid_config(ecr_rescan: Option<&str>) -> InspectorConfiguration {
    InspectorConfiguration {
        ecr_rescan_duration: ecr_rescan.map(str::to_owned),
        ec2_scan_mode: Some("EC2_HYBRID".to_owned()),
        ec2_scan_mode_status: Some("SUCCESS".to_owned()),
    }
}

fn ssm_based_config(ecr_rescan: Option<&str>) -> InspectorConfiguration {
    InspectorConfiguration {
        ecr_rescan_duration: ecr_rescan.map(str::to_owned),
        ec2_scan_mode: Some("EC2_SSM_AGENT_BASED".to_owned()),
        ec2_scan_mode_status: Some("SUCCESS".to_owned()),
    }
}

fn healthy_hybrid() -> Fake {
    let mut fake = healthy();
    for region in [EU, US] {
        fake.inspector_configuration
            .insert(region.to_owned(), Ok(hybrid_config(Some("LIFETIME"))));
    }
    fake
}

async fn evaluate_inspector(
    fake: &Fake,
    settings: &EssentialEightSettings,
) -> (collect::Evaluation, DateTime<Utc>) {
    eval_rule(fake, settings, rules::INSPECTOR_SCANNING_COVERAGE).await
}

#[tokio::test]
async fn inspector_v2_failing_receipt_never_leaks_injected_secrets() {
    let now = fixed_now();
    let strict = healthy_settings().with_require_ec2_hybrid_discovery(true);
    let secrets = [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "AWS_SECRET_ACCESS_KEY",
        "super-secret-value",
        "x-amz-security-token",
        "FwoGZXIvYXdzE",
        "SecretAccessKey",
    ];

    let mut failing = healthy_hybrid();
    failing
        .inspector_configuration
        .insert(US.to_owned(), Ok(ssm_based_config(Some("LIFETIME"))));
    // EU has ECR disabled with synthetic secret text in unused ecr_rescan_duration.
    failing.inspector_account_status.insert(
        EU.to_owned(),
        Ok(InspectorAccountStatus {
            account_status: Some("ENABLED".to_owned()),
            ec2_status: Some("ENABLED".to_owned()),
            ecr_status: Some("DISABLED".to_owned()),
            lambda_status: Some("DISABLED".to_owned()),
            lambda_code_status: Some("DISABLED".to_owned()),
        }),
    );
    failing.inspector_configuration.insert(
        EU.to_owned(),
        Ok(hybrid_config(Some(
            "SecretAccessKey=super-secret-value AWS_SECRET_ACCESS_KEY",
        ))),
    );
    // Inject synthetic secrets into stopped EC2 instance and non-emitted / active coverage rows.
    failing.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ec2_instance(LINUX_INSTANCE_ID, true, true, false),
            ec2_instance(WIN_INSTANCE_ID, true, false, true),
            ec2_instance("i-stopped-AKIAIOSFODNN7EXAMPLE", false, false, false),
        ]),
    );
    failing.inspector_coverage.insert(
        (US.to_owned(), None),
        page(vec![
            inspector_ec2_coverage(
                LINUX_INSTANCE_ID,
                "ACTIVE",
                Some(
                    "AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=super-secret-value x-amz-security-token=FwoGZXIvYXdzE",
                ),
                Some(now - ChronoDuration::hours(6)),
            ),
            inspector_ec2_coverage(
                WIN_INSTANCE_ID,
                "ACTIVE",
                Some("SUCCESSFUL"),
                Some(now - ChronoDuration::days(3)),
            ),
            InspectorCoveredResource {
                account: None,
                resource_id: "ASIAIOSFODNN7EXAMPLE".to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("NETWORK".to_owned()),
                status_code: Some("INACTIVE".to_owned()),
                status_reason: Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned()),
                last_scanned_at: None,
            },
            InspectorCoveredResource {
                account: None,
                resource_id: "SecretAccessKey=super-secret-value".to_owned(),
                resource_type: Some("AWS_ACCOUNT".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("INACTIVE".to_owned()),
                status_reason: Some("x-amz-security-token=FwoGZXIvYXdzE".to_owned()),
                last_scanned_at: None,
            },
        ]),
    );

    let (eval, finished_at) = evaluate_inspector(&failing, &strict).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let check = recorded_check(
        &failing,
        rules::INSPECTOR_SCANNING_COVERAGE,
        eval,
        finished_at,
    );
    assert!(portable::fits("northwind", &check));
    assert_eq!(
        export_and_verify_judged(&check).unwrap().outcome,
        Outcome::Failed
    );
    let serialized = serde_json::to_string(&check).unwrap();
    for secret in secrets {
        assert!(
            !serialized.contains(secret),
            "failing Inspector receipt must not leak secret substring {secret}"
        );
    }
}
