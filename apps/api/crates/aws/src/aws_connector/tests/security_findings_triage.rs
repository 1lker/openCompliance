//! Contract, batching, and offline-replay fixture tests for
//! `aws-security-findings-timely-triage` (`ISM-1228`).

use aws_sdk_guardduty::types::{AccessKeyDetails, Finding, Resource as GuardDutyResource, Service};
use aws_sdk_securityhub::types::{
    AwsIamAccessKeyDetails, AwsSecurityFinding, RecordState, Resource as SecurityHubResource,
    ResourceDetails, Severity, SeverityLabel, Workflow, WorkflowStatus,
};
use chrono::Duration as ChronoDuration;
use open_compliance_core::canonical_json::hex_lower;
use sha2::{Digest as _, Sha256};

use super::{
    ACCOUNT, CallError, Outcome, RuleIdentity, US, eval_rule, fixtures::recorded_check, healthy,
    page, replay_eval, rules,
};
use crate::{
    aws_connector::{
        essential_eight_settings::EssentialEightSettings,
        sdk::{parse_guardduty_finding, parse_security_hub_threat_finding},
    },
    connector_contract::portable,
};

const RULE: RuleIdentity = rules::SECURITY_FINDINGS_TIMELY_TRIAGE;

fn triage_settings() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_triage_min_severity("low")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
        .with_medium_triage_sla_hours(72)
        .with_low_triage_sla_hours(168)
}

#[tokio::test]
async fn security_hub_iam_access_key_overdue_finding_redacts_key_id_and_shortens_finding_arn() {
    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    let settings = triage_settings();

    let overdue_crit = (fake.now_utc - ChronoDuration::hours(6)).to_rfc3339();
    let overdue_high = (fake.now_utc - ChronoDuration::hours(30)).to_rfc3339();

    let raw_sh_with_principal = AwsSecurityFinding::builder()
        .id("arn:aws:guardduty:us-east-1:111122223333:detector/abc/finding/deadbeef")
        .aws_account_id(ACCOUNT)
        .region(US)
        .product_name("GuardDuty")
        .title("IAM access key compromised")
        .types("UnauthorizedAccess:IAMUser/MaliciousIPCaller")
        .severity(
            Severity::builder()
                .label(SeverityLabel::from("CRITICAL"))
                .build(),
        )
        .record_state(RecordState::from("ACTIVE"))
        .workflow(
            Workflow::builder()
                .status(WorkflowStatus::from("NEW"))
                .build(),
        )
        .resources(
            SecurityHubResource::builder()
                .r#type("AwsIamAccessKey")
                .id("AWS::IAM::AccessKey:AKIAIOSFODNN7EXAMPLE")
                .details(
                    ResourceDetails::builder()
                        .aws_iam_access_key(
                            AwsIamAccessKeyDetails::builder()
                                .access_key_id("AKIAIOSFODNN7EXAMPLE")
                                .principal_name("deploy-bot")
                                .build(),
                        )
                        .build(),
                )
                .build(),
        )
        .created_at(overdue_crit.as_str())
        .updated_at(overdue_crit.as_str())
        .build();

    let raw_sh_temp_key = AwsSecurityFinding::builder()
        .id("arn:aws:securityhub:us-east-1:111122223333:finding/ASIAIOSFODNN7EXAMPLE")
        .aws_account_id(ACCOUNT)
        .region(US)
        .product_name("Macie")
        .title("Temporary IAM credential exposed")
        .severity(
            Severity::builder()
                .label(SeverityLabel::from("HIGH"))
                .build(),
        )
        .record_state(RecordState::from("ACTIVE"))
        .workflow(
            Workflow::builder()
                .status(WorkflowStatus::from("NEW"))
                .build(),
        )
        .resources(
            SecurityHubResource::builder()
                .r#type("AwsIamAccessKey")
                .id("ASIAIOSFODNN7EXAMPLE")
                .build(),
        )
        .created_at(overdue_high.as_str())
        .updated_at(overdue_high.as_str())
        .build();

    let raw_gd_access_key = Finding::builder()
        .id("gd-iam-key-overdue")
        .account_id(ACCOUNT)
        .r#type("UnauthorizedAccess:IAMUser/MaliciousIPCaller")
        .title("External IAM credential use")
        .severity(8.5)
        .created_at(overdue_high.as_str())
        .updated_at(overdue_high.as_str())
        .service(Service::builder().archived(false).build())
        .resource(
            GuardDutyResource::builder()
                .access_key_details(
                    AccessKeyDetails::builder()
                        .access_key_id("AKIAIOSFODNN7EXAMPLE")
                        .user_name("ci-user")
                        .build(),
                )
                .build(),
        )
        .build();

    let parsed_sh_1 = parse_security_hub_threat_finding(&raw_sh_with_principal).unwrap();
    let parsed_sh_2 = parse_security_hub_threat_finding(&raw_sh_temp_key).unwrap();
    let parsed_gd = parse_guardduty_finding(&raw_gd_access_key).unwrap();

    fake.security_hub_threat_findings
        .insert((US.to_owned(), None), page(vec![parsed_sh_1, parsed_sh_2]));
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![parsed_gd.id.clone()]),
    );
    fake.guardduty_findings
        .insert((US.to_owned(), us_det), Ok(vec![parsed_gd]));

    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);

    let check = recorded_check(&fake, RULE, eval, finished_at);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &check));

    let bundle = portable::export("northwind", &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let serialized = std::str::from_utf8(&bytes).unwrap();

    for expected in ["deadbeef", "deploy-bot", "iam-access-key", "ci-user"] {
        assert!(
            serialized.contains(expected),
            "exported failing receipt must retain safe identifier {expected}: {serialized}"
        );
    }
    for forbidden in [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "AKIA",
        "ASIA",
        "AWS::IAM::AccessKey",
        "arn:aws:guardduty:",
        "arn:aws:securityhub:",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "exported failing receipt must redact {forbidden}: {serialized}"
        );
    }

    let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
    let verified =
        portable::verify_judged(&bytes[..], &digest, rules::ALL, &rules::JUDGES).unwrap();
    assert_eq!(verified.outcome, Outcome::Failed);

    // An exception may accept the full list of failing resources only when every configured
    // product was judged.
    for (last, complete) in [("Inspector", true), ("Inspectr", false)] {
        let settings =
            triage_settings().with_securityhub_threat_products(&["Macie", "GuardDuty", last]);
        let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
        assert_eq!(eval.outcome, Outcome::Failed, "{last}");
        assert_eq!(eval.failing_resources.is_some(), complete, "{last}");
        assert_eq!(
            replay_eval(&fake, RULE, eval, finished_at).unwrap(),
            Outcome::Failed,
            "{last}"
        );
    }

    // A product name that matches no finding: one Security Hub knows has nothing to triage, one it
    // does not know decides nothing, and neither does one that could not be looked up.
    let mut fake = healthy();
    fake.security_hub_closed_products = vec!["Own scanner".to_owned()];
    for (names, listed, expected) in [
        (&["Inspector"][..], true, Outcome::Passed),
        (&["Own scanner"], true, Outcome::Passed),
        (&["inspector"], true, Outcome::InsufficientEvidence),
        (
            &["Inspector", "Inspectr"],
            true,
            Outcome::InsufficientEvidence,
        ),
        (&["Own scanner"], false, Outcome::Passed),
        (&["Inspector"], false, Outcome::InsufficientEvidence),
        (
            &["Own scanner", "Inspector"],
            false,
            Outcome::InsufficientEvidence,
        ),
    ] {
        if !listed {
            fake.security_hub_products = Err(CallError::Denied);
        }
        let settings = triage_settings().with_securityhub_threat_products(names);
        let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
        assert_eq!(eval.outcome, expected, "{names:?} {:?}", eval.facts);
        assert_eq!(
            replay_eval(&fake, RULE, eval, finished_at).unwrap(),
            expected,
            "{names:?}"
        );
    }

    // With Security Hub off everywhere only GuardDuty's findings are read, from GuardDuty itself.
    let mut fake = healthy();
    for hub in fake.hub.values_mut() {
        *hub = Ok(false);
    }
    for (names, expected) in [
        (&["GuardDuty"][..], Outcome::Passed),
        (&["GuardDuty", "Inspector"], Outcome::InsufficientEvidence),
    ] {
        let settings = triage_settings().with_securityhub_threat_products(names);
        let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
        assert_eq!(eval.outcome, expected, "{names:?} {:?}", eval.facts);
        assert_eq!(
            replay_eval(&fake, RULE, eval, finished_at).unwrap(),
            expected,
            "{names:?}"
        );
    }
}
