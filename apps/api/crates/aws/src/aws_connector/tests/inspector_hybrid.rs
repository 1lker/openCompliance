//! Contract, fixture, and offline replay tests for `aws-inspector-scanning-coverage@2`
//! (EC2 hybrid discovery mode and `@1` backward replay preservation).

use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, EU, Ec2Instance, Fake,
    InspectorAccountStatus, InspectorConfiguration, InspectorCoveredResource, Outcome, Page,
    RuleIdentity, US, collect, details, essential_eight::healthy_settings, eval_rule, healthy,
    page, regions, replayed, rules, settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::{
        EssentialEightSettings, REQUIRE_EC2_HYBRID_DISCOVERY,
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Target, portable,
    },
    test_settings::Value as SettingValue,
};

const LINUX_INSTANCE_ID: &str = "i-0lnx123456789abcd";
const WIN_INSTANCE_ID: &str = "i-0win123456789abcd";
const NON_SSM_INSTANCE_ID: &str = "i-0nonssm123456789a";

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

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

fn all_replayable_aws_rules() -> Vec<RuleIdentity> {
    rules::ALL
        .into_iter()
        .chain(rules::ESSENTIAL_EIGHT_V1)
        .collect()
}

fn export_and_verify_judged(check: &CheckResult) -> std::io::Result<portable::Verification> {
    let bundle = portable::export("northwind", check).expect("bundle exports");
    let bytes = serde_json::to_vec(&bundle).expect("bundle serializes");
    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
    portable::verify_judged(
        &bytes[..],
        &digest,
        all_replayable_aws_rules(),
        &rules::JUDGES,
    )
}

#[tokio::test]
async fn inspector_hybrid_passes_with_ec2_hybrid_success_including_ec2_only_region() {
    let fake = healthy_hybrid();
    for settings in [
        EssentialEightSettings::defaults(),
        healthy_settings().with_require_ec2_hybrid_discovery(true),
    ] {
        let (eval, finished_at) = evaluate_inspector(&fake, &settings).await;
        assert_eq!(eval.outcome, Outcome::Passed);
        let text = details(&eval);
        assert!(
            text.contains("EC2_HYBRID") && text.contains("SUCCESS"),
            "observation must record EC2 scanMode and scanModeStatus: {text}"
        );
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rules::INSPECTOR_SCANNING_COVERAGE,
            eval,
            fake.now_utc,
            finished_at,
        );
        assert!(portable::fits("northwind", &check));
        let verified = export_and_verify_judged(&check).expect("@2 pass receipt must replay");
        assert_eq!(verified.outcome, Outcome::Passed);
        assert_eq!(
            serde_json::to_value(&verified).unwrap()["ruleVersion"],
            "aws-inspector-scanning-coverage@2"
        );
    }

    // EC2-only Region (ecr_status = DISABLED): GetConfiguration must STILL be called and
    // evaluated for ec2Configuration.scanModeState without requiring ecr_rescan_duration.
    let mut ec2_only = healthy_hybrid();
    ec2_only.inspector_account_status.insert(
        US.to_owned(),
        Ok(InspectorAccountStatus {
            account_status: Some("ENABLED".to_owned()),
            ec2_status: Some("ENABLED".to_owned()),
            ecr_status: Some("DISABLED".to_owned()),
            lambda_status: Some("DISABLED".to_owned()),
            lambda_code_status: Some("DISABLED".to_owned()),
        }),
    );
    ec2_only
        .inspector_configuration
        .insert(US.to_owned(), Ok(hybrid_config(None)));
    assert_eq!(
        settled_with(
            &ec2_only,
            rules::INSPECTOR_SCANNING_COVERAGE,
            &healthy_settings().with_require_ec2_hybrid_discovery(true),
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Same EC2-only Region switched to EC2_SSM_AGENT_BASED fails under require_ec2_hybrid_discovery=true,
    // proving GetConfiguration ran even with ECR disabled.
    ec2_only
        .inspector_configuration
        .insert(US.to_owned(), Ok(ssm_based_config(None)));
    assert_eq!(
        settled_with(
            &ec2_only,
            rules::INSPECTOR_SCANNING_COVERAGE,
            &healthy_settings().with_require_ec2_hybrid_discovery(true),
        )
        .await
        .0,
        Outcome::Failed
    );

    // Same EC2-only Region omitting scanModeState yields InsufficientEvidence.
    ec2_only.inspector_configuration.insert(
        US.to_owned(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: None,
            ec2_scan_mode: None,
            ec2_scan_mode_status: None,
        }),
    );
    assert_eq!(
        settled_with(
            &ec2_only,
            rules::INSPECTOR_SCANNING_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await
        .0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn inspector_ssm_agent_based_fails_on_uncovered_non_ssm_ec2_or_when_hybrid_required() {
    let now = fixed_now();

    // 1. EC2_SSM_AGENT_BASED + SUCCESS with all running EC2 covered:
    //    passes when require_ec2_hybrid_discovery is unset or false, fails when true.
    let mut ssm_covered = healthy_hybrid();
    ssm_covered
        .inspector_configuration
        .insert(US.to_owned(), Ok(ssm_based_config(Some("LIFETIME"))));

    for permissive in [
        EssentialEightSettings::defaults(),
        healthy_settings().with_require_ec2_hybrid_discovery(false),
    ] {
        let (eval, finished_at) = evaluate_inspector(&ssm_covered, &permissive).await;
        assert_eq!(eval.outcome, Outcome::Passed);
        let text = details(&eval);
        assert!(
            text.contains("EC2_SSM_AGENT_BASED") && text.contains("SUCCESS"),
            "observation must record EC2_SSM_AGENT_BASED (SUCCESS): {text}"
        );
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rules::INSPECTOR_SCANNING_COVERAGE,
            eval,
            ssm_covered.now_utc,
            finished_at,
        );
        let verified = export_and_verify_judged(&check).expect("permissive SSM receipt replays");
        assert_eq!(verified.outcome, Outcome::Passed);
    }

    let strict = healthy_settings().with_require_ec2_hybrid_discovery(true);
    let (strict_eval, strict_finished) = evaluate_inspector(&ssm_covered, &strict).await;
    assert_eq!(strict_eval.outcome, Outcome::Failed);
    let strict_text = details(&strict_eval);
    assert!(
        strict_text.contains("EC2_SSM_AGENT_BASED")
            && strict_text.contains(REQUIRE_EC2_HYBRID_DISCOVERY.key),
        "strict hybrid failure must name scanMode and setting key: {strict_text}"
    );
    let strict_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::INSPECTOR_SCANNING_COVERAGE,
        strict_eval,
        ssm_covered.now_utc,
        strict_finished,
    );
    let strict_verified = export_and_verify_judged(&strict_check).expect("strict failure replays");
    assert_eq!(strict_verified.outcome, Outcome::Failed);

    // 2. EC2_SSM_AGENT_BASED + uncovered non-SSM EC2 instance fails even when setting is unset.
    let mut uncovered_non_ssm = ssm_covered.clone();
    uncovered_non_ssm.ec2_instances.insert(
        (US.to_owned(), None),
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
            Ec2Instance {
                id: NON_SSM_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: false,
                is_windows: false,
            },
        ]),
    );
    let (uncovered_eval, uncovered_finished) =
        evaluate_inspector(&uncovered_non_ssm, &EssentialEightSettings::defaults()).await;
    assert_eq!(uncovered_eval.outcome, Outcome::Failed);
    let uncovered_text = details(&uncovered_eval);
    assert!(
        uncovered_text.contains(NON_SSM_INSTANCE_ID)
            && uncovered_text.contains("EC2_SSM_AGENT_BASED"),
        "uncovered non-SSM failure must name instance and EC2_SSM_AGENT_BASED: {uncovered_text}"
    );
    let uncovered_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::INSPECTOR_SCANNING_COVERAGE,
        uncovered_eval,
        uncovered_non_ssm.now_utc,
        uncovered_finished,
    );
    assert_eq!(
        export_and_verify_judged(&uncovered_check).unwrap().outcome,
        Outcome::Failed
    );

    // 3. EC2_SSM_AGENT_BASED + INACTIVE (UNMANAGED_EC2_INSTANCE) coverage row fails.
    let mut unmanaged_row = uncovered_non_ssm;
    unmanaged_row.inspector_coverage.insert(
        (US.to_owned(), None),
        page(vec![
            InspectorCoveredResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::hours(6)),
            },
            InspectorCoveredResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::days(3)),
            },
            InspectorCoveredResource {
                resource_id: NON_SSM_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("INACTIVE".to_owned()),
                status_reason: Some("UNMANAGED_EC2_INSTANCE".to_owned()),
                last_scanned_at: None,
            },
        ]),
    );
    let (unmanaged_eval, _) =
        evaluate_inspector(&unmanaged_row, &EssentialEightSettings::defaults()).await;
    assert_eq!(unmanaged_eval.outcome, Outcome::Failed);
    let unmanaged_text = details(&unmanaged_eval);
    assert!(
        unmanaged_text.contains(NON_SSM_INSTANCE_ID)
            && unmanaged_text.contains("UNMANAGED_EC2_INSTANCE"),
        "inactive non-SSM row must name instance and reason: {unmanaged_text}"
    );
}

#[tokio::test]
async fn inspector_pending_undocumented_omitted_scan_mode_or_disabled_yields_insufficient_evidence()
{
    let cases: &[(&str, Option<&str>, Option<&str>)] = &[
        ("hybrid pending", Some("EC2_HYBRID"), Some("PENDING")),
        ("ssm pending", Some("EC2_SSM_AGENT_BASED"), Some("PENDING")),
        (
            "undocumented mode",
            Some("EC2_AGENTLESS_V3"),
            Some("SUCCESS"),
        ),
        ("undocumented status", Some("EC2_HYBRID"), Some("FAILED")),
        ("omitted state", None, None),
        ("omitted status", Some("EC2_HYBRID"), None),
        ("omitted mode", None, Some("SUCCESS")),
        ("blank mode", Some("   "), Some("SUCCESS")),
    ];

    for &(label, mode, status) in cases {
        let mut fake = healthy_hybrid();
        fake.inspector_configuration.insert(
            US.to_owned(),
            Ok(InspectorConfiguration {
                ecr_rescan_duration: Some("LIFETIME".to_owned()),
                ec2_scan_mode: mode.map(str::to_owned),
                ec2_scan_mode_status: status.map(str::to_owned),
            }),
        );
        for settings in [
            EssentialEightSettings::defaults(),
            healthy_settings().with_require_ec2_hybrid_discovery(true),
        ] {
            let (eval, finished_at) = evaluate_inspector(&fake, &settings).await;
            assert_eq!(
                eval.outcome,
                Outcome::InsufficientEvidence,
                "{label} must yield InsufficientEvidence"
            );
            let check = collect::recorded(
                "northwind",
                ACCOUNT,
                &regions(),
                rules::INSPECTOR_SCANNING_COVERAGE,
                eval,
                fake.now_utc,
                finished_at,
            );
            let verified = export_and_verify_judged(&check)
                .unwrap_or_else(|err| panic!("{label} must replay offline: {err}"));
            assert_eq!(verified.outcome, Outcome::InsufficientEvidence, "{label}");
        }
    }

    // Inspector disabled in a Region -> InsufficientEvidence (paid service) and replays.
    let mut disabled = healthy_hybrid();
    disabled.inspector_account_status.insert(
        EU.to_owned(),
        Ok(InspectorAccountStatus {
            account_status: Some("DISABLED".to_owned()),
            ec2_status: None,
            ecr_status: None,
            lambda_status: None,
            lambda_code_status: None,
        }),
    );
    let (eval, finished_at) =
        evaluate_inspector(&disabled, &EssentialEightSettings::defaults()).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        settled_with(
            &disabled,
            rules::INSPECTOR_SCANNING_COVERAGE,
            &EssentialEightSettings::defaults(),
        )
        .await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::INSPECTOR_SCANNING_COVERAGE,
        eval,
        disabled.now_utc,
        finished_at,
    );
    assert_eq!(
        export_and_verify_judged(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[test]
fn inspector_v1_receipts_continue_to_replay_without_regression() {
    let now = fixed_now();

    // 1. Historical @1 receipts built with INSPECTOR_SCANNING_COVERAGE_V1 (no settings, no judged)
    //    must replay to exact recorded outcomes for Passed, Failed, and InsufficientEvidence.
    for (label, outcome, coverage) in [
        ("v1-pass", Outcome::Passed, Coverage::complete()),
        ("v1-fail", Outcome::Failed, Coverage::complete()),
        (
            "v1-insufficient-disabled",
            Outcome::InsufficientEvidence,
            Coverage::complete(),
        ),
        (
            "v1-insufficient-denied",
            Outcome::InsufficientEvidence,
            Coverage::interrupted(false, CoverageReason::MissingPermission),
        ),
    ] {
        let check = CheckResult::new(
            Collection {
                rule: rules::INSPECTOR_SCANNING_COVERAGE_V1,
                target: Target {
                    id: ACCOUNT.to_owned(),
                    name: format!("AWS account {ACCOUNT}"),
                },
                run: CollectionRun {
                    requested_scope: regions(),
                    window_from: None,
                    as_of: now,
                    collector_version: "aws-collector@1",
                    started_at: now,
                    finished_at: now,
                },
                coverage,
            },
            outcome,
            vec![Observation {
                key: "region-us-east-1".to_owned(),
                label: "Amazon Inspector scanning coverage in us-east-1".to_owned(),
                detail: "Historical @1 receipt observation.".to_owned(),
                source: "Amazon Inspector v2 BatchGetAccountStatus, ListCoverage, GetConfiguration and EC2 DescribeInstances, us-east-1".to_owned(),
                observed_at: now,
            }],
            format!(
                "Amazon Inspector vulnerability scanning cadence for AWS account {ACCOUNT} in 2 Regions."
            ),
        );
        let verified = export_and_verify_judged(&check)
            .unwrap_or_else(|err| panic!("{label} must replay without regression: {err}"));
        assert_eq!(verified.outcome, outcome, "{label}");
        assert!(verified.settings.is_empty(), "{label} has no @2 settings");
        assert_eq!(
            serde_json::to_value(&verified).unwrap()["ruleVersion"],
            "aws-inspector-scanning-coverage@1"
        );
    }

    // 2. Raw legacy @1 JSON record (wire shape without `settings` or `judged`).
    let mut legacy_record = json!({
        "rule": {
            "id": "aws-inspector-scanning-coverage",
            "version": "aws-inspector-scanning-coverage@1",
            "provider": "aws",
            "permissions": [
                "ec2:DescribeRegions",
                "ec2:DescribeInstances",
                "inspector2:BatchGetAccountStatus",
                "inspector2:ListCoverage",
                "inspector2:GetConfiguration"
            ]
        },
        "target": {
            "id": ACCOUNT,
            "name": format!("AWS account {ACCOUNT}")
        },
        "run": {
            "requestedScope": [EU, US],
            "windowFrom": null,
            "asOf": "2026-12-06T12:00:00Z",
            "collectorVersion": "aws-collector@1",
            "startedAt": "2026-12-06T12:00:00Z",
            "finishedAt": "2026-12-06T12:00:00Z"
        },
        "coverage": {
            "state": "complete",
            "reasons": []
        },
        "outcome": "passed",
        "observations": [{
            "key": "region-us-east-1",
            "label": "Amazon Inspector scanning coverage in us-east-1",
            "detail": "Inspector is enabled; 2 running EC2 instances and 1 online service resource actively scanned within cadence.",
            "source": "Amazon Inspector v2 BatchGetAccountStatus, ListCoverage, GetConfiguration and EC2 DescribeInstances, us-east-1",
            "observedAt": "2026-12-06T12:00:00Z"
        }]
    });
    legacy_record.sort_all_objects();
    let legacy_digest = Sha256::digest(serde_json::to_vec(&legacy_record).unwrap());
    let legacy_bundle = portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: format!(
            "{}-{legacy_digest:x}",
            rules::INSPECTOR_SCANNING_COVERAGE_V1.check_prefix
        ),
        record: legacy_record.clone(),
    };
    let legacy_bytes = serde_json::to_vec(&legacy_bundle).unwrap();
    let legacy_sha = format!("sha256:{:x}", Sha256::digest(&legacy_bytes));
    let verified = portable::verify_judged(
        &legacy_bytes[..],
        &legacy_sha,
        all_replayable_aws_rules(),
        &rules::JUDGES,
    )
    .expect("raw legacy @1 JSON receipt must replay cleanly");
    assert_eq!(verified.outcome, Outcome::Passed);
    assert_eq!(
        serde_json::to_value(&verified).unwrap()["ruleVersion"],
        "aws-inspector-scanning-coverage@1"
    );

    // 3. Tampering a @1 missing-permission record to Passed must still fail replay.
    let mut tampered_v1 = legacy_record;
    tampered_v1["coverage"] = json!({ "state": "partial", "reasons": ["missing_permission"] });
    tampered_v1["outcome"] = json!("passed");
    tampered_v1.sort_all_objects();
    let tampered_digest = Sha256::digest(serde_json::to_vec(&tampered_v1).unwrap());
    let tampered_bundle = portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: format!(
            "{}-{tampered_digest:x}",
            rules::INSPECTOR_SCANNING_COVERAGE_V1.check_prefix
        ),
        record: tampered_v1,
    };
    assert!(
        tampered_bundle
            .replay_judged(all_replayable_aws_rules(), &rules::JUDGES)
            .is_err(),
        "partial @1 receipt relabelled as passed must be rejected"
    );
}

#[tokio::test]
async fn inspector_v2_replay_rejects_tampering_and_honors_recorded_settings() {
    // 1. Parameter normalization & validation for require_ec2_hybrid_discovery.
    for valid in ["true", "false", "TRUE", " False "] {
        let value = SettingValue::Label {
            label: valid.to_owned(),
        };
        assert!(
            REQUIRE_EC2_HYBRID_DISCOVERY.accepts(&value),
            "should accept {valid:?}"
        );
        let normalized = REQUIRE_EC2_HYBRID_DISCOVERY.normalized(value);
        assert_eq!(
            normalized,
            SettingValue::Label {
                label: valid.trim().to_ascii_lowercase(),
            }
        );
    }
    for invalid in ["", "   ", "yes", "no", "1", "0", "true\n"] {
        assert!(
            !REQUIRE_EC2_HYBRID_DISCOVERY.accepts(&SettingValue::Label {
                label: invalid.to_owned(),
            }),
            "should reject {invalid:?}"
        );
    }

    // 2. Tampering @2 outcome, stripping judged/settings, forging inconsistent counts, or
    //    contradicting require_ec2_hybrid_discovery must all be rejected by the @2 judge.
    let mut ssm_fake = healthy_hybrid();
    ssm_fake
        .inspector_configuration
        .insert(US.to_owned(), Ok(ssm_based_config(Some("LIFETIME"))));
    let strict = healthy_settings().with_require_ec2_hybrid_discovery(true);
    let (eval, finished_at) = evaluate_inspector(&ssm_fake, &strict).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::INSPECTOR_SCANNING_COVERAGE,
        eval,
        ssm_fake.now_utc,
        finished_at,
    );
    let record = serde_json::to_value(&check).unwrap();
    assert_eq!(
        replayed(
            record.clone(),
            rules::INSPECTOR_SCANNING_COVERAGE.check_prefix
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    let mut tampered_outcome = record.clone();
    tampered_outcome["outcome"] = json!("passed");
    assert!(
        replayed(
            tampered_outcome,
            rules::INSPECTOR_SCANNING_COVERAGE.check_prefix
        )
        .is_err()
    );

    let mut stripped_judged = record.clone();
    stripped_judged.as_object_mut().unwrap().remove("judged");
    assert!(
        replayed(
            stripped_judged,
            rules::INSPECTOR_SCANNING_COVERAGE.check_prefix
        )
        .is_err()
    );

    let mut stripped_settings = record.clone();
    stripped_settings["settings"] = json!([]);
    assert!(
        replayed(
            stripped_settings,
            rules::INSPECTOR_SCANNING_COVERAGE.check_prefix
        )
        .is_err()
    );

    let mut forged_counts = record.clone();
    forged_counts["outcome"] = json!("passed");
    forged_counts["judged"] = json!({
        "kind": "evaluated",
        "regionCount": 1,
        "regionsWithGaps": 0,
        "unconditionalFailures": 0,
        "unproven": 0,
        "ec2SsmAgentBasedRegions": 2
    });
    assert!(
        replayed(
            forged_counts,
            rules::INSPECTOR_SCANNING_COVERAGE.check_prefix
        )
        .is_err(),
        "ec2SsmAgentBasedRegions > regionCount must be rejected"
    );

    // `regionCount: 0` with any non-zero counter must be rejected on offline replay.
    for (label, outcome, forged_judged) in [
        (
            "zero regions with unconditionalFailures 1",
            "failed",
            json!({
                "kind": "evaluated",
                "regionCount": 0,
                "regionsWithGaps": 0,
                "unconditionalFailures": 1,
                "unproven": 0,
                "ec2SsmAgentBasedRegions": 0
            }),
        ),
        (
            "zero regions with ec2SsmAgentBasedRegions 1",
            "failed",
            json!({
                "kind": "evaluated",
                "regionCount": 0,
                "regionsWithGaps": 0,
                "unconditionalFailures": 0,
                "unproven": 0,
                "ec2SsmAgentBasedRegions": 1
            }),
        ),
        (
            "zero regions with unproven 1",
            "insufficient_evidence",
            json!({
                "kind": "evaluated",
                "regionCount": 0,
                "regionsWithGaps": 0,
                "unconditionalFailures": 0,
                "unproven": 1,
                "ec2SsmAgentBasedRegions": 0
            }),
        ),
        (
            "zero regions with regionsWithGaps 1",
            "insufficient_evidence",
            json!({
                "kind": "evaluated",
                "regionCount": 0,
                "regionsWithGaps": 1,
                "unconditionalFailures": 0,
                "unproven": 0,
                "ec2SsmAgentBasedRegions": 0
            }),
        ),
    ] {
        let mut tampered = record.clone();
        tampered["outcome"] = json!(outcome);
        tampered["judged"] = forged_judged;
        assert!(
            replayed(tampered, rules::INSPECTOR_SCANNING_COVERAGE.check_prefix).is_err(),
            "{label} must be rejected by offline replay"
        );
    }

    // 3. Unreadable account (`collect::not_read`) emits JudgedPayload::Unreadable and replays.
    let now = fixed_now();
    let (_, not_read_eval) = collect::not_read(
        CallError::Denied,
        "EC2 DescribeRegions",
        &strict,
        &super::identity_center::healthy_settings(),
    )
    .into_iter()
    .find(|(id, _)| id.id == rules::INSPECTOR_SCANNING_COVERAGE.id)
    .unwrap();
    let not_read_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &[],
        rules::INSPECTOR_SCANNING_COVERAGE,
        not_read_eval,
        now,
        now,
    );
    assert_eq!(
        export_and_verify_judged(&not_read_check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn inspector_api_errors_throttling_and_truncated_list_coverage_yield_insufficient_evidence() {
    let now = fixed_now();
    let defaults = EssentialEightSettings::defaults();

    // 1. GetConfiguration denied (403) and throttled (429).
    for (err, expected_reason) in [
        (CallError::Denied, CoverageReason::MissingPermission),
        (CallError::Throttled, CoverageReason::RateLimit),
        (CallError::Unavailable, CoverageReason::SourceUnavailable),
    ] {
        let mut cfg_err = healthy_hybrid();
        cfg_err
            .inspector_configuration
            .insert(US.to_owned(), Err(err));
        let (outcome, state, reasons) =
            settled_with(&cfg_err, rules::INSPECTOR_SCANNING_COVERAGE, &defaults).await;
        assert_eq!(outcome, Outcome::InsufficientEvidence);
        assert_eq!(state, CoverageState::Partial);
        assert_eq!(reasons, vec![expected_reason]);

        let (eval, finished_at) = evaluate_inspector(&cfg_err, &defaults).await;
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rules::INSPECTOR_SCANNING_COVERAGE,
            eval,
            cfg_err.now_utc,
            finished_at,
        );
        assert_eq!(
            export_and_verify_judged(&check).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // 2. ListCoverage denied (403) and throttled (429).
    for (err, expected_reason) in [
        (CallError::Denied, CoverageReason::MissingPermission),
        (CallError::Throttled, CoverageReason::RateLimit),
    ] {
        let mut cov_err = healthy_hybrid();
        cov_err
            .inspector_coverage
            .insert((US.to_owned(), None), Err(err));
        let (outcome, state, reasons) =
            settled_with(&cov_err, rules::INSPECTOR_SCANNING_COVERAGE, &defaults).await;
        assert_eq!(outcome, Outcome::InsufficientEvidence);
        assert_eq!(state, CoverageState::Partial);
        assert_eq!(reasons, vec![expected_reason]);
    }

    // 3. Multi-page ListCoverage: complete 2-page listing passes, while truncated page 2
    //    (429 throttle or repeated nextToken loop) yields InsufficientEvidence, never Passed.
    let page_1_row = InspectorCoveredResource {
        resource_id: LINUX_INSTANCE_ID.to_owned(),
        resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
        scan_type: Some("PACKAGE".to_owned()),
        status_code: Some("ACTIVE".to_owned()),
        status_reason: Some("SUCCESSFUL".to_owned()),
        last_scanned_at: Some(now - ChronoDuration::hours(6)),
    };
    let page_2_row = InspectorCoveredResource {
        resource_id: WIN_INSTANCE_ID.to_owned(),
        resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
        scan_type: Some("PACKAGE".to_owned()),
        status_code: Some("ACTIVE".to_owned()),
        status_reason: Some("SUCCESSFUL".to_owned()),
        last_scanned_at: Some(now - ChronoDuration::days(3)),
    };

    let mut paged_ok = healthy_hybrid();
    paged_ok.inspector_coverage.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![page_1_row.clone()],
            next: Some("page-2".to_owned()),
        }),
    );
    paged_ok.inspector_coverage.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: vec![page_2_row.clone()],
            next: None,
        }),
    );
    assert_eq!(
        settled_with(&paged_ok, rules::INSPECTOR_SCANNING_COVERAGE, &defaults).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    let mut truncated_throttled = paged_ok.clone();
    truncated_throttled.inspector_coverage.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled_with(
            &truncated_throttled,
            rules::INSPECTOR_SCANNING_COVERAGE,
            &defaults
        )
        .await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    let mut truncated_loop = paged_ok;
    truncated_loop.inspector_coverage.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: vec![page_2_row],
            next: Some("page-2".to_owned()),
        }),
    );
    let (loop_outcome, loop_state, loop_reasons) = settled_with(
        &truncated_loop,
        rules::INSPECTOR_SCANNING_COVERAGE,
        &defaults,
    )
    .await;
    assert_eq!(loop_outcome, Outcome::InsufficientEvidence);
    assert_eq!(loop_state, CoverageState::Partial);
    assert_eq!(loop_reasons, vec![CoverageReason::SourceUnavailable]);

    let (loop_eval, loop_finished) = evaluate_inspector(&truncated_loop, &defaults).await;
    let loop_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::INSPECTOR_SCANNING_COVERAGE,
        loop_eval,
        truncated_loop.now_utc,
        loop_finished,
    );
    assert_eq!(
        export_and_verify_judged(&loop_check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn inspector_whitespace_only_scan_mode_and_status_are_treated_as_omitted() {
    let settings = EssentialEightSettings::defaults();

    // Whitespace-only `ec2_scan_mode` with `Some("SUCCESS")` must behave identically to `None`
    // (omitted scan mode), never emitting a double-spaced "undocumented EC2 scanMode:  ..." line.
    let mut blank_mode = healthy_hybrid();
    blank_mode.inspector_configuration.insert(
        US.to_owned(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: Some("LIFETIME".to_owned()),
            ec2_scan_mode: Some("   ".to_owned()),
            ec2_scan_mode_status: Some("SUCCESS".to_owned()),
        }),
    );
    let mut omitted_mode = healthy_hybrid();
    omitted_mode.inspector_configuration.insert(
        US.to_owned(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: Some("LIFETIME".to_owned()),
            ec2_scan_mode: None,
            ec2_scan_mode_status: Some("SUCCESS".to_owned()),
        }),
    );
    let (blank_mode_eval, blank_mode_finished) = evaluate_inspector(&blank_mode, &settings).await;
    let (omitted_mode_eval, _) = evaluate_inspector(&omitted_mode, &settings).await;
    assert_eq!(blank_mode_eval.outcome, Outcome::InsufficientEvidence);
    let blank_mode_detail = details(&blank_mode_eval);
    assert_eq!(blank_mode_detail, details(&omitted_mode_eval));
    assert!(
        !blank_mode_detail.contains("undocumented EC2 scanMode"),
        "whitespace-only scanMode must be treated as omitted: {blank_mode_detail}"
    );
    assert!(
        !blank_mode_detail.contains("  "),
        "whitespace-only scanMode must not introduce double spaces: {blank_mode_detail}"
    );
    let blank_mode_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::INSPECTOR_SCANNING_COVERAGE,
        blank_mode_eval,
        blank_mode.now_utc,
        blank_mode_finished,
    );
    assert_eq!(
        export_and_verify_judged(&blank_mode_check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Whitespace-only `ec2_scan_mode_status` with `Some("EC2_HYBRID")` must also behave
    // identically to omitted scanModeStatus.
    let mut blank_status = healthy_hybrid();
    blank_status.inspector_configuration.insert(
        US.to_owned(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: Some("LIFETIME".to_owned()),
            ec2_scan_mode: Some("EC2_HYBRID".to_owned()),
            ec2_scan_mode_status: Some("  \t ".to_owned()),
        }),
    );
    let mut omitted_status = healthy_hybrid();
    omitted_status.inspector_configuration.insert(
        US.to_owned(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: Some("LIFETIME".to_owned()),
            ec2_scan_mode: Some("EC2_HYBRID".to_owned()),
            ec2_scan_mode_status: None,
        }),
    );
    let (blank_status_eval, _) = evaluate_inspector(&blank_status, &settings).await;
    let (omitted_status_eval, _) = evaluate_inspector(&omitted_status, &settings).await;
    assert_eq!(blank_status_eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(details(&blank_status_eval), details(&omitted_status_eval));
    assert!(!details(&blank_status_eval).contains("undocumented scanModeStatus"));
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
            Ec2Instance {
                id: "i-stopped-AKIAIOSFODNN7EXAMPLE".to_owned(),
                running: false,
                public_ip: false,
                is_windows: false,
            },
        ]),
    );
    failing.inspector_coverage.insert(
        (US.to_owned(), None),
        page(vec![
            InspectorCoveredResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some(
                    "AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=super-secret-value x-amz-security-token=FwoGZXIvYXdzE"
                        .to_owned(),
                ),
                last_scanned_at: Some(now - ChronoDuration::hours(6)),
            },
            InspectorCoveredResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::days(3)),
            },
            InspectorCoveredResource {
                resource_id: "ASIAIOSFODNN7EXAMPLE".to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("NETWORK".to_owned()),
                status_code: Some("INACTIVE".to_owned()),
                status_reason: Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned()),
                last_scanned_at: None,
            },
            InspectorCoveredResource {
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
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::INSPECTOR_SCANNING_COVERAGE,
        eval,
        failing.now_utc,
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
