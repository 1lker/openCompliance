//! Unit and fixture tests for the BambooHR connector, client, roster projection, check rule,
//! and offline replay. No test ever calls BambooHR.

use axum::http::StatusCode;
use chrono::{NaiveDate, Utc};

use super::{
    Config, Failure, FixtureCredentials,
    client::{AuthHeader, CredentialSource, encode_base64, valid_subdomain},
    observe,
    rules::{self, Employee, Inputs, Outcome, RULE, Receipt, SourceError},
    test_support::{API_KEY, FakeBambooHr, Page, SUBDOMAIN, api_key_file},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, health::HealthState, portable},
};

const WORKSPACE: &str = "northwind";

fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_owned())
    }
}

async fn collect_api_key(fake: &FakeBambooHr) -> super::Collected {
    let (_dir, file) = api_key_file();
    let config = Config::fixture(
        WORKSPACE,
        SUBDOMAIN,
        fake.origin.clone(),
        FixtureCredentials::ApiKey(file),
    );
    observe(&config, super::deadline()).await
}

#[test]
fn rfc_7617_api_key_and_access_token_validation_and_debug_redaction() {
    let basic = AuthHeader::from_api_key("  secret-key-123 \n").unwrap();
    assert_eq!(
        basic.as_str(),
        Some(format!("Basic {}", encode_base64(b"secret-key-123:x")).as_str())
    );
    assert!(!format!("{basic:?}").contains("secret-key-123"));
    assert!(!format!("{basic:?}").contains(&encode_base64(b"secret-key-123:x")));

    for bad_key in [
        "",
        "   ",
        "key:with-colon",
        "key with space",
        "key\twith-tab",
        "key\nwith-newline",
        "key\rwith-cr",
        "key\x00nul",
        "key\x1fctrl",
        "key\x7fdel",
    ] {
        assert!(
            AuthHeader::from_api_key(bad_key).is_none(),
            "bad api key accepted: {bad_key:?}"
        );
    }

    let bearer = AuthHeader::from_access_token("  oauth-token-abc \n").unwrap();
    assert_eq!(bearer.as_str(), Some("Bearer oauth-token-abc"));
    assert!(!format!("{bearer:?}").contains("oauth-token-abc"));

    for bad_token in ["", "   ", "tok en", "tok\nen", "tok\x00en", "tok\x7fen"] {
        assert!(
            AuthHeader::from_access_token(bad_token).is_none(),
            "bad access token accepted: {bad_token:?}"
        );
    }
}

#[test]
fn subdomain_validation_prevents_ssrf_and_normalizes_case() {
    assert_eq!(
        valid_subdomain("NorthWind-1"),
        Some("northwind-1".to_owned())
    );
    assert_eq!(valid_subdomain("  acme  "), Some("acme".to_owned()));
    assert_eq!(valid_subdomain("a"), Some("a".to_owned()));
    assert_eq!(valid_subdomain(&"a".repeat(63)), Some("a".repeat(63)));

    for bad in [
        "",
        "   ",
        "-leading",
        "trailing-",
        "acme.bamboohr.com",
        "acme/evil",
        "acme@evil.com",
        "acme:8080",
        "acme?foo=bar",
        "acme#frag",
        "acme_corp",
        "acme corp",
        &"a".repeat(64),
    ] {
        assert!(
            valid_subdomain(bad).is_none(),
            "bad subdomain accepted: {bad:?}"
        );
    }
}

#[test]
fn config_rejects_public_demo_missing_oidc_dual_credentials_and_bad_subdomain() {
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    assert!(
        Config::from_settings(&policy, true, lookup(&[]))
            .unwrap()
            .is_none()
    );
    assert!(
        Config::from_settings(
            &demo,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", WORKSPACE),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", SUBDOMAIN),
                ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/key"),
            ])
        )
        .is_err()
    );
    assert!(
        Config::from_settings(
            &policy,
            false,
            lookup(&[
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", WORKSPACE),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", SUBDOMAIN),
                ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/key"),
            ])
        )
        .is_err()
    );
    let dual = Config::from_settings(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", WORKSPACE),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", SUBDOMAIN),
            ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/key"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                "/run/secrets/token",
            ),
        ]),
    )
    .unwrap_err();
    assert!(dual.to_string().contains("are both set"), "{dual}");

    assert!(
        Config::from_settings(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", WORKSPACE),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "bad.host/path"),
                ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/key"),
            ])
        )
        .is_err()
    );

    let ok_key = Config::from_settings(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", WORKSPACE),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "NorthWind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                "/run/secrets/bamboohr-key-sentinel",
            ),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(ok_key.subdomain(), "northwind");
    assert_eq!(ok_key.credential_source(), CredentialSource::ApiKey);
    assert!(!format!("{ok_key:?}").contains("bamboohr-key-sentinel"));

    let ok_token = Config::from_settings(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", WORKSPACE),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", SUBDOMAIN),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                "/run/secrets/bamboohr-tok-sentinel",
            ),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(ok_token.credential_source(), CredentialSource::AccessToken);
    assert!(!format!("{ok_token:?}").contains("bamboohr-tok-sentinel"));
}

#[tokio::test]
async fn auth_401_pages_1_and_2_record_revoked_and_credential_refused_never_missing_permission() {
    // 401 on page 1 -> CredentialRefused, Revoked { reason: None }, CredentialRefused.
    let fake1 = FakeBambooHr::start().await;
    fake1.revoke();
    let collected1 = collect_api_key(&fake1).await;
    assert_eq!(collected1.failure, Some(Failure::CredentialRefused));
    assert_eq!(collected1.health.state, HealthState::Revoked);
    assert_eq!(collected1.health.reason, None);
    assert_eq!(
        collected1.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected1.receipt.assessment.coverage_reasons,
        [CoverageReason::CredentialRefused]
    );
    assert!(!rules::roster(&collected1.receipt.inputs).complete);

    // 401 on page 2 -> stays Authentication, Revoked { reason: None }, Partial + CredentialRefused.
    let fake2 = FakeBambooHr::start().await;
    fake2.set(
        Some("cursor-page-2"),
        vec![Page::status(StatusCode::UNAUTHORIZED)],
    );
    let collected2 = collect_api_key(&fake2).await;
    assert_eq!(collected2.failure, None);
    assert_eq!(
        collected2.receipt.inputs.employees_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(collected2.health.state, HealthState::Revoked);
    assert_eq!(collected2.health.reason, None);
    assert_eq!(
        collected2.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected2.receipt.assessment.coverage_reasons,
        [CoverageReason::CredentialRefused]
    );
    assert!(!rules::roster(&collected2.receipt.inputs).complete);
}

#[tokio::test]
async fn offline_replay_and_64kib_portable_trimming_and_no_secret_or_pii_leakage() {
    let fake = FakeBambooHr::start().await;
    let collected = collect_api_key(&fake).await;

    // 1. Receipt JSON round-trip offline replay (verifies outcome + roster facts + unknown version).
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    assert!(!receipt_json.contains(API_KEY));
    assert!(!receipt_json.contains("personal-never-store@example.com"));
    assert!(!receipt_json.contains("1990-01-01"));
    assert!(!receipt_json.contains("99 Private Lane"));
    assert!(!receipt_json.contains("200000"));
    assert!(!receipt_json.contains("000-00-0000"));

    let mut deserialized: Receipt = serde_json::from_str(&receipt_json).unwrap();
    assert_eq!(deserialized.replay(), Some(Outcome::Passed));
    assert_eq!(
        rules::roster(&deserialized.inputs),
        rules::roster(&collected.receipt.inputs)
    );
    deserialized.rule_version = "bamboohr.roster-complete@999".to_owned();
    assert_eq!(deserialized.replay(), None);

    // 2. Portable bundle JSON round-trip offline verification via portable::verify.
    let check = rules::result(
        WORKSPACE,
        SUBDOMAIN,
        "BambooHR (northwind)",
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        collected.started_at,
    );
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    let bundle_text = std::str::from_utf8(&bytes).unwrap();
    assert!(!bundle_text.contains(API_KEY));
    assert!(!bundle_text.contains("personal-never-store@example.com"));
    let verified = portable::verify(&bytes[..], &digest, [RULE]).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    // 3. Large roster trims observations to stay within 64 KiB portable::MAX_BYTES with
    // missing-fields people prioritized first.
    let now = Utc::now();
    let mut employees = Vec::new();
    employees.push(Employee {
        id: "emp-0000".to_owned(),
        status: Some("Active".to_owned()),
        hire_date: None,
        termination_date: None,
        work_email: Some("missing-start@northwind.example".to_owned()),
        department: Some("Engineering".to_owned()),
        job_title: Some("Engineer".to_owned()),
        manager_id: None,
    });
    let small = Inputs {
        observed_at: now,
        employees: employees.clone(),
        employees_error: None,
        missing_scopes: Vec::new(),
        restricted_fields: Vec::new(),
    };
    let check = rules::result(
        WORKSPACE,
        SUBDOMAIN,
        "BambooHR (northwind)",
        &small,
        &rules::assess(&small),
        now,
    );
    assert_eq!(check.failing_resources()[0].id, "employee/emp-0000");
    assert_eq!(
        check.failing_resources()[0].name,
        "missing-start@northwind.example"
    );
    for i in 1..=350 {
        employees.push(Employee {
            id: format!("emp-roster-trim-padding-{i:04}"),
            status: Some("Active".to_owned()),
            hire_date: Some(NaiveDate::from_ymd_opt(2024, 1, 15).unwrap()),
            termination_date: None,
            work_email: Some(format!(
                "roster-export-padding-person-{i:04}@northwind.example"
            )),
            department: Some("Engineering".to_owned()),
            job_title: Some("Senior Software Engineer".to_owned()),
            manager_id: Some("emp-0000".to_owned()),
        });
    }
    let big_inputs = Inputs {
        observed_at: now,
        employees,
        employees_error: None,
        missing_scopes: Vec::new(),
        restricted_fields: Vec::new(),
    };
    let big_assessment = rules::assess(&big_inputs);
    assert_eq!(big_assessment.outcome, Outcome::Failed);
    let big_check = rules::result(
        WORKSPACE,
        SUBDOMAIN,
        "BambooHR (northwind)",
        &big_inputs,
        &big_assessment,
        now,
    );
    assert!(portable::fits(WORKSPACE, &big_check));
    let big_bundle = portable::export(WORKSPACE, &big_check).unwrap();
    let big_bytes = serde_json::to_vec(&big_bundle).unwrap();
    let big_digest = open_compliance_google_workspace::portable::digest(&big_bytes);
    assert!(big_bytes.len() <= portable::MAX_BYTES);
    let big_text = std::str::from_utf8(&big_bytes).unwrap();
    assert!(big_text.contains("emp-0000"));
    assert!(big_text.contains("people-not-listed"));
    let big_verified = portable::verify(&big_bytes[..], &big_digest, [RULE]).unwrap();
    assert_eq!(big_verified.outcome.as_str(), "failed");
}

#[tokio::test]
async fn unreadable_or_missing_credential_file_records_credential_unreadable() {
    let fake = FakeBambooHr::start().await;
    let dir = tempfile::tempdir().unwrap();

    // Missing API key file fails closed before any HTTP request is issued.
    let missing_path = dir.path().join("missing-bamboohr-api-key");
    let missing_config = Config::fixture(
        WORKSPACE,
        SUBDOMAIN,
        fake.origin.clone(),
        FixtureCredentials::ApiKey(missing_path),
    );
    let missing = observe(&missing_config, super::deadline()).await;
    assert_eq!(missing.failure, Some(Failure::CredentialUnreadable));
    assert_eq!(missing.health.state, HealthState::Revoked);
    assert_eq!(missing.health.reason, None);
    assert_eq!(
        missing.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        missing.receipt.assessment.coverage_reasons,
        [CoverageReason::CredentialRefused]
    );
    assert!(!missing.receipt.assessment.roster_complete);
    assert!(!rules::roster(&missing.receipt.inputs).complete);
    assert_eq!(fake.hits(None), 0);

    // File containing an invalid RFC 7617 API key (colon) also yields CredentialUnreadable
    // without issuing an HTTP request or leaking the file content.
    let bad_path = dir.path().join("bad-bamboohr-api-key");
    std::fs::write(&bad_path, "invalid:key-sentinel\n").unwrap();
    let bad_config = Config::fixture(
        WORKSPACE,
        SUBDOMAIN,
        fake.origin.clone(),
        FixtureCredentials::ApiKey(bad_path),
    );
    let bad = observe(&bad_config, super::deadline()).await;
    assert_eq!(bad.failure, Some(Failure::CredentialUnreadable));
    assert_eq!(bad.health.state, HealthState::Revoked);
    assert_eq!(bad.health.reason, None);
    assert_eq!(
        bad.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!bad.receipt.assessment.roster_complete);
    assert!(!rules::roster(&bad.receipt.inputs).complete);
    assert_eq!(fake.hits(None), 0);
    let receipt_json = serde_json::to_string(&bad.receipt).unwrap();
    assert!(!receipt_json.contains("invalid:key-sentinel"));
}
