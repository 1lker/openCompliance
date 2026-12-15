//! Unit and fixture tests for the BambooHR connector, client, roster projection, check rule,
//! and offline replay. No test ever calls BambooHR.

use axum::http::StatusCode;
use chrono::{NaiveDate, Utc};
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use serde_json::json;

use super::{
    Config, Failure, FixtureCredentials,
    client::{AuthHeader, CredentialSource, encode_base64, valid_subdomain},
    observe,
    rules::{
        self, EMPLOYEE_SCOPE, Employee, Inputs, MissingField, Outcome, RULE, Receipt, SourceError,
    },
    test_support::{
        ACCESS_TOKEN, ANA, API_KEY, BEN, CLEO, ExpectedAuth, FakeBambooHr, Page, SUBDOMAIN,
        access_token_file, api_key_file, employee, envelope,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, health::HealthState, portable},
    hr_roster::Status,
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
fn pure_rust_base64_matches_rfc_4648_test_vectors() {
    let vectors = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
        ("my-api-key:x", "bXktYXBpLWtleTp4"),
    ];
    for (input, expected) in vectors {
        assert_eq!(encode_base64(input.as_bytes()), expected, "input={input:?}");
    }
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
async fn complete_roster_with_leaver_passes_and_supports_both_basic_and_bearer_auth() {
    let fake_basic = FakeBambooHr::start_with_auth(ExpectedAuth::ApiKey).await;
    let collected = collect_api_key(&fake_basic).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert!(assessment.roster_complete);
    assert_eq!(assessment.total_people, 3);
    assert_eq!(assessment.active, 2);
    assert_eq!(assessment.leavers, 1);
    assert_eq!(assessment.people_with_missing_fields, 0);
    assert_eq!(assessment.leavers_without_end_date, 0);

    // Confirm Basic Auth header format was sent.
    let expected_basic = format!("Basic {}", encode_base64(format!("{API_KEY}:x").as_bytes()));
    assert!(
        fake_basic
            .observed_auth_headers()
            .iter()
            .all(|h| h == &expected_basic)
    );

    // Confirm shared roster projection maps leaver & joiners cleanly and drops personal PII.
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(roster.complete);
    assert_eq!(roster.people.len(), 3);
    let cleo = roster.people.iter().find(|p| p.id == CLEO).unwrap();
    assert_eq!(cleo.status, Status::Leaver);
    assert_eq!(
        cleo.end_date,
        Some(NaiveDate::from_ymd_opt(2026, 2, 27).unwrap())
    );
    let jl = roster
        .joiners_and_leavers(
            NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2026, 3, 31).unwrap(),
        )
        .unwrap();
    assert_eq!(jl.joiners.len(), 1);
    assert_eq!(jl.joiners[0].id, BEN);
    assert_eq!(jl.leavers.len(), 1);
    assert_eq!(jl.leavers[0].id, CLEO);

    // Confirm OAuth Bearer mode works identically.
    let fake_bearer = FakeBambooHr::start_with_auth(ExpectedAuth::AccessToken).await;
    let (_dir, tok_file) = access_token_file();
    let config = Config::fixture(
        WORKSPACE,
        SUBDOMAIN,
        fake_bearer.origin.clone(),
        FixtureCredentials::AccessToken(tok_file),
    );
    let bearer_collected = observe(&config, super::deadline()).await;
    assert_eq!(bearer_collected.receipt.assessment.outcome, Outcome::Passed);
    let expected_bearer = format!("Bearer {ACCESS_TOKEN}");
    assert!(
        fake_bearer
            .observed_auth_headers()
            .iter()
            .all(|h| h == &expected_bearer)
    );
}

#[tokio::test]
async fn active_missing_fields_and_missing_or_unrecognized_status_fail_naming_exact_fields() {
    let fake = FakeBambooHr::start().await;
    fake.set(
        None,
        vec![Page::ok(envelope(
            vec![
                // Active missing start date (via "0000-00-00" sentinel)
                employee(
                    "e-no-start",
                    Some("Active"),
                    Some("0000-00-00"),
                    None,
                    Some("nostart@northwind.example"),
                ),
                // Active missing work email
                employee(
                    "e-no-email",
                    Some("Active"),
                    Some("2025-01-10"),
                    None,
                    Some("   "),
                ),
                // Missing status
                employee(
                    "e-no-status",
                    None,
                    Some("2025-01-10"),
                    None,
                    Some("nostatus@northwind.example"),
                ),
                // Unrecognized non-empty status (Status::Other MUST fail, never silently pass)
                employee(
                    "e-other-status",
                    Some("Contractor"),
                    Some("2025-01-10"),
                    None,
                    Some("other@northwind.example"),
                ),
                // Inactive leaver without work email or start date does NOT fail active checks
                employee("e-leaver", Some("Inactive"), None, Some("2026-02-01"), None),
            ],
            5,
            None,
        ))],
    );
    let collected = collect_api_key(&fake).await;
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert!(assessment.roster_complete);
    assert_eq!(assessment.total_people, 5);
    assert_eq!(assessment.active, 2);
    assert_eq!(assessment.leavers, 1);
    assert_eq!(assessment.other, 2);
    assert_eq!(assessment.people_with_missing_fields, 4);

    let find = |id: &str| assessment.people.iter().find(|p| p.id == id).unwrap();
    assert_eq!(find("e-no-start").missing_fields, [MissingField::StartDate]);
    assert_eq!(find("e-no-email").missing_fields, [MissingField::WorkEmail]);
    assert_eq!(find("e-no-status").missing_fields, [MissingField::Status]);
    assert_eq!(
        find("e-other-status").missing_fields,
        [MissingField::Status]
    );
    assert_eq!(find("e-other-status").status, Status::Other);
    assert!(find("e-leaver").missing_fields.is_empty());

    let check = rules::result(
        WORKSPACE,
        SUBDOMAIN,
        "BambooHR (northwind)",
        &collected.receipt.inputs,
        assessment,
        collected.started_at,
    );
    let json_text = serde_json::to_string(&check).unwrap();
    assert!(json_text.contains("start_date"));
    assert!(json_text.contains("work_email"));
    assert!(json_text.contains("status"));
    assert!(json_text.contains("Contractor"));
}

#[tokio::test]
async fn active_rehire_with_stale_termination_date_before_hire_date_is_not_a_leaver() {
    let fake = FakeBambooHr::start().await;
    fake.set(
        None,
        vec![Page::ok(envelope(
            vec![employee(
                "e-rehire",
                Some("Active"),
                Some("2026-02-01"),
                Some("2025-05-15"),
                Some("rehire@northwind.example"),
            )],
            1,
            None,
        ))],
    );
    let collected = collect_api_key(&fake).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(roster.complete);
    assert_eq!(roster.people[0].end_date, None);
    let jl = roster
        .joiners_and_leavers(
            NaiveDate::from_ymd_opt(2025, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
        )
        .unwrap();
    assert!(jl.leavers.is_empty());
    assert_eq!(jl.joiners.len(), 1);
}

#[tokio::test]
async fn empty_http_200_listing_is_insufficient_evidence_and_incomplete_roster() {
    let fake = FakeBambooHr::start().await;
    fake.set(None, vec![Page::ok(envelope(Vec::new(), 0, None))]);
    let collected = collect_api_key(&fake).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert!(!collected.receipt.assessment.roster_complete);
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(!roster.complete);
    assert!(roster.people.is_empty());

    // Portable verification accepts Complete + InsufficientEvidence on empty listing.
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
    let verified = portable::verify(&bytes[..], &digest, [RULE]).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
}

#[tokio::test]
async fn auth_401_pages_1_and_2_record_revoked_and_source_unavailable_never_missing_permission() {
    // 401 on page 1 -> CredentialRefused, Revoked { reason: None }, SourceUnavailable.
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
        [CoverageReason::SourceUnavailable]
    );
    assert!(!rules::roster(&collected1.receipt.inputs).complete);

    // 401 on page 2 -> stays Authentication, Revoked { reason: None }, Partial + SourceUnavailable.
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
        [CoverageReason::SourceUnavailable]
    );
    assert!(!rules::roster(&collected2.receipt.inputs).complete);
}

#[tokio::test]
async fn forbidden_403_records_scope_denied_and_missing_employee_scope() {
    let fake = FakeBambooHr::start().await;
    fake.set(None, vec![Page::status(StatusCode::FORBIDDEN)]);
    let collected = collect_api_key(&fake).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(collected.receipt.inputs.missing_scopes, [EMPLOYEE_SCOPE]);
    assert_eq!(
        rules::granted(&collected.receipt.inputs),
        [(EMPLOYEE_SCOPE, Some(false))]
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!rules::roster(&collected.receipt.inputs).complete);
}

#[tokio::test]
async fn restricted_fields_aborts_on_watched_field_and_ignores_unwatched_photo_url() {
    // Unwatched field ("photoUrl") is safely ignored.
    let fake_ok = FakeBambooHr::start().await;
    let mut emp_ok = employee(
        ANA,
        Some("Active"),
        Some("2023-02-01"),
        None,
        Some("ana@northwind.example"),
    );
    emp_ok["_restrictedFields"] = json!(["photoUrl"]);
    fake_ok.set(None, vec![Page::ok(envelope(vec![emp_ok], 1, None))]);
    let ok = collect_api_key(&fake_ok).await;
    assert_eq!(ok.receipt.assessment.outcome, Outcome::Passed);

    // Watched field (exact or dot-suffix, case-insensitive) aborts with FieldsRedacted.
    let fake_redacted = FakeBambooHr::start().await;
    let mut emp_redacted = employee(ANA, Some("Active"), Some("2023-02-01"), None, None);
    emp_redacted["_restrictedFields"] = json!(["photoUrl", "employee.workEmail", "hireDate"]);
    fake_redacted.set(None, vec![Page::ok(envelope(vec![emp_redacted], 1, None))]);
    let redacted = collect_api_key(&fake_redacted).await;
    assert_eq!(
        redacted.receipt.inputs.employees_error,
        Some(SourceError::FieldsRedacted)
    );
    assert_eq!(
        redacted.receipt.inputs.restricted_fields,
        ["hireDate", "workEmail"]
    );
    assert_eq!(
        redacted.receipt.assessment.coverage_reasons,
        [CoverageReason::MissingPermission]
    );
    assert_eq!(
        redacted.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!rules::roster(&redacted.receipt.inputs).complete);
    let check = rules::result(
        WORKSPACE,
        SUBDOMAIN,
        "BambooHR (northwind)",
        &redacted.receipt.inputs,
        &redacted.receipt.assessment,
        redacted.started_at,
    );
    let text = serde_json::to_string(&check).unwrap();
    assert!(text.contains("hireDate") && text.contains("workEmail"));

    // Non-string entry in _restrictedFields also aborts with FieldsRedacted.
    let fake_non_str = FakeBambooHr::start().await;
    let mut emp_non_str = employee(
        ANA,
        Some("Active"),
        Some("2023-02-01"),
        None,
        Some("ana@northwind.example"),
    );
    emp_non_str["_restrictedFields"] = json!([{"field": "workEmail"}]);
    fake_non_str.set(None, vec![Page::ok(envelope(vec![emp_non_str], 1, None))]);
    let non_str = collect_api_key(&fake_non_str).await;
    assert_eq!(
        non_str.receipt.inputs.employees_error,
        Some(SourceError::FieldsRedacted)
    );
}

#[tokio::test]
async fn pagination_gaps_truncation_loops_max_pages_redirects_bad_json_and_bad_dates_fail_closed() {
    // 1. Page 2 server error -> PaginationGap, keeps partial items in receipt, roster incomplete.
    let fake_gap = FakeBambooHr::start().await;
    fake_gap.set(
        Some("cursor-page-2"),
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let gap = collect_api_key(&fake_gap).await;
    assert_eq!(
        gap.receipt.inputs.employees_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(gap.receipt.inputs.employees.len(), 2);
    assert_eq!(gap.receipt.assessment.coverage, CoverageState::Partial);
    assert_eq!(
        gap.receipt.assessment.coverage_reasons,
        [CoverageReason::PaginationGap]
    );
    assert!(!rules::roster(&gap.receipt.inputs).complete);

    // 2. Truncated listing where page 1 reports total=4 and page 2 reports total=3 with 3 unique
    // employees: max(seen_totals)=4 > 3 -> PaginationGap.
    let fake_trunc = FakeBambooHr::start().await;
    fake_trunc.set(
        None,
        vec![Page::ok(envelope(
            vec![
                employee(
                    ANA,
                    Some("Active"),
                    Some("2023-02-01"),
                    None,
                    Some("ana@northwind.example"),
                ),
                employee(
                    BEN,
                    Some("Active"),
                    Some("2026-01-05"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            4,
            Some("cursor-page-2"),
        ))],
    );
    fake_trunc.set(
        Some("cursor-page-2"),
        vec![Page::ok(envelope(
            vec![employee(
                CLEO,
                Some("Inactive"),
                Some("2024-06-01"),
                Some("2026-02-27"),
                Some("cleo@northwind.example"),
            )],
            3,
            None,
        ))],
    );
    let trunc = collect_api_key(&fake_trunc).await;
    assert_eq!(
        trunc.receipt.inputs.employees_error,
        Some(SourceError::PaginationGap)
    );
    assert!(!rules::roster(&trunc.receipt.inputs).complete);

    // 3. Repeated cursor loop -> InvalidResponse.
    let fake_loop = FakeBambooHr::start().await;
    fake_loop.set(
        Some("cursor-page-2"),
        vec![Page::ok(envelope(
            vec![employee(
                CLEO,
                Some("Inactive"),
                Some("2024-06-01"),
                Some("2026-02-27"),
                Some("cleo@northwind.example"),
            )],
            3,
            Some("cursor-page-2"),
        ))],
    );
    let looped = collect_api_key(&fake_loop).await;
    assert_eq!(
        looped.receipt.inputs.employees_error,
        Some(SourceError::InvalidResponse)
    );

    // 4. Empty data with nextCursor and total > 0 -> InvalidResponse.
    let fake_empty_cursor = FakeBambooHr::start().await;
    fake_empty_cursor.set(None, vec![Page::ok(envelope(Vec::new(), 5, Some("c2")))]);
    let empty_cursor = collect_api_key(&fake_empty_cursor).await;
    assert_eq!(
        empty_cursor.receipt.inputs.employees_error,
        Some(SourceError::InvalidResponse)
    );

    // 5. MAX_PAGES ceiling -> PaginationGap.
    let fake_ceiling = FakeBambooHr::start().await;
    fake_ceiling.set(
        None,
        vec![Page::ok(envelope(
            vec![employee(
                ANA,
                Some("Active"),
                Some("2023-02-01"),
                None,
                Some("ana@northwind.example"),
            )],
            3,
            Some("c2"),
        ))],
    );
    fake_ceiling.set(
        Some("c2"),
        vec![Page::ok(envelope(
            vec![employee(
                BEN,
                Some("Active"),
                Some("2026-01-05"),
                None,
                Some("ben@northwind.example"),
            )],
            3,
            Some("c3"),
        ))],
    );
    let (_dir, key_file) = api_key_file();
    let capped_config = Config::fixture_with_max_pages(
        WORKSPACE,
        SUBDOMAIN,
        fake_ceiling.origin.clone(),
        FixtureCredentials::ApiKey(key_file),
        2,
    );
    let capped = observe(&capped_config, super::deadline()).await;
    assert_eq!(
        capped.receipt.inputs.employees_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(fake_ceiling.hits(Some("c3")), 0);

    // 6. 3xx redirect, 404 bad subdomain, 500, non-JSON, missing employeeId, malformed date.
    for (label, page, expected) in [
        (
            "redirect",
            Page::status(StatusCode::FOUND).header("location", "https://evil.example/steal"),
            SourceError::Unavailable,
        ),
        (
            "404",
            Page::status(StatusCode::NOT_FOUND),
            SourceError::Unavailable,
        ),
        (
            "500",
            Page::status(StatusCode::INTERNAL_SERVER_ERROR),
            SourceError::Unavailable,
        ),
        (
            "non-json",
            Page::raw(StatusCode::OK, "<html>not-json-body-secret-marker</html>"),
            SourceError::InvalidResponse,
        ),
        (
            "missing-employee-id",
            Page::ok(envelope(
                vec![employee(
                    "   ",
                    Some("Active"),
                    Some("2025-01-01"),
                    None,
                    Some("a@b.test"),
                )],
                1,
                None,
            )),
            SourceError::InvalidResponse,
        ),
        (
            "malformed-date",
            Page::ok(envelope(
                vec![employee(
                    ANA,
                    Some("Active"),
                    Some("not-a-date"),
                    None,
                    Some("a@b.test"),
                )],
                1,
                None,
            )),
            SourceError::InvalidResponse,
        ),
    ] {
        let fake = FakeBambooHr::start().await;
        fake.set(None, vec![page]);
        let collected = collect_api_key(&fake).await;
        assert_eq!(
            collected.receipt.inputs.employees_error,
            Some(expected),
            "case={label}"
        );
        assert!(
            !rules::roster(&collected.receipt.inputs).complete,
            "case={label}"
        );
        let check = rules::result(
            WORKSPACE,
            SUBDOMAIN,
            "BambooHR (northwind)",
            &collected.receipt.inputs,
            &collected.receipt.assessment,
            collected.started_at,
        );
        let serialized = serde_json::to_string(&check).unwrap();
        assert!(
            !serialized.contains("synthetic-secret-body-marker"),
            "case={label}"
        );
        assert!(
            !serialized.contains("not-json-body-secret-marker"),
            "case={label}"
        );
    }
}

#[tokio::test]
async fn rate_limit_429_retries_then_succeeds_or_exhausts_budget() {
    // Succeeds after 429 with Retry-After: 0 (uses test backoff unit).
    let fake_recover = FakeBambooHr::start().await;
    fake_recover.set(
        None,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(envelope(
                vec![employee(
                    ANA,
                    Some("Active"),
                    Some("2023-02-01"),
                    None,
                    Some("ana@northwind.example"),
                )],
                1,
                None,
            )),
        ],
    );
    let recovered = collect_api_key(&fake_recover).await;
    assert_eq!(recovered.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake_recover.hits(None), 2);

    // Exhausts retry budget when 429 persists.
    let fake_exhaust = FakeBambooHr::start().await;
    fake_exhaust.set(None, vec![Page::status(StatusCode::TOO_MANY_REQUESTS)]);
    let exhausted = collect_api_key(&fake_exhaust).await;
    assert_eq!(
        exhausted.receipt.inputs.employees_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        exhausted.receipt.assessment.coverage_reasons,
        [CoverageReason::RateLimit]
    );
    assert_eq!(exhausted.health.state, HealthState::Degraded);
    assert_eq!(fake_exhaust.hits(None), (BACKOFF_DOUBLINGS + 2) as usize);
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
async fn contradictory_meta_total_below_data_len_fails_closed() {
    // 1. Page 1 with meta.total == 0 and non-empty data must never fail open as Passed.
    let fake_zero = FakeBambooHr::start().await;
    fake_zero.set(
        None,
        vec![Page::ok(envelope(
            vec![employee(
                ANA,
                Some("Active"),
                Some("2023-02-01"),
                None,
                Some("ana@northwind.example"),
            )],
            0,
            None,
        ))],
    );
    let zero = collect_api_key(&fake_zero).await;
    assert_eq!(zero.failure, None);
    assert_eq!(
        zero.receipt.inputs.employees_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        zero.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!zero.receipt.assessment.roster_complete);
    assert!(!rules::roster(&zero.receipt.inputs).complete);

    // 2. Page 1 with 2 employees and meta.total == 1 fails closed with InvalidResponse.
    let fake_under = FakeBambooHr::start().await;
    fake_under.set(
        None,
        vec![Page::ok(envelope(
            vec![
                employee(
                    ANA,
                    Some("Active"),
                    Some("2023-02-01"),
                    None,
                    Some("ana@northwind.example"),
                ),
                employee(
                    BEN,
                    Some("Active"),
                    Some("2026-01-05"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            1,
            None,
        ))],
    );
    let under = collect_api_key(&fake_under).await;
    assert_eq!(under.failure, None);
    assert_eq!(
        under.receipt.inputs.employees_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        under.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!under.receipt.assessment.roster_complete);
    assert!(!rules::roster(&under.receipt.inputs).complete);

    // 3. Page 2 with contradictory meta.total == 0 maps to PaginationGap and stays incomplete.
    let fake_page2 = FakeBambooHr::start().await;
    fake_page2.set(
        Some("cursor-page-2"),
        vec![Page::ok(envelope(
            vec![employee(
                CLEO,
                Some("Inactive"),
                Some("2024-06-01"),
                Some("2026-02-27"),
                Some("cleo@northwind.example"),
            )],
            0,
            None,
        ))],
    );
    let page2 = collect_api_key(&fake_page2).await;
    assert_eq!(page2.failure, None);
    assert_eq!(
        page2.receipt.inputs.employees_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(page2.receipt.assessment.coverage, CoverageState::Partial);
    assert_eq!(
        page2.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!page2.receipt.assessment.roster_complete);
    assert!(!rules::roster(&page2.receipt.inputs).complete);
}

#[tokio::test]
async fn empty_page_with_next_cursor_and_zero_total_fails_closed_immediately() {
    // 1. Page 1 empty data with meta.total == 0 and nextCursor fails immediately on page 1.
    let fake = FakeBambooHr::start().await;
    fake.set(None, vec![Page::ok(envelope(Vec::new(), 0, Some("c2")))]);
    fake.set(
        Some("c2"),
        vec![Page::ok(envelope(Vec::new(), 0, Some("c3")))],
    );
    let collected = collect_api_key(&fake).await;
    assert_eq!(collected.failure, None);
    assert_eq!(
        collected.receipt.inputs.employees_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!collected.receipt.assessment.roster_complete);
    assert!(!rules::roster(&collected.receipt.inputs).complete);
    assert_eq!(fake.hits(None), 1);
    assert_eq!(fake.hits(Some("c2")), 0);

    // 2. Page 2 empty data with meta.total == 0 and nextCursor fails closed with PaginationGap.
    let fake2 = FakeBambooHr::start().await;
    fake2.set(
        Some("cursor-page-2"),
        vec![Page::ok(envelope(Vec::new(), 0, Some("c3")))],
    );
    let collected2 = collect_api_key(&fake2).await;
    assert_eq!(collected2.failure, None);
    assert_eq!(
        collected2.receipt.inputs.employees_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected2.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected2.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!collected2.receipt.assessment.roster_complete);
    assert!(!rules::roster(&collected2.receipt.inputs).complete);
    assert_eq!(fake2.hits(Some("cursor-page-2")), 1);
    assert_eq!(fake2.hits(Some("c3")), 0);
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
        [CoverageReason::SourceUnavailable]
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
