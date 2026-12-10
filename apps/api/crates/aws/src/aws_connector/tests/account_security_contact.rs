//! Contract, fixture, and offline replay tests for `aws-account-security-contact@1`.

use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, Fake, Outcome, SecurityAlternateContact,
    collect, details, eval_rule, healthy, regions, replayed, rules, settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::{
        APPROVED_SECURITY_CONTACTS, EssentialEightSettings, valid_aws_security_contact_entry,
    },
    connector_contract::{CheckResult, portable},
    test_settings::Value as SettingValue,
};

async fn evaluate_contact(
    fake: &Fake,
    settings: &EssentialEightSettings,
) -> (collect::Evaluation, DateTime<Utc>) {
    eval_rule(fake, settings, rules::ACCOUNT_SECURITY_CONTACT).await
}

fn verify_offline_bundle(check: &CheckResult) -> portable::Verification {
    assert!(
        portable::fits("northwind", check),
        "exported aws-account-security-contact receipt must fit portable::MAX_BYTES"
    );
    let bundle = portable::export("northwind", check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
    let verified =
        portable::verify_judged(&bytes[..], &digest, rules::ALL, &rules::JUDGES).unwrap();
    assert_eq!(verified.outcome, check.outcome());
    verified
}

fn populated_contact(email: &str) -> SecurityAlternateContact {
    SecurityAlternateContact {
        contact_type: Some("SECURITY".to_owned()),
        email_address: Some(email.to_owned()),
        title: Some("Chief Information Security Officer".to_owned()),
        name_present: true,
        phone_number_present: true,
    }
}

#[tokio::test]
async fn populated_security_contact_passes_without_allowlist_and_records_evidence_without_phone() {
    let fake = healthy();
    let settings = EssentialEightSettings::defaults();
    let (eval, finished_at) = evaluate_contact(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(eval.coverage.state(), CoverageState::Complete);
    assert!(eval.coverage.reasons().is_empty());

    let detail = details(&eval);
    assert!(
        detail.contains("AlternateContactType: SECURITY"),
        "{detail}"
    );
    assert!(detail.contains("Title: Security Operations"), "{detail}");
    assert!(
        detail.contains("EmailAddress: security@example.com"),
        "{detail}"
    );
    assert!(detail.contains("ISM-0123"), "{detail}");

    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::ACCOUNT_SECURITY_CONTACT,
        eval,
        fake.now_utc,
        finished_at,
    );
    let receipt_json = serde_json::to_string(&check).unwrap();
    assert!(
        !receipt_json.contains("phoneNumber") && !receipt_json.contains("phone_number"),
        "exported receipt must never carry raw phone number fields: {receipt_json}"
    );
    verify_offline_bundle(&check);

    // Confirmed empty allowlist (State::None) also accepts any populated SECURITY contact.
    let confirmed_none = EssentialEightSettings::defaults().with_no_approved_security_contacts();
    assert_eq!(
        settled_with(&fake, rules::ACCOUNT_SECURITY_CONTACT, &confirmed_none).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn allowlist_matches_exact_email_and_domain_and_fails_mismatch_or_suffix_bypass() {
    let mut fake = healthy();
    fake.security_alternate_contact = Ok(Some(populated_contact("  CISO@Example.COM ")));

    // Exact email match (case-insensitive normalization).
    let exact =
        EssentialEightSettings::defaults().with_approved_security_contacts(&["ciso@example.com"]);
    let (exact_eval, exact_finished) = evaluate_contact(&fake, &exact).await;
    assert_eq!(exact_eval.outcome, Outcome::Passed);
    assert!(
        details(&exact_eval).contains("matched approved_security_contacts"),
        "{}",
        details(&exact_eval)
    );
    let exact_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::ACCOUNT_SECURITY_CONTACT,
        exact_eval,
        fake.now_utc,
        exact_finished,
    );
    verify_offline_bundle(&exact_check);

    // Exact @domain.tld match (case-insensitive normalization).
    let domain =
        EssentialEightSettings::defaults().with_approved_security_contacts(&["@EXAMPLE.COM"]);
    let (domain_eval, domain_finished) = evaluate_contact(&fake, &domain).await;
    assert_eq!(domain_eval.outcome, Outcome::Passed);
    let domain_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::ACCOUNT_SECURITY_CONTACT,
        domain_eval,
        fake.now_utc,
        domain_finished,
    );
    verify_offline_bundle(&domain_check);

    // Exact email mismatch -> Failed.
    let wrong_email = EssentialEightSettings::defaults()
        .with_approved_security_contacts(&["security@example.com"]);
    let (mismatch_eval, mismatch_finished) = evaluate_contact(&fake, &wrong_email).await;
    assert_eq!(mismatch_eval.outcome, Outcome::Failed);
    assert_eq!(mismatch_eval.coverage.state(), CoverageState::Complete);
    assert!(
        details(&mismatch_eval).contains("did not match approved_security_contacts"),
        "{}",
        details(&mismatch_eval)
    );
    let mismatch_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::ACCOUNT_SECURITY_CONTACT,
        mismatch_eval,
        fake.now_utc,
        mismatch_finished,
    );
    verify_offline_bundle(&mismatch_check);

    // Subdomain and lookalike suffix attacks must not match @example.com.
    for unapproved in ["ciso@sub.example.com", "ciso@evil-example.com"] {
        fake.security_alternate_contact = Ok(Some(populated_contact(unapproved)));
        assert_eq!(
            settled_with(&fake, rules::ACCOUNT_SECURITY_CONTACT, &domain).await,
            (Outcome::Failed, CoverageState::Complete, Vec::new()),
            "{unapproved} must fail @example.com allowlist"
        );
    }
}

#[tokio::test]
async fn http_404_not_found_evaluates_as_fail_not_insufficient_evidence() {
    let mut fake = healthy();
    fake.security_alternate_contact = Ok(None);

    for settings in [
        EssentialEightSettings::defaults(),
        EssentialEightSettings::defaults().with_approved_security_contacts(&["@example.com"]),
    ] {
        let (eval, finished_at) = evaluate_contact(&fake, &settings).await;
        assert_eq!(eval.outcome, Outcome::Failed);
        assert_eq!(eval.coverage.state(), CoverageState::Complete);
        assert!(eval.coverage.reasons().is_empty());
        assert!(
            details(&eval).contains("ResourceNotFoundException"),
            "{}",
            details(&eval)
        );
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rules::ACCOUNT_SECURITY_CONTACT,
            eval,
            fake.now_utc,
            finished_at,
        );
        verify_offline_bundle(&check);
    }
}

#[tokio::test]
async fn empty_or_invalid_required_fields_fail_and_unexpected_contact_type_is_insufficient() {
    let settings = EssentialEightSettings::defaults();

    let failing_cases: [(&str, SecurityAlternateContact, &str); 7] = [
        (
            "missing email",
            SecurityAlternateContact {
                email_address: None,
                ..populated_contact("sec@example.com")
            },
            "EmailAddress",
        ),
        (
            "blank email",
            SecurityAlternateContact {
                email_address: Some("   ".to_owned()),
                ..populated_contact("sec@example.com")
            },
            "EmailAddress",
        ),
        (
            "malformed email",
            SecurityAlternateContact {
                email_address: Some("not-an-email".to_owned()),
                ..populated_contact("sec@example.com")
            },
            "not a valid email address",
        ),
        (
            "missing title",
            SecurityAlternateContact {
                title: Some("  ".to_owned()),
                ..populated_contact("sec@example.com")
            },
            "Title",
        ),
        (
            "missing name",
            SecurityAlternateContact {
                name_present: false,
                ..populated_contact("sec@example.com")
            },
            "Name",
        ),
        (
            "missing phone number",
            SecurityAlternateContact {
                phone_number_present: false,
                ..populated_contact("sec@example.com")
            },
            "PhoneNumber",
        ),
        (
            "missing alternate contact type",
            SecurityAlternateContact {
                contact_type: None,
                ..populated_contact("sec@example.com")
            },
            "AlternateContactType",
        ),
    ];

    for (label, contact, expected_text) in failing_cases {
        let mut fake = healthy();
        fake.security_alternate_contact = Ok(Some(contact));
        let (eval, finished_at) = evaluate_contact(&fake, &settings).await;
        assert_eq!(eval.outcome, Outcome::Failed, "{label}");
        assert_eq!(eval.coverage.state(), CoverageState::Complete, "{label}");
        assert!(
            details(&eval).contains(expected_text),
            "{label}: {}",
            details(&eval)
        );
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rules::ACCOUNT_SECURITY_CONTACT,
            eval,
            fake.now_utc,
            finished_at,
        );
        verify_offline_bundle(&check);
    }

    // Wrong non-empty AlternateContactType (e.g. BILLING) -> InsufficientEvidence, never Pass.
    let mut wrong_type = healthy();
    wrong_type.security_alternate_contact = Ok(Some(SecurityAlternateContact {
        contact_type: Some("BILLING".to_owned()),
        ..populated_contact("billing@example.com")
    }));
    let (eval, finished_at) = evaluate_contact(&wrong_type, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(eval.coverage.state(), CoverageState::Unknown);
    assert_eq!(
        eval.coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::ACCOUNT_SECURITY_CONTACT,
        eval,
        wrong_type.now_utc,
        finished_at,
    );
    verify_offline_bundle(&check);
}

#[tokio::test]
async fn denied_throttled_and_server_errors_return_insufficient_evidence_never_pass() {
    let settings = EssentialEightSettings::defaults();
    for (error, expected_reason, expected_phrase) in [
        (
            CallError::Denied,
            CoverageReason::MissingPermission,
            "was denied",
        ),
        (
            CallError::Throttled,
            CoverageReason::RateLimit,
            "was rate limited",
        ),
        (
            CallError::Unavailable,
            CoverageReason::SourceUnavailable,
            "did not answer",
        ),
    ] {
        let mut fake = healthy();
        fake.security_alternate_contact = Err(error);
        let (eval, finished_at) = evaluate_contact(&fake, &settings).await;
        assert_eq!(eval.outcome, Outcome::InsufficientEvidence, "{error:?}");
        assert_eq!(eval.coverage.state(), CoverageState::Unknown, "{error:?}");
        assert_eq!(eval.coverage.reasons(), &[expected_reason], "{error:?}");
        let detail = details(&eval);
        assert!(detail.contains("GetAlternateContact"), "{detail}");
        assert!(detail.contains(expected_phrase), "{detail}");

        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rules::ACCOUNT_SECURITY_CONTACT,
            eval,
            fake.now_utc,
            finished_at,
        );
        verify_offline_bundle(&check);

        // Tampering an unreadable receipt's outcome to Passed must be rejected on replay.
        let mut tampered = serde_json::to_value(&check).unwrap();
        tampered["outcome"] = json!("passed");
        assert!(
            replayed(tampered, rules::ACCOUNT_SECURITY_CONTACT.check_prefix).is_err(),
            "{error:?}: tampered outcome must fail replay"
        );
    }
}

#[tokio::test]
async fn offline_replay_rejects_tampering_and_re_evaluates_allowlist_changes() {
    let fake = healthy();
    let settings =
        EssentialEightSettings::defaults().with_approved_security_contacts(&["@example.com"]);
    let (eval, finished_at) = evaluate_contact(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Passed);

    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::ACCOUNT_SECURITY_CONTACT,
        eval,
        fake.now_utc,
        finished_at,
    );
    let record = serde_json::to_value(&check).unwrap();

    // Unmodified receipt replays to Passed.
    assert_eq!(
        replayed(record.clone(), rules::ACCOUNT_SECURITY_CONTACT.check_prefix)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // Tampering outcome alone (Passed -> Failed) is rejected by the judge.
    let mut tampered_outcome = record.clone();
    tampered_outcome["outcome"] = json!("failed");
    assert!(
        replayed(
            tampered_outcome,
            rules::ACCOUNT_SECURITY_CONTACT.check_prefix
        )
        .is_err()
    );

    // Changing recorded allowlist to a non-matching domain without updating outcome is rejected.
    let mut stale_outcome = record.clone();
    stale_outcome["settings"][0]["value"]["names"] = json!(["@other.example"]);
    assert!(
        replayed(
            stale_outcome.clone(),
            rules::ACCOUNT_SECURITY_CONTACT.check_prefix
        )
        .is_err()
    );

    // Updating outcome to match the changed allowlist replays to Failed.
    let mut flipped = stale_outcome;
    flipped["outcome"] = json!("failed");
    assert_eq!(
        replayed(flipped, rules::ACCOUNT_SECURITY_CONTACT.check_prefix)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // Unnormalized uppercase setting entry is rejected by Settings::conforms on replay.
    let mut unnormalized = record;
    unnormalized["settings"][0]["value"]["names"] = json!(["@EXAMPLE.COM"]);
    assert!(replayed(unnormalized, rules::ACCOUNT_SECURITY_CONTACT.check_prefix).is_err());

    // Tampering an unset-allowlist receipt to `populated: true` with a malformed, domain-only,
    // or missing `emailAddress` must be rejected on offline replay.
    let default_settings = EssentialEightSettings::defaults();
    let (default_eval, default_finished) = evaluate_contact(&fake, &default_settings).await;
    assert_eq!(default_eval.outcome, Outcome::Passed);
    let default_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::ACCOUNT_SECURITY_CONTACT,
        default_eval,
        fake.now_utc,
        default_finished,
    );
    let default_record = serde_json::to_value(&default_check).unwrap();
    assert_eq!(
        replayed(
            default_record.clone(),
            rules::ACCOUNT_SECURITY_CONTACT.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Passed
    );

    for (label, forged_email) in [
        ("malformed email", Some("not-an-email")),
        ("domain-only entry", Some("@example.com")),
        ("missing email", None),
    ] {
        let mut forged = default_record.clone();
        forged["outcome"] = json!("passed");
        forged["judged"] = match forged_email {
            Some(email) => json!({
                "kind": "evaluated",
                "present": true,
                "populated": true,
                "emailAddress": email,
            }),
            None => json!({
                "kind": "evaluated",
                "present": true,
                "populated": true,
            }),
        };
        assert!(
            replayed(forged, rules::ACCOUNT_SECURITY_CONTACT.check_prefix).is_err(),
            "{label} with populated=true must be rejected by offline replay"
        );
    }
}

#[test]
fn approved_security_contacts_validator_and_normalization_enforce_canonical_forms() {
    for valid in [
        "security@example.com",
        "CISO+alerts@sec.example.co.uk",
        "@example.com",
        "@SEC.EXAMPLE.COM",
    ] {
        assert!(
            valid_aws_security_contact_entry(valid),
            "expected valid: {valid}"
        );
    }

    let overlong = format!("{}@example.com", "a".repeat(243));
    for invalid in [
        "",
        " ",
        "example.com",
        "@",
        "@localhost",
        "ciso@localhost",
        "@123.456",
        "ciso@123.456",
        "@@example.com",
        "a@b@example.com",
        "ciso@-example.com",
        "ciso@example-.com",
        "ciso@example..com",
        "ciso @example.com",
        "ciso@example.com\n",
        overlong.as_str(),
    ] {
        assert!(
            !valid_aws_security_contact_entry(invalid),
            "expected invalid: {invalid}"
        );
    }

    let raw = SettingValue::Names {
        names: vec![
            "  @Example.COM ".to_owned(),
            "CISO@Example.com".to_owned(),
            "@example.com".to_owned(),
        ],
    };
    assert!(APPROVED_SECURITY_CONTACTS.accepts(&raw));
    assert_eq!(
        APPROVED_SECURITY_CONTACTS.normalized(raw),
        SettingValue::Names {
            names: vec!["@example.com".to_owned(), "ciso@example.com".to_owned()],
        }
    );
}
