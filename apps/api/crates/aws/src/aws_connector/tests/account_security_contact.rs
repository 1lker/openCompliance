//! Contract, fixture, and offline replay tests for `aws-account-security-contact@1`.

use chrono::{DateTime, Utc};
use serde_json::json;

use super::{
    CallError, CoverageReason, CoverageState, Fake, Outcome, collect, details, eval_rule,
    fixtures::{recorded_check, verify_portable_bundle as verify_offline_bundle},
    healthy, replayed, rules,
};
use crate::aws_connector::essential_eight_settings::EssentialEightSettings;

async fn evaluate_contact(
    fake: &Fake,
    settings: &EssentialEightSettings,
) -> (collect::Evaluation, DateTime<Utc>) {
    eval_rule(fake, settings, rules::ACCOUNT_SECURITY_CONTACT).await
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

        let check = recorded_check(&fake, rules::ACCOUNT_SECURITY_CONTACT, eval, finished_at);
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
