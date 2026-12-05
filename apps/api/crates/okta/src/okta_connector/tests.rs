//! The Okta collection and rule against a synthetic org. No test calls Okta.

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use serde_json::json;

use super::{
    Config, Failure, deadline, observe,
    roster::Decisions,
    rules::{
        DifferenceKind, Enforcement, Enrollment, Outcome, POLICIES_SCOPE, Receipt, SourceError,
        Standing,
    },
    test_support::{
        AIKO, FakeOkta, LENA, MARCUS, PRIYA, Page, ROSTER, SAM, SUPPORT_ADMINS, lena_excluded,
        private_key,
    },
};
use crate::connector_contract::{CoverageReason, health::HealthState};

fn config(fake: &FakeOkta, key: std::path::PathBuf) -> Arc<Config> {
    Config::fixture("northwind", fake.origin.clone(), key)
}

fn northwind_roster() -> Decisions {
    Decisions::new(&ROSTER, vec![lena_excluded()])
}

fn account<'a>(receipt: &'a Receipt, id: &str) -> &'a super::rules::AccountResult {
    receipt
        .assessment
        .accounts
        .iter()
        .find(|account| account.user_id == id)
        .unwrap()
}

/// The five-administrator org gives each case its stated result: enforced and enrolled passes,
/// enrolled only and not enrolled fail with enrollment and enforcement kept apart, the
/// deactivated account and the excluded one are listed and left out of the pass condition.
#[tokio::test]
async fn northwind_fixtures_give_each_stated_outcome() {
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let receipt = &collected.receipt;
    assert_eq!(collected.failure, None);
    assert!(receipt.inputs.missing_scopes.is_empty());

    let priya = account(receipt, PRIYA);
    assert_eq!(priya.standing, Standing::Evaluated);
    assert_eq!(priya.enrollment, Some(Enrollment::Enrolled));
    assert_eq!(priya.enforcement, Some(Enforcement::Enforced));
    assert_eq!(priya.applied_rule_id.as_deref(), Some("ruladmins"));
    assert_eq!(priya.outcome, Some(Outcome::Passed));

    let marcus = account(receipt, MARCUS);
    assert_eq!(marcus.enrollment, Some(Enrollment::Enrolled));
    assert_eq!(marcus.enforcement, Some(Enforcement::NotEnforced));
    assert_eq!(marcus.applied_rule_id.as_deref(), Some("rulcontractors"));
    assert_eq!(marcus.outcome, Some(Outcome::Failed));

    let aiko = account(receipt, AIKO);
    assert_eq!(aiko.enrollment, Some(Enrollment::NotEnrolled));
    assert_eq!(aiko.enforcement, Some(Enforcement::Enforced));
    assert_eq!(aiko.outcome, Some(Outcome::Failed));

    let sam = account(receipt, SAM);
    assert_eq!(sam.standing, Standing::Deactivated);
    assert_eq!(sam.outcome, None);

    let lena = account(receipt, LENA);
    assert_eq!(lena.standing, Standing::Excluded);
    assert_eq!(lena.exclusion, Some(lena_excluded()));
    assert_eq!(lena.outcome, None);

    assert_eq!(receipt.assessment.enrollment.satisfied, 2);
    assert_eq!(receipt.assessment.enrollment.total, 3);
    assert_eq!(receipt.assessment.enforcement.satisfied, 2);
    assert_eq!(receipt.assessment.enforcement.total, 3);
    assert!(receipt.assessment.differences.is_empty());
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.health.state, HealthState::Verified);
}

/// The roster's only active account enforced and enrolled, with the others deactivated or
/// excluded, passes.
#[tokio::test]
async fn an_enrolled_and_enforced_roster_passes() {
    let fake = FakeOkta::start().await;
    fake.set(
        &format!("/api/v1/users/{MARCUS}"),
        Page::ok(json!({"id": MARCUS, "status": "SUSPENDED", "profile": {"login": "marcus.lee@northwind.example"}})),
    );
    fake.set(
        &format!("/api/v1/users/{AIKO}/factors"),
        Page::ok(json!([{"factorType": "webauthn", "status": "ACTIVE"}])),
    );
    let (_dir, key, _) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let receipt = &collected.receipt;
    assert_eq!(account(receipt, MARCUS).standing, Standing::Suspended);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(
        receipt.assessment.coverage,
        crate::connector_contract::CoverageState::Complete
    );
}

/// An administrator who holds the role only through a group is found, with the group named.
#[tokio::test]
async fn an_administrator_holding_the_role_through_a_group_is_found() {
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let collected = observe(
        &config(&fake, key),
        &Decisions::new(&ROSTER, vec![]),
        deadline(),
    )
    .await;
    let receipt = &collected.receipt;
    let lena = receipt
        .inputs
        .administrators
        .as_ref()
        .unwrap()
        .iter()
        .find(|admin| admin.user_id == LENA)
        .unwrap();
    assert_eq!(lena.roles.len(), 1);
    assert_eq!(lena.roles[0].role_type, "USER_ADMIN");
    assert_eq!(lena.roles[0].group_id.as_deref(), Some(SUPPORT_ADMINS));
    // Without an exclusion she is outside the roster: a difference, so no pass.
    assert_eq!(account(receipt, LENA).standing, Standing::OutsideRoster);
    assert_eq!(receipt.assessment.differences.len(), 1);
    assert_eq!(
        receipt.assessment.differences[0].kind,
        DifferenceKind::Unexpected
    );
    assert!(
        receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
}

/// A role listing whose later page fails is a pagination gap: insufficient evidence, never a
/// pass on the accounts already seen.
#[tokio::test]
async fn a_role_listing_that_stops_early_is_insufficient_evidence() {
    let fake = FakeOkta::start().await;
    fake.set(
        "/api/v1/iam/assignees/users?after=2",
        Page::status(StatusCode::INTERNAL_SERVER_ERROR),
    );
    let (_dir, key, _) = private_key();
    // Priya alone, who passes, so only the gap can keep the run from passing.
    let collected = observe(
        &config(&fake, key),
        &Decisions::new(&[PRIYA], vec![]),
        deadline(),
    )
    .await;
    let receipt = &collected.receipt;
    assert_eq!(
        receipt.inputs.discovery_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(receipt.inputs.administrators, None);
    assert_eq!(account(receipt, PRIYA).outcome, Some(Outcome::Passed));
    assert!(
        receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::PaginationGap)
    );
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(collected.health.state, HealthState::Degraded);
}

/// A role read the service app's admin role is denied gives insufficient evidence.
#[tokio::test]
async fn a_denied_role_read_is_insufficient_evidence() {
    let fake = FakeOkta::start().await;
    fake.set(
        "/api/v1/iam/assignees/users",
        Page::status(StatusCode::FORBIDDEN),
    );
    let (_dir, key, _) = private_key();
    let collected = observe(
        &config(&fake, key),
        &Decisions::new(&[PRIYA], vec![]),
        deadline(),
    )
    .await;
    assert_eq!(
        collected.receipt.inputs.discovery_error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

/// A run whose app lacks one scope names it, reads every other part, and does not pass.
#[tokio::test]
async fn a_run_missing_one_scope_names_it() {
    let fake = FakeOkta::start().await;
    fake.revoke_scope(POLICIES_SCOPE);
    let (_dir, key, _) = private_key();
    let collected = observe(
        &config(&fake, key),
        &Decisions::new(&[PRIYA], vec![]),
        deadline(),
    )
    .await;
    let receipt = &collected.receipt;
    assert_eq!(
        receipt.inputs.missing_scopes,
        vec![POLICIES_SCOPE.to_owned()]
    );
    assert_eq!(receipt.inputs.policy_error, Some(SourceError::ScopeDenied));
    assert!(receipt.inputs.administrators.is_some());
    assert_eq!(
        account(receipt, PRIYA).enforcement,
        Some(Enforcement::Undetermined)
    );
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(collected.health.state, HealthState::Degraded);
}

/// A key Okta refuses, such as an expired one, reads nothing and revokes health.
#[tokio::test]
async fn an_expired_key_is_refused_and_reads_nothing() {
    let fake = FakeOkta::start().await;
    fake.refuse_client();
    let (_dir, key, _) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::KeyRefused));
    assert!(collected.receipt.inputs.accounts.is_empty());
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Revoked);
}

/// Every stored receipt replays offline, from its JSON alone, to the outcome the run recorded.
#[tokio::test]
async fn receipts_replay_offline_to_the_recorded_outcome() {
    let (_dir, key, _) = private_key();
    let mut outcomes = Vec::new();
    for case in 0..4 {
        let fake = FakeOkta::start().await;
        match case {
            1 => fake.set(
                "/api/v1/groups?after=2",
                Page::status(StatusCode::SERVICE_UNAVAILABLE),
            ),
            2 => {
                fake.set(
                    &format!("/api/v1/users/{MARCUS}"),
                    Page::ok(json!({"id": MARCUS, "status": "SUSPENDED"})),
                );
                fake.set(
                    &format!("/api/v1/users/{AIKO}/factors"),
                    Page::ok(json!([{"factorType": "push", "status": "ACTIVE"}])),
                );
            }
            3 => {
                fake.revoke_scope(POLICIES_SCOPE);
                fake.set(
                    &format!("/api/v1/users/{AIKO}/factors"),
                    Page::ok(json!([{"factorType": "push", "status": "ACTIVE"}])),
                );
            }
            _ => {}
        }
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        let stored = serde_json::to_string(&collected.receipt).unwrap();
        let replayed: Receipt = serde_json::from_str(&stored).unwrap();
        let recorded = super::rules::recorded_outcome(&super::rules::result(
            &replayed.inputs,
            &replayed.assessment,
            collected.started_at,
        ));
        assert_eq!(
            replayed.replay(),
            Some(collected.receipt.assessment.outcome)
        );
        assert_eq!(recorded, collected.receipt.assessment.outcome);
        outcomes.push(collected.receipt.assessment.outcome);
    }
    assert_eq!(
        outcomes,
        [
            Outcome::Failed,
            Outcome::Failed,
            Outcome::Passed,
            Outcome::InsufficientEvidence
        ]
    );
}

/// A shared buffer the log subscriber writes into.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Neither the private key, the signed assertion nor the access token reaches the logs, the
/// receipt or a debug print of the connector.
#[tokio::test]
async fn no_key_assertion_or_token_reaches_logs_or_receipts() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let fake = FakeOkta::start().await;
    let (_dir, key, pem) = private_key();
    let config = config(&fake, key);
    let collected = observe(&config, &northwind_roster(), deadline()).await;
    tracing::info!(?config, "logged connector");
    let receipt = serde_json::to_string(&collected.receipt).unwrap();
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    let printed = format!("{config:?}");
    let secrets = fake.secrets();
    assert!(
        secrets.len() >= 2,
        "the org saw an assertion and issued a token"
    );
    let key_body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    for text in [&receipt, &logs, &printed] {
        assert!(!text.contains(&key_body));
        for secret in &secrets {
            assert!(!secret.is_empty() && !text.contains(secret.as_str()));
        }
    }
    assert!(logs.contains("logged connector"));
}
