//! The Okta collection and rule against a synthetic org. No test calls Okta.

use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{
    Config, Failure, deadline, observe,
    roster::Decisions,
    rules::{
        DifferenceKind, Enforcement, Engine, Enrollment, Exclusion, Outcome, POLICIES_SCOPE,
        Receipt, SourceError, Standing,
    },
    test_support::{
        AIKO, ENGINE_PATH, FakeOkta, LENA, MARCUS, PRIYA, Page, ROSTER, SAM, SUPPORT_ADMINS,
        lena_excluded, private_key,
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
    assert_eq!(receipt.inputs.engine, Some(Engine::IdentityEngine));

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
    let key_lines: Vec<&str> = pem
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    assert!(!key_lines.is_empty());
    for text in [&receipt, &logs, &printed] {
        assert!(!text.contains("PRIVATE KEY"));
        for line in &key_lines {
            assert!(
                !text.contains(line),
                "a line of the private key was written out"
            );
        }
        for secret in &secrets {
            assert!(!secret.is_empty() && !text.contains(secret.as_str()));
        }
    }
    assert!(logs.contains("logged connector"));
}

/// The administrators of `collected`, by user ID.
fn administrators(collected: &super::Collected) -> Vec<&str> {
    collected
        .receipt
        .inputs
        .administrators
        .iter()
        .flatten()
        .map(|admin| admin.user_id.as_str())
        .collect()
}

/// Every form of `next` link Okta, or a proxy in front of it, sends is followed to the end: a
/// relative Link header, a relative `_links.next`, and a Link header whose target holds a comma
/// beside another relation.
#[tokio::test]
async fn every_form_of_next_link_is_followed_to_the_end() {
    let (_dir, key, _) = private_key();
    let first_page = json!({"value": [{"id": PRIYA}, {"id": MARCUS}, {"id": AIKO}]});
    for case in [
        "relative Link header",
        "relative _links.next",
        "Link header with a comma",
    ] {
        let fake = FakeOkta::start().await;
        let comma = "/api/v1/iam/assignees/users?after=2&expand=role,user";
        let first = match case {
            "relative Link header" => Page::ok(first_page.clone()).header(
                "link",
                "</api/v1/iam/assignees/users?after=2>; rel=\"next\"",
            ),
            "relative _links.next" => {
                let mut body = first_page.clone();
                body["_links"] = json!({"next": {"href": "/api/v1/iam/assignees/users?after=2"}});
                Page::ok(body)
            }
            _ => {
                let origin = fake.origin.as_str().trim_end_matches('/');
                fake.set(comma, Page::ok(json!({"value": [{"id": SAM}]})));
                Page::ok(first_page.clone()).header(
                    "link",
                    &format!(
                        "<{origin}/api/v1/iam/assignees/users>; rel=\"self\", <{origin}{comma}>; rel=\"next\""
                    ),
                )
            }
        };
        fake.set("/api/v1/iam/assignees/users", first);
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        assert_eq!(collected.receipt.inputs.discovery_error, None, "{case}");
        assert!(
            administrators(&collected).contains(&SAM),
            "{case}: the second page was not read"
        );
    }
}

/// A `next` link that cannot be read is a pagination gap, never the end of the listing: the run
/// is insufficient evidence even though every account it read passes.
#[tokio::test]
async fn a_next_link_that_cannot_be_read_is_a_pagination_gap() {
    let (_dir, key, _) = private_key();
    let first_page = json!({"value": [{"id": PRIYA}]});
    for case in ["Link header", "_links.next"] {
        let fake = FakeOkta::start().await;
        let first = if case == "Link header" {
            Page::ok(first_page.clone()).header("link", "<http://[::1>; rel=\"next\"")
        } else {
            let mut body = first_page.clone();
            body["_links"] = json!({"next": {"href": "http://[::1"}});
            Page::ok(body)
        };
        fake.set("/api/v1/iam/assignees/users", first);
        let collected = observe(
            &config(&fake, key.clone()),
            &Decisions::new(&[PRIYA], vec![]),
            deadline(),
        )
        .await;
        let receipt = &collected.receipt;
        assert_eq!(
            receipt.inputs.discovery_error,
            Some(SourceError::PaginationGap),
            "{case}"
        );
        assert_eq!(
            account(receipt, PRIYA).outcome,
            Some(Outcome::Passed),
            "{case}"
        );
        assert_eq!(
            receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{case}"
        );
    }
}

/// A `next` link back to the first page is refused before that page is read a second time.
#[tokio::test]
async fn a_next_link_back_to_the_first_page_is_refused_without_reading_it_again() {
    let fake = FakeOkta::start().await;
    fake.set(
        "/api/v1/groups",
        Page::ok(json!([{"id": super::test_support::EVERYONE}])).then("/api/v1/groups"),
    );
    let (_dir, key, _) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    assert_eq!(
        collected.receipt.inputs.discovery_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(fake.hits("/api/v1/groups"), 1);
}

/// A rate limit whose reset cannot be waited for ends the read as rate limited at once: a reset
/// no clock reaches does not panic, one already past is not asked again in a loop, and one after
/// the run's end is not waited for.
#[tokio::test]
async fn a_rate_limit_whose_reset_cannot_be_waited_for_ends_the_read() {
    let (_dir, key, _) = private_key();
    let now = chrono::Utc::now().timestamp();
    let (past, after_the_run) = (now - 5, now + 3600);
    for reset in [i64::MAX, i64::MIN, 0, past, after_the_run] {
        let fake = FakeOkta::start().await;
        fake.set(
            "/api/v1/iam/assignees/users",
            Page::status(StatusCode::TOO_MANY_REQUESTS)
                .header("x-rate-limit-reset", &reset.to_string()),
        );
        let soon = tokio::time::Instant::now() + Duration::from_secs(2);
        let collected = observe(
            &config(&fake, key.clone()),
            &Decisions::new(&[PRIYA], vec![]),
            soon,
        )
        .await;
        assert_eq!(
            collected.receipt.inputs.discovery_error,
            Some(SourceError::RateLimited),
            "reset {reset}"
        );
        assert_eq!(fake.hits("/api/v1/iam/assignees/users"), 1, "reset {reset}");
    }
}

/// A token request Okta answers with a rate limit or a timeout leaves health degraded and says
/// Okta could not be reached, never that it refused the key.
#[tokio::test]
async fn a_busy_token_endpoint_is_unavailable_not_a_refused_key() {
    let (_dir, key, _) = private_key();
    for status in [StatusCode::TOO_MANY_REQUESTS, StatusCode::REQUEST_TIMEOUT] {
        let fake = FakeOkta::start().await;
        fake.answer_token_requests(status);
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        assert_eq!(collected.failure, Some(Failure::Unavailable), "{status}");
        assert_eq!(collected.health.state, HealthState::Degraded, "{status}");
    }
}

/// A factor that proves possession of a device or key counts as enrolled: Okta Verify, FastPass,
/// one-time codes, hardware tokens, security keys, Duo, and SMS or a voice call. A security
/// question, email or a factor type Okta adds later does not.
#[tokio::test]
async fn a_factor_that_proves_possession_counts_as_enrolled() {
    let (_dir, key, _) = private_key();
    let uncounted = ["question", "email", "a_factor_type_okta_adds_later"];
    let counted = [
        "push",
        "signed_nonce",
        "token:software:totp",
        "token:hotp",
        "token:hardware",
        "token",
        "webauthn",
        "u2f",
        "web",
        "sms",
        "call",
    ];
    for (factor, expected) in uncounted
        .iter()
        .map(|factor| (*factor, Enrollment::NotEnrolled))
        .chain(counted.iter().map(|factor| (*factor, Enrollment::Enrolled)))
    {
        let fake = FakeOkta::start().await;
        fake.set(
            &format!("/api/v1/users/{AIKO}/factors"),
            Page::ok(json!([{"factorType": factor, "status": "ACTIVE"}])),
        );
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        assert_eq!(
            account(&collected.receipt, AIKO).enrollment,
            Some(expected),
            "{factor}"
        );
    }
}

/// An account whose only factor is SMS or a voice call is enrolled, and with the Admin Console
/// requiring two factors it passes; a factor that is not active does not count.
#[tokio::test]
async fn an_account_with_only_sms_or_voice_passes() {
    let (_dir, key, _) = private_key();
    for factor in ["sms", "call"] {
        let fake = FakeOkta::start().await;
        fake.set(
            &format!("/api/v1/users/{AIKO}/factors"),
            Page::ok(json!([{"factorType": factor, "status": "ACTIVE"}])),
        );
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        let aiko = account(&collected.receipt, AIKO);
        assert_eq!(aiko.enrollment, Some(Enrollment::Enrolled), "{factor}");
        assert_eq!(aiko.enforcement, Some(Enforcement::Enforced), "{factor}");
        assert_eq!(aiko.outcome, Some(Outcome::Passed), "{factor}");
        assert!(aiko.sms_or_voice_only, "{factor}");
        let receipt = &collected.receipt;
        let result =
            super::rules::result(&receipt.inputs, &receipt.assessment, collected.started_at);
        let detail = |id: &str| {
            result
                .observations()
                .iter()
                .find(|observation| observation.key == format!("account-{id}"))
                .map(|observation| observation.detail.clone())
                .unwrap()
        };
        assert!(detail(AIKO).contains("SMS or voice only"), "{factor}");
        // Priya's Okta Verify push is not marked.
        assert!(!account(receipt, PRIYA).sms_or_voice_only);
        assert!(!detail(PRIYA).contains("SMS or voice only"));
    }
    // A factor that proves possession beside SMS means the account is not "only" SMS or voice.
    let fake = FakeOkta::start().await;
    fake.set(
        &format!("/api/v1/users/{AIKO}/factors"),
        Page::ok(json!([
            {"factorType": "sms", "status": "ACTIVE"},
            {"factorType": "webauthn", "status": "ACTIVE"}
        ])),
    );
    let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
    let aiko = account(&collected.receipt, AIKO);
    assert_eq!(aiko.enrollment, Some(Enrollment::Enrolled));
    assert!(!aiko.sms_or_voice_only);
    let fake = FakeOkta::start().await;
    fake.set(
        &format!("/api/v1/users/{AIKO}/factors"),
        Page::ok(json!([{"factorType": "sms", "status": "PENDING_ACTIVATION"}])),
    );
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    assert_eq!(
        account(&collected.receipt, AIKO).enrollment,
        Some(Enrollment::NotEnrolled)
    );
}

/// On Identity Engine a phone authenticator is SMS or a voice call, so an active phone enrollment
/// decides "enrolled" when the factor list shows nothing; email, a password and a security
/// question never do, and neither does a phone that is not active.
#[tokio::test]
async fn a_phone_enrollment_counts_and_the_other_weak_ones_do_not() {
    let (_dir, key, _) = private_key();
    let enrollments = format!("/api/v1/users/{AIKO}/authenticator-enrollments");
    for (kind, key_name, status, expected) in [
        ("phone", "phone_number", "ACTIVE", Enrollment::Enrolled),
        ("phone", "phone_number", "INACTIVE", Enrollment::NotEnrolled),
        ("email", "okta_email", "ACTIVE", Enrollment::NotEnrolled),
        (
            "password",
            "okta_password",
            "ACTIVE",
            Enrollment::NotEnrolled,
        ),
        (
            "security_question",
            "security_question",
            "ACTIVE",
            Enrollment::NotEnrolled,
        ),
    ] {
        let fake = FakeOkta::start().await;
        fake.set(
            &enrollments,
            Page::ok(json!([{"id": "lae1", "type": kind, "key": key_name, "status": status}])),
        );
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        let aiko = account(&collected.receipt, AIKO);
        assert_eq!(aiko.enrollment, Some(expected), "{kind} {status}");
        assert_eq!(
            aiko.sms_or_voice_only,
            expected == Enrollment::Enrolled,
            "{kind} {status}"
        );
    }
}

/// A phone enrollment beside another enrollment that may prove possession, such as a security
/// key or Okta Verify, is not "SMS or voice only"; beside email it still is. An account enrolled
/// through its phone enrollment names that enrollment in its observation, never "no active factor".
#[tokio::test]
async fn a_phone_enrollment_is_sms_or_voice_only_alone_and_its_observation_names_it() {
    let (_dir, key, _) = private_key();
    let enrollments = format!("/api/v1/users/{AIKO}/authenticator-enrollments");
    let phone = json!({"id": "lae1", "type": "phone", "key": "phone_number", "status": "ACTIVE"});
    for (beside, key_name, only) in [
        ("security_key", "webauthn", false),
        ("app", "okta_verify", false),
        ("email", "okta_email", true),
    ] {
        let fake = FakeOkta::start().await;
        fake.set(
            &enrollments,
            Page::ok(json!([
                phone,
                {"id": "lae2", "type": beside, "key": key_name, "status": "ACTIVE"}
            ])),
        );
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        let aiko = account(&collected.receipt, AIKO);
        assert_eq!(aiko.enrollment, Some(Enrollment::Enrolled), "{beside}");
        assert_eq!(aiko.sms_or_voice_only, only, "{beside}");
    }

    let fake = FakeOkta::start().await;
    fake.set(&enrollments, Page::ok(json!([phone])));
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let receipt = &collected.receipt;
    let result = super::rules::result(&receipt.inputs, &receipt.assessment, collected.started_at);
    let aiko = result
        .observations()
        .iter()
        .find(|observation| observation.key == format!("account-{AIKO}"))
        .map(|observation| observation.detail.clone())
        .unwrap();
    assert!(!aiko.contains("no active factor"), "{aiko}");
    assert!(
        aiko.contains("an active phone authenticator enrollment"),
        "{aiko}"
    );
    assert!(aiko.contains("enrolled (SMS or voice only)"), "{aiko}");
}

/// A Classic Engine org has no authenticator enrollments API: the factor list is its whole
/// record. The org's engine is read once, and no account asks for enrollments, so an account
/// with no factor is not enrolled and the accounts after it are still read.
#[tokio::test]
async fn a_classic_engine_org_is_decided_from_the_factor_list_alone() {
    let fake = FakeOkta::start().await;
    fake.classic();
    let (_dir, key, _) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let receipt = &collected.receipt;
    assert_eq!(receipt.inputs.accounts_error, None);
    assert_eq!(receipt.inputs.engine, Some(Engine::Classic));
    assert_eq!(fake.hits(ENGINE_PATH), 1);
    assert_eq!(
        fake.hits(&format!("/api/v1/users/{AIKO}/authenticator-enrollments")),
        0
    );
    let aiko = account(receipt, AIKO);
    assert_eq!(aiko.enrollment, Some(Enrollment::NotEnrolled));
    assert_eq!(aiko.outcome, Some(Outcome::Failed));
    let priya = account(receipt, PRIYA);
    assert_eq!(priya.enrollment, Some(Enrollment::Enrolled));
    assert_eq!(priya.outcome, Some(Outcome::Passed));
}

/// A 404 from authenticator enrollments is never read as "no enrollments" without knowing the
/// engine: on Identity Engine, or when the engine could not be read, it stops the account reads
/// and the run is insufficient evidence, not a failed account.
#[tokio::test]
async fn a_404_from_enrollments_is_never_no_enrollments_without_knowing_the_engine() {
    let (_dir, key, _) = private_key();
    let enrollments = format!("/api/v1/users/{AIKO}/authenticator-enrollments");
    for (label, published, known) in [
        (
            "identity engine",
            Some(json!({"pipeline": "idx"})),
            Some(Engine::IdentityEngine),
        ),
        ("engine not published", None, None),
        (
            "a pipeline this release does not know",
            Some(json!({"pipeline": "v2"})),
            None,
        ),
        ("an answer that is not an org", Some(json!("idx")), None),
    ] {
        let fake = FakeOkta::start().await;
        fake.remove(&enrollments);
        match published {
            Some(body) => fake.set(ENGINE_PATH, Page::ok(body)),
            None => fake.remove(ENGINE_PATH),
        }
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        let receipt = &collected.receipt;
        assert_eq!(receipt.inputs.engine, known, "{label}");
        assert_eq!(
            receipt.inputs.accounts_error,
            Some(SourceError::Unavailable),
            "{label}"
        );
        assert_eq!(
            receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_ne!(
            account(receipt, AIKO).enrollment,
            Some(Enrollment::NotEnrolled),
            "{label}"
        );
        assert_eq!(fake.hits(&enrollments), 1, "{label}");
        assert_eq!(fake.hits(ENGINE_PATH), 1, "{label}");
    }
}

/// Okta Identity Engine's authenticator enrollments decide only what the factor list cannot: a
/// password alone is not enrolled, and an active authenticator beside a factor that is still
/// pending keeps enrollment undecided instead of failed.
#[tokio::test]
async fn authenticator_enrollments_decide_only_what_the_factor_list_cannot() {
    let (_dir, key, _) = private_key();
    let enrollments = format!("/api/v1/users/{AIKO}/authenticator-enrollments");

    let fake = FakeOkta::start().await;
    fake.set(
        &enrollments,
        Page::ok(json!([{"id": "lae1", "type": "password", "key": "okta_password", "status": "ACTIVE", "name": "Password"}])),
    );
    let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
    let aiko = account(&collected.receipt, AIKO);
    assert_eq!(aiko.enrollment, Some(Enrollment::NotEnrolled));
    assert_eq!(aiko.outcome, Some(Outcome::Failed));

    let fake = FakeOkta::start().await;
    fake.set(
        &format!("/api/v1/users/{AIKO}/factors"),
        Page::ok(json!([{"factorType": "push", "status": "PENDING_ACTIVATION"}])),
    );
    fake.set(
        &enrollments,
        Page::ok(json!([{"id": "lae2", "type": "app", "key": "okta_verify", "status": "ACTIVE", "name": "Okta Verify"}])),
    );
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let aiko = account(&collected.receipt, AIKO);
    assert_eq!(aiko.enrollment, Some(Enrollment::Undetermined));
    assert_eq!(aiko.outcome, Some(Outcome::InsufficientEvidence));
    assert_eq!(fake.hits(&enrollments), 1);
}

/// The rule recorded for an account is the one that decided its enforcement: a lower rule that
/// allows one factor, or one whose verification cannot be decided, is named, not the first rule
/// that admits the account.
#[tokio::test]
async fn the_rule_recorded_is_the_one_that_decided_enforcement() {
    let (_dir, key, _) = private_key();
    let rule = |id: &str, priority: i64, method: Value| {
        json!({
            "id": id, "name": id, "status": "ACTIVE", "priority": priority,
            "actions": {"appSignOn": {"access": "ALLOW", "verificationMethod": method}}
        })
    };
    let two = json!({"type": "ASSURANCE", "factorMode": "2FA"});
    for (rules, enforcement, decided) in [
        (
            json!([
                rule("ruladmins", 0, two.clone()),
                rule(
                    "rulfallback",
                    1,
                    json!({"type": "ASSURANCE", "factorMode": "1FA"})
                )
            ]),
            Enforcement::NotEnforced,
            "rulfallback",
        ),
        (
            json!([
                rule("ruladmins", 0, two.clone()),
                rule("rulchain", 1, json!({"type": "AUTH_METHOD_CHAIN"}))
            ]),
            Enforcement::Undetermined,
            "rulchain",
        ),
    ] {
        let fake = FakeOkta::start().await;
        fake.set("/api/v1/policies/rstconsole1/rules", Page::ok(rules));
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        let priya = account(&collected.receipt, PRIYA);
        assert_eq!(priya.enforcement, Some(enforcement), "{decided}");
        assert_eq!(priya.applied_rule_id.as_deref(), Some(decided));
        assert_eq!(priya.applied_rule_name.as_deref(), Some(decided));
    }
}

/// An exclusion that expired no longer covers the account: it is outside the roster again, a
/// difference, and the run cannot pass.
#[tokio::test]
async fn an_expired_exclusion_reopens_the_difference() {
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let expired = Exclusion {
        expires_on: chrono::NaiveDate::from_ymd_opt(2001, 1, 31).unwrap(),
        ..lena_excluded()
    };
    let collected = observe(
        &config(&fake, key),
        &Decisions::new(&ROSTER, vec![expired]),
        deadline(),
    )
    .await;
    let receipt = &collected.receipt;
    let lena = account(receipt, LENA);
    assert_eq!(lena.standing, Standing::OutsideRoster);
    assert_eq!(lena.exclusion, None);
    assert!(
        receipt
            .assessment
            .differences
            .iter()
            .any(|difference| difference.user_id == LENA
                && difference.kind == DifferenceKind::Unexpected)
    );
    assert!(
        receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
}

/// An excluded account is listed with its reason and expiry even when the role listing did not
/// finish.
#[tokio::test]
async fn an_excluded_account_is_listed_when_discovery_does_not_finish() {
    let fake = FakeOkta::start().await;
    fake.set(
        "/api/v1/iam/assignees/users",
        Page::status(StatusCode::FORBIDDEN),
    );
    let (_dir, key, _) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let receipt = &collected.receipt;
    assert_eq!(receipt.inputs.administrators, None);
    let lena = account(receipt, LENA);
    assert_eq!(lena.standing, Standing::Excluded);
    assert_eq!(lena.exclusion, Some(lena_excluded()));
}

/// Each account's observation in the recorded check carries the facts the issue names: its
/// active factor types, the Admin Console rule that decided enforcement, and an exclusion's
/// reason and expiry.
#[tokio::test]
async fn each_account_observation_names_its_factors_rule_and_exclusion() {
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let receipt = &collected.receipt;
    let result = super::rules::result(&receipt.inputs, &receipt.assessment, collected.started_at);
    let detail = |id: &str| {
        result
            .observations()
            .iter()
            .find(|observation| observation.key == format!("account-{id}"))
            .map(|observation| observation.detail.clone())
            .unwrap()
    };
    let marcus = detail(MARCUS);
    assert!(marcus.contains("token:software:totp"), "{marcus}");
    assert!(marcus.contains("Contractors"), "{marcus}");
    let lena = detail(LENA);
    assert!(lena.contains(&lena_excluded().reason), "{lena}");
    assert!(lena.contains("2999"), "{lena}");
}
