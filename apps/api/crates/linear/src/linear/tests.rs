use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_google_workspace::portable::digest as sha256_hex;
use serde_json::json;

use super::{
    AuthMode, Config, Failure,
    auth::ClientSecret,
    client::{
        ApiToken, PAGE_SIZE, TokenParseError, parse_linear_timestamp, parse_organization,
        parse_reset_header, sanitize_attachment_pr_url,
    },
    observe,
    rules::{
        self, ACCESS_JUDGE, ACCESS_RULE, JUDGE, Outcome, RULE, TicketStanding, valid_team_key,
    },
    test_support::{
        CLIENT_ID, CLIENT_SECRET, FakeLinear, MISSING_NAME, OAUTH_TOKEN, ORGANIZATION, Page,
        PageBody, client_secret_file, default_settings, settings_with, token_file, token_file_with,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        health::HealthState,
        portable::{self},
    },
};

fn private_policy() -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap()
}

fn config_from(
    policy: &AccessPolicy,
    shared_oidc: bool,
    entries: &[(&str, &str)],
) -> std::io::Result<Option<Arc<Config>>> {
    Config::from_settings(policy, shared_oidc, |key| {
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, value)| (*value).to_owned())
    })
}

fn verify_portable(workspace: &str, result: &crate::connector_contract::CheckResult) -> Outcome {
    assert!(
        portable::fits(workspace, result),
        "portable check export exceeded 64 KiB"
    );
    let record = portable::export(workspace, result).unwrap();
    let bytes = serde_json::to_vec(&record).unwrap();
    let digest = sha256_hex(&bytes);
    let verified = portable::verify_judged(
        &bytes[..],
        &digest,
        [RULE, ACCESS_RULE],
        &[JUDGE, ACCESS_JUDGE],
    )
    .unwrap();
    Outcome::from_contract(verified.outcome)
}

#[test]
fn parsers_accept_personal_api_keys_sanitize_pr_urls_and_validate_inputs() {
    // A lin_api_ personal API key goes in the Authorization header by itself; an OAuth access
    // token goes behind Bearer. Blank, control chars, and > 8192 bytes are refused.
    let key = ApiToken::parse_checked("  lin_api_secretpersonalkey123  ").expect("an API key");
    assert_eq!(
        key.authorization_header().unwrap().as_bytes(),
        b"lin_api_secretpersonalkey123"
    );
    assert_eq!(
        ApiToken::parse(OAUTH_TOKEN)
            .unwrap()
            .authorization_header()
            .unwrap()
            .as_bytes(),
        format!("Bearer {OAUTH_TOKEN}").as_bytes()
    );
    assert_eq!(
        ApiToken::parse_checked("   "),
        Err(TokenParseError::Invalid)
    );
    assert_eq!(
        ApiToken::parse_checked("bad\ntoken"),
        Err(TokenParseError::Invalid)
    );
    assert_eq!(
        ApiToken::parse_checked(&"x".repeat(8193)),
        Err(TokenParseError::Invalid)
    );
    let ok = ApiToken::parse(OAUTH_TOKEN).expect("valid OAuth bearer token");
    assert_eq!(format!("{ok:?}"), "ApiToken(..)");

    // Organization slug validation.
    assert_eq!(
        parse_organization("  Northwind-1  ").as_deref(),
        Some("northwind-1")
    );
    assert!(parse_organization("-northwind").is_none());
    assert!(parse_organization("northwind-").is_none());
    assert!(parse_organization("northwind_ops").is_none());
    assert!(parse_organization(&"a".repeat(64)).is_some());
    assert!(parse_organization(&"a".repeat(65)).is_none());

    // Team key validation.
    assert!(valid_team_key("ENG"));
    assert!(valid_team_key("SEC_OPS-2"));
    assert!(!valid_team_key(""));
    assert!(!valid_team_key("ENG/OPS"));
    assert!(!valid_team_key(&"A".repeat(65)));

    // PR attachment URL sanitization.
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://github.com/northwind/app/pull/42?token=leak#diff",
            Some("github")
        )
        .as_deref(),
        Some("https://github.com/northwind/app/pull/42")
    );
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://gitlab.example.com/team/repo/-/merge_requests/9?private_token=abc",
            None
        )
        .as_deref(),
        Some("https://gitlab.example.com/team/repo/-/merge_requests/9")
    );
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://bitbucket.org/org/repo/pull-requests/15",
            Some("Bitbucket")
        )
        .as_deref(),
        Some("https://bitbucket.org/org/repo/pull-requests/15")
    );
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://dev.azure.com/org/proj/_git/repo/pullrequest/7",
            Some("azure_devops")
        )
        .as_deref(),
        Some("https://dev.azure.com/org/proj/_git/repo/pullrequest/7")
    );
    // Reject HTTP, userinfo, and unrelated non-PR URLs.
    assert!(
        sanitize_attachment_pr_url("http://github.com/northwind/app/pull/42", Some("github"))
            .is_none()
    );
    assert!(
        sanitize_attachment_pr_url(
            "https://user:pass@github.com/northwind/app/pull/42",
            Some("github")
        )
        .is_none()
    );
    assert!(
        sanitize_attachment_pr_url("https://docs.northwind.example/runbook", Some("zendesk"))
            .is_none()
    );

    // Timestamps & rate-limit reset headers.
    let now = parse_linear_timestamp("2026-12-09T01:00:00.000Z").unwrap();
    let future_ms = (now + ChronoDuration::seconds(5))
        .timestamp_millis()
        .to_string();
    assert_eq!(
        parse_reset_header(&future_ms, now),
        Some(Duration::from_secs(5))
    );
    let future_sec = (now + ChronoDuration::seconds(3)).timestamp().to_string();
    assert_eq!(
        parse_reset_header(&future_sec, now),
        Some(Duration::from_secs(3))
    );
    let past_ms = (now - ChronoDuration::seconds(2))
        .timestamp_millis()
        .to_string();
    assert!(parse_reset_header(&past_ms, now).is_none());
    assert_eq!(PAGE_SIZE, 50);
}

#[tokio::test]
async fn approved_fixture_passes_replays_offline_and_uses_read_only_metadata_queries() {
    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, token_path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, token_path);
    let settings = default_settings();

    let collected = observe(&config, &settings, super::deadline()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 1);
    assert_eq!(collected.receipt.assessment.approved, 1);
    assert_eq!(
        collected.receipt.assessment.tickets[0].standing,
        TicketStanding::Approved
    );
    assert_eq!(
        collected.receipt.assessment.tickets[0].linked_pull_requests[0].url,
        "https://github.com/northwind/platform/pull/88"
    );

    assert!(fake.only_read_only_metadata_queries());
    assert!(
        fake.queries()
            .iter()
            .all(|query| query.contains(&format!("first: {PAGE_SIZE}")))
    );
    assert_eq!(collected.receipt.replay().unwrap().outcome, Outcome::Passed);

    let result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Passed);
    assert!(result.failing_resources().is_empty());

    fake.serve_self_approved(Utc::now());
    let collected = observe(&config, &settings, super::deadline()).await;
    let result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Failed);
    assert_eq!(
        result.failing_resources(),
        &[crate::connector_contract::FailingResource::new(
            "issue/iss-102",
            "ENG-102"
        )]
    );

    // A label or state Linear does not have leaves issues out without an error. The failure stays,
    // without a complete list; nothing passes.
    for (labels, approved, states) in [
        (
            vec!["change", MISSING_NAME],
            vec!["Approved"],
            vec!["Deployed"],
        ),
        (
            vec!["change"],
            vec!["Approved"],
            vec!["Deployed", MISSING_NAME],
        ),
        (
            vec!["change"],
            vec!["Approved", MISSING_NAME],
            vec!["Deployed"],
        ),
    ] {
        let misspelled = settings_with(
            Some(vec!["ENG"]),
            Some(labels),
            Some(approved),
            Some(states),
            Some(30),
        );
        for expected in [Outcome::Failed, Outcome::InsufficientEvidence] {
            if expected == Outcome::Failed {
                fake.serve_self_approved(Utc::now());
            } else {
                fake.serve_approved(Utc::now());
            }
            let collected = observe(&config, &misspelled, super::deadline()).await;
            assert_eq!(collected.receipt.inputs.unknown_names, [MISSING_NAME]);
            assert_eq!(collected.health.state, HealthState::Verified);
            let result = rules::result(
                "northwind",
                config.organization(),
                &config.target_name(),
                &collected.receipt.inputs,
                &collected.receipt.assessment,
                &collected.settings,
                collected.started_at,
            );
            assert_eq!(verify_portable("northwind", &result), expected);
            assert!(result.failing_resources().is_empty());
            assert!(result.observations().iter().any(|fact| {
                fact.key == "names-not-found" && fact.detail.contains(MISSING_NAME)
            }));
        }
    }

    use super::test_support::{APPROVER_ID, CREATOR_ID, state_transition_json, user_json};
    let now = Utc::now();
    let alice = user_json(CREATOR_ID, "Alice Chen");
    let priya = user_json(APPROVER_ID, "Priya Shah");
    let mut moved = state_transition_json("move", now - ChronoDuration::hours(1), None, None, None);
    moved["fromAssignee"] = alice.clone();
    moved["toAssignee"] = priya.clone();
    // Alice approves Priya's change, then takes ownership before deploying it.
    let mut takeover =
        state_transition_json("takeover", now - ChronoDuration::hours(3), None, None, None);
    takeover["fromAssignee"] = priya.clone();
    takeover["toAssignee"] = alice.clone();
    fake.serve_assignment(now, Some(alice.clone()), Some(takeover.clone()));
    let mut inverse = observe(&config, &settings, super::deadline()).await.receipt;
    assert_eq!(inverse.replay().unwrap().self_approved, 1);
    let issue = &inverse.assessment.tickets[0];
    assert_eq!(issue.assignee.as_ref().unwrap().id, CREATOR_ID);
    assert_eq!(
        issue
            .approval_assignment
            .as_ref()
            .unwrap()
            .assignee
            .as_ref()
            .unwrap()
            .id,
        APPROVER_ID
    );
    assert_eq!(
        issue
            .implementation_assignment
            .as_ref()
            .unwrap()
            .assignee
            .as_ref()
            .unwrap()
            .id,
        CREATOR_ID
    );
    // Taking ownership only after implementation must not invalidate independent approval.
    takeover["createdAt"] = json!(super::test_support::linear_ts(
        now - ChronoDuration::hours(1)
    ));
    fake.serve_assignment(now, Some(alice.clone()), Some(takeover));
    let after = observe(&config, &settings, super::deadline()).await.receipt;
    assert_eq!(after.replay().unwrap().outcome, Outcome::Passed);
    inverse.collector_version = "linear-collector@1".to_owned();
    assert_eq!(
        inverse.replay().unwrap_err(),
        rules::ReplayError::UnsupportedVersion
    );
    assert!(inverse.replay_with_settings(&settings).is_err());

    let mut incomplete = moved.clone();
    incomplete["fromAssignee"] = json!({});
    // A malformed reassignment on the second page cannot invalidate creator-based access evidence.
    fake.serve_assignment(now, Some(json!({})), Some(incomplete.clone()));
    let access_only = super::RuleSettings {
        change: super::test_support::unset_settings(),
        access: super::test_support::access_settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change"]),
            Some(vec!["Approved"]),
            Some(vec!["Deployed"]),
            Some(30),
        ),
    };
    let access = super::observe_all(&config, &access_only, super::deadline())
        .await
        .receipt
        .access_requests
        .unwrap();
    assert_eq!(access.replay().unwrap().outcome, Outcome::Passed);
    assert!(
        access.assessment.tickets[0]
            .implementation_assignment
            .is_none()
    );
    let mut tied = moved.clone();
    tied["createdAt"] = json!(super::test_support::linear_ts(
        now - ChronoDuration::hours(4)
    ));
    for (current, change, outcome) in [
        (alice.clone(), None, Outcome::Failed),
        (priya.clone(), None, Outcome::Passed),
        (priya.clone(), Some(moved.clone()), Outcome::Failed),
        (alice, Some(moved), Outcome::InsufficientEvidence),
        (
            priya.clone(),
            Some(incomplete),
            Outcome::InsufficientEvidence,
        ),
        (priya, Some(tied), Outcome::InsufficientEvidence),
    ] {
        let reassigned = change.is_some();
        fake.serve_assignment(now, Some(current), change);
        let receipt = observe(&config, &settings, super::deadline()).await.receipt;
        assert_eq!(receipt.assessment.outcome, outcome);
        assert_eq!(receipt.replay().unwrap().outcome, outcome);
        if outcome == Outcome::Passed {
            // An approval and a reassignment in one history entry leave an issue undecided only
            // once it is judged: not before it is deployed, nor after its deployment leaves the
            // audit period. Assignments that do not lead to the current assignee mean that an entry
            // is missing, perhaps the deployment, so that issue is always undecided.
            for (state, moved_back, is_broken, sampled) in [
                ("Approved", ChronoDuration::zero(), false, 1),
                ("Deployed", ChronoDuration::days(60), false, 1),
                ("Deployed", ChronoDuration::zero(), false, 2),
                ("Approved", ChronoDuration::zero(), true, 2),
                ("Deployed", ChronoDuration::days(60), true, 2),
            ] {
                let mut inputs = receipt.inputs.clone();
                let mut tied = inputs.tickets[0].clone();
                tied.issue_id = "iss-103".to_owned();
                tied.identifier = "ENG-103".to_owned();
                tied.current_state = state.to_owned();
                tied.created_at = tied.created_at.map(|at| at - moved_back);
                tied.completed_at = None;
                let rules::HistoryFetch::Ok {
                    transitions,
                    assignments,
                } = &mut tied.history
                else {
                    panic!("the fixture's history is readable");
                };
                transitions.retain(|change| {
                    state == "Deployed" || change.to_state.as_deref() == Some("Approved")
                });
                for change in transitions.iter_mut() {
                    change.created_at -= moved_back;
                }
                *assignments = Some(vec![if is_broken {
                    rules::AssignmentChange {
                        created_at: transitions[0].created_at - ChronoDuration::minutes(1),
                        from: tied.assignee.clone(),
                        to: None,
                    }
                } else {
                    rules::AssignmentChange {
                        created_at: transitions[0].created_at,
                        from: None,
                        to: tied.assignee.clone(),
                    }
                }]);
                inputs.tickets.push(tied);
                let assessment = rules::assess(&inputs, &settings);
                assert_eq!(
                    assessment.sampled_tickets, sampled,
                    "{state} {moved_back} {is_broken}"
                );
                assert_eq!(assessment.undecided, sampled - 1);
                assert_eq!(
                    assessment.outcome,
                    if sampled == 1 {
                        Outcome::Passed
                    } else {
                        Outcome::InsufficientEvidence
                    }
                );
            }
        }
        if !reassigned {
            let mut creatorless = receipt.inputs.clone();
            creatorless.tickets[0].requester = None;
            assert_eq!(rules::assess(&creatorless, &settings).outcome, outcome);
            creatorless.tickets[0].assignee = None;
            assert_eq!(
                rules::assess(&creatorless, &settings).outcome,
                Outcome::InsufficientEvidence
            );
        }
        if outcome == Outcome::Failed {
            assert_eq!(receipt.assessment.self_approved, 1);
            if reassigned {
                let mut previous = receipt;
                previous.rule_version = rules::RULE_V2.version.to_owned();
                previous.collector_version = "linear-collector@1".to_owned();
                if let rules::HistoryFetch::Ok { assignments, .. } =
                    &mut previous.inputs.tickets[0].history
                {
                    *assignments = None;
                }
                previous.assessment = previous.replay_with_settings(&settings).unwrap();
                assert_eq!(previous.replay().unwrap().outcome, Outcome::Passed);
                assert!(!super::receipt_decides_under(&previous, &settings));
            }
        }
    }
}

#[tokio::test]
async fn secrets_never_appear_in_debug_receipts_check_records_or_logs() {
    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, token_path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, token_path);
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    let result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );

    let bundle = portable::export("northwind", &result).unwrap();
    let record_json = serde_json::to_string(&bundle).unwrap();
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let config_debug = format!("{config:?}");

    // Also exercise passing AND failing OAuth client_credentials runs under the same tracing
    // subscriber so neither the client secret nor any minted bearer token leaks into logs, Debug,
    // receipts, or portable check records.
    let minted_sentinel = "lin-oauth-minted-log-sentinel";
    let fake_oauth_ok = FakeLinear::start().await;
    fake_oauth_ok.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_oauth_ok.set_oauth_issued_tokens(vec![minted_sentinel]);
    fake_oauth_ok.serve_approved(Utc::now());
    let (_od1, op1) = client_secret_file();
    let oauth_config = Config::fixture_oauth(
        "northwind",
        fake_oauth_ok.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        op1,
    );
    let oauth_collected = observe(&oauth_config, &default_settings(), super::deadline()).await;
    assert_eq!(oauth_collected.receipt.assessment.outcome, Outcome::Passed);
    let oauth_result = rules::result(
        "northwind",
        oauth_config.organization(),
        &oauth_config.target_name(),
        &oauth_collected.receipt.inputs,
        &oauth_collected.receipt.assessment,
        &oauth_collected.settings,
        oauth_collected.started_at,
    );
    let oauth_bundle = portable::export("northwind", &oauth_result).unwrap();
    let oauth_record_json = serde_json::to_string(&oauth_bundle).unwrap();
    let oauth_receipt_json = serde_json::to_string(&oauth_collected.receipt).unwrap();
    let oauth_config_debug = format!("{oauth_config:?}");

    let fake_oauth_refused = FakeLinear::start().await;
    fake_oauth_refused.set_oauth_token_pages(vec![Page {
        status: StatusCode::BAD_REQUEST,
        body: PageBody::Json(json!({
            "error": "invalid_client",
            "error_description": "Invalid client credentials"
        })),
        headers: Vec::new(),
    }]);
    let (_od2, op2) = client_secret_file();
    let oauth_refused_cfg = Config::fixture_oauth(
        "northwind",
        fake_oauth_refused.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        op2,
    );
    let oauth_refused_col =
        observe(&oauth_refused_cfg, &default_settings(), super::deadline()).await;
    assert_eq!(oauth_refused_col.failure, Some(Failure::TokenRefused));
    let oauth_refused_receipt_json = serde_json::to_string(&oauth_refused_col.receipt).unwrap();

    let fake_oauth_401 = FakeLinear::start().await;
    fake_oauth_401.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_oauth_401.set_oauth_issued_tokens(vec![
        "lin-oauth-minted-log-sentinel-1",
        "lin-oauth-minted-log-sentinel-2",
    ]);
    fake_oauth_401.serve_approved(Utc::now());
    fake_oauth_401.refuse_auth();
    let (_od3, op3) = client_secret_file();
    let oauth_401_cfg = Config::fixture_oauth(
        "northwind",
        fake_oauth_401.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        op3,
    );
    let oauth_401_col = observe(&oauth_401_cfg, &default_settings(), super::deadline()).await;
    assert_eq!(oauth_401_col.failure, Some(Failure::TokenRefused));
    let oauth_401_receipt_json = serde_json::to_string(&oauth_401_col.receipt).unwrap();

    let log_output = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();

    for haystack in [
        &record_json,
        &receipt_json,
        &config_debug,
        &oauth_record_json,
        &oauth_receipt_json,
        &oauth_config_debug,
        &oauth_refused_receipt_json,
        &oauth_401_receipt_json,
        &log_output,
    ] {
        assert!(!haystack.contains(OAUTH_TOKEN));
        assert!(!haystack.contains(CLIENT_SECRET));
        assert!(!haystack.contains(minted_sentinel));
        assert!(!haystack.contains("Bearer "));
        assert!(!haystack.contains("secret-query"));
    }
    assert_eq!(
        fake.observed_auth_headers()[0],
        format!("Bearer {OAUTH_TOKEN}")
    );
    assert_eq!(
        fake_oauth_ok.observed_auth_headers()[0],
        format!("Bearer {minted_sentinel}")
    );
}

#[tokio::test]
async fn blank_or_unreadable_token_file_marks_revoked_without_network_calls() {
    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());

    // 1. A blank token file is rejected locally before any HTTP call.
    let (_dir, blank_path) = token_file_with("  \n");
    let cfg_blank = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, blank_path);
    let col_blank = observe(&cfg_blank, &default_settings(), super::deadline()).await;
    assert_eq!(col_blank.failure, Some(Failure::TokenUnreadable));
    assert_eq!(col_blank.health.state, HealthState::Revoked);
    assert_eq!(
        col_blank.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(fake.queries().len(), 0);

    // 2. Missing file rejected locally before any HTTP call.
    let missing_path = std::env::temp_dir().join("open-compliance-nonexistent-linear-token");
    let cfg_missing = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, missing_path);
    let col_missing = observe(&cfg_missing, &default_settings(), super::deadline()).await;
    assert_eq!(col_missing.failure, Some(Failure::TokenUnreadable));
    assert_eq!(col_missing.health.state, HealthState::Revoked);
    assert_eq!(fake.queries().len(), 0);
}

#[test]
fn config_validation_supports_oauth_client_credentials_and_enforces_mutual_exclusivity() {
    let policy = private_policy();

    // Missing both credential modes is refused.
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ]
        )
        .is_err()
    );

    // Setting both TOKEN_FILE and CLIENT_ID/CLIENT_SECRET_FILE is refused.
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
                (
                    "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                    "/run/secrets/linear-token"
                ),
                ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
                (
                    "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                    "/run/secrets/linear-client-secret"
                ),
            ]
        )
        .is_err()
    );

    // Partial or whitespace OAuth client credentials are refused.
    for entries in [
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
        ],
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "/run/secrets/linear-client-secret",
            ),
        ],
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "bad client id"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "/run/secrets/linear-client-secret",
            ),
        ],
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE", "   "),
        ],
    ] {
        assert!(config_from(&policy, true, &entries).is_err());
    }

    // Valid OAuth client_credentials mode loads cleanly and redacts file paths in Debug.
    let loaded = config_from(
        &policy,
        true,
        &[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "  Northwind-Ops "),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "/run/secrets/linear-secret-path-never-logged",
            ),
        ],
    )
    .unwrap()
    .unwrap();
    assert_eq!(loaded.auth_mode(), AuthMode::OauthApp);
    assert_eq!(
        AuthMode::TokenFile.credential_source_hint(),
        "API key or OAuth 2.0 access token"
    );
    assert_eq!(
        AuthMode::OauthApp.credential_source_hint(),
        "OAuth 2.0 client credentials app"
    );
    for hint in [
        AuthMode::TokenFile.credential_source_hint(),
        AuthMode::OauthApp.credential_source_hint(),
    ] {
        assert!(!hint.to_ascii_lowercase().contains("file"));
        assert!(!hint.to_ascii_lowercase().contains("server"));
    }
    assert_eq!(loaded.credentials().client_id(), Some(CLIENT_ID));
    assert_eq!(loaded.organization(), "northwind-ops");
    let debug = format!("{loaded:?}");
    assert!(!debug.contains("linear-secret-path-never-logged"));
    let creds_debug = format!("{:?}", loaded.credentials());
    assert!(!creds_debug.contains("linear-secret-path-never-logged"));

    // ClientSecret::parse rejects blank, control chars, and > MAX_TOKEN_LENGTH, and redacts Debug.
    assert!(ClientSecret::parse("   ").is_none());
    assert!(ClientSecret::parse("bad\nsecret").is_none());
    assert!(ClientSecret::parse(&"s".repeat(8193)).is_none());
    let parsed = ClientSecret::parse(CLIENT_SECRET).expect("valid client secret");
    assert_eq!(format!("{parsed:?}"), "ClientSecret(..)");
}

#[tokio::test]
async fn oauth_app_consecutive_runs_survive_token_expiry_and_client_secret_rotation() {
    let fake = FakeLinear::start().await;
    fake.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake.set_oauth_issued_tokens(vec!["lin-app-tok-day1", "lin-app-tok-day31"]);
    fake.serve_approved(Utc::now());

    let (_dir, secret_path) = client_secret_file();
    let config = Config::fixture_oauth(
        "northwind",
        fake.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        secret_path.clone(),
    );
    let settings = default_settings();

    // Run 1 obtains a fresh app token (`lin-app-tok-day1`) and passes.
    let run1 = observe(&config, &settings, super::deadline()).await;
    assert_eq!(run1.failure, None);
    assert_eq!(run1.health.state, HealthState::Verified);
    assert_eq!(run1.receipt.assessment.outcome, Outcome::Passed);
    assert!(fake.only_read_only_metadata_queries());
    assert!(
        fake.observed_auth_headers()
            .iter()
            .all(|header| header == "Bearer lin-app-tok-day1")
    );

    // Simulate the 30-day app token expiring on Linear's side without touching any file on disk.
    fake.expire_current_token();

    // Run 2 automatically exchanges client_id + client_secret for a new token (`lin-app-tok-day31`)
    // and passes without manual rotation.
    let run2 = observe(&config, &settings, super::deadline()).await;
    assert_eq!(run2.failure, None);
    assert_eq!(run2.health.state, HealthState::Verified);
    assert_eq!(run2.receipt.assessment.outcome, Outcome::Passed);
    assert!(
        fake.observed_auth_headers()
            .iter()
            .any(|header| header == "Bearer lin-app-tok-day31")
    );

    // Every token exchange used x-www-form-urlencoded, grant_type=client_credentials, scope=read.
    let token_reqs = fake.oauth_token_requests();
    assert_eq!(token_reqs.len(), 2);
    for req in &token_reqs {
        assert_eq!(
            req.content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(req.grant_type.as_deref(), Some("client_credentials"));
        assert_eq!(req.scope.as_deref(), Some("read"));
        assert_eq!(req.client_id.as_deref(), Some(CLIENT_ID));
        assert_eq!(req.client_secret.as_deref(), Some(CLIENT_SECRET));
    }

    // Zero secret or bearer token material ever enters stored receipts or portable check records.
    let receipt_json = serde_json::to_string(&run2.receipt).unwrap();
    let check = rules::result(
        "northwind",
        ORGANIZATION,
        &config.target_name(),
        &run2.receipt.inputs,
        &run2.receipt.assessment,
        &settings,
        run2.started_at,
    );
    let check_json = serde_json::to_string(&check).unwrap();
    assert_eq!(verify_portable("northwind", &check), Outcome::Passed);
    for secret in [
        CLIENT_SECRET,
        "lin-app-tok-day1",
        "lin-app-tok-day31",
        "Bearer ",
    ] {
        assert!(!receipt_json.contains(secret));
        assert!(!check_json.contains(secret));
    }

    // Rotating the client secret file on disk is picked up on Run 3 with no restart.
    let rotated_secret = "linear-rotated-client-secret-9e8d7c6b";
    std::fs::write(&secret_path, format!("{rotated_secret}\n")).unwrap();
    fake.enable_oauth_client(CLIENT_ID, rotated_secret);
    fake.set_oauth_issued_tokens(vec!["lin-app-tok-rotated"]);
    let run3 = observe(&config, &settings, super::deadline()).await;
    assert_eq!(run3.failure, None);
    assert_eq!(run3.health.state, HealthState::Verified);
    assert_eq!(run3.receipt.assessment.outcome, Outcome::Passed);
}
