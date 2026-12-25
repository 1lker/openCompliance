use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::Utc;
use open_compliance_google_workspace::portable::digest as sha256_hex;

use super::{
    Config, Failure,
    client::ApiToken,
    observe,
    rules::{self, ACCESS_JUDGE, ACCESS_RULE, JUDGE, Outcome, RULE, TicketStanding},
    test_support::{
        ACCOUNT_EMAIL, API_TOKEN, APPROVER_ID, CLOUD_ID, FakeJira, REQUESTER_ID, SITE_URL,
        default_settings, settings_with, token_file, token_file_with,
    },
};
use crate::connector_contract::{health::HealthState, portable};

fn verify_portable(workspace: &str, result: &crate::connector_contract::CheckResult) -> Outcome {
    assert!(
        portable::fits(workspace, result),
        "exported bundle must fit within portable::MAX_BYTES"
    );
    let bundle = portable::export(workspace, result).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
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

#[tokio::test]
async fn approved_fixture_passes_replays_offline_and_uses_get_metadata_only() {
    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, API_TOKEN);
    let now = Utc::now();
    fake.serve_approved(now);

    let (_dir, path) = token_file();
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        path,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let settings = default_settings();
    let collected = observe(&config, &settings, super::deadline()).await;

    assert!(fake.only_get_requests());
    let queries = fake.search_queries();
    assert_eq!(queries.len(), 1);
    let fields = queries[0].get("fields").unwrap();
    assert!(!fields.contains("description"));
    assert!(!fields.contains("comment"));
    assert!(queries[0].get("jql").unwrap().contains("updated >= -31d"));

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 1);
    assert_eq!(collected.receipt.assessment.approved, 1);
    let ticket = &collected.receipt.assessment.tickets[0];
    assert_eq!(ticket.key, "CHG-101");
    assert_eq!(ticket.standing, TicketStanding::Approved);
    assert_eq!(
        ticket.approver.as_ref().map(|a| a.account_id.as_str()),
        Some(APPROVER_ID)
    );
    assert_eq!(ticket.linked_pull_requests.len(), 1);
    assert_eq!(
        ticket.linked_pull_requests[0].url,
        "https://github.com/northwind/infra/pull/412"
    );

    // Offline replay via Receipt::replay() and portable::verify_judged().
    let replayed = collected.receipt.replay().unwrap();
    assert_eq!(replayed, collected.receipt.assessment);
    let result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Passed);
    assert!(result.failing_resources().is_empty());

    // A project the account cannot browse is named, the other one is still read, and the run
    // never passes.
    fake.hide_project("OPS");
    let two_projects = settings_with(
        Some(vec!["CHG", "OPS"]),
        Some(vec!["Change", "Access Request"]),
        Some(vec!["Done", "Implemented"]),
        Some(30),
    );
    let collected = observe(&config, &two_projects, super::deadline()).await;
    assert_eq!(collected.receipt.inputs.unseen_projects, ["OPS"]);
    assert_eq!(collected.receipt.assessment.approved, 1);
    assert_eq!(collected.health.state, HealthState::Degraded);
    let result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        verify_portable("northwind", &result),
        Outcome::InsufficientEvidence
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key == "projects-not-visible" && fact.detail.contains(": OPS."))
    );

    fake.serve_self_approved(Utc::now());
    let collected = observe(&config, &settings, super::deadline()).await;
    let result = rules::result(
        "northwind",
        config.cloud_id(),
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
            "issue/10002",
            "CHG-102"
        )]
    );

    // A type or status Jira does not have leaves tickets out, or misses an approval, without an
    // error. The failure stays, without a complete list; nothing passes.
    for (types, statuses, approved, missing) in [
        (
            vec!["Change", "Chnage"],
            vec!["Implemented"],
            vec!["Approved"],
            "chnage",
        ),
        (
            vec!["Change"],
            vec!["Implemented", "Closd"],
            vec!["Approved"],
            "closd",
        ),
        (
            vec!["Change"],
            vec!["Implemented"],
            vec!["Approved", "Aproved"],
            "aproved",
        ),
    ] {
        let misspelled = settings_with(Some(vec!["CHG"]), Some(types), Some(statuses), Some(30))
            .with_for(
                rules::PARAMETERS.parameters,
                rules::APPROVED_STATUSES.key,
                crate::test_settings::Value::Names {
                    names: approved.into_iter().map(str::to_owned).collect(),
                },
            );
        for expected in [Outcome::Failed, Outcome::InsufficientEvidence] {
            // The approved statuses count for projects outside Service Management only.
            let approver = if expected == Outcome::Failed {
                REQUESTER_ID
            } else {
                APPROVER_ID
            };
            if missing == "aproved" {
                fake.serve_software_change(Utc::now(), approver);
            } else if expected == Outcome::Failed {
                fake.serve_self_approved(Utc::now());
            } else {
                fake.serve_approved(Utc::now());
            }
            let collected = observe(&config, &misspelled, super::deadline()).await;
            assert_eq!(collected.receipt.inputs.unknown_names, [missing]);
            assert_eq!(collected.health.state, HealthState::Verified);
            let result = rules::result(
                "northwind",
                config.cloud_id(),
                &config.target_name(),
                &collected.receipt.inputs,
                &collected.receipt.assessment,
                &collected.settings,
                collected.started_at,
            );
            assert_eq!(verify_portable("northwind", &result), expected);
            assert!(result.failing_resources().is_empty());
            assert!(
                result
                    .observations()
                    .iter()
                    .any(|fact| { fact.key == "names-not-found" && fact.detail.contains(missing) })
            );
        }
        if missing == "aproved" {
            fake.serve_approved(Utc::now());
            let collected = observe(&config, &misspelled, super::deadline()).await;
            assert!(collected.receipt.inputs.unknown_names.is_empty());
            assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
        }
    }

    // A name that differs only in upper and lower case is the same name, in Turkish and German too.
    for (configured, read, expected) in [
        (&["İptal"][..], "iptal", "İptal"),
        (&["iptal"], "İPTAL", "iptal"),
        (&["kapalı"], "KAPALI", "kapalı"),
        (&["änderung"], "Änderung", "änderung"),
        // Another letter is another name, and a name in the settings stays as it is.
        (&["Onaylı"], "Onayli", "Onayli"),
        (&["onayli"], "Onaylı", "Onaylı"),
        (&["kapali", "kapalı"], "Kapalı", "Kapalı"),
        (&["kapali", "kapalı"], "kapali", "kapali"),
    ] {
        let mut name = read.to_owned();
        crate::ticketing_approval::ConfiguredNames::new(configured.iter().copied())
            .adopt(&mut name);
        assert_eq!(name, expected);
    }
    let other_case = settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["ımplemented"]),
        Some(30),
    );
    fake.serve_approved(Utc::now());
    let collected = observe(&config, &other_case, super::deadline()).await;
    assert!(collected.receipt.inputs.unknown_names.is_empty());
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);

    // A refused look-up leaves the test undecided, and says nothing about the connection.
    fake.refuse_name_lists();
    let collected = observe(&config, &other_case, super::deadline()).await;
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.receipt.assessment.sampled_tickets, 1);
    assert_eq!(collected.health.state, HealthState::Verified);
}

#[tokio::test]
async fn secrets_never_appear_in_debug_receipts_check_records_or_logs() {
    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let sink = LogSink::default();
    let sink_writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink_writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let secret_token = "atlassian-ultra-secret-token-9f8e7d6c";
    let basic_encoded = STANDARD.encode(format!("{ACCOUNT_EMAIL}:{secret_token}").as_bytes());
    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, secret_token);
    fake.serve_approved(Utc::now());

    let (_dir, path) = token_file_with(&format!("{secret_token}\n"));
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        path,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    let result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let bundle = portable::export("northwind", &result).unwrap();

    let token = ApiToken::parse(secret_token).unwrap();
    let haystacks = [
        format!("{config:?}"),
        format!("{token:?}"),
        serde_json::to_string(&collected.receipt).unwrap(),
        serde_json::to_string(&bundle).unwrap(),
        String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned(),
    ];
    for forbidden in [secret_token, basic_encoded.as_str(), "Authorization"] {
        for haystack in &haystacks {
            assert!(
                !haystack.contains(forbidden),
                "secret or header leaked into output: {forbidden}"
            );
        }
    }
    assert!(
        fake.observed_auth_headers()
            .iter()
            .any(|h| h == &format!("Basic {basic_encoded}"))
    );
}

#[tokio::test]
async fn unreadable_or_non_regular_token_file_marks_revoked_without_network_calls() {
    let fake = FakeJira::start().await;
    let dir = tempfile::tempdir().unwrap();
    // Point token file to a directory (non-regular) -> secret_file rejects immediately.
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        dir.path().to_path_buf(),
        None,
        None,
    );
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenUnreadable));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(fake.search_queries().len(), 0);
}
