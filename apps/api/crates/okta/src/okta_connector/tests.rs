//! The Okta collection and rule against a synthetic org. No test calls Okta.

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{
    Config, Failure, deadline, directory_people, log_streams, observe,
    roster::Decisions,
    rules::{self, Engine, Enrollment, Outcome, Receipt, SourceError},
    test_support::{AIKO, ENGINE_PATH, FakeOkta, MARCUS, Page, ROSTER, lena_excluded, private_key},
};
use open_compliance_connectors::people_source::{AccountState, ReadFailure};

use crate::connector_contract::{
    CoverageState, FailingResource, Outcome as ContractOutcome, health::HealthState, portable,
};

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
        assert_eq!(
            directory_people(&config(&fake, key.clone())).await,
            Err(ReadFailure::Unavailable),
            "{status}"
        );
    }

    // The people list keeps the deactivated accounts, which Okta leaves out of its plain list, and
    // a list that breaks off is no list.
    let fake = FakeOkta::start().await;
    let user = |id: &str, status: &str| {
        json!({"id": id, "status": status, "statusChanged": "2026-12-10T08:00:00.000Z",
               "profile": {"login": format!("{id}@northwind.example"), "firstName": "Ada", "lastName": id}})
    };
    fake.set(
        "/api/v1/users",
        Page::ok(json!([user("one", "ACTIVE")])).then("/api/v1/users?after=2"),
    );
    fake.set(
        "/api/v1/users?after=2",
        Page::ok(json!([user("two", "SUSPENDED")])),
    );
    fake.set(
        "/api/v1/users?filter=status+eq+%22DEPROVISIONED%22",
        Page::ok(json!([user("three", "DEPROVISIONED")])),
    );
    let people = directory_people(&config(&fake, key.clone())).await.unwrap();
    let mut states: Vec<_> = people
        .iter()
        .map(|person| (person.id.as_str(), person.state))
        .collect();
    states.sort_by_key(|(id, _)| *id);
    assert_eq!(
        states,
        [
            ("one", AccountState::Active),
            ("three", AccountState::Suspended),
            ("two", AccountState::Suspended),
        ]
    );
    for (page, failure) in [
        ("/api/v1/users?after=2", ReadFailure::Unavailable),
        ("/api/v1/users", ReadFailure::Refused),
    ] {
        fake.set(page, Page::status(StatusCode::FORBIDDEN));
        assert_eq!(
            directory_people(&config(&fake, key.clone())).await,
            Err(failure),
            "{page}"
        );
    }
}

/// A 404 from authenticator enrollments is never read as "no enrollments" without knowing the
/// engine: on Identity Engine, or when the engine could not be read, it stops the account reads
/// and the run is insufficient evidence, not a failed account.
#[tokio::test]
async fn a_404_from_enrollments_is_never_no_enrollments_without_knowing_the_engine() {
    let (_dir, key, _) = private_key();
    let fake = FakeOkta::start().await;
    let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
    let mut inputs = collected.receipt.inputs;
    let check = |inputs: &rules::Inputs| {
        rules::result(inputs, &rules::assess(inputs), collected.started_at)
    };
    assert_eq!(
        check(&inputs).failing_resources(),
        [
            FailingResource::new(format!("okta-user/{AIKO}"), AIKO),
            FailingResource::new(format!("okta-user/{MARCUS}"), MARCUS),
        ]
    );
    inputs.accounts_error = Some(SourceError::Unavailable);
    assert!(check(&inputs).failing_resources().is_empty());
    inputs.accounts_error = None;
    inputs.policy = None;
    let unknown_policy = check(&inputs);
    assert_eq!(unknown_policy.outcome(), ContractOutcome::Failed);
    assert!(unknown_policy.failing_resources().is_empty());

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

const LOG_STREAMS_PAGE_1: &str = "/api/v1/logStreams?limit=200";

fn aws_eventbridge_stream_json(id: &str, name: &str, status: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "type": log_streams::TYPE_AWS_EVENTBRIDGE,
        "status": status,
        "created": "2026-01-10T09:00:00.000Z",
        "lastUpdated": "2026-06-15T14:30:00.000Z",
        "settings": {
            "accountId": "123456789012",
            "region": "us-east-1",
            "eventSourceName": "aws.partner/okta.com/northwind"
        }
    })
}

fn splunk_stream_json(id: &str, name: &str, status: &str, hec_token: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "type": log_streams::TYPE_SPLUNK_CLOUD,
        "status": status,
        "created": "2026-02-01T11:00:00.000Z",
        "lastUpdated": "2026-07-20T08:15:00.000Z",
        "settings": {
            "host": "northwind.splunkcloud.com",
            "edition": "aws",
            "token": hec_token
        }
    })
}

/// Active AWS EventBridge and Splunk Cloud log streams pass, record non-secret destination
/// metadata, replay offline to the exact same outcome, and never leak Splunk HEC tokens or Okta
/// credentials into exports or logs.
#[tokio::test]
async fn log_streaming_passes_with_active_stream_replays_offline_and_redacts_secrets() {
    const SPLUNK_HEC_TOKEN: &str = "splunk-hec-live-secret-token-xyz987654";
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeOkta::start().await;
    fake.grant_scope(log_streams::SCOPE);
    fake.set(
        LOG_STREAMS_PAGE_1,
        Page::ok(json!([
            aws_eventbridge_stream_json("lstaws1", "AWS EventBridge SIEM", "ACTIVE"),
            splunk_stream_json(
                "lstsplunk1",
                "Splunk Cloud SIEM",
                "ACTIVE",
                SPLUNK_HEC_TOKEN
            ),
        ])),
    );
    let (_dir, key, pem) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let check = &collected.log_streams_check;
    assert_eq!(check.outcome(), ContractOutcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

    let bundle = portable::export("northwind", check).unwrap();
    let verified = bundle
        .replay_judged([log_streams::RULE], &[log_streams::JUDGE])
        .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Passed);

    let exported = serde_json::to_string(&bundle).unwrap();
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(exported.contains("accountId=123456789012"));
    assert!(exported.contains("region=us-east-1"));
    assert!(exported.contains("host=northwind.splunkcloud.com"));
    assert!(exported.contains("edition=aws"));
    assert!(!exported.contains(SPLUNK_HEC_TOKEN));
    assert!(!logs.contains(SPLUNK_HEC_TOKEN));
    let key_lines: Vec<&str> = pem
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    for secret in fake.secrets() {
        assert!(!exported.contains(&secret));
        assert!(!logs.contains(&secret));
    }
    for line in key_lines {
        assert!(!exported.contains(line));
        assert!(!logs.contains(line));
    }
}
