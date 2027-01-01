//! The Rippling collection and rule against a synthetic company. No test calls Rippling.

use super::{
    Config,
    client::Rippling,
    observe,
    rules::{Outcome, Parameters, SourceError},
    test_support::{
        ANA, ENCRYPTED, FakeRippling, Page, device, listing, parameters, settings_from, token_file,
    },
};
use crate::{
    connector_contract::CoverageState,
    token_account::{TokenAccount as _, TokenSource},
};

const WORKSPACE: &str = "northwind";

async fn collect(fake: &FakeRippling, parameters: Parameters) -> super::Collected {
    let (_directory, file) = token_file();
    let config = Config::new(
        WORKSPACE.to_owned(),
        String::new(),
        TokenSource::File(file),
        client(fake, std::time::Duration::from_millis(1)),
    );
    observe(&config, &settings_from(&parameters), super::deadline()).await
}

#[tokio::test]
async fn every_computer_in_scope_encrypted_and_recently_synced_passes() {
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);

    // A sync dated in the future is unknown, not recent.
    let mut ahead = receipt.inputs.clone();
    for device in &mut ahead.devices {
        device.last_mdm_sync_at = Some(ahead.observed_at + chrono::Duration::hours(1));
    }
    assert_eq!(
        super::rules::assess(&ahead).outcome,
        Outcome::InsufficientEvidence
    );

    let mut inputs = receipt.inputs;
    let check = |inputs: &super::rules::Inputs| {
        super::rules::result(
            WORKSPACE,
            inputs,
            &super::rules::assess(inputs),
            &settings_from(&inputs.parameters),
            inputs.observed_at,
        )
    };
    assert_eq!(
        check(&ahead).outcome(),
        crate::connector_contract::Outcome::InsufficientEvidence
    );
    inputs.devices[0].is_encrypted = Some(false);
    let mut second = inputs.devices[0].clone();
    second.id = "second".to_owned();
    inputs.devices.push(second);
    let failed = check(&inputs);
    assert_eq!(failed.failing_resources().len(), 2);
    assert_eq!(
        failed.failing_resources()[0].id,
        format!("device/{ENCRYPTED}")
    );
    assert_eq!(failed.failing_resources()[1].id, "device/second");
    inputs.devices[1].is_encrypted = None;
    let mixed = check(&inputs);
    assert_eq!(mixed.outcome(), crate::connector_contract::Outcome::Failed);
    assert!(mixed.failing_resources().is_empty());

    for worker in &mut inputs.workers {
        worker.end_date = None;
    }
    let leavers = super::leavers::end_date_result(WORKSPACE, &inputs, inputs.observed_at);
    assert_eq!(leavers.failing_resources().len(), 1);
    assert_eq!(leavers.failing_resources()[0].id, "worker/wkr-cleo");
}

#[tokio::test]
async fn a_device_listing_with_a_next_link_to_another_origin_is_not_followed() {
    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(listing(
            vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
            Some("https://elsewhere.example/devices/?cursor=2".to_owned()),
        ))],
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(
        receipt.inputs.devices_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
}

/// A Rippling client against `fake` whose backoff counts `unit` instead of seconds.
fn client(fake: &FakeRippling, unit: std::time::Duration) -> Rippling {
    Rippling::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(unit)
}
