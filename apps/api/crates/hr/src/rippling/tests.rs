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
use crate::connector_contract::CoverageState;

const WORKSPACE: &str = "northwind";

async fn collect(fake: &FakeRippling, parameters: Parameters) -> super::Collected {
    let (_directory, file) = token_file();
    let config = Config {
        workspace: WORKSPACE.to_owned(),
        token_file: file,
        rippling: client(fake, std::time::Duration::from_millis(1)),
    };
    observe(&config, &settings_from(&parameters), super::deadline()).await
}

#[tokio::test]
async fn every_computer_in_scope_encrypted_and_recently_synced_passes() {
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);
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
