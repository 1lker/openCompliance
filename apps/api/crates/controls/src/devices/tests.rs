use open_compliance_connectors::{connector_contract::Provider, device_roster::Platform};

use super::*;

fn device(encrypted: Option<bool>, firewall: Option<bool>, complete: bool) -> PostureDevice {
    PostureDevice {
        provider: Provider::Fleet,
        source: "Fleet".to_owned(),
        device_id: "1".to_owned(),
        name: None,
        serial_number: None,
        platform: Platform::Macos,
        os_version: None,
        last_seen_at: None,
        owner: None,
        disk_encrypted: encrypted,
        firewall_enabled: firewall,
        screen_lock_enabled: None,
        antivirus_active: None,
        standing: DeviceStanding::NotReported,
        source_complete: complete,
    }
}

#[test]
fn a_device_meets_its_checks_only_when_a_full_read_reports_every_setting_it_states_as_met() {
    assert_eq!(
        standing(&device(Some(true), None, true)),
        DeviceStanding::Meets
    );
    assert_eq!(
        standing(&device(Some(true), Some(true), true)),
        DeviceStanding::Meets
    );
    assert_eq!(
        standing(&device(Some(true), Some(false), true)),
        DeviceStanding::Attention
    );
    assert_eq!(
        standing(&device(None, None, true)),
        DeviceStanding::NotReported
    );
    assert_eq!(
        standing(&device(Some(true), None, false)),
        DeviceStanding::NotReported
    );
    assert_eq!(
        standing(&device(Some(false), None, false)),
        DeviceStanding::Attention
    );
}
