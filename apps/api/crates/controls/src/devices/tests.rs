use open_compliance_connectors::{connector_contract::Provider, device_roster::Platform};

use super::*;

/// A Mac whose other settings are all on.
fn device(encrypted: Option<bool>, complete: bool) -> PostureDevice {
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
        user_named: false,
        disk_encrypted: encrypted,
        screen_lock: Some(true),
        firewall: Some(true),
        antivirus: Some(true),
        standing: DeviceStanding::NotReported,
        source_complete: complete,
    }
}

#[test]
fn a_device_meets_its_checks_only_when_a_full_read_states_every_setting_as_met() {
    assert_eq!(standing(&device(Some(true), true)), DeviceStanding::Meets);
    assert_eq!(
        standing(&device(Some(false), true)),
        DeviceStanding::Attention
    );
    assert_eq!(
        standing(&device(None, true)),
        DeviceStanding::PartlyReported
    );
    let encrypted_only = PostureDevice {
        screen_lock: None,
        firewall: None,
        antivirus: None,
        ..device(Some(true), true)
    };
    assert_eq!(standing(&encrypted_only), DeviceStanding::PartlyReported);
    assert_eq!(
        standing(&PostureDevice {
            disk_encrypted: None,
            ..encrypted_only.clone()
        }),
        DeviceStanding::NotReported
    );
    assert_eq!(
        standing(&PostureDevice {
            firewall: Some(false),
            ..encrypted_only.clone()
        }),
        DeviceStanding::Attention
    );
    // A phone has no firewall or antivirus to report.
    assert_eq!(
        standing(&PostureDevice {
            platform: Platform::Ios,
            screen_lock: Some(true),
            ..encrypted_only
        }),
        DeviceStanding::Meets
    );
    assert_eq!(
        standing(&device(Some(true), false)),
        DeviceStanding::NotReported
    );
    assert_eq!(
        standing(&device(Some(false), false)),
        DeviceStanding::Attention
    );
}
