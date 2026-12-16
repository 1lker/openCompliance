use open_compliance_connectors::{connector_contract::Provider, device_roster::Platform};

use super::*;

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
        standing: DeviceStanding::NotReported,
        source_complete: complete,
    }
}

#[test]
fn a_device_meets_its_checks_only_when_a_full_read_decides_its_disk_is_encrypted() {
    assert_eq!(standing(&device(Some(true), true)), DeviceStanding::Meets);
    assert_eq!(
        standing(&device(Some(false), true)),
        DeviceStanding::Attention
    );
    assert_eq!(standing(&device(None, true)), DeviceStanding::NotReported);
    assert_eq!(
        standing(&device(Some(true), false)),
        DeviceStanding::NotReported
    );
    assert_eq!(
        standing(&device(Some(false), false)),
        DeviceStanding::Attention
    );
}
