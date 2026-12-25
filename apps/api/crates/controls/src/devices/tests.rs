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
        outdated: Vec::new(),
        needs_setup: Vec::new(),
        left_out: Vec::new(),
        reportable: Vec::new(),
        standing: DeviceStanding::NotReported,
        source_complete: complete,
    }
}

#[test]
fn a_device_meets_its_checks_only_when_a_full_read_states_what_its_manager_can_state() {
    let all = [Setting::ScreenLock, Setting::Firewall, Setting::Antivirus];
    let encrypted_only = PostureDevice {
        screen_lock: None,
        firewall: None,
        antivirus: None,
        ..device(Some(true), true)
    };
    let nothing = PostureDevice {
        disk_encrypted: None,
        ..encrypted_only.clone()
    };
    let firewall_off = PostureDevice {
        firewall: Some(false),
        ..encrypted_only.clone()
    };
    let cases: [(PostureDevice, &[Setting], DeviceStanding); 9] = [
        (device(Some(true), true), &all, DeviceStanding::Meets),
        (device(Some(false), true), &all, DeviceStanding::Attention),
        (device(None, true), &all, DeviceStanding::PartlyReported),
        (device(Some(true), false), &all, DeviceStanding::NotReported),
        // A manager that can state the firewall but did not leaves the device partly reported; one
        // that cannot state it is judged without it.
        (
            encrypted_only.clone(),
            &[Setting::Firewall],
            DeviceStanding::PartlyReported,
        ),
        (encrypted_only, &[], DeviceStanding::Meets),
        (nothing, &[], DeviceStanding::NotReported),
        // A setting reported as off always counts.
        (firewall_off.clone(), &all, DeviceStanding::Attention),
        (firewall_off, &[], DeviceStanding::Attention),
    ];
    for (device, reportable, expected) in cases {
        let device = PostureDevice {
            reportable: reportable.to_vec(),
            ..device
        };
        assert_eq!(standing(&device), expected, "{device:?}");
    }
}
