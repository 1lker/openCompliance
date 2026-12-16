use super::{BrowserVersionReport, Parameters, Snapshot, evaluate};
use crate::google_workspace::Outcome;

fn browser(version: &str, count: u64, channel: &str) -> BrowserVersionReport {
    BrowserVersionReport {
        version: version.to_owned(),
        channel: Some(channel.to_owned()),
        count,
        system: Some("SYSTEM_WINDOWS".to_owned()),
        device_os_version: Some("10.0.22631".to_owned()),
    }
}

fn params(supported_majors: &[u32], unsupported_exts: Option<&[&str]>) -> Parameters {
    Parameters {
        supported_chrome_major_versions: Some(supported_majors.iter().copied().collect()),
        unsupported_extension_ids: unsupported_exts
            .map(|ids| ids.iter().map(|id| id.to_ascii_lowercase()).collect()),
    }
}

#[test]
fn passes_with_zero_extensions_even_when_unsupported_extension_list_is_unset() {
    let snapshot = Snapshot {
        browser_versions: vec![browser("132.0.6834.154", 10, "STABLE")],
        installed_apps: vec![],
    };
    let eval = evaluate(&snapshot, &params(&[131, 132], None));
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(!eval.missing_unsupported_extensions_setting);
}
