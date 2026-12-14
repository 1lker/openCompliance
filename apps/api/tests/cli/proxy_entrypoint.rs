//! The HTTPS proxy's entrypoint (`deploy/nginx/entrypoint.sh`) refuses a Trust Center host name
//! that is the workspace app's, however the two are written.

use std::{path::Path, process::Command};

fn refused(app_authority: &str, trust_authority: &str) -> bool {
    let entrypoint = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/nginx/entrypoint.sh");
    let output = Command::new("sh")
        .arg(entrypoint)
        .arg("true")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("OPEN_COMPLIANCE_HTTPS_AUTHORITY", app_authority)
        .env("OPEN_COMPLIANCE_TRUST_HTTPS_AUTHORITY", trust_authority)
        .output()
        .unwrap();
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("needs its own host name")
}

#[test]
fn the_trust_center_cannot_take_the_apps_host_name_in_another_case_or_on_another_port() {
    for (app, trust) in [
        ("trust.example.com", "trust.example.com"),
        ("trust.example.com:8443", "trust.example.com"),
        ("trust.example.com:8443", "Trust.example.com"),
        ("Trust.Example.COM", "trust.example.com:9443"),
    ] {
        assert!(refused(app, trust), "{trust} was accepted next to {app}");
    }
}
