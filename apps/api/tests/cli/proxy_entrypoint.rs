//! The HTTPS proxy's entrypoint (`deploy/nginx/entrypoint.sh`) refuses a Trust Center host name
//! that is the workspace app's, however the two are written.

use std::{
    path::Path,
    process::{Command, Output},
};

fn run(app_authority: &str, trust_authority: &str) -> Output {
    let entrypoint = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/nginx/entrypoint.sh");
    Command::new("sh")
        .arg(entrypoint)
        .arg("true")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("OPEN_COMPLIANCE_HTTPS_AUTHORITY", app_authority)
        .env("OPEN_COMPLIANCE_TRUST_HTTPS_AUTHORITY", trust_authority)
        .output()
        .unwrap()
}

fn refused(app_authority: &str, trust_authority: &str) -> bool {
    let output = run(app_authority, trust_authority);
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("needs its own host name")
}

#[test]
fn the_trust_center_on_its_own_host_name_passes_every_check() {
    for (app, trust) in [
        ("app.example.com", "trust.example.com"),
        ("app.example.com:8443", "trust.example.com:9443"),
    ] {
        let output = run(app, trust);
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Past its checks the entrypoint hands over to nginx's own `/docker-entrypoint.sh`, which
        // only the proxy image has: elsewhere the shell says so, with an exit code of its own.
        assert!(
            output.status.success() || stderr.contains("/docker-entrypoint.sh"),
            "{trust} next to {app} was refused: {stderr}"
        );
        assert!(
            !stderr.contains("needs its own host name") && !stderr.contains("Invalid"),
            "{trust} next to {app} was refused: {stderr}"
        );
    }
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
