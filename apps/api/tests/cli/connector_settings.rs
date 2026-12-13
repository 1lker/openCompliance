//! A connector whose settings the server refuses leaves the server running: the built binary
//! starts, answers its readiness check, and logs which connector is off and why, without the
//! connector's secret.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use open_compliance_core::scratch_database::ScratchDatabase;
use url::Url;

const TEST_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const STARTUP_BOUND: Duration = Duration::from_secs(90);

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_refused_connector_setting_leaves_the_server_running_and_names_the_connector() {
    let base = Url::parse(&std::env::var(TEST_DATABASE).unwrap()).unwrap();
    let mut admin = base.clone();
    admin.set_path("/postgres");
    ScratchDatabase::run_with_options(
        admin.as_str(),
        "ian757_refused",
        2,
        |_pool, options| async move {
            let mut database = base;
            database.set_path(&format!("/{}", options.get_database().unwrap()));
            let temp = tempfile::tempdir().unwrap();
            let sentinel = "ian757-supabase-token-sentinel-must-not-leak";
            let token = temp.path().join("supabase-token");
            fs::write(&token, format!("{sentinel}\n")).unwrap();
            fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
            let log = temp.path().join("server.log");
            let bind = {
                let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                free.local_addr().unwrap().to_string()
            };

            let mut server = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
                .env_clear()
                .env("DATABASE_URL", database.as_str())
                .env("APP_BIND", &bind)
                .env("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind")
                .env("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", &token)
                .stdout(Stdio::null())
                .stderr(fs::File::create(&log).unwrap())
                .spawn()
                .unwrap();
            let started = Instant::now();
            let ready = loop {
                if server.try_wait().unwrap().is_some() {
                    break false;
                }
                let healthy = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
                    .arg("healthcheck")
                    .env_clear()
                    .env("APP_BIND", &bind)
                    .output()
                    .unwrap()
                    .status
                    .success();
                if healthy || started.elapsed() > STARTUP_BOUND {
                    break healthy;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            };
            let still_running = server.try_wait().unwrap().is_none();
            let _ = server.kill();
            let _ = server.wait();
            let output = fs::read_to_string(&log).unwrap();

            assert!(
                ready && still_running,
                "the server did not stay up: {output}"
            );
            let refusal = output
                .lines()
                .find(|line| line.contains("settings were refused"))
                .unwrap_or_else(|| panic!("no log line names a refused connector: {output}"));
            assert!(refusal.contains("WARN"), "{refusal}");
            assert!(refusal.contains("Supabase connector"), "{refusal}");
            assert!(!output.contains(sentinel));
            assert!(!output.contains(token.to_str().unwrap()));
        },
    )
    .await;
}
