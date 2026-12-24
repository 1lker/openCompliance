use std::{fs, net::TcpListener, os::unix::fs::PermissionsExt, process::Command};

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use sqlx::{PgPool, migrate::Migrate};
use tokio::task::JoinHandle;

fn check(database: Option<&str>, settings: &[(&str, &str)]) -> (i32, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"));
    command.arg("check-deployment").env_clear();
    command.envs(settings.iter().copied());
    if let Some(url) = database {
        command.env("DATABASE_URL", url);
    }
    let output = command.output().unwrap();
    assert!(output.stderr.is_empty());
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    (
        output.status.code().unwrap(),
        serde_json::from_str(stdout).unwrap(),
    )
}

#[test]
fn deployment_diagnostics_report_only_static_states_without_provider_discovery() {
    const MODE: &str = "OPEN_COMPLIANCE_DEPLOYMENT_MODE";
    const SIGNUP: &str = "OPEN_COMPLIANCE_WORKSPACE_SIGNUP";
    const KEY: &str = "OPEN_COMPLIANCE_PLATFORM_KEY_FILE";
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("private-platform-key");
    let path = file.to_str().unwrap();
    let material = "k".repeat(32);
    fs::write(&file, format!("{material}\n")).unwrap();
    for settings in [
        vec![(MODE, "unknown-private-value")],
        vec![(SIGNUP, "invite")],
        vec![(MODE, "single"), (SIGNUP, "open")],
        vec![(MODE, "multi")],
        vec![(MODE, "multi"), (KEY, "missing-private-file")],
        vec![(MODE, "multi"), (KEY, path), (SIGNUP, "invalid-policy")],
        vec![(MODE, "multi"), (KEY, path), (SIGNUP, "open")],
        vec![(MODE, "multi"), (KEY, path), (SIGNUP, "approval")],
    ] {
        let (exit, report) = check(None, &settings);
        assert_eq!(exit, 1);
        assert_eq!(report["deploymentValid"], false);
        let (exit, stdout, stderr) = run(&[], None, &settings);
        assert_ne!(exit, 0);
        assert!(stderr.contains("OPEN_COMPLIANCE_"), "{stderr}");
        let output = format!("{report}{stdout}{stderr}");
        for private in [
            path,
            &material,
            "unknown-private-value",
            "missing-private-file",
        ] {
            assert!(!output.contains(private));
        }
    }
    let multi = [(MODE, "multi"), (KEY, path)];
    let (_, report) = check(None, &multi);
    assert_eq!(report["deploymentMode"], "multi");
    assert_eq!(report["workspaceSignup"], "invite");
    assert_eq!(report["deploymentValid"], true);
    // A single setting must fail before connection parsing, file I/O or database access.
    for key in [
        "OPEN_COMPLIANCE_SLACK_WORKSPACE",
        "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
        "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT",
        "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY",
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE",
        "OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY",
        "OPEN_COMPLIANCE_AWS_PROFILE",
        "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
        "OPEN_COMPLIANCE_PROWLER_AWS_ACCOUNT",
        "OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE",
        "OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE",
        "OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN",
    ] {
        let settings = [multi[0], multi[1], (key, LIVE_SECRET)];
        let (exit, stdout, stderr) = run(&[], None, &settings);
        assert_ne!(exit, 0);
        assert!(stderr.contains(key), "{key}");
        let (exit, report) = check(None, &settings);
        assert_eq!(exit, 1);
        assert_eq!(report["deploymentValid"], false, "{key}");
        assert_eq!(report["blockedSetting"], key);
        assert!(!format!("{report}{stdout}{stderr}").contains(LIVE_SECRET));
        let (_, single) = check(None, &[(MODE, "single"), (key, LIVE_SECRET)]);
        assert_eq!(single["deploymentValid"], true);
        assert!(single.get("blockedSetting").is_none());
        assert_eq!(check(None, &[(key, LIVE_SECRET)]).1, single);
    }
    let empty = [
        multi[0],
        multi[1],
        (SIGNUP, "  "),
        ("OPEN_COMPLIANCE_GITHUB_WORKSPACE", " \t"),
        ("OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE", ""),
        // The listener names no workspace: each one's verified address is served on it.
        ("OPEN_COMPLIANCE_TRUST_CENTER_BIND", "127.0.0.1:3001"),
        ("OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES", "8388608"),
    ];
    assert_eq!(check(None, &empty).1["deploymentValid"], true);
    for signup in ["approval", "open"] {
        let mut settings = multi.to_vec();
        settings.extend([
            (SIGNUP, signup),
            ("OPEN_COMPLIANCE_SMTP_HOST", "mail.example.test"),
            ("OPEN_COMPLIANCE_SMTP_PORT", "587"),
            ("OPEN_COMPLIANCE_SMTP_SECURITY", "starttls"),
            ("OPEN_COMPLIANCE_SMTP_FROM", "team@example.test"),
        ]);
        let (_, report) = check(None, &settings);
        assert_eq!(report["workspaceSignup"], signup);
        assert_eq!(report["deploymentValid"], true);
        for (value, valid) in [("12", true), ("0", false), ("-1", false), ("many", false)] {
            let mut limited = settings.clone();
            limited.push(("OPEN_COMPLIANCE_SIGNUP_CONFIRMATION_EMAILS_PER_HOUR", value));
            assert_eq!(check(None, &limited).1["deploymentValid"], valid);
        }
        assert!(!report.to_string().contains(&material));
    }
    fs::write(&file, "k".repeat(31)).unwrap();
    assert_eq!(check(None, &multi).1["deploymentValid"], false);

    assert_eq!(
        check(None, &[]),
        (
            1,
            json!({
                "deploymentMode":"single","workspaceSignup":"invite","deploymentValid":true,"version":"dev",
                "access":"valid","authentication":"preview","github":"disabled","googleWorkspace":"disabled","googleCloud":"disabled","slack":"disabled",
                "prowler":"disabled","dueSoonWindow":"disabled","databaseConnections":"disabled","notifications":"disabled","evidenceStore":"disabled","database":"unavailable",
                "azure":"disabled","entra":"disabled","okta":"disabled","rippling":"disabled","jumpcloud":"disabled",
                "supabase":"disabled","vercel":"disabled","cloudflare":"disabled","netlify":"disabled",
                "render":"disabled","digitalocean":"disabled","mongodbAtlas":"disabled",
                "intune":"disabled","jamfPro":"disabled","kandji":"disabled","fleet":"disabled","personio":"disabled","auth0":"disabled","tailscale":"disabled","sentinelone":"disabled","oci":"disabled","anthropic":"disabled","openai":"disabled","clerk":"disabled","doppler":"disabled","hetzner":"disabled","kubernetes":"disabled","sentry":"disabled","posthog":"disabled","notion":"disabled","confluence":"disabled","zendesk":"disabled",
                "encryptionSecret":"disabled","azureDevops":"disabled","bitbucket":"disabled","gitlab":"disabled",
                "crowdstrikeFalcon":"disabled","microsoftDefenderEndpoint":"disabled","datadog":"disabled","knowbe4":"disabled","onepassword":"disabled","pagerduty":"disabled","bamboohr":"disabled","deel":"disabled","jira":"disabled","linear":"disabled","snyk":"disabled","sophosCentral":"disabled","snowflake":"disabled","tenableVm":"disabled","qualysVmdr":"disabled"
            })
        )
    );
    let (exit, invalid) = check(
        Some("invalid-database-url-with-private-markers"),
        &[
            (
                "APP_ORIGIN",
                "http://secret-user:secret-password@internal.example.invalid",
            ),
            (
                "OPEN_COMPLIANCE_EVIDENCE_DIRECTORY",
                "/nonexistent/private-evidence-store",
            ),
        ],
    );
    assert_eq!(exit, 1);
    assert_eq!(
        invalid,
        json!({
            "deploymentMode":"single","workspaceSignup":"invite","deploymentValid":true,"version":"dev",
            "access":"invalid","authentication":"not_checked","github":"not_checked","googleWorkspace":"not_checked","googleCloud":"not_checked","slack":"not_checked",
            "prowler":"disabled","dueSoonWindow":"disabled","databaseConnections":"disabled","notifications":"disabled","evidenceStore":"invalid","database":"unavailable",
            "azure":"not_checked","entra":"not_checked","okta":"not_checked","rippling":"not_checked","jumpcloud":"not_checked",
            "supabase":"not_checked","vercel":"not_checked","cloudflare":"not_checked","netlify":"not_checked",
            "render":"not_checked","digitalocean":"not_checked","mongodbAtlas":"not_checked",
            "intune":"not_checked","jamfPro":"not_checked","kandji":"not_checked","fleet":"not_checked","personio":"not_checked","auth0":"not_checked","tailscale":"not_checked","sentinelone":"not_checked","oci":"not_checked","anthropic":"not_checked","openai":"not_checked","clerk":"not_checked","doppler":"not_checked","hetzner":"not_checked","kubernetes":"not_checked","sentry":"not_checked","posthog":"not_checked","notion":"not_checked","confluence":"not_checked","zendesk":"not_checked",
            "encryptionSecret":"disabled","azureDevops":"not_checked","bitbucket":"not_checked","gitlab":"not_checked",
            "crowdstrikeFalcon":"not_checked","microsoftDefenderEndpoint":"not_checked","datadog":"not_checked","knowbe4":"not_checked","onepassword":"not_checked","pagerduty":"not_checked","bamboohr":"not_checked","deel":"not_checked","jira":"not_checked","linear":"not_checked","snyk":"not_checked","sophosCentral":"not_checked","snowflake":"not_checked","tenableVm":"not_checked","qualysVmdr":"not_checked"
        })
    );
    assert_eq!(
        check(None, &[("PUBLIC_DEMO", "true")]).1["access"],
        "invalid"
    );
    assert_eq!(
        check(
            None,
            &[
                ("APPROVAL_EXAMPLE", "true"),
                ("OPEN_COMPLIANCE_AUTH_MODE", "  "),
                ("OPEN_COMPLIANCE_OIDC_ISSUER", " \t")
            ]
        )
        .1["authentication"],
        "approval_example"
    );
    let (exit, example_with_oidc) = check(
        None,
        &[
            ("APPROVAL_EXAMPLE", "true"),
            (
                "OPEN_COMPLIANCE_OIDC_ISSUER",
                "https://issuer.example.invalid",
            ),
        ],
    );
    assert_eq!(exit, 1);
    assert_eq!(example_with_oidc["access"], "invalid");
    assert_eq!(
        check(None, &[("APP_ORIGIN", "https://internal.example.invalid")]).1["authentication"],
        "invalid"
    );

    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    provider.set_nonblocking(true).unwrap();
    let issuer = format!("http://{}/fixture", provider.local_addr().unwrap());
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let oidc = [
        ("OPEN_COMPLIANCE_AUTH_MODE", "oidc"),
        ("OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP", "true"),
        ("OPEN_COMPLIANCE_OIDC_ISSUER", issuer.as_str()),
        ("OPEN_COMPLIANCE_OIDC_CLIENT_ID", "fixture-client"),
        ("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET", "fixture-secret"),
        ("OPEN_COMPLIANCE_OIDC_REQUIRED_ACR", "fixture-acr"),
        (
            "OPEN_COMPLIANCE_EVIDENCE_DIRECTORY",
            store.path().to_str().unwrap(),
        ),
    ];
    assert_eq!(
        check(None, &oidc).1,
        json!({
            "deploymentMode":"single","workspaceSignup":"invite","deploymentValid":true,"version":"dev",
            "access":"valid","authentication":"oidc_configured","github":"disabled","googleWorkspace":"disabled","googleCloud":"disabled","slack":"disabled",
            "prowler":"disabled","dueSoonWindow":"disabled","databaseConnections":"disabled","notifications":"disabled","evidenceStore":"configured","database":"unavailable",
            "azure":"disabled","entra":"disabled","okta":"disabled","rippling":"disabled","jumpcloud":"disabled",
            "supabase":"disabled","vercel":"disabled","cloudflare":"disabled","netlify":"disabled",
            "render":"disabled","digitalocean":"disabled","mongodbAtlas":"disabled",
            "intune":"disabled","jamfPro":"disabled","kandji":"disabled","fleet":"disabled","personio":"disabled","auth0":"disabled","tailscale":"disabled","sentinelone":"disabled","oci":"disabled","anthropic":"disabled","openai":"disabled","clerk":"disabled","doppler":"disabled","hetzner":"disabled","kubernetes":"disabled","sentry":"disabled","posthog":"disabled","notion":"disabled","confluence":"disabled","zendesk":"disabled",
            "encryptionSecret":"disabled","azureDevops":"disabled","bitbucket":"disabled","gitlab":"disabled",
            "crowdstrikeFalcon":"disabled","microsoftDefenderEndpoint":"disabled","datadog":"disabled","knowbe4":"disabled","onepassword":"disabled","pagerduty":"disabled","bamboohr":"disabled","deel":"disabled","jira":"disabled","linear":"disabled","snyk":"disabled","sophosCentral":"disabled","snowflake":"disabled","tenableVm":"disabled","qualysVmdr":"disabled"
        })
    );
    assert_eq!(
        provider.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!store.path().join("objects").exists());

    let mut bad_issuer = oidc;
    bad_issuer[2].1 = "http://non-loopback.example.invalid/issuer";
    assert_eq!(check(None, &bad_issuer).1["authentication"], "invalid");
    bad_issuer = oidc;
    bad_issuer[2].1 = "https://issuer.example.invalid/?private-marker=true";
    assert_eq!(check(None, &bad_issuer).1["authentication"], "invalid");

    let workspace = ("OPEN_COMPLIANCE_PROWLER_WORKSPACE", "test-workspace");
    let account = ("OPEN_COMPLIANCE_PROWLER_AWS_ACCOUNT", "111122223333");
    assert_eq!(check(None, &[workspace]).1["prowler"], "invalid");
    assert_eq!(check(None, &[account]).1["prowler"], "invalid");
    assert_eq!(
        check(None, &[workspace, account]).1["prowler"],
        "configured"
    );

    for (days, expected) in [
        ("7", "configured"),
        ("7d", "invalid"),
        ("0", "invalid"),
        ("-3", "invalid"),
        ("70000", "invalid"),
    ] {
        assert_eq!(
            check(None, &[("OPEN_COMPLIANCE_DUE_SOON_DAYS", days)]).1["dueSoonWindow"],
            expected,
            "{days}"
        );
    }
    assert_eq!(
        check(None, &[("OPEN_COMPLIANCE_DUE_SOON_DAYS", "")]).1["dueSoonWindow"],
        "disabled"
    );
    let smtp = [
        ("OPEN_COMPLIANCE_SMTP_HOST", "smtp.example.invalid"),
        ("OPEN_COMPLIANCE_SMTP_PORT", "587"),
        ("OPEN_COMPLIANCE_SMTP_SECURITY", "starttls"),
        ("OPEN_COMPLIANCE_SMTP_FROM", "alerts@example.invalid"),
    ];
    assert_eq!(check(None, &smtp).1["notifications"], "configured");
    assert_eq!(check(None, &smtp[..1]).1["notifications"], "invalid");

    let mut partial = oidc.to_vec();
    partial.push(("OPEN_COMPLIANCE_GOOGLE_WORKSPACE", "example"));
    assert_eq!(check(None, &partial).1["googleWorkspace"], "invalid");
    assert_eq!(
        check(
            None,
            &[
                ("APPROVAL_EXAMPLE", "true"),
                ("OPEN_COMPLIANCE_GOOGLE_WORKSPACE", "example")
            ]
        )
        .1["access"],
        "invalid"
    );
    let mut bad_connector = oidc.to_vec();
    bad_connector.push((
        "OPEN_COMPLIANCE_GITHUB_REPOSITORY",
        "malformed/fixture/path",
    ));
    assert_eq!(check(None, &bad_connector).1["github"], "invalid");
}

fn rsa_private_key() -> Vec<u8> {
    open_compliance_core::test_support::rsa_private_key_pem().to_vec()
}

fn github_settings(key_file: &str) -> [(&str, &str); 5] {
    [
        ("OPEN_COMPLIANCE_GITHUB_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_GITHUB_REPOSITORY", "example/app"),
        ("OPEN_COMPLIANCE_GITHUB_APP_ID", "1"),
        ("OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID", "2"),
        ("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE", key_file),
    ]
}

#[test]
fn a_missing_or_invalid_github_key_file_is_reported_invalid_by_the_offline_check() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/fixture", provider.local_addr().unwrap());
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("github_app_key");
    let github = |key_file: &str| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend(github_settings(key_file));
        check(None, &settings)
    };
    let key_file = key.to_str().unwrap();

    let (exit, report) = github(key_file);
    assert_eq!((exit, &report["github"]), (1, &json!("invalid")));
    fs::write(&key, "not a key").unwrap();
    let (exit, report) = github(key_file);
    assert_eq!((exit, &report["github"]), (1, &json!("invalid")));
    fs::write(&key, rsa_private_key()).unwrap();
    assert_eq!(github(key_file).1["github"], "configured");
}

#[test]
fn database_url_sources_fail_without_exposing_the_file_path_or_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-url-file");
    fs::write(&path, "private-url-contents\n").unwrap();
    let file = ("DATABASE_URL_FILE", path.to_str().unwrap());
    for (settings, expected) in [
        (
            vec![],
            "Configure exactly one of DATABASE_URL or DATABASE_URL_FILE",
        ),
        (
            vec![file, ("DATABASE_URL", "private-env-contents")],
            "Configure exactly one of DATABASE_URL or DATABASE_URL_FILE",
        ),
        (vec![file], "Invalid PostgreSQL connection URL"),
        (
            vec![("DATABASE_URL", "private-env-contents")],
            "Invalid PostgreSQL connection URL",
        ),
    ] {
        let (exit, report) = check(None, &settings);
        assert_eq!(exit, 1);
        assert_eq!(report["database"], "unavailable");
        let output = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
            .env_clear()
            .envs(settings.iter().copied())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("private-url") && !stderr.contains("private-env"));
    }
    fs::remove_file(&path).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
        .env_clear()
        .env(file.0, file.1)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(stderr.contains("Could not read the PostgreSQL connection URL file"));
    assert!(!stderr.contains("private-url-file"));
}

/// The newest migration main had before API tokens.
const MAIN_BEFORE_API_TOKENS: i64 = 114;

async fn ledger(pool: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(m ORDER BY version),'null'::jsonb) FROM _sqlx_migrations m",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn schema(pool: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(jsonb_build_array(c.relname,c.relkind) ORDER BY c.relname), 'null'::jsonb)
         FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname=current_schema()",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_DEPLOYMENT_TEST_DATABASE_URL pointing to a blank, disposable PostgreSQL DB"]
async fn deployment_diagnostics_check_the_actual_migration_ledger_without_changes() {
    let url = std::env::var("OPEN_COMPLIANCE_DEPLOYMENT_TEST_DATABASE_URL").unwrap();
    let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
    let read = |expected, exit| {
        let (status, report) = check(Some(&url), &[]);
        assert_eq!(status, exit, "{report}");
        assert_eq!(report["database"], expected);
    };
    let has_ledger: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        !has_ledger,
        "fixture must start with a disposable blank database"
    );
    let approval_example = |authentication, expected_exit| {
        for settings in [
            &[("APPROVAL_EXAMPLE", "true")][..],
            &[
                ("APPROVAL_EXAMPLE", "true"),
                ("OPEN_COMPLIANCE_AUTH_MODE", "preview"),
            ][..],
        ] {
            let (exit, report) = check(Some(&url), settings);
            assert_eq!(report["database"], "current");
            assert_eq!(report["authentication"], authentication);
            assert_eq!(exit, expected_exit);
        }
    };
    let before = schema(&pool).await;
    read("empty", 1);
    assert_eq!(schema(&pool).await, before);

    let migrations = &open_compliance_migrations::MIGRATOR;
    let mut conn = pool.acquire().await.unwrap();
    conn.ensure_migrations_table(&open_compliance_migrations::MIGRATOR.table_name)
        .await
        .unwrap();
    read("empty", 1);
    assert_eq!(ledger(&pool).await, Value::Null);
    conn.apply(
        &open_compliance_migrations::MIGRATOR.table_name,
        migrations.iter().next().unwrap(),
    )
    .await
    .unwrap();
    let pending = ledger(&pool).await;
    let pending_schema = schema(&pool).await;
    read("pending", 1);
    assert_eq!(ledger(&pool).await, pending);
    assert_eq!(schema(&pool).await, pending_schema);
    // An installation on main before API tokens holds every migration up to 0114 and none of the
    // later ones. It is behind this binary, not incompatible with it, so a migration this binary
    // adds after 0114 must be numbered above 0114.
    for migration in migrations
        .iter()
        .filter(|migration| {
            migration.version <= MAIN_BEFORE_API_TOKENS && migration.description != "api tokens"
        })
        .skip(1)
    {
        conn.apply(&open_compliance_migrations::MIGRATOR.table_name, migration)
            .await
            .unwrap();
    }
    read("pending", 1);
    migrations.run(&pool).await.unwrap();
    let applied = ledger(&pool).await;
    let applied_schema = schema(&pool).await;
    read("current", 0);
    let (exit, incomplete_import) = check(
        Some(&url),
        &[("OPEN_COMPLIANCE_PROWLER_WORKSPACE", "fixture")],
    );
    assert_eq!(incomplete_import["database"], "current");
    assert_eq!(incomplete_import["prowler"], "invalid");
    assert_eq!(exit, 1);
    let settings_file = tempfile::NamedTempFile::new().unwrap();
    let settings_path = settings_file.path().to_str().unwrap();
    for suffix in ["", "\n", "\r\n"] {
        let contents = format!("{url}{suffix}");
        fs::write(settings_path, &contents).unwrap();
        let (exit, report) = check(None, &[("DATABASE_URL_FILE", settings_path)]);
        assert_eq!(exit, 0, "{report}");
        assert_eq!(report["database"], "current");
        assert_eq!(fs::read_to_string(settings_path).unwrap(), contents);
    }
    fs::write(settings_path, format!("{url}\nnot-part-of-the-url")).unwrap();
    assert_eq!(
        check(None, &[("DATABASE_URL_FILE", settings_path)]).1["database"],
        "unavailable"
    );
    approval_example("approval_example", 1);
    assert_eq!(ledger(&pool).await, applied);
    assert_eq!(schema(&pool).await, applied_schema);
    let untouched: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM oidc_session_policy), (SELECT count(*) FROM checks)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(untouched, (0, 0));

    sqlx::query("INSERT INTO oidc_session_policy (id,fingerprint,generation) VALUES (true,decode('ab','hex'),1)")
        .execute(&pool)
        .await
        .unwrap();
    let (exit, active_oidc) = check(Some(&url), &[]);
    assert_eq!(exit, 1);
    assert_eq!(active_oidc["database"], "current");
    assert_eq!(active_oidc["authentication"], "invalid");
    approval_example("invalid", 1);
    let (exit, explicit_preview) = check(Some(&url), &[("OPEN_COMPLIANCE_AUTH_MODE", "preview")]);
    assert_eq!(exit, 0);
    assert_eq!(explicit_preview["authentication"], "preview");
    assert_eq!(
        check(
            Some(&url),
            &[("DEMO_DATA", "true"), ("PUBLIC_DEMO", "true")]
        )
        .0,
        0
    );
    let saved: (String, i64) =
        sqlx::query_as("SELECT encode(fingerprint,'hex'),generation FROM oidc_session_policy")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(saved, ("ab".to_owned(), 1));

    sqlx::query("UPDATE oidc_session_policy SET fingerprint=NULL,generation=2")
        .execute(&pool)
        .await
        .unwrap();
    let (exit, previous_oidc) = check(Some(&url), &[]);
    assert_eq!(exit, 1);
    assert_eq!(previous_oidc["database"], "current");
    assert_eq!(previous_oidc["authentication"], "invalid");
    approval_example("invalid", 1);
    let retained: (Option<Vec<u8>>, i64, bool, i64) = sqlx::query_as(
        "SELECT fingerprint,generation,
                EXISTS (SELECT 1 FROM workspaces WHERE id='approval-example'),
                (SELECT count(*) FROM checks)
         FROM oidc_session_policy",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(retained, (None, 2, false, 0));
    assert_eq!(ledger(&pool).await, applied);
    assert_eq!(schema(&pool).await, applied_schema);

    // Every start that migrates records its release (`dev` outside the image), here through a
    // command that fails after migrating because the member does not exist.
    let known = migrations
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap();
    let releases = || async {
        sqlx::query_scalar::<_, Value>(
            "SELECT COALESCE(jsonb_agg(jsonb_build_array(release, newest_migration) ORDER BY release), '[]')
             FROM release_history",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(releases().await, json!([]));
    run(
        &["revoke-access", "no-such-workspace", "no-such-member"],
        Some(&url),
        &[("OPEN_COMPLIANCE_RELEASE", "0.1.1")],
    );
    assert_eq!(releases().await, json!([["0.1.1", known]]));
    assert_eq!(ledger(&pool).await, applied);

    // A host-issued sign-in code is only for an administrator who exists; asking never makes one.
    let release = [("OPEN_COMPLIANCE_RELEASE", "0.1.1")];
    let (exit, _, stderr) = run(&["sign-in-code"], Some(&url), &release);
    assert_ne!(exit, 0);
    assert!(stderr.contains("no administrator yet"), "{stderr}");
    let (exit, _, stderr) = run(
        &["issue-access", "default", "alex", "operator"],
        Some(&url),
        &release,
    );
    assert_eq!(exit, 0, "{stderr}");
    let (exit, code, stderr) = run(&["sign-in-code"], Some(&url), &release);
    assert_eq!(exit, 0, "{stderr}");
    assert!(code.contains("Sign in as alex") && code.lines().count() == 2);
    let (exit, code, stderr) = run(&["sign-in-code", "default", "owner"], Some(&url), &release);
    assert_ne!(exit, 0);
    assert!(
        code.is_empty() && stderr.contains("sign-in-code default alex"),
        "{stderr}"
    );
    let members: Vec<String> = sqlx::query_scalar("SELECT member_id FROM workspace_members")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(members, ["alex"]);

    // A newer version migrated the database: this one refuses to start, says what to do and
    // changes nothing.
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
         SELECT 9001, 'from a newer version', now(), true, checksum, 0 FROM _sqlx_migrations WHERE version = 1",
    )
    .execute(&pool)
    .await
    .unwrap();
    let newer = ledger(&pool).await;
    let (exit, stdout, stderr) = run(&["setup-link"], Some(&url), &[]);
    assert_eq!(exit, 1, "{stdout}{stderr}");
    assert!(
        stderr.contains(&format!(
            "updated by a newer version of Open Compliance: it has migration 9001, and this version (dev) knows migrations up to {known}. Start the newer version again"
        )),
        "{stderr}"
    );
    assert!(stderr.contains("restore"), "{stderr}");
    // The release that applied the migration is named when the database recorded it.
    sqlx::query("INSERT INTO release_history (release, newest_migration) VALUES ('9.0.0', 9001)")
        .execute(&pool)
        .await
        .unwrap();
    let (exit, stdout, stderr) = run(
        &["setup-link"],
        Some(&url),
        &[("OPEN_COMPLIANCE_RELEASE", "0.1.2")],
    );
    assert_eq!(exit, 1, "{stdout}{stderr}");
    assert!(
        stderr.contains(&format!(
            "updated by Open Compliance 9.0.0: it has migration 9001, and this version (0.1.2) knows migrations up to {known}. Start 9.0.0 again"
        )),
        "{stderr}"
    );
    assert_eq!(ledger(&pool).await, newer);
    assert_eq!(schema(&pool).await, applied_schema);
    assert_eq!(releases().await, json!([["0.1.1", known], ["9.0.0", 9001]]));
    sqlx::query("DELETE FROM release_history WHERE release = '9.0.0'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 9001")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(ledger(&pool).await, applied);

    // A previously single-workspace database must not supply credentials, even for
    // a switched-off connector. Refuse before opening the sealed bytes.
    let platform_key = tempfile::NamedTempFile::new().unwrap();
    fs::write(platform_key.path(), "k".repeat(32)).unwrap();
    let multi = [
        ("OPEN_COMPLIANCE_DEPLOYMENT_MODE", "multi"),
        (
            "OPEN_COMPLIANCE_PLATFORM_KEY_FILE",
            platform_key.path().to_str().unwrap(),
        ),
        ("APP_BIND", "invalid"),
    ];
    assert_eq!(check(Some(&url), &multi).1["deploymentValid"], true);
    sqlx::query("INSERT INTO connector_switches (provider, updated_by_member_id) VALUES ('gitlab', 'fixture')")
        .execute(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO connector_settings (provider, setting, sealed_value, updated_by_member_id)
                 VALUES ('gitlab', 'OPEN_COMPLIANCE_GITLAB_TOKEN_FILE', $1, 'fixture')",
    )
    .bind(LIVE_SECRET.as_bytes())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(check(Some(&url), &[]).1["deploymentValid"], true);
    let (exit, report) = check(Some(&url), &multi);
    assert_eq!(exit, 1);
    assert_eq!(report["deploymentValid"], false);
    assert_eq!(
        report["blockedSetting"],
        "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE"
    );
    let (exit, stdout, stderr) = run(&[], Some(&url), &multi);
    assert_ne!(exit, 0);
    assert!(stderr.contains("OPEN_COMPLIANCE_GITLAB_TOKEN_FILE"));
    assert!(!format!("{report}{stdout}{stderr}").contains(LIVE_SECRET));
    // A workspace's own settings do not block the shared installation.
    sqlx::query("INSERT INTO workspaces (id) VALUES ('northwind')")
        .execute(&pool)
        .await
        .unwrap();
    for table in ["connector_settings", "connector_switches"] {
        let moved =
            format!("UPDATE {table} SET workspace_id = 'northwind' WHERE provider = 'gitlab'");
        sqlx::query(sqlx::AssertSqlSafe(moved))
            .execute(&pool)
            .await
            .unwrap();
    }
    let (_, report) = check(Some(&url), &multi);
    assert_eq!(report["deploymentValid"], true);
    assert_eq!(report["blockedSetting"], Value::Null);
    // They go with their workspace.
    for (table, key) in [
        ("workspace_lifecycle", "workspace_id"),
        ("workspaces", "id"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE {key} = 'northwind'"
        )))
        .execute(&pool)
        .await
        .unwrap();
    }
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM connector_settings) + (SELECT count(*) FROM connector_switches)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);

    sqlx::query("ALTER TABLE _sqlx_migrations RENAME TO saved_migrations")
        .execute(&pool)
        .await
        .unwrap();
    read("incompatible", 1);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT to_regclass('_sqlx_migrations') IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    sqlx::query("ALTER TABLE saved_migrations RENAME TO _sqlx_migrations")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE observations RENAME TO saved_observations")
        .execute(&pool)
        .await
        .unwrap();
    read("incompatible", 1);
    sqlx::query("ALTER TABLE saved_observations RENAME TO observations")
        .execute(&pool)
        .await
        .unwrap();

    let checksum: Vec<u8> = sqlx::query_scalar(
        "UPDATE _sqlx_migrations SET success=false WHERE version=1 RETURNING checksum",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    read("incompatible", 1);
    sqlx::query(
        "UPDATE _sqlx_migrations SET success=true, checksum=decode('00','hex') WHERE version=1",
    )
    .execute(&pool)
    .await
    .unwrap();
    read("incompatible", 1);
    sqlx::query("UPDATE _sqlx_migrations SET checksum=$1 WHERE version=1")
        .bind(checksum)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET version=9000 WHERE version=2")
        .execute(&pool)
        .await
        .unwrap();
    read("incompatible", 1);
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version=9000")
        .execute(&pool)
        .await
        .unwrap();
    read("incompatible", 1);
}

const OFFLINE_PREVIEW: &str = r#"{"deploymentMode":"single","workspaceSignup":"invite","deploymentValid":true,"access":"valid","authentication":"preview","github":"disabled","prowler":"disabled","dueSoonWindow":"disabled","databaseConnections":"disabled","notifications":"disabled","googleWorkspace":"disabled","googleCloud":"disabled","slack":"disabled","evidenceStore":"disabled","database":"unavailable","azure":"disabled","entra":"disabled","okta":"disabled","rippling":"disabled","jumpcloud":"disabled","supabase":"disabled","vercel":"disabled","cloudflare":"disabled","netlify":"disabled","render":"disabled","digitalocean":"disabled","mongodbAtlas":"disabled","intune":"disabled","jamfPro":"disabled","kandji":"disabled","fleet":"disabled","personio":"disabled","auth0":"disabled","tailscale":"disabled","sentinelone":"disabled","oci":"disabled","anthropic":"disabled","openai":"disabled","clerk":"disabled","doppler":"disabled","hetzner":"disabled","kubernetes":"disabled","sentry":"disabled","posthog":"disabled","notion":"disabled","confluence":"disabled","zendesk":"disabled","encryptionSecret":"disabled","azureDevops":"disabled","bitbucket":"disabled","gitlab":"disabled","crowdstrikeFalcon":"disabled","microsoftDefenderEndpoint":"disabled","datadog":"disabled","knowbe4":"disabled","onepassword":"disabled","pagerduty":"disabled","bamboohr":"disabled","deel":"disabled","jira":"disabled","linear":"disabled","snyk":"disabled","sophosCentral":"disabled","snowflake":"disabled","tenableVm":"disabled","qualysVmdr":"disabled","version":"dev"}"#;
const OFFLINE_INVALID_ACCESS: &str = r#"{"deploymentMode":"single","workspaceSignup":"invite","deploymentValid":true,"access":"invalid","authentication":"not_checked","github":"not_checked","prowler":"disabled","dueSoonWindow":"disabled","databaseConnections":"disabled","notifications":"disabled","googleWorkspace":"not_checked","googleCloud":"not_checked","slack":"not_checked","evidenceStore":"disabled","database":"unavailable","azure":"not_checked","entra":"not_checked","okta":"not_checked","rippling":"not_checked","jumpcloud":"not_checked","supabase":"not_checked","vercel":"not_checked","cloudflare":"not_checked","netlify":"not_checked","render":"not_checked","digitalocean":"not_checked","mongodbAtlas":"not_checked","intune":"not_checked","jamfPro":"not_checked","kandji":"not_checked","fleet":"not_checked","personio":"not_checked","auth0":"not_checked","tailscale":"not_checked","sentinelone":"not_checked","oci":"not_checked","anthropic":"not_checked","openai":"not_checked","clerk":"not_checked","doppler":"not_checked","hetzner":"not_checked","kubernetes":"not_checked","sentry":"not_checked","posthog":"not_checked","notion":"not_checked","confluence":"not_checked","zendesk":"not_checked","encryptionSecret":"disabled","azureDevops":"not_checked","bitbucket":"not_checked","gitlab":"not_checked","crowdstrikeFalcon":"not_checked","microsoftDefenderEndpoint":"not_checked","datadog":"not_checked","knowbe4":"not_checked","onepassword":"not_checked","pagerduty":"not_checked","bamboohr":"not_checked","deel":"not_checked","jira":"not_checked","linear":"not_checked","snyk":"not_checked","sophosCentral":"not_checked","snowflake":"not_checked","tenableVm":"not_checked","qualysVmdr":"not_checked","version":"dev"}"#;
const LIVE_SECRET: &str = "sentinel-client-secret-that-must-never-be-printed";

fn run(args: &[&str], database: Option<&str>, settings: &[(&str, &str)]) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"));
    command.args(args).env_clear();
    command.envs(settings.iter().copied());
    if let Some(url) = database {
        command.env("DATABASE_URL", url);
    }
    let output = command.output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn probe<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["live"]["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|probe| probe["id"] == id)
        .unwrap_or_else(|| panic!("{id} is reported: {report}"))
}

#[test]
fn offline_output_is_unchanged_byte_for_byte() {
    for (settings, expected) in [
        (&[][..], OFFLINE_PREVIEW),
        (
            &[(
                "APP_ORIGIN",
                "http://secret-user:secret-password@internal.example.invalid",
            )][..],
            OFFLINE_INVALID_ACCESS,
        ),
    ] {
        let (exit, stdout, stderr) = run(&["check-deployment"], None, settings);
        assert_eq!(
            (exit, stdout.as_str(), stderr.as_str()),
            (1, format!("{expected}\n").as_str(), "")
        );
    }
}

#[test]
fn live_output_starts_with_the_offline_report_and_adds_the_probes() {
    let (exit, stdout, stderr) = run(&["check-deployment", "--live"], None, &[]);
    assert_eq!((exit, stderr.as_str()), (1, ""));
    let prefix = OFFLINE_PREVIEW.strip_suffix('}').unwrap();
    assert!(
        stdout.starts_with(&format!("{prefix},\"live\":{{\"ready\":")),
        "{stdout}"
    );
    assert_eq!(stdout.lines().count(), 1);
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(probe(&report, "tls_certificate")["status"], "skipped");
    assert_eq!(probe(&report, "clock_skew")["code"], "database_unavailable");

    let invalid = [(
        "APP_ORIGIN",
        "http://secret-user:secret-password@internal.example.invalid",
    )];
    let (exit, stdout, _) = run(&["check-deployment", "--live"], None, &invalid);
    assert_eq!(
        (exit, stdout.as_str()),
        (1, format!("{OFFLINE_INVALID_ACCESS}\n").as_str())
    );
}

pub(super) fn oidc_settings<'a>(
    issuer: &'a str,
    store: &'a str,
    acr: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("OPEN_COMPLIANCE_AUTH_MODE", "oidc"),
        ("OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP", "true"),
        ("OPEN_COMPLIANCE_OIDC_ISSUER", issuer),
        ("OPEN_COMPLIANCE_OIDC_CLIENT_ID", "fixture-client"),
        ("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET", LIVE_SECRET),
        ("OPEN_COMPLIANCE_OIDC_REQUIRED_ACR", acr),
        ("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY", store),
    ]
}

pub(super) struct Issuer {
    pub(super) base: String,
    task: JoinHandle<()>,
}

impl Drop for Issuer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) async fn issuer(acr: &'static [&'static str]) -> Issuer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/realms/fixture", listener.local_addr().unwrap());
    let document = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorization"),
        "token_endpoint": format!("{base}/token"),
        "jwks_uri": format!("{base}/keys"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "acr_values_supported": acr,
    });
    let router = Router::new()
        .route(
            "/realms/fixture/.well-known/openid-configuration",
            get(move || {
                let document = document.clone();
                async move { Json(document) }
            }),
        )
        .route(
            "/realms/fixture/keys",
            get(|| async { Json(json!({"keys": []})) }),
        );
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Issuer { base, task }
}

/// A loopback port that refuses connections. It stays bound but never listens, so while the
/// socket is held no other test can be given the port and receive the request meant to fail.
fn refusing_port() -> tokio::net::TcpSocket {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    socket
}

#[test]
fn a_wrong_issuer_fails_the_live_check_with_the_discovery_reason_and_prints_no_secret() {
    let refusing = refusing_port();
    let issuer = format!("http://{}/realms/fixture", refusing.local_addr().unwrap());
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
    let (exit, stdout, stderr) = run(&["check-deployment", "--live"], None, &settings);
    assert_eq!(exit, 1);
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["authentication"], "oidc_configured");
    assert_eq!(probe(&report, "oidc_discovery")["status"], "failed");
    assert_eq!(
        probe(&report, "oidc_discovery")["code"],
        "issuer_discovery_failed"
    );
    assert_eq!(probe(&report, "oidc_acr")["status"], "skipped");
    assert_eq!(probe(&report, "evidence_directory")["status"], "ok");
    for output in [&stdout, &stderr] {
        assert!(!output.contains(LIVE_SECRET));
    }
}

async fn healthcheck(port_state: Option<(StatusCode, &'static str)>) -> i32 {
    let refusing = refusing_port();
    let (bind, server) = match port_state {
        Some((status, body)) => {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bind = listener.local_addr().unwrap().to_string();
            let router = Router::new().route(
                "/api/health/ready",
                get(move || async move {
                    (status, [("content-type", "application/json")], body).into_response()
                }),
            );
            (
                bind,
                Some(tokio::spawn(async move {
                    axum::serve(listener, router).await.unwrap()
                })),
            )
        }
        None => (refusing.local_addr().unwrap().to_string(), None),
    };
    let exit = tokio::task::spawn_blocking(move || {
        run(&["healthcheck"], None, &[("APP_BIND", bind.as_str())]).0
    })
    .await
    .unwrap();
    if let Some(server) = server {
        server.abort();
    }
    exit
}

#[tokio::test(flavor = "multi_thread")]
async fn the_container_healthcheck_follows_the_health_endpoint() {
    assert_eq!(
        healthcheck(Some((
            StatusCode::OK,
            r#"{"status":"ok","checks":{"database":"ok","migrations":"ok","evidenceDirectory":"not_configured"}}"#
        )))
        .await,
        0
    );
    assert_eq!(
        healthcheck(Some((
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"status":"not_ready","checks":{"database":"unavailable","migrations":"unavailable","evidenceDirectory":"not_configured"}}"#
        )))
        .await,
        1
    );
    assert_eq!(
        healthcheck(Some((
            StatusCode::OK,
            r#"{"status":"not_ready","checks":{"database":"ok","migrations":"pending","evidenceDirectory":"ok"}}"#
        )))
        .await,
        1
    );
    assert_eq!(healthcheck(None).await, 1);
    assert_eq!(
        run(&["healthcheck"], None, &[("APP_BIND", "not-an-address")]).0,
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires OPEN_COMPLIANCE_PREFLIGHT_TEST_DATABASE_URL pointing to a blank, disposable PostgreSQL DB"]
async fn live_preflight_is_green_on_a_working_install_and_names_each_broken_dependency() {
    let url = std::env::var("OPEN_COMPLIANCE_PREFLIGHT_TEST_DATABASE_URL").unwrap();
    let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ('northwind') ON CONFLICT DO NOTHING")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ('northwind', 'priya-shah', 'operator') ON CONFLICT DO NOTHING")
        .execute(&pool)
        .await
        .unwrap();
    let working = issuer(&["fixture-acr"]).await;
    let other_levels = issuer(&["lower-assurance"]).await;
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store_path = store.path().to_str().unwrap().to_owned();
    let live = |base: &str, store: &str| {
        let (base, store, url) = (base.to_owned(), store.to_owned(), url.clone());
        async move {
            let (exit, stdout, stderr) = tokio::task::spawn_blocking(move || {
                let settings = oidc_settings(&base, &store, "fixture-acr");
                run(&["check-deployment", "--live"], Some(&url), &settings)
            })
            .await
            .unwrap();
            assert_eq!(stderr, "");
            (exit, serde_json::from_str::<Value>(&stdout).unwrap())
        }
    };
    let link = |issuer: String| {
        let pool = pool.clone();
        async move {
            sqlx::query("INSERT INTO oidc_identities (workspace_id, issuer, subject, member_id) VALUES ('northwind', $1, 'priya', 'priya-shah') ON CONFLICT DO NOTHING")
                .bind(issuer)
                .execute(&pool)
                .await
                .unwrap();
        }
    };

    let (exit, report) = live(&working.base, &store_path).await;
    assert_eq!(
        probe(&report, "active_operator")["code"],
        "operator_not_linked"
    );
    assert_eq!(exit, 1);

    link(working.base.clone()).await;
    link(other_levels.base.clone()).await;
    let (exit, report) = live(&working.base, &store_path).await;
    assert_eq!(exit, 0, "{report}");
    assert_eq!(report["live"]["ready"], true);
    for (id, status) in [
        ("oidc_discovery", "ok"),
        ("oidc_acr", "ok"),
        ("evidence_directory", "ok"),
        ("clock_skew", "ok"),
        ("active_operator", "ok"),
        ("tls_certificate", "skipped"),
        ("github_app", "skipped"),
        ("intune_connection", "skipped"),
        ("jamf_pro_connection", "skipped"),
        ("kandji_connection", "skipped"),
        ("fleet_connection", "skipped"),
        ("personio_connection", "skipped"),
        ("auth0_connection", "skipped"),
        ("tailscale_connection", "skipped"),
        ("sentinelone_connection", "skipped"),
        ("oci_connection", "skipped"),
        ("anthropic_connection", "skipped"),
        ("openai_connection", "skipped"),
        ("clerk_connection", "skipped"),
        ("doppler_connection", "skipped"),
        ("hetzner_connection", "skipped"),
        ("kubernetes_connection", "skipped"),
        ("sentry_connection", "skipped"),
        ("posthog_connection", "skipped"),
        ("notion_connection", "skipped"),
        ("confluence_connection", "skipped"),
        ("zendesk_connection", "skipped"),
        ("snyk_connection", "skipped"),
        ("sophos_central_connection", "skipped"),
        ("snowflake_connection", "skipped"),
        ("tenable_vm_connection", "skipped"),
        ("qualys_vmdr_connection", "skipped"),
    ] {
        assert_eq!(probe(&report, id)["status"], status, "{id}");
    }

    // Retired OPEN_COMPLIANCE_ENTRA_ACCOUNTS (valid, malformed, or standalone) emits a warning
    // without echoing the value and keeps exit == 0 and live.ready == true.
    let entra_dir = tempfile::tempdir().unwrap();
    let entra_secret_path = entra_dir.path().join("entra-secret");
    fs::write(&entra_secret_path, "live-entra-secret-sentinel\n").unwrap();
    let entra_secret_str = entra_secret_path.to_str().unwrap().to_owned();
    for (configured_entra, retired_value, expected_offline) in [
        (true, "33333333-3333-3333-3333-333333333333", "configured"),
        (true, "not-a-guid-live-token", "configured"),
        (false, "not-a-guid-standalone-live-token", "disabled"),
    ] {
        let (base, store_s, db_url, secret_s) = (
            working.base.clone(),
            store_path.clone(),
            url.clone(),
            entra_secret_str.clone(),
        );
        let (exit, stdout, stderr) = tokio::task::spawn_blocking(move || {
            let mut settings = oidc_settings(&base, &store_s, "fixture-acr");
            settings.push(("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", retired_value));
            if configured_entra {
                settings.extend([
                    ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
                        "11111111-1111-1111-1111-111111111111",
                    ),
                    (
                        "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
                        "22222222-2222-2222-2222-222222222222",
                    ),
                    (
                        "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
                        secret_s.as_str(),
                    ),
                ]);
            }
            run(&["check-deployment", "--live"], Some(&db_url), &settings)
        })
        .await
        .unwrap();
        assert_eq!(stderr, "");
        assert!(!stdout.contains(retired_value), "{stdout}");
        assert!(!stdout.contains("live-entra-secret-sentinel"), "{stdout}");
        let report: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(exit, 0, "{retired_value}: {report}");
        assert_eq!(report["entra"], expected_offline, "{report}");
        assert_eq!(report["live"]["ready"], true, "{report}");
        assert_eq!(probe(&report, "entra_connection")["status"], "warning");
        assert_eq!(
            probe(&report, "entra_connection")["code"],
            "retired_accounts_setting"
        );
        assert!(
            probe(&report, "entra_connection")["hint"]
                .as_str()
                .unwrap()
                .contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"),
            "{report}"
        );
    }

    // The offline check follows the GitHub key the server signs with: the environment key,
    // or the inventory's reference once a rotation stored one.
    let secrets = tempfile::tempdir().unwrap();
    let secrets = fs::canonicalize(secrets.path()).unwrap();
    let (bootstrap, rotated) = (secrets.join("bootstrap_key"), secrets.join("rotated_key"));
    let offline = || {
        let (base, store, url) = (working.base.clone(), store_path.clone(), url.clone());
        let (directory, bootstrap) = (secrets.clone(), bootstrap.clone());
        async move {
            let (exit, stdout, stderr) = tokio::task::spawn_blocking(move || {
                let mut settings = oidc_settings(&base, &store, "fixture-acr");
                settings.extend(github_settings(bootstrap.to_str().unwrap()));
                settings.push((
                    "OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY",
                    directory.to_str().unwrap(),
                ));
                run(&["check-deployment"], Some(&url), &settings)
            })
            .await
            .unwrap();
            assert_eq!(stderr, "");
            (exit, serde_json::from_str::<Value>(&stdout).unwrap())
        }
    };
    let (exit, report) = offline().await;
    assert_eq!((exit, &report["github"]), (1, &json!("invalid")));
    fs::write(&bootstrap, rsa_private_key()).unwrap();
    let (exit, report) = offline().await;
    assert_eq!((exit, &report["github"]), (0, &json!("configured")));
    fs::remove_file(&bootstrap).unwrap();
    fs::write(&rotated, rsa_private_key()).unwrap();
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, secret_reference, rotated_by_member_id,
              rotated_at, updated_by_member_id)
         VALUES ('northwind', 'github', ARRAY['example/app'], 'rotated_key', 'priya-shah',
                 statement_timestamp(), 'priya-shah')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (exit, report) = offline().await;
    assert_eq!((exit, &report["github"]), (0, &json!("configured")));
    fs::remove_file(&rotated).unwrap();
    let (exit, report) = offline().await;
    assert_eq!((exit, &report["github"]), (1, &json!("invalid")));
    sqlx::query("DELETE FROM connector_inventory WHERE workspace_id = 'northwind'")
        .execute(&pool)
        .await
        .unwrap();

    let (exit, report) = live(&other_levels.base, &store_path).await;
    assert_eq!(exit, 1);
    assert_eq!(probe(&report, "oidc_discovery")["status"], "ok");
    assert_eq!(probe(&report, "oidc_acr")["code"], "acr_not_advertised");

    let wrong_issuer = format!("{}/missing", working.base);
    let (exit, report) = live(&wrong_issuer, &store_path).await;
    assert_eq!(exit, 1);
    assert_eq!(
        probe(&report, "oidc_discovery")["code"],
        "issuer_discovery_failed"
    );

    fs::create_dir_all(store.path().join("objects")).unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let writable_anyway = tempfile::Builder::new().tempfile_in(store.path()).is_ok();
    let (exit, report) = live(&working.base, &store_path).await;
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    if !writable_anyway {
        assert_eq!(exit, 1);
        assert_eq!(probe(&report, "evidence_directory")["status"], "failed");
    }

    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = 'northwind'")
        .execute(&pool)
        .await
        .unwrap();
    let (exit, report) = live(&working.base, &store_path).await;
    assert_eq!(exit, 1);
    assert_eq!(
        probe(&report, "active_operator")["code"],
        "no_active_operator"
    );
}

#[test]
fn rippling_entra_and_okta_deployment_checks_report_states_without_leaking_secrets() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/fixture", provider.local_addr().unwrap());
    drop(provider);
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let rippling_file = directory.path().join("rippling-token");
    let entra_file = directory.path().join("entra-secret");
    let okta_file = directory.path().join("okta-key.pem");

    let rippling_secret = "cli-rippling-token-sentinel-must-not-print";
    let entra_secret = "cli-entra-secret-sentinel-must-not-print";
    let okta_key_bytes = rsa_private_key();
    let okta_key_pem = String::from_utf8(okta_key_bytes.clone()).unwrap();

    let run_live = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        let (exit, stdout, stderr) = run(&["check-deployment", "--live"], None, &settings);
        assert_eq!(stderr, "");
        assert!(!stdout.contains(rippling_secret));
        assert!(!stdout.contains(entra_secret));
        for line in okta_key_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty())
        {
            assert!(!stdout.contains(line));
        }
        (exit, serde_json::from_str::<Value>(&stdout).unwrap())
    };

    // Missing named settings fail offline and name the missing variable in live probes.
    let (exit, report) = run_live(&[
        ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
    ]);
    assert_eq!(exit, 1);
    assert_eq!(report["rippling"], "invalid");
    assert_eq!(report["entra"], "invalid");
    assert_eq!(report["okta"], "invalid");
    assert_eq!(
        probe(&report, "rippling_connection")["code"],
        "token_file_missing"
    );
    assert!(
        probe(&report, "rippling_connection")["hint"]
            .as_str()
            .unwrap()
            .contains("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE")
    );
    assert_eq!(
        probe(&report, "entra_connection")["code"],
        "tenant_id_missing"
    );
    assert!(
        probe(&report, "entra_connection")["hint"]
            .as_str()
            .unwrap()
            .contains("OPEN_COMPLIANCE_ENTRA_TENANT_ID")
    );
    assert_eq!(probe(&report, "okta_connection")["code"], "org_url_missing");
    assert!(
        probe(&report, "okta_connection")["hint"]
            .as_str()
            .unwrap()
            .contains("OPEN_COMPLIANCE_OKTA_ORG_URL")
    );

    // Complete settings with missing/unreadable secret files report unreadable.
    let full = [
        ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
            rippling_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
            "11111111-1111-1111-1111-111111111111",
        ),
        (
            "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
            "22222222-2222-2222-2222-222222222222",
        ),
        (
            "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
            entra_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
        ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
        (
            "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
            okta_file.to_str().unwrap(),
        ),
    ];
    let (_, unreadable) = run_live(&full);
    assert_eq!(unreadable["rippling"], "invalid");
    assert_eq!(unreadable["entra"], "invalid");
    assert_eq!(unreadable["okta"], "invalid");
    assert_eq!(
        probe(&unreadable, "rippling_connection")["code"],
        "token_unreadable"
    );
    assert_eq!(
        probe(&unreadable, "entra_connection")["code"],
        "client_secret_unreadable"
    );
    assert_eq!(
        probe(&unreadable, "okta_connection")["code"],
        "private_key_unreadable"
    );

    // Readable secret files report configured offline and ok in Setup check / live probes.
    fs::write(&rippling_file, format!("{rippling_secret}\n")).unwrap();
    fs::write(&entra_file, format!("{entra_secret}\n")).unwrap();
    fs::write(&okta_file, &okta_key_bytes).unwrap();
    let (_, configured) = run_live(&full);
    assert_eq!(configured["rippling"], "configured");
    assert_eq!(configured["entra"], "configured");
    assert_eq!(configured["okta"], "configured");
    assert_eq!(probe(&configured, "rippling_connection")["status"], "ok");
    assert_eq!(probe(&configured, "entra_connection")["status"], "ok");
    assert_eq!(probe(&configured, "okta_connection")["status"], "ok");

    // Retired OPEN_COMPLIANCE_ENTRA_ACCOUNTS (valid, malformed, or standalone) reports a warning
    // naming only the setting without echoing its value.
    for (include_entra, retired_value, expected_offline) in [
        (true, "33333333-3333-3333-3333-333333333333", "configured"),
        (true, "not-a-guid-cli-token", "configured"),
        (false, "not-a-guid-standalone-token", "disabled"),
    ] {
        let mut settings: Vec<(&str, &str)> =
            vec![("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", retired_value)];
        if include_entra {
            settings.extend_from_slice(&full);
        }
        let (_, report) = run_live(&settings);
        let serialized = report.to_string();
        assert!(!serialized.contains(retired_value), "{serialized}");
        assert_eq!(report["entra"], expected_offline, "{report}");
        assert_eq!(probe(&report, "entra_connection")["status"], "warning");
        assert_eq!(
            probe(&report, "entra_connection")["code"],
            "retired_accounts_setting"
        );
        assert!(
            probe(&report, "entra_connection")["hint"]
                .as_str()
                .unwrap()
                .contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"),
            "{report}"
        );
    }
}

#[test]
fn check_deployment_validates_encryption_secret_and_code_host_connectors() {
    let dir = tempfile::tempdir().unwrap();
    let short_enc = dir.path().join("short-enc");
    let valid_enc = dir.path().join("valid-enc");
    let missing_enc = dir.path().join("missing-enc");
    fs::write(&short_enc, "too-short\n").unwrap();
    fs::write(&valid_enc, format!("{}\n", "e".repeat(48))).unwrap();

    // No credentials or endpoint needed. An unavailable provider must never fall
    // back to the local file, even when the file is valid.
    for service in [
        "aws-kms",
        "google-kms",
        "azure-vault",
        "oracle-vault",
        "unknown",
    ] {
        let source = ("OPEN_COMPLIANCE_ENCRYPTION_SOURCE", service);
        let file = (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            valid_enc.to_str().unwrap(),
        );
        for settings in [vec![source], vec![source, file]] {
            assert_eq!(check(None, &settings).1["encryptionSecret"], "invalid");
            let (code, stdout, stderr) = run(&[], None, &settings);
            assert_ne!(code, 0);
            assert!(stdout.is_empty() && !stderr.contains(valid_enc.to_str().unwrap()));
        }
    }

    // Offline encryption secret validation: missing or < 32 bytes is invalid, >= 32 bytes is configured.
    assert_eq!(
        check(
            None,
            &[(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                missing_enc.to_str().unwrap()
            )]
        )
        .1["encryptionSecret"],
        "invalid"
    );
    assert_eq!(
        check(
            None,
            &[(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                short_enc.to_str().unwrap()
            )]
        )
        .1["encryptionSecret"],
        "invalid"
    );
    assert_eq!(
        check(
            None,
            &[(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                valid_enc.to_str().unwrap()
            )]
        )
        .1["encryptionSecret"],
        "configured"
    );

    let oidc = [
        ("OPEN_COMPLIANCE_AUTH_MODE", "oidc"),
        ("OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP", "true"),
        ("OPEN_COMPLIANCE_OIDC_ISSUER", "http://127.0.0.1:9/issuer"),
        ("OPEN_COMPLIANCE_OIDC_CLIENT_ID", "fixture-client"),
        ("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET", "fixture-secret"),
        ("OPEN_COMPLIANCE_OIDC_REQUIRED_ACR", "fixture-acr"),
    ];
    let ado_pat = "cli-ado-pat-sentinel-must-not-leak";
    let bb_tok = "cli-bb-token-sentinel-must-not-leak";
    let gl_tok = "cli-gl-token-sentinel-must-not-leak";
    let ado_file = dir.path().join("ado-pat");
    let bb_file = dir.path().join("bb-token");
    let gl_file = dir.path().join("gl-token");
    let sub_dir = dir.path().join("not-a-regular-file");
    fs::create_dir(&sub_dir).unwrap();

    let run_live = |extra: &[(&str, &str)]| -> (i32, Value) {
        let mut settings = oidc.to_vec();
        settings.extend_from_slice(extra);
        let (exit, stdout, stderr) = run(&["check-deployment", "--live"], None, &settings);
        assert!(stderr.is_empty(), "{stderr}");
        for secret in [ado_pat, bb_tok, gl_tok] {
            assert!(!stdout.contains(secret));
            assert!(!stderr.contains(secret));
        }
        (exit, serde_json::from_str(stdout.trim()).unwrap())
    };

    // Secretless Azure DevOps managed identity is valid without OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE.
    let (_, mi_report) = run_live(&[
        ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY", "true"),
    ]);
    assert_eq!(mi_report["encryptionSecret"], "disabled");
    assert_eq!(mi_report["azureDevops"], "configured");
    assert_eq!(probe(&mi_report, "azure_devops_connection")["status"], "ok");
    assert_eq!(
        probe(&mi_report, "azure_devops_connection")["code"],
        "managed_identity_configured"
    );

    // Non-regular directory or missing secret files are refused offline and in live probes.
    let (_, bad_files) = run_live(&[
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            valid_enc.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
            sub_dir.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
            bb_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
            gl_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(bad_files["azureDevops"], "invalid");
    assert_eq!(bad_files["bitbucket"], "invalid");
    assert_eq!(bad_files["gitlab"], "invalid");
    assert_eq!(
        probe(&bad_files, "azure_devops_connection")["code"],
        "credential_unreadable"
    );
    assert_eq!(
        probe(&bad_files, "bitbucket_connection")["code"],
        "token_unreadable"
    );
    assert_eq!(
        probe(&bad_files, "gitlab_connection")["code"],
        "token_unreadable"
    );

    // Valid regular secret files + valid encryption secret pass offline and live probes.
    fs::write(&ado_file, format!("{ado_pat}\n")).unwrap();
    fs::write(&bb_file, format!("{bb_tok}\n")).unwrap();
    fs::write(&gl_file, format!("{gl_tok}\n")).unwrap();
    let (_, ready) = run_live(&[
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            valid_enc.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
            ado_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
            bb_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
            gl_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(ready["encryptionSecret"], "configured");
    assert_eq!(ready["azureDevops"], "configured");
    assert_eq!(ready["bitbucket"], "configured");
    assert_eq!(ready["gitlab"], "configured");
    assert_eq!(probe(&ready, "azure_devops_connection")["status"], "ok");
    assert_eq!(probe(&ready, "bitbucket_connection")["status"], "ok");
    assert_eq!(probe(&ready, "gitlab_connection")["status"], "ok");
}

fn rsa_certificate_pem() -> String {
    open_compliance_core::test_support::rsa_certificate_pem().to_owned()
}

fn ec_certificate_pem() -> String {
    let key = KeyPair::generate().unwrap();
    let key_pem = key.serialize_pem();
    let cert_pem = CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    format!("{key_pem}{cert_pem}")
}

#[test]
fn intune_and_jamf_pro_deployment_checks_report_states_without_leaking_secrets() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/fixture", provider.local_addr().unwrap());
    drop(provider);
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let intune_secret_file = directory.path().join("intune-secret");
    let intune_cert_file = directory.path().join("intune-cert.pem");
    let jamf_secret_file = directory.path().join("jamf-pro-secret");

    let intune_secret = "cli-intune-secret-sentinel-must-not-print";
    let intune_cert_pem = rsa_certificate_pem();
    let jamf_secret = "cli-jamf-pro-secret-sentinel-must-not-print";

    let assert_no_leaks = |stdout: &str, stderr: &str| {
        assert_eq!(stderr, "");
        assert!(!stdout.contains(intune_secret));
        assert!(!stdout.contains(jamf_secret));
        for line in intune_cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty())
        {
            assert!(!stdout.contains(line));
        }
    };
    let run_live = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        let (exit, stdout, stderr) = run(&["check-deployment", "--live"], None, &settings);
        assert_no_leaks(&stdout, &stderr);
        (exit, serde_json::from_str::<Value>(&stdout).unwrap())
    };

    // Without shared OIDC sign-in, both still check their own settings: connectors no longer need it.
    let (exit, stdout, stderr) = run(
        &["check-deployment", "--live"],
        None,
        &[
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
        ],
    );
    assert_no_leaks(&stdout, &stderr);
    assert_eq!(exit, 1);
    let no_oidc: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(no_oidc["intune"], "invalid");
    assert_eq!(no_oidc["jamfPro"], "invalid");
    assert_eq!(
        probe(&no_oidc, "intune_connection")["code"],
        "tenant_id_missing"
    );
    assert_eq!(
        probe(&no_oidc, "jamf_pro_connection")["code"],
        "server_url_missing"
    );

    // Missing named settings fail offline and name the missing variable in live probes.
    let (exit, report) = run_live(&[
        ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
    ]);
    assert_eq!(exit, 1);
    assert_eq!(report["intune"], "invalid");
    assert_eq!(report["jamfPro"], "invalid");
    assert_eq!(
        probe(&report, "intune_connection")["code"],
        "tenant_id_missing"
    );
    assert!(
        probe(&report, "intune_connection")["hint"]
            .as_str()
            .unwrap()
            .contains("OPEN_COMPLIANCE_INTUNE_TENANT_ID")
    );
    assert_eq!(
        probe(&report, "jamf_pro_connection")["code"],
        "server_url_missing"
    );
    assert!(
        probe(&report, "jamf_pro_connection")["hint"]
            .as_str()
            .unwrap()
            .contains("OPEN_COMPLIANCE_JAMF_PRO_URL")
    );

    // Both Intune credential files or plain-HTTP Jamf Pro URL are refused.
    let (exit, bad_settings) = run_live(&[
        ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
            "11111111-1111-1111-1111-111111111111",
        ),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
            "22222222-2222-2222-2222-222222222222",
        ),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
            intune_secret_file.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
            intune_cert_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
            "http://northwind.jamfcloud.com",
        ),
        ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
            jamf_secret_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(exit, 1);
    assert_eq!(bad_settings["intune"], "invalid");
    assert_eq!(bad_settings["jamfPro"], "invalid");
    assert_eq!(
        probe(&bad_settings, "intune_connection")["code"],
        "multiple_credential_files"
    );
    assert_eq!(
        probe(&bad_settings, "jamf_pro_connection")["code"],
        "server_url_missing"
    );

    // Complete settings with missing or invalid credential files report invalid/unreadable.
    let full_secret = [
        ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
            "11111111-1111-1111-1111-111111111111",
        ),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
            "22222222-2222-2222-2222-222222222222",
        ),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
            intune_secret_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
            "https://northwind.jamfcloud.com",
        ),
        ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
            jamf_secret_file.to_str().unwrap(),
        ),
    ];
    let (_, missing_files) = run_live(&full_secret);
    assert_eq!(missing_files["intune"], "invalid");
    assert_eq!(missing_files["jamfPro"], "invalid");
    assert_eq!(
        probe(&missing_files, "intune_connection")["code"],
        "client_secret_unreadable"
    );
    assert_eq!(
        probe(&missing_files, "jamf_pro_connection")["code"],
        "client_secret_unreadable"
    );

    fs::write(&intune_secret_file, "   \n").unwrap();
    fs::write(&jamf_secret_file, "bad\nsecret").unwrap();
    let (_, invalid_files) = run_live(&full_secret);
    assert_eq!(invalid_files["intune"], "invalid");
    assert_eq!(invalid_files["jamfPro"], "invalid");
    assert_eq!(
        probe(&invalid_files, "intune_connection")["code"],
        "client_secret_unreadable"
    );
    assert_eq!(
        probe(&invalid_files, "jamf_pro_connection")["code"],
        "client_secret_unreadable"
    );

    // Readable valid secret files report configured offline and ok in live probes.
    fs::write(&intune_secret_file, format!("{intune_secret}\n")).unwrap();
    fs::write(&jamf_secret_file, format!("{jamf_secret}\n")).unwrap();
    let (_, configured_secret) = run_live(&full_secret);
    assert_eq!(configured_secret["intune"], "configured");
    assert_eq!(configured_secret["jamfPro"], "configured");
    assert_eq!(
        probe(&configured_secret, "intune_connection")["status"],
        "ok"
    );
    assert_eq!(
        probe(&configured_secret, "intune_connection")["code"],
        "client_secret_configured"
    );
    assert_eq!(
        probe(&configured_secret, "jamf_pro_connection")["status"],
        "ok"
    );
    assert_eq!(
        probe(&configured_secret, "jamf_pro_connection")["code"],
        "configured"
    );

    // Intune RSA certificate mode: rejects EC key, accepts RSA cert + key PEM.
    let intune_cert_only = [
        ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
            "11111111-1111-1111-1111-111111111111",
        ),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
            "22222222-2222-2222-2222-222222222222",
        ),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
            intune_cert_file.to_str().unwrap(),
        ),
    ];
    fs::write(&intune_cert_file, ec_certificate_pem()).unwrap();
    let (_, ec_cert) = run_live(&intune_cert_only);
    assert_eq!(ec_cert["intune"], "invalid");
    assert_eq!(
        probe(&ec_cert, "intune_connection")["code"],
        "client_certificate_not_rsa"
    );

    fs::write(&intune_cert_file, &intune_cert_pem).unwrap();
    let (_, rsa_cert) = run_live(&intune_cert_only);
    assert_eq!(rsa_cert["intune"], "configured");
    assert_eq!(probe(&rsa_cert, "intune_connection")["status"], "ok");
    assert_eq!(
        probe(&rsa_cert, "intune_connection")["code"],
        "client_certificate_configured"
    );
}

#[test]
fn jumpcloud_deployment_check_validates_key_file_and_live_probes_without_leaking_secrets() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/fixture", provider.local_addr().unwrap());
    drop(provider);
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("jumpcloud-api-key");
    let unreadable_file = directory.path().join("jumpcloud-unreadable-key");
    let encryption_file = directory.path().join("encryption-secret");

    let key_sentinel = "cli-jumpcloud-api-key-sentinel-must-not-print";
    let bad_key_sentinel = "cli-jumpcloud-bad-key-sentinel with spaces";
    let encryption_sentinel = "cli-jumpcloud-encryption-secret-sentinel-32bytes";
    fs::write(&encryption_file, format!("{encryption_sentinel}\n")).unwrap();

    let run_both = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        let (off_exit, off_stdout, off_stderr) = run(&["check-deployment"], None, &settings);
        let (live_exit, live_stdout, live_stderr) =
            run(&["check-deployment", "--live"], None, &settings);
        assert_eq!(off_stderr, "");
        assert_eq!(live_stderr, "");
        for output in [&off_stdout, &live_stdout] {
            for secret in [
                key_sentinel,
                "cli-jumpcloud-bad-key-sentinel",
                encryption_sentinel,
            ] {
                assert!(
                    !output.contains(secret),
                    "secret leaked into check-deployment output"
                );
            }
        }
        (
            off_exit,
            serde_json::from_str::<Value>(&off_stdout).unwrap(),
            live_exit,
            serde_json::from_str::<Value>(&live_stdout).unwrap(),
        )
    };

    // Missing API key setting fails offline and names the variable in the live probe.
    let (off_exit, offline, live_exit, live) =
        run_both(&[("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")]);
    assert_eq!((off_exit, live_exit), (1, 1));
    assert_eq!(offline["jumpcloud"], "invalid");
    assert_eq!(
        probe(&live, "jumpcloud_connection")["code"],
        "api_key_file_missing"
    );
    assert!(
        probe(&live, "jumpcloud_connection")["hint"]
            .as_str()
            .unwrap()
            .contains("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE")
    );

    // Missing encryption secret fails offline and names OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE.
    let (_, offline, _, live) = run_both(&[
        ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
            key_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(offline["jumpcloud"], "invalid");
    assert_eq!(
        probe(&live, "jumpcloud_connection")["code"],
        "encryption_secret_missing"
    );

    let full = [
        ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
            key_file.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            encryption_file.to_str().unwrap(),
        ),
    ];

    // 1. Missing API key file -> invalid offline, api_key_unreadable live.
    let (off_exit, offline, live_exit, live) = run_both(&full);
    assert_eq!((off_exit, live_exit), (1, 1));
    assert_eq!(offline["jumpcloud"], "invalid");
    assert_eq!(
        probe(&live, "jumpcloud_connection")["code"],
        "api_key_unreadable"
    );

    // 2. Unreadable API key file: directory path (always fails) and chmod 000 (when non-root).
    let (_, offline_dir, _, live_dir) = run_both(&[
        ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
            directory.path().to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            encryption_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(offline_dir["jumpcloud"], "invalid");
    assert_eq!(
        probe(&live_dir, "jumpcloud_connection")["code"],
        "api_key_unreadable"
    );

    fs::write(&unreadable_file, format!("{key_sentinel}\n")).unwrap();
    fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o000)).unwrap();
    let permission_enforced = fs::read_to_string(&unreadable_file).is_err();
    let (_, offline_perm, _, live_perm) = run_both(&[
        ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
            unreadable_file.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            encryption_file.to_str().unwrap(),
        ),
    ]);
    fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o600)).unwrap();
    if permission_enforced {
        assert_eq!(offline_perm["jumpcloud"], "invalid");
        assert_eq!(
            probe(&live_perm, "jumpcloud_connection")["code"],
            "api_key_unreadable"
        );
    }

    // 3. Invalid API key contents (empty/whitespace, spaces, control byte) -> invalid.
    for invalid_contents in ["", "   \n\t ", bad_key_sentinel, "bad\x00key\n"] {
        fs::write(&key_file, invalid_contents).unwrap();
        let (_, offline, _, live) = run_both(&full);
        assert_eq!(offline["jumpcloud"], "invalid", "{invalid_contents:?}");
        assert_eq!(
            probe(&live, "jumpcloud_connection")["code"],
            "api_key_unreadable",
            "{invalid_contents:?}"
        );
    }

    // 4. Readable valid API key -> configured offline and ok in live probes.
    fs::write(&key_file, format!("{key_sentinel}\n")).unwrap();
    let (_, offline, _, live) = run_both(&full);
    assert_eq!(offline["jumpcloud"], "configured");
    assert_eq!(probe(&live, "jumpcloud_connection")["status"], "ok");
    assert_eq!(probe(&live, "jumpcloud_connection")["code"], "configured");
}

#[test]
fn platform_connectors_deployment_checks_report_states_without_leaking_secrets() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/fixture", provider.local_addr().unwrap());
    drop(provider);
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let supabase_file = directory.path().join("supabase-token");
    let vercel_file = directory.path().join("vercel-token");
    let cloudflare_file = directory.path().join("cloudflare-token");
    let netlify_file = directory.path().join("netlify-token");
    let unreadable_dir = directory.path().join("token-as-dir");
    fs::create_dir(&unreadable_dir).unwrap();

    let supabase_secret = "cli-supabase-pat-sentinel-must-not-print";
    let vercel_secret = "cli-vercel-token-sentinel-must-not-print";
    let cloudflare_secret = "cli-cloudflare-token-sentinel-must-not-print";
    let netlify_secret = "cli-netlify-pat-sentinel-must-not-print";
    let sentinels = [
        supabase_secret,
        vercel_secret,
        cloudflare_secret,
        netlify_secret,
    ];
    let providers = ["supabase", "vercel", "cloudflare", "netlify"];

    let run_offline = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        let (exit, stdout, stderr) = run(&["check-deployment"], None, &settings);
        assert_eq!(stderr, "");
        assert_eq!(stdout.lines().count(), 1);
        for secret in sentinels {
            assert!(!stdout.contains(secret), "secret leaked on stdout");
            assert!(!stderr.contains(secret), "secret leaked on stderr");
        }
        (exit, serde_json::from_str::<Value>(&stdout).unwrap())
    };

    // Unset platform connector env vars report disabled.
    let (_, disabled) = run_offline(&[]);
    for key in providers {
        assert_eq!(disabled[key], "disabled", "{key}: disabled");
    }

    // Partial env vars (missing target ID / token file) report invalid.
    let (exit, partial_workspace_only) = run_offline(&[
        ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
    ]);
    assert_eq!(exit, 1);
    for key in providers {
        assert_eq!(
            partial_workspace_only[key], "invalid",
            "{key}: workspace only"
        );
    }

    let (exit, missing_token_env) = run_offline(&[
        ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
        ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
        ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
            "0123456789abcdef0123456789abcdef",
        ),
        ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
    ]);
    assert_eq!(exit, 1);
    for key in providers {
        assert_eq!(
            missing_token_env[key], "invalid",
            "{key}: missing token env"
        );
    }

    let full = [
        ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
        (
            "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
            supabase_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
        (
            "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
            vercel_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
            "0123456789abcdef0123456789abcdef",
        ),
        (
            "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
            cloudflare_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
        (
            "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
            netlify_file.to_str().unwrap(),
        ),
    ];

    // Missing token files report invalid.
    let (exit, missing_files) = run_offline(&full);
    assert_eq!(exit, 1);
    for key in providers {
        assert_eq!(missing_files[key], "invalid", "{key}: missing file");
    }

    // Token file paths pointing to directories (unreadable) report invalid.
    let dir_path = unreadable_dir.to_str().unwrap();
    let (exit, dir_targets) = run_offline(&[
        ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
        ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", dir_path),
        ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
        ("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE", dir_path),
        ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
            "0123456789abcdef0123456789abcdef",
        ),
        ("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE", dir_path),
        ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
        ("OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE", dir_path),
    ]);
    assert_eq!(exit, 1);
    for key in providers {
        assert_eq!(dir_targets[key], "invalid", "{key}: directory path");
    }

    // Empty and whitespace-only token files report invalid.
    for (case, content) in [("empty", ""), ("whitespace", "  \t\r\n")] {
        for path in [
            &supabase_file,
            &vercel_file,
            &cloudflare_file,
            &netlify_file,
        ] {
            fs::write(path, content).unwrap();
        }
        let (exit, report) = run_offline(&full);
        assert_eq!(exit, 1);
        for key in providers {
            assert_eq!(report[key], "invalid", "{key}: {case}");
        }
    }

    // Invalid token contents (control characters / embedded newlines / non-UTF-8) report invalid
    // without leaking any token material.
    for (path, secret) in [
        (&supabase_file, supabase_secret),
        (&vercel_file, vercel_secret),
        (&cloudflare_file, cloudflare_secret),
        (&netlify_file, netlify_secret),
    ] {
        fs::write(path, format!("{secret}\x07bad\n")).unwrap();
    }
    let (exit, control_chars) = run_offline(&full);
    assert_eq!(exit, 1);
    for key in providers {
        assert_eq!(control_chars[key], "invalid", "{key}: control char");
    }

    for path in [
        &supabase_file,
        &vercel_file,
        &cloudflare_file,
        &netlify_file,
    ] {
        fs::write(path, [0xffu8, 0xfe, 0x00]).unwrap();
    }
    let (exit, non_utf8) = run_offline(&full);
    assert_eq!(exit, 1);
    for key in providers {
        assert_eq!(non_utf8[key], "invalid", "{key}: non-utf8");
    }

    // Unreadable permissions (0o000) report invalid when enforced by the OS user.
    let valid_files = [
        ("supabase", &supabase_file, format!("{supabase_secret}\n")),
        ("vercel", &vercel_file, format!("{vercel_secret}\r\n")),
        (
            "cloudflare",
            &cloudflare_file,
            format!("  {cloudflare_secret}\n"),
        ),
        ("netlify", &netlify_file, format!("{netlify_secret}\n")),
    ];
    for (_, path, content) in &valid_files {
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    }
    let readable_anyway = fs::read_to_string(&supabase_file).is_ok();
    let (_, chmod_report) = run_offline(&full);
    for (_, path, _) in &valid_files {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    if !readable_anyway {
        for key in providers {
            assert_eq!(chmod_report[key], "invalid", "{key}: unreadable 0o000");
        }
    }

    // Valid token files (including trailing LF/CRLF whitespace) report configured without leaking
    // any token material.
    let (_, configured) = run_offline(&full);
    for key in providers {
        assert_eq!(configured[key], "configured", "{key}: configured");
    }

    // The server accepts the same credentials with built-in sign-in.
    let (exit, preview_stdout, preview_stderr) = run(&["check-deployment"], None, &full);
    assert_eq!(exit, 1);
    assert_eq!(preview_stderr, "");
    for secret in sentinels {
        assert!(!preview_stdout.contains(secret));
    }
    let preview: Value = serde_json::from_str(&preview_stdout).unwrap();
    for key in providers {
        assert_eq!(preview[key], "configured", "{key}: preview without OIDC");
    }

    // Each platform connector is wired independently in deployment_check::inspect().
    for (target_key, target_path, valid_content) in &valid_files {
        fs::write(target_path, "").unwrap();
        let (exit, report) = run_offline(&full);
        assert_eq!(exit, 1);
        for key in providers {
            let expected = if key == *target_key {
                "invalid"
            } else {
                "configured"
            };
            assert_eq!(report[key], expected, "isolating {target_key} broke {key}");
        }
        fs::write(target_path, valid_content).unwrap();
    }
}

#[test]
fn render_digitalocean_and_mongodb_atlas_offline_checks_validate_secret_files() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/fixture", provider.local_addr().unwrap());
    drop(provider);
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();

    let encryption_file = directory.path().join("encryption-secret");
    fs::write(&encryption_file, format!("{}\n", "k".repeat(40))).unwrap();

    let render_file = directory.path().join("render-token");
    let render_org_file = directory.path().join("render-org-audit-token");
    let do_file = directory.path().join("do-token");
    let atlas_file = directory.path().join("atlas-secret");
    let subdir = directory.path().join("not-a-file");
    fs::create_dir(&subdir).unwrap();

    let render_secret = "rnd_cli-render-token-sentinel-must-not-print";
    let render_org_secret = "rnd_cli-render-org-sentinel-must-not-print";
    let do_secret = "dop_v1_cli-digitalocean-sentinel-must-not-print";
    let atlas_secret = "cli-atlas-secret-sentinel-must-not-print";

    let run_offline = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        let (exit, stdout, stderr) = run(&["check-deployment"], None, &settings);
        assert_eq!(stderr, "");
        for secret in [render_secret, render_org_secret, do_secret, atlas_secret] {
            assert!(!stdout.contains(secret));
        }
        (exit, serde_json::from_str::<Value>(&stdout).unwrap())
    };

    // Missing token/secret files and missing encryption secret report invalid.
    let (exit, missing_files) = run_offline(&[
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE", "northwind"),
    ]);
    assert_eq!(exit, 1);
    assert_eq!(missing_files["render"], "invalid");
    assert_eq!(missing_files["digitalocean"], "invalid");
    assert_eq!(missing_files["mongodbAtlas"], "invalid");

    // Missing files on disk report invalid even when OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is set.
    let full = [
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            encryption_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            render_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_ORG_ID", "org-northwind"),
        (
            "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
            render_org_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
            do_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID",
            "507f1f77bcf86cd799439011",
        ),
        (
            "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID",
            "sa-client-northwind",
        ),
        (
            "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
            atlas_file.to_str().unwrap(),
        ),
    ];
    let (_, missing_on_disk) = run_offline(&full);
    assert_eq!(missing_on_disk["render"], "invalid");
    assert_eq!(missing_on_disk["digitalocean"], "invalid");
    assert_eq!(missing_on_disk["mongodbAtlas"], "invalid");

    // Non-regular files (directory) are refused.
    let (_, non_regular) = run_offline(&[
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            encryption_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            subdir.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
            subdir.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
            subdir.to_str().unwrap(),
        ),
    ]);
    assert_eq!(non_regular["render"], "invalid");
    assert_eq!(non_regular["digitalocean"], "invalid");
    assert_eq!(non_regular["mongodbAtlas"], "invalid");

    // Invalid/multiline credential file contents report invalid.
    fs::write(&render_file, "bad\ntoken\n").unwrap();
    fs::write(&render_org_file, "bad\ntoken\n").unwrap();
    fs::write(&do_file, "bad\ntoken\n").unwrap();
    fs::write(&atlas_file, "   \n").unwrap();
    let (_, invalid_contents) = run_offline(&full);
    assert_eq!(invalid_contents["render"], "invalid");
    assert_eq!(invalid_contents["digitalocean"], "invalid");
    assert_eq!(invalid_contents["mongodbAtlas"], "invalid");

    // Valid regular secret files report configured offline (with zero network calls).
    fs::write(&render_file, format!("{render_secret}\n")).unwrap();
    fs::write(&render_org_file, format!("{render_org_secret}\n")).unwrap();
    fs::write(&do_file, format!("{do_secret}\n")).unwrap();
    fs::write(&atlas_file, format!("{atlas_secret}\n")).unwrap();
    let (_, configured) = run_offline(&full);
    assert_eq!(configured["render"], "configured");
    assert_eq!(configured["digitalocean"], "configured");
    assert_eq!(configured["mongodbAtlas"], "configured");

    // Unreadable file (chmod 000) reports invalid when process enforces permissions.
    fs::set_permissions(&render_file, fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = fs::read_to_string(&render_file).is_ok();
    let (_, unreadable) = run_offline(&full);
    fs::set_permissions(&render_file, fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_eq!(unreadable["render"], "invalid");
    }

    // Atlas clientId containing ':' (RFC 7617 section 2) and Render unpaired orgId report invalid.
    let (_, bad_ids) = run_offline(&[
        (
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            encryption_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            render_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_ORG_ID", "org-without-token"),
        ("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID", "bad:client-id"),
        (
            "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
            atlas_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(bad_ids["render"], "invalid");
    assert_eq!(bad_ids["mongodbAtlas"], "invalid");
}

#[test]
fn kandji_deployment_checks_report_states_without_leaking_token() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/fixture", provider.local_addr().unwrap());
    drop(provider);
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let token_file = directory.path().join("kandji-api-token");
    let token_sentinel = "cli-kandji-token-sentinel-must-not-print";

    let assert_no_leaks = |stdout: &str, stderr: &str| {
        assert_eq!(stderr, "");
        assert!(!stdout.contains(token_sentinel));
    };
    let run_live = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        let (exit, stdout, stderr) = run(&["check-deployment", "--live"], None, &settings);
        assert_no_leaks(&stdout, &stderr);
        (exit, serde_json::from_str::<Value>(&stdout).unwrap())
    };

    // Missing URL fails offline and names OPEN_COMPLIANCE_KANDJI_URL in live probe.
    let (exit, report) = run_live(&[("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind")]);
    assert_eq!(exit, 1);
    assert_eq!(report["kandji"], "invalid");
    assert_eq!(
        probe(&report, "kandji_connection")["code"],
        "api_url_missing"
    );
    assert!(
        probe(&report, "kandji_connection")["hint"]
            .as_str()
            .unwrap()
            .contains("OPEN_COMPLIANCE_KANDJI_URL")
    );

    // Non-official URL is rejected.
    let (exit, bad_url) = run_live(&[
        ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_KANDJI_URL", "https://evil.example.com"),
        (
            "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
            token_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(exit, 1);
    assert_eq!(bad_url["kandji"], "invalid");
    assert_eq!(
        probe(&bad_url, "kandji_connection")["code"],
        "api_url_missing"
    );

    // Complete settings with missing file -> invalid / api_token_unreadable.
    let full = [
        ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_KANDJI_URL",
            "https://northwind.api.kandji.io",
        ),
        (
            "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
            token_file.to_str().unwrap(),
        ),
    ];
    let (_, missing_file) = run_live(&full);
    assert_eq!(missing_file["kandji"], "invalid");
    assert_eq!(
        probe(&missing_file, "kandji_connection")["code"],
        "api_token_unreadable"
    );

    // Valid regular token file -> configured offline and ok live without leaking token.
    fs::write(&token_file, format!("{token_sentinel}\n")).unwrap();
    let (_, configured) = run_live(&full);
    assert_eq!(configured["kandji"], "configured");
    assert_eq!(probe(&configured, "kandji_connection")["status"], "ok");
    assert_eq!(
        probe(&configured, "kandji_connection")["code"],
        "configured"
    );
}

#[test]
fn knowbe4_offline_check_validates_settings_and_api_key_file_without_leaking_secret() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/fixture", provider.local_addr().unwrap());
    drop(provider);
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("knowbe4-reporting-api-key");
    let secret = "cli-knowbe4-reporting-token-sentinel-must-not-print";

    let run_offline = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        let (exit, stdout, stderr) = run(&["check-deployment"], None, &settings);
        assert_eq!(stderr, "");
        assert!(!stdout.contains(secret));
        (exit, serde_json::from_str::<Value>(&stdout).unwrap())
    };

    let full = [
        ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
            "https://us.api.knowbe4.com",
        ),
        (
            "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
            key_file.to_str().unwrap(),
        ),
    ];

    // Missing file on disk -> invalid.
    assert_eq!(run_offline(&full).1["knowbe4"], "invalid");

    // Non-official region URL -> invalid even when file exists.
    fs::write(&key_file, format!("{secret}\n")).unwrap();
    assert_eq!(
        run_offline(&[
            ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_KNOWBE4_BASE_URL", "https://evil.example"),
            (
                "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ])
        .1["knowbe4"],
        "invalid"
    );

    // Blank/multiline file -> invalid.
    fs::write(&key_file, "line1\nline2\n").unwrap();
    assert_eq!(run_offline(&full).1["knowbe4"], "invalid");

    // Valid file + OIDC -> configured, zero secret leak.
    fs::write(&key_file, format!("{secret}\n")).unwrap();
    assert_eq!(run_offline(&full).1["knowbe4"], "configured");

    // Valid file with built-in sign-in -> configured.
    let (exit, stdout, stderr) = run(&["check-deployment"], None, &full);
    assert_eq!(exit, 1);
    assert_eq!(stderr, "");
    assert!(!stdout.contains(secret));
    let preview: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(preview["knowbe4"], "configured");
}

#[test]
fn offline_check_allows_multiple_hr_connectors_for_same_and_distinct_workspaces() {
    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/fixture", provider.local_addr().unwrap());
    let store = tempfile::tempdir().unwrap();
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let secrets = tempfile::tempdir().unwrap();
    let rip_file = secrets.path().join("rippling-token");
    let bhr_file = secrets.path().join("bamboohr-key");
    let deel_file = secrets.path().join("deel-token");
    fs::write(&rip_file, "rippling-fixture-token\n").unwrap();
    fs::write(&bhr_file, "bamboohr-fixture-key\n").unwrap();
    fs::write(&deel_file, "deel-fixture-token\n").unwrap();

    let run_offline = |extra: &[(&str, &str)]| {
        let mut settings = oidc_settings(&issuer, store.path().to_str().unwrap(), "fixture-acr");
        settings.extend_from_slice(extra);
        check(None, &settings)
    };

    // Single HR provider is configured.
    let (_, single) = run_offline(&[
        ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
        (
            "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
            bhr_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(single["bamboohr"], "configured");
    assert_eq!(single["rippling"], "disabled");
    assert_eq!(single["deel"], "disabled");

    // Two HR providers for the same workspace both probe cleanly as configured.
    let (_, combined) = run_offline(&[
        ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
        (
            "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
            bhr_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
            deel_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(combined["bamboohr"], "configured");
    assert_eq!(combined["deel"], "configured");
    assert_eq!(combined["rippling"], "disabled");

    // Distinct workspaces in one deployment remain configured.
    let (_, distinct) = run_offline(&[
        ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "ws-a"),
        (
            "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
            rip_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "ws-b"),
        ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
        (
            "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
            bhr_file.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "ws-c"),
        (
            "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
            deel_file.to_str().unwrap(),
        ),
    ]);
    assert_eq!(distinct["rippling"], "configured");
    assert_eq!(distinct["bamboohr"], "configured");
    assert_eq!(distinct["deel"], "configured");
}

#[test]
fn invalid_connector_response_max_bytes_stops_server_startup() {
    for bad in ["0", "-10", "abc", " 1024"] {
        let output = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
            .env_clear()
            .env("OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES", bad)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "expected startup failure for OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES={bad:?}"
        );
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert!(
            stderr.contains("OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES"),
            "stderr should name the invalid setting for {bad:?}: {stderr}"
        );
    }
}
