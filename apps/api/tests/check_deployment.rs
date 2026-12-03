use std::{fs, net::TcpListener, os::unix::fs::PermissionsExt, process::Command};

use serde_json::{Value, json};
use sqlx::{PgPool, migrate::Migrate};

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
    assert_eq!(
        check(None, &[]),
        (
            1,
            json!({
                "access":"valid","authentication":"preview","github":"disabled","googleWorkspace":"disabled",
                "prowler":"disabled","dueSoonWindow":"disabled","evidenceStore":"disabled","database":"unavailable"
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
            "access":"invalid","authentication":"not_checked","github":"not_checked","googleWorkspace":"not_checked",
            "prowler":"disabled","dueSoonWindow":"disabled","evidenceStore":"invalid","database":"unavailable"
        })
    );
    assert_eq!(
        check(None, &[("PUBLIC_DEMO", "true")]).1["access"],
        "invalid"
    );
    assert_eq!(
        check(None, &[("APPROVAL_EXAMPLE", "true")]).1["authentication"],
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
            "access":"valid","authentication":"oidc_configured","github":"disabled","googleWorkspace":"disabled",
            "prowler":"disabled","dueSoonWindow":"disabled","evidenceStore":"configured","database":"unavailable"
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
    let pool = PgPool::connect(&url).await.unwrap();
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

    let migrations = sqlx::migrate!();
    let mut conn = pool.acquire().await.unwrap();
    conn.ensure_migrations_table().await.unwrap();
    read("empty", 1);
    assert_eq!(ledger(&pool).await, Value::Null);
    conn.apply(migrations.iter().next().unwrap()).await.unwrap();
    let pending = ledger(&pool).await;
    let pending_schema = schema(&pool).await;
    read("pending", 1);
    assert_eq!(ledger(&pool).await, pending);
    assert_eq!(schema(&pool).await, pending_schema);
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
