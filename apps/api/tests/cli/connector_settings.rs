//! A connector whose settings the server refuses leaves the server running: the built binary
//! starts, answers its readiness check, and logs which connector is off and why, without the
//! connector's secret or its secret file's path. Shared sign-in is configured, so the refusal
//! comes from the connector's own settings and not from missing sign-in.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use open_compliance_anthropic::anthropic;
use open_compliance_auth0::auth0;
use open_compliance_clerk::clerk;
use open_compliance_cloudflare::cloudflare::{self, test_support::FakeCloudflare};
use open_compliance_confluence::confluence;
use open_compliance_connectors::token_account::{
    Connector, TokenAccount,
    test_support::{OwnAccounts, client_id, paired_with, run_due_once, serve},
};
use open_compliance_core::scratch_database::ScratchDatabase;
use open_compliance_datadog::datadog;
use open_compliance_doppler::doppler;
use open_compliance_hetzner::hetzner;
use open_compliance_hibob::hibob;
use open_compliance_hr::{bamboohr, deel, rippling};
use open_compliance_kandji::kandji;
use open_compliance_knowbe4::knowbe4;
use open_compliance_netlify::netlify::{self, test_support::FakeNetlify};
use open_compliance_notion::notion;
use open_compliance_onepassword::onepassword;
use open_compliance_openai::openai;
use open_compliance_personio::personio;
use open_compliance_posthog::posthog;
use open_compliance_sentry::sentry;
use open_compliance_snowflake::snowflake;
use open_compliance_sophos_central::sophos_central;
use open_compliance_supabase::supabase::{self, test_support::FakeSupabase};
use open_compliance_tailscale::tailscale;
use open_compliance_terraform::terraform;
use open_compliance_vercel::vercel::{self, test_support::FakeVercel};
use open_compliance_zendesk::zendesk;
use serde_json::{Value, json};
use url::Url;

use super::check_deployment::{issuer, oidc_settings};

const TEST_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const STARTUP_BOUND: Duration = Duration::from_secs(90);

struct Boot {
    ready: bool,
    still_running: bool,
    log: String,
}

impl Boot {
    /// The one log line that says a connector's settings were refused.
    fn refusal(&self) -> &str {
        self.log
            .lines()
            .find(|line| line.contains("settings were refused"))
            .unwrap_or_else(|| panic!("no log line names a refused connector: {}", self.log))
    }

    fn assert_stayed_up(&self) {
        assert!(
            self.ready && self.still_running,
            "the server did not stay up: {}",
            self.log
        );
    }
}

/// The address the server logged once it listened. The server picks its own free port: a port
/// chosen for it beforehand could go to another test, which would then get the readiness checks.
fn listening_address(log: &Path) -> Option<String> {
    let log = fs::read_to_string(log).unwrap();
    let (_, address) = log.split_once(" Listening address=")?;
    Some(address.split_once('\n')?.0.to_owned())
}

/// Starts the built server on `database` with shared sign-in and `connector` settings, waits for
/// its readiness check, stops it and returns what it logged.
async fn boot(database: &Url, directory: &Path, name: &str, connector: &[(&str, &str)]) -> Boot {
    let provider = issuer(&["fixture-acr"]).await;
    let store = directory.join(format!("{name}-evidence"));
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let log = directory.join(format!("{name}.log"));

    let mut server = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
        .env_clear()
        .env("DATABASE_URL", database.as_str())
        .env("APP_BIND", "127.0.0.1:0")
        .envs(oidc_settings(
            &provider.base,
            store.to_str().unwrap(),
            "fixture-acr",
        ))
        .envs(connector.iter().copied())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let ready = loop {
        if server.try_wait().unwrap().is_some() {
            break false;
        }
        let healthy = listening_address(&log).is_some_and(|bind| {
            Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
                .arg("healthcheck")
                .env_clear()
                .env("APP_BIND", bind)
                .output()
                .unwrap()
                .status
                .success()
        });
        if healthy || started.elapsed() > STARTUP_BOUND {
            break healthy;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let still_running = server.try_wait().unwrap().is_none();
    let _ = server.kill();
    let _ = server.wait();
    Boot {
        ready,
        still_running,
        log: fs::read_to_string(&log).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_refused_connector_setting_leaves_the_server_running_and_names_the_connector() {
    let base = Url::parse(&std::env::var(TEST_DATABASE).unwrap()).unwrap();
    let admin = base.clone();
    ScratchDatabase::run_with_options(
        ScratchDatabase::migrated(admin.as_str(), &open_compliance_migrations::MIGRATOR),
        "ian757_refused",
        2,
        |pool, options| async move {
            let mut database = base;
            database.set_path(&format!("/{}", options.get_database().unwrap()));
            let temp = tempfile::tempdir().unwrap();
            let sentinel = "ian757-token-sentinel-must-not-leak";
            let secrets = temp.path().join(sentinel);
            fs::create_dir(&secrets).unwrap();

            // Supabase reads its token file at run time, so the file's content and path never
            // reach the refusal of another of its settings: the organization slug is missing.
            let supabase_token = secrets.join("supabase-token");
            fs::write(&supabase_token, format!("{sentinel}\n")).unwrap();
            fs::set_permissions(&supabase_token, fs::Permissions::from_mode(0o600)).unwrap();
            let supabase = boot(
                &database,
                temp.path(),
                "supabase",
                &[
                    ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
                        supabase_token.to_str().unwrap(),
                    ),
                ],
            )
            .await;
            supabase.assert_stayed_up();
            let refusal = supabase.refusal();
            assert!(refusal.contains("WARN"), "{refusal}");
            assert!(refusal.contains("connector=Supabase "), "{refusal}");
            assert!(
                refusal.contains("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG"),
                "{refusal}"
            );
            assert!(!supabase.log.contains(sentinel), "{}", supabase.log);

            // DigitalOcean reads its token file when the server starts: a file it cannot use
            // turns DigitalOcean off, the log names the setting, never the file, and the server
            // stays up.
            let digitalocean_token = secrets.join("digitalocean-token");
            let digitalocean = boot(
                &database,
                temp.path(),
                "digitalocean",
                &[
                    ("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
                        digitalocean_token.to_str().unwrap(),
                    ),
                ],
            )
            .await;
            digitalocean.assert_stayed_up();
            let refusal = digitalocean.refusal();
            assert!(refusal.contains("WARN"), "{refusal}");
            assert!(refusal.contains("connector=DigitalOcean "), "{refusal}");
            assert!(
                refusal.contains("OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE"),
                "{refusal}"
            );
            assert!(!digitalocean.log.contains(sentinel), "{}", digitalocean.log);
            shared_installation_controls(&pool).await;
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_refused_tenable_vm_or_qualys_vmdr_setting_leaves_the_server_running() {
    let base = Url::parse(&std::env::var(TEST_DATABASE).unwrap()).unwrap();
    let admin = base.clone();
    ScratchDatabase::run_with_options(
        ScratchDatabase::migrated(admin.as_str(), &open_compliance_migrations::MIGRATOR),
        "ian560_refused",
        2,
        |_pool, options| async move {
            let mut database = base;
            database.set_path(&format!("/{}", options.get_database().unwrap()));
            let temp = tempfile::tempdir().unwrap();
            let sentinel = "ian560-secret-sentinel-must-not-leak";
            let secrets = temp.path().join(sentinel);
            fs::create_dir(&secrets).unwrap();

            let tenable_access = secrets.join("tenable-access");
            let tenable_secret = secrets.join("tenable-secret");
            for path in [&tenable_access, &tenable_secret] {
                fs::write(path, format!("{sentinel}\n")).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let tenable = boot(
                &database,
                temp.path(),
                "tenable-vm",
                &[
                    ("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT", "evilcloud"),
                    (
                        "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
                        tenable_access.to_str().unwrap(),
                    ),
                    (
                        "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
                        tenable_secret.to_str().unwrap(),
                    ),
                ],
            )
            .await;
            tenable.assert_stayed_up();
            let refusal = tenable.refusal();
            assert!(refusal.contains("WARN"), "{refusal}");
            assert!(refusal.contains("connector=\"Tenable VM\" "), "{refusal}");
            assert!(
                refusal.contains("OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT"),
                "{refusal}"
            );
            assert!(!tenable.log.contains(sentinel), "{}", tenable.log);

            let qualys_user = secrets.join("qualys-user");
            let qualys_pass = secrets.join("qualys-pass");
            for path in [&qualys_user, &qualys_pass] {
                fs::write(path, format!("{sentinel}\n")).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let qualys = boot(
                &database,
                temp.path(),
                "qualys-vmdr",
                &[
                    ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "XX9"),
                    (
                        "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                        qualys_user.to_str().unwrap(),
                    ),
                    (
                        "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                        qualys_pass.to_str().unwrap(),
                    ),
                ],
            )
            .await;
            qualys.assert_stayed_up();
            let refusal = qualys.refusal();
            assert!(refusal.contains("WARN"), "{refusal}");
            assert!(refusal.contains("connector=\"Qualys VMDR\" "), "{refusal}");
            assert!(
                refusal.contains("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM"),
                "{refusal}"
            );
            assert!(!qualys.log.contains(sentinel), "{}", qualys.log);
        },
    )
    .await;
}

/// Two workspaces and the installation each keep one set of the same connector's settings. Leaves
/// both workspaces' sets saved and turned off.
async fn workspaces_keep_their_own_settings(pool: &sqlx::PgPool) {
    use open_compliance_connectors::{
        connector_contract::Provider,
        saved_settings::{self, Change, Scope},
    };
    use open_compliance_core::{
        access,
        server_secret::{EncryptionSecret, Purpose},
    };
    use serde_json::Value;

    const SITE: &str = "OPEN_COMPLIANCE_DATADOG_SITE";
    const KEY: &str = "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE";
    let provider = Provider::Datadog;
    let connector = saved_settings::connection(provider).unwrap();
    let secret = EncryptionSecret::from_bytes(&[7; 32]);
    let (acme, globex) = (Scope::Workspace("acme"), Scope::Workspace("globex"));
    let save = |workspace: &'static str, changes: Vec<(String, Change)>| {
        let scope = Scope::Workspace(workspace);
        let rows = saved_settings::validate(scope, connector, &changes, Some(&secret)).unwrap();
        async move {
            let mut tx = pool.begin().await.unwrap();
            saved_settings::save(&mut tx, scope, connector, workspace, "fixture", rows)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };
    let switch = |scope, on| async move {
        let mut tx = pool.begin().await.unwrap();
        let changed = saved_settings::switch(&mut tx, scope, provider, on, "fixture")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        changed
    };
    let off = |scope| async move {
        saved_settings::turned_off(pool, scope, provider)
            .await
            .unwrap()
    };
    let site = |scope| async move {
        saved_settings::current(pool, scope, connector)
            .await
            .unwrap()
            .into_iter()
            .find(|field| field.field.key == SITE)
            .unwrap()
            .value
    };
    // Every row but acme's own.
    let others = || async {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(s ORDER BY setting, workspace_id) FROM connector_settings s
                  WHERE workspace_id IS DISTINCT FROM 'acme'),
                (SELECT jsonb_agg(t ORDER BY provider, workspace_id) FROM connector_switches t
                  WHERE workspace_id IS DISTINCT FROM 'acme'),
                (SELECT jsonb_agg(a ORDER BY workspace_id) FROM connector_account_identities a
                  WHERE workspace_id IS DISTINCT FROM 'acme'))",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    };
    let set = |site: &str, key: String| {
        vec![
            (SITE.to_owned(), Change::Set(site.into())),
            (KEY.to_owned(), Change::Set(key)),
        ]
    };

    // Without a set of its own a workspace has none: it never reads the installation's.
    assert_eq!(site(globex).await, None);
    let globex_key = access::random_token().unwrap();
    save("globex", set("us5.datadoghq.com", globex_key.clone())).await;
    assert!(switch(globex, false).await);
    let before = others().await;
    assert_eq!(site(acme).await, None);

    // Saving twice replaces acme's own rows only, as do turning the connector off and on.
    for _ in 0..2 {
        save("acme", set("datadoghq.eu", access::random_token().unwrap())).await;
    }
    assert!(!off(acme).await);
    assert!(switch(acme, false).await);
    assert!(!switch(acme, false).await);
    assert!(off(acme).await);
    assert!(switch(acme, true).await);
    assert!(others().await == before);
    assert_eq!(site(acme).await.as_deref(), Some("datadoghq.eu"));
    assert_eq!(site(globex).await.as_deref(), Some("us5.datadoghq.com"));
    assert_eq!(
        site(Scope::Installation).await.as_deref(),
        Some("datadoghq.com")
    );
    assert!(off(globex).await && !off(Scope::Installation).await);

    // Globex's saved key opens for globex alone.
    let sealed: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_value FROM connector_settings
          WHERE workspace_id = 'globex' AND provider = 'datadog' AND setting = $1",
    )
    .bind(KEY)
    .fetch_one(pool)
    .await
    .unwrap();
    for (scope, opens) in [(globex, true), (acme, false), (Scope::Installation, false)] {
        assert_eq!(
            secret
                .open_for(
                    Purpose::ConnectorSetting,
                    &saved_settings::aad(scope, provider, KEY),
                    &sealed,
                    |plain| (plain == globex_key.as_bytes()).then_some(()),
                )
                .is_some(),
            opens
        );
    }

    // Forgetting acme's settings leaves every other row.
    save(
        "acme",
        vec![(SITE.into(), Change::Clear), (KEY.into(), Change::Clear)],
    )
    .await;
    assert_eq!(site(acme).await, None);
    assert!(others().await == before);
    save("acme", set("datadoghq.eu", access::random_token().unwrap())).await;
    assert!(switch(acme, false).await);
}

/// A server that hosts several workspaces, with the connector configuration and encryption secret
/// `layer` adds.
fn shared_server(
    pool: &sqlx::PgPool,
    layer: impl Fn(axum::Router) -> axum::Router,
) -> axum::Router {
    use open_compliance_core::{AppState, access::AccessPolicy};

    let mut policy = AccessPolicy::new(SHARED_ORIGIN, false, false).unwrap();
    policy.multi_workspace = true;
    layer(open_compliance_api::app(
        AppState {
            pool: pool.clone(),
            access: policy,
            evidence_store: None,
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    ))
}

const SHARED_ORIGIN: &str = "http://127.0.0.1:3000";

/// An administrator of one workspace on a shared server, on the routes of one connector.
struct Admin {
    app: axum::Router,
    session: String,
    connector: &'static str,
    /// The settings of a token and of the secret that goes with it, for a provider that takes a
    /// pair: a save of the token alone also sends the other.
    pair: Option<(&'static str, &'static str)>,
}

impl Admin {
    async fn sign_in(
        pool: &sqlx::PgPool,
        app: &axum::Router,
        connector: &'static str,
        workspace: &str,
        member: &str,
    ) -> Self {
        use open_compliance_core::access::{self, Role};

        let mut tx = pool.begin().await.unwrap();
        access::grant(&mut tx, workspace, member, Role::Operator, None)
            .await
            .unwrap();
        let session = access::open_preview_session(&mut tx, workspace, member)
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        Self {
            app: app.clone(),
            session,
            connector,
            pair: None,
        }
    }

    async fn call(&self, method: &str, action: &str, body: Value) -> (StatusCode, Value) {
        let path = format!("/api/connectors/{action}");
        self.request(method, &path, body).await
    }

    /// Whether an access review in this workspace can take the connector's accounts.
    async fn reviewable(&self) -> bool {
        let (status, body) = self
            .request("GET", "/api/access-reviews/sources", json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let sources = body["providers"].as_array().unwrap();
        sources.iter().any(|provider| provider == self.connector)
    }

    async fn request(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        use axum::{
            body::{Body, to_bytes},
            http::{Request, header},
        };
        use tower::ServiceExt;

        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::ORIGIN, SHARED_ORIGIN)
                    .header(
                        header::COOKIE,
                        format!("oc_loopback_session={}", self.session),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn on_connector(&self, method: &str, action: &str, body: Value) -> (StatusCode, Value) {
        let action = format!("{}/{action}", self.connector.replace('_', "-"));
        self.call(method, &action, body).await
    }

    /// The settings routes name the connector by its provider ID, which joins words with `_`.
    async fn on_settings(&self, method: &str, action: &str, body: Value) -> (StatusCode, Value) {
        let action = format!("{}/{action}", self.connector.replace('-', "_"));
        self.call(method, &action, body).await
    }

    /// Disconnects or reconnects the connector, as the Connectors screen does.
    async fn on_inventory(&self, action: &str) -> (StatusCode, Value) {
        let action = format!("inventory/{}/{action}", self.connector.replace('-', "_"));
        self.call("POST", &action, json!({})).await
    }

    async fn read(&self) -> Value {
        let (status, body) = self
            .call("GET", &self.connector.replace('_', "-"), json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn connect(&self) -> (StatusCode, Value) {
        self.on_connector("POST", "connect", json!({})).await
    }

    /// Saves or removes settings; no answer shows a value saved as a secret.
    async fn save(&self, changes: &[(&str, Option<&str>)], replace: bool) -> (StatusCode, Value) {
        let names = |name| changes.iter().find(|(key, _)| *key == name);
        let second = self.pair.and_then(|(token, second)| {
            let (_, token) = names(token).filter(|_| names(second).is_none())?;
            Some((second, token.map(paired_with)))
        });
        let mut changes = changes.to_vec();
        changes.extend(second.iter().map(|(key, value)| (*key, value.as_deref())));
        let listed: Vec<_> = changes
            .iter()
            .map(|(key, value)| json!({"key": key, "value": value}))
            .collect();
        let body = json!({"replace": replace, "changes": listed});
        let (status, body) = self.on_settings("PUT", "settings", body).await;
        for secret in changes
            .iter()
            .filter(|(key, _)| key.ends_with("_FILE"))
            .filter_map(|(_, value)| *value)
        {
            assert!(!body.to_string().contains(secret));
        }
        (status, body)
    }

    async fn switch(&self, on: bool) {
        let (status, body) = self.on_settings("PUT", "switch", json!({"on": on})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["turnedOff"], !on);
    }
}

/// On a shared server two workspaces connect an account of their own each. Neither can see, use or
/// stop the other's, and the scheduler reads each with its own token. Leaves no saved setting.
async fn workspaces_connect_their_own_accounts(pool: &sqlx::PgPool) {
    use open_compliance_connectors::saved_settings;
    use open_compliance_core::{access, server_secret::EncryptionSecret};
    use open_compliance_digitalocean::digitalocean_connector::{
        Config,
        test_support::{FakeDigitalocean, run_scheduled_once},
    };

    const KEY: &str = "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE";

    let token = || format!("dop_v1_{}", access::random_token().unwrap());
    let (north_token, north_next, south_token) = (token(), token(), token());
    let fake = FakeDigitalocean::start().await;
    fake.add_account(&north_token, "team-north");
    fake.add_account(&north_next, "team-north");
    fake.add_account(&south_token, "team-south");
    let secret = std::sync::Arc::new(EncryptionSecret::from_bytes(&[7; 32]));
    let config = Config::fixture_for_each_workspace(fake.origin.clone(), &secret);
    let app = shared_server(pool, |app| {
        app.layer(axum::Extension(config.clone()))
            .layer(axum::Extension(secret.clone()))
    });
    let north = Admin::sign_in(pool, &app, "digitalocean", "north", "nora").await;
    let south = Admin::sign_in(pool, &app, "digitalocean", "south", "sam").await;
    let all_due = || async {
        sqlx::query(
            "UPDATE digitalocean_check_schedules
                SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL",
        )
        .execute(pool)
        .await
        .unwrap();
    };
    // Runs everything due. Returns each workspace with the team its new run read.
    let collect = || async {
        let last: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM digitalocean_runs")
            .fetch_one(pool)
            .await
            .unwrap();
        while run_scheduled_once(pool, &config).await.unwrap() {}
        sqlx::query_as::<_, (String, String)>(
            "SELECT workspace_id, target_id FROM digitalocean_runs
              WHERE id > $1 AND trigger = 'scheduled' ORDER BY workspace_id",
        )
        .bind(last)
        .fetch_all(pool)
        .await
        .unwrap()
    };
    let run = |workspace: &str| (workspace.to_owned(), format!("team-{workspace}"));
    let of = |workspace: &'static str| async move {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(s) FROM connector_settings s WHERE workspace_id = $1),
                (SELECT jsonb_agg(c) FROM digitalocean_connections c WHERE workspace_id = $1),
                (SELECT jsonb_agg(s) FROM digitalocean_check_schedules s WHERE workspace_id = $1),
                (SELECT jsonb_agg(i) FROM connector_inventory i WHERE workspace_id = $1))",
        )
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    };

    // A workspace without a token of its own has no connector, whatever another one saved.
    let mut reloads = saved_settings::reloads();
    reloads.mark_unchanged();
    let missing = south.connect().await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let (status, saved) = north.save(&[(KEY, Some(&north_token))], false).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["fields"][0]["source"], "app");
    assert_eq!(saved["unreadable"], json!([]));
    assert_eq!(south.connect().await, missing);
    assert_eq!(south.read().await["configured"], false);
    let (_, unset) = south.call("GET", "digitalocean/settings", json!({})).await;
    assert_eq!(unset["fields"][0]["source"], "unset");
    // The form learns that its save is in use from a time that moves with every answer.
    assert!(unset["loadedAt"].is_string() && unset["loadedAt"] != saved["loadedAt"]);

    // Each connects its own account.
    assert_eq!(north.connect().await.0, StatusCode::OK);
    assert_eq!(
        south.save(&[(KEY, Some(&south_token))], false).await.0,
        StatusCode::OK
    );
    assert_eq!(south.connect().await.0, StatusCode::OK);
    for (admin, workspace) in [(&north, "north"), (&south, "south")] {
        let read = admin.read().await;
        assert_eq!(
            read["connection"]["targetId"],
            format!("team-{workspace}"),
            "{read}"
        );
        assert_eq!(read["secretReference"], Value::Null);
        let (_, inventory) = admin.call("GET", "inventory", json!({})).await;
        let listed = inventory["connectors"].as_array().unwrap();
        assert!(listed.iter().any(|row| row["provider"] == "digitalocean"));
    }

    // One pass of the scheduler serves both, each with the token of the workspace it records for.
    fake.take_tokens();
    assert_eq!(collect().await, [run("north"), run("south")]);
    let used: std::collections::BTreeSet<_> = fake.take_tokens().into_iter().collect();
    assert_eq!(used, [north_token.clone(), south_token.clone()].into());
    assert_eq!(collect().await, []);

    // Turning one off stops only that one and keeps its schedule due.
    south.switch(false).await;
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(south.connect().await, missing);
    all_due().await;
    assert_eq!(collect().await, [run("north")]);
    south.switch(true).await;
    assert_eq!(collect().await, [run("south")]);

    // A replacement has to open the same account, and the next run reads with it.
    let (before, other) = (of("north").await, of("south").await);
    assert_eq!(
        north.save(&[(KEY, Some(&south_token))], true).await.0,
        StatusCode::CONFLICT
    );
    assert!(of("north").await == before);
    assert_eq!(
        north.save(&[(KEY, Some(&north_next))], true).await.0,
        StatusCode::OK
    );
    assert!(of("north").await != before && of("south").await == other);
    fake.take_tokens();
    all_due().await;
    assert_eq!(collect().await, [run("north"), run("south")]);
    assert!(!fake.take_tokens().contains(&north_token));

    // A token removed while its account is being checked connects nothing.
    let (arrived, release) = fake.pause_on("/v2/account");
    let (connected, _) = tokio::join!(north.connect(), async {
        arrived.notified().await;
        assert_eq!(north.save(&[(KEY, None)], false).await.0, StatusCode::OK);
        release.notify_one();
    });
    assert_eq!(connected.0, StatusCode::CONFLICT, "{}", connected.1);
    assert_eq!(connected.1["error"], "connector_scope_changed");
    assert!(of("north").await[0].is_null() && of("north").await[1].is_null());
    assert_eq!(north.connect().await, missing);

    // Disconnect deletes the saved token with the connection, on either screen, and no other's.
    let other = of("south").await;
    for on_list in [false, true] {
        assert_eq!(
            north.save(&[(KEY, Some(&north_next))], false).await.0,
            StatusCode::OK
        );
        assert_eq!(north.connect().await.0, StatusCode::OK);
        let (status, body) = if on_list {
            north.on_inventory("disconnect").await
        } else {
            north.on_connector("POST", "disconnect", json!({})).await
        };
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(of("north").await[0].is_null() && of("north").await[1].is_null());
        assert_eq!(north.connect().await, missing);
    }
    assert!(of("south").await == other);

    // A connection left without a saved token, as after a change from a server of one workspace,
    // is used by nobody until its administrator saves one that opens the same account.
    sqlx::query("DELETE FROM connector_settings WHERE workspace_id = 'south'")
        .execute(pool)
        .await
        .unwrap();
    all_due().await;
    assert_eq!(collect().await, []);
    assert_eq!(
        south.save(&[(KEY, Some(&north_next))], false).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        south.save(&[(KEY, Some(&south_token))], false).await.0,
        StatusCode::OK
    );
    assert_eq!(collect().await, [run("south")]);
    assert_eq!(south.save(&[(KEY, None)], false).await.0, StatusCode::OK);

    // None of it loaded the server's connectors again, which would have interrupted every workspace.
    assert!(!reloads.has_changed().unwrap());
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_settings WHERE provider = 'digitalocean'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

/// The same on JumpCloud, where the region an organisation lives in is a setting of the workspace
/// too: each is read in its own region with its own key. Leaves no saved setting.
async fn workspaces_connect_jumpcloud_in_their_own_region(pool: &sqlx::PgPool) {
    use open_compliance_connectors::saved_settings;
    use open_compliance_core::{access, server_secret::EncryptionSecret};
    use open_compliance_jumpcloud::jumpcloud_connector::{
        Config, Region, schedule,
        test_support::{FakeJumpCloud, ORG_ID, Reply},
    };

    const KEY: &str = "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE";
    const REGION: &str = "OPEN_COMPLIANCE_JUMPCLOUD_REGION";
    const EU_ORG_ID: &str = "6a2b3c4d5e6f7a8b9c0d1e2f";

    let key = || access::random_token().unwrap();
    let (north_key, north_next, south_key) = (key(), key(), key());
    // Each region knows only its own organisation and key.
    let (us, eu) = (FakeJumpCloud::start().await, FakeJumpCloud::start().await);
    us.set_expected_key(&north_key);
    eu.set_expected_key(&south_key);
    let organization = json!({
        "_id": EU_ORG_ID,
        "displayName": "Southwind",
        "settings": {
            "requireAdminMFA": true,
            "features": { "directoryInsights": { "enabled": true } }
        }
    });
    eu.set(
        "/api/organizations?limit=100&skip=0&sort=_id",
        Reply::ok(json!({ "totalCount": 1, "results": [organization] })),
    );
    eu.set(
        &format!("/api/organizations/{EU_ORG_ID}"),
        Reply::ok(organization),
    );
    let secret = std::sync::Arc::new(EncryptionSecret::from_bytes(&[7; 32]));
    let config = Config::fixture_for_each_workspace(&secret, |region| {
        let fake = if region == Region::Eu { &eu } else { &us };
        (fake.origin.clone(), fake.insights_origin.clone())
    });
    let app = shared_server(pool, |app| {
        app.layer(axum::Extension(config.clone()))
            .layer(axum::Extension(secret.clone()))
    });
    let north = Admin::sign_in(pool, &app, "jumpcloud", "north", "nora").await;
    let south = Admin::sign_in(pool, &app, "jumpcloud", "south", "sam").await;
    let all_due = || async {
        sqlx::query(
            "UPDATE jumpcloud_connections
                SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL",
        )
        .execute(pool)
        .await
        .unwrap();
    };
    // Runs everything due. Returns each workspace with the organisation its new run read.
    let collect = || async {
        let last: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM jumpcloud_runs")
            .fetch_one(pool)
            .await
            .unwrap();
        schedule::run_due(pool, &config).await;
        sqlx::query_as::<_, (String, String)>(
            "SELECT workspace_id, org_id FROM jumpcloud_runs
              WHERE id > $1 AND trigger = 'scheduled' AND failure IS NULL ORDER BY workspace_id",
        )
        .bind(last)
        .fetch_all(pool)
        .await
        .unwrap()
    };
    let north_run = || ("north".to_owned(), ORG_ID.to_owned());
    let south_run = || ("south".to_owned(), EU_ORG_ID.to_owned());
    let of = |workspace: &'static str| async move {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(s ORDER BY s.setting) FROM connector_settings s
                  WHERE workspace_id = $1),
                (SELECT jsonb_agg(c) FROM jumpcloud_connections c WHERE workspace_id = $1))",
        )
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    };
    let scheduled = json!({"intervalHours": 6, "enabled": true});

    // A workspace without a key of its own has no connector, whatever another one saved.
    let mut reloads = saved_settings::reloads();
    reloads.mark_unchanged();
    let missing = south.connect().await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let (status, saved) = north.save(&[(KEY, Some(&north_key))], false).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let connected = north.connect().await;
    assert_eq!(connected.0, StatusCode::OK, "{}", connected.1);
    assert_eq!(connected.1["region"], "us");
    assert_eq!(connected.1["connection"]["orgId"], ORG_ID);
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(south.connect().await, missing);
    assert!(north.reviewable().await && !south.reviewable().await);

    // The second one reads its own region once it names it. A value that names none is not saved.
    assert_eq!(
        south.save(&[(KEY, Some(&south_key))], false).await.0,
        StatusCode::OK
    );
    let (_, refused) = south.connect().await;
    assert_eq!(refused["error"], "jumpcloud_api_key_refused");
    let saved = of("south").await;
    assert_eq!(
        south.save(&[(REGION, Some("mars"))], false).await.0,
        StatusCode::BAD_REQUEST
    );
    assert!(of("south").await == saved);
    assert_eq!(
        south.save(&[(REGION, Some("eu"))], false).await.0,
        StatusCode::OK
    );

    // A region changed while its organisation is being read connects nothing.
    let hold = eu.arm_hold("/api/organizations");
    let (connected, _) = tokio::join!(south.connect(), async {
        hold.reached.notified().await;
        let (status, _) = south.save(&[(REGION, Some("us"))], false).await;
        assert_eq!(status, StatusCode::OK);
        hold.release.notify_one();
    });
    assert_eq!(connected.0, StatusCode::CONFLICT, "{}", connected.1);
    assert_eq!(connected.1["error"], "connector_scope_changed");
    assert_eq!(
        south.save(&[(REGION, Some("eu"))], false).await.0,
        StatusCode::OK
    );
    let connected = south.connect().await;
    assert_eq!(connected.0, StatusCode::OK, "{}", connected.1);
    assert_eq!(connected.1["region"], "eu");
    assert_eq!(connected.1["connection"]["orgId"], EU_ORG_ID);
    let (_, inventory) = south.call("GET", "inventory", json!({})).await;
    let listed = inventory["connectors"].as_array().unwrap();
    assert!(listed.iter().any(|row| row["provider"] == "jumpcloud"));

    // One pass of the scheduler serves both, each in the region and with the key of its own.
    for admin in [&north, &south] {
        let (status, body) = admin
            .on_connector("POST", "schedule", scheduled.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let before = (us.seen_api_keys().len(), eu.seen_api_keys().len());
    assert_eq!(collect().await, [north_run(), south_run()]);
    for (seen, before, key) in [
        (us.seen_api_keys(), before.0, &north_key),
        (eu.seen_api_keys(), before.1, &south_key),
    ] {
        assert!(seen.len() > before);
        assert!(seen[before..].iter().all(|sent| sent.as_ref() == Some(key)));
    }
    assert_eq!(collect().await, []);

    // Turning one off stops only that one, also a run that is reading, and keeps its schedule due.
    assert!(south.reviewable().await);
    south.switch(false).await;
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(south.connect().await, missing);
    assert!(north.reviewable().await && !south.reviewable().await);
    all_due().await;
    let hold = us.arm_hold("/api/organizations/");
    let (runs, _) = tokio::join!(collect(), async {
        hold.reached.notified().await;
        north.switch(false).await;
        hold.release.notify_one();
    });
    assert_eq!(runs, []);
    north.switch(true).await;
    south.switch(true).await;
    assert_eq!(collect().await, [south_run()]);

    // A replacement has to open the same organisation. The region cannot change without a key.
    let (before, other) = (of("north").await, of("south").await);
    for (changes, status) in [
        (
            &[(KEY, Some(south_key.as_str())), (REGION, Some("eu"))][..],
            StatusCode::CONFLICT,
        ),
        (&[(REGION, Some("eu"))][..], StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(north.save(changes, true).await.0, status);
    }
    assert!(of("north").await == before);
    us.set_expected_key(&north_next);
    let (status, replaced) = north.save(&[(KEY, Some(&north_next))], true).await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert!(of("north").await != before && of("south").await == other);
    all_due().await;
    assert_eq!(collect().await, [north_run(), south_run()]);

    // Removing one's settings removes its connection and no other.
    let other = of("north").await;
    let (status, removed) = south.save(&[(KEY, None), (REGION, None)], false).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert!(of("south").await == json!([null, null]) && of("north").await == other);
    assert_eq!(south.read().await["configured"], false);

    // So does Disconnect. A key saved after it connects again, with no Reconnect before.
    let own = [(KEY, Some(south_key.as_str())), (REGION, Some("eu"))];
    for _ in 0..2 {
        assert_eq!(south.save(&own, false).await.0, StatusCode::OK);
        let (status, connected) = south.connect().await;
        assert_eq!(status, StatusCode::OK, "{connected}");
        let (status, body) = south.on_connector("POST", "disconnect", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(of("south").await == json!([null, null]) && of("north").await == other);
    }

    // A connection left without a saved key, as after a change from a server of one workspace, is
    // used by nobody until its administrator saves one that opens the same organisation.
    sqlx::query("DELETE FROM connector_settings WHERE workspace_id = 'north'")
        .execute(pool)
        .await
        .unwrap();
    all_due().await;
    assert_eq!(collect().await, []);
    assert!(!north.reviewable().await);
    let changes = [(KEY, Some(north_next.as_str())), (REGION, Some("us"))];
    assert_eq!(north.save(&changes, false).await.0, StatusCode::OK);
    assert_eq!(collect().await, [north_run()]);
    let (status, removed) = north.save(&[(KEY, None), (REGION, None)], false).await;
    assert_eq!(status, StatusCode::OK, "{removed}");

    // None of it loaded the server's connectors again, which would have interrupted every workspace.
    assert!(!reloads.has_changed().unwrap());
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM connector_settings WHERE provider = 'jumpcloud'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

/// The same on Render, where an organization ID goes with a second key, for its audit logs: each
/// workspace is read with its own keys, and half of that pair is never saved. Leaves no saved
/// setting.
async fn workspaces_connect_render_with_their_own_keys(pool: &sqlx::PgPool) {
    use open_compliance_connectors::{connector_contract::Provider, saved_settings};
    use open_compliance_core::{access, server_secret::EncryptionSecret};
    use open_compliance_render::render_connector::{
        Config, run_due_once, test_support::FakeRender,
    };

    const KEY: &str = "OPEN_COMPLIANCE_RENDER_TOKEN_FILE";
    const ORG: &str = "OPEN_COMPLIANCE_RENDER_ORG_ID";
    const AUDIT: &str = "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE";

    let key = || format!("rnd_{}", access::random_token().unwrap());
    let (north_key, north_next, north_audit) = (key(), key(), key());
    let (south_key, south_audit) = (key(), key());
    let fake = FakeRender::start().await;
    fake.add_account(&north_key, &north_audit, "tea-north", "org-north");
    fake.add_account(&north_next, &north_audit, "tea-north", "org-north");
    fake.add_account(&south_key, &south_audit, "tea-south", "org-south");
    let secret = std::sync::Arc::new(EncryptionSecret::from_bytes(&[7; 32]));
    let config = Config::fixture_for_each_workspace(fake.origin.clone(), &secret);
    let app = shared_server(pool, |app| {
        app.layer(axum::Extension(config.clone()))
            .layer(axum::Extension(secret.clone()))
    });
    let north = Admin::sign_in(pool, &app, "render", "north", "nora").await;
    let south = Admin::sign_in(pool, &app, "render", "south", "sam").await;
    let all_due = || async {
        sqlx::query(
            "UPDATE render_check_schedules
                SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL",
        )
        .execute(pool)
        .await
        .unwrap();
    };
    // Runs everything due. Returns each workspace with the Render workspace its new run read.
    let collect = || async {
        let last: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM render_runs")
            .fetch_one(pool)
            .await
            .unwrap();
        loop {
            match run_due_once(pool, &config).await {
                Ok(None) => break,
                Ok(Some(_)) | Err("disconnected") => {}
                Err(error) => panic!("{error}"),
            }
        }
        sqlx::query_as::<_, (String, String)>(
            "SELECT workspace_id, target_id FROM render_runs
              WHERE id > $1 AND trigger = 'scheduled' AND failure IS NULL ORDER BY workspace_id",
        )
        .bind(last)
        .fetch_all(pool)
        .await
        .unwrap()
    };
    let run = |workspace: &str| (workspace.to_owned(), format!("tea-{workspace}"));
    let keys_used = || std::collections::BTreeSet::from_iter(fake.take_keys());
    let of = |workspace: &'static str| async move {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(s ORDER BY s.setting) FROM connector_settings s
                  WHERE workspace_id = $1),
                (SELECT jsonb_agg(c) FROM render_connections c WHERE workspace_id = $1))",
        )
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    };
    let scheduled = json!({"intervalHours": 6, "enabled": true});

    // An organization ID without its audit log key, the reverse, or one that names nothing is not
    // saved: no start of the server would report it.
    let mut reloads = saved_settings::reloads();
    reloads.mark_unchanged();
    let missing = north.connect().await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let with_key = (KEY, Some(north_key.as_str()));
    let with_audit = (AUDIT, Some(north_audit.as_str()));
    for changes in [
        &[with_key, (ORG, Some("org-north"))][..],
        &[with_key, with_audit][..],
        &[with_key, (ORG, Some("../north")), with_audit][..],
    ] {
        let (status, body) = north.save(changes, false).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(of("north").await == json!([null, null]));

    // Each connects its own account, one of them with its organization's audit logs. A workspace
    // without a key of its own has no connector, whatever another one saved.
    let changes = [with_key, (ORG, Some("org-north")), with_audit];
    let (status, saved) = north.save(&changes, false).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    // The organization's audit logs are read only for the days a workspace asks for.
    let parameters = json!({"parameters": {"orgAuditLogLookbackDays": 30}});
    let connected = north.on_connector("POST", "connect", parameters).await;
    assert_eq!(connected.0, StatusCode::OK, "{}", connected.1);
    assert_eq!(connected.1["connection"]["targetId"], "tea-north");
    assert_eq!(connected.1["connection"]["orgId"], "org-north");
    assert_eq!(connected.1["connection"]["hasOrgAuditToken"], true);
    assert_eq!(connected.1["secretReference"], Value::Null);
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(south.connect().await, missing);
    assert!(north.reviewable().await && !south.reviewable().await);
    assert_eq!(
        south.save(&[(KEY, Some(&south_key))], false).await.0,
        StatusCode::OK
    );
    let connected = south.connect().await;
    assert_eq!(connected.0, StatusCode::OK, "{}", connected.1);
    assert_eq!(connected.1["connection"]["targetId"], "tea-south");
    assert_eq!(connected.1["connection"]["orgId"], Value::Null);
    let (_, inventory) = south.call("GET", "inventory", json!({})).await;
    let listed = inventory["connectors"].as_array().unwrap();
    assert!(listed.iter().any(|row| row["provider"] == "render"));

    // One pass of the scheduler serves both, each with the keys of the workspace it records for.
    for admin in [&north, &south] {
        let (status, body) = admin
            .on_connector("POST", "schedule", scheduled.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    keys_used();
    assert_eq!(collect().await, [run("north"), run("south")]);
    // Compared without printing: a failure message would show the secrets.
    assert!(
        keys_used() == [north_key.clone(), north_audit.clone(), south_key.clone()].into(),
        "each workspace's run used its own secret"
    );
    assert_eq!(collect().await, []);

    // Turning one off stops only that one, also a run that is reading, and keeps its schedule due.
    south.switch(false).await;
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(south.connect().await, missing);
    assert!(north.reviewable().await && !south.reviewable().await);
    all_due().await;
    let (arrived, release) = fake.pause_once_on("/v1/owners/tea-north");
    let (runs, _) = tokio::join!(collect(), async {
        arrived.notified().await;
        north.switch(false).await;
        release.notify_one();
    });
    assert_eq!(runs, []);
    north.switch(true).await;
    south.switch(true).await;
    assert_eq!(collect().await, [run("south")]);

    // A replacement has to open the same account, and the organization stays the connected one.
    let (before, other) = (of("north").await, of("south").await);
    for (changes, status) in [
        (&[(KEY, Some(south_key.as_str()))][..], StatusCode::CONFLICT),
        (
            &[(AUDIT, Some(south_audit.as_str()))][..],
            StatusCode::CONFLICT,
        ),
        (
            &[
                (ORG, Some("org-south")),
                (AUDIT, Some(south_audit.as_str())),
            ][..],
            StatusCode::CONFLICT,
        ),
    ] {
        let (refused, body) = north.save(changes, true).await;
        assert_eq!(refused, status, "{body}");
    }
    assert!(of("north").await == before);
    let (status, replaced) = north.save(&[(KEY, Some(&north_next))], true).await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert!(of("north").await != before && of("south").await == other);
    keys_used();
    all_due().await;
    assert_eq!(collect().await, [run("north"), run("south")]);
    // Compared without printing: a failure message would show the secrets.
    assert!(
        keys_used() == [north_next.clone(), north_audit.clone(), south_key.clone()].into(),
        "each workspace's run used its own secret"
    );

    // Keys removed while their account is being read connect nothing, and no other workspace's.
    let other = of("south").await;
    let (arrived, release) = fake.pause_once_on("/v1/owners");
    let (connected, _) = tokio::join!(north.connect(), async {
        arrived.notified().await;
        let removal = [(KEY, None), (ORG, None), (AUDIT, None)];
        let (status, body) = north.save(&removal, false).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        release.notify_one();
    });
    assert_eq!(connected.0, StatusCode::CONFLICT, "{}", connected.1);
    assert_eq!(connected.1["error"], "connector_scope_changed");
    assert!(of("north").await == json!([null, null]) && of("south").await == other);
    assert_eq!(north.connect().await, missing);
    // The removal is kept, so no pass read with the removed keys counts any more.
    let removed: Vec<String> = sqlx::query_scalar(
        "SELECT workspace_id FROM connector_settings_removals
         WHERE provider = 'render' AND restored_at IS NULL",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(removed, ["north"]);

    // A connection left without a saved key, as after a change from a server of one workspace, is
    // used by nobody until its administrator saves one that opens the same account.
    sqlx::query("DELETE FROM connector_settings WHERE workspace_id = 'south'")
        .execute(pool)
        .await
        .unwrap();
    all_due().await;
    assert_eq!(collect().await, []);
    assert!(!south.reviewable().await);
    assert_eq!(
        south.save(&[(KEY, Some(&north_next))], false).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        south.save(&[(KEY, Some(&south_key))], false).await.0,
        StatusCode::OK
    );
    assert_eq!(collect().await, [run("south")]);
    // Removing a connection that still has its settings, as when the server's environment supplies
    // them too, ends what it read before.
    let render = saved_settings::connection(Provider::Render).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let own = saved_settings::Scope::Workspace("south");
    let before = saved_settings::setup(&mut *tx, own, render).await.unwrap();
    assert!(before.configured);
    saved_settings::record_removal(&mut tx, own, render, "south", "sam", &before, true)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // So does saving another account, and saving the same one again, however written, does not.
    let encryption = EncryptionSecret::from_bytes(&[9; 32]);
    const CLERK: &[&str] = &[
        "OPEN_COMPLIANCE_CLERK_INSTANCE_ID",
        "OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE",
    ];
    const CONFLUENCE: &[&str] = &[
        "OPEN_COMPLIANCE_CONFLUENCE_SITE",
        "OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE",
        "OPEN_COMPLIANCE_CONFLUENCE_EMAIL",
    ];
    for (provider, settings, account, ended) in [
        (Provider::Clerk, CLERK, "ins_first", 0),
        (Provider::Clerk, CLERK, "ins_first", 0),
        (Provider::Clerk, CLERK, "ins_second", 1),
        (Provider::Confluence, CONFLUENCE, "northwind", 0),
        (
            Provider::Confluence,
            CONFLUENCE,
            "https://Northwind.atlassian.net/wiki",
            0,
        ),
        (Provider::Confluence, CONFLUENCE, "southwind", 1),
    ] {
        let connection = saved_settings::connection(provider).unwrap();
        let values = [account.to_owned(), key(), "sam@south.example".to_owned()];
        let changes: Vec<_> = settings
            .iter()
            .zip(values)
            .map(|(name, value)| ((*name).to_owned(), saved_settings::Change::Set(value)))
            .collect();
        let rows = saved_settings::validate(own, connection, &changes, Some(&encryption)).unwrap();
        let mut tx = pool.begin().await.unwrap();
        let before = saved_settings::setup(&mut *tx, own, connection)
            .await
            .unwrap();
        saved_settings::save(&mut tx, own, connection, "south", "sam", rows)
            .await
            .unwrap();
        saved_settings::record_removal(&mut tx, own, connection, "south", "sam", &before, false)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let removals: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM connector_settings_removals
             WHERE provider = $1 AND restored_at IS NOT NULL",
        )
        .bind(provider.as_str())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(removals, ended, "{provider:?}: {account}");
    }
    sqlx::query("DELETE FROM connector_settings WHERE provider IN ('clerk', 'confluence')")
        .execute(pool)
        .await
        .unwrap();
    // A removal ends when the key is saved again, and a later one is its own. Turning the connector
    // off and on above left one that ended in each workspace.
    for key in [None, Some(south_key.as_str()), None] {
        assert_eq!(south.save(&[(KEY, key)], false).await.0, StatusCode::OK);
    }
    let removals: Vec<(String, bool)> = sqlx::query_as(
        "SELECT workspace_id, restored_at IS NULL FROM connector_settings_removals
         WHERE provider = 'render' ORDER BY workspace_id, removed_at",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        removals,
        [
            ("north", false),
            ("north", true),
            ("south", false),
            ("south", false),
            ("south", false),
            ("south", true)
        ]
        .map(|(id, open)| (id.into(), open))
    );

    // None of it loaded the server's connectors again, which would have interrupted every workspace.
    assert!(!reloads.has_changed().unwrap());
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM connector_settings WHERE provider = 'render'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

/// The same on MongoDB Atlas, where an organization and a client ID go with the secret: each
/// workspace is read with its own Service Account. Leaves no saved setting.
async fn workspaces_connect_mongodb_atlas_with_their_own_service_account(pool: &sqlx::PgPool) {
    use open_compliance_connectors::saved_settings;
    use open_compliance_core::{access, server_secret::EncryptionSecret};
    use open_compliance_mongodb_atlas::mongodb_atlas_connector::{
        Config,
        test_support::{FakeMongodbAtlas, run_due_once},
    };

    const ORG: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID";
    const CLIENT: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID";
    const SECRET: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE";

    let secret = || access::random_token().unwrap();
    let (north_secret, north_next, south_secret) = (secret(), secret(), secret());
    let fake = FakeMongodbAtlas::start().await;
    fake.add_account("client-north", &north_secret, "org-north");
    fake.add_account("client-next", &north_next, "org-north");
    fake.add_account("client-south", &south_secret, "org-south");
    let secret = std::sync::Arc::new(EncryptionSecret::from_bytes(&[7; 32]));
    let config = Config::fixture_for_each_workspace(fake.origin.clone(), &secret);
    let app = shared_server(pool, |app| {
        app.layer(axum::Extension(config.clone()))
            .layer(axum::Extension(secret.clone()))
    });
    let north = Admin::sign_in(pool, &app, "mongodb-atlas", "north", "nora").await;
    let south = Admin::sign_in(pool, &app, "mongodb-atlas", "south", "sam").await;
    let all_due = || async {
        sqlx::query(
            "UPDATE mongodb_atlas_check_schedules
                SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL",
        )
        .execute(pool)
        .await
        .unwrap();
    };
    // Runs everything due. Returns each workspace with the organization its new run read.
    let collect = || async {
        let last: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM mongodb_atlas_runs")
            .fetch_one(pool)
            .await
            .unwrap();
        while run_due_once(pool, &config).await.unwrap() {}
        sqlx::query_as::<_, (String, String)>(
            "SELECT workspace_id, target_id FROM mongodb_atlas_runs
              WHERE id > $1 AND trigger = 'scheduled' AND failure IS NULL ORDER BY workspace_id",
        )
        .bind(last)
        .fetch_all(pool)
        .await
        .unwrap()
    };
    let run = |workspace: &str| (workspace.to_owned(), format!("org-{workspace}"));
    let secrets_used = || std::collections::BTreeSet::from_iter(fake.take_secrets());
    let of = |workspace: &'static str| async move {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(s ORDER BY s.setting) FROM connector_settings s
                  WHERE workspace_id = $1),
                (SELECT jsonb_agg(c) FROM mongodb_atlas_connections c WHERE workspace_id = $1))",
        )
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    };
    let scheduled = json!({"intervalHours": 6, "enabled": true});

    // An organization or client ID that cannot be one is not saved: no start of the server would
    // report it.
    let mut reloads = saved_settings::reloads();
    reloads.mark_unchanged();
    let missing = north.connect().await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    for wrong in [(ORG, Some("../north")), (CLIENT, Some("client:north"))] {
        let (status, body) = north.save(&[wrong], false).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(of("north").await == json!([null, null]));

    // Each connects the organization it saved. A workspace without a Service Account of its own has
    // no connector, whatever another one saved.
    let account =
        |org: &'static str, client: &'static str| [(ORG, Some(org)), (CLIENT, Some(client))];
    let [org, client] = account("org-north", "client-north");
    let changes = [org, client, (SECRET, Some(north_secret.as_str()))];
    let (status, saved) = north.save(&changes, false).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(north.read().await["defaultOrgId"], "org-north");
    let connected = north.connect().await;
    assert_eq!(connected.0, StatusCode::OK, "{}", connected.1);
    assert_eq!(connected.1["connection"]["orgId"], "org-north");
    assert_eq!(connected.1["connection"]["clientId"], "client-north");
    assert_eq!(connected.1["secretReference"], "");
    let unset = south.read().await;
    assert_eq!(unset["configured"], false);
    assert_eq!(unset["defaultOrgId"], Value::Null);
    assert_eq!(south.connect().await, missing);
    let [org, client] = account("org-south", "client-south");
    let changes = [org, client, (SECRET, Some(south_secret.as_str()))];
    assert_eq!(south.save(&changes, false).await.0, StatusCode::OK);
    let connected = south.connect().await;
    assert_eq!(connected.0, StatusCode::OK, "{}", connected.1);
    assert_eq!(connected.1["connection"]["orgId"], "org-south");
    let (_, inventory) = south.call("GET", "inventory", json!({})).await;
    let listed = inventory["connectors"].as_array().unwrap();
    assert!(listed.iter().any(|row| row["provider"] == "mongodb_atlas"));

    // One pass of the scheduler serves both, each with the secret of the workspace it records for.
    for admin in [&north, &south] {
        let (status, body) = admin
            .on_connector("POST", "schedule", scheduled.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    secrets_used();
    assert_eq!(collect().await, [run("north"), run("south")]);
    // Compared without printing: a failure message would show the secrets.
    assert!(
        secrets_used() == [north_secret.clone(), south_secret.clone()].into(),
        "each workspace's run used its own secret"
    );
    assert_eq!(collect().await, []);

    // Turning one off stops only that one, also a run that is reading, and keeps its schedule due.
    south.switch(false).await;
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(south.connect().await, missing);
    all_due().await;
    let (arrived, release) = fake.gate_path("/api/atlas/v2/orgs/org-north");
    let (runs, _) = tokio::join!(collect(), async {
        arrived.notified().await;
        north.switch(false).await;
        release.notify_one();
    });
    assert_eq!(runs, []);
    north.switch(true).await;
    south.switch(true).await;
    assert_eq!(collect().await, [run("south")]);

    // A replacement has to open the same organization, also under another client ID.
    let (before, other) = (of("north").await, of("south").await);
    let next = (SECRET, Some(north_next.as_str()));
    for (changes, status) in [
        (
            &[client, (SECRET, Some(south_secret.as_str()))][..],
            StatusCode::CONFLICT,
        ),
        (
            &[org, (CLIENT, Some("client-next")), next][..],
            StatusCode::CONFLICT,
        ),
        (&[next][..], StatusCode::CONFLICT),
        (&[(ORG, Some("org-north"))][..], StatusCode::CONFLICT),
    ] {
        let (refused, body) = north.save(changes, true).await;
        assert_eq!(refused, status, "{body}");
    }
    assert!(of("north").await == before);
    let (status, replaced) = north
        .save(&[(CLIENT, Some("client-next")), next], true)
        .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert!(of("north").await != before && of("south").await == other);
    secrets_used();
    all_due().await;
    assert_eq!(collect().await, [run("north"), run("south")]);
    // Compared without printing: a failure message would show the secrets.
    assert!(
        secrets_used() == [north_next.clone(), south_secret.clone()].into(),
        "each workspace's run used its own secret"
    );

    // Settings removed while their organization is being read connect nothing.
    let removal = [(ORG, None), (CLIENT, None), (SECRET, None)];
    let other = of("south").await;
    let (arrived, release) = fake.gate_path("/api/atlas/v2/orgs/org-north");
    let (connected, _) = tokio::join!(north.connect(), async {
        arrived.notified().await;
        let (status, body) = north.save(&removal, false).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        release.notify_one();
    });
    assert_eq!(connected.0, StatusCode::CONFLICT, "{}", connected.1);
    assert_eq!(connected.1["error"], "connector_scope_changed");
    assert!(of("north").await == json!([null, null]) && of("south").await == other);
    assert_eq!(north.connect().await, missing);

    // A connection left without a saved secret, as after a change from a server of one workspace,
    // is used by nobody until its administrator saves one that opens the same organization.
    sqlx::query("DELETE FROM connector_settings WHERE workspace_id = 'south'")
        .execute(pool)
        .await
        .unwrap();
    all_due().await;
    assert_eq!(collect().await, []);
    assert_eq!(south.save(&changes, false).await.0, StatusCode::OK);
    assert_eq!(collect().await, [run("south")]);
    assert_eq!(south.save(&removal, false).await.0, StatusCode::OK);

    // None of it loaded the server's connectors again, which would have interrupted every workspace.
    assert!(!reloads.has_changed().unwrap());
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_settings WHERE provider = 'mongodb_atlas'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

/// [`two_workspaces_read_with_their_own_token`] on the heap: made in the caller, the state of each
/// call would take its own part of the test's stack.
fn workspaces_read_with_their_own_token<'a, A: TokenAccount>(
    pool: &'a sqlx::PgPool,
    origin: &'a Url,
    accounts: OwnAccounts,
    second: Option<(&'static str, &'static str)>,
) -> std::pin::Pin<Box<dyn Future<Output = ()> + 'a>> {
    Box::pin(two_workspaces_read_with_their_own_token::<A>(
        pool, origin, accounts, second,
    ))
}

/// A connector that keeps no connection of its own: every run reads the account a workspace saved
/// with the token it saved. Two workspaces each connect one, and neither can read, replace or stop
/// the other's. `origin` is a synthetic provider and `accounts` those it adds. `second` is the
/// setting of a token a workspace may leave out, with what the provider starts it with. Leaves no
/// saved setting.
async fn two_workspaces_read_with_their_own_token<A: TokenAccount>(
    pool: &sqlx::PgPool,
    origin: &Url,
    accounts: OwnAccounts,
    second: Option<(&'static str, &'static str)>,
) {
    use open_compliance_connectors::{
        account_identity, connector_inventory, device_roster,
        hr_roster::{self, Latest},
        saved_settings,
    };
    use open_compliance_core::{access, server_secret::EncryptionSecret};
    use sqlx::AssertSqlSafe;

    let secret = std::sync::Arc::new(EncryptionSecret::from_bytes(&[7; 32]));
    let connector =
        Connector::<A>::fixture_for_each_workspace(origin.clone(), &secret, pool.clone());
    let app = &shared_server(pool, |app| {
        app.layer(axum::Extension(connector.clone()))
            .layer(axum::Extension(secret.clone()))
    });
    let (provider, account_setting, token_setting) = (A::PROVIDER.as_str(), A::ACCOUNT, A::TOKEN);
    // The account as the connector's page and its runs name it. Datadog and KnowBe4 name the region it is
    // served in, which two workspaces can share, Sentry and Terraform their address before the organization,
    // and PostHog also the project after it. The runs of Deel and Rippling name nothing but people.
    let read_as = |name: &str| match (provider, name) {
        ("datadog", "moved") => "datadoghq.eu".to_owned(),
        ("datadog", _) => "datadoghq.com".to_owned(),
        ("deel" | "rippling", _) => format!("ada@{}.example", accounts.id(name)),
        ("knowbe4", "moved") => "https://eu.api.knowbe4.com".to_owned(),
        ("knowbe4", _) => "https://us.api.knowbe4.com".to_owned(),
        ("posthog", "moved") => format!("us.posthog.com/{}/42", accounts.id(name)),
        ("posthog", _) => format!("eu.posthog.com/{}/42", accounts.id(name)),
        ("sentry", "moved") => format!("sentry.io/{}", accounts.id(name)),
        ("sentry", _) => format!("us.sentry.io/{}", accounts.id(name)),
        ("terraform", "moved") => format!("app.terraform.io/{}", accounts.id(name)),
        ("terraform", _) => format!("app.eu.terraform.io/{}", accounts.id(name)),
        _ => accounts.id(name),
    };
    // Where the provider serves each account at an address of its own, the setting is the address
    // and the account its host name.
    let [north_account, south_account, moved_account] = ["north", "south", "moved"].map(|name| {
        let id = match provider {
            "deel" | "posthog" | "rippling" | "sentry" | "terraform" => accounts.id(name),
            // The setting is the client, which Sophos puts in the tenant it was made in.
            "sophos_central" => client_id(name),
            _ => read_as(name),
        };
        if A::valid_account(&id) {
            id
        } else {
            format!("https://{id}")
        }
    });
    let target = match provider {
        "kandji" => ("api_host", "apiHost"),
        "auth0" | "hibob" | "personio" | "tailscale" => ("scope_id", "scopeId"),
        "onepassword" => ("account_id", "accountId"),
        "deel" => ("receipt->'inputs'->'people'->0->>'workEmail'", ""),
        "rippling" => ("receipt->'inputs'->'workers'->0->>'workEmail'", ""),
        "bamboohr" => ("subdomain", "subdomain"),
        "datadog" => ("site", "site"),
        "knowbe4" => ("base_url", "baseUrl"),
        "snowflake" => ("account", "account"),
        // The page names the client before a run has read which tenant it opens.
        "sophos_central" => ("tenant_id", "clientId"),
        // Every workspace has the same target: the project is the name it gave.
        "hetzner" => (
            "receipt->'inputs'->'projects'->0->>'name'",
            "projects/0/name",
        ),
        _ => ("target", "target"),
    };
    // The other settings that go with an account's token, such as an email address.
    let rest = |name: &'static str| {
        let value = move |key: &str| {
            Some(match key {
                // Another account is saved without the setting it can do without.
                "OPEN_COMPLIANCE_POSTHOG_URL"
                | "OPEN_COMPLIANCE_SENTRY_URL"
                | "OPEN_COMPLIANCE_TERRAFORM_URL"
                    if name == "moved" =>
                {
                    return None;
                }
                "OPEN_COMPLIANCE_POSTHOG_URL" => "https://eu.posthog.com".to_owned(),
                "OPEN_COMPLIANCE_POSTHOG_PROJECT" => posthog::test_support::PROJECT.to_owned(),
                "OPEN_COMPLIANCE_SENTRY_URL" => "https://us.sentry.io".to_owned(),
                "OPEN_COMPLIANCE_TERRAFORM_URL" => "https://app.eu.terraform.io".to_owned(),
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL" => "https://api.1password.eu".to_owned(),
                // One workspace reads a second project, with the second token.
                "OPEN_COMPLIANCE_HETZNER_PROJECT_2" if name != "south" => "second".to_owned(),
                key if key.starts_with("OPEN_COMPLIANCE_HETZNER_PROJECT_") => return None,
                key if key.ends_with("_CLIENT_ID") => client_id(name),
                // Only an API token has it.
                "OPEN_COMPLIANCE_ZENDESK_EMAIL" => return None,
                key if key.starts_with("OPEN_COMPLIANCE_SNOWFLAKE_") => "READER".to_owned(),
                _ => format!("admin@{name}.example"),
            })
        };
        A::REST.iter().map(move |key| (*key, value(key)))
    };
    let [north_rest, south_rest, moved_rest] =
        ["north", "south", "moved"].map(|name| rest(name).collect::<Vec<_>>());
    fn set<'a>(
        rest: &'a [(&'static str, Option<String>)],
    ) -> impl Iterator<Item = (&'static str, Option<&'a str>)> {
        rest.iter().map(|(key, value)| (*key, value.as_deref()))
    }
    let [north_token, north_next, south_token, moved_token] =
        ["north", "north", "south", "moved"].map(|name| accounts.open(name));
    let second = second.map(|(setting, prefix)| {
        let token = format!("{prefix}{}", access::random_token().unwrap());
        accounts.add(&token, &accounts.id("north"));
        (setting, token)
    });
    // Where the token alone names the account, there is no other setting to save with it.
    let token_only = account_setting == token_setting;
    fn with<'a>(
        account: Option<(&'static str, &'a str)>,
        token: (&'static str, Option<&'a str>),
    ) -> Vec<(&'static str, Option<&'a str>)> {
        let account = account.map(|(setting, account)| (setting, Some(account)));
        account.into_iter().chain([token]).collect()
    }
    let named_by = (!token_only).then_some(account_setting);
    let mut north = Admin::sign_in(pool, app, provider, "north", "nora").await;
    let mut south = Admin::sign_in(pool, app, provider, "south", "sam").await;
    for admin in [&mut north, &mut south] {
        admin.pair = A::PAIRED.map(|second| (token_setting, second));
    }
    let run_now = |workspace: &'static str, member: &'static str| {
        let admin = if workspace == "north" { &north } else { &south };
        let body = json!({"workspaceId": workspace, "memberId": member});
        admin.on_connector("POST", "runs", body)
    };
    let all_due = || async {
        sqlx::query(AssertSqlSafe(format!(
            "UPDATE {provider}_check_schedules
                SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
              WHERE enabled",
        )))
        .execute(pool)
        .await
        .unwrap();
    };
    // Runs everything due. Returns each workspace with the account its new run read.
    let collect = || async {
        let last: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT coalesce(max(id), 0) FROM {provider}_runs"
        )))
        .fetch_one(pool)
        .await
        .unwrap();
        while run_due_once(pool, &connector).await.unwrap() {}
        sqlx::query_as::<_, (String, String)>(AssertSqlSafe(format!(
            "SELECT workspace_id, {} FROM {provider}_runs
              WHERE id > $1 AND trigger = 'scheduled' AND failure IS NULL ORDER BY workspace_id",
            target.0,
        )))
        .bind(last)
        .fetch_all(pool)
        .await
        .unwrap()
    };
    let run = |workspace: &str| (workspace.to_owned(), read_as(workspace));
    // Compared without printing: a failure message would show the secrets.
    let assert_used = |tokens: [&String; 2]| {
        let second = second.as_ref().map(|(_, token)| token);
        let own: std::collections::BTreeSet<_> =
            tokens.into_iter().chain(second).cloned().collect();
        assert!(
            accounts.take_used() == own,
            "each workspace's run used its own secrets"
        );
    };
    let of = |workspace: &'static str| async move {
        sqlx::query_scalar::<_, Value>(AssertSqlSafe(format!(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(s ORDER BY s.setting) FROM connector_settings s
                  WHERE workspace_id = $1),
                (SELECT jsonb_agg(s) FROM {provider}_check_schedules s WHERE workspace_id = $1))",
        )))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    };

    // For an HR system: whether the tests about people wait for it or read it, and the work emails
    // they get from it.
    let people = |workspace: &'static str| async move {
        let mut connection = pool.acquire().await.unwrap();
        let systems = hr_roster::connected_hr_systems(&mut connection, workspace)
            .await
            .unwrap();
        let emails: Vec<_> = match hr_roster::latest(&mut connection, workspace).await.unwrap() {
            Latest::One(recorded) if recorded.roster.complete => {
                let people = recorded.roster.people.into_iter();
                people.filter_map(|person| person.work_email).collect()
            }
            _ => Vec::new(),
        };
        (systems.contains(&A::PROVIDER), emails)
    };
    let keeps_people = hr_roster::is_provider(A::PROVIDER);
    let staff = |name: &str| {
        let names: &[&str] = match provider {
            "hibob" => &["ada", "ben"],
            "bamboohr" | "deel" | "personio" | "rippling" => &["ada"],
            _ => &[],
        };
        let account = accounts.id(name);
        let emails = names.iter().map(|name| format!("{name}@{account}.example"));
        (keeps_people, emails.collect::<Vec<_>>())
    };

    // Where the setting is a name the administrator gave, the account is the one the provider
    // names, and the name may hold a space or a slash but no line break.
    let named = account_identity::tracked(A::PROVIDER);
    let unfit = if A::valid_account("account /north") {
        "account\nnorth"
    } else {
        "account /north"
    };

    // An account that cannot be one, or a token without an account, is not saved: no start of the
    // server would report it.
    let mut reloads = saved_settings::reloads();
    reloads.mark_unchanged();
    let missing = run_now("north", "nora").await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let own = (token_setting, Some(north_token.as_str()));
    let mut all_wrong = vec![vec![(account_setting, Some(unfit))]];
    if !token_only {
        all_wrong[0].push(own);
        all_wrong.push(vec![own]);
    }
    all_wrong[0].extend(set(&north_rest));
    // An administrator of the installation may name these, but not one of a workspace: a host
    // outside the provider's own domain, and whichever account a token belongs to.
    let not_own = match provider {
        "auth0" => vec![(account_setting, "auth.north.example")],
        "posthog" => vec![(
            "OPEN_COMPLIANCE_POSTHOG_URL",
            "https://posthog.north.example:8443",
        )],
        "sentry" => vec![("OPEN_COMPLIANCE_SENTRY_URL", "https://sentry.north.example")],
        "tailscale" => vec![(account_setting, "-")],
        "terraform" => vec![
            (
                "OPEN_COMPLIANCE_TERRAFORM_URL",
                "https://terraform.north.example",
            ),
            (
                "OPEN_COMPLIANCE_TERRAFORM_CA_FILE",
                "-----BEGIN CERTIFICATE-----\nnorth\n-----END CERTIFICATE-----",
            ),
        ],
        _ => Vec::new(),
    };
    for (setting, value) in not_own {
        let mut wrong = vec![(account_setting, Some(&*north_account)), own];
        wrong.extend(set(&north_rest));
        wrong.retain(|(key, _)| *key != setting);
        wrong.push((setting, Some(value)));
        all_wrong.push(wrong);
    }
    for (missing, _) in &north_rest {
        for value in [None, Some("no address")] {
            // Zendesk does without one of them, but not without both.
            if value.is_none() && A::OPTIONAL.contains(missing) && provider != "zendesk" {
                continue;
            }
            let mut wrong = vec![(account_setting, Some(&*north_account)), own];
            wrong.extend(value.map(|value| (*missing, Some(value))));
            all_wrong.push(wrong);
        }
    }
    // The other kinds of token the provider takes: one of them at a time.
    let other_kinds = || A::TOKENS.iter().filter(move |key| **key != token_setting);
    for other in other_kinds() {
        let mut wrong = vec![(account_setting, Some(&*north_account)), own];
        wrong.extend(set(&north_rest));
        wrong.push((*other, Some(&*north_next)));
        all_wrong.push(wrong);
    }
    // One secret of a pair opens nothing without the other.
    let paired_next = paired_with(&north_next);
    if let Some(second) = A::PAIRED {
        for half in [(token_setting, &north_token), (second, &paired_next)] {
            let missing = if half.0 == second {
                token_setting
            } else {
                second
            };
            all_wrong.push(vec![
                (account_setting, Some(&*north_account)),
                (half.0, Some(half.1.as_str())),
                (missing, None),
            ]);
        }
    }
    for wrong in all_wrong {
        let (status, body) = north.save(&wrong, false).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(of("north").await == json!([null, null]));

    // A workspace that saved its account is read at once. One that did not has no connector,
    // whatever another one saved.
    let mut changes = with(named_by.map(|key| (key, &*north_account)), own);
    changes.extend(set(&north_rest));
    changes.extend(
        second
            .iter()
            .map(|(setting, token)| (*setting, Some(&**token))),
    );
    let (status, saved) = north.save(&changes, false).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let shown = north.read().await;
    assert_eq!(shown["configured"], true);
    if !token_only {
        let named = shown.pointer(&format!("/{}", target.1));
        let account = match provider {
            "sophos_central" => north_account.clone(),
            _ => read_as("north"),
        };
        assert_eq!(named, Some(&json!(account)));
    }
    // Access reviews list it only when it reads accounts.
    let reads_accounts = connector_inventory::accounts::provider(provider).is_some();
    assert_eq!(north.reviewable().await, reads_accounts);
    assert!(!south.reviewable().await);
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(run_now("south", "sam").await, missing);
    assert_eq!(people("north").await, (keeps_people, Vec::new()));
    assert_eq!(collect().await, [run("north")]);
    assert_eq!(people("north").await, staff("north"));
    assert_eq!(people("south").await, (false, Vec::new()));
    let token_of_south = (token_setting, Some(south_token.as_str()));
    let mut of_south = with(named_by.map(|key| (key, &*south_account)), token_of_south);
    of_south.extend(set(&south_rest));
    assert_eq!(south.save(&of_south, false).await.0, StatusCode::OK);
    let (_, inventory) = south.call("GET", "inventory", json!({})).await;
    let listed = inventory["connectors"].as_array().unwrap();
    assert!(listed.iter().any(|row| row["provider"] == provider));

    // One pass of the scheduler serves both, each with the token of the workspace it records for.
    all_due().await;
    accounts.take_used();
    assert_eq!(collect().await, [run("north"), run("south")]);
    assert_used([&north_token, &south_token]);
    assert_eq!(collect().await, []);
    assert_eq!(people("south").await, staff("south"));

    // Turning one off stops only that one, also a run that is reading, and keeps its schedule due.
    south.switch(false).await;
    assert_eq!(south.read().await["configured"], false);
    assert_eq!(run_now("south", "sam").await, missing);
    assert_eq!(people("south").await, (false, Vec::new()));
    all_due().await;
    let (arrived, release) = accounts.hold(&accounts.id("north"));
    let (runs, _) = tokio::join!(collect(), async {
        arrived.notified().await;
        north.switch(false).await;
        release.notify_one();
    });
    assert_eq!(runs, []);
    north.switch(true).await;
    south.switch(true).await;
    assert_eq!(collect().await, [run("south")]);

    // A disconnected connector is not claimed either and keeps its due time, so it is read as soon
    // as it is connected again.
    all_due().await;
    let (disconnected, body) = south.on_inventory("disconnect").await;
    assert_eq!(disconnected, StatusCode::OK, "{body}");
    let waiting = of("south").await;
    assert_eq!(collect().await, [run("north")]);
    assert!(of("south").await == waiting);
    let (connected, body) = south.on_inventory("reconnect").await;
    assert_eq!(connected, StatusCode::OK, "{body}");
    assert_eq!(collect().await, [run("south")]);

    // A replacement has to open the same account. Hetzner does not say which project a token opens,
    // so there it only has to open one.
    let tied = provider != "hetzner";
    let (before, other) = (of("north").await, of("south").await);
    let next = (token_setting, Some(north_next.as_str()));
    if named {
        let loaded = chrono::Utc::now();
        connector.look_up_accounts(pool, loaded).await.unwrap();
    }
    let wrong = if tied { &south_token } else { "unknown" };
    let (refused, body) = north.save(&[(token_setting, Some(wrong))], true).await;
    assert_eq!(refused, StatusCode::CONFLICT, "{body}");
    assert!(of("north").await == before);
    if let Some(second) = A::PAIRED {
        let mixed = [token_of_south, (second, Some(paired_next.as_str()))];
        let (refused, body) = north.save(&mixed, true).await;
        assert_eq!(refused, StatusCode::CONFLICT, "{body}");
    }
    let (status, replaced) = north.save(&[next], true).await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert!(of("north").await != before && of("south").await == other);
    if named {
        // The account stays known with the new token, without another lookup.
        let (refused, body) = north.save(&[token_of_south], true).await;
        assert_eq!(refused, StatusCode::CONFLICT, "{body}");
        let (status, body) = north.save(&[next], true).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    if provider == "sophos_central" {
        // Sophos gives a new client with every new secret. Both are replaced together, and only by
        // a client of the same tenant.
        let of_south = [(account_setting, Some(&*south_account)), token_of_south];
        let (refused, body) = north.save(&of_south, true).await;
        assert_eq!(refused, StatusCode::CONFLICT, "{body}");
        let client = client_id("north-next");
        let (status, body) = north
            .save(&[(account_setting, Some(&*client)), next], true)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    accounts.take_used();
    all_due().await;
    assert_eq!(collect().await, [run("north"), run("south")]);
    assert_used([&north_next, &south_token]);
    if !tied {
        // A run that read with an earlier token is not recorded: it may have read another project.
        all_due().await;
        let (arrived, release) = accounts.hold(&accounts.id("north"));
        let (runs, _) = tokio::join!(collect(), async {
            arrived.notified().await;
            let (status, body) = north.save(&[own], true).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            release.notify_one();
        });
        assert_eq!(runs, [run("north"), run("south")]);
    }
    // One kind of token takes the place of the other for the same account, here while a run reads
    // with the earlier one: that run is not recorded, and the account is read again at once.
    // Zendesk names the OAuth client or the admin that each kind belongs to.
    let client = client_id("north");
    let belongs_to = |setting: &str| match setting {
        "OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE" => {
            Some(("OPEN_COMPLIANCE_ZENDESK_CLIENT_ID", Some(&*client)))
        }
        "OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE" => {
            Some(("OPEN_COMPLIANCE_ZENDESK_EMAIL", Some("admin@north.example")))
        }
        _ => None,
    };
    for other in other_kinds() {
        for (from, to, token) in [
            (token_setting, *other, &north_token),
            (*other, token_setting, &north_next),
        ] {
            all_due().await;
            let (arrived, release) = accounts.hold(&accounts.id("north"));
            let (runs, _) = tokio::join!(collect(), async {
                arrived.notified().await;
                let mut changes = vec![(from, None), (to, Some(token.as_str()))];
                changes.extend(belongs_to(from).map(|(key, _)| (key, None)));
                changes.extend(belongs_to(to));
                let (status, body) = north.save(&changes, true).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                release.notify_one();
            });
            assert_eq!(runs, [run("north"), run("south")]);
            accounts.take_used();
            all_due().await;
            assert_eq!(collect().await, [run("north"), run("south")]);
            assert_used([token, &south_token]);
        }
    }

    let mut removal = vec![(account_setting, None), (token_setting, None)];
    removal.extend(A::REST.iter().map(|key| (*key, None)));
    removal.dedup();

    // Another account is saved in place, here while a run reads the earlier one: that run is not
    // recorded, the new account is read at once, and the other workspace keeps its own. A token
    // that alone names the account has to be removed first, and so has a client of Sophos.
    let removed_first = token_only || provider == "sophos_central";
    let mut moved = with(
        named_by.map(|key| (key, &*moved_account)),
        (token_setting, Some(&*moved_token)),
    );
    moved.extend(set(&moved_rest));
    let earlier = {
        let mut connection = pool.acquire().await.unwrap();
        connector.for_workspace(&mut connection, "north").await
    };
    let earlier = earlier.unwrap().unwrap();
    all_due().await;
    let (arrived, release) = accounts.hold(&accounts.id("north"));
    let (runs, _) = tokio::join!(collect(), async {
        arrived.notified().await;
        if removed_first {
            let (status, body) = north.save(&removal, false).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, body) = north.save(&moved, !removed_first).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // The people of the earlier account count no more, before the new one is read.
        assert_eq!(people("north").await, (keeps_people, Vec::new()));
        release.notify_one();
    });
    assert_eq!(runs, [("north".to_owned(), read_as("moved")), run("south")]);
    assert_eq!(people("north").await, staff("moved"));
    // What was set up for the earlier account never gets the token of the new one.
    let token = earlier.read_token(|token| Some(token.to_owned())).await;
    assert!(token.is_none(), "a token goes only to its own account");

    // A run whose workspace removes its settings while the account is being read is not recorded.
    let mut whole = removal.clone();
    whole.extend(second.iter().map(|(setting, _)| (*setting, None)));
    all_due().await;
    let (arrived, release) = accounts.hold(&accounts.id("moved"));
    let (runs, _) = tokio::join!(collect(), async {
        arrived.notified().await;
        let (status, body) = north.save(&whole, false).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        release.notify_one();
    });
    assert_eq!(runs, [run("south")]);
    assert_eq!(run_now("north", "nora").await, missing);
    // So do the people of an HR system, and the devices that a device manager listed.
    assert_eq!(people("north").await, (false, Vec::new()));
    assert_eq!(people("south").await, staff("south"));
    let listing: Vec<String> = sqlx::query_scalar(
        "SELECT workspace_id FROM device_rosters WHERE provider = $1 ORDER BY workspace_id",
    )
    .bind(provider)
    .fetch_all(pool)
    .await
    .unwrap();
    let south_only: &[&str] = if device_roster::is_provider(A::PROVIDER) {
        &["south"]
    } else {
        &[]
    };
    assert_eq!(listing, south_only);
    all_due().await;
    assert_eq!(collect().await, [run("south")]);
    assert_eq!(south.save(&removal, false).await.0, StatusCode::OK);
    assert_eq!(collect().await, []);

    // None of it loaded the server's connectors again, which would have interrupted every workspace.
    assert!(!reloads.has_changed().unwrap());
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_settings
          WHERE provider = $1 AND workspace_id IN ('north', 'south')",
    )
    .bind(provider)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

/// A GitLab token saved in the app goes only to the address it was connected to. After a disconnect,
/// another address needs a token saved again, even if the server wrote the kept one to its file
/// again. Leaves no saved setting.
async fn a_gitlab_token_saved_in_the_app_stays_with_its_address(pool: &sqlx::PgPool) {
    use open_compliance_connectors::{
        connector_contract::Provider,
        saved_settings::{self, Change, Scope},
    };
    use open_compliance_core::{access, server_secret::EncryptionSecret};
    use open_compliance_gitlab::gitlab::{
        Config,
        test_support::{FakeGitLab, FakePage},
    };

    const KEY: &str = "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE";

    let (kept, entered) = (
        format!("glpat-{}", access::random_token().unwrap()),
        format!("glpat-{}", access::random_token().unwrap()),
    );
    let (first, second) = (
        FakeGitLab::start(&kept).await,
        FakeGitLab::start(&entered).await,
    );
    for fake in [&first, &second] {
        fake.set("/api/v4/projects", FakePage::ok(json!([])));
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    let config = Config::fixture("north", file.path().to_path_buf());
    let app = shared_server(pool, |app| app.layer(axum::Extension(config.clone())));
    let admin = Admin::sign_in(pool, &app, "gitlab", "north", "nora").await;
    let save = |token: String| async move {
        let connection = saved_settings::connection(Provider::Gitlab).unwrap();
        let changes = saved_settings::validate(
            Scope::Installation,
            connection,
            &[(KEY.into(), Change::Set(token))],
            Some(&EncryptionSecret::from_bytes(&[7; 32])),
        )
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        saved_settings::save(
            &mut conn,
            Scope::Installation,
            connection,
            "north",
            "nora",
            changes,
        )
        .await
        .unwrap();
    };
    let connect = |fake: &FakeGitLab| {
        let body = json!({"baseUrl": fake.origin, "scheduleEnabled": false});
        admin.on_connector("POST", "connect", body)
    };

    save(kept.clone()).await;
    fs::write(file.path(), &kept).unwrap();
    let (status, body) = connect(&first).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = admin.on_connector("POST", "disconnect", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved: i64 =
        sqlx::query_scalar("SELECT count(*) FROM connector_settings WHERE provider = 'gitlab'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(saved, 0, "Disconnect left the saved token");

    fs::write(file.path(), &kept).unwrap();
    let (status, body) = connect(&second).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "connector_secret_required");
    assert!(second.seen_tokens().is_empty());

    save(entered.clone()).await;
    fs::write(file.path(), &entered).unwrap();
    let (status, body) = connect(&second).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!second.seen_tokens().contains(&kept));

    sqlx::query("DELETE FROM connector_settings WHERE provider = 'gitlab'")
        .execute(pool)
        .await
        .unwrap();
}

// Reuse the migrated, isolated installation after both command-line servers have stopped.
async fn shared_installation_controls(pool: &sqlx::PgPool) {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, header},
    };
    use open_compliance_connectors::{
        connector_contract::Provider,
        saved_settings::{self, Change, Scope},
    };
    use open_compliance_core::{
        AppState,
        access::{self, AccessPolicy, Role},
        oidc_store,
        server_secret::EncryptionSecret,
    };
    use tower::ServiceExt;

    const ORIGIN: &str = "http://127.0.0.1:3000";
    // A connector that a shared installation does not offer to its workspaces.
    const SETTINGS: &str = "/api/connectors/sentinelone/settings";
    const SWITCH: &str = "/api/connectors/sentinelone/switch";
    const IDENTITY: &str = "/api/installation/identity";

    oidc_store::activate_policy(pool, None, true).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    for (workspace, member) in [("globex", "bob"), ("acme", "alice")] {
        access::grant(&mut tx, workspace, member, Role::Operator, None)
            .await
            .unwrap();
    }
    let token = access::open_preview_session(&mut tx, "acme", "alice")
        .await
        .unwrap()
        .unwrap();
    let connector = saved_settings::connection(Provider::Datadog).unwrap();
    let changes = saved_settings::validate(
        Scope::Installation,
        connector,
        &[
            (
                "OPEN_COMPLIANCE_DATADOG_SITE".into(),
                Change::Set("datadoghq.com".into()),
            ),
            (
                "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE".into(),
                Change::Set(access::random_token().unwrap()),
            ),
        ],
        Some(&EncryptionSecret::from_bytes(&[7; 32])),
    )
    .unwrap();
    saved_settings::save(
        &mut tx,
        Scope::Installation,
        connector,
        "globex",
        "bob",
        changes,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE installation_identity SET mode='production',confirmed_at=now(),confirmed_by_member_id='bob' WHERE id")
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let snapshot = || async {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(s ORDER BY setting, workspace_id) FROM connector_settings s),
                (SELECT jsonb_agg(t ORDER BY provider, workspace_id) FROM connector_switches t),
                (SELECT to_jsonb(i) FROM installation_identity i WHERE id))",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    };
    // Identity discovery is asynchronous. A slow answer must never attach to a
    // later setup, a different workspace, or a disconnected account.
    use open_compliance_connectors::account_identity::{claim, finish};
    let provider = Provider::Datadog;
    let loaded = chrono::Utc::now() + chrono::Duration::seconds(1);
    let pending = claim(pool, "globex", provider, loaded)
        .await
        .unwrap()
        .unwrap();
    assert!(
        claim(pool, "acme", provider, loaded)
            .await
            .unwrap()
            .is_none()
    );
    // A completed run queues another lookup without making an upstream call from SQL.
    sqlx::query("INSERT INTO datadog_runs(workspace_id,site,trigger,started_at,finished_at,outcome,complete,check_id,receipt)
                 VALUES ('globex','datadoghq.com','scheduled',now(),now(),'passed',true,'identity-check','{}')")
        .execute(pool)
        .await
        .unwrap();
    assert!(
        !finish(pool, "globex", provider, pending, Some("previous"))
            .await
            .unwrap()
    );
    let current = claim(pool, "globex", provider, loaded)
        .await
        .unwrap()
        .unwrap();
    use open_compliance_datadog::datadog::test_support as dd;
    let fake = dd::FakeDatadog::start().await;
    let (_dir, api, app_key) = dd::key_files();
    let config = datadog::Config::fixture("globex", fake.origin.clone(), api, app_key);
    fake.set("/api/v2/current_user", vec![
        dd::Page::ok(json!({"data":{"id":"not-an-organization"}})),
        dd::Page::ok(json!({"data":{"relationships":{"org":{"data":{"type":"orgs","id":"org-northwind"}}}}})),
    ]);
    assert!(config.verified_account().await.is_none());
    let verified = config.verified_account().await;
    assert!(
        finish(pool, "globex", provider, current, verified.as_deref())
            .await
            .unwrap()
    );
    let recorded: Option<String> = sqlx::query_scalar(
        "SELECT account_id FROM connector_account_identities WHERE workspace_id='globex' AND provider='datadog'",
    )
    .fetch_one(pool).await.unwrap();
    assert_eq!(recorded.as_deref(), Some("org-northwind"));
    sqlx::query("SELECT request_connector_identity('globex','datadog',false)")
        .execute(pool)
        .await
        .unwrap();
    let newer = claim(pool, "globex", provider, loaded)
        .await
        .unwrap()
        .unwrap();
    assert!(
        finish(pool, "globex", provider, newer, Some("wrong-org"))
            .await
            .unwrap()
    );
    // Only the confirmed other account ends what was read before, by no member's hand.
    let ended: Vec<(Option<String>, bool)> = sqlx::query_as(
        "SELECT removed_by_member_id, restored_at IS NOT NULL FROM connector_settings_removals
         WHERE workspace_id = 'globex' AND provider = 'datadog'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(ended, [(None, true)]);
    // One organization more, or a renamed subdomain, is not another account.
    for (provider, known, answer, replaced) in [
        (Provider::Snyk, "org-a,org-b", "org-a,org-b,org-c", false),
        (Provider::Snyk, "org-a,org-b", "org-c", true),
        (Provider::Pagerduty, "northwind", "northwind-ops", false),
    ] {
        let request: i64 = sqlx::query_scalar(
            "INSERT INTO connector_account_identities AS known
                 (workspace_id, provider, generation, account_id, verified_at)
             VALUES ('globex', $1, 0, $2, now())
             ON CONFLICT (workspace_id, provider) DO UPDATE
             SET pending = true, conflicted = false, account_id = excluded.account_id,
                 verified_at = excluded.verified_at
             RETURNING request_id",
        )
        .bind(provider.as_str())
        .bind(known)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(
            finish(pool, "globex", provider, request, Some(answer))
                .await
                .unwrap()
        );
        let ended: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM connector_settings_removals
                            WHERE workspace_id = 'globex' AND provider = $1)",
        )
        .bind(provider.as_str())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(ended, replaced, "{provider:?}: {known} to {answer}");
    }
    sqlx::query("SELECT request_connector_identity('globex','datadog',false)")
        .execute(pool)
        .await
        .unwrap();
    assert!(
        claim(pool, "globex", provider, loaded)
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("SELECT request_connector_identity('globex','datadog',true)")
        .execute(pool)
        .await
        .unwrap();
    let active = claim(pool, "globex", provider, loaded)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !finish(pool, "acme", provider, active, Some("other"))
            .await
            .unwrap()
    );
    assert!(
        finish(pool, "globex", provider, active, None)
            .await
            .unwrap()
    );
    let cleared: Option<String> = sqlx::query_scalar(
        "SELECT account_id FROM connector_account_identities WHERE workspace_id='globex' AND provider='datadog'",
    )
    .fetch_one(pool).await.unwrap();
    assert!(cleared.is_none());

    workspaces_keep_their_own_settings(pool).await;
    workspaces_connect_their_own_accounts(pool).await;
    workspaces_connect_jumpcloud_in_their_own_region(pool).await;
    workspaces_connect_render_with_their_own_keys(pool).await;
    workspaces_connect_mongodb_atlas_with_their_own_service_account(pool).await;
    let fake = FakeCloudflare::start().await;
    workspaces_read_with_their_own_token::<cloudflare::Config>(
        pool,
        &fake.origin,
        fake.accounts(),
        None,
    )
    .await;
    let fake = FakeNetlify::start().await;
    workspaces_read_with_their_own_token::<netlify::Config>(
        pool,
        &fake.origin,
        fake.accounts(),
        None,
    )
    .await;
    let fake = FakeSupabase::start().await;
    workspaces_read_with_their_own_token::<supabase::Config>(
        pool,
        &fake.origin,
        fake.accounts(),
        None,
    )
    .await;
    let fake = FakeVercel::start().await;
    workspaces_read_with_their_own_token::<vercel::Config>(
        pool,
        &fake.origin,
        fake.accounts(),
        None,
    )
    .await;
    let accounts = OwnAccounts::named("ins_", "sk_test_");
    let origin = serve(accounts.clone(), clerk::test_support::own_instance).await;
    workspaces_read_with_their_own_token::<clerk::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("org-", "sk-admin-");
    let origin = serve(accounts.clone(), openai::test_support::own_organization).await;
    workspaces_read_with_their_own_token::<openai::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("org_", "sk-ant-admin01-");
    let origin = serve(accounts.clone(), anthropic::test_support::own_organization).await;
    workspaces_read_with_their_own_token::<anthropic::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("workplace-", "dp.audit.");
    let origin = serve(accounts.clone(), doppler::test_support::own_workplace).await;
    let second = (
        "OPEN_COMPLIANCE_DOPPLER_SERVICE_ACCOUNT_TOKEN_FILE",
        "dp.sa.",
    );
    workspaces_read_with_their_own_token::<doppler::Config>(pool, &origin, accounts, Some(second))
        .await;
    a_gitlab_token_saved_in_the_app_stays_with_its_address(pool).await;
    let accounts = OwnAccounts::named("notion-", "ntn_");
    let origin = serve(accounts.clone(), notion::test_support::own_workspace).await;
    workspaces_read_with_their_own_token::<notion::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::under(".atlassian.net", "ATATT-");
    let origin = serve(accounts.clone(), confluence::test_support::own_site).await;
    workspaces_read_with_their_own_token::<confluence::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("org-", "");
    let origin = serve(accounts.clone(), datadog::test_support::own_organization).await;
    workspaces_read_with_their_own_token::<datadog::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::uuids("");
    let origin = serve(accounts.clone(), sophos_central::test_support::own_tenant).await;
    workspaces_read_with_their_own_token::<sophos_central::Config>(pool, &origin, accounts, None)
        .await;
    let accounts = OwnAccounts::under(".zendesk.com", "");
    let origin = serve(accounts.clone(), zendesk::test_support::own_account).await;
    workspaces_read_with_their_own_token::<zendesk::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::under(".api.kandji.io", "");
    let origin = serve(accounts.clone(), kandji::test_support::own_tenant).await;
    workspaces_read_with_their_own_token::<kandji::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::under(".eu.auth0.com", "");
    let origin = serve(accounts.clone(), auth0::test_support::own_tenant).await;
    workspaces_read_with_their_own_token::<auth0::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::under(".example", "tskey-client-");
    let origin = serve(accounts.clone(), tailscale::test_support::own_tailnet).await;
    workspaces_read_with_their_own_token::<tailscale::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("SERVICE-", "");
    let origin = serve(accounts.clone(), hibob::test_support::own_company).await;
    workspaces_read_with_their_own_token::<hibob::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("", "");
    let origin = serve(accounts.clone(), bamboohr::test_support::own_company).await;
    workspaces_read_with_their_own_token::<bamboohr::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("org-", "");
    let origin = serve(accounts.clone(), deel::test_support::own_organization).await;
    workspaces_read_with_their_own_token::<deel::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("company-", "");
    let origin = serve(accounts.clone(), rippling::test_support::own_company).await;
    workspaces_read_with_their_own_token::<rippling::Config>(pool, &origin, accounts, None).await;
    // Personio's account is the client ID itself.
    let accounts = OwnAccounts::named("client-", "");
    let origin = serve(accounts.clone(), personio::test_support::own_account).await;
    workspaces_read_with_their_own_token::<personio::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::of_length(26, "");
    let origin = serve(accounts.clone(), onepassword::test_support::own_account).await;
    workspaces_read_with_their_own_token::<onepassword::Config>(pool, &origin, accounts, None)
        .await;
    let accounts = OwnAccounts::named("console-", "");
    let origin = serve(accounts.clone(), knowbe4::test_support::own_console).await;
    workspaces_read_with_their_own_token::<knowbe4::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::of_length(8, "").signing(snowflake::test_support::KEYS);
    let origin = snowflake::test_support::serve_own(accounts.clone()).await;
    workspaces_read_with_their_own_token::<snowflake::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("team-", "");
    let origin = serve(accounts.clone(), sentry::test_support::own_organization).await;
    workspaces_read_with_their_own_token::<sentry::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::uuids("phx_");
    let origin = serve(accounts.clone(), posthog::test_support::own_organization).await;
    workspaces_read_with_their_own_token::<posthog::Config>(pool, &origin, accounts, None).await;
    let accounts = OwnAccounts::named("hetzner-", "hc_");
    let origin = serve(accounts.clone(), hetzner::test_support::own_project).await;
    let second = Some(("OPEN_COMPLIANCE_HETZNER_TOKEN_2_FILE", "hc_"));
    workspaces_read_with_their_own_token::<hetzner::Config>(pool, &origin, accounts, second).await;
    let accounts = OwnAccounts::named("team-", "");
    let origin = serve(accounts.clone(), terraform::test_support::own_organization).await;
    workspaces_read_with_their_own_token::<terraform::Config>(pool, &origin, accounts, None).await;

    // Both workspaces' own settings stay saved below. Neither mode may serve or change them.
    let before = snapshot().await;
    let update = json!({"changes":[{
        "key":"OPEN_COMPLIANCE_SENTINELONE_URL",
        "value":"https://usea1-example.sentinelone.net"
    }]});
    let drill = json!({"workspaceId":"acme","memberId":"alice","mode":"drill"});
    for multi in [true, false] {
        let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
        policy.multi_workspace = multi;
        let app = open_compliance_api::app(
            AppState {
                pool: pool.clone(),
                access: policy,
                evidence_store: None,
                oidc: None,
                github: None,
            },
            Path::new("unused"),
        );
        if !multi {
            use open_compliance_digitalocean::digitalocean_connector as ocean;

            use open_compliance_render::render_connector::{
                self as render, test_support as render_test,
            };
            let render_api = render_test::FakeRender::start().await;
            let ocean_api = ocean::test_support::FakeDigitalocean::start().await;
            let (dir, pat) = ocean::test_support::token_file();
            let secret = std::sync::Arc::new(EncryptionSecret::from_bytes(&[7; 32]));
            let router = app
                .clone()
                .layer(axum::Extension(ocean::Config::fixture(
                    "acme",
                    ocean_api.origin.clone(),
                    pat,
                )))
                .layer(axum::Extension(render::Config::fixture(
                    "acme",
                    render_api.origin.clone(),
                    render_test::write_secret_file(
                        dir.path(),
                        "render",
                        render_test::WORKSPACE_TOKEN,
                    ),
                    Some(render_test::ORG_ID.to_owned()),
                    Some(render_test::write_secret_file(
                        dir.path(),
                        "audit",
                        render_test::ORG_AUDIT_TOKEN,
                    )),
                )))
                .layer(axum::Extension(secret.clone()));
            let invalid_site = Request::builder()
                .method("PUT")
                .uri("/api/connectors/confluence/settings")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, format!("oc_loopback_session={token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"changes":[{
                        "key":"OPEN_COMPLIANCE_CONFLUENCE_SITE",
                        "value":"evil.com/x.atlassian.net"
                    }]})
                    .to_string(),
                ))
                .unwrap();
            assert_eq!(
                router.clone().oneshot(invalid_site).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
            assert!(snapshot().await == before);
            for (provider, old) in [
                ("digitalocean", ocean::test_support::TOKEN),
                ("render", render_test::WORKSPACE_TOKEN),
            ] {
                let new = format!("{old}-{}", access::random_token().unwrap());
                let request = |action: &str, body: Value| {
                    let req = Request::builder()
                        .method(if action == "settings" { "PUT" } else { "POST" })
                        .uri(format!("/api/connectors/{provider}/{action}"))
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, format!("oc_loopback_session={token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap();
                    router.clone().oneshot(req)
                };
                let audit = format!(
                    "{}-{}",
                    render_test::ORG_AUDIT_TOKEN,
                    access::random_token().unwrap()
                );
                let setting = |value: &str, replace: bool| {
                    if provider == "render" {
                        let mut changes = vec![
                            json!({"key":"OPEN_COMPLIANCE_RENDER_TOKEN_FILE", "value": value}),
                            json!({"key":"OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
                                "value": if replace { audit.as_str() } else { render_test::ORG_AUDIT_TOKEN }}),
                        ];
                        if !replace {
                            changes.push(json!({"key":"OPEN_COMPLIANCE_RENDER_ORG_ID","value": render_test::ORG_ID}));
                        }
                        return json!({"replace":replace, "changes":changes});
                    }
                    json!({
                        "replace": replace,
                        "changes": [{"key": format!("OPEN_COMPLIANCE_{}_TOKEN_FILE", provider.to_uppercase()), "value": value}]
                    })
                };
                assert_eq!(
                    request("settings", setting(old, false))
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::OK
                );
                assert_eq!(
                    request("connect", json!({})).await.unwrap().status(),
                    StatusCode::OK
                );
                let state = || async {
                    let query = format!("SELECT jsonb_build_array(
                        (SELECT to_jsonb(c) FROM {provider}_connections c WHERE workspace_id='acme'),
                        (SELECT to_jsonb(s) FROM {provider}_check_schedules s WHERE workspace_id='acme'),
                        (SELECT jsonb_agg(h ORDER BY id) FROM connector_health_events h WHERE provider=$1),
                        (SELECT jsonb_agg(s ORDER BY setting) FROM connector_settings s WHERE provider=$1),
                        (SELECT to_jsonb(i) FROM connector_inventory i WHERE provider=$1 AND workspace_id='acme'))");
                    sqlx::query_scalar::<_, Value>(sqlx::AssertSqlSafe(query))
                        .bind(provider)
                        .fetch_one(pool)
                        .await
                        .unwrap()
                };
                let original = state().await;
                for accepted in [false, true] {
                    if provider == "render" {
                        // First accept the candidate workspace key but refuse the second key.
                        render_api.accept_only(
                            &new,
                            if accepted {
                                &audit
                            } else {
                                render_test::ORG_AUDIT_TOKEN
                            },
                        );
                    } else if accepted {
                        ocean_api.accept_only(&new);
                    }
                    let response = request("settings", setting(&new, true)).await.unwrap();
                    assert_eq!(
                        response.status(),
                        if accepted {
                            StatusCode::OK
                        } else {
                            StatusCode::CONFLICT
                        }
                    );
                    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                    let text = std::str::from_utf8(&bytes).unwrap();
                    assert!(!text.contains(old) && !text.contains(&new));
                    assert!(!text.contains(&audit) && !text.contains(render_test::ORG_AUDIT_TOKEN));
                    if !accepted {
                        assert!(state().await == original);
                        if provider == "render" {
                            render_api.accept_only(old, render_test::ORG_AUDIT_TOKEN);
                        }
                    }
                    let key = format!("OPEN_COMPLIANCE_{}_TOKEN_FILE", provider.to_uppercase());
                    let sealed: Vec<u8> = sqlx::query_scalar(
                        "SELECT sealed_value FROM connector_settings WHERE provider=$1 AND setting=$2",
                    )
                    .bind(provider)
                    .bind(&key)
                    .fetch_one(pool)
                    .await
                    .unwrap();
                    let expected = if accepted { new.as_str() } else { old };
                    assert!(
                        secret
                            .open_for(
                                open_compliance_core::server_secret::Purpose::ConnectorSetting,
                                &saved_settings::aad(
                                    Scope::Installation,
                                    Provider::parse(provider).unwrap(),
                                    &key
                                ),
                                &sealed,
                                |plain| (plain == expected.as_bytes()).then_some(()),
                            )
                            .is_some()
                    );
                    // Verify opens the active sealed token. The fake accepts only the expected one.
                    assert_eq!(
                        request("verify", json!({})).await.unwrap().status(),
                        StatusCode::OK
                    );
                }
                if provider == "render" {
                    // Neither independently supplied key requires the other to still work.
                    let workspace_key = access::random_token().unwrap();
                    let audit_key = access::random_token().unwrap();
                    render_api.accept_only(&workspace_key, &audit_key);
                    for (key, value) in [
                        ("OPEN_COMPLIANCE_RENDER_TOKEN_FILE", &workspace_key),
                        ("OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE", &audit_key),
                    ] {
                        let change = json!({"replace":true,"changes":[{"key":key,"value":value}]});
                        assert_eq!(
                            request("settings", change).await.unwrap().status(),
                            StatusCode::OK
                        );
                    }
                    assert_eq!(
                        request("verify", json!({})).await.unwrap().status(),
                        StatusCode::OK
                    );
                }
                // Remove connection must clear the active copy as well as the form values.
                let mut clear = json!({"changes":[{"key":format!("OPEN_COMPLIANCE_{}_TOKEN_FILE", provider.to_uppercase()),"value":null}]});
                if provider == "render" {
                    assert_eq!(
                        request("settings", clear.clone()).await.unwrap().status(),
                        StatusCode::CONFLICT
                    );
                    assert!(!state().await[0].is_null());
                    let fields = clear["changes"].as_array_mut().unwrap();
                    fields.push(json!({"key":"OPEN_COMPLIANCE_RENDER_ORG_ID","value":null}));
                    fields.push(
                        json!({"key":"OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE","value":null}),
                    );
                }
                assert_eq!(
                    request("settings", clear).await.unwrap().status(),
                    StatusCode::OK
                );
                let removed = state().await;
                assert!(removed[0].is_null());
                // No row is left, not even the one that names the workspace it served.
                assert!(removed[3].is_null());
            }

            use open_compliance_gitlab::gitlab::{
                self,
                test_support::{FakeGitLab, FakePage},
            };
            let old = access::random_token().unwrap();
            let next = access::random_token().unwrap();
            let fake = FakeGitLab::start(&old).await;
            let path = dir.path().join("gitlab");
            fs::write(&path, &old).unwrap();
            let router = router.layer(axum::Extension(gitlab::Config::fixture("acme", path)));
            let request = |action: &str, body: Value| {
                router.clone().oneshot(
                    Request::builder()
                        .method(if action == "settings" { "PUT" } else { "POST" })
                        .uri(format!("/api/connectors/gitlab/{action}"))
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, format!("oc_loopback_session={token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
            };
            let save = |value: &str, replace: bool| {
                request(
                    "settings",
                    json!({"replace":replace,
                "changes":[{"key":"OPEN_COMPLIANCE_GITLAB_TOKEN_FILE","value":value}]}),
                )
            };
            let project = json!({"id":101,"path_with_namespace":"northwind/api","default_branch":"main","archived":false});
            fake.set("/api/v4/projects", FakePage::ok(json!([project])));
            fake.set("/api/v4/projects/101", FakePage::ok(project.clone()));
            fake.set("/api/v4/projects/101/members/all", FakePage::ok(json!([])));
            assert_eq!(save(&old, false).await.unwrap().status(), StatusCode::OK);
            assert_eq!(
                request("connect", json!({"baseUrl":fake.origin}))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            let select = json!({"decision":"selected"});
            assert_eq!(
                request("projects/101", select.clone())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            let before = snapshot().await;
            let start = fake.seen_tokens().len();
            fake.accept_only(&next);
            fake.set_token_self(2, "service", &["api"], None, true, false);
            assert_eq!(
                save(&next, true).await.unwrap().status(),
                StatusCode::CONFLICT
            );
            // A different service account still needs access to the immutable selected IDs.
            fake.set("/api/v4/personal_access_tokens/self", FakePage::ok(json!({
                "id":2,"user_id":99,"name":"service","scopes":["read_api"],"active":true,"revoked":false
            })));
            fake.set("/api/v4/projects", FakePage::ok(json!([])));
            assert_eq!(
                save(&next, true).await.unwrap().status(),
                StatusCode::CONFLICT
            );
            assert!(snapshot().await == before);
            fake.set("/api/v4/projects", FakePage::ok(json!([project])));
            let response = save(&next, true).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let body = std::str::from_utf8(&bytes).unwrap();
            assert!(!body.contains(&next) && !body.contains(&old));
            // A new project probe opens the active sealed credential, not the bootstrap file.
            let calls = fake.seen_tokens().len();
            assert_eq!(
                request("projects/101", select).await.unwrap().status(),
                StatusCode::OK
            );
            let seen = fake.seen_tokens();
            assert!(seen.len() > calls && seen[start..].iter().all(|value| value == &next));

            // A run started immediately after a replacement must not use the old runtime file.
            use open_compliance_cloudflare::cloudflare::test_support as cf;
            let cloud = cf::FakeCloudflare::start().await;
            let runtime = dir.path().join("runtime");
            let key = "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE";
            let config = cloudflare::Config::fixture(
                "acme",
                cf::ACCOUNT_ID,
                cloud.origin.clone(),
                runtime.join(key),
            );
            let router = router.layer(axum::Extension(cloudflare::Connector::of(config.clone())));
            let save = |value: &str, replace: bool| {
                let mut changes = vec![json!({"key":key,"value":value})];
                if !replace {
                    changes.push(json!({"key":"OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID","value":cf::ACCOUNT_ID}));
                }
                router.clone().oneshot(
                    Request::put("/api/connectors/cloudflare/settings")
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, format!("oc_loopback_session={token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"changes": changes, "replace": replace}).to_string(),
                        ))
                        .unwrap(),
                )
            };
            assert_eq!(
                save(cf::TOKEN, false).await.unwrap().status(),
                StatusCode::OK
            );
            open_compliance_core::config::install_saved_settings(
                [(
                    saved_settings::RUNTIME_DIRECTORY.to_owned(),
                    runtime.display().to_string(),
                )]
                .into(),
                Default::default(),
            );
            let applied = saved_settings::apply(pool, Some(&secret)).await.unwrap();
            // The server takes the installation's values, never a workspace's value or switch.
            assert_eq!(applied.unreadable, Vec::<String>::new());
            assert_eq!(
                open_compliance_core::config::setting("OPEN_COMPLIANCE_DATADOG_SITE").as_deref(),
                Some("datadoghq.com")
            );
            let state = || async {
                sqlx::query_scalar::<_, Value>("SELECT jsonb_build_array(
                    (SELECT jsonb_agg(s ORDER BY setting) FROM connector_settings s WHERE provider='cloudflare'),
                    (SELECT to_jsonb(s) FROM cloudflare_check_schedules s WHERE workspace_id='acme'),
                    (SELECT jsonb_agg(h ORDER BY id) FROM connector_health_events h WHERE provider='cloudflare'),
                    (SELECT to_jsonb(i) FROM connector_inventory i WHERE provider='cloudflare' AND workspace_id='acme'))")
                    .fetch_one(pool).await.unwrap()
            };
            let before = state().await;
            let candidate = access::random_token().unwrap();
            // The unchanged account beside an unverified token does not bypass the probe.
            assert_eq!(
                save(&candidate, false).await.unwrap().status(),
                StatusCode::CONFLICT
            );
            assert!(state().await == before);
            for accepted in [false, true] {
                if accepted {
                    cloud.accept_only(&candidate);
                }
                let reply = save(&candidate, true).await.unwrap();
                assert_eq!(
                    reply.status(),
                    if accepted {
                        StatusCode::OK
                    } else {
                        StatusCode::CONFLICT
                    }
                );
                let bytes = to_bytes(reply.into_body(), 1024 * 1024).await.unwrap();
                let body = std::str::from_utf8(&bytes).unwrap();
                assert!(!body.contains(cf::TOKEN) && !body.contains(&candidate));
                if !accepted {
                    assert!(before == state().await);
                }
                let run = cloudflare::observe(
                    &config,
                    &cf::configured_settings(),
                    None,
                    cloudflare::deadline(),
                )
                .await;
                assert!(run.failure.is_none());
            }
            // A partial clear cannot bypass validation. A full removal may clear
            // both fields and must never make a run fall back to the original file.
            for all in [false, true] {
                let mut changes = vec![json!({"key": key, "value": null})];
                if all {
                    changes
                        .push(json!({"key":"OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID","value":null}));
                }
                let response = router
                    .clone()
                    .oneshot(
                        Request::put("/api/connectors/cloudflare/settings")
                            .header(header::ORIGIN, ORIGIN)
                            .header(header::COOKIE, format!("oc_loopback_session={token}"))
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(json!({"changes":changes}).to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    if all {
                        StatusCode::OK
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                );
            }
            cloud.accept_only(cf::TOKEN);
            let run = cloudflare::observe(
                &config,
                &cf::configured_settings(),
                None,
                cloudflare::deadline(),
            )
            .await;
            assert!(run.failure.is_some());
            // Disconnect deletes the token before the server has loaded its settings again. A connect
            // right after it must not read the old file, and one under way must not keep the token.
            let key = ocean::TOKEN_FILE_SETTING;
            let ocean_app = app
                .clone()
                .layer(axum::Extension(ocean::Config::fixture(
                    "acme",
                    ocean_api.origin.clone(),
                    runtime.join(key),
                )))
                .layer(axum::Extension(secret.clone()));
            let ask = |method: &str, action: &str, body: Value| {
                ocean_app.clone().oneshot(
                    Request::builder()
                        .method(method)
                        .uri(format!("/api/connectors/{action}"))
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, format!("oc_loopback_session={token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
            };
            let typed = format!(
                "{}-{}",
                ocean::test_support::TOKEN,
                access::random_token().unwrap()
            );
            ocean_api.accept_only(&typed);
            for under_way in [false, true] {
                let change = json!({"changes":[{"key":key,"value":typed}]});
                let saved = ask("PUT", "digitalocean/settings", change).await.unwrap();
                assert_eq!(saved.status(), StatusCode::OK);
                fs::write(runtime.join(key), &typed).unwrap();
                let connect = || ask("POST", "digitalocean/connect", json!({}));
                let disconnect = || ask("POST", "inventory/digitalocean/disconnect", json!({}));
                let refused = if under_way {
                    let (arrived, release) = ocean_api.pause_on("/v2/account");
                    let connecting = tokio::spawn(connect());
                    arrived.notified().await;
                    assert_eq!(disconnect().await.unwrap().status(), StatusCode::OK);
                    release.notify_one();
                    connecting.await.unwrap().unwrap()
                } else {
                    assert_eq!(connect().await.unwrap().status(), StatusCode::OK);
                    assert_eq!(disconnect().await.unwrap().status(), StatusCode::OK);
                    ocean_api.take_tokens();
                    let refused = connect().await.unwrap();
                    assert!(ocean_api.take_tokens().is_empty());
                    refused
                };
                assert_eq!(refused.status(), StatusCode::CONFLICT);
                let kept: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM digitalocean_connections WHERE workspace_id='acme'",
                )
                .fetch_one(pool)
                .await
                .unwrap();
                assert_eq!(kept, 0);
            }
            // The active reader must see the new Fleet token without waiting for a restart.
            use open_compliance_fleet::fleet::{self, test_support as fleet_test};
            let fake = fleet_test::FakeFleet::start().await;
            fake.all_passing();
            let key = "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE";
            let config =
                fleet::Config::with_origin_for_test("acme", fake.origin.clone(), runtime.join(key));
            let router = router.layer(axum::Extension(config.clone()));
            let next = access::random_token().unwrap();
            for (replace, accepted) in [(false, true), (true, false), (true, true)] {
                if replace && accepted {
                    fake.set_expected_token(&next);
                }
                let value = if replace {
                    next.as_str()
                } else {
                    fleet_test::API_TOKEN
                };
                let mut changes = vec![json!({"key":key, "value":value})];
                if !replace {
                    changes.push(json!({"key":"OPEN_COMPLIANCE_FLEET_URL","value":"https://fleet.northwind.example"}));
                }
                let response = router
                    .clone()
                    .oneshot(
                        Request::put("/api/connectors/fleet/settings")
                            .header(header::ORIGIN, ORIGIN)
                            .header(header::COOKIE, format!("oc_loopback_session={token}"))
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                json!({"replace":replace,"changes":changes}).to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    if accepted {
                        StatusCode::OK
                    } else {
                        StatusCode::CONFLICT
                    }
                );
                let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                let body = std::str::from_utf8(&bytes).unwrap();
                assert!(!body.contains(fleet_test::API_TOKEN) && !body.contains(&next));
                let run =
                    fleet::observe(&config, &fleet_test::test_settings(), fleet::deadline()).await;
                assert!(run.failure.is_none());
            }
            use open_compliance_jamf_pro::jamf_pro::{self, test_support as jamf_test};
            let jamf = jamf_test::FakeJamfPro::start().await;
            jamf.all_passing();
            let key = "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE";
            let config = jamf_pro::Config::fixture("acme", jamf.origin.clone(), runtime.join(key));
            let router = router.layer(axum::Extension(config.clone()));
            let next = access::random_token().unwrap();
            for (replace, accepted) in [(false, true), (true, false), (true, true)] {
                if replace && accepted {
                    jamf.accept_only(&next);
                }
                let value = if replace {
                    next.as_str()
                } else {
                    jamf_test::CLIENT_SECRET
                };
                let mut changes = vec![json!({"key":key, "value":value})];
                if !replace {
                    changes.push(json!({"key":"OPEN_COMPLIANCE_JAMF_PRO_URL","value":"https://northwind.jamfcloud.com"}));
                    changes.push(json!({"key":"OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID","value":jamf_test::CLIENT_ID}));
                }
                let response = router
                    .clone()
                    .oneshot(
                        Request::put("/api/connectors/jamf_pro/settings")
                            .header(header::ORIGIN, ORIGIN)
                            .header(header::COOKIE, format!("oc_loopback_session={token}"))
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                json!({"replace":replace,"changes":changes}).to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    if accepted {
                        StatusCode::OK
                    } else {
                        StatusCode::CONFLICT
                    }
                );
                let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                let body = std::str::from_utf8(&bytes).unwrap();
                assert!(!body.contains(jamf_test::CLIENT_SECRET) && !body.contains(&next));
                let run = jamf_pro::observe(
                    &config,
                    &jamf_test::filevault_test_settings(),
                    &jamf_test::antimalware_test_settings(),
                    jamf_pro::deadline(),
                )
                .await;
                assert!(run.failure.is_none());
            }
            use open_compliance_microsoft_defender_endpoint::microsoft_defender_endpoint::{
                self as defender, test_support as md,
            };
            let api = md::FakeDefender::start().await;
            let key = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE";
            let config = defender::Config::fixture(
                "acme",
                md::TENANT_ID,
                md::CLIENT_ID,
                api.origin.clone(),
                api.origin.clone(),
                defender::FixtureCredentials::ClientSecret(runtime.join(key)),
            );
            let router = router.layer(axum::Extension(config.clone()));
            let next = access::random_token().unwrap();
            for (replace, accepted) in [(false, true), (true, false), (true, true)] {
                if replace && accepted {
                    api.accept_only(&next);
                }
                let value = if replace {
                    next.as_str()
                } else {
                    md::CLIENT_SECRET
                };
                let mut changes = vec![json!({"key":key, "value":value})];
                if !replace {
                    changes.push(json!({"key":"OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID","value":md::TENANT_ID}));
                    changes.push(json!({"key":"OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID","value":md::CLIENT_ID}));
                }
                let seen = api.observed_secrets().len();
                let response = router
                    .clone()
                    .oneshot(
                        Request::put("/api/connectors/microsoft_defender_endpoint/settings")
                            .header(header::ORIGIN, ORIGIN)
                            .header(header::COOKIE, format!("oc_loopback_session={token}"))
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                json!({"replace":replace,"changes":changes}).to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    if accepted {
                        StatusCode::OK
                    } else {
                        StatusCode::CONFLICT
                    }
                );
                let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                let body = std::str::from_utf8(&bytes).unwrap();
                assert!(!body.contains(&next) && !body.contains(md::CLIENT_SECRET));
                if replace {
                    let observed = api.observed_secrets();
                    assert!(observed[seen..].iter().any(|s| s == &next));
                    assert!(!observed[seen..].iter().any(|s| s == md::CLIENT_SECRET));
                }
                let run =
                    defender::observe(&config, None, &md::default_settings(), defender::deadline())
                        .await;
                assert!(run.failure.is_none());
            }
            use open_compliance_snyk::snyk::{self, test_support as st};
            let api = st::FakeSnyk::start().await;
            api.scanned_and_clean();
            let key = "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE";
            let config = snyk::Config::with_origin_for_test(
                "acme",
                snyk::Region::Us01,
                Some(st::ORG_NORTHWIND_ID),
                api.origin.clone(),
                runtime.join(key),
            );
            let discovery = snyk::Config::with_origin_for_test(
                "acme",
                snyk::Region::Us01,
                None,
                api.origin.clone(),
                runtime.join(key),
            );
            let discovery_router = router.clone().layer(axum::Extension(discovery.clone()));
            let router = router.layer(axum::Extension(config.clone()));
            let next = access::random_token().unwrap();
            for (replace, accepted) in [(false, true), (true, false), (true, true)] {
                if replace && accepted {
                    api.set_expected_token(&next);
                }
                let value = if replace {
                    next.as_str()
                } else {
                    st::API_TOKEN
                };
                let mut changes = vec![json!({"key":key,"value":value})];
                if !replace {
                    changes.push(json!({"key":"OPEN_COMPLIANCE_SNYK_REGION","value":"SNYK-US-01"}));
                    changes.push(
                        json!({"key":"OPEN_COMPLIANCE_SNYK_ORG_ID","value":st::ORG_NORTHWIND_ID}),
                    );
                }
                let response = router
                    .clone()
                    .oneshot(
                        Request::put("/api/connectors/snyk/settings")
                            .header(header::ORIGIN, ORIGIN)
                            .header(header::COOKIE, format!("oc_loopback_session={token}"))
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                json!({"replace":replace,"changes":changes}).to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    if accepted {
                        StatusCode::OK
                    } else {
                        StatusCode::CONFLICT
                    }
                );
                let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                let body = std::str::from_utf8(&bytes).unwrap();
                assert!(!body.contains(&next) && !body.contains(st::API_TOKEN));
                let run = snyk::observe(
                    &config,
                    vec![],
                    snyk::SnykParameters::default(),
                    snyk::deadline(),
                )
                .await;
                assert!(
                    run.failure.is_none()
                        && run
                            .inputs
                            .orgs
                            .iter()
                            .any(|org| org.id == st::ORG_NORTHWIND_ID)
                );
            }
            // Simulate discovery mode on an existing connection with no account evidence.
            sqlx::query("DELETE FROM connector_settings WHERE provider='snyk' AND setting='OPEN_COMPLIANCE_SNYK_ORG_ID'")
                .execute(pool).await.unwrap();
            sqlx::query("SELECT request_connector_identity('acme','snyk',true)")
                .execute(pool)
                .await
                .unwrap();
            let candidate = access::random_token().unwrap();
            let request = |save: bool| {
                let path = "/api/connectors/snyk/settings";
                let req = if save {
                    Request::put(path)
                } else {
                    Request::get(path)
                };
                discovery_router.clone().oneshot(
                    req.header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, format!("oc_loopback_session={token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(if save {
                            Body::from(
                                json!({"replace":true,"changes":[{"key":key,"value":candidate}]})
                                    .to_string(),
                            )
                        } else {
                            Body::empty()
                        })
                        .unwrap(),
                )
            };
            let snapshot = || async {
                sqlx::query_scalar::<_,Value>("SELECT jsonb_build_array(
                    (SELECT jsonb_agg(s ORDER BY setting) FROM connector_settings s WHERE provider='snyk'),
                    (SELECT to_jsonb(a) FROM connector_account_identities a WHERE provider='snyk' AND workspace_id='acme'),
                    (SELECT to_jsonb(s) FROM snyk_check_schedules s WHERE workspace_id='acme'),
                    (SELECT jsonb_agg(h ORDER BY id) FROM connector_health_events h WHERE provider='snyk'))")
                    .fetch_one(pool).await.unwrap()
            };
            for verified in [false, true] {
                if verified {
                    let id = discovery.verified_account().await.unwrap();
                    assert_eq!(id, st::ORG_NORTHWIND_ID);
                    let pending = claim(
                        pool,
                        "acme",
                        Provider::Snyk,
                        chrono::Utc::now() + chrono::Duration::seconds(1),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert!(
                        finish(pool, "acme", Provider::Snyk, pending, Some(&id))
                            .await
                            .unwrap()
                    );
                    api.set_expected_token(&candidate);
                    api.multi_org_partial_failure();
                }
                let reply = request(false).await.unwrap();
                let bytes = to_bytes(reply.into_body(), 1024 * 1024).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap()["verifiedAccount"],
                    verified
                );
                assert!(
                    !std::str::from_utf8(&bytes)
                        .unwrap()
                        .contains(st::ORG_NORTHWIND_ID)
                );
                if !verified {
                    continue;
                }
                let before = snapshot().await;
                api.clear_requests();
                assert_eq!(request(true).await.unwrap().status(), StatusCode::CONFLICT);
                assert!(!api.requests().is_empty());
                assert!(snapshot().await == before);
                api.set_expected_token(&next);
                api.scanned_and_clean();
                assert_eq!(
                    discovery.verified_account().await.as_deref(),
                    Some(st::ORG_NORTHWIND_ID)
                );
            }
            api.set_expected_token(&candidate);
            let response = request(true).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let body = std::str::from_utf8(&bytes).unwrap();
            assert!(
                !body.contains(&candidate)
                    && !body.contains(&next)
                    && !body.contains(st::ORG_NORTHWIND_ID)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap()["verifiedAccount"],
                true
            );
            assert_eq!(
                discovery.verified_account().await.as_deref(),
                Some(st::ORG_NORTHWIND_ID)
            );
            // Nothing says which account an unverified connection reads, so a new token is taken
            // as another account's: the results so far are ended instead of mixed with its own.
            sqlx::query("DELETE FROM connector_account_identities WHERE provider='snyk'")
                .execute(pool)
                .await
                .unwrap();
            let ended = || async {
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM connector_settings_removals
                     WHERE workspace_id='acme' AND provider='snyk' AND restored_at IS NOT NULL",
                )
                .fetch_one(pool)
                .await
                .unwrap()
            };
            let before = ended().await;
            assert_eq!(request(true).await.unwrap().status(), StatusCode::OK);
            assert_eq!(ended().await, before + 1);
            open_compliance_core::config::install_saved_settings(
                Default::default(),
                Default::default(),
            );
        }
        for (method, path, body) in [
            ("GET", IDENTITY, Value::Null),
            ("GET", "/api/authentication", Value::Null),
            ("GET", SETTINGS, Value::Null),
            ("PUT", SETTINGS, update.clone()),
            ("PUT", SWITCH, json!({"on":false})),
            ("POST", IDENTITY, drill.clone()),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, format!("oc_loopback_session={token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(if body.is_null() {
                            Body::empty()
                        } else {
                            Body::from(body.to_string())
                        })
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            if path == IDENTITY && method == "GET" {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    reply["identity"]["confirmedBy"].as_str(),
                    (!multi).then_some("bob")
                );
            } else if path == "/api/authentication" {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(reply["saml"] == true, multi);
            } else if multi {
                assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
                assert_eq!(reply, json!({"error":"not_found"}));
                assert!(
                    snapshot().await == before,
                    "{method} {path} changed installation state"
                );
            } else {
                assert_eq!(status, StatusCode::OK, "{method} {path}");
            }
        }
    }
}
