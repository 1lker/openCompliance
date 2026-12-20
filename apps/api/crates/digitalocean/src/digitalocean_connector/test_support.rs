//! Synthetic DigitalOcean REST API v2 server and deterministic fixture builders for tests.
//!
//! Uses `axum::handler::Handler::with_state` + `axum::serve` directly (never `Router::`).

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

use super::rules::{
    AppDomain, AppEnvVarMeta, AppLogDestination, AppPlatformApp, CdnEndpoint, Certificate,
    CspmScan, CspmSettings, DatabaseBackup, DatabaseCluster, DatabaseFirewallRule, DatabaseLogsink,
    DatabaseVersionOption, DoksCluster, DoksControlPlaneFirewall, DoksSso, Droplet,
    DropletBackupPolicy, Firewall, FirewallInboundRule, Inputs, InsightsAlertRule,
    InsightsLogDestination, InsightsLogPolicy, LbForwardingRule, LoadBalancer, MicroVm,
    MicroVmToken, MonitoringAlertPolicy, MonitoringSink, Parameters, SecretMetadata, SpacesKey,
    SpacesKeyGrant, SshKey, Volume, VolumeSnapshot, Vpc, VpcMember,
};

/// Synthetic custom-scoped read-only Personal Access Token accepted by [`FakeDigitalocean`].
pub const TOKEN: &str = "dop_v1_fixture_token_9f2c8e1a7b4d0e6f";
/// Canary plaintext env var value sent by [`FakeDigitalocean`] in `GET /v2/apps` responses;
/// must NEVER appear in `Inputs`, observations, receipts, or logs.
pub const CANARY_APP_ENV_VALUE: &str = "super-secret-do-app-env-value-991188";
/// Canary database password sent by [`FakeDigitalocean`] in `GET /v2/databases` responses;
/// must NEVER appear in `Inputs`, observations, receipts, or logs.
pub const CANARY_DB_PASSWORD: &str = "super-secret-do-db-password-774422";
/// Canary OpenSearch sink credential sent by [`FakeDigitalocean`] in `GET /v2/monitoring/sinks`;
/// must NEVER appear in `Inputs`, observations, receipts, or logs.
pub const CANARY_MONITORING_PASSWORD: &str = "super-secret-do-opensearch-pass-665533";

#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

struct Gate {
    path: String,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

#[derive(Default)]
struct Inner {
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    delays: HashMap<String, StdDuration>,
    gate: Option<Gate>,
    accepted_token: Option<String>,
    /// Tokens of further accounts, each with the `GET /v2/account` answer of its own team.
    accounts: HashMap<String, Value>,
    /// The token of every answered request, in order.
    tokens: Vec<String>,
    revoked: bool,
}

#[derive(Clone)]
pub struct FakeDigitalocean {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Writes [`TOKEN`] into a temporary file for tests that exercise `token_file`.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("digitalocean-pat");
    std::fs::write(&path, format!("{TOKEN}\n")).expect("write token file");
    (dir, path)
}

/// Test helper: exposes scheduled claim check for DB-backed router tests while `store` stays `pub(crate)`.
pub async fn claim_due(pool: &sqlx::PgPool, workspace: &str) -> Result<bool, sqlx::Error> {
    Ok(super::store::claim_due(pool, Some(workspace))
        .await?
        .is_some())
}

/// Test helper: runs one scheduled collection cycle for DB-backed router tests.
pub async fn run_scheduled_once(
    pool: &sqlx::PgPool,
    config: &super::Config,
) -> Result<bool, String> {
    super::run_scheduled_once(pool, config)
        .await
        .map_err(|err| format!("{err:?}"))
}

/// Encodes raw bytes using RFC 4648 standard Base64.
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn push_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("ssh string fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

/// Builds a valid RFC 4253 `ssh-rsa` OpenSSH public key with exact modulus length `modulus_bits`.
pub fn rsa_ssh_public_key(modulus_bits: usize) -> String {
    assert!(modulus_bits >= 64);
    let mut blob = Vec::new();
    push_ssh_string(&mut blob, b"ssh-rsa");
    push_ssh_string(&mut blob, &[0x01, 0x00, 0x01]);
    let byte_len = modulus_bits.div_ceil(8);
    let top_bit = (modulus_bits - 1) % 8;
    let mut modulus = Vec::with_capacity(byte_len.saturating_add(1));
    if top_bit == 7 {
        modulus.push(0x00);
    }
    modulus.push(1_u8 << top_bit);
    modulus.resize(modulus.len().saturating_add(byte_len - 1), 0x55);
    push_ssh_string(&mut blob, &modulus);
    format!(
        "ssh-rsa {} rsa-{modulus_bits}@northwind",
        encode_base64(&blob)
    )
}

/// Builds a valid OpenSSH `ssh-ed25519` public key string.
pub fn ed25519_ssh_public_key() -> String {
    let mut blob = Vec::new();
    push_ssh_string(&mut blob, b"ssh-ed25519");
    push_ssh_string(&mut blob, &[0x42; 32]);
    format!("ssh-ed25519 {} ed25519@northwind", encode_base64(&blob))
}

/// Builds a valid OpenSSH deprecated `ssh-dss` (DSA) public key string.
pub fn dsa_ssh_public_key() -> String {
    let mut blob = Vec::new();
    push_ssh_string(&mut blob, b"ssh-dss");
    push_ssh_string(&mut blob, &[0x11; 16]);
    format!("ssh-dss {} dsa@northwind", encode_base64(&blob))
}

/// Complete, fully configured operator parameters where all 32 tests can evaluate deterministically.
pub fn full_parameters() -> Parameters {
    Parameters {
        approved_full_access_key_names: Some(vec!["approved-admin-key".to_owned()]),
        max_spaces_key_age_days: Some(90),
        min_rsa_key_bits: Some(2048),
        approved_ssh_key_fingerprints: Some(vec![
            "aa:bb:cc:dd:ee:01".to_owned(),
            "aa:bb:cc:dd:ee:02".to_owned(),
        ]),
        in_scope_regions: Some(vec!["nyc3".to_owned()]),
        min_log_retention_days: Some(30),
        max_microvm_token_lifetime_days: Some(90),
        exempt_firewall_ids: Some(vec![]),
        sensitive_ports: Some(vec![5432, 3306, 6379]),
        exempt_droplet_ids: Some(vec![]),
        exempt_droplet_tags: Some(vec![]),
        production_tags: Some(vec!["prod".to_owned()]),
        exempt_load_balancer_ids: Some(vec![]),
        eol_warning_days: Some(30),
        max_backup_age_hours: Some(48),
        production_database_cluster_ids: Some(vec!["db-prod-1".to_owned()]),
        production_project_ids: Some(vec!["proj-prod".to_owned()]),
        production_doks_cluster_ids: Some(vec!["doks-prod-1".to_owned()]),
        require_isolated_workers: Some(true),
        min_certificate_validity_days: Some(14),
        require_enhanced_threat_control: Some(true),
        exempt_certificate_ids: Some(vec![]),
        max_droplet_backup_age_days: Some(7),
        max_volume_snapshot_age_days: Some(7),
        exempt_volume_ids: Some(vec![]),
        exempt_volume_tags: Some(vec![]),
        required_alert_types: Some(vec!["v1/insights/droplet/cpu".to_owned()]),
        exempt_resource_ids: Some(vec![]),
        secret_key_patterns: Some(vec![
            "secret".to_owned(),
            "password".to_owned(),
            "token".to_owned(),
            "api_key".to_owned(),
        ]),
        exempt_env_keys: Some(vec![]),
        max_secret_age_days: Some(90),
        exempt_secret_names: Some(vec![]),
        max_scan_age_days: Some(7),
        require_basic_workload_coverage: Some(false),
        max_finding_age_days: Some(0),
    }
}

/// Complete passing [`Inputs`] fixture covering all 32 automated DigitalOcean rules.
pub fn passing_inputs(now: DateTime<Utc>) -> Inputs {
    let mut inputs = Inputs::empty("team-northwind-1", "Northwind Cloud Team", now);
    inputs.parameters = full_parameters();
    inputs.firewall_attachments_enriched = true;

    inputs.spaces_keys = vec![
        SpacesKey {
            access_key: "DO00BUCKETKEY1".to_owned(),
            name: "app-assets-rw".to_owned(),
            created_at: Some(now - Duration::days(20)),
            grants: vec![SpacesKeyGrant {
                bucket: "northwind-assets".to_owned(),
                permission: "readwrite".to_owned(),
            }],
        },
        SpacesKey {
            access_key: "DO00ADMINKEY2".to_owned(),
            name: "approved-admin-key".to_owned(),
            created_at: Some(now - Duration::days(10)),
            grants: vec![SpacesKeyGrant {
                bucket: String::new(),
                permission: "fullaccess".to_owned(),
            }],
        },
    ];

    inputs.ssh_keys = vec![
        SshKey {
            id: 101,
            name: "ops-ed25519".to_owned(),
            fingerprint: "aa:bb:cc:dd:ee:01".to_owned(),
            public_key: ed25519_ssh_public_key(),
        },
        SshKey {
            id: 102,
            name: "ops-rsa-2048".to_owned(),
            fingerprint: "aa:bb:cc:dd:ee:02".to_owned(),
            public_key: rsa_ssh_public_key(2048),
        },
    ];

    inputs.insights_log_destinations = vec![InsightsLogDestination {
        uuid: "dest-siem-1".to_owned(),
        name: "SIEM OTLP".to_owned(),
        endpoint_host: "siem.northwind.example/v1/logs".to_owned(),
        enabled: true,
        status: "DELIVERY_STATUS_ACTIVE".to_owned(),
    }];
    inputs.insights_log_policies = vec![InsightsLogPolicy {
        uuid: "pol-nyc3-1".to_owned(),
        name: "nyc3-export".to_owned(),
        destination_uuid: "dest-siem-1".to_owned(),
        region: "nyc3".to_owned(),
        resource_urns: vec!["do:droplet:201".to_owned()],
        enabled: true,
    }];
    inputs.monitoring_sinks = vec![MonitoringSink {
        id: "sink-os-1".to_owned(),
        name: "opensearch-prod".to_owned(),
        destination_type: "opensearch_dbaas".to_owned(),
        retention_days: Some(90),
        resource_urns: vec!["do:droplet:201".to_owned()],
    }];

    inputs.microvms = vec![MicroVm {
        id: "mvm-1".to_owned(),
        name: "sandbox-1".to_owned(),
        tokens: vec![MicroVmToken {
            id: "tok-1".to_owned(),
            micro_vm_id: "mvm-1".to_owned(),
            name: "ci-runner".to_owned(),
            created_at: now - Duration::days(5),
            expires_at: Some(now + Duration::days(25)),
        }],
    }];

    inputs.firewalls = vec![Firewall {
        id: "fw-prod-1".to_owned(),
        name: "prod-web-fw".to_owned(),
        status: "succeeded".to_owned(),
        droplet_ids: vec![201],
        tags: vec!["prod".to_owned()],
        inbound_rules: vec![
            FirewallInboundRule {
                protocol: "tcp".to_owned(),
                ports: "443".to_owned(),
                action: Some("allow".to_owned()),
                source_addresses: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
            },
            FirewallInboundRule {
                protocol: "tcp".to_owned(),
                ports: "22".to_owned(),
                action: Some("allow".to_owned()),
                source_addresses: vec!["198.51.100.10/32".to_owned()],
            },
        ],
    }];

    inputs.droplets = vec![Droplet {
        id: 201,
        name: "web-prod-1".to_owned(),
        status: "active".to_owned(),
        region: "nyc3".to_owned(),
        created_at: Some(now - Duration::days(60)),
        tags: vec!["prod".to_owned()],
        features: vec!["backups".to_owned(), "monitoring".to_owned()],
        has_public_ipv4: true,
        has_public_ipv6: false,
        latest_backup_at: Some(now - Duration::days(1)),
    }];
    inputs.droplet_backup_policies = vec![DropletBackupPolicy {
        droplet_id: 201,
        backup_enabled: true,
        plan: Some("daily".to_owned()),
        retention_period_days: Some(7),
    }];

    inputs.vpcs = vec![Vpc {
        id: "vpc-prod-nyc3".to_owned(),
        name: "prod-nyc3".to_owned(),
        region: "nyc3".to_owned(),
        ip_range: "10.20.0.0/20".to_owned(),
        is_default: false,
        urn: "do:vpc:vpc-prod-nyc3".to_owned(),
        members: vec![VpcMember {
            urn: "do:droplet:201".to_owned(),
            name: "web-prod-1".to_owned(),
            tags: vec!["prod".to_owned()],
        }],
    }];

    inputs.load_balancers = vec![LoadBalancer {
        id: "lb-prod-1".to_owned(),
        name: "web-lb".to_owned(),
        lb_type: "REGIONAL".to_owned(),
        network: "EXTERNAL".to_owned(),
        status: "active".to_owned(),
        redirect_http_to_https: true,
        tls_cipher_policy: Some("STRONG".to_owned()),
        tag: Some("prod".to_owned()),
        droplet_ids: vec![],
        forwarding_rules: vec![
            LbForwardingRule {
                entry_protocol: "https".to_owned(),
                entry_port: 443,
                target_protocol: "http".to_owned(),
                target_port: 8080,
                certificate_id: Some("cert-1".to_owned()),
                tls_passthrough: false,
            },
            LbForwardingRule {
                entry_protocol: "http".to_owned(),
                entry_port: 80,
                target_protocol: "http".to_owned(),
                target_port: 8080,
                certificate_id: None,
                tls_passthrough: false,
            },
        ],
    }];

    inputs.databases = vec![DatabaseCluster {
        id: "db-prod-1".to_owned(),
        name: "orders-pg".to_owned(),
        engine: "advanced_pg".to_owned(),
        version: "16".to_owned(),
        semantic_version: Some("16.4".to_owned()),
        region: "nyc3".to_owned(),
        size: "db-s-2vcpu-4gb".to_owned(),
        num_nodes: 2,
        project_id: Some("proj-prod".to_owned()),
        tags: vec!["prod".to_owned()],
        created_at: Some(now - Duration::days(90)),
        connection_ssl: Some(true),
        private_connection_ssl: Some(true),
        has_standby_connection: true,
        version_end_of_availability: Some(now + Duration::days(400)),
        version_end_of_life: Some(now + Duration::days(600)),
        maintenance_window_day: Some("sunday".to_owned()),
        maintenance_window_hour: Some("03:00:00".to_owned()),
        firewall_rules: Some(vec![DatabaseFirewallRule {
            rule_type: "droplet".to_owned(),
            value: "201".to_owned(),
        }]),
        firewall_error: None,
        redis_ssl: None,
        valkey_ssl: None,
        redis_persistence: None,
        valkey_persistence: None,
        pgaudit_enabled: Some(true),
        opensearch_security_audit: None,
        config_error: None,
        backups: Some(vec![DatabaseBackup {
            created_at: now - Duration::hours(6),
            size_gigabytes: Some("12.4".to_owned()),
        }]),
        backups_error: None,
        logsinks: Some(vec![DatabaseLogsink {
            sink_id: "ls-1".to_owned(),
            sink_name: "siem-rsyslog".to_owned(),
            sink_type: "rsyslog".to_owned(),
            rsyslog_tls: Some(true),
            index_days_max: None,
        }]),
        logsink_error: None,
    }];
    inputs.database_options = vec![DatabaseVersionOption {
        engine: "advanced_pg".to_owned(),
        version: "16".to_owned(),
        end_of_availability: Some(now + Duration::days(400)),
        end_of_life: Some(now + Duration::days(600)),
    }];
    inputs.database_supported_versions =
        BTreeMap::from([("pg".to_owned(), vec!["15".to_owned(), "16".to_owned()])]);

    inputs.doks_supported_versions = vec!["1.32.1-do.0".to_owned()];
    inputs.doks_clusters = vec![DoksCluster {
        id: "doks-prod-1".to_owned(),
        name: "prod-k8s".to_owned(),
        region: "nyc3".to_owned(),
        version: "1.32.1-do.0".to_owned(),
        auto_upgrade: true,
        surge_upgrade: true,
        ha: true,
        vpc_uuid: Some("vpc-prod-nyc3".to_owned()),
        isolated_workers: true,
        tags: vec!["prod".to_owned()],
        maintenance_policy_day: Some("sunday".to_owned()),
        maintenance_policy_start_time: Some("04:00".to_owned()),
        control_plane_firewall: Some(DoksControlPlaneFirewall {
            enabled: true,
            allowed_addresses: vec!["198.51.100.0/24".to_owned()],
        }),
        sso: Some(DoksSso {
            enabled: true,
            required: true,
            issuer_url: "https://idp.northwind.example".to_owned(),
            client_id: "doks-oidc-client".to_owned(),
        }),
        available_upgrade_versions: vec![],
    }];

    inputs.certificates = vec![Certificate {
        id: "cert-1".to_owned(),
        name: "northwind-tls".to_owned(),
        cert_type: "lets_encrypt".to_owned(),
        state: "verified".to_owned(),
        dns_names: vec!["app.northwind.example".to_owned()],
        not_after: Some(now + Duration::days(60)),
        sha1_fingerprint: "11223344".to_owned(),
    }];

    inputs.cdn_endpoints = vec![CdnEndpoint {
        id: "cdn-1".to_owned(),
        origin: "northwind-assets.nyc3.digitaloceanspaces.com".to_owned(),
        endpoint: "northwind-assets.nyc3.cdn.digitaloceanspaces.com".to_owned(),
        custom_domain: Some("cdn.northwind.example".to_owned()),
        certificate_id: Some("cert-1".to_owned()),
        ttl: Some(3600),
    }];

    inputs.apps = vec![AppPlatformApp {
        id: "app-1".to_owned(),
        name: "northwind-api".to_owned(),
        tier_slug: Some("professional".to_owned()),
        enhanced_threat_control_enabled: true,
        domains: vec![AppDomain {
            domain: "api.northwind.example".to_owned(),
            domain_type: "PRIMARY".to_owned(),
            minimum_tls_version: Some("1.3".to_owned()),
            phase: "ACTIVE".to_owned(),
            certificate_expires_at: Some(now + Duration::days(60)),
        }],
        env_vars: vec![
            AppEnvVarMeta {
                component_name: "api".to_owned(),
                key: "DATABASE_PASSWORD".to_owned(),
                scope: "RUN_TIME".to_owned(),
                env_type: "SECRET".to_owned(),
            },
            AppEnvVarMeta {
                component_name: "api".to_owned(),
                key: "LOG_LEVEL".to_owned(),
                scope: "RUN_TIME".to_owned(),
                env_type: "GENERAL".to_owned(),
            },
        ],
        log_destinations: vec![AppLogDestination {
            component_name: "api".to_owned(),
            name: "datadog-prod".to_owned(),
            provider: "datadog".to_owned(),
        }],
    }];

    inputs.volumes = vec![Volume {
        id: "vol-1".to_owned(),
        name: "data-vol".to_owned(),
        region: "nyc3".to_owned(),
        size_gigabytes: 100,
        droplet_ids: vec![201],
        tags: vec!["prod".to_owned()],
    }];
    inputs.volume_snapshots = vec![VolumeSnapshot {
        id: "snap-1".to_owned(),
        name: "data-vol-daily".to_owned(),
        resource_id: "vol-1".to_owned(),
        created_at: now - Duration::days(1),
    }];

    inputs.monitoring_alerts = vec![
        MonitoringAlertPolicy {
            uuid: "alert-droplet-cpu".to_owned(),
            description: "Prod Droplet CPU".to_owned(),
            alert_type: "v1/insights/droplet/cpu".to_owned(),
            enabled: true,
            entities: vec!["201".to_owned()],
            tags: vec![],
            has_notification_target: true,
        },
        MonitoringAlertPolicy {
            uuid: "alert-db-cpu".to_owned(),
            description: "Prod DB CPU".to_owned(),
            alert_type: "v1/dbaas/alerts/cpu_alerts".to_owned(),
            enabled: true,
            entities: vec!["db-prod-1".to_owned()],
            tags: vec![],
            has_notification_target: true,
        },
    ];
    inputs.insights_alert_rules = vec![InsightsAlertRule {
        uuid: "ins-alert-1".to_owned(),
        name: "Insights CPU".to_owned(),
        status: "ALERT_RULE_STATUS_ACTIVE".to_owned(),
        alert_type: "do.droplets.cpu_utilization".to_owned(),
        resource_urns: vec!["do:droplet:201".to_owned()],
        tags: vec![],
        has_notification_channel: true,
    }];

    inputs.secrets_metadata = vec![SecretMetadata {
        name: "stripe-api-key".to_owned(),
        region: "nyc3".to_owned(),
        version: "3".to_owned(),
        created_at: Some(now - Duration::days(120)),
        updated_at: Some(now - Duration::days(15)),
        delete_requested_at: None,
    }];

    inputs.cspm_latest_scan = Some(CspmScan {
        id: "scan-100".to_owned(),
        status: "COMPLETED".to_owned(),
        created_at: Some(now - Duration::days(1)),
    });
    inputs.cspm_settings = Some(CspmSettings {
        has_basic_tier_coverage: true,
        basic_covered_workloads: 3,
        basic_covered_tags: 1,
        suppressions_count: 0,
    });
    inputs.cspm_critical_high_findings = vec![];

    inputs
}

impl FakeDigitalocean {
    /// Starts a synthetic DigitalOcean API server seeded with a compliant multi-surface fixture.
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner::default()));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let app = handle.with_state(inner.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .expect("serve FakeDigitalocean");
        });
        let fake = Self { inner, origin };
        fake.seed_northwind();
        fake
    }

    pub fn set(&self, path_and_query: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path_and_query.to_owned(), pages);
    }

    pub fn link(&self, path_and_query: &str) -> String {
        self.origin.join(path_and_query).unwrap().to_string()
    }

    pub fn accept_only(&self, token: &str) {
        self.inner.lock().unwrap().accepted_token = Some(token.to_owned());
    }

    /// Accepts `token` too, as the token of another team. Every other answer is shared.
    pub fn add_account(&self, token: &str, team_uuid: &str) {
        let account = json!({ "account": {
            "uuid": format!("user-{team_uuid}"),
            "email": "ops@northwind.example",
            "name": team_uuid,
            "status": "active",
            "team": { "uuid": team_uuid, "name": team_uuid }
        }});
        let mut inner = self.inner.lock().unwrap();
        inner.accounts.insert(token.to_owned(), account);
    }

    /// The tokens of the requests answered since the last call.
    pub fn take_tokens(&self) -> Vec<String> {
        std::mem::take(&mut self.inner.lock().unwrap().tokens)
    }

    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
    }

    pub fn set_delay(&self, path_and_query: &str, duration: StdDuration) {
        self.inner
            .lock()
            .unwrap()
            .delays
            .insert(path_and_query.to_owned(), duration);
    }

    /// Installs a one-shot synchronization barrier on `path_and_query` for deterministic concurrency tests.
    pub fn pause_on(&self, path_and_query: &str) -> (Arc<Notify>, Arc<Notify>) {
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.inner.lock().unwrap().gate = Some(Gate {
            path: path_and_query.to_owned(),
            arrived: arrived.clone(),
            release: release.clone(),
        });
        (arrived, release)
    }

    /// Rewrites `GET /v2/account` to return a different team identity.
    pub fn set_target(&self, team_uuid: &str, team_name: &str) {
        self.set(
            "/v2/account",
            vec![Page::ok(json!({
                "account": {
                    "uuid": "user-uuid-other",
                    "email": "ops@other.example",
                    "name": team_name,
                    "status": "active",
                    "team": {
                        "uuid": team_uuid,
                        "name": team_name
                    }
                }
            }))],
        );
    }

    /// Configures the fake server to simulate DigitalOcean's documented minimal starting scope
    /// (`account:read` + `firewall:read` only, returning 403 Forbidden on all other endpoints).
    pub fn set_minimal_starting_scope(&self, firewalls: Value) {
        let forbidden = Page::status(
            StatusCode::FORBIDDEN,
            json!({ "id": "forbidden", "message": "Token does not have required read scope." }),
        );
        let keys: Vec<String> = self.inner.lock().unwrap().pages.keys().cloned().collect();
        for key in keys {
            if key == "/v2/account" {
                continue;
            }
            if key == "/v2/firewalls?per_page=200&page=1" {
                let total = firewalls.as_array().map_or(0, Vec::len);
                self.set(
                    &key,
                    vec![Page::ok(json!({
                        "firewalls": firewalls,
                        "meta": { "total": total }
                    }))],
                );
            } else {
                self.set(&key, vec![forbidden.clone()]);
            }
        }
    }

    pub fn hits(&self, path_and_query: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(path_and_query)
            .copied()
            .unwrap_or(0)
    }

    fn seed_northwind(&self) {
        let now = Utc::now();
        let future = (now + Duration::days(60)).to_rfc3339();
        let recent = (now - Duration::hours(6)).to_rfc3339();
        let created_old = (now - Duration::days(60)).to_rfc3339();

        self.set(
            "/v2/account",
            vec![Page::ok(json!({
                "account": {
                    "uuid": "user-uuid-1",
                    "email": "ops@northwind.example",
                    "name": "Northwind Ops",
                    "status": "active",
                    "team": {
                        "uuid": "team-northwind-1",
                        "name": "Northwind Cloud Team"
                    }
                }
            }))],
        );

        self.set(
            "/v2/spaces/keys?per_page=200&page=1",
            vec![Page::ok(json!({
                "keys": [{
                    "access_key": "DO00BUCKETKEY1",
                    "name": "app-assets-rw",
                    "created_at": recent,
                    "grants": [{ "bucket": "northwind-assets", "permission": "readwrite" }]
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/account/keys?per_page=200&page=1",
            vec![Page::ok(json!({
                "ssh_keys": [{
                    "id": 101,
                    "name": "ops-ed25519",
                    "fingerprint": "aa:bb:cc:dd:ee:01",
                    "public_key": ed25519_ssh_public_key()
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/firewalls?per_page=200&page=1",
            vec![Page::ok(json!({
                "firewalls": [{
                    "id": "fw-prod-1",
                    "name": "prod-web-fw",
                    "status": "succeeded",
                    "droplet_ids": [201],
                    "tags": ["prod"],
                    "inbound_rules": [{
                        "protocol": "tcp",
                        "ports": "443",
                        "action": "allow",
                        "sources": { "addresses": ["0.0.0.0/0"] }
                    }]
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/droplets?per_page=200&page=1",
            vec![Page::ok(json!({
                "droplets": [{
                    "id": 201,
                    "name": "web-prod-1",
                    "status": "active",
                    "created_at": created_old,
                    "region": { "slug": "nyc3" },
                    "tags": ["prod"],
                    "features": ["backups", "monitoring"],
                    "networks": { "v4": [{ "type": "public" }], "v6": [] }
                }],
                "meta": { "total": 1 }
            }))],
        );
        self.set(
            "/v2/droplets?type=gpus&per_page=200&page=1",
            vec![Page::ok(json!({ "droplets": [], "meta": { "total": 0 } }))],
        );
        self.set(
            "/v2/droplets/backups/policies?per_page=200&page=1",
            vec![Page::ok(json!({
                "policies": {
                    "201": {
                        "droplet_id": 201,
                        "backup_enabled": true,
                        "backup_policy": { "plan": "daily", "retention_period_days": 7 }
                    }
                },
                "meta": { "total": 1 }
            }))],
        );
        self.set(
            "/v2/droplets/201/backups?per_page=200&page=1",
            vec![Page::ok(json!({
                "backups": [{ "id": 9001, "type": "backup", "created_at": recent }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/vpcs?per_page=200&page=1",
            vec![Page::ok(json!({
                "vpcs": [{
                    "id": "vpc-prod-nyc3",
                    "name": "prod-nyc3",
                    "region": "nyc3",
                    "ip_range": "10.20.0.0/20",
                    "default": false,
                    "urn": "do:vpc:vpc-prod-nyc3"
                }],
                "meta": { "total": 1 }
            }))],
        );
        self.set(
            "/v2/vpcs/vpc-prod-nyc3/members?per_page=200&page=1",
            vec![Page::ok(json!({
                "members": [{
                    "urn": "do:droplet:201",
                    "name": "web-prod-1",
                    "created_at": created_old
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/load_balancers?per_page=200&page=1",
            vec![Page::ok(json!({
                "load_balancers": [{
                    "id": "lb-prod-1",
                    "name": "web-lb",
                    "type": "REGIONAL",
                    "network": "EXTERNAL",
                    "status": "active",
                    "redirect_http_to_https": true,
                    "tls_cipher_policy": "STRONG",
                    "tag": "prod",
                    "forwarding_rules": [{
                        "entry_protocol": "https",
                        "entry_port": 443,
                        "target_protocol": "http",
                        "target_port": 8080,
                        "certificate_id": "cert-1",
                        "tls_passthrough": false
                    }]
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/databases",
            vec![Page::ok(json!({
                "databases": [{
                    "id": "db-prod-1",
                    "name": "orders-pg",
                    "engine": "advanced_pg",
                    "version": "16",
                    "semantic_version": "16.4",
                    "region": "nyc3",
                    "size": "db-s-2vcpu-4gb",
                    "num_nodes": 2,
                    "project_id": "proj-prod",
                    "tags": ["prod"],
                    "created_at": created_old,
                    "connection": { "ssl": true, "password": CANARY_DB_PASSWORD },
                    "private_connection": { "ssl": true, "password": CANARY_DB_PASSWORD },
                    "standby_connection": { "ssl": true },
                    "version_end_of_life": (now + Duration::days(600)).to_rfc3339(),
                    "maintenance_window": { "day": "sunday", "hour": "03:00:00" }
                }]
            }))],
        );
        self.set(
            "/v2/databases/db-prod-1/firewall",
            vec![Page::ok(json!({
                "rules": [{ "type": "droplet", "value": "201" }]
            }))],
        );
        self.set(
            "/v2/databases/db-prod-1/config",
            vec![Page::ok(json!({
                "config": { "pgaudit": { "feature_enabled": true } }
            }))],
        );
        self.set(
            "/v2/databases/db-prod-1/backups",
            vec![Page::ok(json!({
                "backups": [{ "created_at": recent, "size_gigabytes": 12.4 }]
            }))],
        );
        self.set(
            "/v2/databases/db-prod-1/logsink",
            vec![Page::ok(json!({
                "sinks": [{
                    "sink_id": "ls-1",
                    "sink_name": "siem-rsyslog",
                    "sink_type": "rsyslog",
                    "config": { "tls": true, "datadog_api_key": "must-never-be-stored" }
                }]
            }))],
        );
        self.set(
            "/v2/databases/options",
            vec![Page::ok(json!({
                "options": {
                    "pg": { "versions": ["15", "16"] }
                },
                "version_availability": {
                    "advanced_pg": [{ "version": "16", "end_of_life": (now + Duration::days(600)).to_rfc3339() }]
                }
            }))],
        );

        self.set(
            "/v2/kubernetes/clusters?per_page=200&page=1",
            vec![Page::ok(json!({
                "kubernetes_clusters": [{
                    "id": "doks-prod-1",
                    "name": "prod-k8s",
                    "region": "nyc3",
                    "version": "1.32.1-do.0",
                    "auto_upgrade": true,
                    "surge_upgrade": true,
                    "ha": true,
                    "vpc_uuid": "vpc-prod-nyc3",
                    "isolated_workers": true,
                    "tags": ["prod"],
                    "maintenance_policy": { "day": "sunday", "start_time": "04:00" },
                    "control_plane_firewall": {
                        "enabled": true,
                        "allowed_addresses": ["198.51.100.0/24"]
                    },
                    "sso": {
                        "enabled": true,
                        "required": true,
                        "issuer_url": "https://idp.northwind.example",
                        "client_id": "doks-oidc-client"
                    }
                }],
                "meta": { "total": 1 }
            }))],
        );
        self.set(
            "/v2/kubernetes/options",
            vec![Page::ok(json!({
                "options": { "versions": [{ "slug": "1.32.1-do.0" }] }
            }))],
        );

        self.set(
            "/v2/certificates?per_page=200&page=1",
            vec![Page::ok(json!({
                "certificates": [{
                    "id": "cert-1",
                    "name": "northwind-tls",
                    "type": "lets_encrypt",
                    "state": "verified",
                    "dns_names": ["app.northwind.example"],
                    "not_after": future,
                    "sha1_fingerprint": "11223344"
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/cdn/endpoints?per_page=200&page=1",
            vec![Page::ok(json!({
                "endpoints": [{
                    "id": "cdn-1",
                    "origin": "northwind-assets.nyc3.digitaloceanspaces.com",
                    "endpoint": "northwind-assets.nyc3.cdn.digitaloceanspaces.com",
                    "custom_domain": "cdn.northwind.example",
                    "certificate_id": "cert-1",
                    "ttl": 3600
                }],
                "meta": { "total": 1 }
            }))],
        );

        // Includes CANARY_APP_ENV_VALUE in `value` to verify serde discards it completely.
        self.set(
            "/v2/apps?per_page=200&page=1",
            vec![Page::ok(json!({
                "apps": [{
                    "id": "app-1",
                    "tier_slug": "professional",
                    "spec": {
                        "name": "northwind-api",
                        "enhanced_threat_control_enabled": true,
                        "services": [{
                            "name": "api",
                            "envs": [{
                                "key": "DATABASE_PASSWORD",
                                "scope": "RUN_TIME",
                                "type": "SECRET",
                                "value": CANARY_APP_ENV_VALUE
                            }],
                            "log_destinations": [{
                                "name": "datadog-prod",
                                "datadog": { "api_key": "must-never-be-stored" }
                            }]
                        }]
                    },
                    "domains": [{
                        "spec": {
                            "domain": "api.northwind.example",
                            "type": "PRIMARY",
                            "minimum_tls_version": "1.3"
                        },
                        "phase": "ACTIVE",
                        "certificate_expires_at": future
                    }]
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/volumes?per_page=200&page=1",
            vec![Page::ok(json!({
                "volumes": [{
                    "id": "vol-1",
                    "name": "data-vol",
                    "region": { "slug": "nyc3" },
                    "size_gigabytes": 100,
                    "droplet_ids": [201],
                    "tags": ["prod"]
                }],
                "meta": { "total": 1 }
            }))],
        );
        self.set(
            "/v2/snapshots?resource_type=volume&per_page=200&page=1",
            vec![Page::ok(json!({
                "snapshots": [{
                    "id": "snap-1",
                    "name": "data-vol-daily",
                    "resource_id": "vol-1",
                    "created_at": recent
                }],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/monitoring/alerts?per_page=200&page=1",
            vec![Page::ok(json!({
                "policies": [
                    {
                        "uuid": "alert-droplet-cpu",
                        "description": "Prod Droplet CPU",
                        "type": "v1/insights/droplet/cpu",
                        "enabled": true,
                        "entities": ["201"],
                        "tags": [],
                        "alerts": { "email": ["ops@northwind.example"], "slack": [] }
                    },
                    {
                        "uuid": "alert-db-cpu",
                        "description": "Prod DB CPU",
                        "type": "v1/dbaas/alerts/cpu_alerts",
                        "enabled": true,
                        "entities": ["db-prod-1"],
                        "tags": [],
                        "alerts": { "email": ["ops@northwind.example"], "slack": [] }
                    }
                ],
                "meta": { "total": 2 }
            }))],
        );
        self.set(
            "/v2/monitoring/sinks",
            vec![Page::ok(json!({
                "sinks": [{
                    "destination": {
                        "id": "dest-os-1",
                        "name": "opensearch-prod",
                        "type": "opensearch_dbaas",
                        "config": {
                            "retention_days": 90,
                            "credentials": { "password": CANARY_MONITORING_PASSWORD }
                        }
                    },
                    "resources": [{ "urn": "do:droplet:201" }]
                }]
            }))],
        );
        self.set(
            "/v2/monitoring/sinks/destinations",
            vec![Page::ok(json!({
                "destinations": [{
                    "id": "dest-os-1",
                    "name": "opensearch-prod",
                    "type": "opensearch_dbaas",
                    "config": { "retention_days": 90 }
                }]
            }))],
        );

        self.set(
            "/v2/insights/alert-rules?per_page=200&page=1",
            vec![Page::ok(json!({
                "alert_rules": [{
                    "id": "ins-alert-1",
                    "status": "ALERT_RULE_STATUS_ACTIVE",
                    "spec": {
                        "name": "Insights CPU",
                        "query": {
                            "metric": "do.droplets.cpu_utilization",
                            "resource_urns": ["do:droplet:201"],
                            "tags": []
                        },
                        "notification_channels": [{ "type": "email" }]
                    }
                }],
                "meta": { "total": 1 }
            }))],
        );
        self.set(
            "/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=1",
            vec![Page::ok(json!({
                "destinations": [{
                    "uuid": "dest-siem-1",
                    "name": "SIEM OTLP",
                    "endpoint": "https://user:secret-pass@siem.northwind.example/v1/logs?token=xyz",
                    "enabled": true,
                    "status": {
                        "delivery_status": "DELIVERY_STATUS_ACTIVE",
                        "regions": []
                    }
                }],
                "pagination": { "page": 1, "pages": 1 }
            }))],
        );
        self.set(
            "/v2/insights/log-export/policies?pagination.per_page=200&pagination.page=1",
            vec![Page::ok(json!({
                "policies": [{
                    "uuid": "pol-nyc3-1",
                    "name": "nyc3-export",
                    "destination_uuid": "dest-siem-1",
                    "region": "nyc3",
                    "resource_urns": ["do:droplet:201"],
                    "enabled": true
                }],
                "pagination": { "page": 1, "pages": 1 }
            }))],
        );

        self.set(
            "/v2/microvms?per_page=200&page=1",
            vec![Page::ok(json!({
                "microvms": [{ "id": "mvm-1", "name": "sandbox-1" }],
                "meta": { "total": 1 }
            }))],
        );
        self.set(
            "/v2/microvms/mvm-1/access_tokens",
            vec![Page::ok(json!({
                "access_tokens": [{
                    "id": "tok-1",
                    "micro_vm_id": "mvm-1",
                    "name": "ci-runner",
                    "created_at": recent,
                    "expires_at": future
                }]
            }))],
        );

        self.set(
            "/v2/security/secrets?per_page=200&page=1",
            vec![Page::ok(json!({
                "secrets": [{
                    "secret": "stripe-api-key",
                    "region": "nyc3",
                    "version": 3,
                    "created_at": created_old,
                    "updated_at": recent,
                    "delete_requested_at": null
                }],
                "unavailable_regions": [],
                "meta": { "total": 1 }
            }))],
        );

        self.set(
            "/v2/security/scans/latest",
            vec![Page::ok(json!({
                "scan": {
                    "id": "scan-100",
                    "status": "COMPLETED",
                    "created_at": recent
                }
            }))],
        );
        self.set(
            "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
            vec![Page::ok(json!({ "findings": [], "meta": { "total": 0 } }))],
        );
        self.set(
            "/v2/security/scans/latest?severity=HIGH&per_page=200&page=1",
            vec![Page::ok(json!({ "findings": [], "meta": { "total": 0 } }))],
        );
        self.set(
            "/v2/security/settings",
            vec![Page::ok(json!({
                "settings": {
                    "suppressions": {
                        "resources": [],
                        "meta": { "page": 1, "pages": 1, "total": 0 }
                    }
                },
                "tier_coverage": {
                    "BASIC": {
                        "resources": [
                            "do:droplet:201",
                            "do:dbaas:db-prod-1",
                            "do:kubernetes:doks-prod-1"
                        ],
                        "tags": ["prod"]
                    }
                }
            }))],
        );
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            axum::Json(json!({ "id": "method_not_allowed", "message": "Only GET is allowed." })),
        )
            .into_response();
    }
    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();

    let (page, delay, gate) = {
        let mut inner = inner.lock().unwrap();
        let expected_auth = format!(
            "Bearer {}",
            inner.accepted_token.as_deref().unwrap_or(TOKEN)
        );
        let sent = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let token = sent.strip_prefix("Bearer ").unwrap_or_default().to_owned();
        let account = inner.accounts.get(&token).cloned();
        let authorized = !inner.revoked && (account.is_some() || sent == expected_auth);
        if !authorized {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(
                    json!({ "id": "unauthorized", "message": "Unable to authenticate you." }),
                ),
            )
                .into_response();
        }
        inner.tokens.push(token);
        let hit = {
            let hits = inner.hits.entry(key.clone()).or_default();
            *hits = hits.saturating_add(1);
            *hits
        };
        let gate = if inner.gate.as_ref().is_some_and(|g| g.path == key) {
            inner.gate.take()
        } else {
            None
        };
        let delay = inner.delays.get(&key).copied();
        let Some(pages) = inner.pages.get(&key) else {
            return (
                StatusCode::NOT_FOUND,
                axum::Json(
                    json!({ "id": "not_found", "message": "The resource could not be found." }),
                ),
            )
                .into_response();
        };
        let page = match account {
            Some(account) if key == "/v2/account" => Page::ok(account),
            _ => pages[(hit - 1).min(pages.len() - 1)].clone(),
        };
        (page, delay, gate)
    };

    if let Some(gate) = gate {
        gate.arrived.notify_one();
        gate.release.notified().await;
    }
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }

    let mut response = (page.status, axum::Json(page.body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}
