//! Unit tests for all 29 Render compliance rules, cursor pagination, HTTP error classification,
//! plan gating, offline receipt and portable-bundle replay, config loading, token sealing, and
//! secret redaction. No test calls Render over the network.

use std::{
    collections::BTreeSet,
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::http::StatusCode;
use chrono::{Duration, NaiveDate, Utc};
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Failure, TokenSeal,
    client::{ApiKey, Render, rate_limit_reset, redact_log_endpoint, retry_after},
    deadline, observe_with_tokens,
    routes::ConnectRequest,
    rules::{
        AuditLogEntry, AuditLogWindow, CATALOG, CidrEntry, CustomDomain, CustomDomainsRead, Disk,
        DiskSnapshot, DiskSnapshotsRead, ENV_GROUPS_SCOPED_TO_ENVIRONMENTS, EnvGroup, Environment,
        HeaderRule, HeadersRead, Inputs, KeyValueInstance, Owner, OwnerLogStream,
        OwnerLogStreamConfig, Parameters, Plan, PostgresCredential, PostgresCredentialsRead,
        PostgresInstance, PostgresRecovery, PostgresRecoveryRead, Project, RULES, Receipt,
        ResourceLogStream, RuleAssessment, RuleOutcome, SCOPE_AUDIT_LOGS_READ,
        SCOPE_ENV_GROUPS_READ, SCOPE_ORG_AUDIT_KEY, SCOPE_POSTGRES_READ, SCOPE_SERVICES_READ,
        SCOPE_WORKSPACES_READ, Service, SourceError, TeamMember, V1_RULES, evaluate_all,
        evaluate_all_v1_for_test,
    },
    test_support::{
        DISK_PROD_ID, ENV_PROD_ID, ENV_STAGING_ID, EVG_PROD_ID, FakeRender, KV_QUEUE_ID,
        ORG_AUDIT_TOKEN, ORG_ID, OWNER_ID, OWNER_NAME, PG_PRIMARY_ID, PROJECT_ID, Page,
        SVC_STATIC_ID, SVC_WEB_ID, SVC_WORKER_ID, WORKSPACE_TOKEN, compliant_parameters,
        write_secret_file,
    },
    valid_org_id,
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, LiveProbeOutcome, Outcome, Provider,
        health::HealthState, portable,
    },
    hr_roster::{Person, Recorded, Roster, Status as HrStatus},
    server_secret::EncryptionSecret,
};

const WORKSPACE: &str = "northwind";

fn sample_roster(complete: bool) -> Recorded {
    let today = Utc::now().date_naive();
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: Utc::now(),
            complete,
            people: vec![
                Person {
                    id: "wkr-ana".to_owned(),
                    status: HrStatus::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 10).unwrap()),
                    end_date: None,
                    work_email: Some("ana@northwind.example".to_owned()),
                    manager_id: None,
                    department: Some("Engineering".to_owned()),
                    title: Some("CTO".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "wkr-ben".to_owned(),
                    status: HrStatus::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: Some(NaiveDate::from_ymd_opt(2025, 3, 1).unwrap()),
                    end_date: None,
                    work_email: Some("ben@northwind.example".to_owned()),
                    manager_id: Some("wkr-ana".to_owned()),
                    department: Some("Engineering".to_owned()),
                    title: Some("Engineer".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "wkr-cleo".to_owned(),
                    status: HrStatus::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: Some(NaiveDate::from_ymd_opt(2024, 6, 1).unwrap()),
                    end_date: Some(today - Duration::days(10)),
                    work_email: Some("cleo@northwind.example".to_owned()),
                    manager_id: Some("wkr-ana".to_owned()),
                    department: Some("Engineering".to_owned()),
                    title: Some("Engineer".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
            ],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn compliant_inputs() -> Inputs {
    let now = Utc::now();
    let roster = sample_roster(true);
    let mut inputs = Inputs::empty(now, Plan::Scale, compliant_parameters());
    inputs.hr_roster = Some(roster.roster);
    inputs.hr_roster_provider = Some(roster.provider);
    inputs.org_id = Some(ORG_ID.to_owned());
    inputs.org_audit_token_configured = true;
    inputs.owner = Some(Owner {
        id: OWNER_ID.to_owned(),
        name: OWNER_NAME.to_owned(),
        email: Some("ops@northwind.example".to_owned()),
        owner_type: "team".to_owned(),
        two_factor_auth_enabled: None,
        ip_allow_list: Some(vec![CidrEntry {
            cidr_block: "203.0.113.10/32".to_owned(),
            description: Some("VPN".to_owned()),
        }]),
    });
    inputs.members = vec![
        TeamMember {
            user_id: "usr-ana".to_owned(),
            name: "Ana Admin".to_owned(),
            email: "ana@northwind.example".to_owned(),
            workspace_role: "ADMIN".to_owned(),
            status: Some("active".to_owned()),
            mfa_enabled: Some(true),
        },
        TeamMember {
            user_id: "usr-ben".to_owned(),
            name: "Ben Dev".to_owned(),
            email: "ben@northwind.example".to_owned(),
            workspace_role: "DEVELOPER".to_owned(),
            status: Some("active".to_owned()),
            mfa_enabled: Some(true),
        },
    ];
    inputs.workspace_audit_logs = Some(AuditLogWindow {
        start_time: now - Duration::days(30),
        end_time: now,
        events: vec![AuditLogEntry {
            id: "aud-ws-1".to_owned(),
            timestamp: now - Duration::hours(1),
            event: "ChangeTeam2FAEnforcementEvent".to_owned(),
            status: Some("success".to_owned()),
        }],
        sampled: false,
    });
    inputs.org_audit_logs = Some(AuditLogWindow {
        start_time: now - Duration::days(30),
        end_time: now,
        events: vec![AuditLogEntry {
            id: "aud-org-1".to_owned(),
            timestamp: now - Duration::hours(1),
            event: "CreateSSOConnectionEvent".to_owned(),
            status: Some("success".to_owned()),
        }],
        sampled: false,
    });
    inputs.projects = vec![Project {
        id: PROJECT_ID.to_owned(),
        name: "Core Platform".to_owned(),
        environment_ids: vec![ENV_PROD_ID.to_owned(), ENV_STAGING_ID.to_owned()],
    }];
    inputs.environments = vec![
        Environment {
            id: ENV_PROD_ID.to_owned(),
            name: "production".to_owned(),
            project_id: Some(PROJECT_ID.to_owned()),
            protected_status: Some("protected".to_owned()),
            network_isolation_enabled: Some(true),
            ip_allow_list: Some(vec![CidrEntry {
                cidr_block: "203.0.113.10/32".to_owned(),
                description: Some("VPN".to_owned()),
            }]),
            service_ids: vec![
                SVC_WEB_ID.to_owned(),
                SVC_STATIC_ID.to_owned(),
                SVC_WORKER_ID.to_owned(),
            ],
            database_ids: vec![PG_PRIMARY_ID.to_owned()],
            redis_ids: vec![KV_QUEUE_ID.to_owned()],
            env_group_ids: vec![EVG_PROD_ID.to_owned()],
        },
        Environment {
            id: ENV_STAGING_ID.to_owned(),
            name: "staging".to_owned(),
            project_id: Some(PROJECT_ID.to_owned()),
            protected_status: Some("unprotected".to_owned()),
            network_isolation_enabled: Some(true),
            ip_allow_list: Some(vec![]),
            service_ids: vec![],
            database_ids: vec![],
            redis_ids: vec![],
            env_group_ids: vec![],
        },
    ];
    inputs.services = vec![
        Service {
            id: SVC_WEB_ID.to_owned(),
            name: "northwind-api".to_owned(),
            slug: Some("northwind-api".to_owned()),
            service_type: "web_service".to_owned(),
            environment_id: Some(ENV_PROD_ID.to_owned()),
            suspended: Some("not_suspended".to_owned()),
            plan: Some("standard".to_owned()),
            url: Some("https://northwind-api.onrender.com".to_owned()),
            repo: Some("https://github.com/northwind/api".to_owned()),
            branch: Some("main".to_owned()),
            auto_deploy: None,
            auto_deploy_trigger: Some("checksPass".to_owned()),
            build_source_id: None,
            render_subdomain_policy: Some("disabled".to_owned()),
            ip_allow_list: Some(vec![CidrEntry {
                cidr_block: "203.0.113.10/32".to_owned(),
                description: Some("VPN".to_owned()),
            }]),
        },
        Service {
            id: SVC_STATIC_ID.to_owned(),
            name: "northwind-docs".to_owned(),
            slug: Some("northwind-docs".to_owned()),
            service_type: "static_site".to_owned(),
            environment_id: Some(ENV_PROD_ID.to_owned()),
            suspended: Some("not_suspended".to_owned()),
            plan: None,
            url: Some("https://northwind-docs.onrender.com".to_owned()),
            repo: Some("https://github.com/northwind/docs".to_owned()),
            branch: Some("main".to_owned()),
            auto_deploy: None,
            auto_deploy_trigger: Some("off".to_owned()),
            build_source_id: None,
            render_subdomain_policy: Some("disabled".to_owned()),
            ip_allow_list: None,
        },
        Service {
            id: SVC_WORKER_ID.to_owned(),
            name: "northwind-worker".to_owned(),
            slug: Some("northwind-worker".to_owned()),
            service_type: "background_worker".to_owned(),
            environment_id: Some(ENV_PROD_ID.to_owned()),
            suspended: Some("not_suspended".to_owned()),
            plan: Some("standard".to_owned()),
            url: None,
            repo: Some("https://github.com/northwind/worker".to_owned()),
            branch: Some("main".to_owned()),
            auto_deploy: None,
            auto_deploy_trigger: Some("checksPass".to_owned()),
            build_source_id: None,
            render_subdomain_policy: None,
            ip_allow_list: None,
        },
    ];
    inputs.service_custom_domains.insert(
        SVC_WEB_ID.to_owned(),
        CustomDomainsRead {
            domains: vec![CustomDomain {
                id: "cdm-api".to_owned(),
                name: "api.northwind.example".to_owned(),
                domain_type: Some("subdomain".to_owned()),
                verification_status: Some("verified".to_owned()),
                redirect_for_name: None,
                created_at: Some(now - Duration::days(30)),
            }],
            error: None,
        },
    );
    inputs.service_custom_domains.insert(
        SVC_STATIC_ID.to_owned(),
        CustomDomainsRead {
            domains: vec![CustomDomain {
                id: "cdm-docs".to_owned(),
                name: "docs.northwind.example".to_owned(),
                domain_type: Some("subdomain".to_owned()),
                verification_status: Some("verified".to_owned()),
                redirect_for_name: None,
                created_at: Some(now - Duration::days(30)),
            }],
            error: None,
        },
    );
    inputs.service_headers.insert(
        SVC_STATIC_ID.to_owned(),
        HeadersRead {
            headers: vec![HeaderRule {
                id: Some("hdr-hsts".to_owned()),
                path: "/*".to_owned(),
                name: "Strict-Transport-Security".to_owned(),
                value: "max-age=63072000; includeSubDomains".to_owned(),
            }],
            error: None,
        },
    );
    inputs.postgres = vec![PostgresInstance {
        id: PG_PRIMARY_ID.to_owned(),
        name: "northwind-db".to_owned(),
        environment_id: Some(ENV_PROD_ID.to_owned()),
        region: Some("oregon".to_owned()),
        instance_role: Some("primary".to_owned()),
        suspended: Some("not_suspended".to_owned()),
        status: Some("available".to_owned()),
        plan: Some("2c-8g".to_owned()),
        version: Some("16".to_owned()),
        created_at: Some(now - Duration::days(30)),
        expires_at: None,
        high_availability_enabled: Some(true),
        disk_size_gb: Some(100),
        disk_autoscaling_enabled: Some(true),
        ip_allow_list: Some(vec![CidrEntry {
            cidr_block: "203.0.113.10/32".to_owned(),
            description: Some("VPN".to_owned()),
        }]),
    }];
    inputs.postgres_recovery.insert(
        PG_PRIMARY_ID.to_owned(),
        PostgresRecoveryRead {
            recovery: Some(PostgresRecovery {
                recovery_status: "AVAILABLE".to_owned(),
                starts_at: Some(now - Duration::days(10)),
            }),
            error: None,
        },
    );
    inputs.postgres_credentials.insert(
        PG_PRIMARY_ID.to_owned(),
        PostgresCredentialsRead {
            credentials: vec![PostgresCredential {
                username: "northwind_app_2026".to_owned(),
                is_default: true,
                created_at: Some(now - Duration::days(30)),
                open_connections: Some(8),
            }],
            error: None,
        },
    );
    inputs.key_value = vec![KeyValueInstance {
        id: KV_QUEUE_ID.to_owned(),
        name: "northwind-queue".to_owned(),
        environment_id: Some(ENV_PROD_ID.to_owned()),
        region: Some("oregon".to_owned()),
        status: Some("available".to_owned()),
        plan: Some("standard".to_owned()),
        version: Some("8.1.3".to_owned()),
        ip_allow_list: Some(vec![]),
        persistence_mode: Some("journal_snapshot".to_owned()),
        maxmemory_policy: Some("noeviction".to_owned()),
    }];
    inputs.disks = vec![Disk {
        id: DISK_PROD_ID.to_owned(),
        name: "worker-cache".to_owned(),
        service_id: Some(SVC_WORKER_ID.to_owned()),
        mount_path: Some("/var/data".to_owned()),
        size_gb: Some(20),
        created_at: Some(now - Duration::days(30)),
    }];
    inputs.disk_snapshots.insert(
        DISK_PROD_ID.to_owned(),
        DiskSnapshotsRead {
            snapshots: vec![DiskSnapshot {
                snapshot_key: Some("snap-2026-12-07".to_owned()),
                instance_id: Some("inst-1".to_owned()),
                created_at: Some(now - Duration::hours(2)),
            }],
            error: None,
        },
    );
    inputs.env_groups = vec![EnvGroup {
        id: EVG_PROD_ID.to_owned(),
        name: "prod-app-config".to_owned(),
        environment_id: Some(ENV_PROD_ID.to_owned()),
        service_links: vec![],
        created_at: Some(now - Duration::days(30)),
        updated_at: Some(now - Duration::days(10)),
    }];
    inputs.owner_log_stream = OwnerLogStream::Configured(OwnerLogStreamConfig {
        endpoint: "logs.northwind.example:6514".to_owned(),
        preview: Some("send".to_owned()),
    });
    inputs.resource_log_streams = vec![];
    inputs
}

fn check_of(inputs: &Inputs, rule_id: &str) -> CheckResult {
    evaluate_all(inputs, inputs.observed_at, inputs.observed_at)
        .into_iter()
        .find(|result| result.collection().rule.id == rule_id)
        .unwrap_or_else(|| panic!("missing rule result for {rule_id}"))
}

fn assert_replays_all(inputs: &Inputs) {
    let receipt = Receipt::new(inputs.clone());
    assert_eq!(receipt.assessments.len(), 29);
    let mut stored: Receipt =
        serde_json::from_value(serde_json::to_value(&receipt).unwrap()).unwrap();
    for assessment in &mut stored.assessments {
        assessment.outcome = match assessment.outcome {
            RuleOutcome::Passed => RuleOutcome::Failed,
            RuleOutcome::Failed
            | RuleOutcome::InsufficientEvidence
            | RuleOutcome::NotApplicable => RuleOutcome::Passed,
        };
    }
    assert_eq!(stored.replay(), receipt);
    let results = evaluate_all(inputs, inputs.observed_at, inputs.observed_at);
    assert_eq!(results.len(), 29);
    for result in &results {
        let bundle = portable::export(WORKSPACE, result).unwrap();
        let verified = bundle.replay(RULES.iter().copied()).unwrap();
        assert_eq!(verified.outcome, result.outcome());
    }
}

#[test]
fn catalog_and_rule_identities_ship_all_29_non_secret_rules() {
    const V2_IDS: [&str; 7] = [
        "render-leavers-removed",
        "render-admin-count",
        "render-members-linked-to-people",
        "render-members-allowed-domains",
        "render-no-inactive-members",
        "render-web-services-ip-allowlist-restricted",
        "render-postgres-storage-autoscaling",
    ];
    assert_eq!(RULES.len(), 29);
    assert_eq!(CATALOG.len(), 29);
    assert_eq!(V1_RULES.len(), V2_IDS.len());
    let v2_set: BTreeSet<&str> = V2_IDS.into_iter().collect();
    let v1_ids: BTreeSet<&str> = V1_RULES.iter().map(|rule| rule.id).collect();
    assert_eq!(v1_ids, v2_set);
    for v1 in V1_RULES {
        assert_eq!(v1.version, format!("{}@1", v1.id));
        assert_eq!(v1.provider, Provider::Render);
        assert!(v1.record_addressed);
    }

    let mut ids = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for (rule, catalog_entry) in RULES.iter().zip(CATALOG.iter()) {
        assert_eq!(*rule, catalog_entry.rule);
        assert_eq!(rule.provider, Provider::Render);
        assert!(rule.record_addressed);
        let expected_version = if v2_set.contains(rule.id) {
            format!("{}@2", rule.id)
        } else {
            format!("{}@1", rule.id)
        };
        assert_eq!(rule.version, expected_version);
        assert!(!rule.permissions.is_empty());
        assert!(ids.insert(rule.id), "duplicate rule id {}", rule.id);
        assert!(
            prefixes.insert(rule.check_prefix),
            "duplicate check prefix {}",
            rule.check_prefix
        );
        assert!(!catalog_entry.resource_scope.is_empty());
        assert!(!catalog_entry.how_to_fix.is_empty());
        if v2_set.contains(rule.id) {
            assert_eq!(catalog_entry.versions.len(), 2);
            assert_eq!(catalog_entry.versions[0].version, format!("{}@2", rule.id));
            assert_eq!(catalog_entry.versions[1].version, format!("{}@1", rule.id));
        } else {
            assert_eq!(catalog_entry.versions.len(), 1);
            assert_eq!(catalog_entry.versions[0].version, rule.version);
        }
    }
    assert!(!ids.contains("render-env-vars-secret-hygiene-opt-in"));
}

#[tokio::test]
async fn end_to_end_compliant_collection_passes_all_29_rules_and_never_calls_secret_endpoints() {
    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();
    let org_token = ApiKey::parse(ORG_AUDIT_TOKEN).unwrap();
    let collected = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        Some(sample_roster(true)),
        Some(&ws_token),
        Some(ORG_ID),
        Some(&org_token),
        deadline(),
    )
    .await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessments.len(), 29);
    for assessment in &collected.receipt.assessments {
        assert_eq!(
            assessment.outcome,
            RuleOutcome::Passed,
            "rule {} failed unexpectedly: {}",
            assessment.rule_id,
            assessment.summary
        );
        assert_eq!(assessment.coverage, CoverageState::Complete);
    }
    assert_replays_all(&collected.receipt.inputs);

    // Confirm secret-exposing Render endpoints are NEVER called.
    for path in fake.called_paths() {
        for forbidden in [
            "/webhooks",
            "/connection-info",
            "/exports",
            "/export",
            "/env-vars",
            "/secret-files",
        ] {
            assert!(
                !path.contains(forbidden),
                "forbidden secret-exposing endpoint called: {path}"
            );
        }
    }
}

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;
    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(self.0.clone())
    }
}

#[tokio::test]
async fn secrets_never_appear_in_debug_receipts_observations_bundles_or_tracing_logs() {
    let buffer = SharedBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "ws-key", WORKSPACE_TOKEN);
    let org_file = write_secret_file(dir.path(), "org-key", ORG_AUDIT_TOKEN);
    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();
    let org_token = ApiKey::parse(ORG_AUDIT_TOKEN).unwrap();
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        ws_file,
        Some(ORG_ID.to_owned()),
        Some(org_file),
    );
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[9; 32]));
    let req = ConnectRequest {
        owner_id: None,
        org_id: Some(ORG_ID.to_owned()),
        plan: Some(Plan::Scale),
        parameters: None,
    };

    let collected = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        Some(sample_roster(true)),
        Some(&ws_token),
        Some(ORG_ID),
        Some(&org_token),
        deadline(),
    )
    .await;

    let mut inspected = Vec::new();
    inspected.push(format!("{ws_token:?}"));
    inspected.push(format!("{org_token:?}"));
    inspected.push(format!("{config:?}"));
    inspected.push(format!("{seal:?}"));
    inspected.push(format!("{req:?}"));
    inspected.push(config.secret_reference().reference().to_owned());
    inspected.push(serde_json::to_string(&collected.receipt).unwrap());
    for result in evaluate_all(
        &collected.receipt.inputs,
        collected.started_at,
        collected.finished_at,
    ) {
        let bundle = portable::export(WORKSPACE, &result).unwrap();
        inspected.push(serde_json::to_string(&bundle).unwrap());
    }
    let logs = String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned();
    inspected.push(logs);

    for haystack in inspected {
        assert!(!haystack.contains(WORKSPACE_TOKEN));
        assert!(!haystack.contains(ORG_AUDIT_TOKEN));
    }
    assert_eq!(format!("{ws_token:?}"), "ApiKey(..)");
    assert_eq!(format!("{seal:?}"), "TokenSeal(..)");
}

#[tokio::test]
async fn multi_page_cursor_pagination_and_partial_page_gap_and_rate_limit_and_401_and_403() {
    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone())
        .unwrap()
        .with_page_limit(2)
        .with_backoff_unit(StdDuration::from_millis(5));
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();

    // Two-page services listing (limit=2 -> page 1 has 2 items + cursor, page 2 has 1 item).
    fake.set(
        &format!("/v1/services?ownerId={OWNER_ID}&includePreviews=false&limit=2"),
        vec![Page::ok(json!([
            {"cursor": "c1", "service": {"id": "srv-1", "name": "a", "type": "web_service", "suspended": "not_suspended"}},
            {"cursor": "c2", "service": {"id": "srv-2", "name": "b", "type": "web_service", "suspended": "not_suspended"}}
        ]))],
    );
    fake.set(
        &format!("/v1/services?ownerId={OWNER_ID}&includePreviews=false&limit=2&cursor=c2"),
        vec![Page::ok(json!([
            {"cursor": "c3", "service": {"id": "srv-3", "name": "c", "type": "private_service", "suspended": "not_suspended"}}
        ]))],
    );
    let listing = render
        .services(&ws_token, OWNER_ID, false, deadline())
        .await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 3);

    // Page 2 fails with 500 -> PaginationGap keeping page 1 items.
    fake.set(
        &format!("/v1/services?ownerId={OWNER_ID}&includePreviews=false&limit=2&cursor=c2"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR, json!({}))],
    );
    let partial = render
        .services(&ws_token, OWNER_ID, false, deadline())
        .await;
    assert_eq!(partial.items.len(), 2);
    assert_eq!(partial.error, Some(SourceError::PaginationGap));

    // Repeated cursor loop -> InvalidResponse.
    fake.set(
        &format!("/v1/services?ownerId={OWNER_ID}&includePreviews=false&limit=2&cursor=c2"),
        vec![Page::ok(json!([
            {"cursor": "c1", "service": {"id": "srv-x", "name": "x", "type": "web_service"}},
            {"cursor": "c2", "service": {"id": "srv-y", "name": "y", "type": "web_service"}}
        ]))],
    );
    let looped = render
        .services(&ws_token, OWNER_ID, false, deadline())
        .await;
    assert_eq!(looped.error, Some(SourceError::InvalidResponse));

    // HTTP 429 with Retry-After: 0 retries and succeeds.
    let projects_key = format!("/v1/projects?ownerId={OWNER_ID}&limit=2");
    fake.set(
        &projects_key,
        vec![
            Page::status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"message": "rate limit"}),
            )
            .header("retry-after", "0"),
            Page::ok(json!([{"cursor": "p1", "project": {"id": "prj-1", "name": "P"}}])),
        ],
    );
    let retried = render.projects(&ws_token, OWNER_ID, deadline()).await;
    assert_eq!(retried.error, None);
    assert_eq!(retried.items.len(), 1);
    assert_eq!(fake.hits(&projects_key), 2);

    // Continuous HTTP 429 without Retry-After exhausts exponential backoff retries -> RateLimited.
    let kv_key = format!("/v1/key-value?ownerId={OWNER_ID}&limit=2");
    fake.set(
        &kv_key,
        vec![Page::status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"message": "rate limit"}),
        )],
    );
    let limited = render.key_value(&ws_token, OWNER_ID, deadline()).await;
    assert_eq!(limited.error, Some(SourceError::RateLimited));
    assert_eq!(fake.hits(&kv_key), 5);

    // HTTP 403 insufficient_token_scope -> PermissionDenied.
    fake.set(
        &format!("/v1/postgres/{PG_PRIMARY_ID}/credentials"),
        vec![Page::forbidden_scope("postgres:read")],
    );
    let denied = render
        .postgres_credentials(&ws_token, PG_PRIMARY_ID, deadline())
        .await;
    assert_eq!(denied.error, Some(SourceError::PermissionDenied));

    // HTTP 403 plan-gated & HTTP 402 -> PlanNotIncluded.
    fake.set(
        &format!("/v1/owners/{OWNER_ID}/audit-logs"),
        vec![Page::plan_gated(
            "Audit logs are not available on your hobby plan",
        )],
    );
    let plan_err = render
        .workspace_audit_logs(
            &ws_token,
            OWNER_ID,
            Utc::now() - Duration::days(7),
            Utc::now(),
            deadline(),
        )
        .await;
    assert_eq!(plan_err, Err(SourceError::PlanNotIncluded));

    // Cursor-wrapped /env-groups also works alongside bare arrays.
    fake.set(
        &format!("/v1/env-groups?ownerId={OWNER_ID}&limit=2"),
        vec![Page::ok(json!([
            {"cursor": "e1", "envGroup": {"id": "evg-1", "name": "g1", "environmentId": ENV_PROD_ID}}
        ]))],
    );
    let wrapped_evg = render.env_groups(&ws_token, OWNER_ID, deadline()).await;
    assert_eq!(wrapped_evg.error, None);
    assert_eq!(wrapped_evg.items.len(), 1);

    // HTTP 401 -> Authentication (never PermissionDenied) and HealthState::Revoked.
    fake.revoke_workspace();
    let revoked = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        None,
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert_eq!(revoked.failure, Some(Failure::TokenRefused));
    assert_eq!(revoked.health.state, HealthState::Revoked);
    assert_eq!(
        revoked.receipt.inputs.owner_error,
        Some(SourceError::Authentication)
    );
    assert_replays_all(&revoked.receipt.inputs);
}

#[test]
fn retry_after_parses_seconds_and_http_dates() {
    let now = Utc::now();
    assert_eq!(retry_after("12", now), Some(StdDuration::from_secs(12)));
    assert_eq!(retry_after("0", now), Some(StdDuration::ZERO));
    assert_eq!(retry_after("invalid", now), None);
    let future = now + Duration::seconds(30);
    let formatted = future.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    let parsed = retry_after(&formatted, now).unwrap();
    assert!(parsed.as_secs() <= 31);
}

#[test]
fn config_load_and_token_seal_enforce_security_invariants() {
    let private_policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let secret = || Ok(Some(EncryptionSecret::from_bytes(&[42; 32])));
    let no_secret = || Ok(None);

    let map = |pairs: &[(&str, &str)]| {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| owned.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };

    let dir = tempfile::tempdir().unwrap();
    let tok_path = write_secret_file(dir.path(), "ws-token", WORKSPACE_TOKEN);
    let org_path = write_secret_file(dir.path(), "org-token", ORG_AUDIT_TOKEN);
    let missing_path = dir.path().join("does-not-exist");
    let empty_path = dir.path().join("empty-token");
    std::fs::write(&empty_path, "\n").unwrap();
    let huge_path = dir.path().join("huge-token");
    std::fs::write(&huge_path, "a".repeat(8192)).unwrap();
    let symlink_path = dir.path().join("symlink-token");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&tok_path, &symlink_path).unwrap();

    assert!(
        Config::load_with(&private_policy, true, &map(&[]), secret)
            .unwrap()
            .is_none()
    );
    // Missing OPEN_COMPLIANCE_RENDER_TOKEN_FILE is refused.
    let no_token_file = [("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE)];
    let missing_err = Config::load_with(&private_policy, true, &map(&no_token_file), secret)
        .unwrap_err()
        .to_string();
    assert!(
        missing_err.contains("OPEN_COMPLIANCE_RENDER_TOKEN_FILE"),
        "{missing_err}"
    );

    let base = [
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            tok_path.to_str().unwrap(),
        ),
    ];
    assert!(Config::load_with(&demo_policy, true, &map(&base), secret).is_err());
    assert!(Config::load_with(&private_policy, false, &map(&base), secret).is_err());
    assert!(Config::load_with(&private_policy, true, &map(&base), no_secret).is_err());

    // Missing, empty, directory, oversized, and symlinked secret files are refused at startup.
    for bad_path in [
        missing_path.as_path(),
        empty_path.as_path(),
        dir.path(),
        huge_path.as_path(),
    ] {
        let bad = [
            ("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE),
            (
                "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
                bad_path.to_str().unwrap(),
            ),
        ];
        assert!(
            Config::load_with(&private_policy, true, &map(&bad), secret).is_err(),
            "expected startup refusal for {:?}",
            bad_path
        );
    }
    #[cfg(unix)]
    {
        let sym = [
            ("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE),
            (
                "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
                symlink_path.to_str().unwrap(),
            ),
        ];
        assert!(Config::load_with(&private_policy, true, &map(&sym), secret).is_err());
    }

    // Unpaired org_id without org_audit_token_file is refused.
    let unpaired = [
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            tok_path.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_ORG_ID", ORG_ID),
    ];
    assert!(Config::load_with(&private_policy, true, &map(&unpaired), secret).is_err());

    // Dot-segment org_id is refused.
    let dot_org = [
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            tok_path.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_ORG_ID", ".."),
        (
            "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
            org_path.to_str().unwrap(),
        ),
    ];
    assert!(Config::load_with(&private_policy, true, &map(&dot_org), secret).is_err());

    // Unreadable org audit token file is refused at startup.
    let bad_org_file = [
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            tok_path.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_ORG_ID", ORG_ID),
        (
            "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
            missing_path.to_str().unwrap(),
        ),
    ];
    assert!(Config::load_with(&private_policy, true, &map(&bad_org_file), secret).is_err());

    // Workspace + regular token file loads cleanly and reports accurate file secret reference.
    let cfg = Config::load_with(&private_policy, true, &map(&base), secret)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.workspace(), WORKSPACE);
    assert!(cfg.has_token_file());
    assert_eq!(
        cfg.secret_reference().reference(),
        tok_path.to_str().unwrap()
    );

    // Paired org audit config + token file.
    let full = [
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", WORKSPACE),
        (
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            tok_path.to_str().unwrap(),
        ),
        ("OPEN_COMPLIANCE_RENDER_ORG_ID", ORG_ID),
        (
            "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
            org_path.to_str().unwrap(),
        ),
    ];
    let cfg_full = Config::load_with(&private_policy, true, &map(&full), secret)
        .unwrap()
        .unwrap();
    assert!(cfg_full.has_token_file());
    assert!(cfg_full.has_org_audit_token_file());
    assert!(
        !cfg_full
            .secret_reference()
            .reference()
            .contains(WORKSPACE_TOKEN)
    );

    // TokenSeal round-trip and AAD domain separation.
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[77; 32]));
    let ws = ApiKey::parse(WORKSPACE_TOKEN).unwrap();
    let org = ApiKey::parse(ORG_AUDIT_TOKEN).unwrap();
    let sealed_ws = seal.seal_workspace_token(WORKSPACE, OWNER_ID, &ws).unwrap();
    let sealed_org = seal.seal_org_audit_token(WORKSPACE, ORG_ID, &org).unwrap();
    assert_eq!(
        seal.open_workspace_token(WORKSPACE, OWNER_ID, &sealed_ws),
        Some(ws.clone())
    );
    assert_eq!(
        seal.open_org_audit_token(WORKSPACE, ORG_ID, &sealed_org),
        Some(org)
    );
    // Cross-domain / cross-workspace decryption must fail.
    assert!(
        seal.open_org_audit_token(WORKSPACE, OWNER_ID, &sealed_ws)
            .is_none()
    );
    assert!(
        seal.open_workspace_token("other-ws", OWNER_ID, &sealed_ws)
            .is_none()
    );
    assert!(
        seal.open_workspace_token(WORKSPACE, "other-owner", &sealed_ws)
            .is_none()
    );
}

// =============================================================================
// Per-rule pass, fail, AND insufficient-evidence tests for ALL 29 rules
// =============================================================================

#[test]
fn rules_01_to_05_access_and_audit_logs_cover_pass_fail_and_insufficient() {
    // 1. render-admins-mfa
    let base = compliant_inputs();
    assert_eq!(
        check_of(&base, "render-admins-mfa").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.members[0].mfa_enabled = Some(false);
    assert_eq!(
        check_of(&fail, "render-admins-mfa").outcome(),
        Outcome::Failed
    );
    let mut denied = base.clone();
    denied.members_error = Some(SourceError::PermissionDenied);
    let res = check_of(&denied, "render-admins-mfa");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        res.observations()
            .iter()
            .any(|o| o.detail.contains(SCOPE_WORKSPACES_READ))
    );

    // Personal Hobby workspace owner MFA
    let mut hobby = base.clone();
    hobby.owner.as_mut().unwrap().owner_type = "user".to_owned();
    hobby.owner.as_mut().unwrap().two_factor_auth_enabled = Some(true);
    assert_eq!(
        check_of(&hobby, "render-admins-mfa").outcome(),
        Outcome::Passed
    );
    hobby.owner.as_mut().unwrap().two_factor_auth_enabled = Some(false);
    assert_eq!(
        check_of(&hobby, "render-admins-mfa").outcome(),
        Outcome::Failed
    );

    // 2. render-all-members-mfa
    assert_eq!(
        check_of(&base, "render-all-members-mfa").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.members[1].mfa_enabled = Some(false);
    assert_eq!(
        check_of(&fail, "render-all-members-mfa").outcome(),
        Outcome::Failed
    );
    let mut empty = base.clone();
    empty.members.clear();
    assert_eq!(
        check_of(&empty, "render-all-members-mfa").outcome(),
        Outcome::InsufficientEvidence
    );

    // 3. render-leavers-removed
    assert_eq!(
        check_of(&base, "render-leavers-removed").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.members.push(TeamMember {
        user_id: "usr-cleo".to_owned(),
        name: "Cleo Leaver".to_owned(),
        email: "cleo@northwind.example".to_owned(),
        workspace_role: "DEVELOPER".to_owned(),
        status: Some("active".to_owned()),
        mfa_enabled: Some(true),
    });
    assert_eq!(
        check_of(&fail, "render-leavers-removed").outcome(),
        Outcome::Failed
    );
    let mut no_roster = base.clone();
    no_roster.hr_roster = None;
    assert_eq!(
        check_of(&no_roster, "render-leavers-removed").outcome(),
        Outcome::InsufficientEvidence
    );
    let mut unset_grace = base.clone();
    unset_grace.parameters.leaver_grace_days = None;
    let res = check_of(&unset_grace, "render-leavers-removed");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        !res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(res.blocking_settings(), ["Leaver grace days"]);
    let bundle = portable::export(WORKSPACE, &res).expect("export leavers result");
    let verified = bundle
        .replay(RULES.iter().copied())
        .expect("replay leavers result");
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
    let mut personal = base.clone();
    personal.owner.as_mut().unwrap().owner_type = "user".to_owned();
    let res = check_of(&personal, "render-leavers-removed");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 4. render-workspace-audit-logs-active
    assert_eq!(
        check_of(&base, "render-workspace-audit-logs-active").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.workspace_audit_logs.as_mut().unwrap().events.clear();
    assert_eq!(
        check_of(&fail, "render-workspace-audit-logs-active").outcome(),
        Outcome::Failed
    );
    let mut hobby_plan = base.clone();
    hobby_plan.plan = Plan::Hobby;
    let res = check_of(&hobby_plan, "render-workspace-audit-logs-active");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    let mut denied_ws = base.clone();
    denied_ws.workspace_audit_logs = None;
    denied_ws.workspace_audit_logs_error = Some(SourceError::PermissionDenied);
    let res = check_of(&denied_ws, "render-workspace-audit-logs-active");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        res.observations()
            .iter()
            .any(|o| o.detail.contains(SCOPE_AUDIT_LOGS_READ))
    );

    // 5. render-org-audit-logs-active
    assert_eq!(
        check_of(&base, "render-org-audit-logs-active").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.org_audit_logs.as_mut().unwrap().events.clear();
    assert_eq!(
        check_of(&fail, "render-org-audit-logs-active").outcome(),
        Outcome::Failed
    );
    let mut pro_plan = base.clone();
    pro_plan.plan = Plan::Pro;
    let res = check_of(&pro_plan, "render-org-audit-logs-active");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    let mut unconfigured = base.clone();
    unconfigured.org_id = None;
    unconfigured.org_audit_token_configured = false;
    let res = check_of(&unconfigured, "render-org-audit-logs-active");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.observations()
            .iter()
            .any(|o| o.detail.contains(SCOPE_ORG_AUDIT_KEY))
    );
}

#[test]
fn rules_06_to_11_member_hygiene_and_datastore_ip_allowlists() {
    let base = compliant_inputs();

    // 6. render-admin-count
    assert_eq!(
        check_of(&base, "render-admin-count").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.parameters.min_admins = Some(2);
    assert_eq!(
        check_of(&fail, "render-admin-count").outcome(),
        Outcome::Failed
    );
    let mut unset = base.clone();
    unset.parameters.min_admins = None;
    unset.parameters.max_admins = None;
    assert_eq!(
        check_of(&unset, "render-admin-count").outcome(),
        Outcome::InsufficientEvidence
    );

    // 7. render-members-linked-to-people
    assert_eq!(
        check_of(&base, "render-members-linked-to-people").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.members.push(TeamMember {
        user_id: "usr-rogue".to_owned(),
        name: "Rogue".to_owned(),
        email: "rogue@outside.example".to_owned(),
        workspace_role: "DEVELOPER".to_owned(),
        status: Some("active".to_owned()),
        mfa_enabled: Some(true),
    });
    assert_eq!(
        check_of(&fail, "render-members-linked-to-people").outcome(),
        Outcome::Failed
    );
    let mut partial_hr = base.clone();
    partial_hr.hr_roster.as_mut().unwrap().complete = false;
    assert_eq!(
        check_of(&partial_hr, "render-members-linked-to-people").outcome(),
        Outcome::InsufficientEvidence
    );

    // 8. render-members-allowed-domains
    assert_eq!(
        check_of(&base, "render-members-allowed-domains").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.members[1].email = "ben@gmail.com".to_owned();
    assert_eq!(
        check_of(&fail, "render-members-allowed-domains").outcome(),
        Outcome::Failed
    );
    let mut unset = base.clone();
    unset.parameters.allowed_member_domains = None;
    assert_eq!(
        check_of(&unset, "render-members-allowed-domains").outcome(),
        Outcome::InsufficientEvidence
    );

    // 9. render-no-inactive-members
    assert_eq!(
        check_of(&base, "render-no-inactive-members").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.members[1].status = Some("inactive".to_owned());
    assert_eq!(
        check_of(&fail, "render-no-inactive-members").outcome(),
        Outcome::Failed
    );
    let mut absent = base.clone();
    absent.members[1].status = None;
    assert_eq!(
        check_of(&absent, "render-no-inactive-members").outcome(),
        Outcome::InsufficientEvidence
    );

    // 10. render-postgres-ip-allowlist-restricted
    assert_eq!(
        check_of(&base, "render-postgres-ip-allowlist-restricted").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.postgres[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: Some("everywhere".to_owned()),
    }]);
    assert_eq!(
        check_of(&fail, "render-postgres-ip-allowlist-restricted").outcome(),
        Outcome::Failed
    );
    let mut gap = base.clone();
    gap.postgres_error = Some(SourceError::PaginationGap);
    let res = check_of(&gap, "render-postgres-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );

    // 11. render-key-value-ip-allowlist-restricted
    assert_eq!(
        check_of(&base, "render-key-value-ip-allowlist-restricted").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.key_value[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }]);
    assert_eq!(
        check_of(&fail, "render-key-value-ip-allowlist-restricted").outcome(),
        Outcome::Failed
    );
    let mut limited = base.clone();
    limited.key_value_error = Some(SourceError::RateLimited);
    let res = check_of(&limited, "render-key-value-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::RateLimit]
    );
}

#[test]
fn rules_12_to_18_pitr_versions_environments_logs_services_and_domains() {
    let base = compliant_inputs();

    // 12. render-postgres-pitr-available
    assert_eq!(
        check_of(&base, "render-postgres-pitr-available").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.postgres_recovery
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .recovery
        .as_mut()
        .unwrap()
        .recovery_status = "NOT_AVAILABLE".to_owned();
    assert_eq!(
        check_of(&fail, "render-postgres-pitr-available").outcome(),
        Outcome::Failed
    );
    let mut free_pg = base.clone();
    free_pg.postgres[0].plan = Some("free".to_owned());
    let res = check_of(&free_pg, "render-postgres-pitr-available");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 13. render-postgres-supported-version
    assert_eq!(
        check_of(&base, "render-postgres-supported-version").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.postgres[0].version = Some("14".to_owned());
    assert_eq!(
        check_of(&fail, "render-postgres-supported-version").outcome(),
        Outcome::Failed
    );
    let mut missing = base.clone();
    missing.postgres[0].version = None;
    assert_eq!(
        check_of(&missing, "render-postgres-supported-version").outcome(),
        Outcome::InsufficientEvidence
    );

    // 14. render-production-environments-protected
    assert_eq!(
        check_of(&base, "render-production-environments-protected").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.environments[0].protected_status = Some("unprotected".to_owned());
    assert_eq!(
        check_of(&fail, "render-production-environments-protected").outcome(),
        Outcome::Failed
    );
    let mut unset = base.clone();
    unset.parameters.protected_environment_ids = None;
    unset.parameters.protected_environment_name_patterns = None;
    assert_eq!(
        check_of(&unset, "render-production-environments-protected").outcome(),
        Outcome::InsufficientEvidence
    );

    // 15. render-log-stream-configured
    assert_eq!(
        check_of(&base, "render-log-stream-configured").outcome(),
        Outcome::Passed
    );
    let mut fail_404 = base.clone();
    fail_404.owner_log_stream = OwnerLogStream::NotConfigured;
    assert_eq!(
        check_of(&fail_404, "render-log-stream-configured").outcome(),
        Outcome::Failed
    );
    let mut fail_drop = base.clone();
    fail_drop.resource_log_streams.push(ResourceLogStream {
        resource_id: SVC_WEB_ID.to_owned(),
        setting: "drop".to_owned(),
        endpoint: None,
    });
    assert_eq!(
        check_of(&fail_drop, "render-log-stream-configured").outcome(),
        Outcome::Failed
    );
    let mut denied = base.clone();
    denied.owner_log_stream = OwnerLogStream::Error(SourceError::PermissionDenied);
    let res = check_of(&denied, "render-log-stream-configured");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    // Hobby with owner default stream and unavailable overrides passes per spec.
    let mut hobby_stream = base.clone();
    hobby_stream.plan = Plan::Hobby;
    hobby_stream.resource_log_streams_error = Some(SourceError::PlanNotIncluded);
    assert_eq!(
        check_of(&hobby_stream, "render-log-stream-configured").outcome(),
        Outcome::Passed
    );

    // 16. render-environment-network-isolation
    assert_eq!(
        check_of(&base, "render-environment-network-isolation").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.environments[1].network_isolation_enabled = Some(false);
    assert_eq!(
        check_of(&fail, "render-environment-network-isolation").outcome(),
        Outcome::Failed
    );
    let mut hobby_iso = base.clone();
    hobby_iso.plan = Plan::Hobby;
    for env in &mut hobby_iso.environments {
        env.network_isolation_enabled = Some(false);
    }
    let res = check_of(&hobby_iso, "render-environment-network-isolation");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 17. render-public-services-approved
    assert_eq!(
        check_of(&base, "render-public-services-approved").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.parameters.approved_public_service_ids = Some(vec![SVC_WEB_ID.to_owned()]);
    assert_eq!(
        check_of(&fail, "render-public-services-approved").outcome(),
        Outcome::Failed
    );
    let mut unset = base.clone();
    unset.parameters.approved_public_service_ids = None;
    assert_eq!(
        check_of(&unset, "render-public-services-approved").outcome(),
        Outcome::InsufficientEvidence
    );

    // 18. render-custom-domains-verified
    assert_eq!(
        check_of(&base, "render-custom-domains-verified").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.service_custom_domains
        .get_mut(SVC_WEB_ID)
        .unwrap()
        .domains[0]
        .verification_status = Some("unverified".to_owned());
    assert_eq!(
        check_of(&fail, "render-custom-domains-verified").outcome(),
        Outcome::Failed
    );
    let mut denied = base.clone();
    denied
        .service_custom_domains
        .get_mut(SVC_WEB_ID)
        .unwrap()
        .error = Some(SourceError::PermissionDenied);
    assert_eq!(
        check_of(&denied, "render-custom-domains-verified").outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn rules_19_to_29_ha_disks_env_groups_kv_deploys_web_ip_subdomain_hsts_autoscaling_credentials() {
    let base = compliant_inputs();

    // 19. render-postgres-high-availability
    assert_eq!(
        check_of(&base, "render-postgres-high-availability").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.postgres[0].high_availability_enabled = Some(false);
    assert_eq!(
        check_of(&fail, "render-postgres-high-availability").outcome(),
        Outcome::Failed
    );
    for ineligible_plan in ["free", "0.5c-1g", "custom"] {
        let mut gated = base.clone();
        gated.postgres[0].plan = Some(ineligible_plan.to_owned());
        gated.postgres[0].high_availability_enabled = Some(false);
        let res = check_of(&gated, "render-postgres-high-availability");
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "{ineligible_plan}"
        );
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence]
        );
    }

    // 20. render-disks-snapshots-recent
    assert_eq!(
        check_of(&base, "render-disks-snapshots-recent").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.disk_snapshots.get_mut(DISK_PROD_ID).unwrap().snapshots[0].created_at =
        Some(base.observed_at - Duration::hours(48));
    assert_eq!(
        check_of(&fail, "render-disks-snapshots-recent").outcome(),
        Outcome::Failed
    );
    let mut free_svc = base.clone();
    free_svc.disks.clear();
    for svc in &mut free_svc.services {
        svc.plan = Some("free".to_owned());
    }
    let res = check_of(&free_svc, "render-disks-snapshots-recent");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 21. render-env-groups-scoped-to-environments
    assert_eq!(
        check_of(&base, ENV_GROUPS_SCOPED_TO_ENVIRONMENTS.id).outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.env_groups[0].environment_id = None;
    assert_eq!(
        check_of(&fail, ENV_GROUPS_SCOPED_TO_ENVIRONMENTS.id).outcome(),
        Outcome::Failed
    );
    let mut denied = base.clone();
    denied.env_groups_error = Some(SourceError::PermissionDenied);
    let res = check_of(&denied, ENV_GROUPS_SCOPED_TO_ENVIRONMENTS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.observations()
            .iter()
            .any(|o| o.detail.contains(SCOPE_ENV_GROUPS_READ))
    );

    // 22. render-key-value-supported-engine
    assert_eq!(
        check_of(&base, "render-key-value-supported-engine").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.key_value[0].version = Some("6.2.14".to_owned());
    assert_eq!(
        check_of(&fail, "render-key-value-supported-engine").outcome(),
        Outcome::Failed
    );
    let mut unparseable = base.clone();
    unparseable.key_value[0].version = Some("unknown".to_owned());
    assert_eq!(
        check_of(&unparseable, "render-key-value-supported-engine").outcome(),
        Outcome::InsufficientEvidence
    );

    // 23. render-services-deploy-after-ci-or-manual
    assert_eq!(
        check_of(&base, "render-services-deploy-after-ci-or-manual").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.services[0].auto_deploy_trigger = Some("commit".to_owned());
    assert_eq!(
        check_of(&fail, "render-services-deploy-after-ci-or-manual").outcome(),
        Outcome::Failed
    );
    let mut multi_env_unset = base.clone();
    multi_env_unset.parameters.production_environment_ids = None;
    multi_env_unset.parameters.production_service_ids = None;
    assert_eq!(
        check_of(
            &multi_env_unset,
            "render-services-deploy-after-ci-or-manual"
        )
        .outcome(),
        Outcome::InsufficientEvidence
    );

    // 24. render-web-services-ip-allowlist-restricted
    assert_eq!(
        check_of(&base, "render-web-services-ip-allowlist-restricted").outcome(),
        Outcome::Passed
    );
    let unrestricted_rule = vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }];
    let mut fail = base.clone();
    fail.owner.as_mut().unwrap().ip_allow_list = Some(unrestricted_rule.clone());
    fail.environments[0].ip_allow_list = Some(unrestricted_rule.clone());
    fail.services[0].ip_allow_list = Some(unrestricted_rule);
    assert_eq!(
        check_of(&fail, "render-web-services-ip-allowlist-restricted").outcome(),
        Outcome::Failed
    );
    let mut omitted = fail.clone();
    omitted.environments[0].ip_allow_list = None;
    omitted.services[0].ip_allow_list = None;
    let omitted_res = check_of(&omitted, "render-web-services-ip-allowlist-restricted");
    assert_eq!(omitted_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        omitted_res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    let mut pro_plan = fail.clone();
    pro_plan.plan = Plan::Pro;
    let res = check_of(&pro_plan, "render-web-services-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 25. render-custom-domain-onrender-subdomain-disabled
    assert_eq!(
        check_of(&base, "render-custom-domain-onrender-subdomain-disabled").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.services[0].render_subdomain_policy = Some("enabled".to_owned());
    assert_eq!(
        check_of(&fail, "render-custom-domain-onrender-subdomain-disabled").outcome(),
        Outcome::Failed
    );
    let mut absent = base.clone();
    absent.services[0].render_subdomain_policy = None;
    assert_eq!(
        check_of(&absent, "render-custom-domain-onrender-subdomain-disabled").outcome(),
        Outcome::InsufficientEvidence
    );

    // 26. render-static-sites-hsts-header
    assert_eq!(
        check_of(&base, "render-static-sites-hsts-header").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.service_headers.get_mut(SVC_STATIC_ID).unwrap().headers[0].value =
        "max-age=300".to_owned();
    assert_eq!(
        check_of(&fail, "render-static-sites-hsts-header").outcome(),
        Outcome::Failed
    );
    let mut unset = base.clone();
    unset.parameters.min_hsts_max_age_seconds = None;
    assert_eq!(
        check_of(&unset, "render-static-sites-hsts-header").outcome(),
        Outcome::InsufficientEvidence
    );

    // 27. render-key-value-persistence-enabled
    assert_eq!(
        check_of(&base, "render-key-value-persistence-enabled").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.key_value[0].persistence_mode = Some("off".to_owned());
    assert_eq!(
        check_of(&fail, "render-key-value-persistence-enabled").outcome(),
        Outcome::Failed
    );
    let mut free_kv = base.clone();
    free_kv.key_value[0].plan = Some("free".to_owned());
    free_kv.key_value[0].persistence_mode = Some("off".to_owned());
    let res = check_of(&free_kv, "render-key-value-persistence-enabled");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 28. render-postgres-storage-autoscaling
    assert_eq!(
        check_of(&base, "render-postgres-storage-autoscaling").outcome(),
        Outcome::Passed
    );
    let mut fail = base.clone();
    fail.postgres[0].disk_autoscaling_enabled = Some(false);
    assert_eq!(
        check_of(&fail, "render-postgres-storage-autoscaling").outcome(),
        Outcome::Failed
    );
    for gated_plan in ["free", "standard", "custom"] {
        let mut gated = base.clone();
        gated.postgres[0].plan = Some(gated_plan.to_owned());
        gated.postgres[0].disk_autoscaling_enabled = Some(false);
        let res = check_of(&gated, "render-postgres-storage-autoscaling");
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence, "{gated_plan}");
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence]
        );
    }

    // 29. render-postgres-credential-rotation
    assert_eq!(
        check_of(&base, "render-postgres-credential-rotation").outcome(),
        Outcome::Passed
    );
    let mut fail_old = base.clone();
    fail_old
        .postgres_credentials
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .credentials[0]
        .created_at = Some(base.observed_at - Duration::days(400));
    assert_eq!(
        check_of(&fail_old, "render-postgres-credential-rotation").outcome(),
        Outcome::Failed
    );
    let mut fail_stale = base.clone();
    fail_stale
        .postgres_credentials
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .credentials
        .push(PostgresCredential {
            username: "northwind_old_2025".to_owned(),
            is_default: false,
            created_at: Some(base.observed_at - Duration::days(300)),
            open_connections: Some(0),
        });
    assert_eq!(
        check_of(&fail_stale, "render-postgres-credential-rotation").outcome(),
        Outcome::Failed
    );
    let mut denied_creds = base.clone();
    denied_creds
        .postgres_credentials
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .error = Some(SourceError::PermissionDenied);
    let res = check_of(&denied_creds, "render-postgres-credential-rotation");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        res.observations().iter().all(|o| {
            !o.detail
                .contains("Grant `Postgres > Postgres instances: Read`")
                && !o.detail.contains("Grant `Postgres > Postgres credentials")
        }),
        "403 on /credentials must not instruct granting Postgres instances or credential-secret scopes: {:?}",
        res.observations()
    );

    // Verify offline replay works for mixed failing + insufficient states too.
    assert_replays_all(&fail_old);
    assert_replays_all(&denied_creds);
}

#[test]
fn connect_request_refuses_raw_token_fields_and_unknown_fields() {
    assert!(serde_json::from_value::<ConnectRequest>(json!({"token": WORKSPACE_TOKEN})).is_err());
    assert!(
        serde_json::from_value::<ConnectRequest>(json!({"orgAuditToken": ORG_AUDIT_TOKEN}))
            .is_err()
    );
    assert!(serde_json::from_value::<ConnectRequest>(json!({"unexpected": true})).is_err());
    let valid: ConnectRequest = serde_json::from_value(json!({
        "ownerId": OWNER_ID,
        "orgId": ORG_ID,
        "plan": "enterprise",
        "parameters": compliant_parameters()
    }))
    .unwrap();
    assert_eq!(valid.owner_id.as_deref(), Some(OWNER_ID));
    assert_eq!(valid.org_id.as_deref(), Some(ORG_ID));
}

#[tokio::test]
async fn probe_live_classifies_verified_refused_unreachable_and_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let tok_file = write_secret_file(dir.path(), "ws-key", WORKSPACE_TOKEN);
    let org_file = write_secret_file(dir.path(), "org-key", ORG_AUDIT_TOKEN);
    let fake = FakeRender::start().await;
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        tok_file.clone(),
        Some(ORG_ID.to_owned()),
        Some(org_file),
    );
    assert_eq!(config.probe_live().await, LiveProbeOutcome::Verified);

    // Non-401/non-PlanNotIncluded org audit probe error reports Unreachable.
    fake.set(
        &format!("/v1/organizations/{ORG_ID}/audit-logs"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR, json!({}))],
    );
    assert_eq!(config.probe_live().await, LiveProbeOutcome::Unreachable);

    // Revoked org audit key reports CredentialRefused.
    fake.revoke_org_audit();
    assert_eq!(
        config.probe_live().await,
        LiveProbeOutcome::CredentialRefused
    );

    // Revoked workspace key reports CredentialRefused.
    fake.revoke_workspace();
    assert_eq!(
        config.probe_live().await,
        LiveProbeOutcome::CredentialRefused
    );

    // Removed secret file reports CredentialUnreadable.
    std::fs::remove_file(&tok_file).unwrap();
    assert_eq!(
        config.probe_live().await,
        LiveProbeOutcome::CredentialUnreadable
    );
}

#[test]
fn numeric_parameters_validate_upper_bounds_and_u32_max_never_panics_on_replay() {
    assert!(compliant_parameters().validate().is_ok());

    let cases: Vec<(&str, Parameters)> = vec![
        (
            "leaver_grace_days",
            Parameters {
                leaver_grace_days: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "audit_log_lookback_days",
            Parameters {
                audit_log_lookback_days: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "audit_log_lookback_days",
            Parameters {
                audit_log_lookback_days: Some(0),
                ..Default::default()
            },
        ),
        (
            "org_audit_log_lookback_days",
            Parameters {
                org_audit_log_lookback_days: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "min_admins",
            Parameters {
                min_admins: Some(5),
                max_admins: Some(2),
                ..Default::default()
            },
        ),
        (
            "min_allowed_prefix_length",
            Parameters {
                min_allowed_prefix_length: Some(u8::MAX),
                ..Default::default()
            },
        ),
        (
            "initial_backup_grace_hours",
            Parameters {
                initial_backup_grace_hours: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "min_recovery_window_days",
            Parameters {
                min_recovery_window_days: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "min_recovery_window_days",
            Parameters {
                min_recovery_window_days: Some(0),
                ..Default::default()
            },
        ),
        (
            "verification_grace_hours",
            Parameters {
                verification_grace_hours: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "max_snapshot_age_hours",
            Parameters {
                max_snapshot_age_hours: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "max_credential_age_days",
            Parameters {
                max_credential_age_days: Some(u32::MAX),
                ..Default::default()
            },
        ),
        (
            "stale_credential_grace_days",
            Parameters {
                stale_credential_grace_days: Some(u32::MAX),
                ..Default::default()
            },
        ),
    ];
    for (param_name, params) in cases {
        let code = params
            .validate()
            .expect_err(&format!("expected validation failure for {param_name}"))
            .as_str();
        assert!(
            code.contains(param_name),
            "error code `{code}` should name `{param_name}`"
        );
    }

    // Replaying a stored receipt whose every numeric parameter is at u32::MAX / u8::MAX / u64::MAX
    // must never panic or OOM in any of the 29 evaluators.
    let mut extreme = compliant_inputs();
    extreme.parameters = Parameters {
        leaver_grace_days: Some(u32::MAX),
        audit_log_lookback_days: Some(u32::MAX),
        org_audit_log_lookback_days: Some(u32::MAX),
        min_admins: Some(u32::MAX),
        max_admins: Some(u32::MAX),
        min_allowed_prefix_length: Some(u8::MAX),
        initial_backup_grace_hours: Some(u32::MAX),
        min_recovery_window_days: Some(u32::MAX),
        minimum_supported_postgres_major_version: Some(u32::MAX),
        verification_grace_hours: Some(u32::MAX),
        max_snapshot_age_hours: Some(u32::MAX),
        minimum_key_value_major_version: Some(u32::MAX),
        min_hsts_max_age_seconds: Some(u64::MAX),
        max_credential_age_days: Some(u32::MAX),
        stale_credential_grace_days: Some(u32::MAX),
        ..extreme.parameters
    };
    // Also exercise unverified domain, BACKUP_NOT_READY, and 0-connection retired credential paths
    // under u32::MAX grace parameters.
    extreme
        .service_custom_domains
        .get_mut(SVC_WEB_ID)
        .unwrap()
        .domains[0]
        .verification_status = Some("unverified".to_owned());
    extreme
        .postgres_recovery
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .recovery
        .as_mut()
        .unwrap()
        .recovery_status = "BACKUP_NOT_READY".to_owned();
    extreme
        .postgres_credentials
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .credentials
        .push(PostgresCredential {
            username: "retired_user".to_owned(),
            is_default: false,
            created_at: Some(extreme.observed_at - Duration::days(30)),
            open_connections: Some(0),
        });
    let results = evaluate_all(&extreme, extreme.observed_at, extreme.observed_at);
    assert_eq!(results.len(), 29);
    assert_replays_all(&extreme);
}

#[tokio::test]
async fn missing_expected_owner_stops_without_fallback_and_multi_owner_filters_all_list_endpoints()
{
    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();

    // 1) Key sees two owners, neither is `tea-missing`: must NOT fall back to `tea-other` or
    //    `tea-northwind`, and must NOT query any workspace resources.
    fake.set(
        "/v1/owners",
        vec![Page::ok(json!([
            {
                "cursor": "cur-1",
                "owner": { "id": "tea-other", "name": "Other Workspace", "type": "team" }
            },
            {
                "cursor": "cur-2",
                "owner": { "id": OWNER_ID, "name": OWNER_NAME, "type": "team" }
            }
        ]))],
    );
    fake.clear_called_paths();
    let missing = observe_with_tokens(
        &render,
        Some("tea-missing"),
        Plan::Scale,
        &compliant_parameters(),
        None,
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(missing.receipt.inputs.owner_not_found);
    assert!(missing.receipt.inputs.owner.is_none());
    assert!(missing.failure.is_some());
    assert_eq!(missing.target_id, "tea-missing");
    let called = fake.called_paths();
    for forbidden in [
        "/members",
        "/projects",
        "/environments",
        "/services",
        "/postgres",
        "/key-value",
        "/disks",
        "/env-groups",
        "/logs/streams",
    ] {
        assert!(
            !called.iter().any(|p| p.contains(forbidden)),
            "must not call {forbidden} when expected owner is missing; called: {called:?}"
        );
    }
    let results = evaluate_all(
        &missing.receipt.inputs,
        missing.started_at,
        missing.finished_at,
    );
    assert_eq!(results.len(), 29);
    for result in &results {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert!(
            result.description().contains("tea-missing"),
            "rule {} should name missing owner: {}",
            result.collection().rule.id,
            result.description()
        );
    }

    // 2) Key sees two owners, `expected_owner_id = Some(OWNER_ID)`: every workspace-filterable
    //    list endpoint must carry `ownerId=tea-northwind`.
    fake.clear_called_paths();
    let collected = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        Some(sample_roster(true)),
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(!collected.receipt.inputs.owner_not_found);
    assert_eq!(collected.target_id, OWNER_ID);
    let paths = fake.called_paths();
    let owner_param = format!("ownerId={OWNER_ID}");
    for endpoint in [
        "/v1/projects?",
        "/v1/environments?",
        "/v1/services?",
        "/v1/postgres?",
        "/v1/key-value?",
        "/v1/disks?",
        "/v1/env-groups?",
        "/v1/logs/streams/resource?",
    ] {
        let matching: Vec<&String> = paths.iter().filter(|p| p.starts_with(endpoint)).collect();
        assert!(
            !matching.is_empty(),
            "expected call to {endpoint}; paths: {paths:?}"
        );
        for call in matching {
            assert!(
                call.contains(&owner_param),
                "missing `{owner_param}` on `{call}`"
            );
        }
    }
}

#[tokio::test]
async fn environments_batches_project_ids_skips_empty_projects_and_fake_enforces_method_and_params()
{
    let fake = FakeRender::start().await;
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();

    // FakeRender rejects non-GET methods with 405 and GET /v1/environments without projectId with 400.
    let raw_http = reqwest::Client::new();
    let post_resp = raw_http
        .post(fake.origin.join("/v1/owners").unwrap())
        .bearer_auth(WORKSPACE_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    let missing_proj = raw_http
        .get(fake.origin.join("/v1/environments?limit=10").unwrap())
        .bearer_auth(WORKSPACE_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_proj.status(), StatusCode::BAD_REQUEST);

    // Empty projects listing with no error skips GET /v1/environments cleanly.
    let render = Render::new(fake.origin.clone()).unwrap().with_page_limit(2);
    fake.set("/v1/projects", vec![Page::ok(json!([]))]);
    fake.clear_called_paths();
    let empty_proj = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        None,
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(empty_proj.receipt.inputs.projects.is_empty());
    assert_eq!(empty_proj.receipt.inputs.environments_error, None);
    assert!(
        !fake
            .called_paths()
            .iter()
            .any(|p| p.starts_with("/v1/environments")),
        "should skip /v1/environments when projects list is empty"
    );

    // 3 project IDs with page_limit=2 batch into 2 comma-separated `projectId` requests.
    fake.set(
        &format!("/v1/environments?ownerId={OWNER_ID}&projectId=prj-1%2Cprj-2&limit=2"),
        vec![Page::ok(json!([
            {"cursor": "e1", "environment": {"id": "env-1", "name": "prod-1", "projectId": "prj-1"}},
            {"cursor": "e2", "environment": {"id": "env-2", "name": "prod-2", "projectId": "prj-2"}}
        ]))],
    );
    fake.set(
        &format!("/v1/environments?ownerId={OWNER_ID}&projectId=prj-1%2Cprj-2&limit=2&cursor=e2"),
        vec![Page::ok(json!([]))],
    );
    fake.set(
        &format!("/v1/environments?ownerId={OWNER_ID}&projectId=prj-3&limit=2"),
        vec![Page::ok(json!([
            {"cursor": "e3", "environment": {"id": "env-3", "name": "prod-3", "projectId": "prj-3"}}
        ]))],
    );
    let batched = render
        .environments(
            &ws_token,
            OWNER_ID,
            &["prj-1", "prj-2", "prj-3"],
            deadline(),
        )
        .await;
    assert_eq!(batched.error, None);
    assert_eq!(batched.items.len(), 3);
}

#[tokio::test]
async fn nullable_arrays_and_partial_disk_snapshots_deserialize_and_required_wrappers_still_fail() {
    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();

    // JSON `null` arrays across project, environment, and env group deserialize as empty Vecs.
    fake.set(
        "/v1/projects",
        vec![Page::ok(json!([{
            "cursor": "p1",
            "project": { "id": PROJECT_ID, "name": "Core", "environmentIds": null }
        }]))],
    );
    fake.set(
        "/v1/environments",
        vec![Page::ok(json!([{
            "cursor": "e1",
            "environment": {
                "id": ENV_PROD_ID,
                "name": "production",
                "projectId": PROJECT_ID,
                "protectedStatus": "protected",
                "networkIsolationEnabled": true,
                "serviceIds": null,
                "databasesIds": null,
                "redisIds": null,
                "envGroupIds": null
            }
        }]))],
    );
    fake.set(
        "/v1/env-groups",
        vec![Page::ok(json!([{
            "id": EVG_PROD_ID,
            "name": "grp",
            "environmentId": ENV_PROD_ID,
            "serviceLinks": null
        }]))],
    );
    // Partial disk snapshot omitting snapshotKey and createdAt deserializes cleanly.
    fake.set(
        &format!("/v1/disks/{DISK_PROD_ID}/snapshots"),
        vec![Page::created(json!([{}]))],
    );

    let collected = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        Some(sample_roster(true)),
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert_eq!(collected.receipt.inputs.projects_error, None);
    assert_eq!(collected.receipt.inputs.environments_error, None);
    assert_eq!(collected.receipt.inputs.env_groups_error, None);
    assert_eq!(
        collected.receipt.inputs.disk_snapshots[DISK_PROD_ID].error,
        None
    );
    assert_eq!(
        collected.receipt.inputs.disk_snapshots[DISK_PROD_ID]
            .snapshots
            .len(),
        1
    );
    assert!(
        collected.receipt.inputs.disk_snapshots[DISK_PROD_ID].snapshots[0]
            .created_at
            .is_none()
    );
    // Absent createdAt on snapshot must yield InsufficientEvidence (SourceUnavailable), never Passed/Failed.
    let disk_check = check_of(&collected.receipt.inputs, "render-disks-snapshots-recent");
    assert_eq!(disk_check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        disk_check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );

    // Non-array JSON for a required list wrapper still fails with InvalidResponse.
    fake.set("/v1/services", vec![Page::ok(json!({"unexpected": true}))]);
    let bad_list = render
        .services(&ws_token, OWNER_ID, false, deadline())
        .await;
    assert_eq!(bad_list.error, Some(SourceError::InvalidResponse));
}

#[test]
fn large_population_trims_to_portable_fits_keeping_failures_first_and_detects_tampering() {
    let mut inputs = compliant_inputs();
    inputs.members.clear();
    for i in 0..1495 {
        inputs.members.push(TeamMember {
            user_id: format!("usr-pass-{i:04}"),
            name: format!("Passing Member {i:04} with a long display name for payload sizing"),
            email: format!("pass-{i:04}@northwind.example"),
            workspace_role: "DEVELOPER".to_owned(),
            status: Some("active".to_owned()),
            mfa_enabled: Some(true),
        });
    }
    for i in 0..5 {
        inputs.members.push(TeamMember {
            user_id: format!("usr-fail-{i:02}"),
            name: format!("Failing Member {i:02}"),
            email: format!("fail-{i:02}@northwind.example"),
            workspace_role: "ADMIN".to_owned(),
            status: Some("active".to_owned()),
            mfa_enabled: Some(false),
        });
    }
    let results = evaluate_all(&inputs, inputs.observed_at, inputs.observed_at);
    for result in &results {
        assert!(
            portable::fits(WORKSPACE, result),
            "rule {} exceeded portable::MAX_BYTES",
            result.collection().rule.id
        );
        let bundle = portable::export(WORKSPACE, result).unwrap();
        assert!(bundle.replay(RULES.iter().copied()).is_ok());
    }

    let mfa = results
        .iter()
        .find(|r| r.collection().rule.id == "render-all-members-mfa")
        .unwrap();
    assert_eq!(mfa.outcome(), Outcome::Failed);
    let keys: Vec<&str> = mfa.observations().iter().map(|o| o.key.as_str()).collect();
    for i in 0..5 {
        let expected = format!("member-usr-fail-{i:02}");
        assert!(
            keys.contains(&expected.as_str()),
            "failing row {expected} must be retained before passing rows"
        );
    }
    assert!(keys.contains(&"summary"));
    assert!(
        keys.iter()
            .any(|k| k.starts_with("observations-not-listed")),
        "expected omitted-count observation when trimming large population"
    );

    // Offline tamper detection: mutating exported bundle outcome or observation fails replay.
    let mut tampered = portable::export(WORKSPACE, mfa).unwrap();
    assert!(tampered.replay(RULES.iter().copied()).is_ok());
    tampered.record["outcome"] = json!("passed");
    assert!(tampered.replay(RULES.iter().copied()).is_err());

    let mut tampered_obs = portable::export(WORKSPACE, mfa).unwrap();
    tampered_obs.record["observations"][0]["detail"] = json!("tampered");
    assert!(tampered_obs.replay(RULES.iter().copied()).is_err());
}

#[tokio::test]
async fn audit_logs_fetch_single_sample_page_without_exhausting_pagination() {
    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();
    let org_token = ApiKey::parse(ORG_AUDIT_TOKEN).unwrap();
    let now = Utc::now();

    let full_page: Vec<serde_json::Value> = (0..20)
        .map(|i| {
            json!({
                "cursor": format!("cur-{i}"),
                "auditLog": {
                    "id": format!("aud-{i}"),
                    "timestamp": (now - Duration::minutes(i)).to_rfc3339(),
                    "event": "CreateServiceEvent",
                    "status": "success"
                }
            })
        })
        .collect();
    let ws_path = format!("/v1/owners/{OWNER_ID}/audit-logs");
    let org_path = format!("/v1/organizations/{ORG_ID}/audit-logs");
    fake.set(&ws_path, vec![Page::ok(json!(full_page))]);
    fake.set(&org_path, vec![Page::ok(json!(full_page))]);
    fake.clear_called_paths();

    let ws_window = render
        .workspace_audit_logs(
            &ws_token,
            OWNER_ID,
            now - Duration::days(30),
            now,
            deadline(),
        )
        .await
        .unwrap();
    assert_eq!(ws_window.events.len(), 20);
    assert!(ws_window.sampled);
    assert_eq!(fake.hits(&ws_path), 1);

    let org_window = render
        .org_audit_logs(
            &org_token,
            ORG_ID,
            now - Duration::days(30),
            now,
            deadline(),
        )
        .await
        .unwrap();
    assert_eq!(org_window.events.len(), 20);
    assert!(org_window.sampled);
    assert_eq!(fake.hits(&org_path), 1);

    let called = fake.called_paths();
    assert!(called.iter().any(|p| p.contains("limit=20")));
    assert!(!called.iter().any(|p| p.contains("cursor=")));
}

#[tokio::test]
async fn rate_limit_reset_backoff_and_3xx_redirect_refusal() {
    let now = Utc::now();
    assert_eq!(rate_limit_reset("0", now), Some(StdDuration::ZERO));
    assert_eq!(
        rate_limit_reset("15", now),
        Some(StdDuration::from_secs(15))
    );
    let future_epoch = (now.timestamp() + 12).to_string();
    let parsed = rate_limit_reset(&future_epoch, now).unwrap();
    assert!(parsed.as_secs() <= 13);
    let past_epoch = (now.timestamp() - 10).to_string();
    assert_eq!(rate_limit_reset(&past_epoch, now), Some(StdDuration::ZERO));
    // u64::MAX must never panic or overflow.
    assert!(rate_limit_reset(&u64::MAX.to_string(), now).is_some());
    assert_eq!(rate_limit_reset("not-a-number", now), None);

    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(StdDuration::from_millis(5));
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();

    // 429 honoring RateLimit-Reset (no Retry-After) retries and succeeds.
    fake.set(
        "/v1/disks",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, json!({"message": "slow"}))
                .header("ratelimit-reset", "0"),
            Page::ok(json!([])),
        ],
    );
    let disks = render.disks(&ws_token, OWNER_ID, deadline()).await;
    assert_eq!(disks.error, None);
    assert_eq!(fake.hits("/v1/disks"), 2);

    // 429 with RateLimit-Reset exceeding the remaining deadline must stop immediately after 1 hit
    // rather than falling back to short exponential backoff and retrying.
    fake.set(
        "/v1/key-value",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, json!({"message": "slow"}))
                .header("ratelimit-reset", "3600"),
            Page::ok(json!([])),
        ],
    );
    let short_deadline = tokio::time::Instant::now() + StdDuration::from_millis(500);
    let kv_limited = render.key_value(&ws_token, OWNER_ID, short_deadline).await;
    assert_eq!(kv_limited.error, Some(SourceError::RateLimited));
    assert_eq!(fake.hits("/v1/key-value"), 1);

    // 429 with neither header falls back to bounded exponential backoff and succeeds on attempt 2.
    fake.set(
        "/v1/postgres",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, json!({"message": "slow"})),
            Page::ok(json!([])),
        ],
    );
    let pg = render.postgres(&ws_token, OWNER_ID, deadline()).await;
    assert_eq!(pg.error, None);
    assert_eq!(fake.hits("/v1/postgres"), 2);

    // HTTP 302 redirect must be refused by Policy::none(); target path is never contacted.
    fake.set(
        "/v1/projects",
        vec![
            Page::status(StatusCode::FOUND, json!({}))
                .header("location", &format!("{}/v1/redirect-target", fake.origin)),
        ],
    );
    fake.set("/v1/redirect-target", vec![Page::ok(json!([]))]);
    let redirected = render.projects(&ws_token, OWNER_ID, deadline()).await;
    assert_eq!(redirected.error, Some(SourceError::Unavailable));
    assert_eq!(fake.hits("/v1/redirect-target"), 0);
}

#[test]
fn mixed_failures_and_coverage_gaps_preserve_partial_coverage_across_all_affected_rules() {
    // Rules 1, 2, 6, 7, 8, 9: one failing member + one unknown-status/mfa member -> Failed + Partial.
    let mut m = compliant_inputs();
    m.members.push(TeamMember {
        user_id: "usr-bad-admin".to_owned(),
        name: "Bad Admin".to_owned(),
        email: "bad@outside.example".to_owned(),
        workspace_role: "ADMIN".to_owned(),
        status: Some("active".to_owned()),
        mfa_enabled: Some(false),
    });
    m.members.push(TeamMember {
        user_id: "usr-inactive".to_owned(),
        name: "Inactive".to_owned(),
        email: "inactive@northwind.example".to_owned(),
        workspace_role: "DEVELOPER".to_owned(),
        status: Some("inactive".to_owned()),
        mfa_enabled: Some(true),
    });
    m.members.push(TeamMember {
        user_id: "usr-unknown".to_owned(),
        name: "Unknown".to_owned(),
        email: "unknown@northwind.example".to_owned(),
        workspace_role: "ADMIN".to_owned(),
        status: None,
        mfa_enabled: None,
    });
    m.parameters.max_admins = Some(1);
    for rule_id in [
        "render-admins-mfa",
        "render-all-members-mfa",
        "render-admin-count",
        "render-members-linked-to-people",
        "render-members-allowed-domains",
        "render-no-inactive-members",
    ] {
        let res = check_of(&m, rule_id);
        assert_eq!(res.outcome(), Outcome::Failed, "{rule_id}");
        assert_eq!(
            res.collection().coverage.state(),
            CoverageState::Partial,
            "{rule_id} discarded coverage gap when failed > 0"
        );
        assert!(!res.collection().coverage.reasons().is_empty(), "{rule_id}");
    }

    // Rules 10 & 13: Postgres with one failing + one missing ipAllowList/version -> Failed + Partial.
    let mut pg_mix = compliant_inputs();
    pg_mix.postgres[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }]);
    pg_mix.postgres[0].version = Some("14".to_owned());
    let mut pg2 = pg_mix.postgres[0].clone();
    pg2.id = "dpg-missing".to_owned();
    pg2.ip_allow_list = None;
    pg2.version = None;
    pg_mix.postgres.push(pg2);
    for rule_id in [
        "render-postgres-ip-allowlist-restricted",
        "render-postgres-supported-version",
    ] {
        let res = check_of(&pg_mix, rule_id);
        assert_eq!(res.outcome(), Outcome::Failed, "{rule_id}");
        assert_eq!(
            res.collection().coverage.state(),
            CoverageState::Partial,
            "{rule_id}"
        );
    }

    // Rules 11 & 22: Key Value with one failing + one missing ipAllowList/version -> Failed + Partial.
    let mut kv_mix = compliant_inputs();
    kv_mix.key_value[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }]);
    kv_mix.key_value[0].version = Some("6.2".to_owned());
    let mut kv2 = kv_mix.key_value[0].clone();
    kv2.id = "red-missing".to_owned();
    kv2.ip_allow_list = None;
    kv2.version = None;
    kv_mix.key_value.push(kv2);
    for rule_id in [
        "render-key-value-ip-allowlist-restricted",
        "render-key-value-supported-engine",
    ] {
        let res = check_of(&kv_mix, rule_id);
        assert_eq!(res.outcome(), Outcome::Failed, "{rule_id}");
        assert_eq!(
            res.collection().coverage.state(),
            CoverageState::Partial,
            "{rule_id}"
        );
    }

    // Rules 14 & 16: Environments with one failing + one missing field/ID -> Failed + Partial.
    let mut env_mix = compliant_inputs();
    env_mix.environments[0].protected_status = Some("unprotected".to_owned());
    env_mix.environments[0].network_isolation_enabled = Some(false);
    env_mix.environments[1].protected_status = None;
    env_mix.environments[1].network_isolation_enabled = None;
    env_mix.parameters.protected_environment_ids =
        Some(vec![ENV_PROD_ID.to_owned(), ENV_STAGING_ID.to_owned()]);
    for rule_id in [
        "render-production-environments-protected",
        "render-environment-network-isolation",
    ] {
        let res = check_of(&env_mix, rule_id);
        assert_eq!(res.outcome(), Outcome::Failed, "{rule_id}");
        assert_eq!(
            res.collection().coverage.state(),
            CoverageState::Partial,
            "{rule_id}"
        );
    }

    // Rule 23: Services with one failing + one unknown deploy trigger -> Failed + Partial.
    let mut svc_mix = compliant_inputs();
    svc_mix.services[0].auto_deploy_trigger = Some("commit".to_owned());
    svc_mix.services[1].auto_deploy_trigger = None;
    svc_mix.services[1].auto_deploy = None;
    let res = check_of(&svc_mix, "render-services-deploy-after-ci-or-manual");
    assert_eq!(res.outcome(), Outcome::Failed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Partial);
}

#[test]
fn fail_open_edge_cases_in_member_status_pitr_environments_and_credentials() {
    // 1) Unknown/absent member status never silently passes in Rules 1, 2, 6, 7, 8.
    let mut unknown_status = compliant_inputs();
    unknown_status.members.push(TeamMember {
        user_id: "usr-pending".to_owned(),
        name: "Pending Admin".to_owned(),
        email: "pending@northwind.example".to_owned(),
        workspace_role: "ADMIN".to_owned(),
        status: None,
        mfa_enabled: Some(true),
    });
    for rule_id in [
        "render-admins-mfa",
        "render-all-members-mfa",
        "render-admin-count",
        "render-members-linked-to-people",
        "render-members-allowed-domains",
    ] {
        let res = check_of(&unknown_status, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{rule_id}"
        );
    }

    // 2) Rule 12 PITR: short window with absent created_at or immature DB -> InsufficientEvidence;
    //    unknown recoveryStatus -> InsufficientEvidence; BACKUP_NOT_READY w/ absent created_at -> InsufficientEvidence.
    let mut pitr_no_created = compliant_inputs();
    pitr_no_created.postgres[0].created_at = None;
    pitr_no_created
        .postgres_recovery
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .recovery
        .as_mut()
        .unwrap()
        .starts_at = Some(pitr_no_created.observed_at - Duration::days(2));
    assert_eq!(
        check_of(&pitr_no_created, "render-postgres-pitr-available").outcome(),
        Outcome::InsufficientEvidence
    );

    let mut pitr_immature = compliant_inputs();
    pitr_immature.postgres[0].created_at = Some(pitr_immature.observed_at - Duration::days(2));
    pitr_immature
        .postgres_recovery
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .recovery
        .as_mut()
        .unwrap()
        .starts_at = Some(pitr_immature.observed_at - Duration::days(2));
    assert_eq!(
        check_of(&pitr_immature, "render-postgres-pitr-available").outcome(),
        Outcome::InsufficientEvidence
    );

    let mut pitr_unknown = compliant_inputs();
    pitr_unknown
        .postgres_recovery
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .recovery
        .as_mut()
        .unwrap()
        .recovery_status = "MAINTENANCE".to_owned();
    assert_eq!(
        check_of(&pitr_unknown, "render-postgres-pitr-available").outcome(),
        Outcome::InsufficientEvidence
    );

    let mut pitr_bnr_no_created = compliant_inputs();
    pitr_bnr_no_created.postgres[0].created_at = None;
    pitr_bnr_no_created
        .postgres_recovery
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .recovery
        .as_mut()
        .unwrap()
        .recovery_status = "BACKUP_NOT_READY".to_owned();
    assert_eq!(
        check_of(&pitr_bnr_no_created, "render-postgres-pitr-available").outcome(),
        Outcome::InsufficientEvidence
    );

    // 3) Rules 14 & 16: combine IDs + patterns, and surface unmatched configured IDs.
    let mut env_union = compliant_inputs();
    env_union.parameters.protected_environment_ids = Some(vec![ENV_PROD_ID.to_owned()]);
    env_union.parameters.protected_environment_name_patterns = Some(vec!["staging".to_owned()]);
    assert_eq!(
        check_of(&env_union, "render-production-environments-protected").outcome(),
        Outcome::Failed
    );

    let mut env_unmatched = compliant_inputs();
    env_unmatched.parameters.protected_environment_ids =
        Some(vec![ENV_PROD_ID.to_owned(), "env-nonexistent".to_owned()]);
    let r14 = check_of(&env_unmatched, "render-production-environments-protected");
    assert_eq!(r14.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r14.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );

    let mut iso_unmatched = compliant_inputs();
    iso_unmatched.parameters.isolated_environment_ids =
        Some(vec![ENV_PROD_ID.to_owned(), "env-nonexistent".to_owned()]);
    let r16 = check_of(&iso_unmatched, "render-environment-network-isolation");
    assert_eq!(r16.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r16.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );

    // 4) Rule 29: non-default credential omitting openConnections -> InsufficientEvidence.
    let mut cred_absent = compliant_inputs();
    cred_absent
        .postgres_credentials
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .credentials
        .push(PostgresCredential {
            username: "legacy_user".to_owned(),
            is_default: false,
            created_at: Some(cred_absent.observed_at - Duration::days(60)),
            open_connections: None,
        });
    let r29 = check_of(&cred_absent, "render-postgres-credential-rotation");
    assert_eq!(r29.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r29.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
}

#[tokio::test]
async fn path_segment_validation_endpoint_redaction_scope_status_and_rule_guards() {
    // Dot segments and slashes are refused in valid_org_id and client URL builder.
    for bad in ["", " ", ".", "..", "org/1", "a/b"] {
        assert!(
            !valid_org_id(bad),
            "expected valid_org_id({bad:?}) == false"
        );
    }
    assert!(valid_org_id(ORG_ID));

    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();
    fake.clear_called_paths();
    for seg in ["", ".", "..", "a/b"] {
        assert_eq!(
            render.owner(&ws_token, seg, deadline()).await,
            Err(SourceError::InvalidResponse)
        );
        assert_eq!(
            render.members(&ws_token, seg, deadline()).await.error,
            Some(SourceError::InvalidResponse)
        );
    }
    assert!(
        fake.called_paths().is_empty(),
        "invalid dynamic segments must never send HTTP requests"
    );

    // redact_log_endpoint strips credentials, path tokens, query strings, and fragments.
    assert_eq!(
        redact_log_endpoint(
            "https://user:supersecret@logs.example.com:6514/ingest/tok?token=abc#frag"
        ),
        "https://logs.example.com:6514"
    );
    assert_eq!(
        redact_log_endpoint("syslog+tls://user:pw@logs.example.com:6514"),
        "syslog+tls://logs.example.com:6514"
    );
    assert_eq!(
        redact_log_endpoint("user:pw@logs.northwind.example:6514/secret?apiKey=secret#frag"),
        "logs.northwind.example:6514"
    );

    // scope_status returns None on inconclusive errors (not Some(true)).
    let mut inconclusive = compliant_inputs();
    inconclusive.services_error = Some(SourceError::Unavailable);
    inconclusive.disks_error = Some(SourceError::RateLimited);
    let statuses = inconclusive.scope_status();
    let svc_status = statuses
        .iter()
        .find(|(name, _)| *name == SCOPE_SERVICES_READ)
        .unwrap()
        .1;
    assert_eq!(svc_status, None);

    // eval_log_stream_configured ignores suspended Postgres and Key Value drop overrides.
    let mut suspended_drops = compliant_inputs();
    let mut susp_pg = suspended_drops.postgres[0].clone();
    susp_pg.id = "dpg-suspended".to_owned();
    susp_pg.suspended = Some("suspended".to_owned());
    suspended_drops.postgres.push(susp_pg);
    let mut susp_kv = suspended_drops.key_value[0].clone();
    susp_kv.id = "red-suspended".to_owned();
    susp_kv.status = Some("suspended".to_owned());
    suspended_drops.key_value.push(susp_kv);
    suspended_drops
        .resource_log_streams
        .push(ResourceLogStream {
            resource_id: "dpg-suspended".to_owned(),
            setting: "drop".to_owned(),
            endpoint: None,
        });
    suspended_drops
        .resource_log_streams
        .push(ResourceLogStream {
            resource_id: "red-suspended".to_owned(),
            setting: "drop".to_owned(),
            endpoint: None,
        });
    assert_eq!(
        check_of(&suspended_drops, "render-log-stream-configured").outcome(),
        Outcome::Passed
    );

    // eval_all_members_mfa checks is_team_workspace, not just !is_personal_workspace.
    let mut non_team = compliant_inputs();
    non_team.owner.as_mut().unwrap().owner_type = "legacy_single".to_owned();
    let r2 = check_of(&non_team, "render-all-members-mfa");
    assert_eq!(r2.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r2.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );

    // Plan::Unknown without org audit emits OutOfLicence (not UnconfirmedRoster).
    let mut unknown_org = compliant_inputs();
    unknown_org.plan = Plan::Unknown;
    unknown_org.org_id = None;
    unknown_org.org_audit_token_configured = false;
    unknown_org.org_audit_logs = None;
    let r5 = check_of(&unknown_org, "render-org-audit-logs-active");
    assert_eq!(r5.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r5.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
}

#[test]
fn is_expected_non_failure_gap_exempts_unconfigured_org_audit_on_scale_and_enterprise_only() {
    for plan in [Plan::Scale, Plan::Enterprise] {
        let mut inputs = compliant_inputs();
        inputs.plan = plan;
        inputs.org_id = None;
        inputs.org_audit_token_configured = false;
        inputs.org_audit_logs = None;
        inputs.org_audit_logs_error = None;

        let r5 = check_of(&inputs, "render-org-audit-logs-active");
        assert_eq!(r5.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            r5.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        assert!(
            super::is_expected_non_failure_gap(&inputs, &r5),
            "expected unconfigured org audit on {plan:?} to stay non-failure for run completeness"
        );

        // Actual permission error on configured org audit key must NOT be exempted.
        let mut denied = compliant_inputs();
        denied.plan = plan;
        denied.org_id = Some(ORG_ID.to_owned());
        denied.org_audit_token_configured = true;
        denied.org_audit_logs = None;
        denied.org_audit_logs_error = Some(SourceError::PermissionDenied);
        let r5_denied = check_of(&denied, "render-org-audit-logs-active");
        assert_eq!(
            r5_denied.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        assert!(
            !super::is_expected_non_failure_gap(&denied, &r5_denied),
            "expected configured org audit 403 error on {plan:?} to mark run incomplete"
        );

        // Owner-not-found gap on Rule 5 must NOT be exempted.
        let mut missing_owner = inputs.clone();
        missing_owner.owner_not_found = true;
        missing_owner.owner_error = Some(SourceError::PermissionDenied);
        let r5_missing_owner = check_of(&missing_owner, "render-org-audit-logs-active");
        assert_eq!(
            r5_missing_owner.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        assert!(
            !super::is_expected_non_failure_gap(&missing_owner, &r5_missing_owner),
            "owner_not_found gap on Rule 5 must never be exempted"
        );
    }
}

#[tokio::test]
async fn owner_lookup_distinguishes_404_from_errors_skips_redundant_fallback_and_ignores_trailing_pagination_gap()
 {
    let fake = FakeRender::start().await;
    let render = Render::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(StdDuration::from_millis(1));
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();

    // 1) Render::owner distinguishes HTTP 404 (Ok(None)) from 5xx/429/403/401/timeout errors.
    fake.set(
        "/v1/owners/tea-503",
        vec![Page::status(StatusCode::SERVICE_UNAVAILABLE, json!({}))],
    );
    fake.set(
        "/v1/owners/tea-429",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS, json!({})).header("retry-after", "60")],
    );
    fake.set(
        "/v1/owners/tea-403",
        vec![Page::forbidden_scope("workspaces:read")],
    );
    fake.set(
        "/v1/owners/tea-401",
        vec![Page::status(StatusCode::UNAUTHORIZED, json!({}))],
    );
    assert_eq!(
        render.owner(&ws_token, "tea-absent", deadline()).await,
        Ok(None)
    );
    assert_eq!(
        render.owner(&ws_token, "tea-503", deadline()).await,
        Err(SourceError::Unavailable)
    );
    let rate_limit_deadline = tokio::time::Instant::now() + StdDuration::from_secs(2);
    assert_eq!(
        render
            .owner(&ws_token, "tea-429", rate_limit_deadline)
            .await,
        Err(SourceError::RateLimited)
    );
    assert_eq!(
        render.owner(&ws_token, "tea-403", deadline()).await,
        Err(SourceError::PermissionDenied)
    );
    assert_eq!(
        render.owner(&ws_token, "tea-401", deadline()).await,
        Err(SourceError::Authentication)
    );
    let found = render
        .owner(&ws_token, OWNER_ID, deadline())
        .await
        .expect("existing owner should succeed")
        .expect("existing owner should return Some");
    assert_eq!(found.id, OWNER_ID);

    fake.set(
        "/v1/owners/tea-slow",
        vec![Page::ok(json!({
            "id": "tea-slow",
            "name": "Slow Workspace",
            "email": "slow@northwind.example",
            "type": "team"
        }))],
    );
    let (entered_slow, release_slow) = fake.pause_once_on("/v1/owners/tea-slow");
    let slow_deadline = tokio::time::Instant::now() + StdDuration::from_millis(80);
    let timeout_res = render.owner(&ws_token, "tea-slow", slow_deadline).await;
    let _ = tokio::time::timeout(StdDuration::from_millis(100), entered_slow.notified()).await;
    release_slow.notify_one();
    assert_eq!(timeout_res, Err(SourceError::Unavailable));

    // 2) When GET /v1/owners fails on page 1 with 503 and 0 items, observe_with_tokens skips the
    //    redundant GET /v1/owners/{wanted} call and does NOT set owner_not_found.
    fake.set(
        "/v1/owners",
        vec![Page::status(StatusCode::SERVICE_UNAVAILABLE, json!({}))],
    );
    fake.clear_called_paths();
    let list_503 = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        None,
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(!list_503.receipt.inputs.owner_not_found);
    assert_eq!(
        list_503.receipt.inputs.owner_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(list_503.failure, Some(Failure::Unavailable));
    assert_eq!(list_503.health.state, HealthState::Degraded);
    assert_eq!(
        list_503.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    let called_on_503 = fake.called_paths();
    assert!(
        !called_on_503
            .iter()
            .any(|p| p.starts_with(&format!("/v1/owners/{OWNER_ID}"))),
        "must skip fallback owner lookup after empty-listing error: {called_on_503:?}"
    );
    let results_503 = evaluate_all(
        &list_503.receipt.inputs,
        list_503.started_at,
        list_503.finished_at,
    );
    assert_eq!(results_503.len(), 29);
    for result in &results_503 {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert!(
            !result
                .observations()
                .iter()
                .any(|o| o.key == "owner-not-found"),
            "503 outage must not emit owner-not-found on {}",
            result.collection().rule.id
        );
    }

    // 3) When GET /v1/owners succeeds without `wanted`, fallback 503/403 leave owner_not_found
    //    false, whereas fallback 404 sets owner_not_found true.
    fake.set(
        "/v1/owners",
        vec![Page::ok(json!([{
            "cursor": "cur-other",
            "owner": { "id": "tea-other", "name": "Other Workspace", "type": "team" }
        }]))],
    );
    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::status(StatusCode::SERVICE_UNAVAILABLE, json!({}))],
    );
    let fallback_503 = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        None,
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(!fallback_503.receipt.inputs.owner_not_found);
    assert_eq!(
        fallback_503.receipt.inputs.owner_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(fallback_503.failure, Some(Failure::Unavailable));
    assert_eq!(
        fallback_503.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );

    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::forbidden_scope("workspaces:read")],
    );
    let fallback_403 = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        None,
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(!fallback_403.receipt.inputs.owner_not_found);
    assert_eq!(
        fallback_403.receipt.inputs.owner_error,
        Some(SourceError::PermissionDenied)
    );
    assert_eq!(fallback_403.failure, Some(Failure::NoScope));

    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::status(StatusCode::NOT_FOUND, json!({}))],
    );
    let fallback_404 = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        None,
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(fallback_404.receipt.inputs.owner_not_found);
    assert_eq!(
        fallback_404.receipt.inputs.owner_error,
        Some(SourceError::PermissionDenied)
    );
    assert_eq!(fallback_404.failure, Some(Failure::NoScope));
    let results_404 = evaluate_all(
        &fallback_404.receipt.inputs,
        fallback_404.started_at,
        fallback_404.finished_at,
    );
    assert!(results_404.iter().all(|result| {
        result
            .observations()
            .iter()
            .any(|o| o.key == "owner-not-found")
            && result.collection().coverage.reasons() == [CoverageReason::MissingPermission]
    }));

    // 4) When `wanted` IS found on page 1 of GET /v1/owners while page 2 hits PaginationGap,
    //    inputs.owner_error stays None and owner-dependent rules still pass.
    //    Use page_limit = 4 so all other default FakeRender listings (<= 3 items) finish on page 1
    //    while the 4-item page 1 of /v1/owners advances to page 2 and hits 503 -> PaginationGap.
    let paged_fake = FakeRender::start().await;
    let paged_render = Render::new(paged_fake.origin.clone())
        .unwrap()
        .with_page_limit(4);
    paged_fake.set(
        "/v1/owners",
        vec![
            Page::ok(json!([
                {
                    "cursor": "cur-owner-p1-1",
                    "owner": {
                        "id": OWNER_ID,
                        "name": OWNER_NAME,
                        "email": "ops@northwind.example",
                        "type": "team",
                        "ipAllowList": [{"cidrBlock": "203.0.113.10/32", "description": "VPN"}]
                    }
                },
                {
                    "cursor": "cur-owner-p1-2",
                    "owner": { "id": "tea-other-2", "name": "Other Two", "type": "team" }
                },
                {
                    "cursor": "cur-owner-p1-3",
                    "owner": { "id": "tea-other-3", "name": "Other Three", "type": "team" }
                },
                {
                    "cursor": "cur-owner-p1-4",
                    "owner": { "id": "tea-other-4", "name": "Other Four", "type": "team" }
                }
            ])),
            Page::status(StatusCode::SERVICE_UNAVAILABLE, json!({})),
        ],
    );
    let paged = observe_with_tokens(
        &paged_render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        Some(sample_roster(true)),
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert_eq!(paged_fake.hits("/v1/owners"), 2);
    assert_eq!(
        paged.receipt.inputs.owner.as_ref().map(|o| o.id.as_str()),
        Some(OWNER_ID)
    );
    assert_eq!(paged.receipt.inputs.owner_error, None);
    assert!(!paged.receipt.inputs.owner_not_found);
    assert_eq!(paged.failure, None);
    assert_eq!(paged.health.state, HealthState::Verified);
    let paged_results = evaluate_all(&paged.receipt.inputs, paged.started_at, paged.finished_at);
    for rule_id in [
        "render-admins-mfa",
        "render-all-members-mfa",
        "render-admin-count",
        "render-web-services-ip-allowlist-restricted",
    ] {
        let check = paged_results
            .iter()
            .find(|r| r.collection().rule.id == rule_id)
            .unwrap();
        assert_eq!(
            check.outcome(),
            Outcome::Passed,
            "rule {rule_id} should pass when wanted owner was found despite page 2 PaginationGap"
        );
    }
}

#[tokio::test]
async fn hobby_team_workspace_gates_all_five_roster_rules_while_keeping_mfa_collection() {
    // 1) All 5 multi-member roster rules must emit OutOfLicence (never Failed) on a `tea-` Hobby
    //    workspace even when member data would otherwise violate each rule.
    let mut hobby_active = compliant_inputs();
    hobby_active.plan = Plan::Hobby;
    hobby_active.owner.as_mut().unwrap().owner_type = "team".to_owned();
    hobby_active.owner.as_mut().unwrap().two_factor_auth_enabled = None;
    hobby_active.parameters.min_admins = Some(2);
    hobby_active.parameters.allowed_member_domains = Some(vec!["approved.example".to_owned()]);
    hobby_active.members = vec![TeamMember {
        user_id: "usr-cleo".to_owned(),
        name: "Cleo Solo".to_owned(),
        email: "cleo@northwind.example".to_owned(),
        workspace_role: "ADMIN".to_owned(),
        status: Some("active".to_owned()),
        mfa_enabled: Some(true),
    }];
    for rule_id in [
        "render-leavers-removed",
        "render-admin-count",
        "render-members-linked-to-people",
        "render-members-allowed-domains",
        "render-no-inactive-members",
    ] {
        let res = check_of(&hobby_active, rule_id);
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "{rule_id} on tea- Hobby must be InsufficientEvidence"
        );
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence],
            "{rule_id} on tea- Hobby must report OutOfLicence"
        );
    }
    let mut hobby_inactive = hobby_active.clone();
    hobby_inactive.members[0].status = Some("inactive".to_owned());
    let inactive_res = check_of(&hobby_inactive, "render-no-inactive-members");
    assert_eq!(inactive_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        inactive_res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 2) End-to-end collection for a `tea-` Hobby workspace must still query `/members` so
    //    single-owner MFA checks evaluate accurately while multi-member rules stay OutOfLicence.
    let fake = FakeRender::start().await;
    fake.set(
        &format!("/v1/owners/{OWNER_ID}/members"),
        vec![Page::ok(json!([{
            "userId": "usr-ana",
            "name": "Ana Solo",
            "email": "ana@northwind.example",
            "role": "ADMIN",
            "status": "active",
            "mfaEnabled": true
        }]))],
    );
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();
    let mut params = compliant_parameters();
    params.min_admins = Some(2);
    fake.clear_called_paths();

    let collected = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Hobby,
        &params,
        Some(sample_roster(true)),
        Some(&ws_token),
        None,
        None,
        deadline(),
    )
    .await;
    assert!(
        fake.called_paths()
            .iter()
            .any(|p| p.contains(&format!("/v1/owners/{OWNER_ID}/members"))),
        "tea- Hobby collection must keep calling /members for MFA checks"
    );
    assert_eq!(
        check_of(&collected.receipt.inputs, "render-admins-mfa").outcome(),
        Outcome::Passed
    );
    assert_eq!(
        check_of(&collected.receipt.inputs, "render-all-members-mfa").outcome(),
        Outcome::Passed
    );
    for rule_id in [
        "render-leavers-removed",
        "render-admin-count",
        "render-members-linked-to-people",
        "render-members-allowed-domains",
        "render-no-inactive-members",
    ] {
        let res = check_of(&collected.receipt.inputs, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence],
            "{rule_id}"
        );
    }
    assert_replays_all(&collected.receipt.inputs);

    // Confirm `tea-` Hobby MFA failure is still caught via `/members`.
    let mut mfa_off = collected.receipt.inputs.clone();
    mfa_off.members[0].mfa_enabled = Some(false);
    assert_eq!(
        check_of(&mfa_off, "render-admins-mfa").outcome(),
        Outcome::Failed
    );
    assert_eq!(
        check_of(&mfa_off, "render-all-members-mfa").outcome(),
        Outcome::Failed
    );
}

#[test]
fn web_ip_allowlist_four_state_evaluation_and_unknown_plan_guard() {
    let base = compliant_inputs();
    let open_v4 = vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }];
    let open_v6 = vec![CidrEntry {
        cidr_block: "::/0".to_owned(),
        description: None,
    }];

    // 1) Scale with omitted ipAllowList across all applicable levels -> InsufficientEvidence
    //    (SourceUnavailable), never Failed claiming 0.0.0.0/0.
    let mut all_omitted = base.clone();
    all_omitted.plan = Plan::Scale;
    all_omitted.owner.as_mut().unwrap().ip_allow_list = None;
    all_omitted.environments[0].ip_allow_list = None;
    all_omitted.services[0].ip_allow_list = None;
    let res = check_of(&all_omitted, "render-web-services-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !res.description().contains("0.0.0.0/0")
            && res
                .observations()
                .iter()
                .all(|o| !o.detail.contains("0.0.0.0/0")),
        "omitted ipAllowList must not fabricate a 0.0.0.0/0 claim"
    );

    // 2) Plan::Unknown with empty ipAllowList: [] across levels -> OutOfLicence (must NOT
    //    confirm Scale/Enterprise or silently pass).
    let mut unknown_empty = base.clone();
    unknown_empty.plan = Plan::Unknown;
    unknown_empty.owner.as_mut().unwrap().ip_allow_list = Some(vec![]);
    for env in &mut unknown_empty.environments {
        env.ip_allow_list = Some(vec![]);
    }
    for svc in &mut unknown_empty.services {
        svc.ip_allow_list = Some(vec![]);
    }
    let res = check_of(
        &unknown_empty,
        "render-web-services-ip-allowlist-restricted",
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );

    // 3) Confirmed Scale with empty ipAllowList: [] (blocks all inbound traffic) -> Passed.
    let mut scale_empty = unknown_empty.clone();
    scale_empty.plan = Plan::Scale;
    scale_empty.owner.as_mut().unwrap().ip_allow_list = None;
    scale_empty.environments[0].ip_allow_list = None;
    scale_empty.services[0].ip_allow_list = Some(vec![]);
    let res = check_of(&scale_empty, "render-web-services-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);

    // 4) Confirmed Scale with explicit 0.0.0.0/0 (or ::/0) across all applicable levels -> Failed.
    for open_cidrs in [&open_v4, &open_v6] {
        let mut explicit_open = base.clone();
        explicit_open.plan = Plan::Scale;
        explicit_open.owner.as_mut().unwrap().ip_allow_list = Some(open_cidrs.clone());
        explicit_open.environments[0].ip_allow_list = Some(open_cidrs.clone());
        explicit_open.services[0].ip_allow_list = Some(open_cidrs.clone());
        let res = check_of(
            &explicit_open,
            "render-web-services-ip-allowlist-restricted",
        );
        assert_eq!(res.outcome(), Outcome::Failed);
        assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
    }

    // 5) Service with environment_id = None treats environment level as N/A: explicit 0.0.0.0/0 on
    //    workspace and service -> Failed.
    let mut no_env = base.clone();
    no_env.plan = Plan::Scale;
    no_env.owner.as_mut().unwrap().ip_allow_list = Some(open_v4.clone());
    no_env.services[0].environment_id = None;
    no_env.services[0].ip_allow_list = Some(open_v4.clone());
    let res = check_of(&no_env, "render-web-services-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::Failed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);

    // 6) Service with environment_id = Some(missing_id) not present in env_map -> fail-closed as
    //    Omitted -> InsufficientEvidence (SourceUnavailable) when workspace and service are open,
    //    yet Passed when service itself has an explicit restricting CIDR.
    let mut missing_env = base.clone();
    missing_env.plan = Plan::Scale;
    missing_env.owner.as_mut().unwrap().ip_allow_list = Some(open_v4.clone());
    missing_env.services[0].environment_id = Some("env-missing-from-list".to_owned());
    missing_env.services[0].ip_allow_list = Some(open_v4.clone());
    let res = check_of(&missing_env, "render-web-services-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );

    let mut missing_env_restricted = missing_env.clone();
    missing_env_restricted.services[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "203.0.113.10/32".to_owned(),
        description: Some("VPN".to_owned()),
    }]);
    let res = check_of(
        &missing_env_restricted,
        "render-web-services-ip-allowlist-restricted",
    );
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);

    // 7) Plan::Unknown with explicit non-default CIDR confirms Scale/Enterprise and passes.
    let mut unknown_explicit = unknown_empty.clone();
    unknown_explicit.owner.as_mut().unwrap().ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "203.0.113.10/32".to_owned(),
        description: Some("VPN".to_owned()),
    }]);
    let res = check_of(
        &unknown_explicit,
        "render-web-services-ip-allowlist-restricted",
    );
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);

    // 8) Mixed failing + omitted services on Scale preserves Partial coverage on Failed outcome.
    let mut mixed = base.clone();
    mixed.plan = Plan::Scale;
    mixed.parameters.restricted_service_ids =
        Some(vec![SVC_WEB_ID.to_owned(), SVC_STATIC_ID.to_owned()]);
    mixed.owner.as_mut().unwrap().ip_allow_list = Some(open_v4.clone());
    mixed.environments[0].ip_allow_list = Some(open_v4.clone());
    mixed.services[0].ip_allow_list = Some(open_v4);
    mixed.services[1].ip_allow_list = None;
    let res = check_of(&mixed, "render-web-services-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::Failed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert_replays_all(&all_omitted);
    assert_replays_all(&unknown_empty);
}

#[tokio::test]
async fn postgres_credentials_403_is_isolated_from_scope_health_and_run_completeness() {
    let fake = FakeRender::start().await;
    fake.set(
        &format!("/v1/postgres/{PG_PRIMARY_ID}/credentials"),
        vec![Page::forbidden_scope("postgres_credentials:read")],
    );
    let render = Render::new(fake.origin.clone()).unwrap();
    let ws_token = ApiKey::parse(WORKSPACE_TOKEN).unwrap();
    let org_token = ApiKey::parse(ORG_AUDIT_TOKEN).unwrap();

    let collected = observe_with_tokens(
        &render,
        Some(OWNER_ID),
        Plan::Scale,
        &compliant_parameters(),
        Some(sample_roster(true)),
        Some(&ws_token),
        Some(ORG_ID),
        Some(&org_token),
        deadline(),
    )
    .await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.inputs.collection_error(), None);

    // SCOPE_POSTGRES_READ stays granted: true because GET /v1/postgres and /recovery succeeded.
    let statuses = collected.receipt.inputs.scope_status();
    let pg_scope = statuses
        .iter()
        .find(|(scope, _)| *scope == SCOPE_POSTGRES_READ)
        .unwrap()
        .1;
    assert_eq!(pg_scope, Some(true));

    let results = evaluate_all(
        &collected.receipt.inputs,
        collected.started_at,
        collected.finished_at,
    );
    for result in &results {
        assert!(
            super::is_expected_non_failure_gap(&collected.receipt.inputs, result),
            "rule {} unexpectedly failed run completeness on isolated /credentials 403",
            result.collection().rule.id
        );
    }
    for other_pg_rule in [
        "render-postgres-ip-allowlist-restricted",
        "render-postgres-pitr-available",
        "render-postgres-supported-version",
        "render-postgres-high-availability",
        "render-postgres-storage-autoscaling",
    ] {
        let check = check_of(&collected.receipt.inputs, other_pg_rule);
        assert_eq!(check.outcome(), Outcome::Passed, "{other_pg_rule}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Complete,
            "{other_pg_rule}"
        );
    }
    let cred_check = check_of(
        &collected.receipt.inputs,
        "render-postgres-credential-rotation",
    );
    assert_eq!(cred_check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        cred_check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert_replays_all(&collected.receipt.inputs);

    // Negative controls: 401/429/5xx on /credentials and 403 on GET /v1/postgres still degrade
    // health, report collection_error, and mark runs incomplete.
    for (err, expected_health) in [
        (SourceError::Authentication, HealthState::Revoked),
        (SourceError::RateLimited, HealthState::Degraded),
        (SourceError::Unavailable, HealthState::Degraded),
    ] {
        let mut bad = collected.receipt.inputs.clone();
        bad.postgres_credentials
            .get_mut(PG_PRIMARY_ID)
            .unwrap()
            .error = Some(err);
        assert_eq!(bad.collection_error(), Some(err));
        assert_eq!(super::compute_health(&bad, None).state, expected_health);
        let r29 = check_of(&bad, "render-postgres-credential-rotation");
        assert!(!super::is_expected_non_failure_gap(&bad, &r29));
    }

    let mut list_denied = collected.receipt.inputs.clone();
    list_denied.postgres_error = Some(SourceError::PermissionDenied);
    assert_eq!(
        list_denied.collection_error(),
        Some(SourceError::PermissionDenied)
    );
    let pg_scope_denied = list_denied
        .scope_status()
        .into_iter()
        .find(|(scope, _)| *scope == SCOPE_POSTGRES_READ)
        .unwrap()
        .1;
    assert_eq!(pg_scope_denied, Some(false));
    let r29_list_denied = check_of(&list_denied, "render-postgres-credential-rotation");
    assert!(!super::is_expected_non_failure_gap(
        &list_denied,
        &r29_list_denied
    ));
}

#[test]
fn postgres_storage_autoscaling_ignores_read_replicas() {
    let mut inputs = compliant_inputs();
    let mut replica_disabled = inputs.postgres[0].clone();
    replica_disabled.id = "dpg-prod-replica-1".to_owned();
    replica_disabled.name = "northwind-db-replica-1".to_owned();
    replica_disabled.instance_role = Some("replica".to_owned());
    replica_disabled.disk_autoscaling_enabled = Some(false);

    let mut replica_free = inputs.postgres[0].clone();
    replica_free.id = "dpg-prod-replica-2".to_owned();
    replica_free.name = "northwind-db-replica-2".to_owned();
    replica_free.instance_role = Some("replica".to_owned());
    replica_free.plan = Some("free".to_owned());
    replica_free.disk_autoscaling_enabled = None;

    inputs.postgres.push(replica_disabled);
    inputs.postgres.push(replica_free);

    let res = check_of(&inputs, "render-postgres-storage-autoscaling");
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
    assert!(
        res.observations()
            .iter()
            .all(|o| !o.key.contains("replica")),
        "read replicas must not be evaluated independently for storage autoscaling: {:?}",
        res.observations()
    );

    // Confirm IP allowlist rule still evaluates read replicas.
    inputs.postgres[1].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }]);
    assert_eq!(
        check_of(&inputs, "render-postgres-ip-allowlist-restricted").outcome(),
        Outcome::Failed
    );
    assert_replays_all(&inputs);

    // Replica-only workspace passes storage autoscaling; free primary + paid replica stays
    // OutOfLicence.
    let mut replica_only = compliant_inputs();
    replica_only.postgres[0].instance_role = Some("replica".to_owned());
    replica_only.postgres[0].disk_autoscaling_enabled = Some(false);
    let replica_only_res = check_of(&replica_only, "render-postgres-storage-autoscaling");
    assert_eq!(replica_only_res.outcome(), Outcome::Passed);
    assert_eq!(
        replica_only_res.collection().coverage.state(),
        CoverageState::Complete
    );

    let mut free_primary_paid_replica = compliant_inputs();
    free_primary_paid_replica.postgres[0].plan = Some("free".to_owned());
    free_primary_paid_replica.postgres[0].disk_autoscaling_enabled = Some(false);
    let mut paid_replica = compliant_inputs().postgres[0].clone();
    paid_replica.id = "dpg-paid-replica".to_owned();
    paid_replica.instance_role = Some("replica".to_owned());
    paid_replica.disk_autoscaling_enabled = Some(true);
    free_primary_paid_replica.postgres.push(paid_replica);
    let free_res = check_of(
        &free_primary_paid_replica,
        "render-postgres-storage-autoscaling",
    );
    assert_eq!(free_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        free_res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
}

#[test]
fn web_ip_allowlist_rejects_blank_and_unparseable_cidrs_and_handles_non_canonical_wildcards() {
    let base = compliant_inputs();
    let open_v4 = vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }];

    // Blank, whitespace, unparseable, out-of-range prefix, and mixed valid+unparseable CIDR lists
    // must fail closed: InsufficientEvidence (SourceUnavailable) on Scale, and OutOfLicence on
    // Unknown (never Passed and never confirming Scale/Enterprise).
    let malformed_lists: Vec<Vec<CidrEntry>> = vec![
        vec![CidrEntry {
            cidr_block: String::new(),
            description: None,
        }],
        vec![CidrEntry {
            cidr_block: "   ".to_owned(),
            description: None,
        }],
        vec![CidrEntry {
            cidr_block: "not-a-cidr".to_owned(),
            description: None,
        }],
        vec![CidrEntry {
            cidr_block: "203.0.113.10/33".to_owned(),
            description: None,
        }],
        vec![
            CidrEntry {
                cidr_block: "203.0.113.10/32".to_owned(),
                description: Some("VPN".to_owned()),
            },
            CidrEntry {
                cidr_block: "not-a-cidr".to_owned(),
                description: None,
            },
        ],
    ];
    for malformed in &malformed_lists {
        let mut scale = base.clone();
        scale.plan = Plan::Scale;
        scale.owner.as_mut().unwrap().ip_allow_list = Some(malformed.clone());
        scale.environments[0].ip_allow_list = Some(open_v4.clone());
        scale.environments[1].ip_allow_list = Some(vec![]);
        scale.services[0].ip_allow_list = Some(open_v4.clone());
        scale.services[1].ip_allow_list = None;
        let res = check_of(&scale, "render-web-services-ip-allowlist-restricted");
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "malformed CIDR list {malformed:?} must fail closed on Plan::Scale"
        );
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "malformed CIDR list {malformed:?} must report SourceUnavailable on Plan::Scale"
        );

        let mut unknown = scale.clone();
        unknown.plan = Plan::Unknown;
        let res = check_of(&unknown, "render-web-services-ip-allowlist-restricted");
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "malformed CIDR list {malformed:?} must not pass on Plan::Unknown"
        );
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence],
            "malformed CIDR list {malformed:?} must not confirm Scale/Enterprise on Plan::Unknown"
        );
    }

    // Non-canonical and mixed unrestricted wildcards evaluate as Unrestricted -> Failed on Scale.
    let mut non_canonical = base.clone();
    non_canonical.plan = Plan::Scale;
    non_canonical.owner.as_mut().unwrap().ip_allow_list = Some(vec![CidrEntry {
        cidr_block: " 0.0.0.0 / 0 ".to_owned(),
        description: None,
    }]);
    non_canonical.environments[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "0:0:0:0:0:0:0:0/0".to_owned(),
        description: None,
    }]);
    non_canonical.services[0].ip_allow_list = Some(vec![
        CidrEntry {
            cidr_block: "203.0.113.10/32".to_owned(),
            description: None,
        },
        CidrEntry {
            cidr_block: "::/0".to_owned(),
            description: None,
        },
    ]);
    let res = check_of(
        &non_canonical,
        "render-web-services-ip-allowlist-restricted",
    );
    assert_eq!(res.outcome(), Outcome::Failed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);

    // Valid IPv6 non-/0 CIDR confirms Scale/Enterprise on Plan::Unknown and passes.
    let mut valid_v6 = base.clone();
    valid_v6.plan = Plan::Unknown;
    valid_v6.owner.as_mut().unwrap().ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "2001:db8::/32".to_owned(),
        description: Some("Corp IPv6".to_owned()),
    }]);
    valid_v6.environments[0].ip_allow_list = None;
    valid_v6.environments[1].ip_allow_list = Some(vec![]);
    valid_v6.services[0].ip_allow_list = None;
    valid_v6.services[1].ip_allow_list = None;
    let res = check_of(&valid_v6, "render-web-services-ip-allowlist-restricted");
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
}

#[test]
fn postgres_credentials_mixed_db_gaps_preserve_run_completeness_only_for_expected_reasons() {
    let mut inputs = compliant_inputs();
    inputs.parameters.stale_credential_grace_days = None;
    let mut second_primary = inputs.postgres[0].clone();
    second_primary.id = "dpg-prod-primary-2".to_owned();
    second_primary.name = "northwind-db-2".to_owned();
    inputs.postgres.push(second_primary);

    // DB1 returns 403 (MissingPermission); DB2 succeeds with a zero-connection retired user while
    // staleCredentialGraceDays is unset (UnconfirmedRoster). Both gaps are expected non-failure
    // gaps, so health stays Verified and is_expected_non_failure_gap returns true.
    inputs
        .postgres_credentials
        .get_mut(PG_PRIMARY_ID)
        .unwrap()
        .error = Some(SourceError::PermissionDenied);
    inputs.postgres_credentials.insert(
        "dpg-prod-primary-2".to_owned(),
        PostgresCredentialsRead {
            credentials: vec![
                PostgresCredential {
                    username: "northwind_app_2026".to_owned(),
                    is_default: true,
                    created_at: Some(inputs.observed_at - Duration::days(30)),
                    open_connections: Some(4),
                },
                PostgresCredential {
                    username: "northwind_old_2025".to_owned(),
                    is_default: false,
                    created_at: Some(inputs.observed_at - Duration::days(120)),
                    open_connections: Some(0),
                },
            ],
            error: None,
        },
    );

    let res = check_of(&inputs, "render-postgres-credential-rotation");
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    let reasons = res.collection().coverage.reasons();
    assert!(reasons.contains(&CoverageReason::MissingPermission));
    assert!(reasons.contains(&CoverageReason::SettingNotSet));
    assert_eq!(inputs.collection_error(), None);
    assert_eq!(
        super::compute_health(&inputs, None).state,
        HealthState::Verified
    );
    assert!(super::is_expected_non_failure_gap(&inputs, &res));
    assert_replays_all(&inputs);

    // Negative controls: DB1=403 + DB2=500 or DB2=401 must still degrade/revoke health and mark
    // runs incomplete.
    for (db2_err, expected_health) in [
        (SourceError::Unavailable, HealthState::Degraded),
        (SourceError::Authentication, HealthState::Revoked),
    ] {
        let mut mixed_err = inputs.clone();
        mixed_err
            .postgres_credentials
            .get_mut("dpg-prod-primary-2")
            .unwrap()
            .error = Some(db2_err);
        assert_eq!(mixed_err.collection_error(), Some(db2_err));
        assert_eq!(
            super::compute_health(&mixed_err, None).state,
            expected_health
        );
        let check = check_of(&mixed_err, "render-postgres-credential-rotation");
        assert!(!super::is_expected_non_failure_gap(&mixed_err, &check));
    }
}

#[test]
fn unset_scope_parameters_record_setting_not_set_and_distinct_from_unconfirmed_roster() {
    let assert_replayable = |result: &CheckResult| {
        let bundle = portable::export(WORKSPACE, result).expect("export bundle");
        let verified = bundle
            .replay(RULES.iter().copied())
            .expect("replay bundle offline");
        assert_eq!(verified.outcome, result.outcome());
    };

    // Unset protected environment scope -> SettingNotSet + exact parameter names.
    let mut unset_env_scope = compliant_inputs();
    unset_env_scope.parameters.protected_environment_ids = None;
    unset_env_scope
        .parameters
        .protected_environment_name_patterns = None;
    let unset_env = check_of(&unset_env_scope, "render-production-environments-protected");
    assert_eq!(unset_env.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset_env.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset_env.blocking_settings(),
        [
            "Protected environment IDs",
            "Protected environment name patterns"
        ]
    );
    assert_replayable(&unset_env);

    // Configured pattern that matches no environments -> real UnconfirmedRoster, no blocking key.
    let mut unmatched_pattern = compliant_inputs();
    unmatched_pattern.parameters.protected_environment_ids = None;
    unmatched_pattern
        .parameters
        .protected_environment_name_patterns = Some(vec!["no-such-env".to_owned()]);
    let unmatched = check_of(
        &unmatched_pattern,
        "render-production-environments-protected",
    );
    assert_eq!(unmatched.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unmatched.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    assert!(unmatched.blocking_settings().is_empty());
    assert_replayable(&unmatched);

    // Unset production scope on multi-environment deploy rule -> SettingNotSet + exact keys.
    let mut unset_prod_scope = compliant_inputs();
    unset_prod_scope.parameters.production_environment_ids = None;
    unset_prod_scope.parameters.production_service_ids = None;
    let unset_prod = check_of(
        &unset_prod_scope,
        "render-services-deploy-after-ci-or-manual",
    );
    assert_eq!(unset_prod.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset_prod.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset_prod.blocking_settings(),
        ["Production environment IDs", "Production service IDs"]
    );
    assert_replayable(&unset_prod);
}

#[test]
fn pre_pr_v1_render_receipts_and_bundles_replay_identically_and_reject_tampering() {
    // Helper: construct a pre-PR (commit 70baf547) stored Receipt JSON where every rule was
    // recorded at `@1`, pinning the exact pre-PR outcomes, coverage reasons, and summaries
    // for every rule whose semantics changed in `@2`.
    let make_pinned_v1_receipt =
        |inputs: &Inputs,
         pinned: &[(&str, RuleOutcome, CoverageState, &[CoverageReason], &str)]|
         -> Receipt {
            let mut receipt = Receipt::new(inputs.clone());
            for assessment in &mut receipt.assessments {
                assessment.rule_version = format!("{}@1", assessment.rule_id);
                if let Some((_, outcome, coverage, reasons, summary)) =
                    pinned.iter().find(|(id, ..)| *id == assessment.rule_id)
                {
                    assessment.outcome = *outcome;
                    assessment.coverage = *coverage;
                    assessment.coverage_reasons = reasons.to_vec();
                    assessment.summary = (*summary).to_owned();
                }
            }
            // Round-trip through JSON just like a stored `render_runs.receipt` row.
            let json_str = serde_json::to_string(&receipt).expect("serialize pinned v1 receipt");
            serde_json::from_str(&json_str).expect("deserialize pinned v1 receipt")
        };

    let assessment_of = |receipt: &Receipt, rule_id: &str| -> RuleAssessment {
        receipt
            .assessments
            .iter()
            .find(|a| a.rule_id == rule_id)
            .unwrap_or_else(|| panic!("missing assessment for {rule_id}"))
            .clone()
    };

    // 1) Pre-PR `tea-` Hobby workspace: at 70baf547 (`@1`), `tea-` Hobby was NOT gated to
    //    OutOfLicence on the 5 roster rules; `@2` gates all 5 to OutOfLicence.
    let mut hobby_team = compliant_inputs();
    hobby_team.plan = Plan::Hobby;
    hobby_team.owner.as_mut().unwrap().owner_type = "team".to_owned();
    hobby_team.parameters.min_admins = Some(2);
    hobby_team.parameters.max_admins = Some(5);
    hobby_team.parameters.allowed_member_domains = Some(vec!["approved.example".to_owned()]);
    hobby_team.members = vec![
        TeamMember {
            user_id: "usr-cleo".to_owned(),
            name: "Cleo Solo".to_owned(),
            email: "cleo@northwind.example".to_owned(),
            workspace_role: "ADMIN".to_owned(),
            status: Some("active".to_owned()),
            mfa_enabled: Some(true),
        },
        TeamMember {
            user_id: "usr-stale".to_owned(),
            name: "Stale Member".to_owned(),
            email: "stale@northwind.example".to_owned(),
            workspace_role: "MEMBER".to_owned(),
            status: Some("inactive".to_owned()),
            mfa_enabled: Some(true),
        },
    ];
    let pinned_hobby_v1 = make_pinned_v1_receipt(
        &hobby_team,
        &[
            (
                "render-leavers-removed",
                RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "Checked 1 HR leavers against Render workspace Northwind Cloud (1 active past grace, 0 undecided).",
            ),
            (
                "render-admin-count",
                RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "1 active ADMIN members in Render workspace Northwind Cloud (min: Some(2), max: Some(5)).",
            ),
            (
                "render-members-linked-to-people",
                RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "Checked 1 active Render members in Northwind Cloud against HR roster (1 unmatched).",
            ),
            (
                "render-members-allowed-domains",
                RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "Checked email domains for 1 active Render members in Northwind Cloud (1 outside allowed domains).",
            ),
            (
                "render-no-inactive-members",
                RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "Checked 2 Render workspace members in Northwind Cloud (1 inactive).",
            ),
            (
                "render-postgres-storage-autoscaling",
                RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Checked storage autoscaling on 1 active Render Postgres instances (0 disabled, 0 plan-gated).",
            ),
        ],
    );
    assert_eq!(
        pinned_hobby_v1.replay(),
        pinned_hobby_v1,
        "pinned 70baf547 tea- Hobby @1 receipt must replay identically"
    );
    let hobby_v2 = Receipt::new(hobby_team.clone());
    for rule_id in [
        "render-leavers-removed",
        "render-admin-count",
        "render-members-linked-to-people",
        "render-members-allowed-domains",
        "render-no-inactive-members",
    ] {
        let a = assessment_of(&hobby_v2, rule_id);
        assert_eq!(a.rule_version, format!("{rule_id}@2"));
        assert_eq!(a.outcome, RuleOutcome::InsufficientEvidence);
        assert_eq!(a.coverage_reasons, vec![CoverageReason::OutOfLicence]);
    }

    // 2) Pre-PR personal workspace (`owner_type: "user"`): `@1` summary wording stayed
    //    `"Workspace ... is a single-user Hobby workspace."` while `@2` appends `(plan: ...)`.
    let mut personal = compliant_inputs();
    personal.plan = Plan::Hobby;
    personal.owner.as_mut().unwrap().owner_type = "user".to_owned();
    let pinned_personal_v1 = make_pinned_v1_receipt(
        &personal,
        &[
            (
                "render-leavers-removed",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::OutOfLicence],
                "Workspace Northwind Cloud is a single-user Hobby workspace.",
            ),
            (
                "render-admin-count",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::OutOfLicence],
                "Workspace Northwind Cloud is a single-user Hobby workspace.",
            ),
            (
                "render-members-linked-to-people",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::OutOfLicence],
                "Workspace Northwind Cloud is a single-user Hobby workspace.",
            ),
            (
                "render-members-allowed-domains",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::OutOfLicence],
                "Workspace Northwind Cloud is a single-user Hobby workspace.",
            ),
            (
                "render-no-inactive-members",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::OutOfLicence],
                "Workspace Northwind Cloud is a single-user Hobby workspace.",
            ),
            (
                "render-postgres-storage-autoscaling",
                RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Checked storage autoscaling on 1 active Render Postgres instances (0 disabled, 0 plan-gated).",
            ),
        ],
    );
    assert_eq!(
        pinned_personal_v1.replay(),
        pinned_personal_v1,
        "pinned 70baf547 personal workspace @1 receipt must keep exact @1 summary"
    );

    // 3) Pre-PR Scale receipt covering:
    //    - F-40: owner 0.0.0.0/0 with omitted env/service ipAllowList (`@1` Failed vs `@2` SourceUnavailable)
    //    - F-44: read replica with diskAutoscalingEnabled=false (`@1` Failed 2 active vs `@2` Passed 1 primary)
    //    - `@1` CIDR behavior: Postgres & Key Value ipAllowList with `::/0` and no prefix minimum stay Passed on `@1`!
    let mut scale_legacy = compliant_inputs();
    scale_legacy.plan = Plan::Scale;
    scale_legacy.owner.as_mut().unwrap().ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "0.0.0.0/0".to_owned(),
        description: None,
    }]);
    scale_legacy.environments[0].ip_allow_list = None;
    scale_legacy.services[0].ip_allow_list = None;
    let mut replica = scale_legacy.postgres[0].clone();
    replica.id = "dpg-prod-replica-1".to_owned();
    replica.name = "northwind-db-replica".to_owned();
    replica.instance_role = Some("replica".to_owned());
    replica.disk_autoscaling_enabled = Some(false);
    scale_legacy.postgres.push(replica);
    scale_legacy.parameters.min_allowed_prefix_length = None;
    scale_legacy.parameters.approved_external_cidrs = None;
    scale_legacy.postgres[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "::/0".to_owned(),
        description: None,
    }]);
    scale_legacy.key_value[0].ip_allow_list = Some(vec![CidrEntry {
        cidr_block: "::/0".to_owned(),
        description: None,
    }]);

    let pinned_scale_v1 = make_pinned_v1_receipt(
        &scale_legacy,
        &[
            (
                "render-web-services-ip-allowlist-restricted",
                RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "1 of 1 designated restricted Render web/static services effectively permit 0.0.0.0/0.",
            ),
            (
                "render-postgres-storage-autoscaling",
                RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "Checked storage autoscaling on 2 active Render Postgres instances (1 disabled, 0 plan-gated).",
            ),
        ],
    );
    assert_eq!(
        pinned_scale_v1.replay(),
        pinned_scale_v1,
        "pinned 70baf547 Scale @1 receipt must replay identically including @1 CIDR on Postgres/KV"
    );
    assert_eq!(
        assessment_of(&pinned_scale_v1, "render-postgres-ip-allowlist-restricted").outcome,
        RuleOutcome::Passed
    );
    assert_eq!(
        assessment_of(&pinned_scale_v1, "render-key-value-ip-allowlist-restricted").outcome,
        RuleOutcome::Passed
    );
    let scale_v2 = Receipt::new(scale_legacy.clone());
    assert_eq!(
        assessment_of(&scale_v2, "render-web-services-ip-allowlist-restricted").outcome,
        RuleOutcome::InsufficientEvidence
    );
    assert_eq!(
        assessment_of(&scale_v2, "render-web-services-ip-allowlist-restricted").coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        assessment_of(&scale_v2, "render-postgres-storage-autoscaling").outcome,
        RuleOutcome::Passed
    );
    assert_eq!(
        assessment_of(&scale_v2, "render-postgres-storage-autoscaling").summary,
        "Checked storage autoscaling on 1 active primary Render Postgres instances (0 disabled, 0 plan-gated)."
    );

    // 4) Pre-PR `Plan::Unknown` with `ipAllowList: []`: `@1` Passed vs `@2` OutOfLicence.
    let mut unknown_empty = compliant_inputs();
    unknown_empty.plan = Plan::Unknown;
    unknown_empty.owner.as_mut().unwrap().ip_allow_list = Some(vec![]);
    for env in &mut unknown_empty.environments {
        env.ip_allow_list = Some(vec![]);
    }
    for svc in &mut unknown_empty.services {
        svc.ip_allow_list = Some(vec![]);
    }
    let pinned_unknown_v1 = make_pinned_v1_receipt(
        &unknown_empty,
        &[
            (
                "render-web-services-ip-allowlist-restricted",
                RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "All 1 designated restricted Render web/static services enforce inbound IP allow lists.",
            ),
            (
                "render-postgres-storage-autoscaling",
                RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Checked storage autoscaling on 1 active Render Postgres instances (0 disabled, 0 plan-gated).",
            ),
        ],
    );
    assert_eq!(pinned_unknown_v1.replay(), pinned_unknown_v1);
    let unknown_v2 = Receipt::new(unknown_empty);
    assert_eq!(
        assessment_of(&unknown_v2, "render-web-services-ip-allowlist-restricted").outcome,
        RuleOutcome::InsufficientEvidence
    );
    assert_eq!(
        assessment_of(&unknown_v2, "render-web-services-ip-allowlist-restricted").coverage_reasons,
        vec![CoverageReason::OutOfLicence]
    );

    // 5) Main (post-#336) @1 receipts with unset parameters (Parameters::default()) and inverted
    //    admin bounds (`minAdmins > maxAdmins`) must replay identically with SettingNotSet and
    //    their blocking settings across all 5 parameter-validation sites in the 4 bumped rules.
    let mut unset_params = compliant_inputs();
    unset_params.parameters = Parameters::default();
    let pinned_unset_v1 = make_pinned_v1_receipt(
        &unset_params,
        &[
            (
                "render-leavers-removed",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::SettingNotSet],
                "leaverGraceDays is unset for Render workspace Northwind Cloud.",
            ),
            (
                "render-admin-count",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::SettingNotSet],
                "Neither minAdmins nor maxAdmins is set for Northwind Cloud.",
            ),
            (
                "render-members-allowed-domains",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::SettingNotSet],
                "allowedMemberDomains is not configured for Northwind Cloud.",
            ),
            (
                "render-web-services-ip-allowlist-restricted",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::SettingNotSet],
                "Neither restrictedServiceIds nor restrictedEnvironmentIds is configured.",
            ),
            (
                "render-postgres-storage-autoscaling",
                RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Checked storage autoscaling on 1 active Render Postgres instances (0 disabled, 0 plan-gated).",
            ),
        ],
    );
    assert_eq!(
        pinned_unset_v1.replay(),
        pinned_unset_v1,
        "main @1 receipt with default/unset parameters must replay identically with SettingNotSet"
    );
    let unset_v1_results = evaluate_all_v1_for_test(
        &unset_params,
        unset_params.observed_at,
        unset_params.observed_at,
    );
    for (rule_id, expected_blocking) in [
        ("render-leavers-removed", &["Leaver grace days"][..]),
        (
            "render-admin-count",
            &["Minimum admins", "Maximum admins"][..],
        ),
        (
            "render-members-allowed-domains",
            &["Allowed member domains"][..],
        ),
        (
            "render-web-services-ip-allowlist-restricted",
            &["Restricted service IDs", "Restricted environment IDs"][..],
        ),
    ] {
        let res = unset_v1_results
            .iter()
            .find(|r| r.collection().rule.id == rule_id)
            .unwrap();
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::SettingNotSet],
            "{rule_id}@1 unset parameter must report SettingNotSet"
        );
        assert_eq!(
            res.blocking_settings(),
            expected_blocking,
            "{rule_id}@1 unset parameter must preserve main's blocking settings"
        );
    }

    let mut invalid_bounds = compliant_inputs();
    invalid_bounds.parameters.min_admins = Some(5);
    invalid_bounds.parameters.max_admins = Some(2);
    let pinned_invalid_bounds_v1 = make_pinned_v1_receipt(
        &invalid_bounds,
        &[
            (
                "render-admin-count",
                RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::SettingNotSet],
                "Invalid admin count bounds configured for Northwind Cloud.",
            ),
            (
                "render-postgres-storage-autoscaling",
                RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Checked storage autoscaling on 1 active Render Postgres instances (0 disabled, 0 plan-gated).",
            ),
        ],
    );
    assert_eq!(
        pinned_invalid_bounds_v1.replay(),
        pinned_invalid_bounds_v1,
        "main @1 receipt with inverted minAdmins > maxAdmins must replay identically with SettingNotSet"
    );
    let invalid_bounds_v1 = evaluate_all_v1_for_test(
        &invalid_bounds,
        invalid_bounds.observed_at,
        invalid_bounds.observed_at,
    );
    let admin_bounds_res = invalid_bounds_v1
        .iter()
        .find(|r| r.collection().rule.id == "render-admin-count")
        .unwrap();
    assert_eq!(
        admin_bounds_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet],
        "render-admin-count@1 inverted bounds must report SettingNotSet"
    );
    assert_eq!(
        admin_bounds_res.blocking_settings(),
        &["Minimum admins", "Maximum admins"],
        "render-admin-count@1 inverted bounds must preserve main's blocking settings"
    );

    // 6) Tampering a verdict on the stored @1 receipt must be detected by Receipt::replay().
    let mut tampered_receipt = pinned_scale_v1.clone();
    tampered_receipt
        .assessments
        .iter_mut()
        .find(|a| a.rule_id == "render-postgres-storage-autoscaling")
        .unwrap()
        .outcome = RuleOutcome::Passed;
    assert_ne!(tampered_receipt.replay(), tampered_receipt);

    // 7) Portable @1 bundles for all 7 bumped rules require V1_RULES and reject tampered verdict
    //    and tampered check_id.
    let all_replayable: Vec<_> = RULES.iter().chain(V1_RULES.iter()).copied().collect();
    let v1_results = evaluate_all_v1_for_test(
        &scale_legacy,
        scale_legacy.observed_at,
        scale_legacy.observed_at,
    );
    for v1_rule in V1_RULES {
        let result = v1_results
            .iter()
            .find(|r| r.collection().rule.id == v1_rule.id)
            .unwrap();
        assert_eq!(result.collection().rule.version, v1_rule.version);
        let bundle = portable::export(WORKSPACE, result).expect("export v1 bundle");
        assert!(
            bundle.replay(RULES.iter().copied()).is_err(),
            "{} must not replay without V1_RULES",
            v1_rule.version
        );
        let verified = bundle
            .replay(all_replayable.iter().copied())
            .unwrap_or_else(|err| panic!("{} must replay with V1_RULES: {err}", v1_rule.version));
        assert_eq!(verified.outcome, result.outcome());

        let mut tampered_verdict = portable::export(WORKSPACE, result).unwrap();
        tampered_verdict.record["outcome"] = if result.outcome() == Outcome::Passed {
            json!("failed")
        } else {
            json!("passed")
        };
        assert!(
            tampered_verdict
                .replay(all_replayable.iter().copied())
                .is_err(),
            "tampered verdict on {} bundle must fail",
            v1_rule.version
        );

        let mut tampered_id = portable::export(WORKSPACE, result).unwrap();
        let flipped = if tampered_id.check_id.ends_with('0') {
            '1'
        } else {
            '0'
        };
        tampered_id.check_id.pop();
        tampered_id.check_id.push(flipped);
        assert!(
            tampered_id.replay(all_replayable.iter().copied()).is_err(),
            "tampered check_id on {} bundle must fail",
            v1_rule.version
        );
    }
}

#[test]
fn render_leavers_and_members_linked_fail_closed_on_multiple_hr_sources_and_replay_legacy_receipts()
{
    // 1. Legacy receipt JSON without `hrRosterConflicts` deserializes and replays identically.
    let legacy = Receipt::new(compliant_inputs());
    let legacy_json = serde_json::to_value(&legacy).unwrap();
    assert!(legacy_json["inputs"].get("hrRosterConflicts").is_none());
    let restored: Receipt = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(restored.replay(), legacy);

    // 2. Multiple active HR sources fail closed on BOTH render-leavers-removed AND
    //    render-members-linked-to-people, and replay cleanly offline.
    let mut conflict = compliant_inputs();
    conflict.hr_roster = None;
    conflict.hr_roster_provider = None;
    conflict.hr_roster_conflicts = vec![Provider::Bamboohr, Provider::Deel];
    for rule_id in [
        super::rules::LEAVERS_REMOVED.id,
        super::rules::MEMBERS_LINKED_TO_PEOPLE.id,
    ] {
        let check = check_of(&conflict, rule_id);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{rule_id}"
        );
        assert!(
            check.description().contains("BambooHR and Deel")
                && check.description().contains("Disconnect"),
            "{rule_id}: {}",
            check.description()
        );
    }
    assert_replays_all(&conflict);
}

#[test]
fn render_leavers_and_members_linked_support_multi_hr_provenance_conflicts_and_all_conflicting_roster()
 {
    let now = Utc::now();
    let past = now.date_naive() - Duration::days(10);
    let mk_person = |id: &str, status: HrStatus, end: Option<NaiveDate>, email: &str| Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: None,
        end_date: end,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };
    let with_latest = |mut inputs: Inputs, latest: crate::hr_roster::Latest| {
        let (recorded, conflicts) = latest.into_parts();
        if let Some(rec) = recorded {
            inputs.hr_roster_provider = Some(rec.provider);
            inputs.hr_roster = Some(rec.roster);
        } else {
            inputs.hr_roster_provider = None;
            inputs.hr_roster = None;
        }
        inputs.hr_roster_conflicts = conflicts;
        inputs
    };

    // 1. Two active HR sources (BambooHR + Deel): per-person provenance + active-overrides-leaver ->
    //    BOTH render-leavers-removed and render-members-linked-to-people pass and replay offline.
    let composed = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-ana", HrStatus::Active, None, "ana@northwind.example"),
                    mk_person(
                        "b-gone",
                        HrStatus::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person(
                        "d-ana",
                        HrStatus::Leaver,
                        Some(past),
                        "ana@northwind.example",
                    ),
                    mk_person("d-ben", HrStatus::Active, None, "ben@northwind.example"),
                    mk_person(
                        "d-gone",
                        HrStatus::Leaver,
                        Some(past),
                        "d-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let pass_inputs = with_latest(compliant_inputs(), composed);
    let leavers_pass = check_of(&pass_inputs, super::rules::LEAVERS_REMOVED.id);
    assert_eq!(leavers_pass.outcome(), Outcome::Passed);
    assert!(
        leavers_pass
            .observations()
            .iter()
            .any(|o| o.key == "summary" && o.detail.contains("BambooHR and Deel"))
    );
    assert!(
        leavers_pass
            .observations()
            .iter()
            .any(|o| o.detail.contains("b-gone@northwind.example") && o.detail.contains("BambooHR"))
    );
    assert!(
        leavers_pass
            .observations()
            .iter()
            .any(|o| o.detail.contains("d-gone@northwind.example") && o.detail.contains("Deel"))
    );
    let linked_pass = check_of(&pass_inputs, super::rules::MEMBERS_LINKED_TO_PEOPLE.id);
    assert_eq!(linked_pass.outcome(), Outcome::Passed);
    assert!(
        linked_pass
            .observations()
            .iter()
            .any(|o| o.detail.contains("ana@northwind.example")
                && o.detail.contains("BambooHR and Deel"))
    );
    assert!(
        linked_pass
            .observations()
            .iter()
            .any(|o| o.detail.contains("ben@northwind.example") && o.detail.contains("Deel"))
    );
    assert_replays_all(&pass_inputs);

    // 2. Conflicting person emits hr-roster-conflict-0 on BOTH rules, preventing false Pass ->
    //    InsufficientEvidence, while preserving Failed when a non-conflicting member/leaver fails.
    let conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-ana", HrStatus::Active, None, "ana@northwind.example"),
                    mk_person("b-ben", HrStatus::Active, None, "ben@northwind.example"),
                    mk_person(
                        "b-gone",
                        HrStatus::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                    mk_person("b-carol", HrStatus::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    HrStatus::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let conf_inputs = with_latest(compliant_inputs(), conflicted);
    for rule_id in [
        super::rules::LEAVERS_REMOVED.id,
        super::rules::MEMBERS_LINKED_TO_PEOPLE.id,
    ] {
        let check = check_of(&conf_inputs, rule_id);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "hr-roster-conflict-0"
                    && o.detail.contains("carol@northwind.example")),
            "{rule_id}"
        );
    }
    assert_replays_all(&conf_inputs);

    let conflicted_fail = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person(
                        "b-ana",
                        HrStatus::Leaver,
                        Some(past),
                        "ana@northwind.example",
                    ),
                    mk_person("b-ben", HrStatus::Active, None, "ben@northwind.example"),
                    mk_person("b-carol", HrStatus::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    HrStatus::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let fail_inputs = with_latest(compliant_inputs(), conflicted_fail);
    assert_eq!(
        check_of(&fail_inputs, super::rules::LEAVERS_REMOVED.id).outcome(),
        Outcome::Failed
    );
    assert_eq!(
        check_of(&fail_inputs, super::rules::MEMBERS_LINKED_TO_PEOPLE.id).outcome(),
        Outcome::Failed
    );
    assert_replays_all(&fail_inputs);

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) -> InsufficientEvidence
    //    with hr-roster-conflict-0 on BOTH rules (neither NotApplicable nor false Failed!).
    let all_conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-ana",
                    HrStatus::Active,
                    None,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-ana",
                    HrStatus::NotStarted,
                    None,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let mut all_conf_base = compliant_inputs();
    all_conf_base
        .members
        .retain(|m| m.email == "ana@northwind.example");
    let all_conf_inputs = with_latest(all_conf_base, all_conflicted);
    for rule_id in [
        super::rules::LEAVERS_REMOVED.id,
        super::rules::MEMBERS_LINKED_TO_PEOPLE.id,
    ] {
        let check = check_of(&all_conf_inputs, rule_id);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "hr-roster-conflict-0"
                    && o.detail.contains("ana@northwind.example")),
            "{rule_id}"
        );
    }
    assert_replays_all(&all_conf_inputs);

    // 4. Incomplete source in multi-HR composition names the incomplete HR system on BOTH rules.
    let partial = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-ana",
                    HrStatus::Active,
                    None,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: now,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let partial_inputs = with_latest(compliant_inputs(), partial);
    for rule_id in [
        super::rules::LEAVERS_REMOVED.id,
        super::rules::MEMBERS_LINKED_TO_PEOPLE.id,
    ] {
        let check = check_of(&partial_inputs, rule_id);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert!(
            check.observations().iter().any(|o| o.key == "hr-roster-gap"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel")),
            "{rule_id}"
        );
    }
    assert_replays_all(&partial_inputs);
}
