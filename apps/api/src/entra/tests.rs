//! Router tests of the Microsoft Entra ID connector: who may read and run it, another
//! workspace's connector, the stored result per account, the offline replay of its receipt and
//! the credential staying out of every response. No test calls Microsoft.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode, header},
};
use chrono::Utc;
use sqlx::PgPool;

use crate::{
    AppError, AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::Provider,
    entra::{
        Config, Credentials,
        collect::{
            AuditLogActivityCollection, AuditLogQuery, AuditLogRecord, BackupProtectionPolicy,
            BackupRestoreSession, BackupServiceStatus, BackupWorkload, Device,
            EffectiveControlState, Held, Holding, PrincipalKind, Read, Registration, RiskDetection,
            RiskLevel, RiskState, Scope, SecureScoreControlProfile, SecureScoreControlScore,
            SecureScoreProfiles, SecureScoreSnapshot, SecurityAlert, SecurityAlertSeverity,
            SecurityAlertStatus, SharePointDomainRestrictionMode, SharePointSharingCapability,
            SharePointTenantSettings, Snapshot, User,
        },
        routes::{Connection, RunStarted, ScheduleRequest, configure_schedule, read, run_now},
        rules as entra_rules, run, schedule,
    },
    route_guard_app::serving,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";
const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const PRIYA: &str = "0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01";
const GLOBAL_ADMIN: &str = "62e90394-69f5-4237-9190-012177145e10";
const SECRET_FILE: &str = "/nonexistent/open-compliance-entra-secret";
const CLIENT: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";

type Settings = Option<Extension<Arc<Config>>>;

async fn read_as(
    state: &AppState,
    settings: Settings,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let call = read(State(state.clone()), settings, headers);
    serving(&state.access, Method::GET, "/connectors/entra", call).await
}

async fn run_as(
    state: &AppState,
    settings: Settings,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<RunStarted>), AppError> {
    let call = run_now(State(state.clone()), settings, headers);
    serving(&state.access, Method::POST, "/connectors/entra/runs", call).await
}

async fn schedule_as(
    state: &AppState,
    settings: Settings,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    let call = configure_schedule(State(state.clone()), settings, headers, payload);
    serving(
        &state.access,
        Method::PUT,
        "/connectors/entra/schedule",
        call,
    )
    .await
}

async fn session(pool: &PgPool, workspace: &str, member: &str, role: Role) -> HeaderMap {
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query("INSERT INTO sessions(digest, workspace_id, member_id) VALUES ($1, $2, $3)")
        .bind(digest.as_slice())
        .bind(workspace)
        .bind(member)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("oc_loopback_session={token}").parse().unwrap(),
    );
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers
}

fn without_origin(headers: &HeaderMap) -> HeaderMap {
    let mut headers = headers.clone();
    headers.remove(header::ORIGIN);
    headers
}

fn status<T>(result: Result<T, AppError>) -> Option<StatusCode> {
    result.err().map(|error| error.status())
}

fn every(hours: i32, enabled: bool) -> Result<Json<ScheduleRequest>, JsonRejection> {
    Ok(Json(
        serde_json::from_value(serde_json::json!({ "intervalHours": hours, "enabled": enabled }))
            .unwrap(),
    ))
}

async fn setup() -> (PgPool, AppState) {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    (pool, state)
}

fn settings_for(workspace: &str) -> Arc<Config> {
    Arc::new(Config::fixture(
        workspace.to_owned(),
        TENANT.into(),
        vec![PRIYA.into()],
        Credentials::ClientSecret {
            client_id: CLIENT.into(),
            file: SECRET_FILE.into(),
        },
    ))
}

fn observed<T>(value: T) -> Read<T> {
    Read {
        value: Ok(value),
        observed_at: Utc::now(),
    }
}

/// A tenant where the one selected administrator is MFA capable and security defaults are on.
fn compliant() -> Snapshot {
    Snapshot {
        tenant_id: TENANT.into(),
        roles: observed(BTreeMap::new()),
        active: observed(vec![Holding {
            principal_id: PRIYA.into(),
            kind: PrincipalKind::User,
            display_name: Some("Priya Shah".into()),
            role_id: GLOBAL_ADMIN.into(),
            held: Held::Active,
            scope: Scope::Tenant,
            active: true,
        }]),
        eligible: observed(Vec::new()),
        via_groups: observed(Vec::new()),
        unfinished: Vec::new(),
        users: BTreeMap::from([(
            PRIYA.to_owned(),
            observed(Some(User {
                display_name: Some("Priya Shah".into()),
                user_principal_name: Some("priya.shah@northwind.example".into()),
                enabled: Some(true),
                guest: false,
            })),
        )]),
        registration: BTreeMap::from([(
            PRIYA.to_owned(),
            observed(Some(Registration {
                registered: true,
                capable: true,
                methods: vec!["microsoftAuthenticatorPush".into()],
            })),
        )]),
        security_defaults: observed(true),
        policies: observed(Vec::new()),
        devices: observed(vec![Device {
            id: "d1".into(),
            display_name: Some("win11-workstation".into()),
            operating_system: Some("Windows".into()),
            operating_system_version: Some("10.0.26300.10075".into()),
            trust_type: Some("AzureAd".into()),
            is_managed: Some(true),
            is_compliant: Some(true),
            account_enabled: Some(true),
            approximate_last_sign_in_at: Some(Utc::now() - chrono::Duration::days(1)),
            last_sign_in_unparseable: false,
        }]),
        devices_unfinished: Vec::new(),
        backup_service: observed(Some(BackupServiceStatus {
            status: "enabled".into(),
            consumer: Some("firstparty".into()),
        })),
        backup_policies: observed(vec![BackupProtectionPolicy {
            id: "pol-exch".into(),
            display_name: Some("Exchange Daily".into()),
            workload: Some(BackupWorkload::Exchange),
            status: Some("active".into()),
            retention_days: Some(365),
            retention_unparseable: false,
        }]),
        backup_restore_sessions: observed(vec![BackupRestoreSession {
            id: "rs-exch".into(),
            workload: Some(BackupWorkload::Exchange),
            status: Some("completed".into()),
            restore_job_type: Some("standard".into()),
            completed_at: Some(Utc::now() - chrono::Duration::days(5)),
            completed_at_unparseable: false,
            total_artifacts: Some(3),
            completed_artifacts: Some(3),
            in_progress_artifacts: None,
            failed_artifacts: Some(0),
            artifact_count_corrupt: false,
        }]),
        sharepoint_settings: observed(SharePointTenantSettings {
            sharing_capability: SharePointSharingCapability::ExistingExternalUserSharingOnly,
            sharing_domain_restriction_mode: Some(SharePointDomainRestrictionMode::AllowList),
            sharing_allowed_domain_list: vec!["partner.example".into()],
            sharing_blocked_domain_list: Vec::new(),
            is_legacy_auth_protocols_enabled: Some(false),
            is_resharing_by_external_users_enabled: Some(false),
            is_require_accepting_user_to_match_invited_user_enabled: Some(true),
            is_unmanaged_sync_app_for_tenant_restricted: Some(true),
            idle_session_sign_out_enabled: Some(true),
        }),
        security_alerts: observed(vec![SecurityAlert {
            id: "alert-recent-1".into(),
            title: Some("Suspicious sign-in investigated".into()),
            severity: Some(SecurityAlertSeverity::High),
            status: Some(SecurityAlertStatus::InProgress),
            service_source: Some("microsoftDefenderForIdentity".into()),
            created_at: Some(Utc::now() - chrono::Duration::hours(1)),
            created_at_unparseable: false,
            last_update_at: Some(Utc::now() - chrono::Duration::minutes(10)),
            assigned_to: Some("secops@northwind.example".into()),
        }]),
        security_alerts_unfinished: Vec::new(),
        secure_score: observed(Some(SecureScoreSnapshot {
            created_at: Some(Utc::now() - chrono::Duration::hours(2)),
            created_at_unparseable: false,
            enabled_services: vec!["HasExchange".into(), "HasSharePoint".into()],
            control_scores: vec![SecureScoreControlScore {
                control_name: "mfa_admin".into(),
                score_millis: Some(10_000),
                corrupt_score: false,
                control_category: Some("Identity".into()),
            }],
            duplicate_control_conflict: false,
        })),
        secure_score_profiles: observed(SecureScoreProfiles {
            profiles: vec![SecureScoreControlProfile {
                id: "mfa_admin".into(),
                title: Some("Require MFA for administrative roles".into()),
                service: Some("AzureAD".into()),
                max_score_millis: Some(10_000),
                corrupt_max_score: false,
                deprecated: false,
                control_state: EffectiveControlState::Default,
            }],
            duplicate_profile_conflict: false,
        }),
        audit_log_activity: observed(AuditLogActivityCollection {
            queries: vec![AuditLogQuery {
                id: "11111111-2222-4333-8444-555555555555".into(),
                display_name: Some("Recent M365 activity".into()),
                status: "succeeded".into(),
                filter_start_at: Some(Utc::now() - chrono::Duration::days(7)),
                filter_end_at: Some(Utc::now() - chrono::Duration::minutes(5)),
                is_record_count_limit_exceeded: false,
            }],
            scanned_query_ids: vec!["11111111-2222-4333-8444-555555555555".into()],
            records: vec![
                AuditLogRecord {
                    id: "rec-exch-1".into(),
                    service: Some("Exchange".into()),
                    workload: Some("exchange"),
                    created_at: Some(Utc::now() - chrono::Duration::hours(1)),
                    created_at_unparseable: false,
                },
                AuditLogRecord {
                    id: "rec-sp-1".into(),
                    service: Some("SharePoint".into()),
                    workload: Some("sharepoint"),
                    created_at: Some(Utc::now() - chrono::Duration::hours(1)),
                    created_at_unparseable: false,
                },
            ],
        }),
        risk_detections: observed(vec![RiskDetection {
            id: "rd-triaged-1".into(),
            risk_event_type: Some("unfamiliarFeatures".into()),
            risk_level: Some(RiskLevel::High),
            risk_state: Some(RiskState::Remediated),
            user_id: Some(PRIYA.into()),
            user_principal_name: Some("priya.shah@northwind.example".into()),
            detected_at: Some(Utc::now() - chrono::Duration::hours(2)),
            detected_at_unparseable: false,
            last_updated_at: Some(Utc::now() - chrono::Duration::hours(1)),
            source: Some("IdentityProtection".into()),
        }]),
        risk_detections_unfinished: Vec::new(),
    }
}

async fn requested(pool: &PgPool, settings: &Config) -> schedule::Claim {
    let mut tx = pool.begin().await.unwrap();
    let claim = schedule::claim_requested(&mut tx, settings, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    claim
}

fn json<T: serde::Serialize>(result: Result<Json<T>, AppError>) -> serde_json::Value {
    serde_json::to_value(result.map_err(|error| error.status()).unwrap().0).unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_workspace_operator_reads_and_runs_and_the_result_shows_each_account() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let reviewer = session(&pool, &workspace, "omar", Role::Reviewer).await;
    let tester = session(&pool, &workspace, "lena", Role::Tester).await;
    let participant = session(&pool, &workspace, "ines", Role::Participant).await;
    let foreign = session(&pool, &other, "sam", Role::Operator).await;
    let settings = settings_for(&workspace);
    let with = || Some(Extension(settings.clone()));

    for refused in [&reviewer, &tester, &participant] {
        assert_eq!(
            status(read_as(&state, with(), refused.clone()).await),
            Some(crate::route_guard::WRONG_ROLE)
        );
        assert_eq!(
            status(run_as(&state, with(), refused.clone()).await),
            Some(crate::route_guard::WRONG_ROLE)
        );
        assert_eq!(
            status(schedule_as(&state, with(), refused.clone(), every(24, true)).await),
            Some(crate::route_guard::WRONG_ROLE)
        );
    }
    // Another workspace's operator sees no connection and cannot act on it.
    let seen = json(read_as(&state, with(), foreign.clone()).await);
    assert_eq!(seen["configured"], false);
    assert!(seen["tenantId"].is_null());
    assert_eq!(
        status(run_as(&state, with(), foreign.clone()).await),
        Some(StatusCode::NOT_FOUND)
    );
    assert_eq!(
        status(schedule_as(&state, with(), foreign.clone(), every(24, true)).await),
        Some(StatusCode::NOT_FOUND)
    );
    // Writes need the application origin.
    assert_eq!(
        status(run_as(&state, with(), without_origin(&operator)).await),
        Some(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        status(schedule_as(&state, with(), operator.clone(), every(0, true)).await),
        Some(StatusCode::BAD_REQUEST)
    );
    let saved = json(schedule_as(&state, with(), operator.clone(), every(24, true)).await);
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert!(!saved["nextRunAt"].is_null());

    // A run records one check for the tenant and the outcome per account.
    let claim = schedule::claim_due(&pool, &settings)
        .await
        .unwrap()
        .unwrap();
    let result = run::result_of(&compliant(), &settings);
    let summary = run::record_run(&pool, &settings, &claim, &result, None)
        .await
        .unwrap();
    assert!(summary.complete());
    let view = json(read_as(&state, with(), operator.clone()).await);
    assert_eq!(view["result"]["result"], "passed");
    let accounts = view["result"]["evidence"]["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["displayName"], "Priya Shah");
    assert_eq!(accounts[0]["capability"], "capable");
    assert_eq!(accounts[0]["enforcement"], "enforced");
    assert_eq!(accounts[0]["enforcedBy"], "security_defaults");
    assert_eq!(view["health"], "verified");
    // A second run while one is in progress is refused; the finished run admits a new one.
    let (code, _) = run_as(&state, with(), operator.clone())
        .await
        .map_err(|error| error.status())
        .unwrap();
    assert_eq!(code, StatusCode::ACCEPTED);
    assert_eq!(
        status(run_as(&state, with(), operator.clone()).await),
        Some(StatusCode::CONFLICT)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_entra_receipt_is_exported_and_replays_offline() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let settings = settings_for(&workspace);
    let claim = requested(&pool, &settings).await;
    let result = run::result_of(&compliant(), &settings);
    run::record_run(&pool, &settings, &claim, &result, None)
        .await
        .unwrap();
    let check_id: String = sqlx::query_scalar(
        "SELECT check_id FROM connector_check_records
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(&workspace)
    .bind(Provider::Entra.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    let payload: crate::checks::export::ExportRequest =
        serde_json::from_value(serde_json::json!({ "workspaceId": workspace })).unwrap();
    let exported = serving(
        &state.access,
        Method::POST,
        "/checks/{id}/connector-record",
        crate::connector_record::export(
            State(state.clone()),
            axum::extract::Path(check_id.clone()),
            operator.clone(),
            Ok(Json(payload)),
        ),
    )
    .await
    .map_err(|err| err.status())
    .unwrap();
    assert_eq!(exported.status(), StatusCode::OK);
    let digest = exported.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
        .await
        .unwrap();
    let receipt = String::from_utf8(bytes.to_vec()).unwrap();
    // Every fact carries the time it was read.
    assert!(receipt.contains(&format!("account:{PRIYA}:registration")));
    assert!(receipt.contains("observedAt"));
    assert!(!receipt.contains(SECRET_FILE));
    let replayed = crate::connector_contract::portable::verify(
        &bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
    )
    .unwrap();
    assert_eq!(replayed.check_id, check_id);
    assert_eq!(replayed.outcome, crate::connector_contract::Outcome::Passed);
}

/// A local stand-in for Microsoft Entra ID's token endpoint and Microsoft Graph, served over TLS
/// under their own host names to a client that trusts its test authority. Graph answers the
/// security defaults read with 429.
mod microsoft {
    use std::{
        io,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use rustls::{
        ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };
    use tokio_rustls::TlsAcceptor;
    use tracing_subscriber::fmt::MakeWriter;

    use super::{GLOBAL_ADMIN, PRIYA, TENANT};

    pub(super) const BEARER: &str = "synthetic-graph-bearer-token-for-test-only";
    const AUDIT_QUERY_ID: &str = "11111111-2222-4333-8444-555555555555";
    const HOSTS: [&str; 2] = ["login.microsoftonline.com", "graph.microsoft.com"];

    pub(super) struct Microsoft {
        address: SocketAddr,
        authority: Vec<u8>,
        /// Every request as it arrived: request line, headers and body.
        pub(super) requests: Arc<Mutex<Vec<String>>>,
        task: JoinHandle<()>,
    }

    impl Drop for Microsoft {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Microsoft {
        /// The connector's HTTP client, as `schedule::client` builds it, sent to this server.
        pub(super) fn client(&self) -> reqwest::Client {
            let mut builder = reqwest::Client::builder()
                .timeout(open_compliance_google_workspace::REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(reqwest::Certificate::from_der(&self.authority).unwrap());
            for host in HOSTS {
                builder = builder.resolve(host, self.address);
            }
            builder.build().unwrap()
        }
    }

    fn answer(method: &str, path: &str) -> (u16, String) {
        let path = path.split('?').next().unwrap_or_default();
        let graph = |rest: &str| format!("/v1.0/{rest}");
        let body = if method == "POST" && path == format!("/{TENANT}/oauth2/v2.0/token") {
            json!({ "token_type": "Bearer", "expires_in": 3599, "access_token": BEARER })
        } else if path == graph("roleManagement/directory/roleDefinitions") {
            json!({ "value": [{ "id": GLOBAL_ADMIN, "displayName": "Global Administrator",
                                "templateId": GLOBAL_ADMIN }] })
        } else if path == graph("roleManagement/directory/roleAssignments") {
            json!({ "value": [{ "principalId": PRIYA, "roleDefinitionId": GLOBAL_ADMIN,
                "directoryScopeId": "/",
                "principal": { "@odata.type": "#microsoft.graph.user", "id": PRIYA,
                               "displayName": "Priya Shah" } }] })
        } else if path == graph("roleManagement/directory/roleEligibilityScheduleInstances")
            || path == graph("identity/conditionalAccess/policies")
        {
            json!({ "value": [] })
        } else if path == graph(&format!("users/{PRIYA}")) {
            json!({ "id": PRIYA, "displayName": "Priya Shah",
                    "userPrincipalName": "priya.shah@northwind.example",
                    "accountEnabled": true, "userType": "Member" })
        } else if path
            == graph(&format!(
                "reports/authenticationMethods/userRegistrationDetails/{PRIYA}"
            ))
        {
            json!({ "isMfaCapable": true, "isMfaRegistered": true, "methodsRegistered": ["fido2"] })
        } else if path == graph("policies/identitySecurityDefaultsEnforcementPolicy") {
            return (
                429,
                json!({ "error": { "code": "TooManyRequests" } }).to_string(),
            );
        } else if method == "GET" && path == graph("admin/sharepoint/settings") {
            json!({
                "sharingCapability": "existingExternalUserSharingOnly",
                "sharingDomainRestrictionMode": "allowList",
                "sharingAllowedDomainList": ["partner.example"],
                "sharingBlockedDomainList": [],
                "isLegacyAuthProtocolsEnabled": false,
                "isResharingByExternalUsersEnabled": false,
                "isRequireAcceptingUserToMatchInvitedUserEnabled": true,
                "isUnmanagedSyncAppForTenantRestricted": true,
                "idleSessionSignOut": { "isEnabled": true }
            })
        } else if method == "GET" && path == graph("security/alerts_v2") {
            json!({
                "value": [{
                    "id": "alert-mock-1",
                    "title": "Suspicious sign-in",
                    "severity": "high",
                    "status": "inProgress",
                    "serviceSource": "microsoftDefenderForIdentity",
                    "createdDateTime": "2026-12-08T10:00:00Z",
                    "lastUpdateDateTime": "2026-12-08T11:00:00Z",
                    "assignedTo": "secops@northwind.example"
                }]
            })
        } else if method == "GET" && path == graph("security/secureScores") {
            json!({
                "value": [{
                    "createdDateTime": "2026-12-08T00:00:00Z",
                    "enabledServices": ["HasExchange", "HasSharePoint"],
                    "controlScores": [{
                        "controlName": "mfa_admin",
                        "score": 10.0,
                        "controlCategory": "Identity"
                    }]
                }]
            })
        } else if method == "GET" && path == graph("security/secureScoreControlProfiles") {
            json!({
                "value": [{
                    "id": "mfa_admin",
                    "title": "Require MFA for administrative roles",
                    "service": "AzureAD",
                    "maxScore": 10.0,
                    "deprecated": false
                }]
            })
        } else if method == "GET" && path == graph("security/auditLog/queries") {
            json!({
                "value": [{
                    "id": AUDIT_QUERY_ID,
                    "displayName": "Weekly M365 activity",
                    "status": "succeeded",
                    "filterStartDateTime": "2026-12-01T00:00:00Z",
                    "filterEndDateTime": "2026-12-08T00:00:00Z",
                    "isRecordCountLimitExceeded": false
                }]
            })
        } else if method == "GET"
            && path
                == graph(&format!(
                    "security/auditLog/queries/{AUDIT_QUERY_ID}/records"
                ))
        {
            json!({
                "value": [{
                    "id": "rec-mock-1",
                    "service": "Exchange",
                    "createdDateTime": "2026-12-07T12:00:00Z"
                }]
            })
        } else if method == "GET" && path == graph("identityProtection/riskDetections") {
            json!({
                "value": [{
                    "id": "rd-mock-1",
                    "riskEventType": "unfamiliarFeatures",
                    "riskLevel": "high",
                    "riskState": "remediated",
                    "userId": PRIYA,
                    "userPrincipalName": "priya.shah@northwind.example",
                    "detectedDateTime": "2026-12-07T10:00:00Z",
                    "lastUpdatedDateTime": "2026-12-07T11:00:00Z",
                    "source": "IdentityProtection"
                }]
            })
        } else {
            return (
                404,
                json!({ "error": { "code": "Request_ResourceNotFound" } }).to_string(),
            );
        };
        (200, body.to_string())
    }

    async fn serve(
        stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        requests: &Mutex<Vec<String>>,
    ) -> io::Result<()> {
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        let head_end = loop {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                return Ok(());
            }
            received.extend_from_slice(&buffer[..read]);
            if let Some(end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let head = String::from_utf8_lossy(&received[..head_end]).into_owned();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        while received.len() < head_end + length {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        requests
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(&received).into_owned());
        let mut line = head.lines().next().unwrap_or_default().split(' ');
        let (method, path) = (
            line.next().unwrap_or_default(),
            line.next().unwrap_or_default(),
        );
        let (status, body) = answer(method, path);
        let extra_headers = if status == 429 {
            "Retry-After: 3600\r\n"
        } else {
            ""
        };
        let response = format!(
            "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    }

    pub(super) async fn start() -> Microsoft {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Test authority");
        let authority_key = KeyPair::generate().unwrap();
        let authority = params.self_signed(&authority_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(HOSTS.map(str::to_owned).to_vec())
            .unwrap()
            .signed_by(&key, &authority, &authority_key)
            .unwrap();
        let config = ServerConfig::builder_with_provider(open_compliance_core::tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    if let Ok(mut stream) = acceptor.accept(tcp).await {
                        let _ = serve(&mut stream, &seen).await;
                    }
                });
            }
        });
        Microsoft {
            address,
            authority: authority.der().to_vec(),
            requests,
            task,
        }
    }

    /// Log lines written while a future runs.
    #[derive(Clone, Default)]
    pub(super) struct Sink(pub(super) Arc<Mutex<Vec<u8>>>);

    pub(super) struct SinkWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SinkWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Sink {
        type Writer = SinkWriter;

        fn make_writer(&'a self) -> Self::Writer {
            SinkWriter(self.0.clone())
        }
    }
}

/// A fresh RSA certificate and its key, as one multi-line PEM file holds them.
fn certificate_pem() -> String {
    crate::test_support::rsa_certificate_pem().to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn no_client_secret_certificate_key_assertion_or_token_reaches_a_log_response_or_record() {
    use tracing::instrument::WithSubscriber;

    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let microsoft = microsoft::start().await;
    let client = microsoft.client();
    let directory = tempfile::tempdir().unwrap();
    let secret = "northwind-entra-client-secret-value";
    let pem = certificate_pem();
    let secret_file = directory.path().join("entra-secret");
    let pem_file = directory.path().join("entra.pem");
    std::fs::write(&secret_file, secret).unwrap();
    std::fs::write(&pem_file, &pem).unwrap();
    let mut tx = pool.begin().await.unwrap();
    crate::entra::roster::decide(
        &mut tx,
        &workspace,
        "priya",
        PRIYA,
        crate::entra::roster::Decision::Expected,
        None,
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let sink = microsoft::Sink::default();
    for credentials in [
        Credentials::ClientSecret {
            client_id: CLIENT.into(),
            file: secret_file.clone(),
        },
        Credentials::ClientCertificate {
            client_id: CLIENT.into(),
            file: pem_file.clone(),
        },
    ] {
        let settings = Arc::new(Config::fixture(
            workspace.clone(),
            TENANT.into(),
            vec![PRIYA.into()],
            credentials,
        ));
        let claim = requested(&pool, &settings).await;
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();
        schedule::execute_logged(&pool, &settings, &client, &claim)
            .with_subscriber(subscriber)
            .await;
        // The run signed in, read Microsoft Graph with its token and recorded the rate-limited
        // security defaults read as a gap.
        let view = json(read_as(&state, Some(Extension(settings.clone())), operator.clone()).await);
        assert_eq!(view["result"]["result"], "insufficient_evidence", "{view}");
        assert_eq!(
            view["result"]["coverageReasons"],
            serde_json::json!(["rate_limit"])
        );
        assert_eq!(
            view["result"]["evidence"]["accounts"][0]["capability"],
            "capable"
        );
        assert_eq!(view["health"], "degraded");
    }
    let requests = microsoft.requests.lock().unwrap().clone();
    let token_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.starts_with("POST "))
        .collect();
    assert_eq!(token_requests.len(), 2);
    assert!(token_requests[0].contains(secret));
    // The certificate signs a PS256 client assertion that names its SHA-256 thumbprint and the
    // token endpoint.
    let assertion = token_requests[1]
        .split(['&', '\n'])
        .find_map(|pair| pair.trim().strip_prefix("client_assertion="))
        .unwrap()
        .to_owned();
    let header = jsonwebtoken::decode_header(&assertion).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
    assert_eq!(header.x5t_s256, crate::entra::auth::thumbprint(&pem));
    assert_eq!(header.x5t_s256.as_deref().map(str::len), Some(43));
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            assertion.split('.').nth(1).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        claims["aud"],
        crate::entra::auth::token_endpoint(TENANT).as_str()
    );
    assert_eq!(
        (&claims["iss"], &claims["sub"]),
        (&serde_json::json!(CLIENT), &serde_json::json!(CLIENT))
    );
    assert!(
        requests
            .iter()
            .filter(|request| request.starts_with("GET /v1.0/"))
            .all(|request| request
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {}", microsoft::BEARER)))
    );
    let backup_restore_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.starts_with("GET /v1.0/solutions/backupRestore"))
        .collect();
    assert!(!backup_restore_requests.is_empty());
    assert!(backup_restore_requests.iter().all(|request| {
        request
            .to_ascii_lowercase()
            .contains("prefer: include-unknown-enum-members")
    }));
    let sharepoint_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.starts_with("GET /v1.0/admin/sharepoint/settings"))
        .collect();
    assert_eq!(sharepoint_requests.len(), 2);
    assert!(sharepoint_requests.iter().all(|request| {
        !request
            .to_ascii_lowercase()
            .contains("prefer: include-unknown-enum-members")
    }));
    let alerts_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.starts_with("GET /v1.0/security/alerts_v2"))
        .collect();
    assert_eq!(alerts_requests.len(), 2);
    assert!(alerts_requests.iter().all(|request| {
        request.starts_with("GET /v1.0/security/alerts_v2?$filter=status%20ne%20%27resolved%27 ")
            && !request.contains("$select=")
            && request
                .to_ascii_lowercase()
                .contains("prefer: include-unknown-enum-members")
    }));
    let secure_score_requests: Vec<&String> = requests
        .iter()
        .filter(|request| {
            request.starts_with("GET /v1.0/security/secureScores")
                || request.starts_with("GET /v1.0/security/secureScoreControlProfiles")
        })
        .collect();
    assert_eq!(secure_score_requests.len(), 4);
    assert!(secure_score_requests.iter().all(|request| {
        !request
            .to_ascii_lowercase()
            .contains("prefer: include-unknown-enum-members")
    }));
    let audit_log_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.starts_with("GET /v1.0/security/auditLog/queries"))
        .collect();
    assert_eq!(audit_log_requests.len(), 4);
    assert!(audit_log_requests.iter().all(|request| {
        let first_line = request.lines().next().unwrap_or_default();
        !first_line.contains("$filter=")
            && !first_line.contains("$select=")
            && request
                .to_ascii_lowercase()
                .contains("prefer: include-unknown-enum-members")
    }));
    let risk_detections_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.starts_with("GET /v1.0/identityProtection/riskDetections"))
        .collect();
    assert_eq!(risk_detections_requests.len(), 2);
    assert!(risk_detections_requests.iter().all(|request| {
        request.starts_with("GET /v1.0/identityProtection/riskDetections?$top=500 ")
            && request
                .to_ascii_lowercase()
                .contains("prefer: include-unknown-enum-members")
    }));
    assert!(
        requests
            .iter()
            .all(|request| !request.starts_with("POST /v1.0/"))
    );

    // Nothing secret is in a log line, a response or a stored record.
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(!logs.is_empty());
    let view = serde_json::to_string(&json(
        read_as(
            &state,
            Some(Extension(settings_for(&workspace))),
            operator.clone(),
        )
        .await,
    ))
    .unwrap();
    let stored: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT to_jsonb(record) FROM connector_check_records record WHERE workspace_id = $1
         UNION ALL SELECT to_jsonb(item) FROM checks item WHERE workspace_id = $1
         UNION ALL SELECT to_jsonb(run) FROM entra_runs run WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(stored.len() >= 4);
    let stored = serde_json::to_string(&stored).unwrap();
    let pem_lines: Vec<&str> = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    assert!(pem_lines.len() > 10);
    let leaks = [secret, "PRIVATE KEY", assertion.as_str(), microsoft::BEARER]
        .into_iter()
        .chain(pem_lines);
    for leaked in leaks {
        assert!(!logs.contains(leaked), "a log line leaked {leaked}");
        assert!(!view.contains(leaked), "the connection leaked {leaked}");
        assert!(!stored.contains(leaked), "a stored record leaked {leaked}");
    }
}

const OTHER_TENANT: &str = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";

fn tenant_settings(workspace: &str, tenant: &str) -> Arc<Config> {
    Arc::new(Config::fixture(
        workspace.to_owned(),
        tenant.to_owned(),
        vec![PRIYA.into()],
        Credentials::ClientSecret {
            client_id: CLIENT.into(),
            file: SECRET_FILE.into(),
        },
    ))
}

/// A run of `snapshot`'s tenant whose one selected administrator cannot do MFA.
fn incapable(mut snapshot: Snapshot) -> Snapshot {
    snapshot.registration.insert(
        PRIYA.to_owned(),
        observed(Some(Registration {
            registered: true,
            capable: false,
            methods: Vec::new(),
        })),
    );
    snapshot
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_result_evidence_and_schedule_belong_to_the_tenant_the_deployment_reads_now() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let first = settings_for(&workspace);
    let other = tenant_settings(&workspace, OTHER_TENANT);
    let view_of = |settings: &Arc<Config>| {
        read_as(&state, Some(Extension(settings.clone())), operator.clone())
    };
    json(
        schedule_as(
            &state,
            Some(Extension(first.clone())),
            operator.clone(),
            every(24, true),
        )
        .await,
    );
    let claim = schedule::claim_due(&pool, &first).await.unwrap().unwrap();
    run::record_run(
        &pool,
        &first,
        &claim,
        &run::result_of(&compliant(), &first),
        None,
    )
    .await
    .unwrap();
    let first_view = json(view_of(&first).await);
    assert_eq!(first_view["result"]["result"], "passed");

    // A tenant that never ran shows no run and no result, and its schedule is due at once.
    let never = json(view_of(&other).await);
    assert!(never["lastRun"].is_null(), "{never}");
    assert!(never["result"].is_null(), "{never}");
    let claim = schedule::claim_due(&pool, &other)
        .await
        .unwrap()
        .expect("a tenant that never ran is due");
    let mut snapshot = incapable(compliant());
    snapshot.tenant_id = OTHER_TENANT.into();
    run::record_run(
        &pool,
        &other,
        &claim,
        &run::result_of(&snapshot, &other),
        None,
    )
    .await
    .unwrap();
    assert_eq!(json(view_of(&other).await)["result"]["result"], "failed");

    // Back on the first tenant: its own check, the evidence that check was decided on, and its
    // own last run.
    let back = json(view_of(&first).await);
    assert_eq!(back["result"]["checkId"], first_view["result"]["checkId"]);
    assert_eq!(back["result"]["evidence"], first_view["result"]["evidence"]);
    assert_eq!(back["lastRun"], first_view["lastRun"]);
    let runs: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT tenant_id, check_id FROM entra_runs WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].0, TENANT);
    assert_eq!(runs[1].0, OTHER_TENANT);
    assert_eq!(
        runs[0].1.as_deref(),
        first_view["result"]["checkId"].as_str()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_credential_file_the_server_cannot_read_degrades_the_connection_and_is_no_revocation() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    // The secret file does not exist, so the run reads nothing and asks Microsoft nothing.
    let settings = settings_for(&workspace);
    let claim = requested(&pool, &settings).await;
    let summary = run::execute(&pool, &settings, &schedule::client().unwrap(), &claim)
        .await
        .unwrap();
    assert!(!summary.refused);
    let view = json(read_as(&state, Some(Extension(settings.clone())), operator.clone()).await);
    assert_eq!(view["health"], "degraded");
    assert_eq!(view["result"]["result"], "insufficient_evidence");
    assert_eq!(view["result"]["coverage"], "unknown");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_certificate_whose_key_is_not_rsa_is_its_own_reason_on_the_latest_run() {
    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let latest_run = |settings: Arc<Config>| {
        let (state, operator) = (state.clone(), operator.clone());
        async move {
            json(read_as(&state, Some(Extension(settings)), operator).await)["lastRun"].clone()
        }
    };
    // A secret file the server cannot read stays an unreadable credential.
    let unreadable = settings_for(&workspace);
    let claim = requested(&pool, &unreadable).await;
    run::execute(&pool, &unreadable, &schedule::client().unwrap(), &claim)
        .await
        .unwrap();
    let run = latest_run(unreadable).await;
    assert_eq!(run["signInFailure"], "unreadable", "{run}");
    // Nothing was read, so the run's coverage is unknown, never partial.
    assert_eq!(run["coverage"], "unknown", "{run}");

    // An elliptic curve key, in a SEC1 or a PKCS #8 block, is no RSA key. The run asks Microsoft
    // nothing either way.
    let directory = tempfile::tempdir().unwrap();
    for (name, generate) in [
        (
            "sec1",
            &[
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
            ][..],
        ),
        (
            "pkcs8",
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
            ][..],
        ),
    ] {
        let key = directory.path().join(format!("{name}-key.pem"));
        let generated = std::process::Command::new("openssl")
            .args(generate)
            .arg(&key)
            .output()
            .unwrap();
        assert!(generated.status.success(), "{name}");
        let pem = directory.path().join(format!("{name}.pem"));
        std::fs::write(&pem, std::fs::read_to_string(&key).unwrap()).unwrap();
        let settings = Arc::new(Config::fixture(
            workspace.clone(),
            TENANT.into(),
            vec![PRIYA.into()],
            Credentials::ClientCertificate {
                client_id: CLIENT.into(),
                file: pem,
            },
        ));
        let claim = requested(&pool, &settings).await;
        let summary = run::execute(&pool, &settings, &schedule::client().unwrap(), &claim)
            .await
            .unwrap();
        assert!(!summary.refused, "{name}");
        let run = latest_run(settings).await;
        assert_eq!(run["signInFailure"], "not_rsa_key", "{name}: {run}");
        assert_eq!(run["coverage"], "unknown", "{name}: {run}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connectors_shows_the_configured_tenants_runs_and_its_next_run_after_a_reconnect() {
    use crate::test_catalog::tests::{app, database, get, post, sign_in};
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let first = settings_for(&workspace);
    let other = tenant_settings(&workspace, OTHER_TENANT);
    let with = |settings: &Arc<Config>| app(&pool, None).layer(Extension(settings.clone()));
    let operator = sign_in(&pool, &with(&first), &workspace, "priya", Role::Operator).await;
    let mut tx = pool.begin().await.unwrap();
    schedule::save(&mut tx, &workspace, 24, true, "priya")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let claim = schedule::claim_due(&pool, &first).await.unwrap().unwrap();
    run::record_run(
        &pool,
        &first,
        &claim,
        &run::result_of(&compliant(), &first),
        None,
    )
    .await
    .unwrap();
    let entra = |inventory: &serde_json::Value| {
        inventory["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connector| connector["provider"] == "entra")
            .cloned()
            .unwrap()
    };
    let (status, inventory) = get(&with(&first), "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = entra(&inventory);
    assert!(!listed["lastAttemptAt"].is_null());
    assert!(!listed["nextRunAt"].is_null());
    // Another tenant has no run of its own.
    let (_, inventory) = get(&with(&other), "/api/connectors/inventory", &operator).await;
    assert!(entra(&inventory)["lastAttemptAt"].is_null(), "{inventory}");
    assert!(
        entra(&inventory)["lastCompleteRunAt"].is_null(),
        "{inventory}"
    );

    // Reconnecting answers with the next run, as the list does.
    let (status, change) = post(
        &with(&first),
        "/api/connectors/inventory/entra/disconnect",
        &operator,
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{change}");
    assert!(change["connector"]["nextRunAt"].is_null());
    let (status, change) = post(
        &with(&first),
        "/api/connectors/inventory/entra/reconnect",
        &operator,
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{change}");
    assert_eq!(change["connector"]["nextRunAt"], listed["nextRunAt"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn essential_eight_entra_checks_record_with_workspace_settings_and_replay_offline() {
    use open_compliance_connectors::test_settings::{self, Change, Value as SettingValue};

    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let settings = settings_for(&workspace);

    // Store operator settings for all four Entra Essential Eight rules in the workspace.
    async fn apply(
        tx: &mut sqlx::PgConnection,
        workspace: &str,
        rule_idx: usize,
        param_idx: usize,
        value: SettingValue,
    ) {
        let rule = entra_rules::PARAMETERS[rule_idx];
        let param = &rule.parameters[param_idx];
        test_settings::change(
            tx,
            workspace,
            rule.rule_id,
            param,
            Change::Operator { value },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
    }

    let mut tx = pool.begin().await.unwrap();
    apply(
        &mut tx,
        &workspace,
        0,
        0,
        SettingValue::Names {
            names: vec![PRIYA.to_ascii_uppercase()],
        },
    )
    .await;
    apply(&mut tx, &workspace, 1, 0, SettingValue::Days { days: 30 }).await;
    apply(&mut tx, &workspace, 4, 0, SettingValue::Days { days: 30 }).await;
    apply(
        &mut tx,
        &workspace,
        2,
        0,
        SettingValue::Names {
            names: vec!["Exchange".into()],
        },
    )
    .await;
    apply(&mut tx, &workspace, 2, 1, SettingValue::Days { days: 180 }).await;
    apply(
        &mut tx,
        &workspace,
        3,
        0,
        SettingValue::Names {
            names: vec!["exchange".into()],
        },
    )
    .await;
    apply(&mut tx, &workspace, 3, 1, SettingValue::Days { days: 90 }).await;
    let resolved = entra_rules::EssentialEightSettings::resolve(&mut tx, &workspace)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let claim = requested(&pool, &settings).await;
    let run_results = run::results_of(&compliant(), &settings, &resolved);
    let summary = run::record_run_all(&pool, &settings, &claim, &run_results, None)
        .await
        .unwrap();
    assert!(summary.complete());

    let records: Vec<(String, String)> = sqlx::query_as(
        "SELECT rule_id, check_id FROM connector_check_records
         WHERE workspace_id = $1 AND provider = $2 ORDER BY rule_id",
    )
    .bind(&workspace)
    .bind(Provider::Entra.as_str())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(records.len(), 6, "{records:?}");

    for rule in entra_rules::ESSENTIAL_EIGHT_RULES {
        let (_, check_id) = records
            .iter()
            .find(|(rule_id, _)| rule_id == rule.id)
            .unwrap_or_else(|| panic!("missing recorded check for {}", rule.id));
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(serde_json::json!({ "workspaceId": workspace })).unwrap();
        let exported = serving(
            &state.access,
            Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_id.clone()),
                operator.clone(),
                Ok(Json(payload)),
            ),
        )
        .await
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK, "{}", rule.id);
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.check_id, *check_id);
        assert_eq!(
            verified.outcome,
            crate::connector_contract::Outcome::Passed,
            "{}",
            rule.id
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn m365_checks_record_with_workspace_settings_and_replay_offline() {
    use open_compliance_connectors::test_settings::{self, Change, Value as SettingValue};

    let (pool, state) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let settings = settings_for(&workspace);

    async fn apply_m365(
        tx: &mut sqlx::PgConnection,
        workspace: &str,
        rule_idx: usize,
        param_idx: usize,
        value: SettingValue,
    ) {
        let rule = entra_rules::M365_PARAMETERS[rule_idx];
        let param = &rule.parameters[param_idx];
        test_settings::change(
            tx,
            workspace,
            rule.rule_id,
            param,
            Change::Operator { value },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
    }

    let mut tx = pool.begin().await.unwrap();
    // Rule 1: SharePoint external sharing
    for (param_idx, label) in [
        (0, "Authenticated-Guests-Only"),
        (1, "Allow-List"),
        (2, "TRUE"),
    ] {
        apply_m365(
            &mut tx,
            &workspace,
            0,
            param_idx,
            SettingValue::Label {
                label: label.into(),
            },
        )
        .await;
    }
    // Rule 2: Security alerts triage
    apply_m365(
        &mut tx,
        &workspace,
        1,
        0,
        SettingValue::Names {
            names: vec!["High".into(), "Medium".into()],
        },
    )
    .await;
    apply_m365(
        &mut tx,
        &workspace,
        1,
        1,
        SettingValue::Label { label: "24".into() },
    )
    .await;
    // Rule 3: Secure Score controls
    apply_m365(
        &mut tx,
        &workspace,
        2,
        0,
        SettingValue::Names {
            names: vec!["MFA_Admin".into()],
        },
    )
    .await;
    apply_m365(&mut tx, &workspace, 2, 1, SettingValue::Days { days: 7 }).await;
    // Rule 4: Purview Unified Audit Log activity
    apply_m365(
        &mut tx,
        &workspace,
        3,
        0,
        SettingValue::Names {
            names: vec!["Exchange".into(), "SharePoint".into()],
        },
    )
    .await;
    apply_m365(&mut tx, &workspace, 3, 1, SettingValue::Days { days: 7 }).await;

    let resolved_e8 = entra_rules::EssentialEightSettings::resolve(&mut tx, &workspace)
        .await
        .unwrap();
    let resolved_m365 = entra_rules::M365Settings::resolve(&mut tx, &workspace)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let claim = requested(&pool, &settings).await;
    let run_results = run::results_of_all(&compliant(), &settings, &resolved_e8, &resolved_m365);
    assert_eq!(run_results.additional.len(), 9);
    let summary = run::record_run_all(&pool, &settings, &claim, &run_results, None)
        .await
        .unwrap();
    assert!(summary.complete());

    let records: Vec<(String, String)> = sqlx::query_as(
        "SELECT rule_id, check_id FROM connector_check_records
         WHERE workspace_id = $1 AND provider = $2 ORDER BY rule_id",
    )
    .bind(&workspace)
    .bind(Provider::Entra.as_str())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(records.len(), 10, "{records:?}");

    for rule in entra_rules::M365_RULES {
        let (_, check_id) = records
            .iter()
            .find(|(rule_id, _)| rule_id == rule.id)
            .unwrap_or_else(|| panic!("missing recorded M365 check for {}", rule.id));
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(serde_json::json!({ "workspaceId": workspace })).unwrap();
        let exported = serving(
            &state.access,
            Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_id.clone()),
                operator.clone(),
                Ok(Json(payload)),
            ),
        )
        .await
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK, "{}", rule.id);
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.check_id, *check_id);
        assert_eq!(
            verified.outcome,
            crate::connector_contract::Outcome::Passed,
            "{}",
            rule.id
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn collect_all_with_m365_renews_lease_and_stops_on_closed_or_disconnected_lease() {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use serde_json::{Value, json};

    use crate::entra::{
        constants::{
            AUDIT_LOG_QUERIES_BASE_URL, AUDIT_LOG_QUERIES_URL, SECURE_SCORE_CONTROL_PROFILES_URL,
            SECURE_SCORES_LATEST_URL, SECURITY_ALERTS_V2_URL, SHAREPOINT_SETTINGS_URL,
        },
        run::{Lease, RunError},
        source::{Fetch, GRAPH, SourceError},
    };

    const AUDIT_Q1: &str = "11111111-1111-4111-8111-111111111111";
    const AUDIT_Q2: &str = "22222222-2222-4222-8222-222222222222";

    enum LeaseAction {
        VerifyRenewal(Arc<Mutex<Vec<&'static str>>>),
        CloseOnSharePoint,
        DisconnectOnSharePoint,
    }

    struct LeaseMockFetch {
        pool: PgPool,
        workspace: String,
        claim_id: i64,
        action: LeaseAction,
        requested: Arc<Mutex<Vec<String>>>,
        deadline_renewals: Arc<AtomicUsize>,
    }

    impl LeaseMockFetch {
        async fn backdate_lease(&self) {
            sqlx::query(
                "UPDATE entra_runs
                 SET lease_expires_at = statement_timestamp() - interval '60 seconds'
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&self.workspace)
            .bind(self.claim_id)
            .execute(&self.pool)
            .await
            .unwrap();
        }

        async fn assert_lease_renewed(&self, label: &'static str, seen: &Mutex<Vec<&'static str>>) {
            let renewed: bool = sqlx::query_scalar(
                "SELECT lease_expires_at > statement_timestamp()
                 FROM entra_runs
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&self.workspace)
            .bind(self.claim_id)
            .fetch_one(&self.pool)
            .await
            .unwrap();
            assert!(renewed, "expected lease renewal before {label}");
            seen.lock().unwrap().push(label);
        }
    }

    impl Fetch for LeaseMockFetch {
        fn renew_deadline(&self) {
            self.deadline_renewals.fetch_add(1, Ordering::SeqCst);
        }

        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.requested.lock().unwrap().push(url.clone());

            let alerts_p2 = format!("{GRAPH}/security/alerts_v2?$skiptoken=page2");
            let q1_records = format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q1}/records");
            let q1_records_p2 =
                format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q1}/records?$skiptoken=page2");
            let q2_records = format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q2}/records");
            let fresh = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
            let q2_end = (Utc::now() - chrono::Duration::minutes(30)).to_rfc3339();

            if url == SHAREPOINT_SETTINGS_URL {
                match &self.action {
                    LeaseAction::VerifyRenewal(_) => self.backdate_lease().await,
                    LeaseAction::CloseOnSharePoint => {
                        sqlx::query(
                            "UPDATE entra_runs
                             SET finished_at = statement_timestamp(), complete = false
                             WHERE workspace_id = $1 AND id = $2",
                        )
                        .bind(&self.workspace)
                        .bind(self.claim_id)
                        .execute(&self.pool)
                        .await
                        .unwrap();
                    }
                    LeaseAction::DisconnectOnSharePoint => {
                        let mut tx = self.pool.begin().await.unwrap();
                        crate::connector_inventory::store::lock(
                            &mut tx,
                            &self.workspace,
                            Provider::Entra,
                            &[TENANT.to_owned()],
                            "priya",
                        )
                        .await
                        .unwrap();
                        crate::connector_inventory::store::set_connected(
                            &mut tx,
                            &self.workspace,
                            Provider::Entra,
                            false,
                            "priya",
                        )
                        .await
                        .unwrap();
                        tx.commit().await.unwrap();
                    }
                }
                return Ok(json!({
                    "sharingCapability": "disabled",
                    "sharingDomainRestrictionMode": "none",
                    "isLegacyAuthProtocolsEnabled": false
                }));
            }

            if url == SECURITY_ALERTS_V2_URL {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("after-sharepoint", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "alert-p1",
                        "severity": "high",
                        "status": "inProgress",
                        "createdDateTime": fresh
                    }],
                    "@odata.nextLink": alerts_p2
                }));
            }

            if url == alerts_p2 {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("alerts-page2", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({ "value": [] }));
            }

            if url == SECURE_SCORES_LATEST_URL {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("after-alerts", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "createdDateTime": fresh,
                        "enabledServices": ["HasExchange"],
                        "controlScores": [{ "controlName": "mfa_admin", "score": 10.0 }]
                    }]
                }));
            }

            if url == SECURE_SCORE_CONTROL_PROFILES_URL {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("after-secure-score", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "mfa_admin",
                        "maxScore": 10.0,
                        "deprecated": false
                    }]
                }));
            }

            if url == AUDIT_LOG_QUERIES_URL {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("after-profiles", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [
                        {
                            "id": AUDIT_Q1,
                            "status": "succeeded",
                            "filterStartDateTime": null,
                            "filterEndDateTime": null,
                            "isRecordCountLimitExceeded": false
                        },
                        {
                            "id": AUDIT_Q2,
                            "status": "succeeded",
                            "filterStartDateTime": null,
                            "filterEndDateTime": q2_end,
                            "isRecordCountLimitExceeded": false
                        }
                    ]
                }));
            }

            if url == q1_records {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("before-q1", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "rec-q1-exch",
                        "service": "Exchange",
                        "createdDateTime": fresh
                    }],
                    "@odata.nextLink": q1_records_p2
                }));
            }

            if url == q1_records_p2 {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("q1-records-page2", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({ "value": [] }));
            }

            if url == q2_records {
                if let LeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_lease_renewed("before-q2", seen).await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "rec-q2-sp",
                        "service": "SharePoint",
                        "createdDateTime": fresh
                    }]
                }));
            }

            // Core Entra ID endpoints.
            if url.contains("/roleManagement/directory/roleDefinitions") {
                Ok(json!({
                    "value": [{
                        "id": GLOBAL_ADMIN,
                        "displayName": "Global Administrator",
                        "templateId": GLOBAL_ADMIN
                    }]
                }))
            } else if url.contains("/roleManagement/directory/roleAssignments") {
                Ok(json!({
                    "value": [{
                        "principalId": PRIYA,
                        "roleDefinitionId": GLOBAL_ADMIN,
                        "directoryScopeId": "/",
                        "principal": {
                            "@odata.type": "#microsoft.graph.user",
                            "id": PRIYA,
                            "displayName": "Priya Shah"
                        }
                    }]
                }))
            } else if url.contains("/roleManagement/directory/roleEligibilityScheduleInstances")
                || url.contains("/identity/conditionalAccess/policies")
                || url.contains("/devices")
            {
                Ok(json!({ "value": [] }))
            } else if url.contains(&format!("/users/{PRIYA}")) {
                Ok(json!({
                    "id": PRIYA,
                    "displayName": "Priya Shah",
                    "userPrincipalName": "priya.shah@northwind.example",
                    "accountEnabled": true,
                    "userType": "Member"
                }))
            } else if url.contains(&format!(
                "/reports/authenticationMethods/userRegistrationDetails/{PRIYA}"
            )) {
                Ok(json!({
                    "isMfaCapable": true,
                    "isMfaRegistered": true,
                    "methodsRegistered": ["fido2"]
                }))
            } else if url.contains("/policies/identitySecurityDefaultsEnforcementPolicy") {
                Ok(json!({ "isEnabled": true }))
            } else {
                Err(SourceError::Refused)
            }
        }
    }

    let (pool, _) = setup().await;
    let m365_settings = entra_rules::M365Settings::defaults()
        .with_sharepoint_sharing("disabled", "none", true)
        .with_security_alerts_triage(&["high"], 24)
        .with_secure_score_controls(&["mfa_admin"], 7)
        .with_audit_log_activity(&["exchange", "sharepoint"], 7);

    // (a) Mid-run lease renewal across endpoints, multi-page listings, and Purview queries.
    let ws_renew = access::random_token().unwrap();
    let _ = session(&pool, &ws_renew, "priya", Role::Operator).await;
    let cfg_renew = settings_for(&ws_renew);
    let claim_renew = requested(&pool, &cfg_renew).await;
    let checkpoints = Arc::new(Mutex::new(Vec::new()));
    let renew_deadlines = Arc::new(AtomicUsize::new(0));
    let fetch_renew = LeaseMockFetch {
        pool: pool.clone(),
        workspace: ws_renew.clone(),
        claim_id: claim_renew.id,
        action: LeaseAction::VerifyRenewal(checkpoints.clone()),
        requested: Arc::new(Mutex::new(Vec::new())),
        deadline_renewals: renew_deadlines.clone(),
    };
    let lease = Lease {
        pool: &pool,
        claim: &claim_renew,
    };
    let results = run::collect_all_with_m365(
        &fetch_renew,
        &cfg_renew,
        &entra_rules::EssentialEightSettings::defaults(),
        &m365_settings,
        Some(lease),
    )
    .await
    .unwrap();
    assert_eq!(results.additional.len(), 9);
    assert_eq!(
        *checkpoints.lock().unwrap(),
        vec![
            "after-sharepoint",
            "alerts-page2",
            "after-alerts",
            "after-secure-score",
            "after-profiles",
            "before-q1",
            "q1-records-page2",
            "before-q2",
        ]
    );
    // 1 after snapshot_core (run.rs) + 8 M365 checkpoints inside populate_m365.
    assert_eq!(renew_deadlines.load(Ordering::SeqCst), 9);

    // (b) Closed lease mid-M365 aborts immediately with RunError::Closed without remaining reads.
    let ws_closed = access::random_token().unwrap();
    let _ = session(&pool, &ws_closed, "priya", Role::Operator).await;
    let cfg_closed = settings_for(&ws_closed);
    let claim_closed = requested(&pool, &cfg_closed).await;
    let req_closed = Arc::new(Mutex::new(Vec::new()));
    let closed_deadlines = Arc::new(AtomicUsize::new(0));
    let fetch_closed = LeaseMockFetch {
        pool: pool.clone(),
        workspace: ws_closed.clone(),
        claim_id: claim_closed.id,
        action: LeaseAction::CloseOnSharePoint,
        requested: req_closed.clone(),
        deadline_renewals: closed_deadlines.clone(),
    };
    let closed_result = run::collect_all_with_m365(
        &fetch_closed,
        &cfg_closed,
        &entra_rules::EssentialEightSettings::defaults(),
        &m365_settings,
        Some(Lease {
            pool: &pool,
            claim: &claim_closed,
        }),
    )
    .await;
    assert!(matches!(closed_result, Err(RunError::Closed)));
    assert_eq!(closed_deadlines.load(Ordering::SeqCst), 1);
    let seen_closed = req_closed.lock().unwrap().clone();
    assert!(seen_closed.iter().any(|u| u == SHAREPOINT_SETTINGS_URL));
    for skipped in [
        SECURITY_ALERTS_V2_URL,
        SECURE_SCORES_LATEST_URL,
        SECURE_SCORE_CONTROL_PROFILES_URL,
        AUDIT_LOG_QUERIES_URL,
    ] {
        assert!(
            !seen_closed.iter().any(|u| u == skipped),
            "closed run must stop before {skipped}: {seen_closed:?}"
        );
    }

    // (c) Disconnecting Entra mid-M365 stops remaining M365 requests and stores zero checks.
    let ws_disc = access::random_token().unwrap();
    let _ = session(&pool, &ws_disc, "priya", Role::Operator).await;
    let cfg_disc = settings_for(&ws_disc);
    let claim_disc = requested(&pool, &cfg_disc).await;
    let req_disc = Arc::new(Mutex::new(Vec::new()));
    let disc_deadlines = Arc::new(AtomicUsize::new(0));
    let fetch_disc = LeaseMockFetch {
        pool: pool.clone(),
        workspace: ws_disc.clone(),
        claim_id: claim_disc.id,
        action: LeaseAction::DisconnectOnSharePoint,
        requested: req_disc.clone(),
        deadline_renewals: disc_deadlines.clone(),
    };
    let disc_results = run::collect_all_with_m365(
        &fetch_disc,
        &cfg_disc,
        &entra_rules::EssentialEightSettings::defaults(),
        &m365_settings,
        Some(Lease {
            pool: &pool,
            claim: &claim_disc,
        }),
    )
    .await
    .unwrap();
    assert_eq!(disc_deadlines.load(Ordering::SeqCst), 1);
    let seen_disc = req_disc.lock().unwrap().clone();
    assert!(seen_disc.iter().any(|u| u == SHAREPOINT_SETTINGS_URL));
    for skipped in [
        SECURITY_ALERTS_V2_URL,
        SECURE_SCORES_LATEST_URL,
        SECURE_SCORE_CONTROL_PROFILES_URL,
        AUDIT_LOG_QUERIES_URL,
    ] {
        assert!(
            !seen_disc.iter().any(|u| u == skipped),
            "disconnected run must stop before {skipped}: {seen_disc:?}"
        );
    }
    let summary = run::record_run_all(&pool, &cfg_disc, &claim_disc, &disc_results, None)
        .await
        .unwrap();
    assert!(summary.disconnected);
    let stored_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM connector_check_records WHERE workspace_id = $1")
            .bind(&ws_disc)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_count, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn collect_all_rules_renews_lease_and_deadline_across_m365_and_identity_protection_and_stops_early()
 {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use serde_json::{Value, json};

    use crate::entra::{
        constants::{
            AUDIT_LOG_QUERIES_BASE_URL, AUDIT_LOG_QUERIES_URL, RISK_DETECTIONS_URL,
            SECURE_SCORE_CONTROL_PROFILES_URL, SECURE_SCORES_LATEST_URL, SECURITY_ALERTS_V2_URL,
            SHAREPOINT_SETTINGS_URL,
        },
        run::{Lease, RunError},
        source::{Fetch, GRAPH, SourceError},
    };

    const AUDIT_Q1: &str = "11111111-1111-4111-8111-111111111111";
    const AUDIT_Q2: &str = "22222222-2222-4222-8222-222222222222";

    enum RuleLeaseAction {
        VerifyRenewal(Arc<Mutex<Vec<&'static str>>>),
        CloseOnRiskDetectionsPage1,
        DisconnectOnRiskDetectionsPage1,
        NoLease,
    }

    struct RuleLeaseMockFetch {
        pool: PgPool,
        workspace: String,
        claim_id: i64,
        action: RuleLeaseAction,
        requested: Arc<Mutex<Vec<String>>>,
        deadline_renewals: Arc<AtomicUsize>,
        expected_renewals: Arc<AtomicUsize>,
    }

    impl RuleLeaseMockFetch {
        async fn backdate_lease(&self) {
            sqlx::query(
                "UPDATE entra_runs
                 SET lease_expires_at = statement_timestamp() - interval '60 seconds'
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&self.workspace)
            .bind(self.claim_id)
            .execute(&self.pool)
            .await
            .unwrap();
        }

        async fn assert_renewed(&self, label: &'static str, seen: &Mutex<Vec<&'static str>>) {
            let renewed: bool = sqlx::query_scalar(
                "SELECT lease_expires_at > statement_timestamp()
                 FROM entra_runs
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&self.workspace)
            .bind(self.claim_id)
            .fetch_one(&self.pool)
            .await
            .unwrap();
            assert!(renewed, "expected DB lease renewal before {label}");
            let expected = self.expected_renewals.fetch_add(1, Ordering::SeqCst) + 1;
            let actual = self.deadline_renewals.load(Ordering::SeqCst);
            assert_eq!(
                actual, expected,
                "expected fetch.renew_deadline() to advance at checkpoint {label}"
            );
            seen.lock().unwrap().push(label);
        }
    }

    impl Fetch for RuleLeaseMockFetch {
        fn renew_deadline(&self) {
            self.deadline_renewals.fetch_add(1, Ordering::SeqCst);
        }

        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.requested.lock().unwrap().push(url.clone());

            let alerts_p2 = format!("{GRAPH}/security/alerts_v2?$skiptoken=page2");
            let profiles_p2 = format!("{GRAPH}/security/secureScoreControlProfiles?$skiptoken=p2");
            let queries_p2 = format!("{GRAPH}/security/auditLog/queries?$skiptoken=p2");
            let q1_records = format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q1}/records");
            let q1_records_p2 =
                format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q1}/records?$skiptoken=page2");
            let q2_records = format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q2}/records");
            let risk_p2 =
                format!("{GRAPH}/identityProtection/riskDetections?$top=500&$skiptoken=page2");
            let fresh = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
            let q2_end = (Utc::now() - chrono::Duration::minutes(30)).to_rfc3339();

            if url == SHAREPOINT_SETTINGS_URL {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("before-sharepoint", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "sharingCapability": "disabled",
                    "sharingDomainRestrictionMode": "none",
                    "isLegacyAuthProtocolsEnabled": false
                }));
            }

            if url == SECURITY_ALERTS_V2_URL {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("after-sharepoint", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "alert-p1",
                        "severity": "high",
                        "status": "inProgress",
                        "createdDateTime": fresh
                    }],
                    "@odata.nextLink": alerts_p2
                }));
            }

            if url == alerts_p2 {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("alerts-page2", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({ "value": [] }));
            }

            if url == SECURE_SCORES_LATEST_URL {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("after-alerts", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "createdDateTime": fresh,
                        "enabledServices": ["HasExchange"],
                        "controlScores": [{ "controlName": "mfa_admin", "score": 10.0 }]
                    }]
                }));
            }

            if url == SECURE_SCORE_CONTROL_PROFILES_URL {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("after-secure-score", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "mfa_admin",
                        "maxScore": 10.0,
                        "deprecated": false
                    }],
                    "@odata.nextLink": profiles_p2
                }));
            }

            if url == profiles_p2 {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("profiles-page2", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({ "value": [] }));
            }

            if url == AUDIT_LOG_QUERIES_URL {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("after-profiles", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [
                        {
                            "id": AUDIT_Q1,
                            "status": "succeeded",
                            "filterStartDateTime": null,
                            "filterEndDateTime": null,
                            "isRecordCountLimitExceeded": false
                        },
                        {
                            "id": AUDIT_Q2,
                            "status": "succeeded",
                            "filterStartDateTime": null,
                            "filterEndDateTime": q2_end,
                            "isRecordCountLimitExceeded": false
                        }
                    ],
                    "@odata.nextLink": queries_p2
                }));
            }

            if url == queries_p2 {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("queries-page2", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({ "value": [] }));
            }

            if url == q1_records {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("before-q1", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "rec-q1-exch",
                        "service": "Exchange",
                        "createdDateTime": fresh
                    }],
                    "@odata.nextLink": q1_records_p2
                }));
            }

            if url == q1_records_p2 {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("q1-records-page2", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({ "value": [] }));
            }

            if url == q2_records {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("before-q2", seen).await;
                    self.backdate_lease().await;
                }
                return Ok(json!({
                    "value": [{
                        "id": "rec-q2-sp",
                        "service": "SharePoint",
                        "createdDateTime": fresh
                    }]
                }));
            }

            if url == RISK_DETECTIONS_URL {
                match &self.action {
                    RuleLeaseAction::VerifyRenewal(seen) => {
                        self.assert_renewed("before-risk-detections", seen).await;
                        self.backdate_lease().await;
                    }
                    RuleLeaseAction::CloseOnRiskDetectionsPage1 => {
                        sqlx::query(
                            "UPDATE entra_runs
                             SET finished_at = statement_timestamp(), complete = false
                             WHERE workspace_id = $1 AND id = $2",
                        )
                        .bind(&self.workspace)
                        .bind(self.claim_id)
                        .execute(&self.pool)
                        .await
                        .unwrap();
                    }
                    RuleLeaseAction::DisconnectOnRiskDetectionsPage1 => {
                        let mut tx = self.pool.begin().await.unwrap();
                        crate::connector_inventory::store::lock(
                            &mut tx,
                            &self.workspace,
                            Provider::Entra,
                            &[TENANT.to_owned()],
                            "priya",
                        )
                        .await
                        .unwrap();
                        crate::connector_inventory::store::set_connected(
                            &mut tx,
                            &self.workspace,
                            Provider::Entra,
                            false,
                            "priya",
                        )
                        .await
                        .unwrap();
                        tx.commit().await.unwrap();
                    }
                    RuleLeaseAction::NoLease => {}
                }
                return Ok(json!({
                    "value": [{
                        "id": "rd-p1",
                        "riskEventType": "unfamiliarFeatures",
                        "riskLevel": "high",
                        "riskState": "remediated",
                        "userId": PRIYA,
                        "userPrincipalName": "priya.shah@northwind.example",
                        "detectedDateTime": fresh,
                        "lastUpdatedDateTime": fresh,
                        "source": "IdentityProtection"
                    }],
                    "@odata.nextLink": risk_p2
                }));
            }

            if url == risk_p2 {
                if let RuleLeaseAction::VerifyRenewal(seen) = &self.action {
                    self.assert_renewed("risk-detections-page2", seen).await;
                }
                return Ok(json!({ "value": [] }));
            }

            // Core Entra ID endpoints.
            if url.contains("/roleManagement/directory/roleDefinitions") {
                Ok(json!({
                    "value": [{
                        "id": GLOBAL_ADMIN,
                        "displayName": "Global Administrator",
                        "templateId": GLOBAL_ADMIN
                    }]
                }))
            } else if url.contains("/roleManagement/directory/roleAssignments") {
                Ok(json!({
                    "value": [{
                        "principalId": PRIYA,
                        "roleDefinitionId": GLOBAL_ADMIN,
                        "directoryScopeId": "/",
                        "principal": {
                            "@odata.type": "#microsoft.graph.user",
                            "id": PRIYA,
                            "displayName": "Priya Shah"
                        }
                    }]
                }))
            } else if url.contains("/roleManagement/directory/roleEligibilityScheduleInstances")
                || url.contains("/identity/conditionalAccess/policies")
                || url.contains("/devices")
            {
                Ok(json!({ "value": [] }))
            } else if url.contains(&format!("/users/{PRIYA}")) {
                Ok(json!({
                    "id": PRIYA,
                    "displayName": "Priya Shah",
                    "userPrincipalName": "priya.shah@northwind.example",
                    "accountEnabled": true,
                    "userType": "Member"
                }))
            } else if url.contains(&format!(
                "/reports/authenticationMethods/userRegistrationDetails/{PRIYA}"
            )) {
                Ok(json!({
                    "isMfaCapable": true,
                    "isMfaRegistered": true,
                    "methodsRegistered": ["fido2"]
                }))
            } else if url.contains("/policies/identitySecurityDefaultsEnforcementPolicy") {
                Ok(json!({ "isEnabled": true }))
            } else {
                Err(SourceError::Refused)
            }
        }
    }

    let (pool, _) = setup().await;
    let m365_settings = entra_rules::M365Settings::defaults()
        .with_sharepoint_sharing("disabled", "none", true)
        .with_security_alerts_triage(&["high"], 24)
        .with_secure_score_controls(&["mfa_admin"], 7)
        .with_audit_log_activity(&["exchange", "sharepoint"], 7);
    let ip_settings = entra_rules::IdentityProtectionSettings::defaults()
        .with_risk_detection_slas("high", 24, None, None);
    let risk_p2 = format!("{GRAPH}/identityProtection/riskDetections?$top=500&$skiptoken=page2");

    // (a) Full collect_all_rules with Some(lease) renews both DB lease and Graph deadline across
    //     every M365 and Identity Protection checkpoint.
    let ws_renew = access::random_token().unwrap();
    let _ = session(&pool, &ws_renew, "priya", Role::Operator).await;
    let cfg_renew = settings_for(&ws_renew);
    let claim_renew = requested(&pool, &cfg_renew).await;
    let checkpoints = Arc::new(Mutex::new(Vec::new()));
    let renew_deadlines = Arc::new(AtomicUsize::new(0));
    let fetch_renew = RuleLeaseMockFetch {
        pool: pool.clone(),
        workspace: ws_renew.clone(),
        claim_id: claim_renew.id,
        action: RuleLeaseAction::VerifyRenewal(checkpoints.clone()),
        requested: Arc::new(Mutex::new(Vec::new())),
        deadline_renewals: renew_deadlines.clone(),
        expected_renewals: Arc::new(AtomicUsize::new(0)),
    };
    fetch_renew.backdate_lease().await;
    let results = run::collect_all_rules(
        &fetch_renew,
        &cfg_renew,
        &entra_rules::EssentialEightSettings::defaults(),
        &m365_settings,
        &ip_settings,
        Some(Lease {
            pool: &pool,
            claim: &claim_renew,
        }),
    )
    .await
    .unwrap();
    assert_eq!(results.additional.len(), 10);
    assert_eq!(
        *checkpoints.lock().unwrap(),
        vec![
            "before-sharepoint",
            "after-sharepoint",
            "alerts-page2",
            "after-alerts",
            "after-secure-score",
            "profiles-page2",
            "after-profiles",
            "queries-page2",
            "before-q1",
            "q1-records-page2",
            "before-q2",
            "before-risk-detections",
            "risk-detections-page2",
        ]
    );
    assert_eq!(renew_deadlines.load(Ordering::SeqCst), 13);

    // (b) Closed lease during populate_identity_protection stops before page 2 without renewing
    //     the deadline.
    let ws_closed = access::random_token().unwrap();
    let _ = session(&pool, &ws_closed, "priya", Role::Operator).await;
    let cfg_closed = settings_for(&ws_closed);
    let claim_closed = requested(&pool, &cfg_closed).await;
    let req_closed = Arc::new(Mutex::new(Vec::new()));
    let closed_deadlines = Arc::new(AtomicUsize::new(0));
    let fetch_closed = RuleLeaseMockFetch {
        pool: pool.clone(),
        workspace: ws_closed.clone(),
        claim_id: claim_closed.id,
        action: RuleLeaseAction::CloseOnRiskDetectionsPage1,
        requested: req_closed.clone(),
        deadline_renewals: closed_deadlines.clone(),
        expected_renewals: Arc::new(AtomicUsize::new(0)),
    };
    let closed_result = run::collect_all_rules(
        &fetch_closed,
        &cfg_closed,
        &entra_rules::EssentialEightSettings::defaults(),
        &m365_settings,
        &ip_settings,
        Some(Lease {
            pool: &pool,
            claim: &claim_closed,
        }),
    )
    .await;
    assert!(matches!(closed_result, Err(RunError::Closed)));
    assert_eq!(closed_deadlines.load(Ordering::SeqCst), 12);
    let seen_closed = req_closed.lock().unwrap().clone();
    assert!(seen_closed.iter().any(|u| u == RISK_DETECTIONS_URL));
    assert!(
        !seen_closed.iter().any(|u| u == &risk_p2),
        "closed run must stop before {risk_p2}: {seen_closed:?}"
    );

    // (c) Disconnecting Entra during populate_identity_protection stops before page 2 without
    //     renewing the deadline and stores zero checks.
    let ws_disc = access::random_token().unwrap();
    let _ = session(&pool, &ws_disc, "priya", Role::Operator).await;
    let cfg_disc = settings_for(&ws_disc);
    let claim_disc = requested(&pool, &cfg_disc).await;
    let req_disc = Arc::new(Mutex::new(Vec::new()));
    let disc_deadlines = Arc::new(AtomicUsize::new(0));
    let fetch_disc = RuleLeaseMockFetch {
        pool: pool.clone(),
        workspace: ws_disc.clone(),
        claim_id: claim_disc.id,
        action: RuleLeaseAction::DisconnectOnRiskDetectionsPage1,
        requested: req_disc.clone(),
        deadline_renewals: disc_deadlines.clone(),
        expected_renewals: Arc::new(AtomicUsize::new(0)),
    };
    let disc_results = run::collect_all_rules(
        &fetch_disc,
        &cfg_disc,
        &entra_rules::EssentialEightSettings::defaults(),
        &m365_settings,
        &ip_settings,
        Some(Lease {
            pool: &pool,
            claim: &claim_disc,
        }),
    )
    .await
    .unwrap();
    assert_eq!(disc_deadlines.load(Ordering::SeqCst), 12);
    let seen_disc = req_disc.lock().unwrap().clone();
    assert!(seen_disc.iter().any(|u| u == RISK_DETECTIONS_URL));
    assert!(
        !seen_disc.iter().any(|u| u == &risk_p2),
        "disconnected run must stop before {risk_p2}: {seen_disc:?}"
    );
    let summary = run::record_run_all(&pool, &cfg_disc, &claim_disc, &disc_results, None)
        .await
        .unwrap();
    assert!(summary.disconnected);
    let stored_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM connector_check_records WHERE workspace_id = $1")
            .bind(&ws_disc)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_count, 0);

    // (d) lease = None never calls fetch.renew_deadline() even across paginated endpoints.
    let req_none = Arc::new(Mutex::new(Vec::new()));
    let none_deadlines = Arc::new(AtomicUsize::new(0));
    let fetch_none = RuleLeaseMockFetch {
        pool: pool.clone(),
        workspace: ws_renew.clone(),
        claim_id: claim_renew.id,
        action: RuleLeaseAction::NoLease,
        requested: req_none.clone(),
        deadline_renewals: none_deadlines.clone(),
        expected_renewals: Arc::new(AtomicUsize::new(0)),
    };
    let none_results = run::collect_all_rules(
        &fetch_none,
        &cfg_renew,
        &entra_rules::EssentialEightSettings::defaults(),
        &m365_settings,
        &ip_settings,
        None,
    )
    .await
    .unwrap();
    assert_eq!(none_results.additional.len(), 10);
    assert!(req_none.lock().unwrap().iter().any(|u| u == &risk_p2));
    assert_eq!(none_deadlines.load(Ordering::SeqCst), 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn m365_connector_coverage_reports_uncovered_on_zero_query_truncated_and_partial_runs_without_degrading_entra_health()
 {
    use open_compliance_connectors::test_settings::{self, Change, Value as SettingValue};

    use crate::test_catalog::tests::{app, database, get, sign_in};

    let pool = database().await;
    let fresh_id = "11111111-2222-4333-8444-555555555555";
    let old_truncated_id = "22222222-3333-4444-8555-666666666666";

    let mut zero_queries = compliant();
    zero_queries.audit_log_activity = observed(AuditLogActivityCollection::default());

    let mut truncated_scanned = compliant();
    truncated_scanned.audit_log_activity = observed(AuditLogActivityCollection {
        queries: vec![AuditLogQuery {
            id: fresh_id.into(),
            display_name: Some("Truncated query".into()),
            status: "succeeded".into(),
            filter_start_at: Some(Utc::now() - chrono::Duration::days(7)),
            filter_end_at: Some(Utc::now() - chrono::Duration::minutes(5)),
            is_record_count_limit_exceeded: true,
        }],
        scanned_query_ids: vec![fresh_id.into()],
        records: vec![
            AuditLogRecord {
                id: "rec-exch-trunc".into(),
                service: Some("Exchange".into()),
                workload: Some("exchange"),
                created_at: Some(Utc::now() - chrono::Duration::hours(1)),
                created_at_unparseable: false,
            },
            AuditLogRecord {
                id: "rec-sp-trunc".into(),
                service: Some("SharePoint".into()),
                workload: Some("sharepoint"),
                created_at: Some(Utc::now() - chrono::Duration::hours(1)),
                created_at_unparseable: false,
            },
        ],
    });

    let mut skipped_old_truncated = compliant();
    skipped_old_truncated.audit_log_activity = observed(AuditLogActivityCollection {
        queries: vec![
            AuditLogQuery {
                id: fresh_id.into(),
                display_name: Some("Fresh complete query".into()),
                status: "succeeded".into(),
                filter_start_at: Some(Utc::now() - chrono::Duration::days(1)),
                filter_end_at: Some(Utc::now() - chrono::Duration::minutes(5)),
                is_record_count_limit_exceeded: false,
            },
            AuditLogQuery {
                id: old_truncated_id.into(),
                display_name: Some("Older truncated skipped query".into()),
                status: "succeeded".into(),
                filter_start_at: Some(Utc::now() - chrono::Duration::days(14)),
                filter_end_at: Some(Utc::now() - chrono::Duration::days(3)),
                is_record_count_limit_exceeded: true,
            },
        ],
        scanned_query_ids: vec![fresh_id.into()],
        records: vec![
            AuditLogRecord {
                id: "rec-exch-fresh".into(),
                service: Some("Exchange".into()),
                workload: Some("exchange"),
                created_at: Some(Utc::now() - chrono::Duration::hours(1)),
                created_at_unparseable: false,
            },
            AuditLogRecord {
                id: "rec-sp-fresh".into(),
                service: Some("SharePoint".into()),
                workload: Some("sharepoint"),
                created_at: Some(Utc::now() - chrono::Duration::hours(1)),
                created_at_unparseable: false,
            },
        ],
    });

    for (label, snapshot, expected_covers, expected_reasons) in [
        (
            "zero queries",
            zero_queries,
            false,
            vec!["source_unavailable"],
        ),
        (
            "scanned truncated query",
            truncated_scanned,
            false,
            vec!["pagination_gap"],
        ),
        (
            "complete scan skipping older truncated query",
            skipped_old_truncated,
            true,
            Vec::<&str>::new(),
        ),
    ] {
        // Isolate every sub-case in its own workspace so latest-check selection is unambiguous.
        let workspace = access::random_token().unwrap();
        let settings = settings_for(&workspace);
        let deployment = app(&pool, None).layer(Extension(settings.clone()));
        let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

        let mut tx = pool.begin().await.unwrap();
        let rule = entra_rules::M365_PARAMETERS[3];
        test_settings::change(
            &mut tx,
            &workspace,
            rule.rule_id,
            &rule.parameters[0],
            Change::Operator {
                value: SettingValue::Names {
                    names: vec!["exchange".into(), "sharepoint".into()],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            rule.rule_id,
            &rule.parameters[1],
            Change::Operator {
                value: SettingValue::Days { days: 7 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        let resolved_e8 = entra_rules::EssentialEightSettings::resolve(&mut tx, &workspace)
            .await
            .unwrap();
        let resolved_m365 = entra_rules::M365Settings::resolve(&mut tx, &workspace)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let claim = requested(&pool, &settings).await;
        let run_results = run::results_of_all(&snapshot, &settings, &resolved_e8, &resolved_m365);
        let summary = run::record_run_all(&pool, &settings, &claim, &run_results, None)
            .await
            .unwrap();
        assert!(summary.complete(), "{label}");

        let (status, entra_view) = get(&deployment, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{label}: {entra_view}");
        assert_eq!(entra_view["health"], "verified", "{label}: {entra_view}");

        let (status, coverage) = get(&deployment, "/api/connector-coverage", &operator).await;
        assert_eq!(status, StatusCode::OK, "{label}: {coverage}");
        let entra_cov = coverage["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connector| connector["provider"] == "entra")
            .expect("entra connector in /api/connector-coverage");
        assert_eq!(entra_cov["state"], "healthy", "{label}: {entra_cov}");
        let audit_test = entra_cov["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|test| test["ruleId"] == entra_rules::M365_AUDIT_LOG_ACTIVITY.id)
            .expect("audit log activity rule in entra connector coverage");
        assert_eq!(
            audit_test["covers"], expected_covers,
            "{label}: {audit_test}"
        );
        assert_eq!(
            audit_test["partialReasons"],
            serde_json::json!(expected_reasons),
            "{label}: {audit_test}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_detections_settings_enforce_rbac_validation_workspace_isolation_and_replay_offline() {
    use axum::{body::Body, http::Request};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use crate::test_catalog::tests::{app, database, get, post, sign_in};

    const CATALOG_ORIGIN: &str = "http://127.0.0.1:3000";

    async fn put_json(
        router: &axum::Router,
        path: &str,
        cookie: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let response = router
            .clone()
            .oneshot(
                Request::put(path)
                    .header(header::ORIGIN, CATALOG_ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    let pool = database().await;
    let workspace_a = access::random_token().unwrap();
    let workspace_b = access::random_token().unwrap();
    let settings_a = settings_for(&workspace_a);
    let deployment = app(&pool, None).layer(Extension(settings_a.clone()));

    let operator_a = sign_in(&pool, &deployment, &workspace_a, "priya", Role::Operator).await;
    let reviewer_a = sign_in(&pool, &deployment, &workspace_a, "omar", Role::Reviewer).await;
    let tester_a = sign_in(&pool, &deployment, &workspace_a, "lena", Role::Tester).await;
    let participant_a = sign_in(&pool, &deployment, &workspace_a, "ines", Role::Participant).await;
    let operator_b = sign_in(&pool, &deployment, &workspace_b, "sam", Role::Operator).await;

    let rule_id = entra_rules::RISK_DETECTIONS_TRIAGED.id;
    let min_path = format!("/api/test-catalog/{rule_id}/settings/min_risk_level");
    let high_path = format!("/api/test-catalog/{rule_id}/settings/high_risk_sla_hours");
    let med_path = format!("/api/test-catalog/{rule_id}/settings/medium_risk_sla_hours");

    // 1. RBAC: non-operator roles receive 403 role_not_allowed on test settings writes and Entra read.
    for refused in [&reviewer_a, &tester_a, &participant_a] {
        let (code, body) = put_json(
            &deployment,
            &min_path,
            refused,
            json!({ "state": "operator", "value": { "kind": "label", "label": "high" } }),
        )
        .await;
        assert_eq!(code, crate::route_guard::WRONG_ROLE, "{body}");
        assert_eq!(body["error"], "role_not_allowed", "{body}");

        let (code, body) = get(&deployment, "/api/connectors/entra", refused).await;
        assert_eq!(code, crate::route_guard::WRONG_ROLE, "{body}");
        assert_eq!(body["error"], "role_not_allowed", "{body}");
    }

    // 2. Validation: invalid / zero / negative / out-of-range settings rejected with 400.
    for (path, label) in [
        (&min_path, "critical"),
        (&min_path, "hidden"),
        (&high_path, "0"),
        (&high_path, "-4"),
        (&high_path, "024"),
        (&high_path, "4294967296"),
        (&med_path, "12.5"),
    ] {
        let (code, body) = put_json(
            &deployment,
            path,
            &operator_a,
            json!({ "state": "operator", "value": { "kind": "label", "label": label } }),
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{path} {label}: {body}");
        assert_eq!(body["error"], "invalid_test_setting", "{body}");
    }

    // 3. Valid operator settings normalize and persist strictly in workspace A.
    for (path, label) in [
        (&min_path, " MEDIUM "),
        (&high_path, " 4 "),
        (&med_path, " 24 "),
    ] {
        let (code, body) = put_json(
            &deployment,
            path,
            &operator_a,
            json!({ "state": "operator", "value": { "kind": "label", "label": label } }),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{path} {label}: {body}");
    }

    let mut tx = pool.begin().await.unwrap();
    let resolved_e8 = entra_rules::EssentialEightSettings::resolve(&mut tx, &workspace_a)
        .await
        .unwrap();
    let resolved_m365 = entra_rules::M365Settings::resolve(&mut tx, &workspace_a)
        .await
        .unwrap();
    let resolved_ip_a = entra_rules::IdentityProtectionSettings::resolve(&mut tx, &workspace_a)
        .await
        .unwrap();
    let resolved_ip_b = entra_rules::IdentityProtectionSettings::resolve(&mut tx, &workspace_b)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(
        resolved_ip_a
            .risk_detections_triaged
            .label("min_risk_level")
            .as_deref(),
        Some("medium")
    );
    assert_eq!(
        resolved_ip_a
            .risk_detections_triaged
            .label("high_risk_sla_hours")
            .as_deref(),
        Some("4")
    );
    // Workspace B stays completely isolated (unset).
    assert_eq!(
        resolved_ip_b
            .risk_detections_triaged
            .label("min_risk_level"),
        None
    );

    // 4. Record all 11 Entra checks and verify offline replay + cross-workspace 404 isolation.
    let claim = requested(&pool, &settings_a).await;
    let run_results = run::results_of_all_rules(
        &compliant(),
        &settings_a,
        &resolved_e8,
        &resolved_m365,
        &resolved_ip_a,
    );
    assert_eq!(run_results.additional.len(), 10);
    let summary = run::record_run_all(&pool, &settings_a, &claim, &run_results, None)
        .await
        .unwrap();
    assert!(summary.complete());

    let risk_check_id: String = sqlx::query_scalar(
        "SELECT check_id FROM connector_check_records
         WHERE workspace_id = $1 AND provider = $2 AND rule_id = $3",
    )
    .bind(&workspace_a)
    .bind(Provider::Entra.as_str())
    .bind(rule_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Workspace B operator cannot export workspace A's check (404).
    let (foreign_status, _) = post(
        &deployment,
        &format!("/api/checks/{risk_check_id}/connector-record"),
        &operator_b,
        json!({ "workspaceId": workspace_b }),
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);

    // Workspace A operator exports and verifies offline replay exact match.
    let response = deployment
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{risk_check_id}/connector-record"))
                .header(header::ORIGIN, CATALOG_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &operator_a)
                .body(Body::from(
                    json!({ "workspaceId": workspace_a }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let digest = response.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let verified = crate::connector_contract::portable::verify_judged(
        &bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
        &crate::test_catalog::replay_judges(),
    )
    .unwrap();
    assert_eq!(verified.check_id, risk_check_id);
    assert_eq!(verified.outcome, crate::connector_contract::Outcome::Passed);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_detections_403_degrades_only_this_rule_in_coverage_without_degrading_entra_health() {
    use crate::{
        entra::source::SourceError,
        test_catalog::tests::{app, database, get, sign_in},
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let settings = settings_for(&workspace);
    let deployment = app(&pool, None).layer(Extension(settings.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    let mut refused = compliant();
    refused.risk_detections = Read {
        value: Err(SourceError::Refused),
        observed_at: Utc::now(),
    };
    let ip_settings = entra_rules::IdentityProtectionSettings::defaults()
        .with_risk_detection_slas("high", 24, None, None);

    let claim = requested(&pool, &settings).await;
    let run_results = run::results_of_all_rules(
        &refused,
        &settings,
        &entra_rules::EssentialEightSettings::defaults(),
        &entra_rules::M365Settings::defaults(),
        &ip_settings,
    );
    let summary = run::record_run_all(&pool, &settings, &claim, &run_results, None)
        .await
        .unwrap();
    assert!(summary.complete());

    // Entra connection stays verified and includes IdentityRiskEvent.Read.All in permissions.
    let (status, entra_view) = get(&deployment, "/api/connectors/entra", &operator).await;
    assert_eq!(status, StatusCode::OK, "{entra_view}");
    assert_eq!(entra_view["health"], "verified", "{entra_view}");
    assert!(
        entra_view["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|perm| perm["permission"] == entra_rules::IDENTITY_RISK_EVENT_READ),
        "{entra_view}"
    );

    // Connector coverage stays healthy overall; only risk-detections-triaged is uncovered.
    let (status, coverage) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let entra_cov = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "entra")
        .expect("entra connector in /api/connector-coverage");
    assert_eq!(entra_cov["state"], "healthy", "{entra_cov}");
    let tests = entra_cov["tests"].as_array().unwrap();
    let admin_mfa = tests
        .iter()
        .find(|test| test["ruleId"] == entra_rules::RULE.id)
        .expect("admin mfa rule in coverage");
    assert_eq!(admin_mfa["covers"], true, "{admin_mfa}");
    let risk_test = tests
        .iter()
        .find(|test| test["ruleId"] == entra_rules::RISK_DETECTIONS_TRIAGED.id)
        .expect("risk detections rule in coverage");
    assert_eq!(risk_test["covers"], false, "{risk_test}");
    assert_eq!(
        risk_test["partialReasons"],
        serde_json::json!(["missing_permission", "out_of_licence"]),
        "{risk_test}"
    );

    // 200 OK with riskLevel = hidden (Entra ID P1 without P2) also records out_of_licence only
    // for risk-detections-triaged without degrading Entra connection health.
    let workspace_p1 = access::random_token().unwrap();
    let settings_p1 = settings_for(&workspace_p1);
    let deployment_p1 = app(&pool, None).layer(Extension(settings_p1.clone()));
    let operator_p1 = sign_in(
        &pool,
        &deployment_p1,
        &workspace_p1,
        "priya",
        Role::Operator,
    )
    .await;

    let mut hidden_p1 = compliant();
    hidden_p1.risk_detections = observed(vec![RiskDetection {
        id: "rd-hidden-p1".into(),
        risk_event_type: Some("unfamiliarFeatures".into()),
        risk_level: Some(RiskLevel::Hidden),
        risk_state: Some(RiskState::Remediated),
        user_id: Some(PRIYA.into()),
        user_principal_name: Some("priya.shah@northwind.example".into()),
        detected_at: Some(Utc::now() - chrono::Duration::hours(2)),
        detected_at_unparseable: false,
        last_updated_at: Some(Utc::now() - chrono::Duration::hours(1)),
        source: Some("IdentityProtection".into()),
    }]);
    let claim_p1 = requested(&pool, &settings_p1).await;
    let p1_results = run::results_of_all_rules(
        &hidden_p1,
        &settings_p1,
        &entra_rules::EssentialEightSettings::defaults(),
        &entra_rules::M365Settings::defaults(),
        &ip_settings,
    );
    let summary_p1 = run::record_run_all(&pool, &settings_p1, &claim_p1, &p1_results, None)
        .await
        .unwrap();
    assert!(summary_p1.complete());

    let (status, entra_p1) = get(&deployment_p1, "/api/connectors/entra", &operator_p1).await;
    assert_eq!(status, StatusCode::OK, "{entra_p1}");
    assert_eq!(entra_p1["health"], "verified", "{entra_p1}");

    let (status, coverage_p1) = get(&deployment_p1, "/api/connector-coverage", &operator_p1).await;
    assert_eq!(status, StatusCode::OK, "{coverage_p1}");
    let entra_cov_p1 = coverage_p1["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "entra")
        .expect("entra connector in /api/connector-coverage");
    assert_eq!(entra_cov_p1["state"], "healthy", "{entra_cov_p1}");
    let tests_p1 = entra_cov_p1["tests"].as_array().unwrap();
    let admin_mfa_p1 = tests_p1
        .iter()
        .find(|test| test["ruleId"] == entra_rules::RULE.id)
        .expect("admin mfa rule in coverage");
    assert_eq!(admin_mfa_p1["covers"], true, "{admin_mfa_p1}");
    let risk_test_p1 = tests_p1
        .iter()
        .find(|test| test["ruleId"] == entra_rules::RISK_DETECTIONS_TRIAGED.id)
        .expect("risk detections rule in coverage");
    assert_eq!(risk_test_p1["covers"], false, "{risk_test_p1}");
    assert_eq!(
        risk_test_p1["partialReasons"],
        serde_json::json!(["out_of_licence"]),
        "{risk_test_p1}"
    );
}

mod roster_tests {
    use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

    use axum::{
        Extension, Router,
        body::{Body, to_bytes},
        http::{HeaderMap, Method, Request, StatusCode, header},
    };
    use chrono::{NaiveDate, Utc};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use rustls::{
        ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };
    use tokio_rustls::TlsAcceptor;
    use tower::ServiceExt;
    use tracing::instrument::WithSubscriber;

    use super::{
        CLIENT, GLOBAL_ADMIN, ORIGIN, PRIYA, TENANT, compliant, microsoft, observed, requested,
        session, settings_for, setup,
    };
    use crate::{
        access::{self, AccessPolicy, Role},
        entra::{
            Config, Credentials,
            collect::{Held, Holding, PrincipalKind, Scope, User},
            roster, rules, run,
        },
        limits::{BODY_LIMIT_16K, FOLLOW_UP_TEXT_LIMIT},
    };

    const MARCUS: &str = "0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02";
    const GUEST: &str = "0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05";
    const AUTOMATION: &str = "0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06";
    const NO_ROLE: &str = "0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07";
    const UNOBSERVED: &str = "0a1b2c3d-9999-4a5b-8c9d-0e1f2a3b4c09";

    fn warn_subscriber(sink: microsoft::Sink) -> tracing::Dispatch {
        static MULTI_DISPATCH_SENTINEL: std::sync::OnceLock<tracing::Dispatch> =
            std::sync::OnceLock::new();
        let _ = MULTI_DISPATCH_SENTINEL.get_or_init(|| {
            tracing::Dispatch::new(
                tracing_subscriber::fmt()
                    .with_writer(io::sink)
                    .with_max_level(tracing_subscriber::filter::LevelFilter::OFF)
                    .finish(),
            )
        });
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(sink)
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .finish(),
        )
    }

    type DecisionRow = (
        String,
        String,
        Option<String>,
        Option<NaiveDate>,
        Option<String>,
    );

    async fn get_json(router: &Router, path: &str, headers: &HeaderMap) -> (StatusCode, Value) {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::COOKIE, headers[header::COOKIE].clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn post_raw(
        router: &Router,
        path: &str,
        headers: &HeaderMap,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::COOKIE, headers[header::COOKIE].clone())
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(origin) = headers.get(header::ORIGIN) {
            builder = builder.header(header::ORIGIN, origin.clone());
        }
        let response = router
            .clone()
            .oneshot(builder.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    async fn post_json(
        router: &Router,
        path: &str,
        headers: &HeaderMap,
        body: Value,
    ) -> (StatusCode, Value) {
        let (status, bytes) =
            post_raw(router, path, headers, serde_json::to_vec(&body).unwrap()).await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// Minimal local Microsoft Graph TLS stand-in where Priya Shah is an MFA-capable active Global
    /// Administrator and security defaults are enabled, so confirming Priya produces a complete
    /// passing check.
    struct CompliantMicrosoft {
        address: SocketAddr,
        authority: Vec<u8>,
        task: JoinHandle<()>,
    }

    impl Drop for CompliantMicrosoft {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl CompliantMicrosoft {
        const HOSTS: [&'static str; 2] = ["login.microsoftonline.com", "graph.microsoft.com"];

        async fn start() -> Self {
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(DnType::CommonName, "Entra roster test authority");
            let authority_key = KeyPair::generate().unwrap();
            let authority = params.self_signed(&authority_key).unwrap();
            let key = KeyPair::generate().unwrap();
            let leaf = CertificateParams::new(Self::HOSTS.map(str::to_owned).to_vec())
                .unwrap()
                .signed_by(&key, &authority, &authority_key)
                .unwrap();
            let config = ServerConfig::builder_with_provider(open_compliance_core::tls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut stream) = acceptor.accept(tcp).await {
                            let _ = Self::serve(&mut stream).await;
                        }
                    });
                }
            });
            Self {
                address,
                authority: authority.der().to_vec(),
                task,
            }
        }

        fn client(&self) -> reqwest::Client {
            let mut builder = reqwest::Client::builder()
                .timeout(open_compliance_google_workspace::REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(reqwest::Certificate::from_der(&self.authority).unwrap());
            for host in Self::HOSTS {
                builder = builder.resolve(host, self.address);
            }
            builder.build().unwrap()
        }

        fn answer(method: &str, path: &str) -> (u16, String) {
            let path = path.split('?').next().unwrap_or_default();
            let graph = |rest: &str| format!("/v1.0/{rest}");
            let body = if method == "POST" && path == format!("/{TENANT}/oauth2/v2.0/token") {
                json!({
                    "token_type": "Bearer",
                    "expires_in": 3599,
                    "access_token": microsoft::BEARER
                })
            } else if path == graph("roleManagement/directory/roleDefinitions") {
                json!({ "value": [{
                    "id": GLOBAL_ADMIN,
                    "displayName": "Global Administrator",
                    "templateId": GLOBAL_ADMIN
                }] })
            } else if path == graph("roleManagement/directory/roleAssignments") {
                json!({ "value": [{
                    "principalId": PRIYA,
                    "roleDefinitionId": GLOBAL_ADMIN,
                    "directoryScopeId": "/",
                    "principal": {
                        "@odata.type": "#microsoft.graph.user",
                        "id": PRIYA,
                        "displayName": "Priya Shah"
                    }
                }] })
            } else if path == graph("roleManagement/directory/roleEligibilityScheduleInstances")
                || path == graph("identity/conditionalAccess/policies")
            {
                json!({ "value": [] })
            } else if path == graph(&format!("users/{PRIYA}")) {
                json!({
                    "id": PRIYA,
                    "displayName": "Priya Shah",
                    "userPrincipalName": "priya.shah@northwind.example",
                    "accountEnabled": true,
                    "userType": "Member"
                })
            } else if path
                == graph(&format!(
                    "reports/authenticationMethods/userRegistrationDetails/{PRIYA}"
                ))
            {
                json!({
                    "isMfaCapable": true,
                    "isMfaRegistered": true,
                    "methodsRegistered": ["fido2"]
                })
            } else if path == graph("policies/identitySecurityDefaultsEnforcementPolicy") {
                json!({ "isEnabled": true })
            } else {
                return (
                    404,
                    json!({ "error": { "code": "Request_ResourceNotFound" } }).to_string(),
                );
            };
            (200, body.to_string())
        }

        async fn serve(
            stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        ) -> io::Result<()> {
            let mut received = Vec::new();
            let mut buffer = [0u8; 4096];
            let head_end = loop {
                let read = stream.read(&mut buffer).await?;
                if read == 0 {
                    return Ok(());
                }
                received.extend_from_slice(&buffer[..read]);
                if let Some(end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let head = String::from_utf8_lossy(&received[..head_end]).into_owned();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while received.len() < head_end + length {
                let read = stream.read(&mut buffer).await?;
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            let mut line = head.lines().next().unwrap_or_default().split(' ');
            let (method, path) = (
                line.next().unwrap_or_default(),
                line.next().unwrap_or_default(),
            );
            let (status, body) = Self::answer(method, path);
            let response = format!(
                "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await?;
            stream.shutdown().await
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn entra_roster_decide_validates_enforces_roles_and_isolates_workspaces() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let other_workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let reviewer = session(&pool, &workspace, "omar", Role::Reviewer).await;
        let tester = session(&pool, &workspace, "lena", Role::Tester).await;
        let participant = session(&pool, &workspace, "ines", Role::Participant).await;
        let foreign = session(&pool, &other_workspace, "sam", Role::Operator).await;

        let settings = settings_for(&workspace);
        let router =
            crate::app(state.clone(), Path::new("/nonexistent")).layer(Extension(settings.clone()));
        let unconfigured_router = crate::app(state.clone(), Path::new("/nonexistent"));

        // 1. Disallowed roles receive 403 role_not_allowed with no DB mutation.
        for refused in [&reviewer, &tester, &participant] {
            let (status, body) = post_json(
                &router,
                &format!("/api/connectors/entra/roster/{PRIYA}"),
                refused,
                json!({ "change": "expected" }),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body["error"], "role_not_allowed", "{body}");
        }

        // 2. Missing Origin header receives 403 origin_not_allowed.
        let mut no_origin = operator.clone();
        no_origin.remove(header::ORIGIN);
        let (status, body) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &no_origin,
            json!({ "change": "expected" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "origin_not_allowed", "{body}");

        // 3. Cross-workspace operator and unconfigured workspace receive 404 with byte-identical
        //    response bodies.
        let payload = serde_json::to_vec(&json!({ "change": "expected" })).unwrap();
        let (foreign_status, foreign_bytes) = post_raw(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &foreign,
            payload.clone(),
        )
        .await;
        assert_eq!(foreign_status, StatusCode::NOT_FOUND);

        let (unconfigured_status, unconfigured_bytes) = post_raw(
            &unconfigured_router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            payload,
        )
        .await;
        assert_eq!(unconfigured_status, StatusCode::NOT_FOUND);
        assert_eq!(
            foreign_bytes, unconfigured_bytes,
            "cross-workspace and unconfigured 404 bodies must be byte-identical"
        );

        // No rows created by refused calls.
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM entra_admin_roster WHERE workspace_id = $1")
                .bind(&workspace)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 0);

        // 4. Confirm an account using an uppercase GUID; stored and returned as lowercase.
        let uppercase = PRIYA.to_ascii_uppercase();
        let (status, confirmed) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{uppercase}"),
            &operator,
            json!({ "change": "expected", "reason": "Primary global admin" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{confirmed}");
        assert_eq!(confirmed["selectedAccounts"], 1);
        assert_eq!(confirmed["roster"].as_array().unwrap().len(), 1);
        assert_eq!(confirmed["roster"][0]["objectId"], PRIYA);
        assert_eq!(confirmed["roster"][0]["decision"], "expected");
        assert_eq!(confirmed["roster"][0]["reason"], "Primary global admin");
        assert!(confirmed["roster"][0]["expiresOn"].is_null());
        assert_eq!(confirmed["roster"][0]["decidedBy"]["id"], "priya");

        // 5. Validation errors return 400.
        let too_long = "x".repeat(FOLLOW_UP_TEXT_LIMIT + 1);
        for (path, payload) in [
            (
                "/api/connectors/entra/roster/not-a-guid".to_owned(),
                json!({ "change": "expected" }),
            ),
            (
                format!("/api/connectors/entra/roster/%20{PRIYA}"),
                json!({ "change": "expected" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "expected", "extra": true }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "expected", "expiresOn": "2999-01-01" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "excluded", "expiresOn": "2999-01-01" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "excluded", "reason": "   ", "expiresOn": "2999-01-01" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "excluded", "reason": "Break-glass" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "excluded", "reason": "Break-glass", "expiresOn": "2000-01-01" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({
                    "change": "excluded",
                    "reason": "Break-glass",
                    "expiresOn": "+10000-01-01"
                }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "removed", "expiresOn": "2999-01-01" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "expected", "reason": too_long }),
            ),
        ] {
            let (status, body) = post_json(&router, &path, &operator, payload).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        }

        // 6. Change confirmed account to excluded (with reason and expiry).
        let (status, excluded) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            json!({
                "change": "excluded",
                "reason": "Break-glass emergency account",
                "expiresOn": "2999-03-15"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{excluded}");
        assert_eq!(excluded["selectedAccounts"], 0);
        assert_eq!(excluded["roster"][0]["decision"], "excluded");
        assert_eq!(
            excluded["roster"][0]["reason"],
            "Break-glass emergency account"
        );
        assert_eq!(excluded["roster"][0]["expiresOn"], "2999-03-15");

        // 7. Remove entry returns 200 and clears roster; removing again returns 409.
        let (status, removed) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            json!({ "change": "removed", "reason": "Role revoked" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{removed}");
        assert_eq!(removed["selectedAccounts"], 0);
        assert_eq!(removed["roster"], json!([]));

        let (status, conflict) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            json!({ "change": "removed" }),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
        assert_eq!(conflict["error"], "roster_entry_not_found", "{conflict}");
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn entra_roster_decisions_stay_immutable_in_history_and_workspace_activity() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let other_workspace = access::random_token().unwrap();
        let priya = session(&pool, &workspace, "priya", Role::Operator).await;
        let omar = session(&pool, &workspace, "omar", Role::Operator).await;
        let outsider = session(&pool, &other_workspace, "outsider", Role::Operator).await;
        let settings = settings_for(&workspace);

        // Record a run first so Priya's display name and UPN are cached in entra_admin_accounts.
        let claim = requested(&pool, &settings).await;
        let result = run::result_of(&compliant(), &settings);
        run::record_run(&pool, &settings, &claim, &result, None)
            .await
            .unwrap();

        let router =
            crate::app(state.clone(), Path::new("/nonexistent")).layer(Extension(settings.clone()));

        // 1. Confirm Priya as priya, 2. exclude Priya as omar, 3. remove Priya as omar.
        let (status, _) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &priya,
            json!({ "change": "expected", "reason": "Confirmed initial admin roster" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &omar,
            json!({
                "change": "excluded",
                "reason": "Temporary migration break-glass",
                "expiresOn": "2999-06-30"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &omar,
            json!({ "change": "removed", "reason": "Migration handover finished" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // 4. Confirm an unobserved account so Activity falls back to its object ID.
        let (status, _) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{UNOBSERVED}"),
            &priya,
            json!({ "change": "expected", "reason": "Standby directory administrator" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Verify immutable history rows in entra_roster_decisions.
        let history: Vec<DecisionRow> = sqlx::query_as(
            "SELECT object_id, decision, reason, expires_on, decided_by_member_id
             FROM entra_roster_decisions
             WHERE workspace_id = $1
             ORDER BY id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(history.len(), 4);
        assert_eq!(
            history[0],
            (
                PRIYA.to_owned(),
                "expected".to_owned(),
                Some("Confirmed initial admin roster".to_owned()),
                None,
                Some("priya".to_owned()),
            )
        );
        assert_eq!(
            history[1],
            (
                PRIYA.to_owned(),
                "excluded".to_owned(),
                Some("Temporary migration break-glass".to_owned()),
                NaiveDate::from_ymd_opt(2999, 6, 30),
                Some("omar".to_owned()),
            )
        );
        assert_eq!(
            history[2],
            (
                PRIYA.to_owned(),
                "removed".to_owned(),
                Some("Migration handover finished".to_owned()),
                None,
                Some("omar".to_owned()),
            )
        );
        assert_eq!(
            history[3],
            (
                UNOBSERVED.to_owned(),
                "expected".to_owned(),
                Some("Standby directory administrator".to_owned()),
                None,
                Some("priya".to_owned()),
            )
        );

        // Cross-workspace check: point another workspace's event at workspace's decision ID.
        let leaked_decision_id: i64 = sqlx::query_scalar(
            "SELECT id FROM entra_roster_decisions WHERE workspace_id = $1 ORDER BY id LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
             VALUES ($1, 'outsider', 'entra_roster_changed', $2)",
        )
        .bind(&other_workspace)
        .bind(leaked_decision_id.to_string())
        .execute(&pool)
        .await
        .unwrap();

        // Workspace Activity returns all 4 decisions newest first with display name / fallback ID.
        let (status, activity) = get_json(
            &router,
            "/api/workspace/activity?kind=entra_roster_changed",
            &priya,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{activity}");
        let events = activity["events"].as_array().unwrap();
        assert_eq!(events.len(), 4, "{activity}");

        assert_eq!(events[0]["entraAdministrator"], UNOBSERVED);
        assert_eq!(events[0]["entraRosterDecision"], "expected");
        assert_eq!(
            events[0]["entraRosterReason"],
            "Standby directory administrator"
        );
        assert!(events[0].get("entraRosterExpiresOn").is_none());

        assert_eq!(events[1]["memberId"], "omar");
        assert_eq!(events[1]["entraAdministrator"], "Priya Shah");
        assert_eq!(events[1]["entraRosterDecision"], "removed");
        assert_eq!(
            events[1]["entraRosterReason"],
            "Migration handover finished"
        );
        assert!(events[1].get("entraRosterExpiresOn").is_none());

        assert_eq!(events[2]["memberId"], "omar");
        assert_eq!(events[2]["entraAdministrator"], "Priya Shah");
        assert_eq!(events[2]["entraRosterDecision"], "excluded");
        assert_eq!(
            events[2]["entraRosterReason"],
            "Temporary migration break-glass"
        );
        assert_eq!(events[2]["entraRosterExpiresOn"], "2999-06-30");

        assert_eq!(events[3]["memberId"], "priya");
        assert_eq!(events[3]["entraAdministrator"], "Priya Shah");
        assert_eq!(events[3]["entraRosterDecision"], "expected");
        assert_eq!(
            events[3]["entraRosterReason"],
            "Confirmed initial admin roster"
        );
        assert!(events[3].get("entraRosterExpiresOn").is_none());

        // Search works across reason, UPN, display name, and object ID.
        for (query, expected_count) in [
            ("break-glass", 1),
            ("priya.shah@northwind.example", 3),
            ("Priya%20Shah", 3),
            (UNOBSERVED, 1),
        ] {
            let (status, searched) = get_json(
                &router,
                &format!("/api/workspace/activity?kind=entra_roster_changed&q={query}"),
                &priya,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{query}: {searched}");
            assert_eq!(
                searched["events"].as_array().unwrap().len(),
                expected_count,
                "{query}: {searched}"
            );
        }

        // CSV export contains account name, decisions, expiry, and reasons.
        let csv_response = router
            .clone()
            .oneshot(
                Request::get("/api/workspace/activity/export?format=csv&kind=entra_roster_changed")
                    .header(header::COOKIE, priya[header::COOKIE].clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csv_response.status(), StatusCode::OK);
        let csv = String::from_utf8(
            to_bytes(csv_response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(csv.contains("Priya Shah"), "{csv}");
        assert!(csv.contains("Added to the roster"), "{csv}");
        assert!(csv.contains("Excluded from the check"), "{csv}");
        assert!(csv.contains("Removed from the roster"), "{csv}");
        assert!(csv.contains("Excluded until 2999-06-30"), "{csv}");
        assert!(csv.contains("Temporary migration break-glass"), "{csv}");
        assert!(csv.contains("Migration handover finished"), "{csv}");

        // Another workspace never reads this workspace's Entra roster decision details.
        let (status, foreign) = get_json(
            &router,
            "/api/workspace/activity?kind=entra_roster_changed",
            &outsider,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{foreign}");
        let foreign_events = foreign["events"].as_array().unwrap();
        assert_eq!(foreign_events.len(), 1, "{foreign}");
        assert!(foreign_events[0].get("entraAdministrator").is_none());
        assert!(foreign_events[0].get("entraRosterDecision").is_none());
        assert!(foreign_events[0].get("entraRosterReason").is_none());
        assert!(foreign_events[0].get("entraRosterExpiresOn").is_none());
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn entra_legacy_accounts_carry_over_once_never_overwrite_and_log_one_safe_warning() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let existing_workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let existing_operator = session(&pool, &existing_workspace, "omar", Role::Operator).await;

        // 1. OPEN_COMPLIANCE_ENTRA_ACCOUNTS is retired and optional at startup.
        let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
        let secret_path = "/run/secrets/entra-carry-over-secret-do-not-log";
        let without_accounts = Config::from_settings(&policy, true, |key| match key {
            "WORKSPACE" => Some(workspace.clone()),
            "TENANT_ID" => Some(TENANT.to_owned()),
            "CLIENT_ID" => Some(CLIENT.to_owned()),
            "CLIENT_SECRET_FILE" => Some(secret_path.to_owned()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert!(!without_accounts.legacy_accounts_set());
        assert!(without_accounts.legacy_accounts().is_none());

        let no_warn_sink = microsoft::Sink::default();
        let carried_none =
            roster::apply_legacy_accounts_at_startup(&pool, Some(&without_accounts), false)
                .with_subscriber(warn_subscriber(no_warn_sink.clone()))
                .await
                .unwrap();
        assert!(!carried_none);
        assert!(no_warn_sink.0.lock().unwrap().is_empty());

        // Malformed-only OPEN_COMPLIANCE_ENTRA_ACCOUNTS logs one warning without echoing the
        // value or secret path, carries over nothing, and does not stamp carried_over_at.
        let malformed_workspace = access::random_token().unwrap();
        let malformed_token = "not-a-guid-startup-sentinel";
        let with_malformed = Config::from_settings(&policy, true, |key| match key {
            "WORKSPACE" => Some(malformed_workspace.clone()),
            "TENANT_ID" => Some(TENANT.to_owned()),
            "ACCOUNTS" => Some(malformed_token.to_owned()),
            "CLIENT_ID" => Some(CLIENT.to_owned()),
            "CLIENT_SECRET_FILE" => Some(secret_path.to_owned()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert!(with_malformed.legacy_accounts_set());
        assert!(with_malformed.legacy_accounts().is_none());

        let malformed_sink = microsoft::Sink::default();
        let carried_malformed =
            roster::apply_legacy_accounts_at_startup(&pool, Some(&with_malformed), false)
                .with_subscriber(warn_subscriber(malformed_sink.clone()))
                .await
                .unwrap();
        assert!(!carried_malformed);
        let malformed_logs = String::from_utf8(malformed_sink.0.lock().unwrap().clone()).unwrap();
        assert_eq!(malformed_logs.lines().count(), 1, "{malformed_logs}");
        assert!(
            malformed_logs.contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"),
            "{malformed_logs}"
        );
        assert!(
            !malformed_logs.contains(malformed_token),
            "{malformed_logs}"
        );
        assert!(!malformed_logs.contains(secret_path), "{malformed_logs}");
        let malformed_state_rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM entra_roster_state WHERE workspace_id = $1")
                .bind(&malformed_workspace)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(malformed_state_rows, 0);

        // Partial-valid OPEN_COMPLIANCE_ENTRA_ACCOUNTS logs one warning with zero values and
        // carries over the valid GUID once.
        let partial_workspace = access::random_token().unwrap();
        let partial_bad = "bad-token-do-not-log";
        let with_partial = Config::from_settings(&policy, true, |key| match key {
            "WORKSPACE" => Some(partial_workspace.clone()),
            "TENANT_ID" => Some(TENANT.to_owned()),
            "ACCOUNTS" => Some(format!("{PRIYA}, {partial_bad}")),
            "CLIENT_ID" => Some(CLIENT.to_owned()),
            "CLIENT_SECRET_FILE" => Some(secret_path.to_owned()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert!(with_partial.legacy_accounts_set());
        assert_eq!(
            with_partial.legacy_accounts(),
            Some(&[PRIYA.to_owned()][..])
        );
        let partial_sink = microsoft::Sink::default();
        let carried_partial =
            roster::apply_legacy_accounts_at_startup(&pool, Some(&with_partial), false)
                .with_subscriber(warn_subscriber(partial_sink.clone()))
                .await
                .unwrap();
        assert!(carried_partial);
        let partial_logs = String::from_utf8(partial_sink.0.lock().unwrap().clone()).unwrap();
        assert_eq!(partial_logs.lines().count(), 1, "{partial_logs}");
        assert!(
            partial_logs.contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"),
            "{partial_logs}"
        );
        assert!(!partial_logs.contains(PRIYA), "{partial_logs}");
        assert!(!partial_logs.contains(partial_bad), "{partial_logs}");
        assert!(!partial_logs.contains(secret_path), "{partial_logs}");
        let decisions = roster::read(&mut pool.acquire().await.unwrap(), &partial_workspace)
            .await
            .unwrap();
        assert_eq!(decisions.expected(), vec![PRIYA.to_owned()]);

        // Standalone OPEN_COMPLIANCE_ENTRA_ACCOUNTS (Entra otherwise disabled) logs one warning
        // and does no DB work; when unset it logs nothing.
        let standalone_sink = microsoft::Sink::default();
        let carried_standalone = roster::apply_legacy_accounts_at_startup(&pool, None, true)
            .with_subscriber(warn_subscriber(standalone_sink.clone()))
            .await
            .unwrap();
        assert!(!carried_standalone);
        let standalone_logs = String::from_utf8(standalone_sink.0.lock().unwrap().clone()).unwrap();
        assert_eq!(standalone_logs.lines().count(), 1, "{standalone_logs}");
        assert!(
            standalone_logs.contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"),
            "{standalone_logs}"
        );
        let silent_sink = microsoft::Sink::default();
        let carried_silent = roster::apply_legacy_accounts_at_startup(&pool, None, false)
            .with_subscriber(warn_subscriber(silent_sink.clone()))
            .await
            .unwrap();
        assert!(!carried_silent);
        assert!(silent_sink.0.lock().unwrap().is_empty());

        // With OPEN_COMPLIANCE_ENTRA_ACCOUNTS set, startup emits one warning line naming the
        // setting with zero account IDs and zero secret paths.
        let configured = |workspace: String| {
            Config::from_settings(&policy, true, |key| match key {
                "WORKSPACE" => Some(workspace.clone()),
                "TENANT_ID" => Some(TENANT.to_owned()),
                "ACCOUNTS" => Some(format!("{PRIYA}, {MARCUS}")),
                "CLIENT_ID" => Some(CLIENT.to_owned()),
                "CLIENT_SECRET_FILE" => Some(secret_path.to_owned()),
                _ => None,
            })
            .unwrap()
            .unwrap()
        };
        let with_accounts = configured(workspace.clone());
        let legacy = with_accounts.legacy_accounts().unwrap();
        assert_eq!(legacy, &[PRIYA.to_owned(), MARCUS.to_owned()]);

        let sink = microsoft::Sink::default();
        let carried = roster::apply_legacy_accounts_at_startup(&pool, Some(&with_accounts), false)
            .with_subscriber(warn_subscriber(sink.clone()))
            .await
            .unwrap();
        assert!(carried);

        let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = logs.lines().collect();
        assert_eq!(lines.len(), 1, "{logs}");
        assert!(
            lines[0].contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"),
            "{logs}"
        );
        assert!(!lines[0].contains(PRIYA), "{logs}");
        assert!(!lines[0].contains(MARCUS), "{logs}");
        assert!(!lines[0].contains(secret_path), "{logs}");

        // 2. Carried-over entries appear on GET /api/connectors/entra and in immutable history
        //    with reason "Carried over from the server setting", expires_on = NULL, decided_by = NULL.
        let router = crate::app(state.clone(), Path::new("/nonexistent"))
            .layer(Extension(with_accounts.clone()));
        let (status, view) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(view["selectedAccounts"], 2);
        let roster_entries = view["roster"].as_array().unwrap();
        assert_eq!(roster_entries.len(), 2);
        for (entry, expected_id) in roster_entries.iter().zip([PRIYA, MARCUS]) {
            assert_eq!(entry["objectId"], expected_id);
            assert_eq!(entry["decision"], "expected");
            assert_eq!(entry["reason"], roster::CARRIED_OVER_REASON);
            assert!(entry["expiresOn"].is_null());
            assert!(entry["decidedBy"].is_null());
        }
        let carried_history: Vec<DecisionRow> = sqlx::query_as(
            "SELECT object_id, decision, reason, expires_on, decided_by_member_id
             FROM entra_roster_decisions
             WHERE workspace_id = $1
             ORDER BY id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(carried_history.len(), 2);
        for (row, expected_id) in carried_history.iter().zip([PRIYA, MARCUS]) {
            assert_eq!(row.0, expected_id);
            assert_eq!(row.1, "expected");
            assert_eq!(row.2.as_deref(), Some(roster::CARRIED_OVER_REASON));
            assert_eq!(row.3, None);
            assert_eq!(row.4, None);
        }

        // 3. Operator removes every carried-over account; a subsequent restart/carry_over_legacy
        //    does NOT re-add them.
        for id in [PRIYA, MARCUS] {
            let (status, _) = post_json(
                &router,
                &format!("/api/connectors/entra/roster/{id}"),
                &operator,
                json!({ "change": "removed" }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
        let rerun = roster::carry_over_legacy(&pool, &workspace, legacy)
            .await
            .unwrap();
        assert!(!rerun);
        let (status, after_restart) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{after_restart}");
        assert_eq!(after_restart["selectedAccounts"], 0);
        assert_eq!(after_restart["roster"], json!([]));

        // 4. A workspace that already created a roster on the screen is never overwritten.
        let existing_settings = Arc::new(Config::fixture(
            existing_workspace.clone(),
            TENANT.to_owned(),
            vec![PRIYA.to_owned()],
            Credentials::ClientSecret {
                client_id: CLIENT.to_owned(),
                file: "/nonexistent/entra-secret".into(),
            },
        ));
        let existing_router = crate::app(state.clone(), Path::new("/nonexistent"))
            .layer(Extension(existing_settings));
        let (status, _) = post_json(
            &existing_router,
            &format!("/api/connectors/entra/roster/{MARCUS}"),
            &existing_operator,
            json!({ "change": "expected", "reason": "Confirmed on screen" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let overwritten =
            roster::carry_over_legacy(&pool, &existing_workspace, &[PRIYA.to_owned()])
                .await
                .unwrap();
        assert!(!overwritten);
        let (status, existing_view) = get_json(
            &existing_router,
            "/api/connectors/entra",
            &existing_operator,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{existing_view}");
        assert_eq!(existing_view["selectedAccounts"], 1);
        assert_eq!(existing_view["roster"][0]["objectId"], MARCUS);

        // The operator may still have OPEN_COMPLIANCE_ENTRA_ACCOUNTS configured
        // after retiring a workspace. Startup must skip that workspace.
        let retired = configured(access::random_token().unwrap());
        sqlx::query("INSERT INTO platform_deleted_workspaces (id) VALUES ($1)")
            .bind(&retired.workspace)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !roster::apply_legacy_accounts_at_startup(&pool, Some(&retired), false)
                .await
                .unwrap()
        );
        assert!(
            !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM workspaces WHERE id = $1)"
            )
            .bind(&retired.workspace)
            .fetch_one(&pool)
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn entra_account_added_on_screen_is_evaluated_on_next_run_without_server_restart() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;

        let graph = CompliantMicrosoft::start().await;
        let client = graph.client();
        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("entra-secret");
        std::fs::write(&secret_file, "test-entra-client-secret").unwrap();

        // One Config with ZERO accounts in the server setting — never replaced or restarted.
        let settings = Arc::new(Config::fixture(
            workspace.clone(),
            TENANT.to_owned(),
            Vec::new(),
            Credentials::ClientSecret {
                client_id: CLIENT.to_owned(),
                file: secret_file,
            },
        ));
        let router =
            crate::app(state.clone(), Path::new("/nonexistent")).layer(Extension(settings.clone()));

        // Run 1 (empty roster): Priya is discovered outside the roster -> partial coverage with
        // unconfirmed_roster and insufficient_evidence, while health stays verified.
        let claim = requested(&pool, &settings).await;
        let summary = run::execute(&pool, &settings, &client, &claim)
            .await
            .unwrap();
        assert!(summary.complete());

        let (status, first) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["selectedAccounts"], 0);
        assert_eq!(first["roster"], json!([]));
        assert_eq!(first["health"], "verified");
        assert_eq!(first["result"]["result"], "insufficient_evidence");
        assert_eq!(first["result"]["coverage"], "partial");
        assert_eq!(
            first["result"]["coverageReasons"],
            json!(["unconfirmed_roster"])
        );
        assert_eq!(first["result"]["evidence"]["accounts"], json!([]));
        assert_eq!(
            first["result"]["evidence"]["differences"],
            json!([{ "userId": PRIYA, "kind": "unexpected" }])
        );

        // Operator confirms Priya on the screen via HTTP — same Config, zero server restart.
        let (status, confirmed) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            json!({ "change": "expected", "reason": "Confirmed global administrator" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{confirmed}");
        assert_eq!(confirmed["selectedAccounts"], 1);
        assert_eq!(confirmed["roster"][0]["objectId"], PRIYA);
        assert_eq!(confirmed["roster"][0]["displayName"], "Priya Shah");
        assert_eq!(
            confirmed["roster"][0]["userPrincipalName"],
            "priya.shah@northwind.example"
        );

        // Run 2 (same Config with accounts: [], zero restart): Priya is now evaluated in
        // evidence.accounts and passes with complete coverage and verified health.
        let claim = requested(&pool, &settings).await;
        let summary = run::execute(&pool, &settings, &client, &claim)
            .await
            .unwrap();
        assert!(summary.complete());

        let (status, second) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(second["health"], "verified");
        assert_eq!(second["result"]["result"], "passed");
        assert_eq!(second["result"]["coverage"], "complete");
        assert_eq!(second["result"]["coverageReasons"], json!([]));
        assert_eq!(second["result"]["evidence"]["differences"], json!([]));
        let evaluated = second["result"]["evidence"]["accounts"].as_array().unwrap();
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0]["objectId"], PRIYA);
        assert_eq!(evaluated[0]["outcome"], "passed");

        // Excluding Priya with a future expiry clears the difference; once that exclusion expires,
        // the next run reopens the Unexpected difference and partial coverage.
        let (status, _) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            json!({
                "change": "excluded",
                "reason": "Break-glass emergency account",
                "expiresOn": "2999-12-31"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let claim = requested(&pool, &settings).await;
        run::execute(&pool, &settings, &client, &claim)
            .await
            .unwrap();
        let (status, excluded_view) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{excluded_view}");
        assert_eq!(excluded_view["health"], "verified");
        assert_eq!(
            excluded_view["result"]["evidence"]["differences"],
            json!([])
        );
        assert_eq!(
            excluded_view["result"]["evidence"]["otherHolders"][0]["kind"],
            "excluded"
        );
        assert_eq!(
            excluded_view["result"]["evidence"]["otherHolders"][0]["exclusion"]["reason"],
            "Break-glass emergency account"
        );

        // Backdate expires_on to simulate expiry passing.
        sqlx::query(
            "UPDATE entra_admin_roster SET expires_on = DATE '2000-01-01'
             WHERE workspace_id = $1 AND object_id = $2",
        )
        .bind(&workspace)
        .bind(PRIYA)
        .execute(&pool)
        .await
        .unwrap();

        let claim = requested(&pool, &settings).await;
        run::execute(&pool, &settings, &client, &claim)
            .await
            .unwrap();
        let (status, expired_view) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{expired_view}");
        assert_eq!(expired_view["health"], "verified");
        assert_eq!(expired_view["result"]["coverage"], "partial");
        assert_eq!(
            expired_view["result"]["coverageReasons"],
            json!(["unconfirmed_roster"])
        );
        assert_eq!(
            expired_view["result"]["evidence"]["differences"],
            json!([{ "userId": PRIYA, "kind": "unexpected" }])
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn entra_pre_pr_stored_run_surfaces_open_differences() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = Arc::new(Config::fixture(
            workspace.clone(),
            TENANT.to_owned(),
            Vec::new(),
            Credentials::ClientSecret {
                client_id: CLIENT.to_owned(),
                file: "/nonexistent/entra-secret".into(),
            },
        ));
        let router =
            crate::app(state.clone(), Path::new("/nonexistent")).layer(Extension(settings.clone()));

        // Seed a real check/run row, then overwrite entra_runs.evidence with a pre-PR JSON payload
        // that lacks the persisted `differences` field.
        let claim = requested(&pool, &settings).await;
        let seed_result = run::result_of(&compliant(), &settings_for(&workspace));
        run::record_run(&pool, &settings, &claim, &seed_result, None)
            .await
            .unwrap();
        let pre_pr_evidence = json!({
            "capability": { "satisfied": 1, "total": 1 },
            "enforcement": { "satisfied": 1, "total": 1 },
            "securityDefaults": true,
            "eligibleAssignments": "read",
            "registrationDetails": "read",
            "conditionalAccess": "read",
            "accounts": [
                {
                    "objectId": PRIYA,
                    "displayName": "Priya Shah",
                    "userPrincipalName": "priya.shah@northwind.example",
                    "enabled": true,
                    "roles": [{ "role": "Global Administrator", "held": "active", "scope": "tenant" }],
                    "capability": "capable",
                    "registered": true,
                    "methods": ["fido2"],
                    "enforcement": "enforced",
                    "enforcedBy": "security_defaults",
                    "policies": [],
                    "outcome": "passed",
                    "excluded": null,
                    "accountObservedAt": "2026-12-06T12:00:00Z",
                    "rolesObservedAt": "2026-12-06T12:00:00Z",
                    "registrationObservedAt": "2026-12-06T12:00:00Z",
                    "enforcementObservedAt": "2026-12-06T12:00:00Z"
                },
                {
                    "objectId": NO_ROLE,
                    "displayName": "Omar Patel",
                    "userPrincipalName": "omar.patel@northwind.example",
                    "enabled": true,
                    "roles": [],
                    "capability": "capable",
                    "registered": true,
                    "methods": ["fido2"],
                    "enforcement": "not_enforced",
                    "enforcedBy": null,
                    "policies": [],
                    "outcome": "excluded",
                    "excluded": "no_role",
                    "accountObservedAt": "2026-12-06T12:00:00Z",
                    "rolesObservedAt": "2026-12-06T12:00:00Z",
                    "registrationObservedAt": "2026-12-06T12:00:00Z",
                    "enforcementObservedAt": "2026-12-06T12:00:00Z"
                }
            ],
            "otherHolders": [
                {
                    "objectId": MARCUS,
                    "displayName": "Marcus Lee",
                    "kind": "not_selected",
                    "roles": [{ "role": "Privileged Role Administrator", "held": "active", "scope": "tenant" }]
                },
                {
                    "objectId": GUEST,
                    "displayName": "Sam Okafor",
                    "kind": "guest",
                    "roles": [{ "role": "Privileged Role Administrator", "held": "active", "scope": "tenant" }]
                },
                {
                    "objectId": AUTOMATION,
                    "displayName": "Northwind deploy",
                    "kind": "service_principal",
                    "roles": [{ "role": "Global Administrator", "held": "active", "scope": "tenant" }]
                }
            ]
        });
        sqlx::query("UPDATE entra_runs SET evidence = $1 WHERE workspace_id = $2 AND id = $3")
            .bind(&pre_pr_evidence)
            .bind(&workspace)
            .bind(claim.id)
            .execute(&pool)
            .await
            .unwrap();

        // 1. With an empty roster: observed member role holders (Priya, Marcus) appear as
        //    Unexpected, and there are ZERO phantom Removed rows (NO_ROLE is not in roster).
        let (status, empty_roster_view) =
            get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{empty_roster_view}");
        assert_eq!(
            empty_roster_view["result"]["evidence"]["differences"],
            json!([
                { "userId": PRIYA, "kind": "unexpected" },
                { "userId": MARCUS, "kind": "unexpected" },
            ])
        );

        // 2. Confirm Priya and NO_ROLE: Priya's Unexpected clears, Marcus stays Unexpected, and
        //    NO_ROLE surfaces as Removed uniformly.
        let (status, _) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            json!({ "change": "expected" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, with_no_role) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{NO_ROLE}"),
            &operator,
            json!({ "change": "expected" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{with_no_role}");
        assert_eq!(
            with_no_role["result"]["evidence"]["differences"],
            json!([
                { "userId": MARCUS, "kind": "unexpected" },
                { "userId": NO_ROLE, "kind": "removed" },
            ])
        );

        // 3. Remove NO_ROLE and exclude Marcus with a future expiry: all differences clear.
        let (status, _) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{NO_ROLE}"),
            &operator,
            json!({ "change": "removed" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, reconciled) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{MARCUS}"),
            &operator,
            json!({
                "change": "excluded",
                "reason": "Break-glass emergency account",
                "expiresOn": "2999-12-31"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{reconciled}");
        assert_eq!(reconciled["result"]["evidence"]["differences"], json!([]));

        // 4. Backdate Marcus's exclusion to simulate expiry: Unexpected reopens automatically.
        sqlx::query(
            "UPDATE entra_admin_roster SET expires_on = DATE '2000-01-01'
             WHERE workspace_id = $1 AND object_id = $2",
        )
        .bind(&workspace)
        .bind(MARCUS)
        .execute(&pool)
        .await
        .unwrap();
        let (status, reopened) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{reopened}");
        assert_eq!(
            reopened["result"]["evidence"]["differences"],
            json!([{ "userId": MARCUS, "kind": "unexpected" }])
        );

        // 5. Unread pre-PR run (empty roles, excluded: null, empty otherHolders, no differences
        //    key) cleanly returns [].
        let unread_pre_pr = json!({
            "capability": { "satisfied": 0, "total": 0 },
            "enforcement": { "satisfied": 0, "total": 0 },
            "securityDefaults": null,
            "eligibleAssignments": "unread",
            "registrationDetails": "unread",
            "conditionalAccess": "unread",
            "accounts": [],
            "otherHolders": []
        });
        sqlx::query("UPDATE entra_runs SET evidence = $1 WHERE workspace_id = $2 AND id = $3")
            .bind(&unread_pre_pr)
            .bind(&workspace)
            .bind(claim.id)
            .execute(&pool)
            .await
            .unwrap();
        let (status, unread_view) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{unread_view}");
        assert_eq!(unread_view["result"]["evidence"]["differences"], json!([]));
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn entra_guests_and_service_principals_in_roster_never_count_as_selected_and_keep_coverage_partial()
     {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = Arc::new(Config::fixture(
            workspace.clone(),
            TENANT.to_owned(),
            Vec::new(),
            Credentials::ClientSecret {
                client_id: CLIENT.to_owned(),
                file: "/nonexistent/entra-secret".into(),
            },
        ));
        let router =
            crate::app(state.clone(), Path::new("/nonexistent")).layer(Extension(settings.clone()));

        // Confirm Priya (member), Guest (guest), and Automation (service principal) in the roster.
        for id in [PRIYA, GUEST, AUTOMATION] {
            let (status, _) = post_json(
                &router,
                &format!("/api/connectors/entra/roster/{id}"),
                &operator,
                json!({ "change": "expected" }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }

        let mut snapshot = compliant();
        snapshot.active = observed(vec![
            Holding {
                principal_id: PRIYA.into(),
                kind: PrincipalKind::User,
                display_name: Some("Priya Shah".into()),
                role_id: GLOBAL_ADMIN.into(),
                held: Held::Active,
                scope: Scope::Tenant,
                active: true,
            },
            Holding {
                principal_id: GUEST.into(),
                kind: PrincipalKind::User,
                display_name: Some("Sam Okafor".into()),
                role_id: GLOBAL_ADMIN.into(),
                held: Held::Active,
                scope: Scope::Tenant,
                active: true,
            },
            Holding {
                principal_id: AUTOMATION.into(),
                kind: PrincipalKind::ServicePrincipal,
                display_name: Some("Northwind deploy".into()),
                role_id: GLOBAL_ADMIN.into(),
                held: Held::Active,
                scope: Scope::Tenant,
                active: true,
            },
        ]);
        snapshot.users.insert(
            GUEST.to_owned(),
            observed(Some(User {
                display_name: Some("Sam Okafor".into()),
                user_principal_name: Some("sam.okafor@partner.example".into()),
                enabled: Some(true),
                guest: true,
            })),
        );

        let decisions = roster::read(&mut pool.acquire().await.unwrap(), &workspace)
            .await
            .unwrap();
        let run1_at = Utc::now() - chrono::Duration::seconds(2);
        let run2_at = run1_at + chrono::Duration::seconds(1);
        let run3_at = run2_at + chrono::Duration::seconds(1);
        let evaluated =
            rules::result_with_roster(&snapshot, &settings, &decisions, run1_at, run1_at);
        let claim = requested(&pool, &settings).await;
        run::record_run(&pool, &settings, &claim, &evaluated, None)
            .await
            .unwrap();

        let (status, view) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(view["selectedAccounts"], 1, "{view}");
        assert_eq!(view["result"]["result"], "insufficient_evidence", "{view}");
        assert_eq!(view["result"]["coverage"], "partial", "{view}");
        assert_eq!(
            view["result"]["coverageReasons"],
            json!(["unconfirmed_roster"]),
            "{view}"
        );
        let evaluated_accounts = view["result"]["evidence"]["accounts"].as_array().unwrap();
        assert_eq!(evaluated_accounts.len(), 1);
        assert_eq!(evaluated_accounts[0]["objectId"], PRIYA);
        assert_eq!(
            view["result"]["evidence"]["differences"],
            json!([
                { "userId": GUEST, "kind": "removed" },
                { "userId": AUTOMATION, "kind": "removed" },
            ])
        );

        // Remove both non-members and re-run: coverage turns complete and the check passes.
        for id in [GUEST, AUTOMATION] {
            let (status, _) = post_json(
                &router,
                &format!("/api/connectors/entra/roster/{id}"),
                &operator,
                json!({ "change": "removed" }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
        let clean_decisions = roster::read(&mut pool.acquire().await.unwrap(), &workspace)
            .await
            .unwrap();
        let clean_evaluated =
            rules::result_with_roster(&snapshot, &settings, &clean_decisions, run2_at, run2_at);
        let claim = requested(&pool, &settings).await;
        run::record_run(&pool, &settings, &claim, &clean_evaluated, None)
            .await
            .unwrap();
        let (status, clean_view) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{clean_view}");
        assert_eq!(clean_view["selectedAccounts"], 1);
        assert_eq!(clean_view["result"]["result"], "passed");
        assert_eq!(clean_view["result"]["coverage"], "complete");
        assert_eq!(clean_view["result"]["evidence"]["differences"], json!([]));

        // Re-adding Guest via API immediately excludes it from selectedAccounts and surfaces
        // Removed in evidence.differences even before the next run.
        let (status, readded) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{GUEST}"),
            &operator,
            json!({ "change": "expected" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{readded}");
        assert_eq!(readded["selectedAccounts"], 1, "{readded}");
        assert_eq!(
            readded["result"]["evidence"]["differences"],
            json!([{ "userId": GUEST, "kind": "removed" }])
        );

        // Excluding Guest and Service Principal via API never counts them as selected, surfaces
        // Removed immediately, and keeps the next run Partial (unconfirmed_roster).
        let guest_removed = json!([{ "userId": GUEST, "kind": "removed" }]);
        let both_removed = json!([
            { "userId": GUEST, "kind": "removed" },
            { "userId": AUTOMATION, "kind": "removed" },
        ]);
        for (id, expected_diffs) in [(GUEST, &guest_removed), (AUTOMATION, &both_removed)] {
            let (status, excluded) = post_json(
                &router,
                &format!("/api/connectors/entra/roster/{id}"),
                &operator,
                json!({
                    "change": "excluded",
                    "reason": "External vendor",
                    "expiresOn": "2999-12-31",
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{excluded}");
            assert_eq!(excluded["selectedAccounts"], 1, "{excluded}");
            assert_eq!(
                excluded["result"]["evidence"]["differences"],
                *expected_diffs
            );
        }

        let excl_decisions = roster::read(&mut pool.acquire().await.unwrap(), &workspace)
            .await
            .unwrap();
        let excl_evaluated =
            rules::result_with_roster(&snapshot, &settings, &excl_decisions, run3_at, run3_at);
        let claim = requested(&pool, &settings).await;
        run::record_run(&pool, &settings, &claim, &excl_evaluated, None)
            .await
            .unwrap();
        let (status, view) = get_json(&router, "/api/connectors/entra", &operator).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(view["selectedAccounts"], 1, "{view}");
        assert_eq!(view["result"]["result"], "insufficient_evidence", "{view}");
        assert_eq!(view["result"]["coverage"], "partial", "{view}");
        assert_eq!(
            view["result"]["coverageReasons"],
            json!(["unconfirmed_roster"]),
            "{view}"
        );
        let evaluated_accounts = view["result"]["evidence"]["accounts"].as_array().unwrap();
        assert_eq!(evaluated_accounts.len(), 1);
        assert_eq!(evaluated_accounts[0]["objectId"], PRIYA);
        assert_eq!(view["result"]["evidence"]["differences"], both_removed);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn entra_roster_decide_enforces_body_limit_and_validates_before_locking() {
        let (pool, state) = setup().await;
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let settings = settings_for(&workspace);
        let router =
            crate::app(state.clone(), Path::new("/nonexistent")).layer(Extension(settings.clone()));

        // Seed and hold a DML-only row lock on entra_roster_state for this unique workspace.
        sqlx::query(
            "INSERT INTO entra_roster_state (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM entra_roster_state WHERE workspace_id = $1 FOR UPDATE")
            .bind(&workspace)
            .execute(&mut *holder)
            .await
            .unwrap();

        // 1. Oversized (> 16 KiB) JSON body returns 413 Payload Too Large without blocking on lock.
        let oversized = serde_json::to_vec(&json!({
            "change": "expected",
            "reason": "x".repeat(BODY_LIMIT_16K + 64),
        }))
        .unwrap();
        let (status, _) = tokio::time::timeout(
            Duration::from_secs(2),
            post_raw(
                &router,
                &format!("/api/connectors/entra/roster/{PRIYA}"),
                &operator,
                oversized,
            ),
        )
        .await
        .expect("oversized request must fail before acquiring entra_roster_state lock");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

        // 2. Invalid 400 requests (malformed GUID, invalid shape, past expiry, > 9999-12-31)
        //    complete immediately without blocking on the held entra_roster_state FOR UPDATE lock.
        for (path, payload) in [
            (
                "/api/connectors/entra/roster/not-a-guid".to_owned(),
                json!({ "change": "expected" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({ "change": "expected", "expiresOn": "2999-01-01" }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({
                    "change": "excluded",
                    "reason": "Break-glass",
                    "expiresOn": "2000-01-01"
                }),
            ),
            (
                format!("/api/connectors/entra/roster/{PRIYA}"),
                json!({
                    "change": "excluded",
                    "reason": "Break-glass",
                    "expiresOn": "+10000-01-01"
                }),
            ),
        ] {
            let (status, body) = tokio::time::timeout(
                Duration::from_secs(2),
                post_json(&router, &path, &operator, payload),
            )
            .await
            .unwrap_or_else(|_| {
                panic!("invalid request {path} must reject before acquiring roster lock")
            });
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        }

        // 3. Releasing the lock lets a valid write proceed cleanly.
        holder.rollback().await.unwrap();
        let (status, body) = post_json(
            &router,
            &format!("/api/connectors/entra/roster/{PRIYA}"),
            &operator,
            json!({ "change": "expected" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}
