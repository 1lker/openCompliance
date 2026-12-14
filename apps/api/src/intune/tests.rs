//! Router, database, security, and end-to-end synthetic TLS tests for the Microsoft Intune
//! connector (`IAN-221`). No test calls live Microsoft endpoints.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
};
use chrono::Utc;
use open_compliance_connectors::test_settings::{
    self, Change as SettingChange, Value as SettingValue,
};
use open_compliance_entra::entra::Credentials;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    COLLECTED, Config, RunError, Trigger, claim_now, deadline, decided_rules, observe_with_client,
    observe_with_fetch,
    routes::{SCHEDULE_CONFIGURED, configure_schedule, read, run_now},
    rule_scope_decided,
    rules::{
        ANTIMALWARE_POLICY, DEFENDER_PROTECTION_STATE, DEFENDER_TAMPER_PROTECTION, DISK_ENCRYPTION,
        DefenderStanding, EXCLUDED_DEVICE_IDS, INCLUDED_OWNER_TYPES, INCLUDED_PLATFORMS,
        MAX_DAYS_SINCE_LAST_SYNC, Outcome, RECEIPT_V2_VERSION, Receipt,
        SELECTED_COMPLIANCE_POLICY_IDS,
    },
    run_with_client, store_run,
    test_support::{
        CLIENT_ID, DEV_LAB_EXCLUDED, DEV_WIN_OK, FAKE_FILEVAULT_KEY, FAKE_RECOVERY_KEY,
        POLICY_WIN_AV, TENANT_ID, antimalware_setting_summaries_json, configured_settings,
        passing_graph,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::Provider,
    connector_inventory,
    route_guard_app::serving,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

fn app_state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    }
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

type Answer = Result<(StatusCode, Value), (StatusCode, Value)>;
type Intune = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, intune: &Intune, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/intune",
        read(
            State(state.clone()),
            intune.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    intune: &Intune,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/intune/runs",
        run_now(
            State(state.clone()),
            intune.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|(status, Json(connection))| (status, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn scheduled(
    state: &AppState,
    intune: &Intune,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
    hours: i32,
    enabled: bool,
) -> Answer {
    let request = serde_json::from_value(json!({
        "workspaceId": workspace,
        "memberId": member,
        "intervalHours": hours,
        "enabled": enabled,
    }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/intune/schedule",
        configure_schedule(
            State(state.clone()),
            intune.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

fn secret_config(workspace: &str, file: std::path::PathBuf) -> Arc<Config> {
    Config::fixture(
        workspace,
        TENANT_ID,
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file,
        },
    )
}

async fn seed_settings(pool: &PgPool, workspace: &str, member: &str) {
    let mut tx = pool.begin().await.unwrap();
    let sync = SettingChange::Operator {
        value: SettingValue::Days { days: 7 },
    };
    let owners = SettingChange::Operator {
        value: SettingValue::Names {
            names: vec!["company".to_owned()],
        },
    };
    let platforms = SettingChange::Operator {
        value: SettingValue::Names {
            names: vec!["windows".to_owned(), "macos".to_owned()],
        },
    };
    let excluded = SettingChange::Operator {
        value: SettingValue::Names {
            names: vec![DEV_LAB_EXCLUDED.to_owned()],
        },
    };
    let policies = SettingChange::Operator {
        value: SettingValue::Names {
            names: vec![POLICY_WIN_AV.to_owned()],
        },
    };
    for (rule_id, param, change) in [
        (DISK_ENCRYPTION.id, &MAX_DAYS_SINCE_LAST_SYNC, sync.clone()),
        (DISK_ENCRYPTION.id, &INCLUDED_OWNER_TYPES, owners.clone()),
        (DISK_ENCRYPTION.id, &INCLUDED_PLATFORMS, platforms),
        (DISK_ENCRYPTION.id, &EXCLUDED_DEVICE_IDS, excluded.clone()),
        (
            ANTIMALWARE_POLICY.id,
            &SELECTED_COMPLIANCE_POLICY_IDS,
            policies,
        ),
        (
            ANTIMALWARE_POLICY.id,
            &MAX_DAYS_SINCE_LAST_SYNC,
            sync.clone(),
        ),
        (ANTIMALWARE_POLICY.id, &INCLUDED_OWNER_TYPES, owners.clone()),
        (
            ANTIMALWARE_POLICY.id,
            &EXCLUDED_DEVICE_IDS,
            excluded.clone(),
        ),
        (
            DEFENDER_PROTECTION_STATE.id,
            &MAX_DAYS_SINCE_LAST_SYNC,
            sync.clone(),
        ),
        (
            DEFENDER_PROTECTION_STATE.id,
            &INCLUDED_OWNER_TYPES,
            owners.clone(),
        ),
        (
            DEFENDER_PROTECTION_STATE.id,
            &EXCLUDED_DEVICE_IDS,
            excluded.clone(),
        ),
        (
            DEFENDER_TAMPER_PROTECTION.id,
            &MAX_DAYS_SINCE_LAST_SYNC,
            sync,
        ),
        (DEFENDER_TAMPER_PROTECTION.id, &INCLUDED_OWNER_TYPES, owners),
        (
            DEFENDER_TAMPER_PROTECTION.id,
            &EXCLUDED_DEVICE_IDS,
            excluded,
        ),
    ] {
        test_settings::change(&mut tx, workspace, rule_id, param, change, member)
            .await
            .unwrap()
            .unwrap();
    }
    tx.commit().await.unwrap();
}

/// Reviewers, testers, and participants get 403 (`role_not_allowed`) on every Intune route,
/// another workspace sees the byte-identical missing response, and writes require Origin.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn role_boundaries_and_cross_workspace_isolation_are_enforced() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let foreign = session(&pool, &other, "sam", Role::Operator).await;
    let intune = Some(secret_config(
        &workspace,
        "/nonexistent/intune-secret".into(),
    ));

    for (member, role) in [
        ("omar", Role::Reviewer),
        ("lena", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &workspace, member, role).await;
        for answer in [
            shown(&state, &intune, &headers).await,
            started(&state, &intune, &headers, &workspace, member).await,
            scheduled(&state, &intune, &headers, &workspace, member, 24, true).await,
        ] {
            let (status, error) = answer.unwrap_err();
            assert_eq!(status, crate::route_guard::WRONG_ROLE);
            assert_eq!(error["error"], "role_not_allowed");
        }
    }

    // Cross-workspace GET reads byte-identically to no connector configured.
    let (_, foreign_view) = shown(&state, &intune, &foreign).await.unwrap();
    let (_, unconfigured_view) = shown(&state, &None, &foreign).await.unwrap();
    assert_eq!(foreign_view, unconfigured_view);
    assert_eq!(foreign_view["configured"], false);
    assert!(foreign_view["tenantId"].is_null());
    assert!(
        foreign_view["tests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|test| test["ruleId"] == DEFENDER_TAMPER_PROTECTION.id)
    );

    // Cross-workspace POST answers 404 byte-identically to no connector configured.
    let foreign_run = started(&state, &intune, &foreign, &other, "sam")
        .await
        .unwrap_err();
    let missing_run = started(&state, &None, &foreign, &other, "sam")
        .await
        .unwrap_err();
    assert_eq!(foreign_run, missing_run);
    assert_eq!(foreign_run.0, StatusCode::NOT_FOUND);

    let foreign_sched = scheduled(&state, &intune, &foreign, &other, "sam", 24, true)
        .await
        .unwrap_err();
    let missing_sched = scheduled(&state, &None, &foreign, &other, "sam", 24, true)
        .await
        .unwrap_err();
    assert_eq!(foreign_sched, missing_sched);
    assert_eq!(foreign_sched.0, StatusCode::NOT_FOUND);

    // Writes without Origin are refused with 403; invalid schedule interval gets 400.
    assert_eq!(
        started(
            &state,
            &intune,
            &without_origin(&operator),
            &workspace,
            "priya"
        )
        .await
        .unwrap_err()
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        scheduled(&state, &intune, &operator, &workspace, "priya", 0, true)
            .await
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        scheduled(&state, &intune, &operator, &workspace, "priya", 169, true)
            .await
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
}

/// A synthetic tenant run stores all four critical checks, exports each check record for offline
/// replay with judges, updates `rule_scope_decided` and `decided_rules`, and disconnect halts
/// collection and schedule enabling.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn synthetic_run_exports_replays_offline_and_disconnect_stops_collection() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let config = secret_config(&workspace, "/nonexistent/intune-secret".into());
    let intune = Some(config.clone());

    // Before settings and run, rule_scope_decided is false and decided_rules is empty.
    {
        let mut conn = pool.acquire().await.unwrap();
        assert!(
            decided_rules(&mut conn, &workspace, TENANT_ID)
                .await
                .unwrap()
                .is_empty()
        );
        for rule_id in [
            DISK_ENCRYPTION.id,
            ANTIMALWARE_POLICY.id,
            DEFENDER_PROTECTION_STATE.id,
            DEFENDER_TAMPER_PROTECTION.id,
        ] {
            assert!(
                !rule_scope_decided(&mut conn, &workspace, TENANT_ID, rule_id)
                    .await
                    .unwrap()
            );
        }
    }

    seed_settings(&pool, &workspace, "priya").await;
    let collected = observe_with_fetch(
        &passing_graph(Utc::now()),
        TENANT_ID,
        &configured_settings(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        store_run(&mut tx, &config, Trigger::Manual, Some("priya"), collected)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    let (_, view) = shown(&state, &intune, &operator).await.unwrap();
    assert_eq!(view["configured"], true);
    assert_eq!(view["health"], "verified");
    assert_eq!(view["latestRun"]["outcome"], "passed");
    assert_eq!(view["latestRun"]["complete"], true);
    assert_eq!(view["latestRun"]["diskEncryption"]["outcome"], "passed");
    assert_eq!(view["latestRun"]["antimalwarePolicy"]["outcome"], "passed");
    assert_eq!(
        view["latestRun"]["defenderProtectionState"]["outcome"],
        "passed"
    );
    assert_eq!(
        view["latestRun"]["defenderTamperProtection"]["outcome"],
        "passed"
    );

    // Receipt in intune_runs replays offline to the exact same outcomes.
    let stored_receipt: Value =
        sqlx::query_scalar("SELECT receipt FROM intune_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt).unwrap();
    let replayed = receipt.replay().unwrap();
    assert_eq!(replayed.overall, receipt.overall_outcome());
    assert_eq!(replayed.disk_encryption, receipt.disk_encryption.outcome);
    assert_eq!(
        replayed.defender_tamper_protection,
        receipt
            .defender_tamper_protection
            .as_ref()
            .map(|assessment| assessment.outcome)
    );

    // Every recorded check exports through POST /checks/{id}/connector-record and verifies offline
    // through the catalog's replayable_rules and replay_judges.
    let checks: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT record.check_id, record.rule_id, checks.status::text
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2
         ORDER BY record.rule_id",
    )
    .bind(&workspace)
    .bind(Provider::Intune.as_str())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(checks.len(), 4);
    let mut disk_check_id = None;
    for (check_id, rule_id, status) in checks {
        if rule_id == DISK_ENCRYPTION.id {
            disk_check_id = Some(check_id.clone());
        }
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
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
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.check_id, check_id);
        assert_eq!(verified.outcome.as_str(), status);
    }

    // Pin the recorded disk-encryption check to an encryption control and verify it sticks.
    let disk_check_id = disk_check_id.expect("disk encryption check recorded");
    let control_router = crate::app(
        AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(crate::control_register::tests::ORIGIN, false, false)
                .unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        },
        std::path::Path::new("unused"),
    );
    let cookie = operator[header::COOKIE].to_str().unwrap();
    let (status, control) = crate::control_register::tests::call(
        &control_router,
        "/api/controls",
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "intune-encryption-control",
            "title": "Endpoint disk encryption",
            "objective": "Encrypt every company-owned laptop disk.",
            "scope": "Managed laptops",
            "ownerMemberId": "priya",
            "applicability": "applicable",
            "nextReviewOn": "2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();
    let (status, reviewed) = crate::control_register::tests::call(
        &control_router,
        &format!("/api/checks/{disk_check_id}/review"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviewed}");
    let digest = reviewed["evidenceRevisionDigest"].as_str().unwrap();
    let (status, linked) = crate::control_register::tests::call(
        &control_router,
        &format!("/api/controls/{control_id}/evidence-links"),
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "expectedRevision": 1,
            "checkId": disk_check_id,
            "evidenceRevisionDigest": digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["link"]["checkId"], disk_check_id);
    assert_eq!(linked["link"]["result"], "passed");

    // After settings + run, rule_scope_decided is true for all 4 rules and decided_rules returns
    // all 4 rules from a single receipt parameters read.
    {
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            decided_rules(&mut conn, &workspace, TENANT_ID)
                .await
                .unwrap(),
            BTreeSet::from([
                DISK_ENCRYPTION.id,
                ANTIMALWARE_POLICY.id,
                DEFENDER_PROTECTION_STATE.id,
                DEFENDER_TAMPER_PROTECTION.id,
            ])
        );
        for rule_id in [
            DISK_ENCRYPTION.id,
            ANTIMALWARE_POLICY.id,
            DEFENDER_PROTECTION_STATE.id,
            DEFENDER_TAMPER_PROTECTION.id,
        ] {
            assert!(
                rule_scope_decided(&mut conn, &workspace, TENANT_ID, rule_id)
                    .await
                    .unwrap()
            );
        }
    }

    // Save schedule and verify Activity events.
    let (_, saved) = scheduled(&state, &intune, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(saved["schedule"]["enabled"], true);
    assert!(!saved["nextRunAt"].is_null());
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind IN ($2, $3)",
    )
    .bind(&workspace)
    .bind(COLLECTED)
    .bind(SCHEDULE_CONFIGURED)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 2);

    // An active lease refuses a concurrent manual run with 409 intune_run_in_progress.
    {
        let mut tx = pool.begin().await.unwrap();
        let active_claim = claim_now(&mut tx, &workspace).await.unwrap();
        assert!(active_claim.is_some());
        tx.commit().await.unwrap();
    }
    let (status, err) = started(&state, &intune, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "intune_run_in_progress");
    sqlx::query("UPDATE intune_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    // Disconnecting in connector_inventory stops runs, schedule enabling, and in-flight store_run.
    {
        let mut tx = pool.begin().await.unwrap();
        connector_inventory::store::lock(
            &mut tx,
            &workspace,
            Provider::Intune,
            &[TENANT_ID.to_owned()],
            "priya",
        )
        .await
        .unwrap();
        connector_inventory::store::set_connected(
            &mut tx,
            &workspace,
            Provider::Intune,
            false,
            "priya",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, err) = started(&state, &intune, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = scheduled(&state, &intune, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let collected_after = observe_with_fetch(
        &passing_graph(Utc::now()),
        TENANT_ID,
        &configured_settings(),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    let stored = store_run(
        &mut tx,
        &config,
        Trigger::Manual,
        Some("priya"),
        collected_after,
    )
    .await;
    assert!(matches!(stored, Err(RunError::Disconnected)));
}

/// A pre-PR `@2` `intune_runs` row (omitting `defenderTamperProtection` from both the top-level
/// receipt and `parameters`) reads cleanly through `GET /api/connectors/intune` with
/// `latestRun.defenderTamperProtection == null`, keeps `rule_scope_decided == false` for tamper
/// protection even after current settings are saved, and yields only the three `@2` rules from
/// `decided_rules`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn legacy_v2_intune_run_reads_cleanly_with_null_tamper_and_scoped_decided_rules() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let config = secret_config(&workspace, "/nonexistent/intune-secret".into());
    let intune = Some(config.clone());

    // Save current settings for all four rules (including tamper protection) before inserting the
    // historical @2 row, proving decidedness still gates on the latest stored receipt parameters.
    seed_settings(&pool, &workspace, "priya").await;
    {
        let mut conn = pool.acquire().await.unwrap();
        assert!(
            decided_rules(&mut conn, &workspace, TENANT_ID)
                .await
                .unwrap()
                .is_empty()
        );
    }

    let collected = observe_with_fetch(
        &passing_graph(Utc::now()),
        TENANT_ID,
        &configured_settings(),
    )
    .await;
    let mut legacy_receipt = serde_json::to_value(&collected.receipt).unwrap();
    legacy_receipt["receiptVersion"] = json!(RECEIPT_V2_VERSION);
    legacy_receipt
        .as_object_mut()
        .unwrap()
        .remove("defenderTamperProtection");
    legacy_receipt["parameters"]
        .as_object_mut()
        .unwrap()
        .remove("defenderTamperProtection");

    sqlx::query(
        "INSERT INTO intune_runs
             (workspace_id, tenant_id, trigger, requested_by_member_id, started_at, finished_at,
              outcome, complete, failure, check_id, receipt)
         VALUES ($1, $2, 'manual', $3, $4, $5, $6, true, NULL, $7, $8)",
    )
    .bind(&workspace)
    .bind(TENANT_ID)
    .bind("priya")
    .bind(collected.started_at)
    .bind(collected.receipt.inputs.observed_at)
    .bind(Outcome::Passed.as_str())
    .bind("intune-disk-encryption-legacy-v2")
    .bind(sqlx::types::Json(&legacy_receipt))
    .execute(&pool)
    .await
    .unwrap();

    let (status, view) = shown(&state, &intune, &operator).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["configured"], true);
    assert_eq!(view["latestRun"]["outcome"], "passed");
    assert_eq!(view["latestRun"]["complete"], true);
    assert_eq!(view["latestRun"]["diskEncryption"]["outcome"], "passed");
    assert_eq!(view["latestRun"]["antimalwarePolicy"]["outcome"], "passed");
    assert_eq!(
        view["latestRun"]["defenderProtectionState"]["outcome"],
        "passed"
    );
    assert_eq!(
        view["latestRun"]
            .as_object()
            .unwrap()
            .get("defenderTamperProtection"),
        Some(&Value::Null)
    );

    let mut conn = pool.acquire().await.unwrap();
    assert!(
        !rule_scope_decided(
            &mut conn,
            &workspace,
            TENANT_ID,
            DEFENDER_TAMPER_PROTECTION.id
        )
        .await
        .unwrap()
    );
    for rule_id in [
        DISK_ENCRYPTION.id,
        ANTIMALWARE_POLICY.id,
        DEFENDER_PROTECTION_STATE.id,
    ] {
        assert!(
            rule_scope_decided(&mut conn, &workspace, TENANT_ID, rule_id)
                .await
                .unwrap()
        );
    }
    assert_eq!(
        decided_rules(&mut conn, &workspace, TENANT_ID)
            .await
            .unwrap(),
        BTreeSet::from([
            DISK_ENCRYPTION.id,
            ANTIMALWARE_POLICY.id,
            DEFENDER_PROTECTION_STATE.id,
        ])
    );
}

/// Local TLS stand-in for `login.microsoftonline.com` and `graph.microsoft.com`, verifying
/// client-secret and PS256 RSA certificate sign-in, 401/403/429 handling, and secret redaction.
mod microsoft {
    use std::{
        io,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };

    use chrono::{Duration, Utc};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use rustls::{
        ServerConfig,
        crypto::ring,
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

    use super::{
        DEV_WIN_OK, FAKE_FILEVAULT_KEY, FAKE_RECOVERY_KEY, POLICY_WIN_AV, TENANT_ID,
        antimalware_setting_summaries_json,
    };

    pub(super) const BEARER: &str = "synthetic-intune-graph-bearer-token-only";
    const HOSTS: [&str; 2] = ["login.microsoftonline.com", "graph.microsoft.com"];

    #[derive(Clone, Copy)]
    pub(super) enum Mode {
        Healthy,
        ExpiredCredential,
        MissingConfigPermission,
        RateLimited,
        TransientRateLimited,
        ProtectionStateNoContent,
    }

    pub(super) struct Microsoft {
        address: SocketAddr,
        authority: Vec<u8>,
        pub(super) mode: Arc<Mutex<Mode>>,
        remaining_429: Arc<Mutex<usize>>,
        pub(super) requests: Arc<Mutex<Vec<String>>>,
        task: JoinHandle<()>,
    }

    impl Drop for Microsoft {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Microsoft {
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

        pub(super) fn set_mode(&self, mode: Mode) {
            *self.mode.lock().unwrap() = mode;
        }

        pub(super) fn set_transient_rate_limit(&self, count: usize) {
            *self.remaining_429.lock().unwrap() = count;
            *self.mode.lock().unwrap() = Mode::TransientRateLimited;
        }
    }

    fn answer(
        mode: Mode,
        remaining_429: &Mutex<usize>,
        method: &str,
        path: &str,
    ) -> (u16, Option<&'static str>, String) {
        let path = path.split('?').next().unwrap_or_default();
        let recent = (Utc::now() - Duration::hours(1)).to_rfc3339();
        if method == "POST" && path == format!("/{TENANT_ID}/oauth2/v2.0/token") {
            return match mode {
                Mode::ExpiredCredential => (
                    401,
                    None,
                    json!({ "error": "invalid_client", "error_description": "expired client secret" })
                        .to_string(),
                ),
                _ => (
                    200,
                    None,
                    json!({ "token_type": "Bearer", "expires_in": 3599, "access_token": BEARER })
                        .to_string(),
                ),
            };
        }
        if matches!(mode, Mode::RateLimited) {
            return (
                429,
                Some("3600"),
                json!({ "error": { "code": "TooManyRequests" } }).to_string(),
            );
        }
        if matches!(mode, Mode::TransientRateLimited) {
            let mut remaining = remaining_429.lock().unwrap();
            if *remaining > 0 {
                *remaining -= 1;
                return (
                    429,
                    Some("1"),
                    json!({ "error": { "code": "TooManyRequests" } }).to_string(),
                );
            }
        }
        if path == "/v1.0/deviceManagement/managedDevices" {
            return (
                200,
                None,
                json!({
                    "value": [{
                        "id": DEV_WIN_OK,
                        "deviceName": "LAPTOP-WIN-01",
                        "serialNumber": "SN-WIN-01",
                        "operatingSystem": "Windows",
                        "osVersion": "10.0.22631.4460",
                        "isEncrypted": true,
                        "userPrincipalName": "priya.shah@northwind.example",
                        "lastSyncDateTime": recent,
                        "managedDeviceOwnerType": "company",
                        "managementAgent": "mdm",
                        "bitLockerRecoveryKey": FAKE_RECOVERY_KEY,
                        "fileVaultRecoveryKey": FAKE_FILEVAULT_KEY
                    }]
                })
                .to_string(),
            );
        }
        if path == "/v1.0/deviceManagement/deviceCompliancePolicies" {
            if matches!(mode, Mode::MissingConfigPermission) {
                return (
                    403,
                    None,
                    json!({ "error": { "code": "Authorization_RequestDenied" } }).to_string(),
                );
            }
            return (
                200,
                None,
                json!({
                    "value": [{
                        "id": POLICY_WIN_AV,
                        "displayName": "Windows Anti-Malware Policy",
                        "@odata.type": "#microsoft.graph.windows10CompliancePolicy"
                    }]
                })
                .to_string(),
            );
        }
        if path
            == format!(
                "/v1.0/deviceManagement/deviceCompliancePolicies/{POLICY_WIN_AV}/deviceStatuses"
            )
        {
            return (
                200,
                None,
                json!({
                    "value": [{
                        "id": format!("{POLICY_WIN_AV}_{DEV_WIN_OK}_user-1"),
                        "deviceDisplayName": "LAPTOP-WIN-01",
                        "userPrincipalName": "priya.shah@northwind.example",
                        "status": "compliant",
                        "lastReportedDateTime": recent
                    }]
                })
                .to_string(),
            );
        }
        if path
            == format!(
                "/v1.0/deviceManagement/deviceCompliancePolicies/{POLICY_WIN_AV}/deviceSettingStateSummaries"
            )
        {
            return (
                200,
                None,
                json!({ "value": antimalware_setting_summaries_json() }).to_string(),
            );
        }
        if path
            == format!("/v1.0/deviceManagement/managedDevices/{DEV_WIN_OK}/windowsProtectionState")
        {
            if matches!(mode, Mode::ProtectionStateNoContent) {
                return (204, None, String::new());
            }
            return (
                200,
                None,
                json!({
                    "malwareProtectionEnabled": true,
                    "realTimeProtectionEnabled": true,
                    "tamperProtectionEnabled": true,
                    "signatureUpdateOverdue": false,
                    "quickScanOverdue": false,
                    "productStatus": "noStatus",
                    "signatureVersion": "1.421.123.0",
                    "lastReportedDateTime": recent
                })
                .to_string(),
            );
        }
        (
            404,
            None,
            json!({ "error": { "code": "Request_ResourceNotFound" } }).to_string(),
        )
    }

    async fn serve(
        stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        mode: &Mutex<Mode>,
        remaining_429: &Mutex<usize>,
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
        let current_mode = *mode.lock().unwrap();
        let (status, retry_after_header, body) = answer(current_mode, remaining_429, method, path);
        let response = if status == 204 {
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_owned()
        } else {
            let retry_line = retry_after_header
                .map(|value| format!("Retry-After: {value}\r\n"))
                .unwrap_or_default();
            format!(
                "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n{retry_line}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    }

    pub(super) async fn start() -> Microsoft {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Intune test authority");
        let authority_key = KeyPair::generate().unwrap();
        let authority = params.self_signed(&authority_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(HOSTS.map(str::to_owned).to_vec())
            .unwrap()
            .signed_by(&key, &authority, &authority_key)
            .unwrap();
        // rustls 0.23.48 deprecated the ring provider; Open Compliance builds on ring.
        #[allow(deprecated)]
        let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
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
        let mode = Arc::new(Mutex::new(Mode::Healthy));
        let remaining_429 = Arc::new(Mutex::new(0usize));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (seen_mode, seen_remaining_429, seen_requests) =
            (mode.clone(), remaining_429.clone(), requests.clone());
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, seen_mode, seen_remaining_429, seen_requests) = (
                    acceptor.clone(),
                    seen_mode.clone(),
                    seen_remaining_429.clone(),
                    seen_requests.clone(),
                );
                tokio::spawn(async move {
                    if let Ok(mut stream) = acceptor.accept(tcp).await {
                        let _ = serve(&mut stream, &seen_mode, &seen_remaining_429, &seen_requests)
                            .await;
                    }
                });
            }
        });
        Microsoft {
            address,
            authority: authority.der().to_vec(),
            mode,
            remaining_429,
            requests,
            task,
        }
    }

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

fn certificate_pem() -> String {
    crate::test_support::rsa_certificate_pem().to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn no_secret_certificate_key_token_or_recovery_key_leaks_and_runtime_errors_classify() {
    use tracing::instrument::WithSubscriber;

    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    seed_settings(&pool, &workspace, "priya").await;

    let microsoft = microsoft::start().await;
    let client = microsoft.client();
    let directory = tempfile::tempdir().unwrap();
    let secret = "northwind-intune-client-secret-value";
    let pem = certificate_pem();
    let secret_file = directory.path().join("intune-secret");
    let pem_file = directory.path().join("intune.pem");
    std::fs::write(&secret_file, secret).unwrap();
    std::fs::write(&pem_file, &pem).unwrap();

    let sink = microsoft::Sink::default();
    let mut healthy_views = Vec::new();
    for credentials in [
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: secret_file.clone(),
        },
        Credentials::ClientCertificate {
            client_id: CLIENT_ID.to_owned(),
            file: pem_file.clone(),
        },
    ] {
        let config = Config::fixture(&workspace, TENANT_ID, credentials);
        let mut tx = pool.begin().await.unwrap();
        let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
        tx.commit().await.unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();
        run_with_client(
            &pool,
            &config,
            &client,
            &claim,
            deadline(),
            Trigger::Manual,
            Some("priya"),
        )
        .with_subscriber(subscriber)
        .await
        .unwrap();
        let (_, view) = shown(&state, &Some(config), &operator).await.unwrap();
        assert_eq!(view["latestRun"]["outcome"], "passed");
        assert_eq!(
            view["latestRun"]["defenderTamperProtection"]["outcome"],
            "passed"
        );
        assert_eq!(view["health"], "verified");
        healthy_views.push(view);
    }

    let requests = microsoft.requests.lock().unwrap().clone();
    let token_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.starts_with("POST "))
        .collect();
    assert_eq!(token_requests.len(), 2);
    assert!(token_requests[0].contains(secret));
    let assertion = token_requests[1]
        .split(['&', '\n'])
        .find_map(|pair| pair.trim().strip_prefix("client_assertion="))
        .unwrap()
        .to_owned();
    let header = jsonwebtoken::decode_header(&assertion).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
    assert_eq!(
        header.x5t_s256,
        open_compliance_entra::entra::auth::thumbprint(&pem)
    );

    // Check missing permission, expired credential, and HTTP 429 through real TLS pipeline.
    let config = secret_config(&workspace, secret_file.clone());
    microsoft.set_mode(microsoft::Mode::MissingConfigPermission);
    {
        let mut tx = pool.begin().await.unwrap();
        let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
        tx.commit().await.unwrap();
        run_with_client(
            &pool,
            &config,
            &client,
            &claim,
            deadline(),
            Trigger::Manual,
            Some("priya"),
        )
        .await
        .unwrap();
    }
    let (_, view_403) = shown(&state, &Some(config.clone()), &operator)
        .await
        .unwrap();
    assert_eq!(view_403["latestRun"]["diskEncryption"]["outcome"], "passed");
    assert_eq!(
        view_403["latestRun"]["defenderTamperProtection"]["outcome"],
        "passed"
    );
    assert_eq!(
        view_403["latestRun"]["antimalwarePolicy"]["outcome"],
        "insufficient_evidence"
    );
    assert!(
        view_403["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|perm| {
                perm["permission"] == "DeviceManagementConfiguration.Read.All"
                    && perm["granted"] == false
            })
    );

    microsoft.set_mode(microsoft::Mode::ExpiredCredential);
    {
        let mut tx = pool.begin().await.unwrap();
        let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
        tx.commit().await.unwrap();
        run_with_client(
            &pool,
            &config,
            &client,
            &claim,
            deadline(),
            Trigger::Manual,
            Some("priya"),
        )
        .await
        .unwrap();
    }
    let (_, view_401) = shown(&state, &Some(config.clone()), &operator)
        .await
        .unwrap();
    assert_eq!(view_401["latestRun"]["failure"], "refused");
    assert_eq!(view_401["health"], "revoked");
    assert_eq!(view_401["latestRun"]["complete"], false);

    microsoft.set_mode(microsoft::Mode::RateLimited);
    {
        let mut tx = pool.begin().await.unwrap();
        let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
        tx.commit().await.unwrap();
        run_with_client(
            &pool,
            &config,
            &client,
            &claim,
            deadline(),
            Trigger::Manual,
            Some("priya"),
        )
        .await
        .unwrap();
    }
    let (_, view_429) = shown(&state, &Some(config.clone()), &operator)
        .await
        .unwrap();
    assert_eq!(view_429["health"], "degraded");
    assert_eq!(
        view_429["latestRun"]["diskEncryption"]["coverageReasons"],
        json!(["rate_limit"])
    );
    assert_eq!(
        view_429["latestRun"]["defenderTamperProtection"]["coverageReasons"],
        json!(["rate_limit"])
    );

    // Nothing secret or recovery-key-like appears in logs, healthy populated API responses,
    // error API responses, or stored DB records.
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    let healthy_json = serde_json::to_string(&healthy_views).unwrap();
    assert!(healthy_json.contains(DEV_WIN_OK));
    let response_json =
        serde_json::to_string(&(&healthy_views, &view_403, &view_401, &view_429)).unwrap();
    let stored: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(record) FROM connector_check_records record WHERE workspace_id = $1
         UNION ALL SELECT to_jsonb(item) FROM checks item WHERE workspace_id = $1
         UNION ALL SELECT to_jsonb(run) FROM intune_runs run WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(stored.len() >= 6);
    let stored_json = serde_json::to_string(&stored).unwrap();
    let pem_lines: Vec<&str> = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    let leaks = [
        secret,
        "PRIVATE KEY",
        assertion.as_str(),
        microsoft::BEARER,
        FAKE_RECOVERY_KEY,
        FAKE_FILEVAULT_KEY,
    ]
    .into_iter()
    .chain(pem_lines);
    for leaked in leaks {
        assert!(!logs.contains(leaked), "log leaked {leaked}");
        assert!(
            !healthy_json.contains(leaked),
            "healthy view leaked {leaked}"
        );
        assert!(!response_json.contains(leaked), "response leaked {leaked}");
        assert!(
            !stored_json.contains(leaked),
            "stored record leaked {leaked}"
        );
    }
}

/// Finding 317-2 (HTTP 204 end-to-end over TLS): when Microsoft Graph returns HTTP `204 No Content`
/// for `windowsProtectionState`, `IntuneGraph` treats it as an empty protection state
/// (`ProtectionStateMissing`) without recording a source error or degrading connector health.
#[tokio::test]
async fn windows_protection_state_http_204_over_tls_is_missing_state_not_error() {
    let microsoft = microsoft::start().await;
    microsoft.set_mode(microsoft::Mode::ProtectionStateNoContent);
    let client = microsoft.client();
    let directory = tempfile::tempdir().unwrap();
    let secret_file = directory.path().join("intune-secret");
    std::fs::write(&secret_file, "northwind-intune-204-secret").unwrap();
    let config = secret_config("acme", secret_file);

    let collected = observe_with_client(&client, &config, &configured_settings(), deadline()).await;

    assert_eq!(collected.receipt.inputs.protection_states_error, None);
    assert!(collected.receipt.inputs.protection_state_errors.is_empty());
    assert_eq!(
        collected.receipt.inputs.protection_states.get(DEV_WIN_OK),
        Some(&None)
    );
    assert_eq!(collected.receipt.disk_encryption.outcome, Outcome::Passed);
    assert_eq!(
        collected.receipt.antimalware_policy.outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.defender_protection_state.devices[0].standing,
        DefenderStanding::ProtectionStateMissing
    );
    let tamper_204 = collected
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper_204.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_204.devices[0].standing,
        DefenderStanding::ProtectionStateMissing
    );
    assert_eq!(
        collected.health.state,
        crate::connector_contract::health::HealthState::Verified
    );
}

#[tokio::test]
async fn transient_http_429_over_tls_honors_retry_after_and_recovers_to_passed() {
    let microsoft = microsoft::start().await;
    microsoft.set_transient_rate_limit(1);
    let client = microsoft.client();
    let directory = tempfile::tempdir().unwrap();
    let secret_file = directory.path().join("intune-secret");
    std::fs::write(&secret_file, "northwind-intune-429-retry-secret").unwrap();
    let config = secret_config("acme", secret_file);

    let collected = observe_with_client(&client, &config, &configured_settings(), deadline()).await;

    assert_eq!(collected.receipt.inputs.managed_devices_error, None);
    assert_eq!(collected.receipt.disk_encryption.outcome, Outcome::Passed);
    assert_eq!(
        collected.receipt.antimalware_policy.outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected
            .receipt
            .defender_tamper_protection
            .as_ref()
            .expect("tamper assessment present")
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected.health.state,
        crate::connector_contract::health::HealthState::Verified
    );
    let requests = microsoft.requests.lock().unwrap().clone();
    let managed_device_list_gets = requests
        .iter()
        .filter(|req| req.starts_with("GET /v1.0/deviceManagement/managedDevices?"))
        .count();
    let protection_prefix =
        format!("GET /v1.0/deviceManagement/managedDevices/{DEV_WIN_OK}/windowsProtectionState");
    let protection_state_gets = requests
        .iter()
        .filter(|req| req.starts_with(&protection_prefix))
        .count();
    assert_eq!(managed_device_list_gets, 2);
    assert_eq!(protection_state_gets, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn intune_run_records_complete_and_incomplete_device_rosters() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let _operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let dir = tempfile::tempdir().unwrap();
    let secret_file = dir.path().join("intune-roster-secret");
    std::fs::write(&secret_file, "intune-roster-secret\n").unwrap();
    let config = secret_config(&workspace, secret_file);
    let settings = configured_settings();

    // 1. Complete Intune run records a complete device roster under Provider::Intune with
    //    serial_number, hostname, and entra_device_id (azureADDeviceId).
    let now = Utc::now();
    let recent = now - chrono::Duration::hours(2);
    let aad_id = "12345678-1234-4123-8123-123456789abc";
    let mut win_device = super::test_support::managed_device_json(
        DEV_WIN_OK,
        "win-roster-01.corp.example",
        "SN-INTUNE-WIN-01",
        "Windows",
        "10.0.22631",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    );
    win_device["azureADDeviceId"] = json!(aad_id);
    let graph = super::test_support::FakeGraph::new()
        .with_managed_devices(vec![win_device])
        .with_compliance_policies(vec![super::test_support::compliance_policy_json(
            POLICY_WIN_AV,
            "Win AV",
        )])
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![super::test_support::policy_status_json(
                DEV_WIN_OK,
                "win-roster-01.corp.example",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_protection_state(
            DEV_WIN_OK,
            super::test_support::protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let collected = observe_with_fetch(&graph, TENANT_ID, &settings).await;
    let mut tx = pool.begin().await.unwrap();
    store_run(&mut tx, &config, Trigger::Manual, Some("priya"), collected)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut conn = pool.acquire().await.unwrap();
    let recorded = open_compliance_connectors::device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .expect("Intune run must record a device roster");
    assert_eq!(recorded.provider, Provider::Intune);
    assert!(recorded.roster.complete);
    assert_eq!(recorded.roster.devices.len(), 1);
    let dev = &recorded.roster.devices[0];
    assert_eq!(dev.id, DEV_WIN_OK);
    assert_eq!(dev.serial_number.as_deref(), Some("SN-INTUNE-WIN-01"));
    assert_eq!(dev.hostname.as_deref(), Some("win-roster-01.corp.example"));
    assert_eq!(dev.entra_device_id.as_deref(), Some(aad_id));
    assert_eq!(
        dev.platform,
        open_compliance_connectors::device_roster::Platform::Windows
    );

    // 2. Subsequent failing Intune run replaces the complete roster with an incomplete roster
    //    (complete = false, devices = []) so stale devices cannot masquerade as current.
    let failed_graph = super::test_support::FakeGraph::new()
        .err(
            super::collect::managed_devices_url(),
            open_compliance_entra::entra::source::SourceError::Refused,
        )
        .with_compliance_policies(vec![]);
    let failed = observe_with_fetch(&failed_graph, TENANT_ID, &settings).await;
    let mut tx = pool.begin().await.unwrap();
    store_run(&mut tx, &config, Trigger::Manual, Some("priya"), failed)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let replaced = open_compliance_connectors::device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .expect("incomplete Intune run must still record a device roster");
    assert_eq!(replaced.provider, Provider::Intune);
    assert!(!replaced.roster.complete);
    assert!(replaced.roster.devices.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn intune_disconnect_serializes_and_fences_in_flight_runs() {
    let pool = pool().await;
    let microsoft = microsoft::start().await;
    let client = microsoft.client();
    let dir = tempfile::tempdir().unwrap();
    let secret_path = dir.path().join("intune-race-secret");
    std::fs::write(&secret_path, "intune-race-secret\n").unwrap();
    crate::test_support::assert_mdm_disconnect_serializes_and_fences_runs(
        pool,
        crate::test_support::MdmRaceTarget::Intune(client, secret_path),
        |pool, workspace| async move {
            seed_settings(&pool, &workspace, "priya").await;
        },
    )
    .await;
    drop(microsoft);
}
