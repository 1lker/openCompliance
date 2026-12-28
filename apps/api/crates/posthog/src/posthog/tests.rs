use super::*;
use crate::connector_contract::portable;
use axum::{Json, Router, extract::Request};
use rules::Outcome::{Failed, InsufficientEvidence, Passed};
use serde_json::json;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn posthog_isolates_credentials_and_replays_partial_sources() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for url in [
        "http://example.org",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://[::1]",
        "https://u@example.org",
        "https://example.org/?q",
    ] {
        assert!(api_origin(url).is_none())
    }
    use open_compliance_connectors::saved_settings::Change;
    assert!(!valid_changes(&[(
        API_URL.into(),
        Change::Set("https://other.example.org".into())
    )]));
    assert!(!valid_changes(&[(API_URL.into(), Change::Clear)]));
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("key");
    let synthetic = format!("synthetic-{}", std::process::id());
    std::fs::write(&token_file, &synthetic).unwrap();
    let auth = format!("Bearer {synthetic}");
    let org = "11111111-1111-4111-8111-111111111111";
    let id = "22222222-2222-4222-8222-222222222222";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let app = Router::new().fallback(move |req: Request| {
        let expected = auth.clone();
        async move {
            assert_eq!(req.method(), "GET");
            assert!(req.headers()["authorization"] == expected);
            if req.uri().path() == "/api/projects/42/events_retention/" {
                return Json(json!({"retention_months": 12}));
            }
            let prefix = format!("/api/organizations/{org}/");
            let body = match req.uri().path().strip_prefix(&prefix).unwrap() {
                "" => json!({"id": org, "membership_level": 8, "member_count": 2, "enforce_2fa": true,
                             "members_can_invite": true, "extra": expected}),
                "members/" => json!({"count": 2, "next": null, "results": [
                    {"id": id, "level": 15, "is_2fa_enabled": true}
                ]}),
                // A domain was removed while the list was read: the last page counts one less, and
                // the one it holds still fails.
                "domains/" if req.uri().query() == Some("limit=100&offset=0") => json!({
                    "count": 3, "next": "more",
                    "results": [{"id": org, "is_verified": true, "sso_enforcement": "saml"}]
                }),
                "domains/" => json!({"count": 2, "next": null, "results": [
                    {"id": id, "is_verified": true, "sso_enforcement": ""}
                ]}),
                "projects/42/" => json!({"id": 42, "organization": org, "anonymize_ips": true,
                                        "session_recording_opt_in": null, "api_token": expected}),
                "projects/42/access_control_defaults/" => json!({
                    "project_access_level":"member","available_project_levels":["none","member","admin"]
                }),
                _ => panic!("unexpected PostHog request"),
            };
            Json(body)
        }
    });
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
    open_compliance_core::test_support::migrate_once(
        &url,
        &pool,
        &open_compliance_migrations::MIGRATOR,
    )
    .await
    .unwrap();
    let workspace = format!(
        "posthog-{}-{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    );
    let config = Arc::new(Config {
        workspace: workspace.clone(),
        target: format!("us.posthog.com/{org}/42"),
        organization: org.into(),
        project: 42,
        token_file,
        posthog: Posthog { origin },
    });
    assert!(routes::configured_for(&Some(axum::Extension(config.clone())), "another").is_none());
    // A name that leads into the server's own network is refused by name, before any request.
    let own_network = Config {
        workspace: workspace.clone(),
        target: config.target.clone(),
        organization: config.organization.clone(),
        project: config.project,
        token_file: config.token_file.clone(),
        posthog: Posthog {
            origin: Url::parse("https://localhost").unwrap(),
        },
    };
    let refused = observe(&own_network, deadline()).await;
    assert_eq!(refused.failure, Some(Failure::Unavailable));
    assert!(
        refused
            .receipt
            .sources
            .iter()
            .all(|source| source.error == Some(rules::SourceError::AddressRefused))
    );
    let collected = observe(&config, deadline()).await;
    server.abort();
    let started_at = collected.started_at;
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(&mut *tx)
        .await
        .unwrap();
    let run = store_run(&mut tx, &config, Trigger::Scheduled, None, collected)
        .await
        .unwrap();
    let (ids, json, complete): (Vec<String>, String, bool) = sqlx::query_as(
        "SELECT check_ids,receipt::text,complete FROM posthog_runs WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(run)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!complete);
    assert_eq!(ids.len(), RULES.len());
    tx.rollback().await.unwrap();
    assert!(!json.contains(&synthetic) && !format!("{config:?}").contains(&synthetic));
    let receipt: Receipt = serde_json::from_str(&json).unwrap();
    let expected = [
        InsufficientEvidence,
        Passed,
        Failed,
        Failed,
        Passed,
        InsufficientEvidence,
        Passed,
        Failed,
    ];
    assert_eq!(receipt.replay(), Some(expected));
    for (i, want) in expected.into_iter().enumerate() {
        let check = receipt.check(&workspace, i, started_at);
        if i == 3 {
            assert_eq!(check.failing_resources()[0].id, id)
        }
        let export = portable::export(&workspace, &check).unwrap();
        assert_eq!(ids[i], export.check_id);
        assert!(!serde_json::to_string(&export).unwrap().contains(&synthetic));
        assert_eq!(
            export.replay_judged(RULES, &rules::JUDGES).unwrap().outcome,
            want.contract()
        );
    }
}
