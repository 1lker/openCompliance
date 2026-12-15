use super::*;
use crate::access::{AccessPolicy, Role};
use open_compliance_google_workspace::{SourceError, admins::Collection};
use serde_json::json;
use sqlx::PgPool;
use url::Url;

mod alert_center;
mod consent_refusals;
mod essential_eight_checks;
mod fake_google;
mod roster_and_disconnect;
mod system_alert_notifications;
mod unattended;
mod user_list_checks;

/// Records a collection as a consent would, in its own transaction.
async fn record_consent(
    pool: &PgPool,
    member: &access::Member,
    collection: &Collection,
) -> Result<collect::Recorded, collect::RecordError> {
    let mut tx = pool.begin().await?;
    let recorded = collect::record(
        &mut tx,
        &member.workspace_id,
        "C1",
        collect::Trigger::Consent {
            member: &member.member_id,
        },
        collection,
        &Err(SourceError::Unavailable),
        &fake_google::all_scopes(),
        collect::health_after(collection),
        chrono::Utc::now(),
    )
    .await?;
    tx.commit().await?;
    Ok(recorded)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn session_bound_consent_is_single_use_and_receipts_are_scoped() {
    let pool =
        crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL")
            .await;
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new("http://localhost:3000", false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    let workspace = access::random_token().unwrap();
    let make_session = |workspace: String, role: Role| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            access::grant(&mut tx, &workspace, "owner", role, None)
                .await
                .unwrap();
            let token = access::random_token().unwrap();
            let digest = access::digest_token(&token).unwrap();
            sqlx::query(
                "INSERT INTO sessions(digest,workspace_id,member_id) VALUES ($1,$2,'owner')",
            )
            .bind(digest.as_slice())
            .bind(&workspace)
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                format!("oc_loopback_session={token}").parse().unwrap(),
            );
            headers.insert(header::ORIGIN, "http://localhost:3000".parse().unwrap());
            headers
        }
    };
    let owner = make_session(workspace.clone(), Role::Operator).await;
    let other_session = make_session(workspace.clone(), Role::Operator).await;
    let foreign = make_session(access::random_token().unwrap(), Role::Operator).await;
    let config = Config::fixture(workspace, "/run/secrets/google_workspace_client_secret");
    // The handlers are called directly, as the routes the guard admitted an operator to.
    crate::route_guard_app::serving(
        &state.access,
        axum::http::Method::POST,
        "/connectors/google-workspace/complete",
        async {
            let run = || {
                start(
                    State(state.clone()),
                    Some(Extension(config.clone())),
                    owner.clone(),
                )
            };
            let nonce = |url: Json<GoogleConsentStart>| {
                Url::parse(&url.authorization_url)
                    .unwrap()
                    .query_pairs()
                    .find(|(k, _)| k == "state")
                    .unwrap()
                    .1
                    .into_owned()
            };
            let old = nonce(run().await.map_err(|e| e.status()).unwrap());
            let fresh = nonce(run().await.map_err(|e| e.status()).unwrap());
            let input = Callback {
                state: fresh,
                code: "fixture".into(),
            };
            assert!(
                consume(
                    &state,
                    Some(Extension(config.clone())),
                    &owner,
                    &Callback {
                        state: old,
                        code: "fixture".into()
                    }
                )
                .await
                .is_err()
            );
            assert!(
                consume(
                    &state,
                    Some(Extension(config.clone())),
                    &other_session,
                    &input
                )
                .await
                .is_err()
            );
            assert!(
                consume(&state, Some(Extension(config.clone())), &foreign, &input)
                    .await
                    .is_err()
            );
            let take = || consume(&state, Some(Extension(config.clone())), &owner, &input);
            let (first, second) = tokio::join!(take(), take());
            assert_ne!(first.is_ok(), second.is_ok());
            let (_, member, _, _) = first.or(second).ok().unwrap();
            let run = record_consent(
                &pool,
                &member,
                &Collection {
                    administrators: Err(SourceError::ScopeDenied),
                    accounts: Err(SourceError::ScopeDenied),
                },
            )
            .await
            .unwrap();
            assert_eq!(run.receipt["check"]["outcome"], "insufficient_evidence");
            assert_eq!(
                latest(State(state.clone()), owner.clone())
                    .await
                    .map_err(|e| e.status())
                    .unwrap()
                    .latest
                    .as_ref()
                    .unwrap()
                    .receipt,
                run.receipt
            );
            assert!(
                latest(State(state.clone()), foreign.clone())
                    .await
                    .map_err(|e| e.status())
                    .unwrap()
                    .latest
                    .is_none()
            );
            // A receipt of the earlier selected super-admin list stays exportable and replays offline.
            let v1 = json!({"customerId":"C1","selectedUserIds":["123"],"coverage":"incomplete",
                "sourceError":"scope_denied","check":{"ruleVersion":open_compliance_google_workspace::RULE_VERSION,
                "outcome":"insufficient_evidence"},"observations":[]});
            let run_id: i64 = sqlx::query_scalar(
                "INSERT INTO google_directory_runs (workspace_id, member_id, receipt) VALUES ($1, $2, $3) RETURNING id",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&v1)
            .fetch_one(&pool)
            .await
            .unwrap();
            let run = GoogleRun {
                id: run_id.to_string(),
                receipt: v1,
                check_id: String::new(),
            };
            // The previous incomplete run stays addressable after a later passing collection.
            let id = axum::extract::Path(run.id.clone());
            let exported = export(
                State(state.clone()),
                axum::extract::Path(run.id.clone()),
                owner.clone(),
            )
            .await
            .map_err(|e| e.status())
            .unwrap();
            let digest = exported.headers()["x-content-sha256"]
                .to_str()
                .unwrap()
                .to_owned();
            let bytes = axum::body::to_bytes(exported.into_body(), 65536)
                .await
                .unwrap();
            let result =
                open_compliance_google_workspace::portable::verify(bytes.as_ref(), &digest).unwrap();
            assert_eq!(serde_json::to_value(result).unwrap(), run.receipt["check"]);
            assert_eq!(
                export(State(state.clone()), id, foreign)
                    .await
                    .unwrap_err()
                    .status(),
                StatusCode::NOT_FOUND
            );
            // A policy writer may start after the operator session is read. Consent must
            // wait for that writer before consuming the verifier or contacting Google.
            let pending = Callback {
                state: nonce(
                    start(
                        State(state.clone()),
                        Some(Extension(config.clone())),
                        owner.clone(),
                    )
                    .await
                    .map_err(|e| e.status())
                    .unwrap(),
                ),
                code: "fixture".into(),
            };
            let mut rotating = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .execute(&mut *rotating)
                .await
                .unwrap();
            let callback = consume(&state, Some(Extension(config.clone())), &owner, &pending);
            tokio::pin!(callback);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), &mut callback)
                    .await
                    .is_err()
            );
            rotating.rollback().await.unwrap();
            assert!(callback.await.is_ok());
            crate::members::codes::revoke(&pool, &member.workspace_id, &member.member_id)
                .await
                .unwrap();
            assert!(
                complete(
                    State(state.clone()),
                    Some(Extension(config.clone())),
                    owner.clone(),
                    Form(Callback {
                        state: "0".repeat(64),
                        code: "fixture".into()
                    })
                )
                .await
                .is_err()
            );
        },
    )
    .await;
}

/// A Google Workspace user as the Directory lists one.
fn directory_user(id: &str, email: &str) -> open_compliance_google_workspace::users::User {
    serde_json::from_value(json!({
        "id": id, "customerId": "C1", "isAdmin": false, "suspended": false, "archived": false,
        "isEnrolledIn2Sv": true, "isEnforcedIn2Sv": false, "primaryEmail": email,
        "name": { "fullName": "Synthetic User" }, "orgUnitPath": "/Sales",
    }))
    .unwrap()
}

/// Records an unattended collection whose user listing read `users` at `at`.
async fn record_user_listing(
    pool: &PgPool,
    workspace: &str,
    users: Result<Vec<open_compliance_google_workspace::users::User>, SourceError>,
    at: chrono::DateTime<chrono::Utc>,
) {
    let collection = Collection {
        administrators: Err(SourceError::Unavailable),
        accounts: Err(SourceError::Unavailable),
    };
    let mut tx = pool.begin().await.unwrap();
    collect::record(
        &mut tx,
        workspace,
        "C1",
        collect::Trigger::Schedule,
        &collection,
        &users,
        &fake_google::all_scopes(),
        collect::health_after(&collection),
        at,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_user_listing_that_did_not_finish_changes_no_inventory_account() {
    let pool =
        crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL")
            .await;
    let workspace = access::random_token().unwrap();
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, &workspace, "owner", Role::Operator, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let accounts = || async {
        sqlx::query_as::<_, (String, String)>(
            "SELECT provider_id, state FROM assets
             WHERE workspace_id = $1 AND kind = 'account' ORDER BY provider_id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let sync = || async {
        sqlx::query_as::<_, (bool, Option<chrono::DateTime<chrono::Utc>>)>(
            "SELECT complete, completed_at FROM asset_syncs
             WHERE workspace_id = $1 AND provider = 'google_workspace' AND source = 'C1'
               AND kind = 'account'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    // Whole seconds, so the stored time reads back exactly.
    let start =
        chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp() - 3 * 3600, 0).unwrap();
    let both = vec![
        ("u-jane".to_owned(), "active".to_owned()),
        ("u-omar".to_owned(), "active".to_owned()),
    ];
    record_user_listing(
        &pool,
        &workspace,
        Ok(vec![
            directory_user("u-jane", "jane@northwind.example"),
            directory_user("u-omar", "omar@northwind.example"),
        ]),
        start,
    )
    .await;
    assert_eq!(accounts().await, both);
    assert_eq!(sync().await, (true, Some(start)));

    // A user listing that failed records the attempt and misses no account.
    record_user_listing(
        &pool,
        &workspace,
        Err(SourceError::RateLimited),
        start + chrono::Duration::hours(1),
    )
    .await;
    assert_eq!(accounts().await, both);
    assert_eq!(sync().await, (false, Some(start)));

    // The next complete listing reconciles again.
    record_user_listing(
        &pool,
        &workspace,
        Ok(vec![directory_user("u-omar", "omar@northwind.example")]),
        start + chrono::Duration::hours(2),
    )
    .await;
    assert_eq!(
        accounts().await,
        vec![
            ("u-jane".to_owned(), "not_seen".to_owned()),
            ("u-omar".to_owned(), "active".to_owned()),
        ]
    );
    assert_eq!(
        sync().await,
        (true, Some(start + chrono::Duration::hours(2)))
    );
}
