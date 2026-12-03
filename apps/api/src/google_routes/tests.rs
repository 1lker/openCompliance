use super::*;
use crate::access::{AccessPolicy, Role};
use sqlx::PgPool;
use url::Url;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn session_bound_consent_is_single_use_and_receipts_are_scoped() {
    let pool = PgPool::connect(&std::env::var("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    crate::MIGRATIONS.run(&pool).await.unwrap();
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
    let config = Arc::new(Config {
        workspace,
        scope: Scope::new("C1".into(), vec!["123".into()]).unwrap(),
        secret_file: "/run/secrets/google_workspace_client_secret".into(),
        fingerprint: vec![1; 32],
        oauth: OAuth::new(
            "fixture",
            "http://localhost:3000/api/connectors/google-workspace/callback",
        )
        .unwrap(),
        secret: ClientSecret::new(access::random_token().unwrap()),
        directory: Directory::new().unwrap(),
    });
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
    let old = nonce(run().await.map_err(|e| e.0).unwrap());
    let fresh = nonce(run().await.map_err(|e| e.0).unwrap());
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
    let (_, member, _) = first.or(second).ok().unwrap();
    let run = record(
        &state,
        &owner,
        &member,
        &config.scope,
        chrono::Utc::now(),
        &[],
        Some(open_compliance_api::google_workspace::SourceError::ScopeDenied),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(run.receipt["check"]["outcome"], "insufficient_evidence");
    assert_eq!(
        latest(State(state.clone()), owner.clone())
            .await
            .map_err(|e| e.0)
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
            .map_err(|e| e.0)
            .unwrap()
            .latest
            .is_none()
    );
    let observed = open_compliance_api::google_workspace::AccountObservation {
        user_id: "123".into(),
        customer_id: "C1".into(),
        super_admin: true,
        suspended: false,
        archived: false,
        enrolled: true,
        enforced: true,
    };
    let complete = record(
        &state,
        &owner,
        &member,
        &config.scope,
        chrono::Utc::now(),
        &[observed],
        None,
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(complete.receipt["check"]["outcome"], "passed");
    assert_eq!(complete.receipt["coverage"], "complete");
    assert!(complete.receipt["sourceError"].is_null());
    assert_eq!(run.receipt["sourceError"], "scope_denied");
    // A disconnect since the consent started stores nothing and answers with the
    // disconnected error: no run, no check, no health event.
    let recorded = || async {
        sqlx::query_as::<_, (i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM google_directory_runs WHERE workspace_id = $1),
                    (SELECT count(*) FROM checks WHERE workspace_id = $1),
                    (SELECT count(*) FROM connector_health_events WHERE workspace_id = $1)",
        )
        .bind(&member.workspace_id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = recorded().await;
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, updated_by_member_id,
              disconnected_by_member_id, disconnected_at)
         VALUES ($1, 'google_workspace', ARRAY['C1'], $2, $2, statement_timestamp())",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(&pool)
    .await
    .unwrap();
    let refused = record(
        &state,
        &owner,
        &member,
        &config.scope,
        chrono::Utc::now(),
        &[],
        None,
    )
    .await
    .map(|_| ())
    .unwrap_err();
    assert_eq!(
        (refused.0, refused.1.0.error),
        (StatusCode::CONFLICT, "connector_disconnected")
    );
    assert_eq!(recorded().await, before);
    sqlx::query("DELETE FROM connector_inventory WHERE workspace_id = $1")
        .bind(&member.workspace_id)
        .execute(&pool)
        .await
        .unwrap();
    // The previous incomplete run stays addressable after a later passing collection.
    let id = axum::extract::Path(run.id.clone());
    let exported = export(
        State(state.clone()),
        axum::extract::Path(run.id.clone()),
        owner.clone(),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    let digest = exported.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = axum::body::to_bytes(exported.into_body(), 65536)
        .await
        .unwrap();
    let result =
        open_compliance_api::google_workspace::portable::verify(bytes.as_ref(), &digest).unwrap();
    assert_eq!(serde_json::to_value(result).unwrap(), run.receipt["check"]);
    assert_eq!(
        export(State(state.clone()), id, foreign)
            .await
            .unwrap_err()
            .0,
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
            .map_err(|e| e.0)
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
    access::revoke(&pool, &member.workspace_id, &member.member_id)
        .await
        .unwrap();
    assert!(
        record(
            &state,
            &owner,
            &member,
            &config.scope,
            chrono::Utc::now(),
            &[],
            Some(open_compliance_api::google_workspace::SourceError::ScopeDenied)
        )
        .await
        .is_err()
    );
}
