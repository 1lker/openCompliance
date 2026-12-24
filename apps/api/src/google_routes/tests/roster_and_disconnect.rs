//! Roster exclusions, kept roster decisions, the upgrade baseline and both disconnects, through
//! the real router with real session cookies, against the synthetic Google.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use open_compliance_google_workspace::{Directory, SCOPES, oauth::OAuth, signed_in_apps};
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::{
    fake_google::{self, APPROVED_BY, REFRESH, User},
    unattended::{BASE, Client, ORIGIN, Seen, force_due, kinds, latest_run, sign_in},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    google_routes::{Config, grant::TokenSeal, roster},
    google_schedule,
    server_secret::EncryptionSecret,
};

const INVENTORY: &str = "/api/connectors/inventory/google_workspace";

struct Setup {
    pool: PgPool,
    state: AppState,
    config: Arc<Config>,
    client: Client,
    directory: fake_google::Shared,
    workspace: String,
    operator: String,
}

/// A workspace with an operator signed in and a synthetic Google whose revocation endpoint is
/// `revoke_endpoint`, or the synthetic one.
async fn setup(revoke_endpoint: Option<String>) -> Setup {
    let pool =
        crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL")
            .await;
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    let workspace = access::random_token().unwrap()[..32].to_owned();
    let directory = Arc::new(Mutex::new(fake_google::Directory {
        consent_scopes: fake_google::all_scopes(),
        ..Default::default()
    }));
    let base = fake_google::serve(directory.clone()).await;
    let oauth = OAuth::new("fixture", &format!("{ORIGIN}{BASE}/callback"))
        .unwrap()
        .with_endpoints(
            &format!("{base}/token"),
            &revoke_endpoint.unwrap_or_else(|| format!("{base}/revoke")),
        )
        .unwrap();
    let config = Arc::new(Config::synthetic(
        workspace.clone(),
        "/run/secrets/google_client_secret",
        oauth,
        Directory::with_endpoint(Url::parse(&format!("{base}/")).unwrap())
            .unwrap()
            .with_backoff_unit(std::time::Duration::from_millis(1)),
        Some(TokenSeal::new(&EncryptionSecret::from_bytes(
            &[7; SHA256_OUTPUT_LEN],
        ))),
    ));
    let app = crate::app(state.clone(), Path::new("unused")).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    Setup {
        pool,
        state,
        config,
        client: Client {
            app,
            seen: Seen::default(),
        },
        directory,
        workspace,
        operator,
    }
}

impl Setup {
    async fn status(&self) -> Value {
        let (code, status) = self
            .client
            .send("GET", &format!("{BASE}/status"), &self.operator, None)
            .await;
        assert_eq!(code, StatusCode::OK, "{status}");
        status
    }

    /// Decides about `user` with the roles the screen shows for its open difference.
    async fn decide(&self, user: &str, decision: &str, reason: &str) -> (StatusCode, Value) {
        let status = self.status().await;
        let shown = status["roster"]["differences"]
            .as_array()
            .unwrap()
            .iter()
            .find(|difference| difference["userId"] == user)
            .map(|difference| roles_shown(&difference["administrator"]))
            .unwrap_or(Value::Null);
        self.decide_seeing(user, decision, reason, shown).await
    }

    async fn decide_seeing(
        &self,
        user: &str,
        decision: &str,
        reason: &str,
        shown_roles: Value,
    ) -> (StatusCode, Value) {
        self.client
            .send(
                "POST",
                &format!("{BASE}/roster/{user}"),
                &self.operator,
                Some(json!({"decision": decision, "reason": reason, "shownRoles": shown_roles})),
            )
            .await
    }

    async fn enable_schedule(&self) {
        let (code, body) = self
            .client
            .send(
                "PUT",
                &format!("{BASE}/schedule"),
                &self.operator,
                Some(json!({"intervalHours": 24, "enabled": true})),
            )
            .await;
        assert_eq!(code, StatusCode::OK, "{body}");
    }

    fn revoke_calls(&self) -> usize {
        self.directory.lock().unwrap().revoked.len()
    }

    /// Runs the schedule once and returns the receipt it recorded.
    async fn scheduled_run(&self) -> Value {
        force_due(&self.pool, &self.workspace).await;
        assert!(
            google_schedule::run_once(&self.state, &self.config)
                .await
                .unwrap()
        );
        latest_run(&self.pool, &self.workspace).await.2
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&self.workspace)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn grants(&self) -> i64 {
        self.count("SELECT count(*) FROM google_workspace_grants WHERE workspace_id = $1")
            .await
    }

    /// The app names kept to suggest vendors.
    async fn vendor_apps(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT name FROM vendor_app_sightings WHERE workspace_id = $1 ORDER BY name",
        )
        .bind(&self.workspace)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn inventory_disconnected(&self) -> bool {
        sqlx::query_scalar(
            "SELECT disconnected_at IS NOT NULL FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'google_workspace'",
        )
        .bind(&self.workspace)
        .fetch_optional(&self.pool)
        .await
        .unwrap()
        .unwrap_or(false)
    }
}

fn without_2sv() -> User {
    User {
        enrolled: false,
        enforced: false,
        ..User::default()
    }
}

/// The role facts of a difference's administrator as the screen shows them; null when none.
fn roles_shown(administrator: &Value) -> Value {
    if administrator.is_null() {
        return Value::Null;
    }
    json!({
        "superAdmin": administrator["superAdmin"],
        "delegated": administrator["delegated"],
        "viaGroup": administrator["viaGroup"],
    })
}

fn difference<'a>(status: &'a Value, user: &str) -> &'a Value {
    status["roster"]["differences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|difference| difference["userId"] == user)
        .unwrap_or_else(|| panic!("no difference for {user}: {status}"))
}

fn entry<'a>(status: &'a Value, user: &str) -> &'a Value {
    status["roster"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["userId"] == user)
        .unwrap_or_else(|| panic!("no roster entry for {user}: {status}"))
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_exclusion_covers_only_its_roles_and_every_roster_decision_is_kept() {
    let setup = setup(None).await;
    {
        let mut google = setup.directory.lock().unwrap();
        google.add_admin("1001", User::default());
        google.add_admin("1002", User::default());
        google.delegated.push("2001".into());
        google.users.insert("2001".into(), User::default());
    }

    // The upgrade seeds the roster once; a second seed changes nothing.
    roster::seed_legacy(&setup.pool, &setup.workspace, &["1001".into()])
        .await
        .unwrap();
    roster::seed_legacy(
        &setup.pool,
        &setup.workspace,
        &["1001".into(), "9999".into()],
    )
    .await
    .unwrap();
    let (code, run) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK, "{run}");
    let status = setup.status().await;
    let entries: Vec<&str> = status["roster"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["userId"].as_str().unwrap())
        .collect();
    assert_eq!(entries, ["1001"]);
    // Administrators first found after the upgrade are new, not unexpected, and operators see
    // them by email and name.
    assert_eq!(
        kinds(&status),
        [
            ("1002".to_owned(), "new".to_owned()),
            ("2001".to_owned(), "new".to_owned())
        ]
    );
    assert_eq!(
        difference(&status, "2001")["email"],
        "admin-2001@northwind.example"
    );
    assert_eq!(difference(&status, "2001")["name"], "Administrator 2001");
    assert_eq!(difference(&status, "1002")["cause"], "found_at_upgrade");
    assert_eq!(difference(&status, "2001")["cause"], "found_at_upgrade");
    assert_eq!(
        entry(&status, "1001")["email"],
        "admin-1001@northwind.example"
    );

    // An exclusion carries the roles the operator was shown: another set is refused and
    // nothing is kept.
    let (code, body) = setup
        .decide_seeing(
            "2001",
            "exclude",
            "Help desk",
            json!({"superAdmin": true, "delegated": false, "viaGroup": false}),
        )
        .await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "roster_roles_changed");
    assert_eq!(
        setup
            .count("SELECT count(*) FROM google_roster_decisions WHERE workspace_id = $1")
            .await,
        0
    );

    // Accept 1002, exclude the delegated help-desk administrator 2001.
    assert_eq!(
        setup.decide("1002", "accept", "Platform admin").await.0,
        StatusCode::OK
    );
    assert_eq!(
        setup
            .decide("2001", "exclude", "Help desk, no admin console")
            .await
            .0,
        StatusCode::OK
    );
    let (code, _) = setup
        .client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &setup.operator,
            Some(json!({"intervalHours": 24, "enabled": true})),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let receipt = setup.scheduled_run().await;
    assert_eq!(receipt["coverage"], "complete");
    assert_eq!(receipt["check"]["outcome"], "passed");
    // A scheduled run is not recorded in Activity under the consenting operator's name.
    assert_eq!(
        setup
            .count(
                "SELECT count(*) FROM access_events
                 WHERE workspace_id = $1 AND kind = 'google_workspace_collected'"
            )
            .await,
        1,
        "only the consent's collection"
    );

    // Scenario A: the excluded delegated admin becomes a super admin without 2-Step
    // Verification. The exclusion no longer covers it, so the check is not complete.
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("2001", without_2sv());
    let receipt = setup.scheduled_run().await;
    assert_ne!(receipt["coverage"], "complete");
    assert_ne!(receipt["check"]["outcome"], "passed");
    assert_eq!(
        receipt["differences"],
        json!([{"userId": "2001", "kind": "new"}])
    );
    let status = setup.status().await;
    let reopened = difference(&status, "2001");
    assert_eq!(reopened["kind"], "new");
    assert_eq!(reopened["cause"], "roles_changed");
    assert_eq!(reopened["decisions"][0]["decision"], "excluded");
    assert_eq!(
        reopened["decisions"][0]["reason"],
        "Help desk, no admin console"
    );
    assert_eq!(
        reopened["exclusion"]["reason"],
        "Help desk, no admin console"
    );
    assert_eq!(
        reopened["exclusion"]["excludedRoles"],
        json!({"superAdmin": false, "delegated": true, "viaGroup": false})
    );

    // Accepting it checks it again, and the failure shows.
    assert_eq!(
        setup.decide("2001", "accept", "Now a super admin").await.0,
        StatusCode::OK
    );
    let receipt = setup.scheduled_run().await;
    assert_eq!(receipt["coverage"], "complete");
    assert_eq!(receipt["check"]["outcome"], "failed");

    // Scenario B: 1002 loses the role, the operator excludes it, and it comes back as a super
    // admin without 2-Step Verification: a difference again.
    setup
        .directory
        .lock()
        .unwrap()
        .direct
        .retain(|id| id != "1002");
    let receipt = setup.scheduled_run().await;
    assert_eq!(
        receipt["differences"],
        json!([{"userId": "1002", "kind": "removed"}])
    );
    assert_eq!(
        setup
            .decide("1002", "exclude", "Left the admin team")
            .await
            .0,
        StatusCode::OK
    );
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("1002", without_2sv());
    setup.scheduled_run().await;
    let status = setup.status().await;
    assert_eq!(difference(&status, "1002")["kind"], "new");
    assert_eq!(difference(&status, "1002")["cause"], "returned");
    assert_eq!(
        difference(&status, "1002")["exclusion"]["reason"],
        "Left the admin team"
    );

    // An excluded account returns to the roster only by a decision with a reason.
    assert_eq!(
        setup.decide("1002", "exclude", "Contractor").await.0,
        StatusCode::OK
    );
    assert_eq!(
        setup.decide("1002", "exclude", "Again").await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        setup
            .decide("1002", "accept", "Back on the admin team")
            .await
            .0,
        StatusCode::OK
    );
    let status = setup.status().await;
    assert_eq!(entry(&status, "1002")["state"], "expected");

    // An accepted removal keeps the account as removed, with the reason, who and when.
    setup
        .directory
        .lock()
        .unwrap()
        .direct
        .retain(|id| id != "1002");
    setup.scheduled_run().await;
    assert_eq!(
        setup.decide("1002", "accept", "Offboarded").await.0,
        StatusCode::OK
    );
    let status = setup.status().await;
    let removed = entry(&status, "1002");
    assert_eq!(removed["state"], "removed");
    assert_eq!(removed["reason"], "Offboarded");
    assert_eq!(removed["decidedBy"]["id"], "owner");
    // The roster keeps every earlier decision of the account, newest first, each with its
    // reason, who decided and when.
    let earlier: Vec<(&str, &str)> = removed["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|decision| {
            assert_eq!(decision["decidedBy"]["id"], "owner");
            assert!(decision["decidedAt"].is_string());
            (
                decision["decision"].as_str().unwrap(),
                decision["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        earlier,
        [
            ("removed", "Offboarded"),
            ("returned", "Back on the admin team"),
            ("excluded", "Contractor"),
            ("excluded", "Left the admin team"),
            ("added", "Platform admin"),
        ]
    );

    // Every decision is kept, and Activity names the account and the decision.
    let decisions: Vec<(String, String)> = sqlx::query_as(
        "SELECT user_id, decision FROM google_roster_decisions WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(&setup.workspace)
    .fetch_all(&setup.pool)
    .await
    .unwrap();
    let decisions: Vec<(&str, &str)> = decisions
        .iter()
        .map(|(user, decision)| (user.as_str(), decision.as_str()))
        .collect();
    assert_eq!(
        decisions,
        [
            ("1002", "added"),
            ("2001", "excluded"),
            ("2001", "added"),
            ("1002", "excluded"),
            ("1002", "excluded"),
            ("1002", "returned"),
            ("1002", "removed"),
        ]
    );
    let (code, activity) = setup
        .client
        .send("GET", "/api/workspace/activity", &setup.operator, None)
        .await;
    assert_eq!(code, StatusCode::OK);
    let latest = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "google_roster_changed")
        .unwrap();
    assert_eq!(
        latest["googleAdministrator"],
        "admin-1002@northwind.example"
    );
    assert_eq!(latest["googleRosterDecision"], "removed");
    assert_eq!(latest["googleRosterReason"], "Offboarded");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_excluded_administrator_who_leaves_and_comes_back_or_gains_a_group_role_is_new_again() {
    let setup = setup(None).await;
    {
        let mut google = setup.directory.lock().unwrap();
        google.add_admin("1001", User::default());
        google.add_admin("2001", without_2sv());
    }
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        setup.decide("1001", "accept", "Owner").await.0,
        StatusCode::OK
    );
    assert_eq!(
        setup
            .decide("2001", "exclude", "Contractor, no console use")
            .await
            .0,
        StatusCode::OK
    );
    setup.enable_schedule().await;
    let receipt = setup.scheduled_run().await;
    assert_eq!(receipt["coverage"], "complete");
    assert_eq!(receipt["check"]["outcome"], "passed");

    // 2001 leaves discovery for one run, then comes back as the same super admin without
    // 2-Step Verification: the exclusion no longer covers it.
    setup
        .directory
        .lock()
        .unwrap()
        .direct
        .retain(|id| id != "2001");
    let receipt = setup.scheduled_run().await;
    assert_eq!(receipt["coverage"], "complete");
    setup.directory.lock().unwrap().direct.push("2001".into());
    let receipt = setup.scheduled_run().await;
    assert_ne!(receipt["coverage"], "complete");
    assert_ne!(receipt["check"]["outcome"], "passed");
    assert_eq!(
        receipt["differences"],
        json!([{"userId": "2001", "kind": "new"}])
    );
    let status = setup.status().await;
    let returned = difference(&status, "2001");
    assert_eq!(returned["cause"], "returned");
    assert_eq!(
        returned["exclusion"]["reason"],
        "Contractor, no console use"
    );
    assert_eq!(returned["decisions"][0]["decision"], "excluded");

    // Excluded again for the super admin role it holds directly, it then also holds that role
    // through a group: a role fact the exclusion did not cover.
    assert_eq!(
        setup
            .decide("2001", "exclude", "Contractor, still no console use")
            .await
            .0,
        StatusCode::OK
    );
    let receipt = setup.scheduled_run().await;
    assert_eq!(receipt["coverage"], "complete");
    setup.directory.lock().unwrap().group.push("2001".into());
    let receipt = setup.scheduled_run().await;
    assert_ne!(receipt["coverage"], "complete");
    assert_eq!(
        receipt["differences"],
        json!([{"userId": "2001", "kind": "new"}])
    );
    let status = setup.status().await;
    assert_eq!(difference(&status, "2001")["cause"], "roles_changed");
    assert_eq!(
        difference(&status, "2001")["administrator"]["viaGroup"],
        true
    );

    // An administrator Google reports for the first time after the roster was set up.
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("4001", User::default());
    setup.scheduled_run().await;
    let status = setup.status().await;
    assert_eq!(difference(&status, "4001")["kind"], "new");
    assert_eq!(difference(&status, "4001")["cause"], "became_administrator");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_operator_of_the_workspace_disconnects_google_from_the_connectors_screen() {
    let setup = setup(None).await;
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("1001", User::default());
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    setup.enable_schedule().await;
    let app = setup.client.app.clone();
    let other = access::random_token().unwrap()[..32].to_owned();
    let refused = [
        (
            sign_in(
                &setup.pool,
                &app,
                &setup.workspace,
                "auditor",
                Role::Reviewer,
            )
            .await,
            StatusCode::FORBIDDEN,
        ),
        (
            sign_in(
                &setup.pool,
                &app,
                &setup.workspace,
                "pentester",
                Role::Tester,
            )
            .await,
            StatusCode::FORBIDDEN,
        ),
        (
            sign_in(
                &setup.pool,
                &app,
                &setup.workspace,
                "staff",
                Role::Participant,
            )
            .await,
            StatusCode::FORBIDDEN,
        ),
        (
            sign_in(&setup.pool, &app, &other, "owner", Role::Operator).await,
            StatusCode::NOT_FOUND,
        ),
        (String::new(), StatusCode::UNAUTHORIZED),
    ];
    for (cookie, expected) in &refused {
        let (code, _) = setup
            .client
            .send("POST", &format!("{INVENTORY}/disconnect"), cookie, None)
            .await;
        assert_eq!(code, *expected);
        assert_eq!(setup.grants().await, 1);
        assert_eq!(setup.revoke_calls(), 0);
        assert!(!setup.inventory_disconnected().await);
        assert_eq!(setup.status().await["schedule"]["enabled"], true);
    }
}

/// The optional scope is asked for and the apps are read only when the administrator turns it on.
/// Only vendors the starter catalog knows are kept, under its name, and never a person; a refused read keeps them and
/// changes neither the missing scopes nor the health.
async fn vendor_apps_are_read_only_once_turned_on(setup: &Setup) {
    // The first disconnect turned the schedule off.
    setup.enable_schedule().await;
    let before = setup.status().await;
    assert_eq!(before["suggestsVendors"], false);
    {
        let mut google = setup.directory.lock().unwrap();
        assert!(!google.requests.contains(&"approved_apps".to_owned()));
        google.approved_apps = ["Slack (Robin Approver)", "Robin Approver's notes", "Notion"]
            .map(str::to_owned)
            .into();
        google.consent_scopes.push(signed_in_apps::SCOPE.to_owned());
    }
    let scopes = format!("{} {}", SCOPES.join(" "), signed_in_apps::SCOPE);
    let consent = setup
        .client
        .start_consent_asking(
            &setup.operator,
            Some(json!({"suggestVendors": true})),
            &scopes,
        )
        .await;
    let (code, _) = setup
        .client
        .complete_consent(&setup.operator, &consent)
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(setup.vendor_apps().await, ["Notion", "Slack"]);
    let on = setup.status().await;
    assert_eq!(on["suggestsVendors"], true);
    assert_eq!(on["missingScopes"], before["missingScopes"]);

    setup.directory.lock().unwrap().approved_apps_refusal = Some(StatusCode::FORBIDDEN);
    setup.scheduled_run().await;
    assert_eq!(setup.vendor_apps().await, ["Notion", "Slack"]);
    assert_eq!(setup.status().await["health"], on["health"]);
    let seen = String::from_utf8_lossy(&setup.client.seen.0.lock().unwrap()).into_owned();
    assert!(!seen.contains(APPROVED_BY));

    // A consent without it stops the reading and removes what was read.
    setup
        .directory
        .lock()
        .unwrap()
        .consent_scopes
        .retain(|scope| scope != signed_in_apps::SCOPE);
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    assert!(setup.vendor_apps().await.is_empty());
    assert_eq!(setup.status().await["suggestsVendors"], false);

    // Turned on again, so that the disconnect has something to delete.
    {
        let mut google = setup.directory.lock().unwrap();
        google.approved_apps_refusal = None;
        google.consent_scopes.push(signed_in_apps::SCOPE.to_owned());
    }
    setup.scheduled_run().await;
    assert_eq!(setup.vendor_apps().await, ["Notion", "Slack"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnecting_from_either_screen_revokes_and_deletes_the_token() {
    let setup = setup(None).await;
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("1001", User::default());
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = setup
        .client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &setup.operator,
            Some(json!({"intervalHours": 24, "enabled": true})),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(setup.grants().await, 1);

    // From the Connectors screen.
    let (code, body) = setup
        .client
        .send(
            "POST",
            &format!("{INVENTORY}/disconnect"),
            &setup.operator,
            None,
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(setup.grants().await, 0);
    let revoked = setup.directory.lock().unwrap().revoked.clone();
    assert_eq!(revoked.len(), 1);
    assert!(revoked[0].starts_with(REFRESH));
    assert!(setup.inventory_disconnected().await);
    let status = setup.status().await;
    assert_eq!(status["schedule"]["enabled"], false);

    // From the Google Workspace screen, after reconnecting.
    let (code, _) = setup
        .client
        .send(
            "POST",
            &format!("{INVENTORY}/reconnect"),
            &setup.operator,
            None,
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(setup.grants().await, 1);
    vendor_apps_are_read_only_once_turned_on(&setup).await;
    let (code, body) = setup
        .client
        .send("POST", &format!("{BASE}/disconnect"), &setup.operator, None)
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["revokedAtGoogle"], true);
    assert_eq!(setup.grants().await, 0);
    assert_eq!(setup.directory.lock().unwrap().revoked.len(), 2);
    assert!(setup.inventory_disconnected().await);
    assert_eq!(
        setup
            .count(
                "SELECT count(*) FROM access_events
                 WHERE workspace_id = $1 AND kind = 'google_workspace_disconnected'"
            )
            .await,
        2
    );
    assert!(setup.vendor_apps().await.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_revocation_google_does_not_answer_still_deletes_the_token() {
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unreachable = format!("http://{}/revoke", closed.local_addr().unwrap());
    drop(closed);
    let setup = setup(Some(unreachable)).await;
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("1001", User::default());
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    let (code, body) = setup
        .client
        .send("POST", &format!("{BASE}/disconnect"), &setup.operator, None)
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["revokedAtGoogle"], false);
    assert!(body["status"]["grant"].is_null());
    assert_eq!(setup.grants().await, 0);
    assert!(setup.inventory_disconnected().await);
    assert_eq!(
        setup
            .count(
                "SELECT count(*) FROM access_events
                 WHERE workspace_id = $1 AND kind = 'google_workspace_disconnected'"
            )
            .await,
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_refused_token_keeps_the_schedule_recording_insufficient_evidence() {
    let setup = setup(None).await;
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("1001", User::default());
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        setup.decide("1001", "accept", "Owner").await.0,
        StatusCode::OK
    );
    async fn cadence(client: &Client, operator: &str) -> Value {
        let rule = crate::connector_contract::google::ADMIN_RULE.id;
        let (code, detail) = client
            .send("GET", &format!("/api/test-catalog/{rule}"), operator, None)
            .await;
        assert_eq!(code, StatusCode::OK, "{detail}");
        detail["entry"]["cadence"].clone()
    }
    let schedule = &setup.status().await["schedule"];
    assert_eq!(schedule["enabled"], true);
    assert_eq!(
        schedule["intervalHours"],
        crate::connector_contract::schedule::FIRST_INTERVAL_HOURS
    );
    assert!(schedule["nextRunAt"].is_string());
    assert_eq!(
        cadence(&setup.client, &setup.operator).await,
        json!({"kind": "scheduled", "intervalHours": schedule["intervalHours"]})
    );
    let unsealed = Client {
        app: crate::app(setup.state.clone(), Path::new("unused")).layer(axum::Extension(
            Config::fixture(setup.workspace.clone(), setup.config.secret_file()),
        )),
        seen: Seen::default(),
    };
    assert_eq!(
        cadence(&unsealed, &setup.operator).await,
        json!({"kind": "on_request"})
    );

    // Before automatic scheduling, Run again left a disabled row after the claim finished.
    sqlx::query(
        "UPDATE google_workspace_schedules SET enabled = false, claim_fence = claim_fence + 1
         WHERE workspace_id = $1",
    )
    .bind(&setup.workspace)
    .execute(&setup.pool)
    .await
    .unwrap();
    google_schedule::schedule_existing(&setup.pool, &setup.config)
        .await
        .unwrap();
    // A token the server can't open, as with the wrong encryption secret after a restore, is kept
    // and works again once it opens.
    let flip_sealed_token = || async {
        sqlx::query(
            "UPDATE google_workspace_grants
             SET sealed_refresh_token = set_byte(sealed_refresh_token, 20,
                                                 get_byte(sealed_refresh_token, 20) # 1)
             WHERE workspace_id = $1",
        )
        .bind(&setup.workspace)
        .execute(&setup.pool)
        .await
        .unwrap();
    };
    flip_sealed_token().await;
    let receipt = setup.scheduled_run().await;
    assert_eq!(receipt["check"]["outcome"], "insufficient_evidence");
    assert_eq!(setup.status().await["health"], "revoked");
    assert_eq!(setup.grants().await, 1);
    flip_sealed_token().await;
    let receipt = setup.scheduled_run().await;
    assert_ne!(receipt["check"]["outcome"], "insufficient_evidence");
    setup.directory.lock().unwrap().valid_refresh = None;
    for _ in 0..2 {
        let receipt = setup.scheduled_run().await;
        assert_eq!(receipt["check"]["outcome"], "insufficient_evidence");
    }
    let status = setup.status().await;
    assert_eq!(status["health"], "revoked");
    assert!(status["grant"].is_null());
    assert_eq!(status["schedule"]["enabled"], true);
    assert_eq!(
        cadence(&setup.client, &setup.operator).await,
        json!({"kind": "on_request"})
    );

    // Only an operator turns it off, and Activity records it; turning it on again needs a new
    // consent.
    let schedule_events = || {
        setup.count(
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'google_schedule_configured'",
        )
    };
    let before = schedule_events().await;
    let (code, body) = setup
        .client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &setup.operator,
            Some(json!({"intervalHours": 24, "enabled": false})),
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["schedule"]["enabled"], false);
    assert_eq!(schedule_events().await, before + 1);
    let (code, body) = setup
        .client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &setup.operator,
            Some(json!({"intervalHours": 24, "enabled": true})),
        )
        .await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(body["error"], "google_not_connected");
    let (code, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(code, StatusCode::OK);
    google_schedule::schedule_existing(&setup.pool, &setup.config)
        .await
        .unwrap();
    assert_eq!(setup.status().await["schedule"]["enabled"], false);
    setup.enable_schedule().await;
    assert_eq!(setup.status().await["schedule"]["enabled"], true);
    assert_eq!(schedule_events().await, before + 2);
}
