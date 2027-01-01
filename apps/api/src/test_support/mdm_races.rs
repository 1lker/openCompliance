//! Shared PostgreSQL concurrency harness proving environment-configured MDMs serialize first-ever
//! disconnect against run commit and fence pre-disconnect claims across disconnect and reconnect.

use std::{future::Future, path::PathBuf, sync::Arc, time::Duration};

use axum::{Extension, Router, http::StatusCode};
use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    connector_contract::Provider, connector_inventory, device_roster, token_account,
};
use open_compliance_entra::entra::Credentials;
use serde_json::json;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use url::Url;

use crate::{
    access::{self, Role},
    intune, jamf_pro, kandji, rippling,
    test_catalog::tests::{app, post, sign_in},
};

/// Provider configuration for [`assert_mdm_disconnect_serializes_and_fences_runs`].
#[derive(Clone)]
pub(crate) enum MdmRaceTarget {
    Kandji(Url, PathBuf),
    Intune(reqwest::Client, PathBuf),
    JamfPro(Url, PathBuf),
    Rippling(Url, PathBuf),
}

enum MdmClaim {
    Kandji(token_account::Claim),
    Intune(intune::Claim),
    JamfPro(jamf_pro::Claim),
    Rippling(token_account::Claim),
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Recorded,
    Disconnected,
}

type RunResult = Result<Outcome, String>;

fn intune_config(ws: &str, file: PathBuf) -> Arc<intune::Config> {
    let creds = Credentials::ClientSecret {
        client_id: intune::test_support::CLIENT_ID.to_owned(),
        file,
    };
    intune::Config::fixture(ws, intune::test_support::TENANT_ID, creds)
}

/// The claims of the connectors whose schedule their shared part keeps.
mod shared_claims {
    use super::*;

    pub(super) async fn claim_due<A: token_account::TokenAccount>(
        pool: &PgPool,
        ws: &str,
    ) -> Result<Option<token_account::Claim>, sqlx::Error> {
        token_account::claim_due::<A>(pool, Some(ws)).await
    }

    pub(super) async fn claim_now<A: token_account::TokenAccount>(
        connection: &mut sqlx::PgConnection,
        ws: &str,
    ) -> Result<Option<token_account::Claim>, sqlx::Error> {
        token_account::claim_now::<A>(connection, ws).await
    }
}

macro_rules! dispatch_claim {
    ($target:expr, $method:ident, $db:expr, $ws:expr) => {{
        type T = MdmRaceTarget;
        type C = MdmClaim;
        match $target {
            T::Kandji(..) => shared_claims::$method::<kandji::Config>($db, $ws)
                .await
                .unwrap()
                .map(C::Kandji),
            T::Intune(..) => intune::$method($db, $ws).await.unwrap().map(C::Intune),
            T::JamfPro(..) => jamf_pro::$method($db, $ws).await.unwrap().map(C::JamfPro),
            T::Rippling(..) => shared_claims::$method::<rippling::Config>($db, $ws)
                .await
                .unwrap()
                .map(C::Rippling),
        }
    }};
}

impl MdmRaceTarget {
    fn provider(&self) -> Provider {
        match self {
            Self::Kandji(..) => Provider::Kandji,
            Self::Intune(..) => Provider::Intune,
            Self::JamfPro(..) => Provider::JamfPro,
            Self::Rippling(..) => Provider::Rippling,
        }
    }

    fn router_for(&self, pool: &PgPool, ws: &str) -> Router {
        type T = MdmRaceTarget;
        let b = app(pool, None);
        match self.clone() {
            T::Kandji(o, p) => b.layer(Extension(kandji::Connector::of(
                kandji::Config::with_origin_for_test(ws, o, p),
            ))),
            T::Intune(_, p) => b.layer(Extension(intune_config(ws, p))),
            T::JamfPro(o, p) => b.layer(Extension(jamf_pro::Config::fixture(ws, o, p))),
            T::Rippling(o, p) => b.layer(Extension(rippling::Connector::of(
                rippling::Config::fixture(ws, o, p),
            ))),
        }
    }

    async fn run(self, pool: PgPool, ws: String, claim: MdmClaim, manual: bool) -> RunResult {
        let member = manual.then_some("priya");
        fn pick<T>(cond: bool, a: T, b: T) -> T {
            if cond { a } else { b }
        }
        macro_rules! go {
            ($k:ident, $r:expr) => {
                match $r.await {
                    Ok(_) => Ok(Outcome::Recorded),
                    Err($k::RunError::Disconnected) => Ok(Outcome::Disconnected),
                    Err(err) => Err(format!("{err:?}")),
                }
            };
            ($k:ident, $ctor:ident, $o:expr, $p:expr, $c:expr) => {{
                let (cfg, dl) = ($k::Config::$ctor(&ws, $o, $p), $k::deadline());
                let t = pick(manual, $k::Trigger::Manual, $k::Trigger::Scheduled);
                go!($k, $k::run(&pool, &cfg, &$c, dl, t, member))
            }};
        }
        type C = MdmClaim;
        match (self, claim) {
            (Self::Kandji(o, p), C::Kandji(c)) => go!(kandji, with_origin_for_test, o, p, c),
            (Self::JamfPro(o, p), C::JamfPro(c)) => go!(jamf_pro, fixture, o, p, c),
            (Self::Rippling(o, p), C::Rippling(c)) => go!(rippling, fixture, o, p, c),
            (Self::Intune(cli, p), C::Intune(c)) => {
                let (cfg, dl) = (intune_config(&ws, p), intune::deadline());
                let t = pick(manual, intune::Trigger::Manual, intune::Trigger::Scheduled);
                let run = intune::run_with_client(&pool, &cfg, &cli, &c, dl, t, member);
                go!(intune, run)
            }
            _ => unreachable!("claim variant must match target variant"),
        }
    }
}

const TX_WAIT_SQL: &str = "SELECT EXISTS (SELECT 1 FROM pg_locks h JOIN pg_locks w
    ON w.locktype = h.locktype AND w.transactionid = h.transactionid
    WHERE h.pid = $1 AND h.locktype = 'transactionid' AND h.granted AND NOT w.granted)";

const ROSTER_WAIT_SQL: &str = "SELECT EXISTS (SELECT 1 FROM pg_locks w,
    LATERAL (SELECT hashtextextended(
        jsonb_build_array('device-roster'::text, $1::text, $2::text)::text, 0) AS k) l
    WHERE w.locktype = 'advisory' AND NOT w.granted
      AND w.database = (SELECT oid FROM pg_database WHERE datname = current_database())
      AND w.classid = ((l.k >> 32) & 4294967295)::oid AND w.objid = (l.k & 4294967295)::oid)";

struct RaceWorkspace<'a> {
    pool: &'a PgPool,
    target: &'a MdmRaceTarget,
    slug: &'static str,
    ws: String,
    deployment: Router,
    operator: String,
}

impl<'a> RaceWorkspace<'a> {
    async fn start<F, Fut>(pool: &'a PgPool, target: &'a MdmRaceTarget, seed: &F) -> Self
    where
        F: Fn(PgPool, String) -> Fut,
        Fut: Future<Output = ()>,
    {
        let ws = access::random_token().unwrap();
        let deployment = target.router_for(pool, &ws);
        let operator = sign_in(pool, &deployment, &ws, "priya", Role::Operator).await;
        seed(pool.clone(), ws.clone()).await;
        Self {
            pool,
            target,
            slug: target.provider().as_str(),
            ws,
            deployment,
            operator,
        }
    }

    async fn inventory(&self, action: &str) {
        let path = format!("/api/connectors/inventory/{}/{action}", self.slug);
        let (status, reply) = post(&self.deployment, &path, &self.operator, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
    }

    async fn count(&self, table: &str, filter: Option<(&str, &str)>) -> i64 {
        let extra = filter.map_or(String::new(), |(col, _)| format!(" AND {col} = $2"));
        let sql = format!("SELECT count(*) FROM {table} WHERE workspace_id = $1{extra}");
        let mut q = sqlx::query_scalar(sqlx::AssertSqlSafe(&sql[..])).bind(&self.ws);
        if let Some((_, val)) = filter {
            q = q.bind(val);
        }
        q.fetch_one(self.pool).await.unwrap()
    }

    async fn count_provider(&self, table: &str) -> i64 {
        self.count(table, Some(("provider", self.slug))).await
    }

    async fn claim_now(&self) -> MdmClaim {
        let mut tx = self.pool.begin().await.unwrap();
        let claim = dispatch_claim!(self.target, claim_now, &mut *tx, &self.ws);
        tx.commit().await.unwrap();
        claim.expect("manual claim must succeed")
    }

    async fn claim_due(&self) -> Option<MdmClaim> {
        dispatch_claim!(self.target, claim_due, self.pool, &self.ws)
    }

    fn spawn_run(&self, claim: MdmClaim, manual: bool) -> JoinHandle<RunResult> {
        let (target, pool, ws) = (self.target.clone(), self.pool.clone(), self.ws.clone());
        tokio::spawn(target.run(pool, ws, claim, manual))
    }

    async fn wait_lock<T>(&self, task: &JoinHandle<T>, pid: Option<i32>) -> bool {
        for _ in 0..200 {
            let q = match pid {
                Some(pid) => sqlx::query_scalar(TX_WAIT_SQL).bind(pid),
                None => sqlx::query_scalar(ROSTER_WAIT_SQL)
                    .bind(&self.ws)
                    .bind(self.slug),
            };
            let waited: bool = q.fetch_one(self.pool).await.unwrap();
            if waited || task.is_finished() {
                return waited;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("task neither waited on lock nor finished");
    }

    async fn backdate_schedule(&self) {
        let sql = format!(
            "UPDATE {}_check_schedules SET next_due_at = now() - interval '1 minute'
             WHERE workspace_id = $1",
            self.slug
        );
        let q = sqlx::query(sqlx::AssertSqlSafe(&sql[..])).bind(&self.ws);
        q.execute(self.pool).await.unwrap();
    }

    async fn schedule_state(&self) -> (bool, Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
        let sql = format!(
            "SELECT enabled, next_due_at, lease_until
             FROM {}_check_schedules WHERE workspace_id = $1",
            self.slug
        );
        let q = sqlx::query_as(sqlx::AssertSqlSafe(&sql[..])).bind(&self.ws);
        q.fetch_one(self.pool).await.unwrap()
    }

    async fn assert_no_roster(&self) {
        let rows = self.count_provider("device_rosters").await;
        assert_eq!(rows, 0, "stale {} roster", self.slug);
        let mut conn = self.pool.acquire().await.unwrap();
        let latest = device_roster::latest(&mut conn, &self.ws).await.unwrap();
        assert!(latest.is_none());
    }

    async fn assert_stored_nothing(&self) {
        let (runs, kind) = (
            format!("{}_runs", self.slug),
            format!("{}_collected", self.slug),
        );
        let rosters = self.count_provider("device_rosters").await;
        assert_eq!(rosters, 0, "device_rosters");
        let events = self.count("access_events", Some(("kind", &kind))).await;
        assert_eq!(events, 0, "access_events");
        for table in [
            runs.as_str(),
            "connector_check_records",
            "connector_health_events",
        ] {
            assert_eq!(self.count(table, None).await, 0, "{table}");
        }
        if self.target.provider() == Provider::Rippling {
            assert_eq!(self.count("hr_rosters", None).await, 0, "hr_rosters");
        }
        let (_, _, lease) = self.schedule_state().await;
        assert!(lease.is_none(), "{} lease kept", self.slug);
    }

    async fn assert_fenced_abort(&self, claim: MdmClaim, manual: bool) {
        self.inventory("disconnect").await;
        self.inventory("reconnect").await;
        let out = self.spawn_run(claim, manual).await.unwrap();
        assert_eq!(out, Ok(Outcome::Disconnected));
        self.assert_stored_nothing().await;
    }
}

/// Proves an environment-configured MDM serializes first-ever disconnect against run commit
/// (Race A1/A2) and fences pre-disconnect claims across disconnect and reconnect (Race B1/B2).
pub(crate) async fn assert_mdm_disconnect_serializes_and_fences_runs<F, Fut>(
    pool: PgPool,
    target: MdmRaceTarget,
    seed_settings: F,
) where
    F: Fn(PgPool, String) -> Fut,
    Fut: Future<Output = ()>,
{
    let provider = target.provider();
    let slug = provider.as_str();

    // Race A1: first-ever disconnect vs in-flight run commit paused on lock_claim before write_run.
    let r = RaceWorkspace::start(&pool, &target, &seed_settings).await;
    assert_eq!(r.count_provider("connector_inventory").await, 0);
    let claim = r.claim_now().await;
    let mut hold = pool.begin().await.unwrap();
    let hold_sql = format!(
        "SELECT pg_backend_pid() FROM {slug}_check_schedules WHERE workspace_id = $1 FOR UPDATE"
    );
    let q = sqlx::query_scalar(sqlx::AssertSqlSafe(&hold_sql[..])).bind(&r.ws);
    let hold_pid: i32 = q.fetch_one(&mut *hold).await.unwrap();
    let commit_task = r.spawn_run(claim, true);
    r.wait_lock(&commit_task, Some(hold_pid)).await;
    assert!(!commit_task.is_finished(), "{slug} exited early");
    let path = format!("/api/connectors/inventory/{slug}/disconnect");
    let (router, op) = (r.deployment.clone(), r.operator.clone());
    let disc = tokio::spawn(async move { post(&router, &path, &op, json!({})).await });
    let disc_waited = r.wait_lock(&disc, None).await;
    hold.rollback().await.unwrap();
    let (disc_status, disc_body) = disc.await.unwrap();
    assert_eq!(disc_status, StatusCode::OK, "{disc_body}");
    assert_eq!(commit_task.await.unwrap(), Ok(Outcome::Recorded));
    r.assert_no_roster().await;
    assert!(disc_waited, "{slug} did not wait on roster lock");
    r.inventory("reconnect").await;
    r.assert_no_roster().await;

    // Race A2: uncommitted first-ever disconnect enters first vs concurrent run commit.
    let r = RaceWorkspace::start(&pool, &target, &seed_settings).await;
    assert_eq!(r.count_provider("connector_inventory").await, 0);
    let claim = r.claim_now().await;
    use connector_inventory::store as inv;
    let mut tx = pool.begin().await.unwrap();
    let (ws, p, scopes) = (&r.ws, provider, [slug.to_owned()]);
    device_roster::lock(&mut tx, ws, p).await.unwrap();
    inv::lock(&mut tx, ws, p, &scopes, "priya").await.unwrap();
    inv::set_connected(&mut tx, ws, p, false, "priya")
        .await
        .unwrap();
    device_roster::remove(&mut tx, ws, p).await.unwrap();
    let commit_task = r.spawn_run(claim, true);
    let run_waited = r.wait_lock(&commit_task, None).await;
    tx.commit().await.unwrap();
    assert_eq!(commit_task.await.unwrap(), Ok(Outcome::Disconnected));
    r.assert_stored_nothing().await;
    assert!(run_waited, "{slug} did not wait on roster lock");

    // Race B: disconnect -> reconnect while claimed (B1 claim_now, B2 claim_due), non-vacuous
    // disconnected claim_due == None, and post-reconnect recovery.
    let r = RaceWorkspace::start(&pool, &target, &seed_settings).await;
    r.inventory("disconnect").await;
    r.inventory("reconnect").await;
    assert_eq!(r.count_provider("connector_inventory").await, 1);
    r.assert_fenced_abort(r.claim_now().await, true).await;
    let schedule_path = format!("/api/connectors/{}/schedule", slug.replace('_', "-"));
    let body = json!({
        "workspaceId": r.ws, "memberId": "priya", "intervalHours": 1, "enabled": true
    });
    let (status, reply) = post(&r.deployment, &schedule_path, &r.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    r.backdate_schedule().await;
    let claim_b2 = r.claim_due().await.expect("due schedule must claim");
    r.assert_fenced_abort(claim_b2, false).await;

    // Non-vacuous disconnected claim_due == None (enabled, due, unleased, unchanged).
    r.inventory("disconnect").await;
    r.backdate_schedule().await;
    let (enabled, due_before, lease_before) = r.schedule_state().await;
    assert!(enabled && due_before.is_some() && lease_before.is_none());
    assert!(r.claim_due().await.is_none());
    assert_eq!(r.schedule_state().await, (true, due_before, None));
    r.inventory("reconnect").await;
    let fresh = r.claim_due().await.expect("reconnected schedule");
    let out = r.spawn_run(fresh, false).await.unwrap();
    assert_eq!(out, Ok(Outcome::Recorded));
    assert_eq!(r.count_provider("device_rosters").await, 1);
    assert_eq!(r.count(&format!("{slug}_runs"), None).await, 1);
}
