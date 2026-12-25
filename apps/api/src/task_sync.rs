//! Deployment-owned links. A provider identity is never a grant.
//!
//! The configuration comes from the server's JSON file when
//! `OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE` names one, and otherwise from what an administrator
//! saved in the app ([`settings`]), which the worker reads again every minute and after a save.
use crate::{
    AppState,
    access::{self, Member},
    route_guard,
};
use axum::{
    Extension,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

pub(crate) mod settings;
mod slack;
mod tracker;
#[cfg(test)]
pub(crate) use tracker::tests;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    workspace: String,
    slack: Option<Slack>,
    linear: Option<Tracker>,
    asana: Option<Tracker>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slack {
    team: String,
    secret: String,
    users: HashMap<String, String>,
    #[serde(skip)]
    saved_by: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tracker {
    token: String,
    secret: String,
    users: HashMap<String, String>,
    links: Vec<Link>,
    open: Option<String>,
    done: Option<String>,
    #[serde(skip)]
    saved_by: Option<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Link {
    remote: String,
    kind: String,
    id: i64,
}

fn valid_users(users: &HashMap<String, String>) -> bool {
    !users.is_empty()
        && users
            .iter()
            .all(|(key, id)| !key.is_empty() && crate::valid_id(id))
        && users.values().collect::<HashSet<_>>().len() == users.len()
}
impl Config {
    fn valid(&self) -> bool {
        self.holds(false)
    }
    /// `unmapped` also admits a provider nobody is mapped to yet: the app saves the connection
    /// before its first person, and the integration starts once someone is mapped.
    fn holds(&self, unmapped: bool) -> bool {
        let valid_users =
            |users: &HashMap<String, String>| (unmapped && users.is_empty()) || valid_users(users);
        crate::valid_id(&self.workspace)
            && self.workspace != access::DEMO_WORKSPACE
            && self.workspace != access::WORKSPACE
            && self
                .slack
                .as_ref()
                .is_none_or(|s| !s.team.is_empty() && s.secret.len() >= 16 && valid_users(&s.users))
            && self.linear.as_ref().is_none_or(|t| {
                t.open.as_deref().is_some_and(|s| !s.is_empty())
                    && t.done.as_deref().is_some_and(|s| !s.is_empty())
                    && t.open != t.done
            })
            && [&self.linear, &self.asana].into_iter().flatten().all(|t| {
                let mut remote = HashSet::new();
                let mut local = HashSet::new();
                !t.token.is_empty()
                    && t.secret.len() >= 16
                    && valid_users(&t.users)
                    && t.links.iter().all(|l| {
                        matches!(l.kind.as_str(), "task" | "action")
                            && l.id > 0
                            && !l.remote.is_empty()
                            && l.remote
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            && remote.insert(&l.remote)
                            && local.insert((&l.kind, l.id))
                    })
            })
    }
}

/// The configuration deliveries and the worker use now, and whether the server's file set it.
struct Live {
    config: Option<Arc<Config>>,
    file: bool,
}
static LIVE: RwLock<Live> = RwLock::new(Live {
    config: None,
    file: false,
});

fn live() -> Option<Arc<Config>> {
    LIVE.read()
        .unwrap_or_else(PoisonError::into_inner)
        .config
        .clone()
}
/// True when the server's file is the only source and the app cannot change the set-up.
fn from_file() -> bool {
    LIVE.read().unwrap_or_else(PoisonError::into_inner).file
}
fn install(config: Option<Config>, file: bool) {
    *LIVE.write().unwrap_or_else(PoisonError::into_inner) = Live {
        config: config.map(Arc::new),
        file,
    };
}

/// Reads what an administrator saved in the app again. A failed read keeps the last one.
async fn refresh(state: &AppState) {
    // One read and install at a time, so an older read can never replace a newer one.
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    if from_file() {
        return;
    }
    let _turn = TURN.lock().await;
    match settings::load(state).await {
        Ok(config) => install(config, false),
        Err(_) => tracing::warn!("Task sync configuration could not be read"),
    }
}

pub(super) fn start(state: &AppState) -> Option<tokio::task::JoinHandle<()>> {
    if state.access.public_demo || state.access.read_only || state.access.approval_example {
        return None;
    }
    let file = crate::config::environment_os("OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE");
    if let Some(path) = &file {
        let config = std::fs::read(path)
            .ok()
            .and_then(|v| serde_json::from_slice::<Config>(&v).ok())
            .filter(Config::valid);
        let usable = config.is_some();
        install(config, true);
        if !usable {
            tracing::warn!("Task sync disabled: invalid configuration");
            return None;
        }
    }
    let state = state.clone();
    Some(tokio::spawn(async move {
        loop {
            refresh(&state).await;
            if let Some(config) = live() {
                tracker::publish(&state, &config).await;
                if sqlx::query(
                    "DELETE FROM task_sync_receipts WHERE workspace_id=$1 AND received_at < now()-interval '2 days'",
                )
                .bind(&config.workspace)
                .execute(&state.pool)
                .await
                .is_err()
                {
                    tracing::warn!("Task sync receipt cleanup failed");
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }))
}

/// Provider callbacks have no browser session. Enforce the same deployment
/// boundary on each side of a network call and on Slack commands.
async fn begin(state: &AppState, workspace: &str) -> Result<Tx<'static>> {
    let mut tx = state.pool.begin().await?;
    if state.access.multi_workspace {
        open_compliance_core::platform::require_active(&mut tx, workspace)
            .await
            .map_err(|_| "workspace unavailable")?;
    }
    access::require_current_sign_in(&mut tx, &state.access)
        .await
        .map_err(|_| "policy changed")?;
    if crate::installation_identity::is_paused_held(&mut tx).await? {
        return Err("collection paused".into());
    }
    Ok(tx)
}

async fn member(db: &mut PgConnection, workspace: &str, id: &str) -> Result<Member> {
    sqlx::query("SELECT 1 FROM workspace_members WHERE workspace_id=$1 AND member_id=$2 FOR SHARE")
        .bind(workspace)
        .bind(id)
        .fetch_one(&mut *db)
        .await?;
    let actor = sqlx::query_as::<_, Member>(
        "SELECT * FROM effective_workspace_members WHERE workspace_id=$1 AND member_id=$2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_one(&mut *db)
    .await?;
    if access::ended::has_ended(db, workspace, id).await? {
        return Err("expired".into());
    }
    Ok(actor)
}
/// The member a provider user is mapped to. `saved_by` is the member who saved the mapping, unless
/// the server's file or a holder of the Administrator preset set it: they map only members they may
/// manage. Both are read as they are now, because either may have gained or lost rights since.
async fn mapped_member(
    db: &mut PgConnection,
    workspace: &str,
    id: &str,
    saved_by: Option<&str>,
) -> Result<Member> {
    let mapped = member(db, workspace, id).await?;
    if let Some(saved_by) = saved_by
        && !member(db, workspace, saved_by).await?.may_manage(&mapped)
    {
        return Err("mapped member has more rights".into());
    }
    Ok(mapped)
}
async fn activity(
    db: &mut PgConnection,
    w: &str,
    actor: &str,
    kind: &str,
    record: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO access_events(workspace_id,member_id,kind,sync_record) VALUES($1,$2,$3,$4)",
    )
    .bind(w)
    .bind(actor)
    .bind(kind)
    .bind(record)
    .execute(db)
    .await?;
    Ok(())
}
async fn claim(db: &mut PgConnection, w: &str, key: &str) -> Result<bool> {
    Ok(sqlx::query(
        "INSERT INTO task_sync_receipts(workspace_id,digest) VALUES($1,$2) ON CONFLICT DO NOTHING",
    )
    .bind(w)
    .bind(Sha256::digest(key.as_bytes()).to_vec())
    .execute(db)
    .await?
    .rows_affected()
        == 1)
}
fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}
fn verified(secret: &str, prefix: &str, body: &[u8], signature: &str) -> bool {
    if signature.len() != 64
        || !signature
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return false;
    }
    let mut bytes = [0; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        let Ok(v) = u8::from_str_radix(&signature[i * 2..i * 2 + 2], 16) else {
            return false;
        };
        *b = v;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, &[prefix.as_bytes(), body].concat(), &bytes).is_ok()
}
fn recent(seconds: i64) -> bool {
    Utc::now().timestamp().abs_diff(seconds) <= 300
}

#[utoipa::path(post,path="/api/task-sync/{provider}",params(("provider"=String,Path,description="linear, asana or slack")),
 responses((status=200,description="Provider delivery processed"),(status=401,description="Invalid signature or timestamp"),(status=404,description="Integration disabled"),(status=503,description="Retry delivery")))]
pub(crate) async fn receive(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(c) = config.map(|Extension(c)| c).or_else(live) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let deny = StatusCode::UNAUTHORIZED.into_response();
    let w = &c.workspace;
    if provider == "slack" {
        let Some(s) = &c.slack else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some(ts) = header(&headers, "x-slack-request-timestamp") else {
            return deny;
        };
        let Some(sig) = header(&headers, "x-slack-signature").and_then(|s| s.strip_prefix("v0="))
        else {
            return deny;
        };
        if !ts.parse().is_ok_and(recent) || !verified(&s.secret, &format!("v0:{ts}:"), &body, sig) {
            return deny;
        }
        return slack::command(&state, w, s, &body, sig)
            .await
            .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response());
    }
    let (t, name) = match provider.as_str() {
        "linear" => (&c.linear, "linear-signature"),
        "asana" => (&c.asana, "x-hook-signature"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let Some(t) = t else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if provider == "asana"
        && let Some(challenge) = headers.get("x-hook-secret")
    {
        // Reflect only the handshake. It cannot replace the operator-pinned secret.
        return ([("x-hook-secret", challenge.clone())], "").into_response();
    }
    if !header(&headers, name).is_some_and(|sig| verified(&t.secret, "", &body, sig)) {
        return deny;
    }
    let Ok(payload) = serde_json::from_slice(&body) else {
        return deny;
    };
    match tracker::receive(&state, w, &provider, t, payload).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
