//! Contract tests on recorded Slack responses. No test calls Slack.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::post,
};
use chrono::{Duration, Utc};
use open_compliance_connectors::{
    hr_roster::{Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};
use serde_json::{Value, json};
use tokio::{sync::Notify, time::Instant};
use url::Url;

use crate::{
    access::AccessPolicy,
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, Provider, portable},
    server_secret::EncryptionSecret,
    slack_connector::{
        ClientSecret, Config, Install, TokenSeal,
        client::{self, AdminListing, Listing, Slack, SlackError, UserToken},
        rules::{
            ADMIN_USERS_READ, ENTERPRISE_SCOPES, LEAVER_GRACE_DAYS, LEAVERS_DEACTIVATED,
            LEAVERS_JUDGE, LEAVERS_PARAMETERS, Parameters, Plan, REQUIRED_SCOPES, Reading,
            USERS_READ_EMAIL, required_scopes,
        },
        schedule,
    },
};

pub(crate) type Replies = Arc<Mutex<HashMap<String, VecDeque<(u16, Value)>>>>;

/// A local stand-in for the Slack Web API that answers each method with its recorded replies in
/// order and remembers every method called, with the form it sent.
pub(crate) struct FakeSlack {
    pub(crate) calls: Arc<Mutex<Vec<String>>>,
    pub(crate) forms: Arc<Mutex<Vec<(String, String)>>>,
    pub(crate) slack: Slack,
}

/// Holds the first call of one method until the test lets it answer.
#[derive(Clone)]
pub(crate) struct Hold {
    method: String,
    taken: Arc<AtomicBool>,
    pub(crate) reached: Arc<Notify>,
    pub(crate) release: Arc<Notify>,
}

#[derive(Clone)]
struct Fake {
    replies: Replies,
    calls: Arc<Mutex<Vec<String>>>,
    forms: Arc<Mutex<Vec<(String, String)>>>,
    hold: Option<Hold>,
}

/// A recorded reply's `retry_after` becomes Slack's `Retry-After` header.
async fn answer(
    State(fake): State<Fake>,
    Path(method): Path<String>,
    form: String,
) -> impl IntoResponse {
    fake.calls.lock().unwrap().push(method.clone());
    fake.forms.lock().unwrap().push((method.clone(), form));
    if let Some(hold) = fake.hold.as_ref().filter(|hold| hold.method == method)
        && !hold.taken.swap(true, Ordering::SeqCst)
    {
        hold.reached.notify_one();
        hold.release.notified().await;
    }
    let reply = fake
        .replies
        .lock()
        .unwrap()
        .get_mut(&method)
        .and_then(VecDeque::pop_front);
    let mut headers = HeaderMap::new();
    let Some((status, body)) = reply else {
        return (StatusCode::NOT_FOUND, headers, String::new());
    };
    if method == "auth.test" {
        let scopes = body
            .get("x_oauth_scopes")
            .and_then(Value::as_str)
            .unwrap_or("users:read,users:read.email");
        if !scopes.is_empty() {
            headers.insert("x-oauth-scopes", HeaderValue::from_str(scopes).unwrap());
        }
    }
    if let Some(wait) = body.get("retry_after").and_then(Value::as_u64) {
        headers.insert("retry-after", HeaderValue::from(wait));
    }
    (
        StatusCode::from_u16(status).unwrap(),
        headers,
        body.to_string(),
    )
}

/// A connector for `workspace` that connects with the token file's `token` and reads `slack`.
pub(crate) fn token_file_config(workspace: &str, token: &str, slack: Slack) -> Arc<Config> {
    Config::fixture(
        workspace.to_owned(),
        Install::TokenFile(UserToken::parse(token).unwrap()),
        slack,
    )
}

impl FakeSlack {
    pub(crate) async fn start(replies: Vec<(&str, u16, Value)>) -> Self {
        Self::serve(replies, None).await
    }

    /// Like `start`, but the first call of `method` waits for `Hold::release`.
    pub(crate) async fn holding(replies: Vec<(&str, u16, Value)>, method: &str) -> (Self, Hold) {
        let hold = Hold {
            method: method.to_owned(),
            taken: Arc::new(AtomicBool::new(false)),
            reached: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        };
        (Self::serve(replies, Some(hold.clone())).await, hold)
    }

    async fn serve(replies: Vec<(&str, u16, Value)>, hold: Option<Hold>) -> Self {
        let mut map: HashMap<String, VecDeque<(u16, Value)>> = HashMap::new();
        for (method, status, body) in replies {
            map.entry(method.to_owned())
                .or_default()
                .push_back((status, body));
        }
        let fake = Fake {
            replies: Arc::new(Mutex::new(map)),
            calls: Arc::new(Mutex::new(Vec::new())),
            forms: Arc::new(Mutex::new(Vec::new())),
            hold,
        };
        let (calls, forms) = (fake.calls.clone(), fake.forms.clone());
        let app = Router::new()
            .route("/api/{method}", post(answer))
            .with_state(fake);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let slack = Slack::new(Url::parse(&format!("http://{address}/api/")).unwrap()).unwrap();
        Self {
            calls,
            forms,
            slack,
        }
    }

    /// How often `method` was called.
    pub(crate) fn count(&self, method: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|called| called.as_str() == method)
            .count()
    }
}

/// The end of a run's budget, counted from now.
pub(crate) fn deadline() -> Instant {
    Instant::now() + schedule::budget()
}

pub(crate) fn member(id: &str, name: &str, role: &str, two_factor: Option<bool>) -> Value {
    let handle = name.to_lowercase().replace(' ', ".");
    let mut member = json!({
        "id": id,
        "team_id": "T0NORTHWIND",
        "name": handle,
        "real_name": name,
        "deleted": false,
        "is_bot": false,
        "is_admin": role == "admin" || role == "owner",
        "is_owner": role == "owner",
        "is_primary_owner": false,
        "profile": {
            "email": format!("{handle}@northwind.example"),
        },
    });
    if let Some(two_factor) = two_factor {
        member["has_2fa"] = json!(two_factor);
    }
    member
}

pub(crate) fn page(members: Vec<Value>, next_cursor: &str) -> Value {
    json!({
        "ok": true,
        "members": members,
        "cache_ts": 1_733_300_000,
        "response_metadata": { "next_cursor": next_cursor }
    })
}

fn reading<'a>(listing: &'a Listing, plan: Option<Plan>) -> Reading<'a> {
    let now = Utc::now();
    Reading {
        team_id: "T0NORTHWIND",
        team_name: "Northwind",
        plan,
        listing,
        admin: None,
        deactivated_admin: None,
        admins_and_owners: None,
        granted_scopes: &[],
        sso_enforces_mfa: false,
        started_at: now,
        finished_at: now,
    }
}

/// A reading on the Enterprise path: the member list plus `admin.users.list`.
fn enterprise_reading<'a>(
    listing: &'a Listing,
    admin: &'a AdminListing,
    sso_enforces_mfa: bool,
) -> Reading<'a> {
    Reading {
        admin: Some(admin),
        sso_enforces_mfa,
        ..reading(listing, Some(Plan::Enterprise))
    }
}

fn admin_user(id: &str, two_factor: bool, sso: bool) -> Value {
    json!({ "id": id, "is_active": true, "has_2fa": two_factor, "has_sso": sso })
}

fn admin_page(users: Vec<Value>, next_cursor: &str) -> Value {
    json!({ "ok": true, "users": users, "response_metadata": { "next_cursor": next_cursor } })
}

fn token() -> UserToken {
    UserToken::parse("xoxp-1111-2222-3333-northwind").unwrap()
}

/// Two pages: the primary owner, an admin, a member, a deactivated admin, a bot and Slackbot.
fn two_pages(
    admin_two_factor: Option<bool>,
    member_two_factor: Option<bool>,
) -> Vec<(&'static str, u16, Value)> {
    let mut deactivated = member("U0DEACT", "Former Admin", "admin", Some(false));
    deactivated["deleted"] = json!(true);
    let mut bot = member("U0BOT", "Deploy Bot", "member", None);
    bot["is_bot"] = json!(true);
    let mut owner = member("U0PRIYA", "Priya Shah", "owner", Some(true));
    owner["is_primary_owner"] = json!(true);
    vec![
        (
            "users.list",
            200,
            page(
                vec![
                    owner,
                    member("U0MARCUS", "Marcus Lee", "admin", admin_two_factor),
                    bot,
                ],
                "dXNlcjpVMEc5V0ZYTlo=",
            ),
        ),
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0AMARA", "Amara Okafor", "member", member_two_factor),
                    deactivated,
                    member("USLACKBOT", "Slackbot", "member", None),
                ],
                "",
            ),
        ),
    ]
}

/// The shipped Slack tests' results for one run over the two member pages. With `rate_limited`
/// Slack refuses the second page, so the run reads only part of its scope.
pub(crate) async fn results_of_a_run(rate_limited: bool) -> Vec<CheckResult> {
    let mut pages = two_pages(Some(true), Some(true));
    if rate_limited {
        pages[1] = (
            "users.list",
            429,
            json!({"ok": false, "error": "ratelimited"}),
        );
    }
    let fake = FakeSlack::start(pages).await;
    let listing = fake.slack.members(&token(), None, deadline()).await;
    let granted: Vec<String> = REQUIRED_SCOPES
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect();
    let now = Utc::now();
    let read = Reading {
        granted_scopes: &granted,
        ..reading(&listing, Some(Plan::NotEnterprise))
    };
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: now,
            complete: true,
            people: vec![
                Person {
                    id: "w-priya".to_owned(),
                    status: Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: Some((now - Duration::days(365)).date_naive()),
                    end_date: None,
                    work_email: Some("priya.shah@northwind.example".to_owned()),
                    manager_id: None,
                    department: None,
                    title: None,
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "w-former".to_owned(),
                    status: Status::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: Some((now - Duration::days(365)).date_naive()),
                    end_date: Some((now - Duration::days(30)).date_naive()),
                    work_email: Some("former.admin@northwind.example".to_owned()),
                    manager_id: None,
                    department: None,
                    title: None,
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
            ],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let settings = Settings::defaults(LEAVERS_PARAMETERS.parameters)
        .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 14 });
    let mut results = read.results(Parameters {
        max_owners_and_admins: Some(5),
    });
    results.push(read.leavers_result("northwind", Some(&roster), &settings));
    results
}

#[tokio::test]
async fn every_page_is_read_and_members_with_two_factor_pass() {
    let fake = FakeSlack::start(two_pages(Some(true), Some(true))).await;
    let listing = fake.slack.members(&token(), None, deadline()).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.members.len(), 6);
    assert_eq!(fake.calls.lock().unwrap().len(), 2);
    let results = reading(&listing, Some(Plan::NotEnterprise)).results(Parameters {
        max_owners_and_admins: Some(2),
    });
    let outcomes: Vec<Outcome> = results.iter().map(|result| result.outcome()).collect();
    assert_eq!(
        outcomes,
        [Outcome::Passed, Outcome::Passed, Outcome::Passed]
    );
    // The deactivated admin, the bot and Slackbot are left out.
    assert!(results.iter().all(|result| {
        result.observations().iter().all(|fact| {
            !["U0DEACT", "U0BOT", "USLACKBOT"]
                .iter()
                .any(|id| fact.key.ends_with(id))
        })
    }));
}

#[tokio::test]
async fn two_factor_off_is_insufficient_evidence_that_names_the_plan_never_a_failure() {
    for (plan, reason) in [
        (Plan::NotEnterprise, CoverageReason::OutOfLicence),
        (Plan::Enterprise, CoverageReason::MissingPermission),
    ] {
        let fake = FakeSlack::start(two_pages(Some(false), Some(true))).await;
        let listing = fake.slack.members(&token(), None, deadline()).await;
        let results = reading(&listing, Some(plan)).results(Parameters::default());
        for result in &results[..2] {
            assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
            assert!(result.collection().coverage.reasons().contains(&reason));
        }
        let marcus = results[0]
            .observations()
            .iter()
            .find(|fact| fact.key == "member-U0MARCUS")
            .unwrap();
        if plan == Plan::NotEnterprise {
            assert!(marcus.detail.contains("Free, Pro or Business+"));
        }
        assert!(
            results[0]
                .observations()
                .iter()
                .any(|fact| fact.key == "plan")
        );
    }
}

/// Marcus Lee, an admin, has two-factor off in `users.list`; `admin.users.list` (two pages) says
/// whether he signs in through SSO.
async fn enterprise_listings(marcus_sso: bool) -> (Listing, AdminListing, FakeSlack) {
    let mut replies = two_pages(Some(false), Some(true));
    replies.push((
        "admin.users.list",
        200,
        admin_page(
            vec![
                admin_user("U0PRIYA", true, false),
                admin_user("U0MARCUS", false, marcus_sso),
            ],
            "dXNlcjpVMEFNQVJB",
        ),
    ));
    replies.push((
        "admin.users.list",
        200,
        admin_page(vec![admin_user("U0AMARA", true, true)], ""),
    ));
    let fake = FakeSlack::start(replies).await;
    let listing = fake
        .slack
        .members(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    let admin = fake
        .slack
        .admin_users(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    (listing, admin, fake)
}

#[tokio::test]
async fn on_the_enterprise_path_a_member_with_neither_two_factor_nor_sso_fails() {
    let (listing, admin, fake) = enterprise_listings(false).await;
    assert_eq!(admin.error, None);
    assert_eq!(admin.users.len(), 3);
    assert_eq!(
        fake.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|method| *method == "admin.users.list")
            .count(),
        2
    );
    for confirmed in [false, true] {
        let results =
            enterprise_reading(&listing, &admin, confirmed).results(Parameters::default());
        assert_eq!(results[0].outcome(), Outcome::Failed);
        assert_eq!(results[1].outcome(), Outcome::Failed);
        assert_eq!(
            results[0].collection().coverage.state(),
            CoverageState::Complete
        );
    }
}

#[tokio::test]
async fn on_the_enterprise_path_sso_counts_only_where_the_operator_confirms_mfa() {
    let (listing, admin, _fake) = enterprise_listings(true).await;
    let results = enterprise_reading(&listing, &admin, true).results(Parameters::default());
    assert_eq!(results[0].outcome(), Outcome::Passed);
    assert_eq!(results[1].outcome(), Outcome::Passed);
    let results = enterprise_reading(&listing, &admin, false).results(Parameters::default());
    assert_eq!(results[0].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(results[1].outcome(), Outcome::InsufficientEvidence);
    // A refused admin listing on the Enterprise path never fails a member.
    let refused = AdminListing {
        users: Vec::new(),
        error: Some(SlackError::MissingScope),
    };
    let results = enterprise_reading(&listing, &refused, true).results(Parameters::default());
    assert_eq!(results[0].outcome(), Outcome::InsufficientEvidence);
    assert!(
        results[0]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

#[test]
fn only_the_enterprise_install_asks_for_the_admin_scope() {
    assert_eq!(required_scopes(false), REQUIRED_SCOPES);
    assert!(!required_scopes(false).contains(&ADMIN_USERS_READ));
    assert_eq!(required_scopes(true), ENTERPRISE_SCOPES);
    assert!(required_scopes(true).contains(&ADMIN_USERS_READ));
    let user_scope = |enterprise| {
        client::authorize_url(
            "1111.2222",
            "https://compliance.northwind.example/api/connectors/slack/callback",
            "T0NORTHWIND",
            required_scopes(enterprise),
            "state",
        )
        .query_pairs()
        .find(|(key, _)| key == "user_scope")
        .map(|(_, value)| value.into_owned())
    };
    assert_eq!(
        user_scope(false).as_deref(),
        Some("users:read,users:read.email")
    );
    assert_eq!(
        user_scope(true).as_deref(),
        Some("users:read,users:read.email,admin.users:read")
    );
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../../../deploy/slack/app-manifest-enterprise.json"
    ))
    .unwrap();
    let user: Vec<&str> = manifest["oauth_config"]["scopes"]["user"]
        .as_array()
        .unwrap()
        .iter()
        .map(|scope| scope.as_str().unwrap())
        .collect();
    assert_eq!(user, ENTERPRISE_SCOPES);
    assert!(manifest["oauth_config"]["scopes"].get("bot").is_none());
    assert_eq!(manifest["settings"]["org_deploy_enabled"], true);
    assert!(
        ENTERPRISE_SCOPES
            .iter()
            .all(|scope| scope.ends_with(":read") || scope.contains(":read."))
    );
}

#[tokio::test]
async fn hidden_two_factor_state_is_insufficient_evidence() {
    let fake = FakeSlack::start(two_pages(Some(true), None)).await;
    let listing = fake.slack.members(&token(), None, deadline()).await;
    let results = reading(&listing, Some(Plan::NotEnterprise)).results(Parameters::default());
    assert_eq!(results[0].outcome(), Outcome::Passed);
    assert_eq!(results[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        results[1].collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn owner_and_admin_count_passes_fails_and_needs_a_limit() {
    let fake = FakeSlack::start(two_pages(Some(true), Some(true))).await;
    let listing = fake.slack.members(&token(), None, deadline()).await;
    let count = |limit| {
        reading(&listing, Some(Plan::NotEnterprise)).results(Parameters {
            max_owners_and_admins: limit,
        })[2]
            .outcome()
    };
    assert_eq!(count(Some(2)), Outcome::Passed);
    assert_eq!(count(Some(1)), Outcome::Failed);
    assert_eq!(count(None), Outcome::InsufficientEvidence);
    // On Enterprise organization roles are not read: a count within the limit is not a pass,
    // but a count already over it stays a failure.
    let enterprise = |limit| {
        reading(&listing, Some(Plan::Enterprise)).results(Parameters {
            max_owners_and_admins: Some(limit),
        })[2]
            .outcome()
    };
    assert_eq!(enterprise(2), Outcome::InsufficientEvidence);
    assert_eq!(enterprise(1), Outcome::Failed);
}

#[tokio::test]
async fn a_refused_scope_a_rate_limit_or_a_broken_page_is_never_a_pass() {
    let missing_scope = FakeSlack::start(vec![(
        "users.list",
        200,
        json!({"ok": false, "error": "missing_scope", "needed": "users:read"}),
    )])
    .await;
    let listing = missing_scope
        .slack
        .members(&token(), None, deadline())
        .await;
    assert_eq!(listing.error, Some(SlackError::MissingScope));
    for result in reading(&listing, Some(Plan::NotEnterprise)).results(Parameters {
        max_owners_and_admins: Some(5),
    }) {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
    }

    let mut pages = two_pages(Some(true), Some(true));
    pages[1] = (
        "users.list",
        429,
        json!({"ok": false, "error": "ratelimited"}),
    );
    let limited = FakeSlack::start(pages).await;
    let listing = limited.slack.members(&token(), None, deadline()).await;
    assert_eq!(listing.error, Some(SlackError::RateLimited));
    assert_eq!(listing.members.len(), 3);
    for result in reading(&listing, Some(Plan::NotEnterprise)).results(Parameters {
        max_owners_and_admins: Some(5),
    }) {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Partial);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::RateLimit]
        );
    }

    let restricted = FakeSlack::start(vec![(
        "users.list",
        200,
        json!({"ok": false, "error": "enterprise_is_restricted"}),
    )])
    .await;
    let listing = restricted.slack.members(&token(), None, deadline()).await;
    assert_eq!(listing.error, Some(SlackError::Plan));
    let result = &reading(&listing, Some(Plan::Enterprise)).results(Parameters::default())[0];
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::OutOfLicence]
    );
}

#[tokio::test]
async fn auth_test_names_the_team_the_plan_and_the_granted_scopes() {
    let fake = FakeSlack::start(vec![(
        "auth.test",
        200,
        json!({"ok": true, "url": "https://northwind.slack.com/", "team": "Northwind",
               "user": "priya", "team_id": "T0NORTHWIND", "user_id": "U0PRIYA",
               "enterprise_id": "E0NORTHWIND"}),
    )])
    .await;
    let identity = fake.slack.identify(&token()).await.unwrap();
    assert_eq!(identity.team_id, "T0NORTHWIND");
    assert_eq!(identity.granted_scopes, ["users:read", "users:read.email"]);
    assert_eq!(Plan::of(&identity), Plan::Enterprise);
}

#[test]
fn the_token_never_prints_and_opens_only_for_its_workspace_and_team() {
    let token = token();
    assert!(!format!("{token:?}").contains("xoxp"));
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[9; 32]));
    let sealed = seal.seal("northwind", "T0NORTHWIND", &token).unwrap();
    assert!(!sealed.windows(4).any(|window| window == b"xoxp"));
    assert!(seal.open("northwind", "T0NORTHWIND", &sealed).is_some());
    assert!(seal.open("contoso", "T0NORTHWIND", &sealed).is_none());
    assert!(seal.open("northwind", "T0OTHER", &sealed).is_none());
    let other = TokenSeal::new(&EncryptionSecret::from_bytes(&[8; 32]));
    assert!(other.open("northwind", "T0NORTHWIND", &sealed).is_none());
    assert!(UserToken::parse("xoxb-bot-token").is_none());
}

#[test]
fn configuration_needs_shared_sign_in_a_private_workspace_an_https_origin_and_the_secret() {
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("client-secret");
    std::fs::write(&secret_path, "northwind-client-secret\n").unwrap();
    let token_path = directory.path().join("token");
    std::fs::write(&token_path, "xoxp-1111-2222-3333-northwind\n").unwrap();
    let settings = |extra: &[(&str, String)]| {
        let mut values: HashMap<String, String> = HashMap::from([
            (
                "OPEN_COMPLIANCE_SLACK_WORKSPACE".to_owned(),
                "northwind".to_owned(),
            ),
            (
                "OPEN_COMPLIANCE_SLACK_TEAM_ID".to_owned(),
                "T0NORTHWIND".to_owned(),
            ),
            (
                "OPEN_COMPLIANCE_SLACK_CLIENT_ID".to_owned(),
                "1111.2222".to_owned(),
            ),
            (
                "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE".to_owned(),
                secret_path.to_str().unwrap().to_owned(),
            ),
        ]);
        for (key, value) in extra {
            values.insert((*key).to_owned(), value.clone());
        }
        values
    };
    let secret = || Ok(Some(EncryptionSecret::from_bytes(&[3; 32])));
    let https = AccessPolicy::new("https://compliance.northwind.example", false, false).unwrap();
    let http = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let load = |policy: &AccessPolicy, oidc: bool, values: &HashMap<String, String>| {
        Config::load_with(policy, oidc, &|key| values.get(key).cloned(), secret)
    };
    let base = settings(&[]);
    assert!(load(&https, true, &base).unwrap().is_some());
    assert!(load(&https, false, &base).is_err());
    assert!(load(&http, true, &base).is_err());
    let token_file = settings(&[(
        "OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
        token_path.to_str().unwrap().to_owned(),
    )]);
    assert!(load(&http, true, &token_file).unwrap().is_some());
    let demo = settings(&[("OPEN_COMPLIANCE_SLACK_WORKSPACE", "demo".to_owned())]);
    assert!(load(&https, true, &demo).is_err());
    let bad_team = settings(&[("OPEN_COMPLIANCE_SLACK_TEAM_ID", "northwind".to_owned())]);
    assert!(load(&https, true, &bad_team).is_err());
    assert!(Config::load_with(&https, true, &|key| base.get(key).cloned(), || Ok(None)).is_err());
    assert!(
        Config::load_with(&https, true, &|_| None, || Ok(None))
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_app_manifest_and_the_install_ask_for_the_read_scope_only() {
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../../../deploy/slack/app-manifest.json"
    ))
    .unwrap();
    let scopes = &manifest["oauth_config"]["scopes"];
    assert!(scopes.get("bot").is_none());
    let user: Vec<&str> = scopes["user"]
        .as_array()
        .unwrap()
        .iter()
        .map(|scope| scope.as_str().unwrap())
        .collect();
    assert_eq!(user, REQUIRED_SCOPES);
    assert!(
        REQUIRED_SCOPES
            .iter()
            .all(|scope| scope.ends_with(":read") || scope.contains(":read."))
    );
    assert!(manifest.get("features").is_none());
    assert_eq!(manifest["settings"].get("event_subscriptions"), None);
}

#[tokio::test]
async fn an_empty_member_list_is_insufficient_evidence_never_a_pass() {
    let fake = FakeSlack::start(vec![("users.list", 200, page(Vec::new(), ""))]).await;
    let listing = fake.slack.members(&token(), None, deadline()).await;
    assert_eq!(listing.error, Some(SlackError::NoActiveMembers));
    for result in reading(&listing, Some(Plan::NotEnterprise)).results(Parameters {
        max_owners_and_admins: Some(5),
    }) {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_ne!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
    }
}

#[tokio::test]
async fn a_rate_limited_page_is_read_again_after_slacks_wait_within_the_budget() {
    let limited = || {
        let mut pages = two_pages(Some(true), Some(true));
        let second = pages[1].clone();
        pages[1] = (
            "users.list",
            429,
            json!({"ok": false, "error": "ratelimited", "retry_after": 1}),
        );
        pages.push(second);
        pages
    };
    let fake = FakeSlack::start(limited()).await;
    let listing = fake.slack.members(&token(), None, deadline()).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.members.len(), 6);
    assert_eq!(fake.count("users.list"), 3);
    let results = reading(&listing, Some(Plan::NotEnterprise)).results(Parameters {
        max_owners_and_admins: Some(5),
    });
    assert!(
        results
            .iter()
            .all(|result| result.outcome() == Outcome::Passed)
    );

    // When Slack's wait would end after the run's budget, the page is not asked again.
    let fake = FakeSlack::start(limited()).await;
    let listing = fake.slack.members(&token(), None, Instant::now()).await;
    assert_eq!(listing.error, Some(SlackError::RateLimited));
    assert_eq!(listing.members.len(), 3);
    assert_eq!(fake.count("users.list"), 2);
}

#[tokio::test]
async fn the_admin_and_owner_listing_asks_slack_for_admins_and_owners() {
    let fake = FakeSlack::start(vec![(
        "admin.users.list",
        200,
        admin_page(vec![admin_user("U0PRIYA", true, false)], ""),
    )])
    .await;
    let holders = fake
        .slack
        .admins_and_owners(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    assert_eq!(holders.error, None);
    let form = fake.forms.lock().unwrap()[0].1.clone();
    let arguments: Vec<(String, String)> = url::form_urlencoded::parse(form.as_bytes())
        .into_owned()
        .collect();
    for flag in ["include_admins", "include_owners"] {
        assert!(arguments.contains(&(flag.to_owned(), "true".to_owned())));
    }
}

#[test]
fn the_install_settings_never_print_the_client_secret_or_the_token() {
    let oauth = Install::OAuth {
        client_id: "1111.2222".to_owned(),
        client_secret: ClientSecret::new("northwind-client-secret".to_owned()),
        redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
            .to_owned(),
    };
    assert!(!format!("{oauth:?}").contains("northwind-client-secret"));
    let file = Install::TokenFile(token());
    assert!(!format!("{file:?}").contains("xoxp"));
}

#[tokio::test]
async fn users_list_and_admin_users_list_parse_email_is_active_and_deactivated_ts() {
    let mut deactivated = member("U0CLEO", "Cleo Patel", "member", Some(false));
    deactivated["deleted"] = json!(true);
    let replies = vec![
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    deactivated,
                ],
                "",
            ),
        ),
        (
            "admin.users.list",
            200,
            admin_page(
                vec![json!({
                    "id": "U0PRIYA",
                    "email": "priya.shah@northwind.example",
                    "is_active": true,
                    "has_2fa": true,
                    "has_sso": false
                })],
                "",
            ),
        ),
        (
            "admin.users.list",
            200,
            admin_page(
                vec![json!({
                    "id": "U0CLEO",
                    "email": "cleo.patel@northwind.example",
                    "is_active": false,
                    "deactivated_ts": 1_762_387_200,
                    "has_2fa": false,
                    "has_sso": false
                })],
                "",
            ),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "not_an_admin"}),
        ),
    ];
    let fake = FakeSlack::start(replies).await;
    let listing = fake
        .slack
        .members(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    let admin = fake
        .slack
        .admin_users(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    let deactivated_admin = fake
        .slack
        .deactivated_admin_users(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    let non_admin = fake
        .slack
        .admin_users(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    assert_eq!(listing.error, None);
    assert_eq!(admin.error, None);
    assert_eq!(deactivated_admin.error, None);
    assert_eq!(non_admin.error, Some(SlackError::MissingScope));
    assert!(
        fake.forms
            .lock()
            .unwrap()
            .iter()
            .any(|(method, form)| method == "admin.users.list" && form.contains("is_active=false"))
    );

    let granted: Vec<String> = ENTERPRISE_SCOPES
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect();
    let now = Utc::now();
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: now,
            complete: true,
            people: vec![Person {
                id: "w-cleo".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some((now - Duration::days(365)).date_naive()),
                end_date: Some((now - Duration::days(30)).date_naive()),
                work_email: Some("cleo.patel@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let settings = Settings::defaults(LEAVERS_PARAMETERS.parameters)
        .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 14 });

    let read = Reading {
        deactivated_admin: Some(&deactivated_admin),
        granted_scopes: &granted,
        ..enterprise_reading(&listing, &admin, true)
    };
    let passed = read.leavers_result("northwind", Some(&roster), &settings);
    assert_eq!(passed.outcome(), Outcome::Passed);
    let cleo = passed
        .observations()
        .iter()
        .find(|fact| fact.key == "who-left-3-w-cleo")
        .unwrap();
    assert!(
        cleo.detail.contains("U0CLEO")
            && cleo.detail.contains("is_active: false")
            && cleo.detail.contains("deactivated_ts 1762387200"),
        "{}",
        cleo.detail
    );
    let replayed = portable::export("northwind", &passed)
        .unwrap()
        .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
        .unwrap();
    assert_eq!(replayed.outcome, Outcome::Passed);

    // Non-admin admin.users.list refusal never passes.
    let read_non_admin = Reading {
        granted_scopes: &granted,
        ..enterprise_reading(&listing, &non_admin, true)
    };
    let blocked = read_non_admin.leavers_result("northwind", Some(&roster), &settings);
    assert_eq!(blocked.outcome(), Outcome::InsufficientEvidence);
    assert!(
        blocked
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // Missing users:read.email never passes.
    let without_email_scope = vec!["users:read".to_owned()];
    let read_no_email_scope = Reading {
        granted_scopes: &without_email_scope,
        ..reading(&listing, Some(Plan::NotEnterprise))
    };
    let missing_scope = read_no_email_scope.leavers_result("northwind", Some(&roster), &settings);
    assert_eq!(missing_scope.outcome(), Outcome::InsufficientEvidence);
    assert!(
        missing_scope
            .observations()
            .iter()
            .any(|fact| fact.detail.contains(USERS_READ_EMAIL))
    );
}

#[tokio::test]
async fn admin_users_list_classifies_documented_permission_and_plan_errors() {
    let mut deactivated = member("U0CLEO", "Cleo Patel", "member", Some(false));
    deactivated["deleted"] = json!(true);
    let replies = vec![
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    deactivated,
                ],
                "",
            ),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "not_an_admin"}),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "access_denied"}),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "team_access_not_granted"}),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "feature_not_enabled"}),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "not_an_enterprise"}),
        ),
    ];
    let fake = FakeSlack::start(replies).await;
    let listing = fake
        .slack
        .members(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    assert_eq!(listing.error, None);

    let granted: Vec<String> = ENTERPRISE_SCOPES
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect();
    let now = Utc::now();
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: now,
            complete: true,
            people: vec![Person {
                id: "w-cleo".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some((now - Duration::days(365)).date_naive()),
                end_date: Some((now - Duration::days(30)).date_naive()),
                work_email: Some("cleo.patel@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let settings = Settings::defaults(LEAVERS_PARAMETERS.parameters)
        .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 14 });

    for (code, expected_error, expected_reason, expected_remediation) in [
        (
            "not_an_admin",
            SlackError::MissingScope,
            CoverageReason::MissingPermission,
            ADMIN_USERS_READ,
        ),
        (
            "access_denied",
            SlackError::MissingScope,
            CoverageReason::MissingPermission,
            ADMIN_USERS_READ,
        ),
        (
            "team_access_not_granted",
            SlackError::MissingScope,
            CoverageReason::MissingPermission,
            ADMIN_USERS_READ,
        ),
        (
            "feature_not_enabled",
            SlackError::Plan,
            CoverageReason::OutOfLicence,
            "Enterprise plan",
        ),
        (
            "not_an_enterprise",
            SlackError::Plan,
            CoverageReason::OutOfLicence,
            "Enterprise plan",
        ),
    ] {
        let admin = fake
            .slack
            .admin_users(&token(), Some("T0NORTHWIND"), deadline())
            .await;
        assert_eq!(admin.error, Some(expected_error), "{code}");
        let read = Reading {
            granted_scopes: &granted,
            ..enterprise_reading(&listing, &admin, true)
        };
        let result = read.leavers_result("northwind", Some(&roster), &settings);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{code}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Partial,
            "{code}"
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            [expected_reason],
            "{code}"
        );
        let gap = result
            .observations()
            .iter()
            .find(|fact| fact.key == "evidence-gap-admin")
            .unwrap();
        assert!(
            gap.detail.contains(expected_remediation),
            "{code}: {}",
            gap.detail
        );
    }
}

#[tokio::test]
async fn users_list_excludes_app_users_workflow_bots_and_slack_connect_strangers() {
    let mut deactivated = member("U0CLEO", "Cleo Patel", "member", Some(false));
    deactivated["deleted"] = json!(true);
    let app_user = json!({
        "id": "U0APP",
        "team_id": "T0NORTHWIND",
        "name": "jira.app",
        "real_name": "Jira App",
        "deleted": false,
        "is_bot": false,
        "is_app_user": true,
        "profile": {}
    });
    let workflow_bot = json!({
        "id": "U0WORKFLOW",
        "team_id": "T0NORTHWIND",
        "name": "workflow.intake",
        "real_name": "Intake Workflow",
        "deleted": false,
        "is_bot": false,
        "is_workflow_bot": true,
        "profile": {}
    });
    let stranger = json!({
        "id": "U0STRANGER",
        "team_id": "T0PARTNER",
        "name": "partner.user",
        "real_name": "Partner User",
        "deleted": false,
        "is_bot": false,
        "is_stranger": true,
        "profile": {}
    });
    let replies = vec![
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    deactivated,
                    app_user,
                    workflow_bot,
                    stranger,
                ],
                "",
            ),
        ),
        (
            "admin.users.list",
            200,
            admin_page(
                vec![
                    json!({
                        "id": "U0PRIYA",
                        "email": "priya.shah@northwind.example",
                        "is_active": true,
                        "has_2fa": true,
                        "has_sso": false
                    }),
                    json!({"id": "U0APP", "is_active": true}),
                    json!({"id": "U0WORKFLOW", "is_active": true}),
                    json!({"id": "U0STRANGER", "is_active": true}),
                ],
                "",
            ),
        ),
        (
            "admin.users.list",
            200,
            admin_page(
                vec![json!({
                    "id": "U0CLEO",
                    "email": "cleo.patel@northwind.example",
                    "is_active": false,
                    "deactivated_ts": 1_762_387_200,
                    "has_2fa": false,
                    "has_sso": false
                })],
                "",
            ),
        ),
    ];
    let fake = FakeSlack::start(replies).await;
    let listing = fake
        .slack
        .members(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    let admin = fake
        .slack
        .admin_users(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    let deactivated_admin = fake
        .slack
        .deactivated_admin_users(&token(), Some("T0NORTHWIND"), deadline())
        .await;
    assert_eq!(listing.error, None);
    assert_eq!(admin.error, None);
    assert_eq!(deactivated_admin.error, None);

    let granted: Vec<String> = ENTERPRISE_SCOPES
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect();
    let read = Reading {
        deactivated_admin: Some(&deactivated_admin),
        admins_and_owners: Some(&admin),
        granted_scopes: &granted,
        ..enterprise_reading(&listing, &admin, true)
    };
    let now = Utc::now();
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: now,
            complete: true,
            people: vec![Person {
                id: "w-cleo".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some((now - Duration::days(365)).date_naive()),
                end_date: Some((now - Duration::days(30)).date_naive()),
                work_email: Some("cleo.patel@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let settings = Settings::defaults(LEAVERS_PARAMETERS.parameters)
        .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 14 });

    let leavers = read.leavers_result("northwind", Some(&roster), &settings);
    assert_eq!(leavers.outcome(), Outcome::Passed);
    assert_eq!(
        leavers.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(
        !leavers
            .observations()
            .iter()
            .any(|fact| fact.key == "evidence-gap-member-emails")
    );

    let results = read.results(Parameters {
        max_owners_and_admins: Some(1),
    });
    assert_eq!(
        results.iter().map(CheckResult::outcome).collect::<Vec<_>>(),
        [Outcome::Passed, Outcome::Passed, Outcome::Passed]
    );
    assert!(results.iter().all(|result| {
        result.observations().iter().all(|fact| {
            !["U0APP", "U0WORKFLOW", "U0STRANGER"]
                .iter()
                .any(|id| fact.key.ends_with(id))
        })
    }));
}
