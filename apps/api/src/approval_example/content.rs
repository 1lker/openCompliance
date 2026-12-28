//! Role content for the approval example (the Open Compliance project's own workspace), created
//! through the product's own API routes so every invariant and activity event applies.

mod operations;

use std::{error::Error, io, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, header},
};
use serde_json::{Value, json};
use sqlx::PgConnection;
use tower::ServiceExt;

use super::{
    WORKSPACE, assets, audit_requests, business_impact, connectors, demo_pack, evidence_readiness,
    privacy, program, program_content as text, prowler, public_signals, questionnaires, roster,
    samples, templates, test_owner, trust_center,
};
use crate::{AppState, access, limits};

/// The bundled approval snapshots were merged in December 2026.
const PERIOD_FROM: &str = "2026-12-01";
const PERIOD_UNTIL: &str = "2027-01-01";
/// The four weeks before the audit period, in which the example's audit was planned.
const PLANNING_FROM: &str = "2026-11-03";
const PLANNING_UNTIL: &str = "2026-11-30";
/// The example audit team keeps access for as long as the example runs: the last date the
/// schema allows.
const ACCESS_ENDS_ON: &str = "9999-12-31";
/// Upper bound for one seeding response body.
pub(super) const RESPONSE_LIMIT: usize = limits::BODY_LIMIT_3M;

pub(super) struct Actor {
    pub(super) member_id: &'static str,
    cookie: String,
    origin: String,
}

/// What the example still lacks. Each part has its own completion marker: the participant's
/// acknowledgement assignment, the program's evidence request, the document's pin and the
/// connectors' recorded health.
#[derive(Clone, Copy)]
pub(super) struct Pending {
    pub(super) roles: bool,
    pub(super) program: bool,
    pub(super) document: bool,
    /// Evidence linked to the starter controls' items, so readiness reads in every state.
    pub(super) evidence: bool,
    pub(super) connectors: bool,
    pub(super) samples: bool,
    pub(super) privacy: bool,
    pub(super) templates: bool,
    pub(super) requests: bool,
    pub(super) test_owner: bool,
    pub(super) operations: bool,
    pub(super) signals: bool,
    pub(super) assets: bool,
    /// The processes of the business impact analysis, with the exercise of the most urgent one.
    pub(super) business_impact: bool,
    /// Imported Prowler scans, which need private document storage for the reports' bytes.
    pub(super) prowler: bool,
    /// Google Workspace tests whose newest run failed.
    pub(super) google_failures: bool,
    /// The Trust Center's documents, which need private document storage for their bytes.
    pub(super) disclosures: bool,
    pub(super) trust_center: bool,
    /// The security questionnaire, which needs private document storage for the customer's file.
    pub(super) questionnaire: bool,
}

impl Pending {
    pub(super) async fn read(state: &AppState) -> Result<Self, sqlx::Error> {
        Ok(Self {
            roles: !seeded(state).await?,
            program: !program::seeded(&state.pool).await?,
            document: state.evidence_store.is_some()
                && !program::document_seeded(&state.pool).await?,
            evidence: state.evidence_store.is_some()
                && !evidence_readiness::seeded(&state.pool).await?,
            connectors: !connectors::seeded(&state.pool).await?,
            samples: !samples::seeded(&state.pool).await?,
            privacy: !privacy::seeded(&state.pool).await?,
            templates: !templates::seeded(&state.pool).await?,
            requests: !audit_requests::seeded(&state.pool).await?,
            test_owner: !test_owner::seeded(&state.pool).await?,
            operations: !operations::seeded(&state.pool).await?,
            signals: !public_signals::seeded(&state.pool).await?,
            assets: !assets::seeded(&state.pool).await?,
            business_impact: !business_impact::seeded(&state.pool).await?,
            prowler: state.evidence_store.is_some() && !prowler::seeded(&state.pool).await?,
            google_failures: !connectors::google_failures_seeded(&state.pool).await?,
            disclosures: state.evidence_store.is_some()
                && !evidence_readiness::disclosed(&state.pool).await?,
            trust_center: !trust_center::seeded(&state.pool).await?,
            questionnaire: state.evidence_store.is_some()
                && !questionnaires::seeded(&state.pool).await?,
        })
    }

    fn is_empty(self) -> bool {
        !(self.roles
            || self.program
            || self.document
            || self.evidence
            || self.connectors
            || self.samples
            || self.requests
            || self.privacy
            || self.templates
            || self.test_owner
            || self.operations
            || self.signals
            || self.assets
            || self.business_impact
            || self.prowler
            || self.google_failures
            || self.disclosures
            || self.trust_center
            || self.questionnaire)
    }
}

/// Seeds the engagement, finding and policy each example role starts with, then the
/// example's compliance program and, when private document storage is available, its
/// document. Safe to repeat: every write carries a fixed request ID, a part that is complete is
/// not run again, and the program takes what the workspace already holds as done.
///
/// People change an example they use, and a request of the seed can then be refused. That is
/// logged and leaves the rest out until the next start; only a new example fails with it.
pub(crate) async fn seed(state: &AppState) -> Result<(), Box<dyn Error>> {
    let pack = demo_pack::configured()?;
    let pending = Pending::read(state).await?;
    let result = async {
        run_with_pack(state, pending, pack).await?;
        super::organisation::seed(&state.pool).await?;
        Ok(())
    }
    .await;
    match result {
        Err(error) if !pending.roles => {
            tracing::error!(%error, "Could not add the example's missing content");
            Ok(())
        }
        result => result,
    }
}

/// Whether [`seed`] still has content to add, and so may upload files.
pub(crate) async fn incomplete(state: &AppState) -> Result<bool, Box<dyn Error>> {
    if !Pending::read(state).await?.is_empty() {
        return Ok(true);
    }
    match demo_pack::configured()? {
        Some(pack) => Ok(demo_pack::needs_upload(&state.pool, &pack).await?),
        None => Ok(false),
    }
}

pub(super) async fn run_with_pack(
    state: &AppState,
    pending: Pending,
    pack: Option<demo_pack::Pack>,
) -> Result<(), Box<dyn Error>> {
    if pending.is_empty() && pack.is_none() {
        return Ok(());
    }
    let operator = open(state, roster::OPERATOR).await?;
    let reviewer = open(state, roster::REVIEWER).await?;
    let tester = open(state, roster::TESTER).await?;
    let app = crate::app(state.clone(), Path::new(""));
    let app = if pack.is_some() {
        app.layer(axum::Extension(
            open_compliance_controls::evidence_documents::settings::configure()?,
        ))
    } else {
        app
    };
    let result = async {
        if pending.roles {
            seed_with(&app, state, &operator, &reviewer).await?;
        }
        if pending.program {
            program::seed(&app, state, &operator, &reviewer, &tester).await?;
        }
        if pending.document {
            program::seed_document(&app, state, &operator).await?;
        }
        // After the document, which already answers the access review register.
        if pending.evidence {
            evidence_readiness::seed(&app, &state.pool, &operator).await?;
        }
        if let Some(pack) = pack {
            demo_pack::seed(&app, &state.pool, &operator, pack).await?;
        }
        // Last, so the role content's engagement selects only the bundled pull requests.
        if pending.connectors {
            connectors::seed(&state.pool).await?;
        }
        // After the connector results, so the pull request population reads the schedule's run.
        if pending.samples {
            samples::seed(&app, &state.pool, &operator, &reviewer).await?;
        }
        // After the program, so the policies link to the adopted starter controls.
        if pending.templates {
            templates::seed(&app, &operator).await?;
        }
        if pending.privacy {
            privacy::seed(&app, &operator).await?;
        }
        // After the populations, so requests can point at sampled rows.
        if pending.requests {
            audit_requests::seed(&app, &state.pool, &operator, &reviewer).await?;
        }
        // After the connector results, which hold the test's failure.
        if pending.test_owner {
            test_owner::seed(&app, &state.pool, &operator).await?;
        }
        // After the program, which creates the vendors the domains belong to.
        if pending.signals {
            public_signals::seed(&state.pool).await?;
        }
        if pending.operations {
            operations::seed(&app, &state.pool, &operator).await?;
        }
        // After the program, so assets sit in its scope entries.
        if pending.assets {
            assets::seed(&state.pool).await?;
        }
        // After the assets and vendors the processes depend on.
        if pending.business_impact {
            business_impact::seed(&app, &state.pool, &operator).await?;
        }
        if pending.prowler {
            prowler::seed(&app, &state.pool, &operator).await?;
        }
        // After the connector results, so these runs are the newest.
        if pending.google_failures {
            connectors::seed_google_failures(&state.pool).await?;
        }
        // After the evidence, which opens the Trust Center.
        if pending.disclosures {
            evidence_readiness::disclose(&app, &state.pool, &operator).await?;
        }
        if pending.trust_center {
            trust_center::seed(&app, &state.pool, &operator).await?;
        }
        // After the policies, so an open question can be suggested an answer from one.
        if pending.questionnaire {
            questionnaires::seed(&app, &state.pool, &operator).await?;
        }
        Ok::<(), Box<dyn Error>>(())
    }
    .await;
    let mut connection = state.pool.acquire().await?;
    for actor in [&operator, &reviewer, &tester] {
        close(&mut connection, &state.access, &actor.cookie).await?;
    }
    result
}

/// Keeps the public example's connector results current. Nobody can run its tests, and it is served
/// for weeks, so without this every pass would grow too old to count. A private example keeps the
/// results it started with.
pub(crate) async fn renew(state: &AppState) -> Result<(), Box<dyn Error>> {
    connectors::renew(&state.pool).await
}

/// Home reads everyone's work for the operator, not only their own as My work does. Answers are kept
/// per query string, so this read is warmed beside `CACHED_PATHS`.
const HOME_QUEUE_PATH: &str = "/api/my-work?scope=everyone";

/// Reads the public example's heavy reads once as the operator, whom a visitor enters as by
/// default, so the first visitor finds them kept (`read_only_cache`) instead of waiting for them.
/// `app` is the server's router, with every layer it serves with.
pub(crate) async fn warm(state: &AppState, app: &Router) -> Result<(), Box<dyn Error>> {
    let operator = open(state, roster::OPERATOR).await?;
    // Only the failure's text is held across the session's close, so the reads can run as a task.
    let mut failure = None;
    for path in open_compliance_core::read_only_cache::CACHED_PATHS
        .into_iter()
        .chain([HOME_QUEUE_PATH])
    {
        if let Err(error) = request(app, &operator, Method::GET, path, None).await {
            failure = Some(format!("{path}: {error}"));
            break;
        }
    }
    let mut connection = state.pool.acquire().await?;
    close(&mut connection, &state.access, &operator.cookie).await?;
    match failure {
        Some(failure) => Err(io::Error::other(failure).into()),
        None => Ok(()),
    }
}

async fn seeded(state: &AppState) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM policy_acknowledgement_assignments
                        WHERE workspace_id = $1 AND recipient_member_id = $2)",
    )
    .bind(WORKSPACE)
    .bind(roster::PARTICIPANT)
    .fetch_one(&state.pool)
    .await
}

/// Gives Planning its days before the audit period. A new plan moves phases that are already over
/// to today, but the example's planning is finished once the engagement is released.
async fn plan_before_period(
    app: &Router,
    operator: &Actor,
    engagement_id: &str,
) -> Result<(), Box<dyn Error>> {
    let path = format!("/api/audit-engagements/{engagement_id}/phases");
    let plan = request(app, operator, Method::GET, &path, None).await?;
    let phases = plan["phases"]
        .as_array()
        .ok_or_else(|| io::Error::other("the example's audit plan lists no phases"))?
        .iter()
        .map(|phase| {
            let (starts_on, ends_on) = if phase["kind"] == "planning" {
                (json!(PLANNING_FROM), json!(PLANNING_UNTIL))
            } else {
                (phase["startsOn"].clone(), phase["endsOn"].clone())
            };
            json!({"kind": phase["kind"], "startsOn": starts_on, "endsOn": ends_on})
        })
        .collect::<Vec<_>>();
    request(
        app,
        operator,
        Method::PUT,
        &path,
        Some(json!({
            "workspaceId": WORKSPACE, "memberId": operator.member_id, "phases": phases,
        })),
    )
    .await?;
    Ok(())
}

async fn seed_with(
    app: &Router,
    state: &AppState,
    operator: &Actor,
    reviewer: &Actor,
) -> Result<(), Box<dyn Error>> {
    let selections = check_selections(app, state, operator).await?;
    let engagement = send(
        app,
        operator,
        "/api/audit-engagements",
        json!({
            "workspaceId": WORKSPACE, "memberId": operator.member_id,
            "requestId": text::ENGAGEMENT_REQUEST,
            "title": "SOC 2 change approval review, December 2026",
            "reviewerMemberId": roster::REVIEWER,
            "periodFrom": PERIOD_FROM, "periodUntil": PERIOD_UNTIL,
            "accessStartsOn": PERIOD_FROM, "accessEndsOn": ACCESS_ENDS_ON,
            "selections": selections,
        }),
    )
    .await?;
    let engagement_id = string(&engagement, "id")?;
    plan_before_period(app, operator, engagement_id).await?;
    send(
        app,
        operator,
        &format!("/api/audit-engagements/{engagement_id}/release"),
        json!({"workspaceId": WORKSPACE, "memberId": operator.member_id}),
    )
    .await?;
    request(
        app,
        operator,
        Method::PUT,
        &format!("/api/audit-engagements/{engagement_id}/responsibilities"),
        Some(json!({"workspaceId": WORKSPACE, "memberId": operator.member_id})),
    )
    .await?;
    let follow_up_selection = selections
        .first()
        .cloned()
        .ok_or_else(|| io::Error::other("the approval example has no checks to select"))?;
    send(
        app,
        reviewer,
        &format!("/api/audit-engagements/{engagement_id}/feedback"),
        json!({
            "workspaceId": WORKSPACE, "memberId": reviewer.member_id,
            "requestId": text::FOLLOW_UP_REQUEST, "action": "follow_up",
            "selection": follow_up_selection,
            "prompt": "Please confirm who approved the latest commit of this pull request before the merge.",
        }),
    )
    .await?;

    send(
        app,
        operator,
        "/api/external-findings",
        json!({
            "workspaceId": WORKSPACE, "memberId": operator.member_id,
            "requestId": text::FINDING_REQUEST,
            "title": "Example finding: plain HTTP served without HTTPS redirect",
            "scope": "Black-box test of the public demo at compliance.secoa.ai and the Trust Center page.",
            "testerMemberId": roster::TESTER,
            "remediationOwnerMemberId": roster::OPERATOR,
        }),
    )
    .await?;

    let policy_body = |request: &str| json!({"workspaceId": WORKSPACE, "memberId": operator.member_id, "requestId": request});
    let mut creation = policy_body("example-policy");
    creation["title"] = json!("Code review and change management policy");
    creation["content"] = json!(
        "Every change reaches main through a pull request. Nobody, maintainers included, pushes to main directly.\nA pull request merges only with all required checks green and an approving review of its latest commit by a code owner who did not write it. A new push dismisses an earlier approval.\nDependabot pull requests follow the same rule.\nEvery commit is signed off under the Developer Certificate of Origin.\nChanges to .github/, deploy/, the Dockerfile and the Compose files get a closer review, because they decide what runs with the repository's permissions."
    );
    let policy = send(app, operator, "/api/program/policies", creation).await?;
    let policy_id = string(&policy["revision"], "policyId")?;
    let revision = format!("/api/program/policies/{policy_id}/revisions/1");
    let mut review = policy_body("example-policy-review");
    review["decision"] = json!("approved");
    review["reason"] = json!("Matches CONTRIBUTING.md and CODEOWNERS in the repository.");
    review["singleOperator"] = json!(true);
    send(app, operator, &format!("{revision}/review"), review).await?;
    send(
        app,
        operator,
        &format!("{revision}/publish"),
        policy_body("example-policy-publication"),
    )
    .await?;
    let mut assignment = policy_body("example-policy-acknowledgement");
    assignment["recipientMemberId"] = json!(roster::PARTICIPANT);
    send(
        app,
        operator,
        &format!("{revision}/acknowledgements"),
        assignment,
    )
    .await?;
    Ok(())
}

async fn check_selections(
    app: &Router,
    state: &AppState,
    operator: &Actor,
) -> Result<Vec<Value>, Box<dyn Error>> {
    let checks = sqlx::query_scalar::<_, String>(
        "SELECT id FROM checks WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(WORKSPACE)
    .fetch_all(&state.pool)
    .await?;
    let mut selections = Vec::with_capacity(checks.len());
    for check in checks {
        let review = request(
            app,
            operator,
            Method::GET,
            &format!("/api/checks/{check}/review"),
            None,
        )
        .await?;
        selections.push(json!({
            "kind": "check", "checkId": check,
            "evidenceRevisionDigest": string(&review, "evidenceRevisionDigest")?,
        }));
    }
    Ok(selections)
}

async fn open(state: &AppState, member_id: &'static str) -> Result<Actor, Box<dyn Error>> {
    let mut connection = state.pool.acquire().await?;
    let token = access::open_preview_session(&mut connection, WORKSPACE, member_id)
        .await?
        .ok_or_else(|| io::Error::other("the example roster is incomplete"))?;
    let cookie = state.access.cookie(&token, access::SESSION_MAX_AGE_SECONDS)[0]
        .1
        .to_str()?
        .split(';')
        .next()
        .unwrap_or_default()
        .to_owned();
    Ok(Actor {
        member_id,
        cookie,
        origin: state.access.origin().to_owned(),
    })
}

async fn close(
    connection: &mut PgConnection,
    policy: &access::AccessPolicy,
    cookie: &str,
) -> Result<(), Box<dyn Error>> {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse()?);
    if let Some(digest) = policy.session_digest(&headers) {
        sqlx::query("DELETE FROM sessions WHERE digest = $1")
            .bind(digest.as_slice())
            .execute(connection)
            .await?;
    }
    Ok(())
}

pub(super) async fn send(
    app: &Router,
    actor: &Actor,
    path: &str,
    body: Value,
) -> Result<Value, Box<dyn Error>> {
    request(app, actor, Method::POST, path, Some(body)).await
}

pub(super) async fn request(
    app: &Router,
    actor: &Actor,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, Box<dyn Error>> {
    let body = body.map(|value| ("application/json", value.to_string().into_bytes()));
    call(app, actor, method, path, body).await
}

/// Posts raw file bytes with their media type, as a document upload does.
pub(super) async fn upload(
    app: &Router,
    actor: &Actor,
    path: &str,
    content_type: &str,
    bytes: Vec<u8>,
) -> Result<Value, Box<dyn Error>> {
    call(app, actor, Method::POST, path, Some((content_type, bytes))).await
}

async fn call(
    app: &Router,
    actor: &Actor,
    method: Method,
    path: &str,
    body: Option<(&str, Vec<u8>)>,
) -> Result<Value, Box<dyn Error>> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, &actor.cookie);
    if let Some((content_type, _)) = &body {
        builder = builder
            .header(header::ORIGIN, &actor.origin)
            .header(header::CONTENT_TYPE, *content_type);
    }
    let request = builder.body(body.map_or_else(Body::empty, |(_, bytes)| Body::from(bytes)))?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), RESPONSE_LIMIT).await?;
    if !status.is_success() {
        return Err(io::Error::other(format!(
            "seeding the approval example failed at {path} with status {status}"
        ))
        .into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, io::Error> {
    value[key]
        .as_str()
        .ok_or_else(|| io::Error::other(format!("seeding response is missing {key}")))
}
