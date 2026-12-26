use std::{fs, os::unix::fs::PermissionsExt};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use chrono::{Days, NaiveDate};
use open_compliance_core::scratch_database::ScratchPool;
use tempfile::TempDir;
use tower::ServiceExt;

use super::*;
use crate::control_register::starter_controls::library;
use crate::evidence_retention::engine::{
    DeleteRecordParams, ExecuteRunParams, delete_record_to_tombstone, execute_retention_run,
};
use crate::evidence_retention::{DeletionTrigger, EvidenceRetentionClass};
use crate::evidence_store::EvidenceStore;

const PACK: &str = "/api/framework-packs/custom/readiness-ops/2026";
/// A connector test this release ships.
const RULE: &str = "aws-identity-center-leavers-deactivated";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

fn control_body(workspace: &str, request: &str, title: &str) -> Value {
    json!({
        "workspaceId":workspace,"memberId":"operator","requestId":request,
        "title":title,"objective":"Synthetic objective.","scope":"Synthetic scope",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
    })
}

struct Fixture {
    _evidence_root: TempDir,
    pool: PgPool,
    app: Router,
    /// The same app with the deployment's due-soon window set.
    workspace: String,
    operator: String,
}

async fn fixture() -> Fixture {
    fixture_on(crate::test_support::connect_and_migrate_env(DATABASE).await).await
}

async fn fixture_on(pool: PgPool) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = |evidence_store| AppState {
        pool: pool.clone(),
        evidence_store,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(
        state(Some(
            EvidenceStore::open(root.path().to_path_buf()).unwrap(),
        )),
        Path::new("unused"),
    );
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    Fixture {
        _evidence_root: root,
        pool,
        app,
        workspace,
        operator,
    }
}

impl Fixture {
    fn scheduled_run(
        &self,
        evidence_class: Option<EvidenceRetentionClass>,
    ) -> ExecuteRunParams<'_> {
        ExecuteRunParams {
            workspace_id: &self.workspace,
            actor_member_id: "operator",
            trigger: DeletionTrigger::Schedule,
            evidence_class,
            reason: None,
            request_id: None,
            request_digest: None,
            due_soon: None,
        }
    }

    /// The database's UTC date, which readiness judges freshness on.
    async fn today(&self) -> NaiveDate {
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Imports the custom pack with requirements R1 to R`count`.
    async fn import_pack(&self, count: usize) {
        let mut csv = String::from("identifier,title,parent\n");
        for number in 1..=count {
            csv.push_str(&format!("R{number},Requirement {number},\n"));
        }
        let (status, imported) = call(
            &self.app,
            &format!("{PACKS}/imports"),
            Some(&self.operator),
            Some(json!({
                "workspaceId":self.workspace,"memberId":"operator","requestId":"readiness-pack","format":"csv",
                "content":csv,"framework":"readiness-ops","name":"Readiness operations","edition":"2026",
                "sourceNote":"Written by the operator","licenceNote":"Internal use"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{imported}");
    }

    /// Creates a control and maps it to `requirement`.
    async fn control(&self, title: &str, requirement: &str) -> i64 {
        let slug = requirement.to_lowercase();
        let (status, created) = call(
            &self.app,
            "/api/controls",
            Some(&self.operator),
            Some(control_body(
                &self.workspace,
                &format!("create-{slug}"),
                title,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["control"]["id"].as_str().unwrap().to_owned();
        let (status, mapped) = call(
            &self.app,
            &format!("{PACK}/mappings"),
            Some(&self.operator),
            Some(json!({
                "workspaceId":self.workspace,"memberId":"operator","requestId":format!("map-{slug}"),
                "requirementIdentifier":requirement,"controlId":id
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{mapped}");
        id.parse().unwrap()
    }

    async fn read(&self, app: &Router) -> Value {
        let (status, view) = call(
            app,
            &format!("{PACK}/readiness"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        view
    }
}

impl Fixture {
    /// Records an engagement of this workspace judged against the framework, from `from` to
    /// `until` (its first excluded day); returns its ID.
    async fn engagement(
        &self,
        request: &str,
        from: NaiveDate,
        until: NaiveDate,
        pack: bool,
    ) -> String {
        sqlx::query_scalar(
            "INSERT INTO audit_engagements
                (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
                 request_digest, framework_pack_id)
             VALUES ($1, $2, $3, $4, 'operator', $2, sha256($2::bytea),
                     (SELECT p.id FROM framework_packs p
                      WHERE p.workspace_id = $1 AND p.framework = 'readiness-ops' AND $5))
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(request)
        .bind(from)
        .bind(until)
        .bind(pack)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Moves a column of this workspace's rows to `days` days ago, where `filter` holds.
    async fn backdate(&self, table: &str, column: &str, days: i32, filter: &str) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET {column} = statement_timestamp() - make_interval(days => $2)
             WHERE workspace_id = $1 AND ({filter})"
        )))
        .bind(&self.workspace)
        .bind(days)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// The ZIP of a control's evidence, whose own lists are stored as plain text.
    async fn exported(&self, control: i64, period: Option<(NaiveDate, NaiveDate)>) -> String {
        let mut body = json!({"workspaceId":self.workspace,"memberId":"operator"});
        if let Some((from, to)) = period {
            body["from"] = json!(from);
            body["to"] = json!(to);
        }
        let request = Request::post(format!("/api/controls/{control}/evidence-archive"))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &self.operator)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let zip = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        String::from_utf8_lossy(&zip).into_owned()
    }

    async fn read_period(&self, period: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{PACK}/readiness?period={period}"),
            Some(&self.operator),
            None,
        )
        .await
    }
}

impl Fixture {
    /// Makes `control`'s original definition collect evidence every `interval`.
    async fn recurring(&self, control: i64, interval: &str) {
        sqlx::query(
            "UPDATE program_controls SET evidence_cadence = 'periodic_manual', evidence_interval = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(interval)
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

fn periods_of<'a>(view: &'a Value, title: &str) -> Option<&'a Vec<Value>> {
    view["evidencePeriods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|control| control["title"] == title)
        .map(|control| control["periods"].as_array().unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_this_frameworks_closed_periods_are_listed_latest_first_and_each_other_is_refused() {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(1).await;
    let quarterly = f.control("Quarterly control", "R1").await;
    f.recurring(quarterly, "quarterly").await;
    f.backdate("program_controls", "created_at", 400, "TRUE")
        .await;
    f.backdate("framework_requirement_mappings", "mapped_at", 400, "TRUE")
        .await;
    // A period that ended yesterday is closed; one ending today is not.
    let yesterday = f
        .engagement("yesterday", today - Days::new(90), today, true)
        .await;
    let running = f
        .engagement("running", today - Days::new(90), today + Days::new(1), true)
        .await;
    let earlier = f
        .engagement(
            "earlier",
            today - Days::new(300),
            today - Days::new(100),
            true,
        )
        .await;
    // A point-in-time engagement, judged on its as-of date only.
    let as_of = today - Days::new(50);
    let point: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
            (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
             request_digest, framework_pack_id, assurance_type, as_of_on)
         SELECT $1, 'Type 1 report', $2, $2 + 1, 'operator', 'point', sha256('point'::bytea), p.id,
                'soc2_type1', $2
         FROM framework_packs p WHERE p.workspace_id = $1 AND p.framework = 'readiness-ops'
         RETURNING id",
    )
    .bind(&f.workspace)
    .bind(as_of)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    // A closed engagement judged against another framework of this workspace.
    let (status, imported) = call(
        &f.app,
        &format!("{PACKS}/imports"),
        Some(&f.operator),
        Some(json!({
            "workspaceId":f.workspace,"memberId":"operator","requestId":"second-pack","format":"csv",
            "content":"identifier,title,parent\nS1,Second requirement,\n","framework":"second-ops",
            "name":"Second operations","edition":"2026","sourceNote":"Written by the operator",
            "licenceNote":"Internal use"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let other_framework: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
            (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
             request_digest, framework_pack_id)
         SELECT $1, 'Second audit', $2, $3, 'operator', 'second', sha256('second'::bytea), p.id
         FROM framework_packs p WHERE p.workspace_id = $1 AND p.framework = 'second-ops'
         RETURNING id",
    )
    .bind(&f.workspace)
    .bind(today - Days::new(90))
    .bind(today - Days::new(5))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    // A closed engagement of another workspace, judged against its own pack of this framework.
    let other = fixture().await;
    other.import_pack(1).await;
    let foreign = other
        .engagement("foreign", today - Days::new(90), today - Days::new(5), true)
        .await;

    let now = f.read(&f.app).await;
    let listed: Vec<&str> = now["periods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|period| period["engagementId"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        [yesterday.as_str(), point.as_str(), earlier.as_str()]
    );
    assert_eq!(now["periods"][0]["lastDay"], json!(today - Days::new(1)));
    for refused in [
        &running,
        &other_framework,
        &foreign,
        &"no-such-period".to_owned(),
    ] {
        assert_eq!(
            f.read_period(refused).await,
            (
                StatusCode::NOT_FOUND,
                json!({"error":"audit_period_unavailable"})
            ),
            "{refused}"
        );
    }

    // The point-in-time engagement has no first day and no evidence by period, though its
    // control collects evidence every quarter.
    let (status, then) = f.read_period(&point).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    assert_eq!(then["period"]["startsOn"], Value::Null);
    assert_eq!(then["period"]["lastDay"], json!(as_of));
    assert_eq!(then["readiness"]["judgedOn"], json!(as_of));
    assert_eq!(then["evidencePeriods"], json!([]));
    // The operating period that ended yesterday lists the control's quarters.
    let (status, then) = f.read_period(&yesterday).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    assert_eq!(then["readiness"]["judgedOn"], json!(today - Days::new(1)));
    assert!(periods_of(&then, "Quarterly control").is_some(), "{then}");

    a_past_day_counts_an_automated_item_through_the_controls_own_test().await;
    let url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run_scratch_pool(
        ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
        "oc_figure_refused",
        10,
        |scratch| async move { evidence_stays_while_an_audits_figure_cannot_be_stored(scratch).await },
    )
    .await;
    a_failure_attached_later_holds_the_days_before_it_was_attached().await;
    a_custom_test_checks_a_control_from_the_day_it_named_it().await;
    a_test_the_library_gains_checks_an_adopted_control_from_that_day().await;
    a_past_day_doubts_pull_requests_while_a_window_was_not_read().await;
    a_past_day_doubts_passes_while_another_account_was_not_read().await;
    a_requirement_that_does_not_apply_leaves_every_figure_and_stays_listed().await;
    a_chosen_level_counts_only_its_requirements_everywhere().await;
}

impl Fixture {
    /// Adopts the starter control for change approval and answers its ID.
    async fn adopt_change_approval(&self) -> String {
        let soc2 = format!("{PACKS}/shipped/aicpa-soc2-security/2017/activation");
        let on = activation(&self.workspace, "soc2-on", true);
        call(&self.app, &soc2, Some(&self.operator), Some(on)).await;
        let version = self.get("/api/starter-controls").await["version"].clone();
        let (status, created) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":"operator","requestId":"adopt",
                "libraryVersion":version,"entryIds":["change-approval"],"ownerMemberId":"operator",
                "packs":[{"framework":"aicpa-soc2-security","edition":"2017"}]}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["adoption"]["created"][0]["controlId"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Decides whether `requirement` of the pack at `pack` applies.
    async fn decide(&self, pack: &str, requirement: &str, body: Value) -> (StatusCode, Value) {
        self.put(
            format!("{pack}/requirements/{requirement}/applicability"),
            body,
        )
        .await
    }

    async fn put(&self, path: String, body: Value) -> (StatusCode, Value) {
        put_call(&self.app, &path, &self.operator, body).await
    }

    async fn get(&self, path: &str) -> Value {
        let (status, view) = call(&self.app, path, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {view}");
        view
    }

    /// Chooses the level of the framework at `pack`.
    async fn choose_level(&self, pack: &str, body: Value) -> (StatusCode, Value) {
        self.put(format!("{pack}/level"), body).await
    }

    /// The figure's requirements that apply and that do not, today or on a period's last day.
    async fn applying(&self, period: Option<&str>) -> (Value, Value) {
        let period = period.map_or_else(String::new, |id| format!("?period={id}"));
        let view = self.get(&format!("{PACK}/readiness{period}")).await;
        let figure = &view["readiness"]["figure"];
        (
            figure["applicable"].clone(),
            figure["notApplicable"].clone(),
        )
    }
}

pub(super) async fn put_call(
    app: &Router,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::put(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let answer = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&answer).unwrap())
}

async fn a_chosen_level_counts_only_its_requirements_everywhere() {
    let f = fixture().await;
    let adopted = f.adopt_change_approval().await;
    let cmmc = format!("{PACKS}/shipped/cmmc/2.0-32cfr170");
    let (status, active) = call(
        &f.app,
        &format!("{cmmc}/activation"),
        Some(&f.operator),
        Some(activation(&f.workspace, "cmmc-on", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{active}");
    // Applicable requirements in the figure, in the list of frameworks and in the open list, and
    // those outside the level.
    let counted = async || {
        let figure = f.get(&format!("{cmmc}/readiness")).await["readiness"]["figure"].clone();
        let gaps = f.get(&format!("{cmmc}/requirements")).await;
        let packs = f.get(PACKS).await;
        let listed = packs["packs"].as_array().unwrap();
        let listed = listed.iter().find(|pack| pack["framework"] == "cmmc");
        let listed = listed.unwrap();
        assert_eq!(listed["readiness"], figure);
        for count in [
            &listed["requirementCount"],
            &gaps["pack"]["requirementCount"],
            &gaps["counts"]["noControl"],
        ] {
            assert_eq!(*count, figure["applicable"], "{listed}");
        }
        assert_eq!(
            gaps["counts"].get("outsideLevel"),
            figure.get("outsideLevel")
        );
        (figure["applicable"].clone(), figure["outsideLevel"].clone())
    };
    // The CMMC requirements offered for the adopted control: in the list, and on the control itself.
    let offered = async || {
        let library = f.get("/api/starter-controls").await;
        let listed = library["mappingUpdates"].as_array().unwrap().iter();
        let listed: Vec<Value> = listed
            .flat_map(|update| update["requirements"].as_array().unwrap().clone())
            .filter(|item| item["framework"] == "cmmc")
            .map(|item| item["identifier"].clone())
            .collect();
        let path = format!("/api/starter-controls/controls/{adopted}/library-update");
        let added = f.get(&path).await["addedRequirements"].clone();
        let added = added.as_array().unwrap().iter();
        let added: Vec<Value> = added
            .filter(|item| item["framework"] == "cmmc" && item["packActive"] == true)
            .map(|item| item["identifier"].clone())
            .collect();
        assert_eq!(listed, added);
        listed
    };
    assert_eq!(counted().await, (json!(149), Value::Null));
    let every_offer = offered().await;
    let first = every_offer[0].as_str().unwrap();
    for (applies, count) in [(false, every_offer.len() - 1), (true, every_offer.len())] {
        let decision = json!({"applies":applies,"reason":"Synthetic reason."});
        let (status, answer) = f.decide(&cmmc, first, decision).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(offered().await.len(), count);
    }
    for refused in [
        json!({"level":"L4"}),
        json!({"level":"L2","withPrivacy":true}),
    ] {
        let (status, _) = f.choose_level(&cmmc, refused).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // Another workspace's pack reads as one that does not exist.
    let other = fixture().await;
    f.import_pack(1).await;
    assert_eq!(
        other.choose_level(PACK, json!({"level":"L2"})).await,
        other
            .choose_level(&format!("{PACK}9"), json!({"level":"L2"}))
            .await
    );
    let today = f.today().await;
    let closed = f
        .engagement("level", today, today + Days::new(5), true)
        .await;
    // Level 2 restates Level 1, and Level 3 adds to Level 2.
    for (level, applicable, outside) in [("L1", 15, 134), ("L2", 110, 39), ("L3", 134, 15)] {
        let (status, chosen) = f.choose_level(&cmmc, json!({"level":level})).await;
        assert_eq!(status, StatusCode::OK, "{chosen}");
        assert_eq!(chosen["levels"]["chosen"]["level"], level);
        assert_eq!(counted().await, (json!(applicable), json!(outside)));
        // Change approval belongs to Level 2, so Level 1 offers no mapping to it.
        assert_eq!(offered().await.is_empty(), level == "L1");
        if level == "L1" {
            // An audit closed now keeps this level in its line and in its figure.
            sqlx::query(
                "UPDATE audit_engagements SET revoked_at = statement_timestamp(),
                        revoked_by_member_id = 'operator',
                        framework_pack_id = (SELECT id FROM framework_packs
                                             WHERE workspace_id = $1 AND framework = 'cmmc')
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&f.workspace)
            .bind(&closed)
            .execute(&f.pool)
            .await
            .unwrap();
        }
        let audited = f.get(&format!("/api/audit-engagements/{closed}")).await;
        let figure = &audited["frameworkReadiness"]["figure"];
        assert_eq!(audited["frameworkLevel"]["level"], "L1");
        assert_eq!(audited["frameworkLevel"]["outsideLevel"], 134);
        assert_eq!(figure["level"]["level"], "L1");
        assert_eq!(figure["applicable"], 15);
    }
    let (status, back) = f.choose_level(&cmmc, json!({"level":null})).await;
    assert_eq!(status, StatusCode::OK, "{back}");
    assert_eq!(counted().await, (json!(149), Value::Null));
}

async fn a_requirement_that_does_not_apply_leaves_every_figure_and_stays_listed() {
    const REASON: &str = "We take no card payments.";
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(3).await;
    let control = f.control("Card data control", "R2").await;
    let open = f
        .engagement("open", today - Days::new(90), today + Days::new(5), true)
        .await;
    let closed = f
        .engagement("closed", today - Days::new(90), today, true)
        .await;
    f.backdate("audit_engagements", "created_at", 60, "TRUE")
        .await;
    let leave_out = || json!({"applies":false,"reason":REASON});

    let (status, _) = f
        .decide(PACK, "R2", json!({"applies":false,"reason":" "}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Another workspace's pack reads as one that does not exist.
    let other = fixture().await;
    assert_eq!(
        other.decide(PACK, "R2", leave_out()).await,
        other.decide(PACK, "missing", leave_out()).await
    );
    let (status, decided) = f.decide(PACK, "R2", leave_out()).await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(decided["applicability"]["notApplicable"], true);

    // Out of today's figure and the list's counts, in sight with its reason, and in the closed
    // period as before: nobody had decided anything by then.
    assert_eq!(f.applying(None).await, (json!(2), json!(1)));
    assert_eq!(f.applying(Some(&closed)).await, (json!(3), json!(0)));
    let gaps = f.get(&format!("{PACK}/requirements")).await;
    assert_eq!(
        gaps["counts"],
        json!({"noControl":2,"mapped":0,"notApplicable":1})
    );
    assert_eq!(gaps["pack"]["requirementCount"], 2);
    let shown = requirement(&gaps, "R2");
    assert_eq!(shown["state"], "not_applicable");
    assert_eq!(shown["readiness"], "not_applicable");
    assert_eq!(shown["applicability"]["decisions"][0]["reason"], REASON);
    let packs = f.get(PACKS).await;
    let listed = packs["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pack| pack["framework"] == "readiness-ops")
        .unwrap();
    assert_eq!(listed["requirementCount"], 2);
    assert_eq!(listed["readiness"]["applicable"], 2);

    // The audit names it with the reason; one closed before the decision does not.
    let audited = f.get(&format!("/api/audit-engagements/{open}")).await;
    assert_eq!(audited["requirementsNotApplicable"][0]["identifier"], "R2");
    assert_eq!(audited["requirementsNotApplicable"][0]["reason"], REASON);
    // Switching the framework off later takes nothing out of an audit that was closed before.
    sqlx::query(
        "UPDATE audit_engagements SET revoked_at = statement_timestamp(), revoked_by_member_id = 'operator'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(&open)
    .execute(&f.pool)
    .await
    .unwrap();
    // Neither does a decision made after it was closed, even on the same day, add to it.
    let (status, later) = f.decide(PACK, "R3", leave_out()).await;
    assert_eq!(status, StatusCode::OK, "{later}");
    for (request, active) in [("ops-off", false), ("ops-on", true)] {
        let (status, switched) = call(
            &f.app,
            &format!("{PACK}/activation"),
            Some(&f.operator),
            Some(activation(&f.workspace, request, active)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{switched}");
        let kept = f.get(&format!("/api/audit-engagements/{open}")).await;
        let listed = kept["requirementsNotApplicable"].as_array().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["identifier"], "R2");
    }
    let (status, back) = f.decide(PACK, "R3", json!({"applies":true})).await;
    assert_eq!(status, StatusCode::OK, "{back}");
    // The period of the other one ended before the decision, so its list has none.
    sqlx::query(
        "UPDATE audit_engagements SET revoked_at = statement_timestamp() - interval '1 day',
                revoked_by_member_id = 'operator'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(&closed)
    .execute(&f.pool)
    .await
    .unwrap();
    let before = f.get(&format!("/api/audit-engagements/{closed}")).await;
    assert_eq!(before.get("requirementsNotApplicable"), None);
    // The control itself still counts elsewhere.
    assert!(
        !f.exported(control, None)
            .await
            .contains("not-applicable.csv")
    );

    let (status, back) = f.decide(PACK, "R2", json!({"applies":true})).await;
    assert_eq!(status, StatusCode::OK, "{back}");
    assert_eq!(
        back["applicability"]["decisions"].as_array().unwrap().len(),
        2
    );
    assert_eq!(f.applying(None).await, (json!(3), json!(0)));

    // Nobody leaves out a clause of ISO/IEC 27001, and its Annex A is decided in the statement.
    let iso = format!("{PACKS}/shipped/iso-iec-27001/2022");
    let (status, active) = call(
        &f.app,
        &format!("{iso}/activation"),
        Some(&f.operator),
        Some(activation(&f.workspace, "iso-on", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{active}");
    for (identifier, code) in [
        ("5.2", "requirement_always_applies"),
        ("A.5.1", "requirement_in_statement"),
    ] {
        let refused = f.decide(&iso, identifier, leave_out()).await;
        assert_eq!(refused, (StatusCode::CONFLICT, json!({"error":code})));
    }
}

/// The first of the days the Trends checks below read, counted back from today.
const TREND_DAYS: u64 = 3;
/// When a connector run was recorded: before those days, and recent enough for a pass to count.
const RUN_DAYS_AGO: i32 = 5;
/// A run too old for a pass to count; a failure still does.
const OLD_RUN_DAYS_AGO: i32 = 40;

impl Fixture {
    /// One requirement with a control, both on record long before the days Trends is read for.
    async fn long_standing_control(&self) -> i64 {
        self.import_pack(1).await;
        let control = self.control("Automated control", "R1").await;
        for (table, column) in [
            ("program_controls", "created_at"),
            ("framework_requirement_mappings", "mapped_at"),
            ("framework_pack_activations", "recorded_at"),
        ] {
            self.backdate(table, column, 400, "TRUE").await;
        }
        control
    }

    /// Records a run of `rule`, on a target of its own, as the check `id`.
    async fn connector_run(&self, id: &str, rule: &str, status: &str, days_ago: i32) {
        sqlx::query(
            "WITH run AS (
                 INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
                 VALUES ($1,$5,'Synthetic run','Synthetic','northwind-production',
                         statement_timestamp()-make_interval(days=>$4),$3::check_status,$2||'@1')
                 RETURNING workspace_id,id
             )
             INSERT INTO connector_check_records
                 (workspace_id,check_id,provider,rule_id,rule_version,target_id,target_name,coverage,
                  coverage_reasons,record)
             SELECT workspace_id,id,CASE WHEN $2 LIKE 'github.%' THEN 'github'
                                          WHEN $2 LIKE 'azure-%' THEN 'azure' ELSE 'aws' END,
                    $2,$2||'@1',id,id,'complete','{}','{}' FROM run",
        )
        .bind(&self.workspace)
        .bind(rule)
        .bind(status)
        .bind(days_ago)
        .bind(id)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Records the next run of [`RULE`] on the target `target`, which becomes its latest.
    async fn next_run_on(&self, target: &str, id: &str, status: &str, days_ago: i32) {
        self.connector_run(id, RULE, status, days_ago).await;
        for sql in [
            "DELETE FROM live_connector_heads WHERE workspace_id=$1 AND target_id=$3 AND check_id<>$2",
            "WITH heads AS (UPDATE live_connector_heads SET target_id=$3
                            WHERE workspace_id=$1 AND check_id=$2)
             UPDATE connector_check_records SET target_id=$3 WHERE workspace_id=$1 AND check_id=$2",
        ] {
            sqlx::query(sql)
                .bind(&self.workspace)
                .bind(id)
                .bind(target)
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    /// Names the resources that the failed run `failure` failed on.
    async fn failed_on(&self, failure: &str, resources: &[&str]) {
        let resources: Vec<Value> = resources.iter().map(|id| json!({ "id": id })).collect();
        sqlx::query(
            "UPDATE connector_check_records SET record=$3 WHERE workspace_id=$1 AND check_id=$2",
        )
        .bind(&self.workspace)
        .bind(failure)
        .bind(json!({ "failingResources": resources }))
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Says that the run `run` left `resources` out of the tests.
    async fn left_out(&self, run: &str, resources: &[&str]) {
        sqlx::query(
            "WITH listed AS (
                 INSERT INTO assets (workspace_id,kind,provider,source,provider_id,name,state,
                                     details,first_seen_at,last_seen_at,changed_at)
                 VALUES ($1,'system','aws','example',$2,$2,'active','{}',now(),now(),now())
                 RETURNING id
             ), decided AS (
                 INSERT INTO asset_events (workspace_id,asset_id,at,event,after,member_id)
                 SELECT $1,id,now(),'left_out_of_tests','{\"reason\":\"A trial.\"}','operator' FROM listed
                 RETURNING asset_id,id
             )
             INSERT INTO connector_check_left_out (workspace_id,check_id,asset_id,event_id,failed)
             SELECT $1,$2,asset_id,id,$3 FROM decided",
        )
        .bind(&self.workspace)
        .bind(run)
        .bind(json!(resources))
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// A long-standing control checked by `rule`, with evidence of its own, so that only the test
    /// can keep its requirement from being met.
    async fn evidenced_control(&self, rule: &str) -> i64 {
        let control = self.long_standing_control().await;
        sqlx::query(
            "UPDATE program_controls SET evidence_cadence='continuous_automated',automated_rule=$3||'@1'
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(rule)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO control_manual_evidence
            (workspace_id,control_id,control_revision,title,document_reference,document_digest,
             evidence_on,submitted_by_member_id,request_id,recorded_at)
         VALUES ($1,$2,1,'Review','review','sha256:'||repeat('b',64),$3,'operator','manual',
                 statement_timestamp()-interval '10 days')",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(self.today().await - Days::new(10))
        .execute(&self.pool)
        .await
        .unwrap();
        control
    }

    /// How many tests failed, passed and had no result at the end of the last seven days, today
    /// included, whether or not they ran in them.
    async fn tests_this_week(&self) -> [Option<i64>; 3] {
        /// Long enough for the report to be cut into weeks.
        const PERIOD_DAYS: u64 = 41;
        let today = self.today().await;
        let (status, trends) = call(
            &self.app,
            &format!(
                "/api/workspace/trends?from={}&to={today}",
                today - Days::new(PERIOD_DAYS)
            ),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{trends}");
        let week = trends["tests"].as_array().unwrap().last().unwrap().clone();
        ["failed", "passed", "noResult"].map(|result| week[result].as_i64())
    }

    /// Deletes the check `id` the way a retention run does.
    async fn delete_result(&self, id: &str) {
        let mut tx = self.pool.begin().await.unwrap();
        delete_record_to_tombstone(
            &mut tx,
            DeleteRecordParams {
                workspace_id: &self.workspace,
                evidence_class: EvidenceRetentionClass::ConnectorReceipts,
                record_id: id,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Schedule,
                reason: "Synthetic retention",
                dsr_request_id: None,
                verify_due: false,
                check_blockers: false,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    /// The requirements met on each of the last days and today, as Trends reads them; none where it
    /// shows a gap.
    async fn met_by_day(&self) -> Vec<Option<i64>> {
        let today = self.today().await;
        let (status, trends) = call(
            &self.app,
            &format!(
                "/api/workspace/trends?from={}&to={today}",
                today - Days::new(TREND_DAYS)
            ),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{trends}");
        trends["frameworks"][0]["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|figure| figure["met"].as_i64())
            .collect()
    }
}

/// A past day follows today's rule: a required automated evidence item is covered by the test it
/// reads, though nobody attached a result.
async fn a_past_day_counts_an_automated_item_through_the_controls_own_test() {
    let f = fixture().await;
    let control = f.long_standing_control().await;
    let (status, created) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items"),
        Some(&f.operator),
        Some(json!({
            "workspaceId":f.workspace,"memberId":"operator","requestId":"automated-item",
            "name":"Automated result","description":"Required automated evidence item.",
            "type":"automated","cadence":"continuous","interval":null,"providingRole":"Engineering",
            "need":"required","requiredWhen":null,"rule":format!("{RULE}@1")
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    f.backdate("control_evidence_items", "created_at", 400, "TRUE")
        .await;
    f.backdate("control_evidence_item_revisions", "revised_at", 400, "TRUE")
        .await;
    f.connector_run("run", RULE, "passed", RUN_DAYS_AGO).await;
    assert_eq!(f.met_by_day().await, [Some(1); 4]);
    // The framework page and the audit read a period that ended yesterday as Trends reads that day.
    let today = f.today().await;
    let ended = f
        .engagement("ended", today - Days::new(90), today, true)
        .await;
    let as_of_yesterday = async || {
        let (status, then) = f.read_period(&ended).await;
        assert_eq!(status, StatusCode::OK, "{then}");
        let audited = f.get(&format!("/api/audit-engagements/{ended}")).await;
        let audited = &audited["frameworkReadiness"];
        assert_eq!(audited["figure"], then["readiness"]["figure"]);
        assert_eq!(
            audited["resultsDeleted"],
            then["readiness"]["resultsDeleted"]
        );
        let deleted = audited["resultsDeleted"].as_bool().unwrap();
        (!deleted).then(|| audited["figure"]["met"].as_i64().unwrap())
    };
    assert_eq!(as_of_yesterday().await, Some(1));
    // Before the framework was added its figure is a gap, as in Trends.
    for (added, was_active) in [(0, false), (400, true)] {
        f.backdate("framework_pack_activations", "recorded_at", added, "TRUE")
            .await;
        let audited = f.get(&format!("/api/audit-engagements/{ended}")).await;
        let (_, then) = f.read_period(&ended).await;
        for readiness in [&audited["frameworkReadiness"], &then["readiness"]] {
            assert_eq!(readiness["wasActive"], was_active, "{readiness}");
        }
        assert_eq!(f.met_by_day().await[2].is_some(), was_active);
    }

    // A pass counts until a member disconnects its source, on a past day as today.
    assert_eq!(f.tests_this_week().await, [Some(0), Some(1), Some(0)]);
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id,provider,resources,updated_by_member_id,
                                          disconnected_by_member_id,disconnected_at)
         VALUES ($1,'aws','{northwind-production}','operator','operator',
                 statement_timestamp()-interval '2 days')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(f.met_by_day().await, [Some(1), Some(0), Some(0), Some(0)]);
    assert_eq!(f.tests_this_week().await, [Some(0), Some(0), Some(1)]);
    assert_eq!(as_of_yesterday().await, Some(0));

    // Connecting it again leaves the days without it as they were, and the old pass gone.
    for sql in [
        "INSERT INTO connector_settings_removals
             (workspace_id,provider,removed_at,removed_by_member_id,restored_at)
         SELECT workspace_id,provider,disconnected_at,'operator',statement_timestamp()
         FROM connector_inventory WHERE workspace_id=$1",
        "UPDATE connector_inventory SET disconnected_at=NULL,disconnected_by_member_id=NULL
         WHERE workspace_id=$1",
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    assert_eq!(f.met_by_day().await, [Some(1), Some(0), Some(0), Some(0)]);

    // Once retention has deleted the result, the days it counted on are a gap, never a figure. An audit
    // that was over keeps the figure the run stored first.
    let kept = f
        .engagement(
            "kept",
            today - Days::new(90),
            today - Days::new(TREND_DAYS - 1),
            true,
        )
        .await;
    // The other audit is one whose figure nobody could store in time.
    sqlx::query(
        "INSERT INTO audit_engagement_figures (workspace_id,engagement_id,pack_id,decided_before)
         SELECT workspace_id,id,framework_pack_id,period_until::timestamp AT TIME ZONE 'UTC'
         FROM audit_engagements WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&f.workspace)
    .bind(&ended)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks SET retention_due_at=statement_timestamp()-interval '1 day'
         WHERE workspace_id=$1 AND id='run'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, before) = f.read_period(&kept).await;
    assert!(before["readiness"]["kept"].is_null(), "{before}");
    // An audit closed just now is not left for the next pass, and a run does not wait for a member who
    // is adding evidence to an audit: that member would wait for the run in turn.
    let closed_now = f
        .engagement(
            "closed-now",
            today - Days::new(90),
            today + Days::new(30),
            true,
        )
        .await;
    sqlx::query(
        "UPDATE audit_engagements SET completed_at=statement_timestamp(),completed_by_member_id='operator'
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&f.workspace)
    .bind(&closed_now)
    .execute(&f.pool)
    .await
    .unwrap();
    let mut adding = f.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM audit_engagements WHERE workspace_id=$1 FOR UPDATE")
        .bind(&f.workspace)
        .fetch_all(&mut *adding)
        .await
        .unwrap();
    let run = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        execute_retention_run(&f.pool, None, f.scheduled_run(None)),
    )
    .await
    .expect("the run waits for no audit's row")
    .unwrap();
    adding.rollback().await.unwrap();
    assert_eq!(run.deleted_count, 1);
    let stored: bool = sqlx::query_scalar(
        "SELECT figure IS NOT NULL FROM audit_engagement_figures
         WHERE workspace_id=$1 AND engagement_id=$2",
    )
    .bind(&f.workspace)
    .bind(&closed_now)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(stored);
    assert_eq!(f.met_by_day().await, [None, None, None, Some(0)]);
    assert_eq!(as_of_yesterday().await, None);
    let (_, after) = f.read_period(&kept).await;
    assert_eq!(after["readiness"]["figure"], before["readiness"]["figure"]);
    assert_eq!(after["readiness"]["figure"]["met"], 1);
    assert_eq!(after["readiness"]["resultsDeleted"], false);
    assert_eq!(after["readiness"]["kept"]["listsMatch"], false);
    // It is the audit's own moment that was stored: another period has no figure of its own.
    for (moved, met) in [(1, None), (-1, Some(1))] {
        sqlx::query("UPDATE audit_engagements SET period_until=period_until+$3 WHERE workspace_id=$1 AND id=$2")
            .bind(&f.workspace)
            .bind(&kept)
            .bind(moved)
            .execute(&f.pool)
            .await
            .unwrap();
        let audited = f.get(&format!("/api/audit-engagements/{kept}")).await;
        let audited = &audited["frameworkReadiness"];
        assert_eq!(audited["resultsDeleted"], met.is_none(), "{audited}");
        if met.is_some() {
            assert_eq!(audited["figure"], before["readiness"]["figure"]);
        }
    }
}

/// While an audit's figure cannot be stored, what it rests on stays and the other classes are still worked
/// on. Needs a database of its own: a trigger refuses every figure.
async fn evidence_stays_while_an_audits_figure_cannot_be_stored(scratch: ScratchPool) {
    let f = fixture_on(scratch.pool().clone()).await;
    f.long_standing_control().await;
    f.connector_run("run", RULE, "passed", RUN_DAYS_AGO).await;
    let today = f.today().await;
    f.engagement("ended", today - Days::new(90), today, true)
        .await;
    sqlx::query(
        "UPDATE checks SET retention_due_at=statement_timestamp()-interval '1 day'
         WHERE workspace_id=$1 AND id='run'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_figure() RETURNS trigger LANGUAGE plpgsql
         AS $$ BEGIN RAISE EXCEPTION 'no figure can be stored'; END $$;
         CREATE TRIGGER refuse_figure BEFORE INSERT ON audit_engagement_figures
         FOR EACH ROW EXECUTE FUNCTION refuse_figure()",
    )
    .execute(scratch.pool())
    .await
    .unwrap();
    let run = execute_retention_run(&f.pool, None, f.scheduled_run(None))
        .await
        .unwrap();
    assert_eq!(run.deleted_count, 0);
    let class = Some(EvidenceRetentionClass::ConnectorReceipts);
    let refused = execute_retention_run(&f.pool, None, f.scheduled_run(class))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.code(), crate::ErrorCode::AuditFigureNotStored);
    let not_stored =
        || async { f.get("/api/retention/overview").await["auditFigureNotStored"].clone() };
    assert_eq!(not_stored().await, false, "nothing is ever deleted");
    sqlx::query(
        "INSERT INTO evidence_retention_rules
             (workspace_id,evidence_class,retention_days,updated_by_member_id)
         VALUES ($1,'connector_receipts',365,'operator')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(not_stored().await, true);
    let preview = f.get("/api/retention/preview").await;
    assert_eq!(preview["eligibleCount"], 0, "{preview}");
    assert_eq!(preview["held"][0]["blockers"][0]["kind"], "audit_figure");
    sqlx::raw_sql("DROP FUNCTION refuse_figure() CASCADE")
        .execute(scratch.pool())
        .await
        .unwrap();
    // A figure that only waits for the next pass is no failure.
    assert_eq!(not_stored().await, false);
    assert_eq!(f.get("/api/retention/preview").await["eligibleCount"], 1);
}

/// A failed result somebody attaches today still held its control back on the days before.
async fn a_failure_attached_later_holds_the_days_before_it_was_attached() {
    const DISCONNECT: &str = "INSERT INTO connector_inventory
             (workspace_id,provider,resources,updated_by_member_id,disconnected_by_member_id,disconnected_at)
         VALUES ($1,'aws','{northwind-production}','operator','operator',statement_timestamp())";
    let f = fixture().await;
    let control = f.evidenced_control(RULE).await;
    assert_eq!(f.met_by_day().await, [Some(1); 4]);

    // Deleting a failure that a later run had replaced changes no day.
    f.connector_run("old", RULE, "failed", OLD_RUN_DAYS_AGO)
        .await;
    assert_eq!(f.met_by_day().await, [Some(0); 4]);
    // A failure counts until a later run replaces it, also in a week in which its test did not run.
    assert_eq!(f.tests_this_week().await, [Some(1), Some(0), Some(0)]);
    f.connector_run("newer", RULE, "passed", RUN_DAYS_AGO).await;
    sqlx::query(
        "UPDATE connector_check_records SET target_id='old' WHERE workspace_id=$1 AND check_id='newer'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    f.delete_result("old").await;
    assert_eq!(f.met_by_day().await, [Some(1); 4]);
    f.connector_run("run", RULE, "failed", RUN_DAYS_AGO).await;
    assert_eq!(f.met_by_day().await, [Some(0); 4]);
    let today = f.today().await;
    let ended = f
        .engagement("ended", today - Days::new(90), today, true)
        .await;
    let (_, then) = f.read_period(&ended).await;
    let missing = &then["readiness"]["checks"]["missing"];
    assert_eq!(missing[0]["title"], "Synthetic run", "{then}");
    // A test decided as not applicable holds nothing back from that day on, and still did before.
    sqlx::query(
        "INSERT INTO test_applicability_decisions (workspace_id,rule_id,applies,reason,decided_by_member_id,decided_at)
         VALUES ($1,$2,false,'Not used here','operator',statement_timestamp()-interval '1 day')",
    )
    .bind(&f.workspace)
    .bind(RULE)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(f.met_by_day().await, [Some(0), Some(0), Some(1), Some(1)]);
    sqlx::query("DELETE FROM test_applicability_decisions WHERE workspace_id=$1")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    let (status, review) = call(&f.app, "/api/checks/run/review", Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let (status, linked) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId":f.workspace,"memberId":"operator","expectedRevision":1,"checkId":"run",
            "evidenceRevisionDigest":review["evidenceRevisionDigest"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(f.met_by_day().await, [Some(0); 4]);

    // One that nothing had replaced still counted, however old: its days have no figure.
    f.connector_run("unreplaced", RULE, "failed", OLD_RUN_DAYS_AGO)
        .await;
    f.delete_result("unreplaced").await;
    assert_eq!(f.met_by_day().await, [None, None, None, Some(0)]);

    // The link keeps the failure it was made with and names the later run on the same target only.
    f.connector_run("elsewhere", RULE, "insufficient_evidence", 0)
        .await;
    f.connector_run("later", RULE, "passed", 0).await;
    for sql in [
        "DELETE FROM live_connector_heads WHERE workspace_id=$1 AND target_id='run'",
        "WITH heads AS (UPDATE live_connector_heads SET target_id='run'
                        WHERE workspace_id=$1 AND check_id='later')
         UPDATE connector_check_records SET target_id='run' WHERE workspace_id=$1 AND check_id='later'",
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    let path = format!("/api/controls/{control}/evidence-links");
    let (status, links) = call(&f.app, &path, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{links}");
    assert_eq!(links["links"][0]["result"], "failed", "{links}");
    assert_eq!(
        links["links"][0]["newerResult"]["result"], "passed",
        "{links}"
    );
    // A reviewer granted only the linked run is not told about the later one.
    let reviewer = sign_in(&f.pool, &f.app, &f.workspace, "reviewer", Role::Reviewer).await;
    sqlx::query("INSERT INTO review_grants (workspace_id, member_id, check_id) VALUES ($1, 'reviewer', 'run')")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    for (cookie, newer) in [(&f.operator, json!("passed")), (&reviewer, Value::Null)] {
        let path = "/api/check-summaries?newerResults=true&limit=100";
        let (status, page) = call(&f.app, path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let checks = page["checks"].as_array().unwrap();
        let run = checks.iter().find(|check| check["id"] == "run").unwrap();
        assert_eq!(run["newerResult"]["result"], newer, "{run}");
    }

    // A failure does not count on the days its repository was out of scope. Once it is back, the
    // test has no answer until a run reads the repository again, whatever it says elsewhere.
    let f = fixture().await;
    f.evidenced_control(RULE).await;
    f.connector_run("old", RULE, "failed", OLD_RUN_DAYS_AGO)
        .await;
    for (sql, met) in [
        (
            "WITH heads AS (UPDATE live_connector_heads SET provider='gitlab',target_id='old'
                            WHERE workspace_id=$1)
             UPDATE connector_check_records SET provider='gitlab',target_id='old'
             WHERE workspace_id=$1",
            [Some(0); 4],
        ),
        (
            "INSERT INTO connector_repositories_left (workspace_id,provider,repository_id,left_at)
             VALUES ($1,'gitlab','old',statement_timestamp()-interval '2 days')",
            [Some(0), Some(1), Some(1), Some(1)],
        ),
        (
            "UPDATE connector_repositories_left SET returned_at=statement_timestamp()-interval '1 day'
             WHERE workspace_id=$1",
            [Some(0), Some(1), Some(0), Some(0)],
        ),
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(f.met_by_day().await, met, "{sql}");
    }
    for (run, days_ago, target, today) in
        [("other", RUN_DAYS_AGO, "other", 0), ("again", 0, "old", 1)]
    {
        f.connector_run(run, RULE, "passed", days_ago).await;
        // A run replaces the latest one of its target.
        sqlx::query("DELETE FROM live_connector_heads WHERE workspace_id=$1 AND target_id=$2 AND check_id<>$3")
            .bind(&f.workspace)
            .bind(target)
            .bind(run)
            .execute(&f.pool)
            .await
            .unwrap();
        sqlx::query(
            "WITH heads AS (UPDATE live_connector_heads SET provider='gitlab',target_id=$3
                            WHERE workspace_id=$1 AND check_id=$2)
             UPDATE connector_check_records SET provider='gitlab',target_id=$3
             WHERE workspace_id=$1 AND check_id=$2",
        )
        .bind(&f.workspace)
        .bind(run)
        .bind(target)
        .execute(&f.pool)
        .await
        .unwrap();
        assert_eq!(
            f.met_by_day().await,
            [Some(0), Some(1), Some(0), Some(today)],
            "{run}"
        );
    }

    // Out of scope once more, it leaves the days since the first time as they were.
    sqlx::query(
        "UPDATE connector_repositories_left SET left_at=statement_timestamp(),returned_at=NULL
         WHERE workspace_id=$1",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(f.met_by_day().await, [Some(0), Some(1), Some(0), Some(1)]);

    // A linked pass stops counting from the day a later run on its target failed, and a run that
    // gives no answer does not bring it back. A closed audit period reads its last day the same way.
    let f = fixture().await;
    let control = f.evidenced_control("synthetic-rule-without-runs").await;
    let today = f.today().await;
    let closed = f
        .engagement("closed", today - Days::new(90), today, true)
        .await;
    f.connector_run("pinned", RULE, "passed", RUN_DAYS_AGO)
        .await;
    let (_, review) = call(&f.app, "/api/checks/pinned/review", Some(&f.operator), None).await;
    let path = format!("/api/controls/{control}/evidence-links");
    let link = json!({
        "workspaceId":f.workspace,"memberId":"operator","expectedRevision":1,"checkId":"pinned",
        "evidenceRevisionDigest":review["evidenceRevisionDigest"]
    });
    let (status, linked) = call(&f.app, &path, Some(&f.operator), Some(link)).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    f.backdate("control_evidence_links", "linked_at", RUN_DAYS_AGO, "TRUE")
        .await;
    assert_eq!(f.met_by_day().await, [Some(1); 4]);
    for (run, days_ago, state, failed, met) in [
        (
            "failed",
            2,
            "check_failed",
            1,
            [Some(1), Some(0), Some(0), Some(0)],
        ),
        (
            "insufficient_evidence",
            1,
            "check_failed",
            1,
            [Some(1), Some(0), Some(0), Some(0)],
        ),
        // A run with nothing left to test does not end the failure.
        (
            "not_applicable",
            1,
            "check_failed",
            1,
            [Some(1), Some(0), Some(0), Some(0)],
        ),
        (
            "passed",
            0,
            "current",
            0,
            [Some(1), Some(0), Some(0), Some(1)],
        ),
    ] {
        f.next_run_on("pinned", run, run, days_ago).await;
        assert_eq!(f.met_by_day().await, met, "{run}");
        let (_, read) = call(
            &f.app,
            &format!("/api/controls/{control}/tests"),
            Some(&f.operator),
            None,
        )
        .await;
        let health = &read["health"];
        assert_eq!(health["state"], state, "{run}: {health}");
        assert_eq!(health["failedChecks"], failed, "{run}: {health}");
        let (_, links) = call(&f.app, &path, Some(&f.operator), None).await;
        let newer = &links["links"][0]["newerResult"];
        assert_eq!(newer["replacesPass"], failed == 1, "{run}: {newer}");
        // The exported evidence reads the linked pass the same way, at the end of the period asked for.
        let before = today - Days::new(3);
        for (to, failed) in [(None, failed), (Some(before), 0)] {
            let zip = f
                .exported(control, to.map(|to| (today - Days::new(90), to)))
                .await;
            let row = zip
                .lines()
                .find(|line| line.contains(",Check result,"))
                .unwrap();
            assert_eq!(row.contains(",failed,"), failed == 1, "{run} {to:?}: {row}");
        }
        let (status, then) = f.read_period(&closed).await;
        assert_eq!(status, StatusCode::OK, "{then}");
        let yesterday = met[met.len() - 2];
        let figure = &then["readiness"]["figure"];
        assert_eq!(figure["met"].as_i64(), yesterday, "{run}: {then}");
    }
    // Without the failure the pass would count on the days it had replaced it: they have no figure.
    f.delete_result("failed").await;
    assert_eq!(f.met_by_day().await, [Some(1), None, None, Some(1)]);
    let (_, then) = f.read_period(&closed).await;
    assert_eq!(then["readiness"]["resultsDeleted"], true, "{then}");
    // Closing an audit changes nothing in its figure, and neither does anything after that.
    let audit = async |name: &str| {
        let audit = f
            .engagement(name, today - Days::new(90), today + Days::new(5), true)
            .await;
        let audit = format!("/api/audit-engagements/{audit}");
        let open = f.get(&audit).await["frameworkReadiness"].clone();
        sqlx::query(
            "UPDATE audit_engagements SET revoked_at = statement_timestamp(), revoked_by_member_id = 'operator'
             WHERE workspace_id = $1 AND period_until > $2 AND revoked_at IS NULL",
        )
        .bind(&f.workspace)
        .bind(today)
        .execute(&f.pool)
        .await
        .unwrap();
        assert_eq!(f.get(&audit).await["frameworkReadiness"], open, "{name}");
        (audit, open)
    };
    let mut audits = vec![(audit("passed").await, 1)];
    f.next_run_on("pinned", "after-closing", "failed", 0).await;
    f.failed_on("after-closing", &["trial"]).await;
    assert_eq!(f.met_by_day().await.last(), Some(&Some(0)));
    audits.push((audit("failed").await, 0));
    // A failure ends without a pass once all that failed is left out of the tests, and the link
    // then counts neither as failed nor as passed.
    f.next_run_on("pinned", "failed-again", "failed", 0).await;
    // The ways a target is no longer read, each with its way back.
    const TARGET_GONE: [(&str, &str, &str); 2] = [
        (
            "account removed",
            "WITH records AS (UPDATE connector_check_records SET target_id='123456789012'
                              WHERE workspace_id=$1 AND target_id='pinned'),
                  heads AS (DELETE FROM live_connector_heads
                            WHERE workspace_id=$1 AND target_id='pinned')
             INSERT INTO aws_accounts (workspace_id,account_id,name,role_arn,added_by_member_id,added_at,
                                       removed_by_member_id,removed_at)
             VALUES ($1,'123456789012','Trial','arn:aws:iam::123456789012:role/trial','operator',
                     now()-interval '90 days','operator',now())",
            "WITH records AS (UPDATE connector_check_records SET target_id='pinned'
                              WHERE workspace_id=$1 AND target_id='123456789012'),
                  heads AS (INSERT INTO live_connector_heads
                                (workspace_id,provider,rule_id,target_id,scope,check_id,checked_at)
                            SELECT $1,provider,rule_id,'pinned','',id,checked_at
                            FROM connector_check_records JOIN checks USING (workspace_id)
                            WHERE workspace_id=$1 AND check_id=id AND target_id='123456789012'
                            ORDER BY checked_at DESC,id DESC LIMIT 1)
             DELETE FROM aws_accounts WHERE workspace_id=$1",
        ),
        (
            "out of scope",
            "INSERT INTO connector_repositories_left (workspace_id,provider,repository_id,left_at)
             VALUES ($1,'aws','pinned',now())",
            "DELETE FROM connector_repositories_left WHERE workspace_id=$1",
        ),
    ];
    // Out of scope, the failure counts no longer, but nothing shows it fixed: the pass before it does
    // not speak again.
    for (step, gone, back) in TARGET_GONE {
        let execute = async |sql: &'static str| {
            sqlx::query(sql)
                .bind(&f.workspace)
                .execute(&f.pool)
                .await
                .unwrap();
        };
        execute(gone).await;
        let (_, read) = call(
            &f.app,
            &format!("/api/controls/{control}/tests"),
            Some(&f.operator),
            None,
        )
        .await;
        assert_eq!(
            ["failedChecks", "insufficientChecks", "passedChecks"]
                .map(|count| &read["health"][count]),
            [&json!(0), &json!(1), &json!(0)],
            "{step}: {read}"
        );
        let framework = f.read(&f.app).await;
        assert_eq!(framework["readiness"]["checks"]["met"], 0, "{step}");
        assert_eq!(f.met_by_day().await[3], Some(0), "{step}");
        let zip = f.exported(control, None).await;
        assert!(zip.contains("Its target is no longer read"), "{step}");
        // The control's page names what the link counts with and the failure behind it.
        let (_, links) = call(&f.app, &path, Some(&f.operator), None).await;
        let link = &links["links"][0];
        assert_eq!(
            [
                &link["result"],
                &link["counted"]["result"],
                &link["counted"]["runResult"],
                &link["newerResult"]["result"]
            ],
            ["passed", "insufficient_evidence", "failed", "failed"],
            "{step}: {link}"
        );
        execute(back).await;
    }
    f.next_run_on("pinned", "emptied", "not_applicable", 0)
        .await;
    for (step, failed, result) in [
        ("deleted", 1, ",failed,"),
        ("left out", 0, ",not_applicable,"),
    ] {
        if failed == 0 {
            f.failed_on("failed-again", &["trial"]).await;
            f.left_out("emptied", &["trial"]).await;
        }
        let (_, read) = call(
            &f.app,
            &format!("/api/controls/{control}/tests"),
            Some(&f.operator),
            None,
        )
        .await;
        let health = &read["health"];
        assert_eq!(health["failedChecks"], failed, "{step}: {health}");
        assert_eq!(health["passedChecks"], 0, "{step}: {health}");
        let framework = f.read(&f.app).await;
        let checks = &framework["readiness"]["checks"];
        assert_eq!(
            [&checks["met"], &checks["total"]],
            [&json!(0), &json!(failed)],
            "{step}"
        );
        let (_, links) = call(&f.app, &path, Some(&f.operator), None).await;
        let newer = &links["links"][0]["newerResult"];
        assert_eq!(newer["replacesPass"], failed == 1, "{step}: {newer}");
        let zip = f.exported(control, None).await;
        let row = zip
            .lines()
            .find(|line| line.contains(",Check result,"))
            .unwrap();
        assert!(row.contains(result), "{step}: {row}");
    }
    // The last audit was closed with everything left out. Disconnecting the source takes that back
    // today, and in no audit closed before.
    audits.push((audit("left out").await, 1));
    sqlx::query(DISCONNECT)
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(f.met_by_day().await.last(), Some(&Some(0)));
    for ((audit, closed), met) in &audits {
        assert_eq!(closed["figure"]["met"], *met, "{closed}");
        assert_eq!(f.get(audit).await["frameworkReadiness"], *closed);
    }
    sqlx::query("DELETE FROM connector_inventory WHERE workspace_id=$1")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    // Nothing else covers the control: a link that counts as not applicable is no evidence either.
    sqlx::query("DELETE FROM control_manual_evidence WHERE workspace_id=$1")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    let (_, read) = call(
        &f.app,
        &format!("/api/controls/{control}/tests"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(read["health"]["state"], "never_provided", "{read}");
    let framework = f.read(&f.app).await;
    assert_eq!(framework["readiness"]["controls"]["met"], 0, "{framework}");
    assert_eq!(f.met_by_day().await[3], Some(0));

    // What was attached to the control counted on the days it was there, though somebody took it off
    // since. Once it is deleted those days have no figure, and the days after still do.
    for (deleted, met) in [
        ("check", [Some(1), Some(0), Some(1), Some(1)]),
        ("later check", [Some(0), Some(1), Some(1), Some(1)]),
        ("document", [Some(1); 4]),
    ] {
        let f = fixture().await;
        let control = f.evidenced_control("synthetic-rule-without-runs").await;
        let (first, later) = match deleted {
            "later check" => ("failed", "passed"),
            _ => ("passed", "failed"),
        };
        if deleted == "document" {
            sqlx::query(
                "WITH document AS (
                     INSERT INTO evidence_documents
                         (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
                     VALUES ($1,'Review','internal','operator','operator','attached') RETURNING id
                 ), stored AS (
                     INSERT INTO evidence_document_versions
                         (workspace_id,document_id,version,content_digest,size_bytes,content_type,
                          file_name,uploaded_by_member_id,request_id)
                     SELECT $1,id,1,repeat('d',64),1,'text/plain','review.txt','operator','attached'
                     FROM document RETURNING document_id
                 )
                 INSERT INTO control_document_pins
                     (workspace_id,control_id,control_revision,document_id,document_version,
                      content_digest,evidence_on,pinned_by_member_id,pinned_at,request_id,
                      removed_at,removed_by_member_id)
                 SELECT $1,$2,1,document_id,1,repeat('d',64),current_date-10,'operator',
                        statement_timestamp()-make_interval(days=>$3),'attached',
                        statement_timestamp()-interval '1 day','operator'
                 FROM stored",
            )
            .bind(&f.workspace)
            .bind(control)
            .bind(RUN_DAYS_AGO)
            .execute(&f.pool)
            .await
            .unwrap();
        } else {
            f.connector_run("attached", RULE, first, RUN_DAYS_AGO).await;
            f.next_run_on("attached", "later", later, 2).await;
            let (_, review) = call(
                &f.app,
                "/api/checks/attached/review",
                Some(&f.operator),
                None,
            )
            .await;
            let link = json!({
                "workspaceId":f.workspace,"memberId":"operator","expectedRevision":1,"checkId":"attached",
                "evidenceRevisionDigest":review["evidenceRevisionDigest"]
            });
            let path = format!("/api/controls/{control}/evidence-links");
            let (status, linked) = call(&f.app, &path, Some(&f.operator), Some(link)).await;
            assert_eq!(status, StatusCode::CREATED, "{linked}");
            sqlx::query(
                "UPDATE control_evidence_links
                 SET linked_at=checked_at,removed_at=statement_timestamp()-interval '1 day',
                     removed_by_member_id='operator'
                 WHERE workspace_id=$1",
            )
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
        }
        assert_eq!(f.met_by_day().await, met, "{deleted}");
        match deleted {
            "check" => f.delete_result("attached").await,
            "later check" => f.delete_result("later").await,
            _ => {
                f.backdate("evidence_document_versions", "tombstoned_at", 0, "TRUE")
                    .await;
            }
        }
        // The later run changed nothing before it ran.
        let first_day = if deleted == "later check" {
            Some(0)
        } else {
            None
        };
        assert_eq!(
            f.met_by_day().await,
            [first_day, None, Some(1), Some(1)],
            "{deleted}"
        );
        let today = f.today().await;
        let ended = f
            .engagement("ended", today - Days::new(90), today - Days::new(1), true)
            .await;
        let (_, then) = f.read_period(&ended).await;
        assert_eq!(
            then["readiness"]["resultsDeleted"], true,
            "{deleted}: {then}"
        );
    }

    // A linked failure and the later runs on its target are one result of the control's own test,
    // wherever they are counted: the failure stands until a run proves it fixed.
    let f = fixture().await;
    let control = f.evidenced_control(RULE).await;
    f.connector_run("pinned", RULE, "failed", RUN_DAYS_AGO)
        .await;
    let (_, review) = call(&f.app, "/api/checks/pinned/review", Some(&f.operator), None).await;
    let link = json!({
        "workspaceId":f.workspace,"memberId":"operator","expectedRevision":1,"checkId":"pinned",
        "evidenceRevisionDigest":review["evidenceRevisionDigest"]
    });
    let path = format!("/api/controls/{control}/evidence-links");
    let (status, linked) = call(&f.app, &path, Some(&f.operator), Some(link)).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    // Counts of failed, insufficient and passed checks, wherever a control or framework is read.
    let counted = async |step: &str, counts: [i64; 3]| {
        let (_, read) = call(
            &f.app,
            &format!("/api/controls/{control}/tests"),
            Some(&f.operator),
            None,
        )
        .await;
        let health = &read["health"];
        assert_eq!(
            ["failedChecks", "insufficientChecks", "passedChecks"].map(|count| &health[count]),
            counts.each_ref().map(|count| json!(count)).each_ref(),
            "{step}: {health}"
        );
        let framework = f.read(&f.app).await;
        assert_eq!(
            ["met", "total"].map(|count| &framework["readiness"]["checks"][count]),
            [&json!(counts[2]), &json!(1)],
            "{step}: {framework}"
        );
        assert_eq!(f.met_by_day().await[3], Some(counts[2]), "{step}");
    };
    for (run, status, days_ago, counts) in [
        ("again", "failed", 4, [1, 0, 0]),
        ("unread", "insufficient_evidence", 3, [1, 0, 0]),
        ("fixed", "passed", 2, [0, 0, 1]),
        // Once it is proven fixed, no later run brings the linked failure back.
        ("emptied", "not_applicable", 1, [0, 0, 1]),
        ("unread-again", "insufficient_evidence", 0, [0, 1, 0]),
        ("emptied-again", "not_applicable", 0, [0, 0, 1]),
        // A run with nothing left to test hides no failure since, and nor does an insufficient one.
        ("failed-since", "failed", 0, [1, 0, 0]),
        ("emptied-since", "not_applicable", 0, [1, 0, 0]),
        ("unread-since", "insufficient_evidence", 0, [1, 0, 0]),
        ("fixed-since", "passed", 0, [0, 0, 1]),
        ("emptied-last", "not_applicable", 0, [0, 0, 1]),
    ] {
        f.next_run_on("pinned", run, status, days_ago).await;
        counted(run, counts).await;
    }
    // Neither does a pass that stops counting: its source is disconnected, or it is too old.
    let execute = async |sql: &'static str| {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
    };
    execute(DISCONNECT).await;
    counted("disconnected", [0, 1, 0]).await;
    execute("DELETE FROM connector_inventory WHERE workspace_id=$1").await;
    execute(
        "UPDATE checks SET checked_at=checked_at-interval '9 days'
         WHERE workspace_id=$1 AND id NOT IN ('unread-again','emptied-again','emptied-since','unread-since','emptied-last')",
    )
    .await;
    counted("expired", [0, 1, 0]).await;
    let zip = f.exported(control, None).await;
    assert!(zip.contains("The later run passed, but it no longer counts"));
    f.next_run_on("pinned", "broken", "failed", 0).await;
    counted("broken", [1, 0, 0]).await;
    f.next_run_on("pinned", "left-out", "not_applicable", 0)
        .await;
    counted("not left out yet", [1, 0, 0]).await;
    // The next failure read only a part. What it did not read was neither left out nor fixed.
    f.failed_on("broken", &["trial", "other"]).await;
    f.next_run_on("pinned", "broken-part", "failed", 0).await;
    f.failed_on("broken-part", &["trial"]).await;
    f.next_run_on("pinned", "part-left-out", "not_applicable", 0)
        .await;
    f.left_out("part-left-out", &["trial"]).await;
    counted("a part left out", [1, 0, 0]).await;
    f.next_run_on("pinned", "all-left-out", "not_applicable", 0)
        .await;
    f.left_out("all-left-out", &["trial", "other"]).await;
    let (_, read) = call(
        &f.app,
        &format!("/api/controls/{control}/tests"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(read["health"]["failedChecks"], 0, "{read}");
    assert_eq!(read["health"]["passedChecks"], 0, "{read}");
    // Nobody reads a disconnected source any more, so it no longer says that all is left out.
    // Nor do an account that was removed and a target that is out of scope.
    let disconnect = (
        "disconnected",
        DISCONNECT,
        "DELETE FROM connector_inventory WHERE workspace_id=$1",
    );
    for (step, gone, back) in [&[disconnect][..], &TARGET_GONE].concat() {
        execute(gone).await;
        counted(step, [0, 1, 0]).await;
        let zip = f.exported(control, None).await;
        assert!(zip.contains("all that failed was left out of the tests, but it no longer counts"));
        execute(back).await;
    }
    // An unreadable run is no failure, and a pass since then speaks for what is still tested.
    f.next_run_on("pinned", "unread-last", "insufficient_evidence", 0)
        .await;
    counted("unread-last", [0, 1, 0]).await;
    f.next_run_on("pinned", "passed-last", "passed", 0).await;
    counted("passed-last", [0, 0, 1]).await;

    // A period's own test results: a target that had nothing left to test does not bring back its
    // earlier pass, and a pass that was too old at the end of the period says so.
    let f = fixture().await;
    let tested = f.evidenced_control(RULE).await;
    for (run, status, days_ago) in [
        ("stale", "passed", 30),
        ("emptied", "passed", 30),
        ("emptied-later", "not_applicable", 20),
    ] {
        f.connector_run(run, RULE, status, days_ago).await;
    }
    sqlx::query(
        "UPDATE connector_check_records SET target_id='emptied', target_name='emptied'
         WHERE workspace_id=$1 AND check_id='emptied-later'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    for (days_ago, emptied, lapsed) in [(29, true, false), (10, false, true)] {
        let zip = f
            .exported(
                tested,
                Some((today - Days::new(60), today - Days::new(days_ago))),
            )
            .await;
        let row = |target: &str| {
            zip.lines()
                .find(|line| line.contains(&format!(",aws,{target},")))
        };
        assert_eq!(row("emptied").is_some(), emptied, "{days_ago}");
        let stale = row("stale").unwrap();
        assert!(stale.contains(",passed,"), "{stale}");
        assert_eq!(stale.contains("Did not count at"), lapsed, "{stale}");
    }

    // The failure that replaced an attached pass is read as such in both lists, also once its AWS
    // account has been removed, and what is lost with a deleted one is said.
    let f = fixture().await;
    let tested = f.evidenced_control(RULE).await;
    let account = "111122223333";
    for (run, status, days_ago) in [("kept", "passed", 30), ("later", "failed", 25)] {
        f.connector_run(run, RULE, status, days_ago).await;
    }
    let (_, review) = call(&f.app, "/api/checks/kept/review", Some(&f.operator), None).await;
    let link = json!({
        "workspaceId":f.workspace,"memberId":"operator","expectedRevision":1,"checkId":"kept",
        "evidenceRevisionDigest":review["evidenceRevisionDigest"]
    });
    let path = format!("/api/controls/{tested}/evidence-links");
    let (status, linked) = call(&f.app, &path, Some(&f.operator), Some(link)).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let execute = async |sql: &'static str| {
        sqlx::query(sql)
            .bind(&f.workspace)
            .bind(account)
            .execute(&f.pool)
            .await
            .unwrap();
    };
    execute("UPDATE connector_check_records SET target_id=$2,target_name=$2 WHERE workspace_id=$1")
        .await;
    execute("DELETE FROM live_connector_heads WHERE workspace_id=$1 AND $2<>''").await;
    execute(
        "INSERT INTO aws_accounts (workspace_id,account_id,name,role_arn,added_by_member_id,added_at,
                                   removed_by_member_id,removed_at)
         VALUES ($1,$2,'Synthetic','arn:aws:iam::111122223333:role/synthetic','operator',
                 statement_timestamp()-interval '60 days','operator',
                 statement_timestamp()-interval '15 days')",
    )
    .await;
    let lists = async |days_ago| {
        let zip = f
            .exported(
                tested,
                Some((today - Days::new(60), today - Days::new(days_ago))),
            )
            .await;
        let row = |part: &str| {
            zip.lines()
                .find(|line| line.contains(part))
                .unwrap_or_default()
                .to_owned()
        };
        (
            row(",Check result,"),
            row(",aws,111122223333,"),
            row(",aws,,deleted,"),
        )
    };
    let (attached, test, _) = lists(20).await;
    assert!(attached.contains(",failed,"), "{attached}");
    assert!(test.contains(",failed,") && test.ends_with(",0,"), "{test}");
    let (_, test, _) = lists(10).await;
    assert!(test.contains("no longer in scope"), "{test}");
    execute(
        "INSERT INTO deleted_connector_results (workspace_id,check_id,provider,rule_id)
         SELECT workspace_id,check_id,provider,rule_id FROM connector_check_records
         WHERE workspace_id=$1 AND check_id='later' AND $2<>''",
    )
    .await;
    execute(
        "DELETE FROM connector_check_records WHERE workspace_id=$1 AND check_id='later' AND $2<>''",
    )
    .await;
    execute(
        "UPDATE checks SET tombstoned_at=statement_timestamp()
         WHERE workspace_id=$1 AND id='later' AND $2<>''",
    )
    .await;
    let (attached, test, deleted) = lists(20).await;
    assert!(
        attached.contains("may have replaced this pass"),
        "{attached}"
    );
    assert!(test.contains("May not be the latest result"), "{test}");
    assert!(!deleted.is_empty());
}

/// A custom test somebody maps to a control today did not check it on the days before.
async fn a_custom_test_checks_a_control_from_the_day_it_named_it() {
    let f = fixture().await;
    let control = f.long_standing_control().await;
    let rule = "custom.synthetic";
    let execute = async |sql: &'static str| {
        sqlx::query(sql)
            .bind(&f.workspace)
            .bind(rule)
            .bind(control)
            .execute(&f.pool)
            .await
            .unwrap();
    };
    execute(
        "INSERT INTO custom_rules (workspace_id,id,title,description,passes_when,fails_when,
                                   cadence_hours,created_by_member_id,created_at,request_id,conditions)
         SELECT $1,$2,'Custom','Custom','Passes','Fails',24,'operator',
                statement_timestamp()-interval '400 days','custom','{}' WHERE $3::bigint>0",
    )
    .await;
    f.connector_run("run", rule, "passed", RUN_DAYS_AGO).await;
    assert_eq!(f.met_by_day().await, [Some(0); 4]);
    // A pass a script reported ends with the cadence of its test; a failure stays.
    f.connector_run("pushed", "custom.pushed", "passed", RUN_DAYS_AGO)
        .await;
    for sql in [
        "INSERT INTO custom_rules (workspace_id,id,title,description,passes_when,fails_when,
                                   cadence_hours,created_by_member_id,created_at,request_id)
         VALUES ($1,'custom.pushed','Pushed','Pushed','Passes','Fails',24,'operator',
                 statement_timestamp()-interval '400 days','pushed')",
        "INSERT INTO custom_rule_results (workspace_id,check_id,rule_id,subject,reported_outcome,
                                          observed_at,coverage,evaluation)
         SELECT workspace_id,id,'custom.pushed','synthetic',status,checked_at,'complete','{}'
         FROM checks WHERE workspace_id=$1 AND id='pushed'",
        "DELETE FROM connector_check_records WHERE workspace_id=$1 AND check_id='pushed'",
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    assert_eq!(f.tests_this_week().await, [Some(0), Some(0), Some(2)]);
    f.backdate("checks", "checked_at", 0, "id='pushed'").await;
    assert_eq!(f.tests_this_week().await, [Some(0), Some(1), Some(1)]);
    execute(
        "INSERT INTO custom_rule_versions (workspace_id,rule_id,version,title,description,
             passes_when,fails_when,cadence_hours,conditions,control_ids,recorded_by_member_id,request_id)
         VALUES ($1,$2,2,'Custom','Custom','Passes','Fails',24,'{}',ARRAY[$3::bigint],'operator','second')",
    )
    .await;
    execute(
        "UPDATE custom_rules SET version=2,control_ids=ARRAY[$3::bigint]
         WHERE workspace_id=$1 AND id=$2",
    )
    .await;
    assert_eq!(f.met_by_day().await, [Some(0), Some(0), Some(0), Some(1)]);

    // Its deleted failure leaves no gap on the days the test did not check the control.
    f.connector_run("old", rule, "failed", OLD_RUN_DAYS_AGO)
        .await;
    assert_eq!(f.met_by_day().await, [Some(0); 4]);
    f.delete_result("old").await;
    assert_eq!(f.met_by_day().await, [Some(0), Some(0), Some(0), Some(1)]);
}

/// A test the starter library gains after a control was adopted counts for it, a failure included,
/// but not on the days before the update. One the library drops counts only on the days before.
async fn a_test_the_library_gains_checks_an_adopted_control_from_that_day() {
    let f = fixture().await;
    let control = f.evidenced_control("aws.synthetic-own").await;
    let entry = format!("synthetic-{control}");
    let health = async || {
        let path = format!("/api/controls/{control}/tests");
        let (status, read) = call(&f.app, &path, Some(&f.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        let health = &read["health"];
        [
            health["failedChecks"].as_i64(),
            health["passedChecks"].as_i64(),
        ]
    };
    let ship = async |rule: &str| {
        sqlx::query("INSERT INTO shipped_starter_control_tests (entry_id,rule_id) VALUES ($1,$2)")
            .bind(&entry)
            .bind(rule)
            .execute(&f.pool)
            .await
            .unwrap();
    };
    sqlx::query(
        "WITH adoption AS (
             INSERT INTO control_adoptions (workspace_id,source,library_version,owner_member_id,
                                            request_digest,recorded_by_member_id,request_id)
             VALUES ($1,'starter_library',1,'operator',repeat('a',64),'operator','adoption')
             RETURNING id
         )
         INSERT INTO control_adoption_entries
             (workspace_id,adoption_id,position,library_entry_id,library_entry,control_id)
         SELECT $1,id,0,$2,'{\"connectorTests\":[\"aws.synthetic-first@1\"]}',$3 FROM adoption",
    )
    .bind(&f.workspace)
    .bind(&entry)
    .bind(control)
    .execute(&f.pool)
    .await
    .unwrap();
    f.connector_run("first", "aws.synthetic-first", "passed", RUN_DAYS_AGO)
        .await;
    f.connector_run("gained", "aws.synthetic-gained", "failed", RUN_DAYS_AGO)
        .await;
    // An entry the library does not list keeps the tests it was adopted with.
    assert_eq!(health().await, [Some(0), Some(1)]);
    assert_eq!(f.met_by_day().await, [Some(1); 4]);

    ship("aws.synthetic-first").await;
    ship("aws.synthetic-gained").await;
    assert_eq!(health().await, [Some(1), Some(1)]);
    assert_eq!(f.met_by_day().await, [Some(1), Some(1), Some(1), Some(0)]);

    // A start ends what the library does not name: a row of an entry it lists, and a test only the
    // adoption remembers. The days before keep both.
    let dropped = "aws.synthetic-dropped";
    f.connector_run("dropped", dropped, "failed", RUN_DAYS_AGO)
        .await;
    let entry = "supplier-security";
    for sql in [
        "UPDATE control_adoption_entries
         SET library_entry_id=$2,library_entry='{\"connectorTests\":[\"aws.synthetic-first@1\"]}'
         WHERE workspace_id=$1 AND $3<>''",
        "INSERT INTO shipped_starter_control_tests (entry_id,rule_id,added_at)
         SELECT $2,$3,statement_timestamp()-interval '30 days' WHERE $1<>''
         ON CONFLICT (entry_id,rule_id) DO UPDATE SET removed_at=NULL",
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .bind(entry)
            .bind(dropped)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    assert_eq!(health().await, [Some(1), Some(0)]);
    library::sync_connector_tests(&f.pool).await.unwrap();
    assert_eq!(health().await, [Some(0), Some(0)]);
    assert_eq!(f.met_by_day().await, [Some(0), Some(0), Some(0), Some(1)]);
    let ended: Vec<String> = sqlx::query_scalar(
        "SELECT rule_id FROM shipped_starter_control_tests
         WHERE entry_id=$1 AND removed_at IS NOT NULL ORDER BY rule_id",
    )
    .bind(entry)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(ended, [dropped, "aws.synthetic-first"]);

    // Every test the library names stands.
    let mut stored: Vec<(String, String)> = sqlx::query_as(
        "SELECT entry_id,rule_id FROM shipped_starter_control_tests
         WHERE removed_at IS NULL AND entry_id NOT LIKE 'synthetic-%'",
    )
    .fetch_all(&f.pool)
    .await
    .unwrap();
    let mut shipped: Vec<(String, String)> = library::require_valid()
        .unwrap()
        .entries
        .iter()
        .flat_map(|entry| {
            entry.connector_tests.iter().map(|rule| {
                let id = rule.split('@').next().unwrap();
                (entry.id.clone(), id.to_owned())
            })
        })
        .collect();
    stored.sort();
    shipped.sort();
    assert_eq!(stored, shipped);
}

/// A passed pull request proves nothing from the day a scheduled run left others unread.
async fn a_past_day_doubts_pull_requests_while_a_window_was_not_read() {
    let f = fixture().await;
    let rule = crate::connector_contract::github::RULE.id;
    f.evidenced_control(rule).await;
    f.connector_run("run", rule, "passed", RUN_DAYS_AGO).await;
    assert_eq!(f.met_by_day().await, [Some(1); 4]);
    for sql in [
        "INSERT INTO github_check_schedules
             (workspace_id,installation_id,repository_id,start_at,interval_hours,enabled,next_due_at)
         VALUES ($1,2,51,'2026-01-01T00:00:00Z',24,true,'2026-01-02T00:00:00Z')",
        "INSERT INTO github_scheduled_check_runs
             (workspace_id,id,installation_id,repository_id,due_at,window_from,recorded_at,
              rule_version,outcome,complete,reason)
         SELECT $1,1,2,51,at,at-interval '1 day',at,'1','insufficient_evidence',false,'synthetic'
         FROM (SELECT statement_timestamp()-interval '2 days' AS at) run",
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    assert_eq!(f.met_by_day().await, [Some(1), Some(0), Some(0), Some(0)]);
}

/// A pass on one AWS account or Azure subscription proves nothing while another was not read.
async fn a_past_day_doubts_passes_while_another_account_was_not_read() {
    let f = fixture().await;
    f.evidenced_control(RULE).await;
    f.connector_run("run", RULE, "passed", RUN_DAYS_AGO).await;
    for (sql, expected) in [
        (
            "INSERT INTO aws_accounts
                 (workspace_id,account_id,name,role_arn,external_id,added_by_member_id,added_at)
             VALUES ($1,'111122223333','Synthetic','arn:aws:iam::111122223333:role/synthetic',
                     'synthetic','operator',statement_timestamp()-interval '2 days')",
            [Some(1), Some(0), Some(0), Some(0)],
        ),
        (
            "UPDATE aws_accounts SET external_id=NULL,removed_by_member_id='operator',
                    removed_at=statement_timestamp()-interval '1 day'
             WHERE workspace_id=$1",
            [Some(1), Some(0), Some(1), Some(1)],
        ),
        // Added again, it leaves the days before as they were.
        (
            "UPDATE aws_accounts SET external_id='again',removed_by_member_id=NULL,removed_at=NULL,
                    added_at=statement_timestamp()
             WHERE workspace_id=$1",
            [Some(1), Some(0), Some(1), Some(0)],
        ),
        (
            "DELETE FROM aws_accounts WHERE workspace_id=$1",
            [Some(1), Some(0), Some(1), Some(1)],
        ),
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(f.met_by_day().await, expected);
    }

    // Nor does one on an Azure subscription.
    let f = fixture().await;
    let rule = crate::azure::rules::NSG_NO_SSH.id;
    f.evidenced_control(rule).await;
    f.connector_run("run", rule, "passed", RUN_DAYS_AGO).await;
    for (sql, expected) in [
        (
            "INSERT INTO connector_read_targets (workspace_id,provider,target_id,since)
             VALUES ($1,'azure','run',statement_timestamp()-interval '30 days'),
                    ($1,'azure','unread',statement_timestamp()-interval '2 days')",
            [Some(1), Some(0), Some(0), Some(0)],
        ),
        (
            "SELECT note_connector_targets($1,'azure','{run}',
                                           statement_timestamp()-interval '1 day')",
            [Some(1), Some(0), Some(1), Some(1)],
        ),
        // A later run without it, and adding it again, leave the past days as they were.
        (
            "SELECT note_connector_targets($1,'azure','{run}',
                                           statement_timestamp()-interval '1 minute')",
            [Some(1), Some(0), Some(1), Some(1)],
        ),
        (
            "SELECT note_connector_targets($1,'azure','{run,unread}',statement_timestamp())",
            [Some(1), Some(0), Some(1), Some(0)],
        ),
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(f.met_by_day().await, expected);
    }

    // Nor does one on a repository. Taking the unread one out of scope leaves the days before as
    // they were, and so does unmapping a control and mapping it again.
    let f = fixture().await;
    f.evidenced_control(RULE).await;
    f.connector_run("1", RULE, "passed", RUN_DAYS_AGO).await;
    for (sql, expected) in [
        (
            "WITH heads AS (UPDATE live_connector_heads SET provider='gitlab' WHERE workspace_id=$1),
                  records AS (UPDATE connector_check_records SET provider='gitlab' WHERE workspace_id=$1)
             INSERT INTO gitlab_projects
                 (workspace_id,project_id,path_with_namespace,decision,decided_by_member_id,decided_at)
             VALUES ($1,1,'synthetic/read','selected','operator',statement_timestamp()-interval '30 days'),
                    ($1,2,'synthetic/unread','selected','operator',statement_timestamp()-interval '2 days')",
            [Some(1), Some(0), Some(0), Some(0)],
        ),
        (
            "UPDATE gitlab_projects SET decision='out_of_scope',out_of_scope_reason='Synthetic',
                    decided_at=statement_timestamp()-interval '1 day'
             WHERE workspace_id=$1 AND project_id=2",
            [Some(1), Some(0), Some(1), Some(1)],
        ),
        (
            "UPDATE framework_requirement_mappings SET unmapped_at=statement_timestamp()
             WHERE workspace_id=$1",
            [Some(1), Some(0), Some(1), Some(0)],
        ),
        (
            "UPDATE framework_requirement_mappings SET unmapped_at=NULL WHERE workspace_id=$1",
            [Some(1), Some(0), Some(1), Some(1)],
        ),
        (
            "UPDATE framework_requirement_mappings SET unmapped_at=statement_timestamp()-interval '1 day'
             WHERE workspace_id=$1",
            [Some(1), Some(0), Some(0), Some(0)],
        ),
        (
            "UPDATE framework_requirement_mappings SET unmapped_at=NULL WHERE workspace_id=$1",
            [Some(1), Some(0), Some(0), Some(1)],
        ),
    ] {
        sqlx::query(sql)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(f.met_by_day().await, expected, "{sql}");
    }
}
