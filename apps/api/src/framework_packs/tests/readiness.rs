use std::{fs, os::unix::fs::PermissionsExt};

use axum::Router;
use chrono::{Days, NaiveDate};
use tempfile::TempDir;

use super::*;
use crate::evidence_store::EvidenceStore;

const PACK: &str = "/api/framework-packs/custom/readiness-ops/2026";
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
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
}

impl Fixture {}
