use std::borrow::Cow;

use open_compliance_core::scratch_database::ScratchDatabase;

use super::*;
use crate::handoff_package::{
    format::{HANDOFF_FILE, MANIFEST_FILE},
    signed_app,
    test_support::files,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

fn state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    }
}

/// The exact handoff.json of an export.
async fn handoff_bytes(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    id: &str,
) -> Vec<u8> {
    export_file(app, cookie, workspace, member, id, HANDOFF_FILE).await
}

/// One file of an export package.
async fn export_file(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    id: &str,
    file: &str,
) -> Vec<u8> {
    let response = send(
        app,
        &format!("{ENGAGEMENTS}/{id}/export"),
        Some(cookie),
        Some(json!({"workspaceId": workspace, "memberId": member})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    files(&bytes)
        .into_iter()
        .find(|(name, _)| name == file)
        .unwrap()
        .1
}

struct Workspace {
    app: Router,
    pool: PgPool,
    id: String,
    operator: String,
    auditor: String,
}

impl Workspace {
    async fn new() -> Self {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let id = access::random_token().unwrap();
        let app = signed_app(state(&pool), Path::new("unused"));
        let operator = sign_in(&app, &pool, &id, "operator", Role::Operator, None).await;
        let auditor = sign_in(&app, &pool, &id, "auditor", Role::Reviewer, None).await;
        for (member, name) in [("operator", "Priya Shah"), ("auditor", "Daniel Okafor")] {
            sqlx::query(
                "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name) VALUES ($1, $2, $3)",
            )
            .bind(&id)
            .bind(member)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        Self {
            app,
            pool,
            id,
            operator,
            auditor,
        }
    }

    fn body(&self, member: &str, extra: Value) -> Value {
        let mut body = json!({"workspaceId": self.id, "memberId": member});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    }

    async fn check(&self, id: &str, checked_at: &str) -> Value {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, 'Approved change', 'Fixture', 'northwind/payments-api', $3::timestamptz, 'passed', 'Fixture')",
        )
        .bind(&self.id)
        .bind(id)
        .bind(checked_at)
        .execute(&self.pool)
        .await
        .unwrap();
        check_selection(&self.app, &self.operator, id).await
    }

    /// A scope entry in scope since before every period these tests audit.
    async fn scope_entry(&self, name: &str) -> String {
        self.scope_entry_from(name, "2020-01-01").await
    }

    /// A scope entry recorded today whose first in-scope day is `from`.
    async fn scope_entry_from(&self, name: &str, from: &str) -> String {
        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO program_scope_entries (workspace_id, kind, name, description, created_by_member_id, request_id)
             VALUES ($1, 'system', $2, 'Customer payments', 'operator', $2) RETURNING id",
        )
        .bind(&self.id)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE program_scope_periods SET in_scope_from = $3::date
             WHERE workspace_id = $1 AND scope_entry_id = $2",
        )
        .bind(&self.id)
        .bind(id)
        .bind(from)
        .execute(&self.pool)
        .await
        .unwrap();
        id.to_string()
    }

    /// Retires a scope entry: `on` is its first day out of scope.
    async fn retire(&self, entry: &str, on: &str) {
        sqlx::query(
            "UPDATE program_scope_periods SET retired_on = $3::date, retired_at = statement_timestamp(),
                 retired_by_member_id = 'operator', retirement_reason = 'Decommissioned',
                 retirement_request_id = 'retire-' || scope_entry_id
             WHERE workspace_id = $1 AND scope_entry_id = $2::bigint AND retired_on IS NULL",
        )
        .bind(&self.id)
        .bind(entry)
        .bind(on)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn framework_pack(&self, edition: &str) -> Value {
        sqlx::query(
            "INSERT INTO framework_packs (workspace_id, origin, framework, edition, name, source_note,
                 licence_note, content_digest, recorded_by_member_id, request_id)
             VALUES ($1, 'custom', 'soc2', $2, 'SOC 2 Trust Services Criteria', 'Northwind import',
                 'Internal use', repeat('a', 64), 'operator', $2)",
        )
        .bind(&self.id)
        .bind(edition)
        .execute(&self.pool)
        .await
        .unwrap();
        json!({"origin": "custom", "framework": "soc2", "edition": edition})
    }

    /// A policy with a published revision for each effective date, in order.
    async fn policy(&self, request: &str, effective: &[&str]) -> String {
        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO program_policies (workspace_id, created_by_member_id, request_id, owner_member_id)
             VALUES ($1, 'operator', $2, 'operator') RETURNING id",
        )
        .bind(&self.id)
        .bind(request)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        for (index, effective_from) in effective.iter().enumerate() {
            let revision = index as i32 + 1;
            sqlx::query(
                "INSERT INTO program_policy_revisions (workspace_id, policy_id, revision, title, content, created_by_member_id, request_id)
                 VALUES ($1, $2, $3, 'Change management', $4, 'operator', $5)",
            )
            .bind(&self.id)
            .bind(id)
            .bind(revision)
            .bind(format!("Revision {revision}"))
            .bind((revision > 1).then(|| format!("revision-{revision}")))
            .execute(&self.pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO program_policy_reviews (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
                 VALUES ($1, $2, $3, 'approved', 'Approved', 'operator', $4)",
            )
            .bind(&self.id)
            .bind(id)
            .bind(revision)
            .bind(format!("review-{revision}"))
            .execute(&self.pool)
            .await
            .unwrap();
            self.publish(id, revision, effective_from).await;
        }
        id.to_string()
    }

    async fn publish(&self, policy: i64, revision: i32, effective_from: &str) {
        sqlx::query(
            "INSERT INTO program_policy_publications (workspace_id, policy_id, revision, published_by_member_id, request_id, effective_from)
             VALUES ($1, $2, $3, 'operator', $4, $5::date)",
        )
        .bind(&self.id)
        .bind(policy)
        .bind(revision)
        .bind(format!("publish-{revision}"))
        .bind(effective_from)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Records, reviews and publishes the next revision of a policy made with [`Self::policy`].
    async fn revise(&self, policy: &str, revision: i32, effective_from: &str) {
        let policy: i64 = policy.parse().unwrap();
        for statement in [
            "INSERT INTO program_policy_revisions (workspace_id, policy_id, revision, title, content, created_by_member_id, request_id)
             VALUES ($1, $2, $3, 'Change management', 'Revision ' || $3, 'operator', 'revision-' || $3)",
            "INSERT INTO program_policy_reviews (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
             VALUES ($1, $2, $3, 'approved', 'Approved', 'operator', 'review-' || $3)",
        ] {
            sqlx::query(statement)
                .bind(&self.id)
                .bind(policy)
                .bind(revision)
                .execute(&self.pool)
                .await
                .unwrap();
        }
        self.publish(policy, revision, effective_from).await;
    }

    /// The policy revisions an engagement's detail pins, in order.
    async fn pinned(&self, id: &str) -> Vec<i64> {
        let (status, detail) = call(
            &self.app,
            &format!("{ENGAGEMENTS}/{id}"),
            &self.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        detail["policies"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .map(|row| row["revision"].as_i64().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn sql(&self, statements: &[&str]) {
        for statement in statements {
            if let Err(error) = sqlx::query(sqlx::AssertSqlSafe(*statement))
                .bind(&self.id)
                .execute(&self.pool)
                .await
            {
                panic!("{error} in {statement}");
            }
        }
    }

    async fn create(&self, request: &str, extra: Value) -> (StatusCode, Value) {
        let mut input = self.body(
            "operator",
            json!({
                "requestId": request, "title": "Northwind audit", "reviewerMemberId": "auditor",
                "accessStartsOn": "2026-01-01", "accessEndsOn": "2999-12-31",
                "selections": [],
            }),
        );
        input
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        call(&self.app, ENGAGEMENTS, &self.operator, Some(input)).await
    }

    async fn post(
        &self,
        cookie: &str,
        member: &str,
        path: &str,
        extra: Value,
    ) -> (StatusCode, Value) {
        call(&self.app, path, cookie, Some(self.body(member, extra))).await
    }

    async fn events(&self, id: &str, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND audit_engagement_id = $2 AND kind = $3",
        )
        .bind(&self.id)
        .bind(id)
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

/// An engagement recorded before types existed exports the same handoff.json, byte for byte,
/// after the migration: its type is unspecified and nothing new appears in the export.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_engagement_recorded_before_types_exports_the_same_handoff_after_the_migration() {
    let url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(&url, "oc_types_migration", |pool| async move {
        let full = &open_compliance_migrations::MIGRATOR;
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        earlier.migrations = Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| migration.version < 91)
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO workspaces (id) VALUES ('legacy');
             INSERT INTO workspace_members (workspace_id, member_id, role) VALUES
                 ('legacy', 'operator', 'operator'), ('legacy', 'auditor', 'reviewer');
             INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name) VALUES
                 ('legacy', 'operator', 'Priya Shah'), ('legacy', 'auditor', 'Daniel Okafor');
             INSERT INTO audit_engagements
                 (workspace_id, id, title, period_from, period_until, reviewer_member_id, created_by_member_id,
                  request_id, request_digest, created_at, released_at, released_by_member_id,
                  access_starts_on, access_ends_on)
             VALUES ('legacy', 'legacy-audit', 'Northwind SOC 2 fieldwork', '2025-01-01', '2025-07-01', 'auditor',
                     'operator', 'one', decode(repeat('00', 32), 'hex'), '2025-07-02T09:00:00Z',
                     '2025-07-02T09:30:00Z', 'operator', '2025-07-02', '2999-12-31');
             INSERT INTO audit_engagement_reviewers
                 (workspace_id, engagement_id, member_id, lead, invited_by_member_id, invited_at)
             VALUES ('legacy', 'legacy-audit', 'auditor', true, 'operator', '2025-07-02T09:00:00Z');",
        )
        .execute(&pool)
        .await
        .unwrap();
        full.run(&pool).await.unwrap();
        let app = signed_app(state(&pool), Path::new("unused"));
        let operator = sign_in(&app, &pool, "legacy", "operator", Role::Operator, None).await;
        let exported = handoff_bytes(&app, &operator, "legacy", "operator", "legacy-audit").await;
        assert_eq!(
            String::from_utf8(exported).unwrap(),
            LEGACY_HANDOFF,
            "the export of an engagement recorded before types changed"
        );
        let (status, detail) = call(
            &app,
            &format!("{ENGAGEMENTS}/legacy-audit"),
            &operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["engagement"].get("assuranceType"), None);
        assert_eq!(detail["engagement"]["lifecycle"], "fieldwork");
    })
    .await;
}

/// handoff.json of the legacy engagement as the release before types exported it.
const LEGACY_HANDOFF: &str = r#"{"formatVersion":1,"opinionNotice":"These records show evidence and the audit team's dispositions on it. The audit opinion or certification decision belongs to the independent auditor or certification body and is not recorded in Open Compliance.","engagement":{"id":"legacy-audit","workspaceId":"legacy","title":"Northwind SOC 2 fieldwork","periodFrom":"2025-01-01","periodUntil":"2025-07-01","periodState":"ended","state":"released","accessStartsOn":"2025-07-02","accessEndsOn":"2999-12-31","releasedAt":"2025-07-02T09:30:00Z","completedAt":null,"completedByMemberId":null,"activeReviewers":1,"removedReviewers":0,"reviewItems":0,"itemsToReview":0,"invitedByDisplayName":null,"createdByMemberId":"operator","createdByDisplayName":"Priya Shah","createdAt":"2025-07-02T09:00:00Z","revokedByMemberId":null,"revokedByDisplayName":null,"revokedAt":null},"auditTeam":[{"memberId":"auditor","displayName":"Daniel Okafor","lead":true,"invitedAt":"2025-07-02T09:00:00Z","invitedByMemberId":"operator","invitedByDisplayName":"Priya Shah","removedAt":null,"removedByDisplayName":null,"signedIn":false}],"checks":[],"reports":[],"feedback":[]}"#;

const POINT_IN_TIME: [&str; 2] = ["soc2_type1", "iso27001_stage1"];
const PERIOD: [&str; 4] = [
    "soc2_type2",
    "iso27001_stage2",
    "iso27001_surveillance",
    "gdpr_review",
];

/// Each type takes its own dates and states its framework pack, scope and auditor firm; each one
/// exports. Only an operator states them, from the same workspace only, while the engagement is open.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_type_takes_its_dates_and_only_an_operator_states_them_from_this_workspace() {
    let w = Workspace::new().await;
    let other = Workspace::new().await;
    let selection = w.check("approved-change", "2026-03-10T12:00:00Z").await;
    let pack = w.framework_pack("2017").await;
    let payments = w.scope_entry("Payments API").await;
    let ledger = w.scope_entry("Ledger").await;
    let foreign = other.scope_entry("Other payments").await;
    let foreign_pack = other.framework_pack("2022").await;
    let as_of = json!({"asOfOn": "2026-03-31"});
    let period = json!({"periodFrom": "2026-01-01", "periodUntil": "2026-07-01"});

    for (kind, dates) in POINT_IN_TIME
        .iter()
        .map(|kind| (kind, &period))
        .chain(PERIOD.iter().map(|kind| (kind, &as_of)))
    {
        let mut extra = json!({"assuranceType": kind, "selections": [selection]});
        extra
            .as_object_mut()
            .unwrap()
            .extend(dates.as_object().unwrap().clone());
        let (status, body) = w.create(&format!("wrong-{kind}"), extra).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}: {body}");
    }
    let (status, body) = w
        .create(
            "unspecified-as-of",
            json!({"asOfOn": "2026-03-31", "selections": [selection]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    for (request, extra) in [
        (
            "foreign-scope",
            json!({"scopeEntryIds": [payments, foreign]}),
        ),
        ("foreign-pack", json!({"frameworkPack": foreign_pack})),
    ] {
        let mut extra = extra;
        extra.as_object_mut().unwrap().extend(
            json!({"assuranceType": "soc2_type2", "selections": [selection]})
                .as_object()
                .unwrap()
                .clone(),
        );
        extra
            .as_object_mut()
            .unwrap()
            .extend(period.as_object().unwrap().clone());
        let (status, body) = w.create(request, extra).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{request}: {body}");
    }
    let saved: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_engagements WHERE workspace_id = $1")
            .bind(&w.id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(saved, 0);

    let mut created = Vec::new();
    for kind in POINT_IN_TIME.iter().chain(PERIOD.iter()) {
        let dates = if POINT_IN_TIME.contains(kind) {
            &as_of
        } else {
            &period
        };
        let mut extra = json!({
            "assuranceType": kind, "selections": [selection], "frameworkPack": pack,
            "scopeEntryIds": [payments, ledger], "auditorFirm": "Ledger & Partners LLP",
        });
        extra
            .as_object_mut()
            .unwrap()
            .extend(dates.as_object().unwrap().clone());
        let (status, engagement) = w.create(kind, extra).await;
        assert_eq!(status, StatusCode::CREATED, "{kind}: {engagement}");
        assert_eq!(engagement["assuranceType"], *kind);
        assert_eq!(engagement["lifecycle"], "planned");
        assert_eq!(engagement["frameworkPack"]["edition"], "2017");
        assert_eq!(engagement["auditorFirm"], "Ledger & Partners LLP");
        let scope: Vec<&str> = engagement["scopeEntries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert_eq!(scope, ["Ledger", "Payments API"]);
        if POINT_IN_TIME.contains(kind) {
            assert_eq!(engagement["asOfOn"], "2026-03-31");
            assert_eq!(engagement["periodFrom"], "2026-03-31");
            assert_eq!(engagement["periodUntil"], "2026-04-01");
        } else {
            assert_eq!(engagement.get("asOfOn"), None);
            assert_eq!(engagement["periodFrom"], "2026-01-01");
        }
        let id = engagement["id"].as_str().unwrap().to_owned();
        let handoff: Value = serde_json::from_slice(
            &handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await,
        )
        .unwrap();
        assert_eq!(handoff["engagement"]["assuranceType"], *kind);
        assert_eq!(handoff["checks"].as_array().unwrap().len(), 1);
        let manifest: Value = serde_json::from_slice(
            &export_file(&w.app, &w.operator, &w.id, "operator", &id, MANIFEST_FILE).await,
        )
        .unwrap();
        let as_of = engagement.get("asOfOn").cloned().unwrap_or(Value::Null);
        assert_eq!(manifest["engagement"]["asOfOn"], as_of, "{kind}");
        created.push(id);
    }

    let type1 = &created[0];
    let type2 = &created[POINT_IN_TIME.len()];
    let path = format!("{ENGAGEMENTS}/{type2}/assurance");
    let restated = json!({"assuranceType": "iso27001_surveillance", "scopeEntryIds": [ledger]});
    let (status, body) = w.post(&w.auditor, "auditor", &path, restated.clone()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("role_not_allowed"))
    );
    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &path,
            json!({"assuranceType": "soc2_type1"}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("assurance_type_dates_mismatch"))
    );
    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &path,
            json!({"assuranceType": "soc2_type2", "scopeEntryIds": [foreign]}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = call(
        &w.app,
        &path,
        &other.operator,
        Some(other.body("operator", restated.clone())),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(w.events(type2, "audit_engagement_assurance_set").await, 0);
    let (status, engagement) = w.post(&w.operator, "operator", &path, restated).await;
    assert_eq!(status, StatusCode::OK, "{engagement}");
    assert_eq!(engagement["assuranceType"], "iso27001_surveillance");
    assert_eq!(engagement["scopeEntries"].as_array().unwrap().len(), 1);
    assert_eq!(engagement.get("frameworkPack"), None);
    assert_eq!(engagement["periodFrom"], "2026-01-01");
    assert_eq!(w.events(type2, "audit_engagement_assurance_set").await, 1);
    let type1_path = format!("{ENGAGEMENTS}/{type1}/assurance");
    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &type1_path,
            json!({"assuranceType": "gdpr_review"}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("assurance_type_dates_mismatch"))
    );
    let (status, engagement) = w
        .post(
            &w.operator,
            "operator",
            &type1_path,
            json!({"assuranceType": "iso27001_stage1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{engagement}");
    assert_eq!(engagement["asOfOn"], "2026-03-31");
}

/// A Type 1 engagement pins the policy revision in force on its as-of date, not the latest; a
/// Type 2 pins every revision in force during its period; a policy not yet in force is refused
/// with the date it takes effect.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_point_in_time_engagement_selects_the_policy_revision_in_force_on_its_date() {
    let w = Workspace::new().await;
    let policy = w
        .policy("change-management", &["2026-01-01", "2026-03-01"])
        .await;
    let later = w.policy("vendor-management", &["2026-05-01"]).await;
    let revisions = |detail: &Value| -> Vec<i64> {
        detail["policies"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .map(|row| row["revision"].as_i64().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    };

    let (status, type1) = w
        .create(
            "type1",
            json!({"assuranceType": "soc2_type1", "asOfOn": "2026-02-15", "policyIds": [policy]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{type1}");
    let id = type1["id"].as_str().unwrap();
    let (_, detail) = call(&w.app, &format!("{ENGAGEMENTS}/{id}"), &w.operator, None).await;
    assert_eq!(revisions(&detail), [1]);
    assert_eq!(detail["policies"][0]["effectiveFrom"], "2026-01-01");
    let handoff: Value =
        serde_json::from_slice(&handoff_bytes(&w.app, &w.operator, &w.id, "operator", id).await)
            .unwrap();
    assert_eq!(handoff["policies"][0]["revision"], 1);
    assert_eq!(handoff["policies"][0]["content"], "Revision 1");

    let (status, on_the_day) = w
        .create(
            "type1-change-day",
            json!({"assuranceType": "soc2_type1", "asOfOn": "2026-03-01", "policyIds": [policy]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{on_the_day}");
    let (_, detail) = call(
        &w.app,
        &format!("{ENGAGEMENTS}/{}", on_the_day["id"].as_str().unwrap()),
        &w.operator,
        None,
    )
    .await;
    assert_eq!(revisions(&detail), [2]);

    let (status, type2) = w
        .create("type2", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "policyIds": [policy, later],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{type2}");
    let (_, detail) = call(
        &w.app,
        &format!("{ENGAGEMENTS}/{}", type2["id"].as_str().unwrap()),
        &w.operator,
        None,
    )
    .await;
    assert_eq!(revisions(&detail), [1, 2, 1]);

    let refused = w
        .create("not-yet", json!({"assuranceType": "soc2_type1", "asOfOn": "2026-02-15", "policyIds": [policy, later]}))
        .await;
    assert_eq!(
        refused.1["refused"][0]["status"], "outside_period",
        "{}",
        refused.1
    );
    assert_eq!(refused.1["refused"][0]["governingDate"], "2026-05-01");
    assert_eq!(refused.1["refused"][0]["governingDateKind"], "in_force");
    assert_refused(refused, &[json!({"kind": "policy", "policyId": later})]);
}

/// Evidence dated outside an operating period is refused with its date, as is evidence after a
/// point-in-time engagement's as-of date; evidence up to the as-of date is taken.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_dated_outside_the_operating_period_is_refused_with_its_date() {
    let w = Workspace::new().await;
    let march = w.check("march-change", "2026-03-10T12:00:00Z").await;
    let july = w.check("july-change", "2026-07-09T12:00:00Z").await;
    let december = w.check("december-change", "2025-12-20T12:00:00Z").await;
    let period = |selections: Value| {
        json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": selections,
        })
    };
    let refused = w
        .create("type2-outside", period(json!([march, july, december])))
        .await;
    let entries = refused.1["refused"].as_array().unwrap().clone();
    assert_refused(refused, &[named("check", &december), named("check", &july)]);
    let dates: Vec<(&str, &str)> = entries
        .iter()
        .map(|entry| {
            (
                entry["status"].as_str().unwrap(),
                entry["governingDate"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        dates,
        [
            ("outside_period", "2025-12-20"),
            ("outside_period", "2026-07-09")
        ]
    );
    let (status, body) = w.create("type2-inside", period(json!([march]))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let as_of = |selections: Value| json!({"assuranceType": "soc2_type1", "asOfOn": "2026-03-31", "selections": selections});
    assert_refused(
        w.create("type1-after", as_of(json!([december, march, july])))
            .await,
        &[named("check", &july)],
    );
    let (status, type1) = w
        .create("type1-before", as_of(json!([december, march])))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{type1}");
    let id = type1["id"].as_str().unwrap();
    let digest = december["evidenceRevisionDigest"].as_str().unwrap();
    let (status, receipt) = call(
        &w.app,
        &format!("{ENGAGEMENTS}/{id}/checks/december-change/revisions/{digest}"),
        &w.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let (status, preview) = call(
        &w.app,
        &format!("{ENGAGEMENTS}/period-preview"),
        &w.operator,
        Some(json!({"asOfOn": "2026-03-31", "records": [july]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["records"][0]["status"], "outside_period");
}

/// Closing an engagement records who closed it, refuses later feedback and changes from
/// operators too, and exports the same handoff.json again.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn closing_freezes_feedback_and_changes_and_keeps_the_export_stable() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-03-10T12:00:00Z").await;
    let (status, engagement) = w
        .create("closing", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let id = engagement["id"].as_str().unwrap().to_owned();
    let path = |tail: &str| format!("{ENGAGEMENTS}/{id}/{tail}");
    let (status, released) = w
        .post(&w.operator, "operator", &path("release"), json!({}))
        .await;
    assert_eq!(
        (status, released["lifecycle"].as_str()),
        (StatusCode::OK, Some("fieldwork"))
    );
    let (status, follow_up) = w
        .post(
            &w.auditor,
            "auditor",
            &path("feedback"),
            json!({
                "requestId": "ask", "action": "follow_up", "selection": selection,
                "prompt": "Who approved this change?",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{follow_up}");
    let follow_up_id = follow_up["id"].as_str().unwrap().to_owned();

    let (status, closed) = w
        .post(&w.operator, "operator", &path("complete"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["lifecycle"], "closed");
    assert_eq!(closed["completedBy"]["displayName"], "Priya Shah");
    let first = handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await;

    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &path("feedback"),
            json!({
                "requestId": "answer", "action": "response", "followUpId": follow_up_id,
                "note": "Daniel approved it.",
            }),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("engagement_completed"))
    );
    let (status, _) = w
        .post(
            &w.auditor,
            "auditor",
            &path("feedback"),
            json!({
                "requestId": "late", "action": "disposition", "selection": selection,
                "disposition": "accepted", "rationale": "Reviewed.",
            }),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &path("assurance"),
            json!({"assuranceType": "soc2_type2"}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("engagement_completed"))
    );
    let feedback: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_engagement_feedback WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&w.id)
    .bind(&id)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!(feedback, 1);
    let second = handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await;
    assert_eq!(first, second);
}

/// A Type 2 over January to June lists the three weeks in March the GitHub connector was revoked
/// and nothing was collected as a gap with its dates, between the complete months around it.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_type_2_lists_a_march_outage_of_its_period_as_a_gap() {
    let w = Workspace::new().await;
    let other = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    for statement in [
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id, checkpoint)
         VALUES ($1, 7, 42, '2026-07-01T00:00:00Z')",
        "INSERT INTO github_collection_runs (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids)
         VALUES ($1, 7, 42, '2026-01-01T00:00:00Z', '2026-03-01T00:00:00Z', 0, '{}'),
                ($1, 7, 42, '2026-03-22T00:00:00Z', '2026-07-01T00:00:00Z', 0, '{}')",
        "INSERT INTO connector_health_events (workspace_id, provider, state, recorded_at)
         VALUES ($1, 'github', 'verified', '2025-12-15T00:00:00Z'),
                ($1, 'github', 'revoked', '2026-03-01T00:00:00Z'),
                ($1, 'github', 'verified', '2026-03-22T00:00:00Z')",
    ] {
        sqlx::query(statement)
            .bind(&w.id)
            .execute(&w.pool)
            .await
            .unwrap();
    }
    let (status, engagement) = w
        .create("continuity", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let id = engagement["id"].as_str().unwrap();
    let path = format!("{ENGAGEMENTS}/{id}/continuity");
    let (status, body) = call(&w.app, &path, &other.operator, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/release"),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, continuity) = call(&w.app, &path, &w.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{continuity}");
    assert_eq!(continuity["from"], "2026-01-01T00:00:00Z");
    assert_eq!(continuity["until"], "2026-07-01T00:00:00Z");
    let checks = continuity["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 1, "{continuity}");
    assert_eq!(checks[0]["repositoryId"], "42");
    assert_eq!(checks[0]["gaps"], 1);
    assert_eq!(
        checks[0]["intervals"],
        json!([
            {"from": "2026-01-01T00:00:00Z", "until": "2026-03-01T00:00:00Z", "state": "complete"},
            {"from": "2026-03-01T00:00:00Z", "until": "2026-03-22T00:00:00Z", "state": "not_connected"},
            {"from": "2026-03-22T00:00:00Z", "until": "2026-07-01T00:00:00Z", "state": "complete"},
        ])
    );
    assert!(w.events(id, "audit_engagement_read").await > 0);
}

/// While an engagement is open its policy pins follow what is published: a revision published
/// after creation that takes effect on or before the as-of date (or inside the period) is pinned,
/// one taking effect after it is not. Closing fixes the pins and the exported text.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_open_engagement_pins_the_revisions_in_force_as_they_are_published_until_it_closes() {
    let w = Workspace::new().await;
    let policy = w.policy("change-management", &["2026-01-01"]).await;
    let (status, type1) = w
        .create(
            "type1",
            json!({"assuranceType": "soc2_type1", "asOfOn": "2026-03-15", "policyIds": [policy]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{type1}");
    let type1 = type1["id"].as_str().unwrap().to_owned();
    let (status, type2) = w
        .create("type2", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "policyIds": [policy],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{type2}");
    let type2 = type2["id"].as_str().unwrap().to_owned();
    assert_eq!(w.pinned(&type1).await, [1]);

    w.revise(&policy, 2, "2026-03-01").await;
    assert_eq!(
        w.pinned(&type1).await,
        [2],
        "a revision in force on the as-of date replaces the pin"
    );
    let handoff: Value = serde_json::from_slice(
        &handoff_bytes(&w.app, &w.operator, &w.id, "operator", &type1).await,
    )
    .unwrap();
    assert_eq!(handoff["policies"][0]["revision"], 2);
    assert_eq!(handoff["policies"][0]["content"], "Revision 2");

    w.revise(&policy, 3, "2026-04-01").await;
    assert_eq!(
        w.pinned(&type1).await,
        [2],
        "a revision in force after the as-of date is not pinned"
    );
    assert_eq!(w.pinned(&type2).await, [1, 2, 3]);

    let close = |id: &str| format!("{ENGAGEMENTS}/{id}/complete");
    let (status, closed) = w
        .post(&w.operator, "operator", &close(&type1), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    let first = handoff_bytes(&w.app, &w.operator, &w.id, "operator", &type1).await;
    w.revise(&policy, 4, "2026-03-10").await;
    assert_eq!(
        w.pinned(&type1).await,
        [2],
        "a closed engagement keeps its pins"
    );
    assert_eq!(
        first,
        handoff_bytes(&w.app, &w.operator, &w.id, "operator", &type1).await
    );
    assert_eq!(w.pinned(&type2).await, [1, 2, 3, 4]);
}

/// Continuity lists every repository in scope at some time in the period, also one that never
/// collected and was taken out of scope later, so the gap stays visible. A repository taken out
/// of scope before the period, or never selected, is not listed. Before GitHub was set up the
/// period reads not connected.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_repository_taken_out_of_scope_after_the_period_keeps_its_gaps() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    w.sql(&[
        "INSERT INTO github_repositories (workspace_id, installation_id, repository_id, full_name, accessible, decision, decided_name, decided_at)
         VALUES ($1, 7, 42, 'northwind/payments-api', true, 'selected', 'northwind/payments-api', '2026-02-01T00:00:00Z'),
                ($1, 7, 43, 'northwind/ledger', true, 'selected', 'northwind/ledger', '2026-02-01T00:00:00Z')",
        "INSERT INTO github_repositories (workspace_id, installation_id, repository_id, full_name, accessible, decision, reason, decided_by_member_id, decided_name, decided_at)
         VALUES ($1, 7, 44, 'northwind/sandbox', true, 'out_of_scope', 'Experiments', 'operator', 'northwind/sandbox', '2026-11-01T00:00:00Z'),
                ($1, 7, 45, 'northwind/legacy', true, 'out_of_scope', 'Archived', 'operator', 'northwind/legacy', '2025-12-15T00:00:00Z')",
        // Selected only after the period ended; and payments-api selected again under a new
        // installation after a reinstall.
        "INSERT INTO github_repositories (workspace_id, installation_id, repository_id, full_name, accessible, decision, decided_name, decided_at)
         VALUES ($1, 7, 46, 'northwind/billing', true, 'selected', 'northwind/billing', '2026-10-01T00:00:00Z'),
                ($1, 8, 42, 'northwind/payments-api', true, 'selected', 'northwind/payments-api', '2026-11-15T00:00:00Z')",
        "INSERT INTO access_events (workspace_id, member_id, kind, github_repository_id, occurred_at)
         VALUES ($1, 'operator', 'github_repository_selected', 42, '2026-02-01T00:00:00Z'),
                ($1, 'operator', 'github_repository_selected', 43, '2026-02-01T00:00:00Z'),
                ($1, 'operator', 'github_repository_out_of_scope', 44, '2026-11-01T00:00:00Z'),
                ($1, 'operator', 'github_repository_selected', 45, '2025-11-01T00:00:00Z'),
                ($1, 'operator', 'github_repository_out_of_scope', 45, '2025-12-15T00:00:00Z'),
                ($1, 'operator', 'github_repository_selected', 46, '2026-10-01T00:00:00Z'),
                ($1, 'operator', 'github_repository_selected', 42, '2026-11-15T00:00:00Z')",
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id, checkpoint)
         VALUES ($1, 7, 42, '2026-07-01T00:00:00Z')",
        "INSERT INTO github_collection_runs (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids)
         VALUES ($1, 7, 42, '2026-02-01T00:00:00Z', '2026-07-01T00:00:00Z', 0, '{}')",
        "INSERT INTO connector_health_events (workspace_id, provider, state, recorded_at)
         VALUES ($1, 'github', 'verified', '2026-02-01T00:00:00Z')",
    ])
    .await;
    let (status, engagement) = w
        .create("continuity", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let path = format!(
        "{ENGAGEMENTS}/{}/continuity",
        engagement["id"].as_str().unwrap()
    );
    let ledger_intervals = json!([
        {"from": "2026-01-01T00:00:00Z", "until": "2026-02-01T00:00:00Z", "state": "not_connected"},
        {"from": "2026-02-01T00:00:00Z", "until": "2026-07-01T00:00:00Z", "state": "not_collected"},
    ]);
    for moment in ["selected", "taken out of scope"] {
        let (status, continuity) = call(&w.app, &path, &w.operator, None).await;
        assert_eq!(status, StatusCode::OK, "{continuity}");
        let checks = continuity["checks"].as_array().unwrap();
        let listed: Vec<&str> = checks
            .iter()
            .map(|check| check["repositoryId"].as_str().unwrap())
            .collect();
        assert_eq!(listed, ["42", "43"], "{moment}: {continuity}");
        assert_eq!(
            checks[0]["intervals"],
            json!([
                {"from": "2026-01-01T00:00:00Z", "until": "2026-02-01T00:00:00Z", "state": "not_connected"},
                {"from": "2026-02-01T00:00:00Z", "until": "2026-07-01T00:00:00Z", "state": "complete"},
            ]),
            "{moment}: payments-api reads once, collected under its first installation"
        );
        assert_eq!(checks[1]["intervals"], ledger_intervals, "{moment}");
        assert_eq!(checks[1]["gaps"], 2, "{moment}");
        w.sql(&[
            "UPDATE github_repositories SET decision = 'out_of_scope', reason = 'Archived', decided_by_member_id = 'operator',
                 decided_at = '2026-11-02T00:00:00Z' WHERE workspace_id = $1 AND repository_id = 43",
            "INSERT INTO access_events (workspace_id, member_id, kind, github_repository_id, occurred_at)
             VALUES ($1, 'operator', 'github_repository_out_of_scope', 43, '2026-11-02T00:00:00Z')",
        ])
        .await;
    }
}

/// Continuity says it covers GitHub: whether GitHub is connected, and which other connected
/// connectors it does not check.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn continuity_names_github_and_the_connectors_it_does_not_check() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let (_, engagement) = w
        .create("coverage", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection],
        }))
        .await;
    let path = format!(
        "{ENGAGEMENTS}/{}/continuity",
        engagement["id"].as_str().unwrap()
    );
    let coverage = || async {
        let (status, continuity) = call(&w.app, &path, &w.operator, None).await;
        assert_eq!(status, StatusCode::OK, "{continuity}");
        (
            continuity["githubConnected"].clone(),
            continuity["uncheckedConnectors"].clone(),
        )
    };
    assert_eq!(coverage().await, (json!(false), json!([])));
    w.sql(&[
        "INSERT INTO connector_health_events (workspace_id, provider, state, recorded_at)
             VALUES ($1, 'google_workspace', 'verified', '2026-01-05T00:00:00Z')",
    ])
    .await;
    assert_eq!(
        coverage().await,
        (json!(false), json!(["google_workspace"]))
    );
    w.sql(&[
        "INSERT INTO connector_health_events (workspace_id, provider, state, recorded_at)
             VALUES ($1, 'github', 'verified', '2026-01-05T00:00:00Z'),
                    ($1, 'google_workspace', 'revoked', '2026-01-06T00:00:00Z')",
    ])
    .await;
    assert_eq!(coverage().await, (json!(true), json!([])));
}

/// Every role but an operator is refused the assurance change with 403, and continuity admits an
/// operator and the engagement's own reviewers; a reviewer off the team, another workspace and a
/// missing engagement read 404.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_operator_changes_the_assurance_and_continuity_follows_the_engagement_scope() {
    let w = Workspace::new().await;
    let other = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let (_, engagement) = w
        .create("roles", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection],
        }))
        .await;
    let id = engagement["id"].as_str().unwrap().to_owned();
    let (status, _) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/release"),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let tester = sign_in(&w.app, &w.pool, &w.id, "tester", Role::Tester, None).await;
    let participant = sign_in(
        &w.app,
        &w.pool,
        &w.id,
        "participant",
        Role::Participant,
        None,
    )
    .await;
    let outsider = sign_in(&w.app, &w.pool, &w.id, "outsider", Role::Reviewer, None).await;
    let continuity = format!("{ENGAGEMENTS}/{id}/continuity");
    let assurance = format!("{ENGAGEMENTS}/{id}/assurance");
    let change = json!({"assuranceType": "iso27001_stage2"});
    for (cookie, member) in [
        (&tester, "tester"),
        (&participant, "participant"),
        (&outsider, "outsider"),
        (&w.auditor, "auditor"),
    ] {
        let (status, body) = w.post(cookie, member, &assurance, change.clone()).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("role_not_allowed")),
            "{member}: {body}"
        );
        let (status, body) = call(&w.app, &continuity, cookie, None).await;
        let expected = match member {
            "auditor" => StatusCode::OK,
            "outsider" => StatusCode::NOT_FOUND,
            _ => StatusCode::FORBIDDEN,
        };
        assert_eq!(status, expected, "{member}: {body}");
    }
    let (status, _) = call(&w.app, &continuity, &other.operator, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &w.app,
        &format!("{ENGAGEMENTS}/missing/continuity"),
        &w.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(w.events(&id, "audit_engagement_assurance_set").await, 0);

    let (status, revoked) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/revoke"),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    let (status, detail) = call(&w.app, &format!("{ENGAGEMENTS}/{id}"), &w.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["engagement"].get("lifecycle"),
        None,
        "a revoked engagement has no stage: {detail}"
    );
}

/// A retry that names the same scope entries in another order, or pads the firm name, replays the
/// engagement; a retry that changes the type is a reused request ID.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retry_that_only_reorders_the_scope_replays_the_engagement() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let a = w.scope_entry("Payments API").await;
    let b = w.scope_entry("Ledger").await;
    let body = |kind: &str, scope: Value, firm: &str| {
        json!({
            "assuranceType": kind, "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": scope, "auditorFirm": firm,
        })
    };
    let (status, first) = w
        .create("same", body("soc2_type2", json!([a, b]), "Ledger LLP"))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (status, replay) = w
        .create("same", body("soc2_type2", json!([b, a]), " Ledger LLP "))
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["id"], first["id"]);
    let (status, reused) = w
        .create("same", body("iso27001_stage2", json!([a, b]), "Ledger LLP"))
        .await;
    assert_eq!(
        (status, reused["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );
}

/// A closed engagement keeps the scope names it had at close, so its handoff.json stays the same
/// after an entry is renamed; while it is open it shows the current name.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_closed_engagement_keeps_the_scope_names_it_had_at_close() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let scope = w.scope_entry("Payments API").await;
    let (_, engagement) = w
        .create("rename", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": [scope],
        }))
        .await;
    let id = engagement["id"].as_str().unwrap().to_owned();
    let rename = |revision: i32, name: &str| {
        format!(
            "INSERT INTO program_scope_entry_revisions (workspace_id, scope_entry_id, revision, name, description, revised_by_member_id, request_id)
             VALUES ($1, {scope}, {revision}, '{name}', 'Customer payments', 'operator', 'rename-{revision}')"
        )
    };
    w.sql(&[&rename(2, "Payments service")]).await;
    let (status, closed) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/complete"),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["scopeEntries"][0]["name"], "Payments service");
    let first = handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await;
    w.sql(&[&rename(3, "Payments platform")]).await;
    let (_, detail) = call(&w.app, &format!("{ENGAGEMENTS}/{id}"), &w.operator, None).await;
    assert_eq!(
        detail["engagement"]["scopeEntries"][0]["name"], "Payments service",
        "{detail}"
    );
    assert_eq!(
        first,
        handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await
    );
}

/// A point-in-time engagement takes a GitHub window that ends on or before its as-of date,
/// however early it starts, refuses one that ends after it, and its detail reads the window.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_type_1_pins_a_github_window_that_ends_by_its_as_of_date() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-01-01T12:00:00Z").await;
    w.sql(&[
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id)
             VALUES ($1, 7, 800)",
    ])
    .await;
    let mut runs = Vec::new();
    for (from, until) in [
        ("2025-12-01T00:00:00Z", "2026-01-03T00:00:00Z"),
        ("2026-01-01T00:00:00Z", "2026-01-04T00:00:00Z"),
    ] {
        runs.push(
            sqlx::query_scalar::<_, String>(
                "INSERT INTO github_collection_runs (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids)
                 VALUES ($1, 7, 800, $2::timestamptz, $3::timestamptz, 0, '{}') RETURNING id::text",
            )
            .bind(&w.id)
            .bind(from)
            .bind(until)
            .fetch_one(&w.pool)
            .await
            .unwrap(),
        );
    }
    let (status, engagement) = w
        .create("type1-window", json!({"assuranceType": "soc2_type1", "asOfOn": "2026-01-02", "selections": [selection]}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let id = engagement["id"].as_str().unwrap();
    let pin = format!("{ENGAGEMENTS}/{id}/github-window-sample");
    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &pin,
            json!({"collectionRunId": runs[1], "samples": []}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (
            StatusCode::CONFLICT,
            Some("github_window_outside_engagement_period")
        )
    );
    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &pin,
            json!({"collectionRunId": runs[0], "samples": []}),
        )
        .await;
    assert!(status.is_success(), "{status}: {body}");
    let (status, detail) = call(&w.app, &format!("{ENGAGEMENTS}/{id}"), &w.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["githubWindowSample"]["window"]["collectionRunId"],
        runs[0]
    );
}

/// The IDs of the scope entries a refusal names.
fn refused_ids(body: &Value) -> Vec<&str> {
    body["scopeEntries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect()
}

/// A scope entry is named on an engagement only when the scope register holds it in scope on a day
/// of the period: one retired before the period is refused with its dates, one that enters
/// mid-period is accepted and shows its dates, and one recorded today with an earlier first day is
/// accepted for a past period. Restating the assurance applies the same rule.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scope_entries_are_judged_by_the_days_the_register_holds_them_in_scope() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let retired = w.scope_entry_from("Legacy billing", "2025-01-01").await;
    w.retire(&retired, "2025-12-01").await;
    let entering = w.scope_entry_from("Payments API", "2026-04-15").await;
    let (status, recorded) = w
        .post(
            &w.operator,
            "operator",
            "/api/program/scope",
            json!({
                "requestId": "ledger", "kind": "system", "name": "Ledger",
                "description": "General ledger", "inScopeFrom": "2025-06-01",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    let backdated = recorded["entry"]["id"].as_str().unwrap().to_owned();
    let period = |scope: Value| {
        json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": scope,
        })
    };

    let (status, refused) = w
        .create("retired", period(json!([retired, entering, backdated])))
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{refused}"
    );
    assert_eq!(refused_ids(&refused), [retired.as_str()]);
    assert_eq!(
        refused["scopeEntries"][0]["inScope"],
        json!([{"inScopeFrom": "2025-01-01", "retiredOn": "2025-12-01"}])
    );
    let saved: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_engagements WHERE workspace_id = $1")
            .bind(&w.id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(saved, 0);

    let (status, engagement) = w
        .create("in-scope", period(json!([entering, backdated])))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let dates: Vec<(&str, &Value)> = engagement["scopeEntries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| (entry["name"].as_str().unwrap(), &entry["inScope"]))
        .collect();
    assert_eq!(
        dates,
        [
            (
                "Ledger",
                &json!([{"inScopeFrom": "2025-06-01", "retiredOn": null}])
            ),
            (
                "Payments API",
                &json!([{"inScopeFrom": "2026-04-15", "retiredOn": null}])
            ),
        ]
    );
    let id = engagement["id"].as_str().unwrap().to_owned();
    let handoff: Value =
        serde_json::from_slice(&handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await)
            .unwrap();
    assert_eq!(
        handoff["engagement"]["scopeEntries"][0]["inScope"],
        json!([{"inScopeFrom": "2025-06-01", "retiredOn": null}])
    );

    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/assurance"),
            json!({"assuranceType": "soc2_type2", "scopeEntryIds": [entering, retired]}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{body}"
    );
    assert_eq!(refused_ids(&body), [retired.as_str()]);
}

/// A point-in-time engagement is judged on its as-of date: an entry whose first in-scope day is
/// that date is accepted, and one retired on it, its first day out of scope, is refused. A period's
/// end is its first excluded day, so an entry that enters on it is refused.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_as_of_date_and_the_period_end_bound_the_scope_entries() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let entering = w.scope_entry_from("Payments API", "2026-03-31").await;
    let retiring = w.scope_entry_from("Legacy billing", "2025-01-01").await;
    w.retire(&retiring, "2026-03-31").await;
    let after = w.scope_entry_from("Ledger", "2026-07-01").await;
    let as_of = |request: &'static str, scope: Value| {
        w.create(
            request,
            json!({
                "assuranceType": "soc2_type1", "asOfOn": "2026-03-31",
                "selections": [selection], "scopeEntryIds": scope,
            }),
        )
    };

    let (status, body) = as_of("first-day", json!([entering])).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = as_of("retirement-day", json!([entering, retiring])).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{body}"
    );
    assert_eq!(refused_ids(&body), [retiring.as_str()]);
    let (status, body) = w
        .create(
            "period-end",
            json!({
                "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
                "selections": [selection], "scopeEntryIds": [after],
            }),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{body}"
    );
    assert_eq!(refused_ids(&body), [after.as_str()]);
}

/// Once the engagement is released, a change to its type, pack, scope or firm needs a reason. The
/// reason, who made the change, when, and the values before and after are kept, the event points at
/// that record, and the audit team reads it on the engagement. Before release no reason is asked;
/// after close the change stays refused.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_change_during_fieldwork_keeps_its_reason_and_the_values_before_and_after() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let pack = w.framework_pack("2017").await;
    let payments = w.scope_entry("Payments API").await;
    let ledger = w.scope_entry("Ledger").await;
    let (status, engagement) = w
        .create("fieldwork", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "frameworkPack": pack, "scopeEntryIds": [payments],
            "auditorFirm": "Ledger & Partners LLP",
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let id = engagement["id"].as_str().unwrap().to_owned();
    let path = format!("{ENGAGEMENTS}/{id}/assurance");
    let changes = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_engagement_assurance_changes WHERE workspace_id = $1 AND engagement_id = $2",
        )
        .bind(&w.id)
        .bind(&id)
        .fetch_one(&w.pool)
        .await
        .unwrap()
    };

    let (status, planned) = w
        .post(&w.operator, "operator", &path, json!({
            "assuranceType": "iso27001_stage2", "frameworkPack": pack, "scopeEntryIds": [payments],
            "auditorFirm": "Ledger & Partners LLP",
        }))
        .await;
    assert_eq!(status, StatusCode::OK, "{planned}");
    assert_eq!(changes().await, 0);
    assert_eq!(planned.get("assuranceChanges"), None);

    let (status, _) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/release"),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let change = json!({
        "assuranceType": "soc2_type2", "frameworkPack": pack, "scopeEntryIds": [payments, ledger],
        "auditorFirm": "Ledger & Partners LLP",
    });
    for reason in [None, Some("  ")] {
        let mut body = change.clone();
        if let Some(reason) = reason {
            body["reason"] = json!(reason);
        }
        let (status, refused) = w.post(&w.operator, "operator", &path, body).await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("reason_required")),
            "{refused}"
        );
    }
    assert_eq!(changes().await, 0);
    assert_eq!(w.events(&id, "audit_engagement_assurance_set").await, 1);

    let mut body = change.clone();
    body["reason"] = json!("The client added the ledger to the audit scope.");
    let (status, changed) = w.post(&w.operator, "operator", &path, body).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["assuranceType"], "soc2_type2");
    assert_eq!(changes().await, 1);
    let change_id: String = sqlx::query_scalar(
        "SELECT id::text FROM audit_engagement_assurance_changes WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&w.id)
    .bind(&id)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    let pointed: Option<String> = sqlx::query_scalar(
        "SELECT audit_item_id FROM access_events
         WHERE workspace_id = $1 AND audit_engagement_id = $2 AND kind = 'audit_engagement_assurance_set'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&w.id)
    .bind(&id)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!(pointed.as_deref(), Some(change_id.as_str()));

    let (status, detail) = call(&w.app, &format!("{ENGAGEMENTS}/{id}"), &w.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let recorded = &detail["engagement"]["assuranceChanges"];
    assert_eq!(recorded.as_array().map(Vec::len), Some(1), "{detail}");
    let recorded = &recorded[0];
    assert_eq!(
        recorded["reason"],
        "The client added the ledger to the audit scope."
    );
    assert_eq!(recorded["changedBy"]["displayName"], "Priya Shah");
    assert_eq!(recorded["changedBy"].get("active"), None);
    assert!(recorded["changedAt"].is_string());
    assert_eq!(recorded["previous"]["assuranceType"], "iso27001_stage2");
    assert_eq!(recorded["current"]["assuranceType"], "soc2_type2");
    let names = |values: &Value| -> Vec<String> {
        values["scopeEntries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(names(&recorded["previous"]), ["Payments API"]);
    assert_eq!(names(&recorded["current"]), ["Ledger", "Payments API"]);
    assert_eq!(recorded["previous"]["frameworkPack"]["edition"], "2017");
    assert_eq!(recorded["current"]["auditorFirm"], "Ledger & Partners LLP");

    let (status, list) = call(&w.app, ENGAGEMENTS, &w.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["engagements"][0]["id"], id.as_str());
    assert_eq!(list["engagements"][0].get("assuranceChanges"), None);
    let (status, activity) = call(&w.app, "/api/workspace/activity", &w.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let row = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| {
            event["kind"] == "audit_engagement_assurance_set" && event["auditItemId"] == change_id
        })
        .unwrap();
    assert_eq!(row["auditEngagementTitle"], "Northwind audit");
    assert_eq!(
        row["accessChangeReason"],
        "The client added the ledger to the audit scope."
    );

    let (status, _) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/complete"),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let mut body = change;
    body["reason"] = json!("A late change.");
    let (status, closed) = w.post(&w.operator, "operator", &path, body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{closed}");
    assert_eq!(changes().await, 1);
}

/// A repository selected at upgrade has no selection event. Taken out of scope after the period
/// started, it stays listed with its gaps over the period.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_repository_selected_at_upgrade_keeps_its_gaps_after_it_is_taken_out_of_scope() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    w.sql(&[
        "INSERT INTO github_repositories (workspace_id, installation_id, repository_id, full_name, accessible, decision, decided_name, decided_at)
         VALUES ($1, 7, 42, 'northwind/payments-api', true, 'selected', 'northwind/payments-api', '2025-12-01T00:00:00Z'),
                ($1, 7, 43, 'northwind/ledger', true, 'selected', 'northwind/ledger', '2025-12-01T00:00:00Z')",
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id, checkpoint)
         VALUES ($1, 7, 42, '2026-07-01T00:00:00Z'), ($1, 7, 43, '2025-12-01T00:00:00Z')",
        "INSERT INTO github_collection_runs (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids)
         VALUES ($1, 7, 42, '2026-01-10T00:00:00Z', '2026-06-20T00:00:00Z', 0, '{}'),
                ($1, 7, 43, '2025-11-01T00:00:00Z', '2025-12-01T00:00:00Z', 0, '{}')",
        "INSERT INTO github_collection_runs (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids, failure)
         VALUES ($1, 7, 42, '2026-02-01T00:00:00Z', '2026-03-01T00:00:00Z', 0, '{}', '\"rate_limit\"'::jsonb)",
        "INSERT INTO connector_health_events (workspace_id, provider, state, recorded_at)
         VALUES ($1, 'github', 'revoked', '2025-12-20T00:00:00Z'),
                ($1, 'github', 'verified', '2026-01-10T00:00:00Z')",
    ])
    .await;
    let (status, engagement) = w
        .create("continuity", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let path = format!(
        "{ENGAGEMENTS}/{}/continuity",
        engagement["id"].as_str().unwrap()
    );
    for moment in ["selected at upgrade", "taken out of scope"] {
        let (status, continuity) = call(&w.app, &path, &w.operator, None).await;
        assert_eq!(status, StatusCode::OK, "{continuity}");
        let checks = continuity["checks"].as_array().unwrap();
        let listed: Vec<&str> = checks
            .iter()
            .map(|check| check["repositoryId"].as_str().unwrap())
            .collect();
        assert_eq!(listed, ["42", "43"], "{moment}: {continuity}");
        assert_eq!(checks[1]["gaps"], 2, "{moment}: {continuity}");
        w.sql(&[
            "UPDATE github_repositories SET decision = 'out_of_scope', reason = 'Archived', decided_by_member_id = 'operator',
                 decided_at = '2026-11-01T00:00:00Z' WHERE workspace_id = $1 AND repository_id = 43",
            "INSERT INTO access_events (workspace_id, member_id, kind, github_repository_id, occurred_at)
             VALUES ($1, 'operator', 'github_repository_out_of_scope', 43, '2026-11-01T00:00:00Z')",
        ])
        .await;
    }
}

/// The names the program scope register lists for a query.
async fn listed_scope(w: &Workspace, query: &str) -> (StatusCode, Vec<String>) {
    let (status, body) = call(
        &w.app,
        &format!("/api/program/scope{query}"),
        &w.operator,
        None,
    )
    .await;
    let mut names = body["entries"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .map(|entry| entry["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    names.sort();
    (status, names)
}

/// An engagement over a past period can name an entry that was in scope then and has been retired
/// since: the register lists it for that period, and the engagement accepts it. An entry out of
/// scope on every day of the period is neither listed nor accepted.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_past_period_offers_a_retired_entry_that_was_in_scope_then_and_not_one_that_was_not() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let legacy = w.scope_entry_from("Legacy billing", "2025-01-01").await;
    w.retire(&legacy, "2026-09-01").await;
    let payments = w.scope_entry_from("Payments API", "2025-01-01").await;
    let crm = w.scope_entry_from("Old CRM", "2024-01-01").await;
    w.retire(&crm, "2025-06-01").await;
    w.scope_entry_from("Data warehouse", "2026-08-01").await;

    let (status, today) = listed_scope(&w, "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!today.contains(&"Legacy billing".to_owned()), "{today:?}");
    let (status, period) = listed_scope(&w, "?periodFrom=2026-01-01&periodUntil=2026-07-01").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(period, ["Legacy billing", "Payments API"]);
    let (status, as_of) = listed_scope(&w, "?periodFrom=2026-08-31&periodUntil=2026-09-01").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_of, ["Data warehouse", "Legacy billing", "Payments API"]);
    let (status, retirement_day) =
        listed_scope(&w, "?periodFrom=2026-09-01&periodUntil=2026-09-02").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(retirement_day, ["Data warehouse", "Payments API"]);
    for query in [
        "?periodFrom=2026-01-01",
        "?periodUntil=2026-07-01",
        "?periodFrom=2026-07-01&periodUntil=2026-07-01",
        "?periodFrom=2026-01-01&periodUntil=2026-07-01&status=active",
    ] {
        let (status, _) = listed_scope(&w, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }

    let (status, created) = w
        .create("past", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": [legacy, payments],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["scopeEntries"].as_array().map(Vec::len), Some(2));
    let (status, refused) = w
        .create("not-then", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": [crm],
        }))
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{refused}"
    );
}

/// An entry retired on the day it came into scope holds no day: the register does not offer it for a
/// period that encloses that day, no engagement takes it at creation or when its scope is restated,
/// and the refusal names the stretch that holds no day. An entry retired one day later holds that
/// day and is still offered and accepted.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_entry_retired_on_its_first_day_is_not_offered_and_no_engagement_takes_it() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let sandbox = w.scope_entry_from("Same-day sandbox", "2026-02-10").await;
    w.retire(&sandbox, "2026-02-10").await;
    let trial = w.scope_entry_from("One-day trial", "2026-02-10").await;
    w.retire(&trial, "2026-02-11").await;
    let payments = w.scope_entry("Payments API").await;
    let period = |scope: Value| {
        json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": scope,
        })
    };
    let stored = |id: String| {
        let (pool, workspace) = (w.pool.clone(), w.id.clone());
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT scope_entry_id FROM audit_engagement_scope_entries
                 WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY scope_entry_id",
            )
            .bind(workspace)
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };

    let (status, offered) = listed_scope(&w, "?periodFrom=2026-01-01&periodUntil=2026-07-01").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(offered, ["One-day trial", "Payments API"]);

    let (status, refused) = w
        .create("same-day", period(json!([payments, sandbox])))
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{refused}"
    );
    assert_eq!(refused_ids(&refused), [sandbox.as_str()]);
    assert_eq!(
        refused["scopeEntries"][0]["inScope"],
        json!([{"inScopeFrom": "2026-02-10", "retiredOn": "2026-02-10"}])
    );
    let saved: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_engagements WHERE workspace_id = $1")
            .bind(&w.id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(saved, 0);

    let (status, engagement) = w.create("one-day", period(json!([payments, trial]))).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let id = engagement["id"].as_str().unwrap().to_owned();
    let (status, body) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{id}/assurance"),
            json!({"assuranceType": "soc2_type2", "scopeEntryIds": [payments, trial, sandbox]}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{body}"
    );
    assert_eq!(refused_ids(&body), [sandbox.as_str()]);
    let mut kept = vec![payments.parse::<i64>().unwrap(), trial.parse().unwrap()];
    kept.sort_unstable();
    assert_eq!(stored(id).await, kept);
}

/// The signed handoff carries each change made during fieldwork, with its reason, the values
/// before and after, the member and the time, and each scope entry's in-scope dates. Once the
/// engagement is closed, a later change to the register leaves the export byte for byte the same.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_handoff_carries_fieldwork_changes_and_scope_dates_and_stays_the_same_after_close() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let payments = w.scope_entry_from("Payments API", "2025-01-01").await;
    let ledger = w.scope_entry_from("Ledger", "2026-03-01").await;
    let (status, engagement) = w
        .create("handoff", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": [payments], "auditorFirm": "Ledger & Partners LLP",
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let id = engagement["id"].as_str().unwrap().to_owned();
    let path = |tail: &str| format!("{ENGAGEMENTS}/{id}/{tail}");
    let (status, _) = w
        .post(&w.operator, "operator", &path("release"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, changed) = w
        .post(
            &w.operator,
            "operator",
            &path("assurance"),
            json!({
                "assuranceType": "soc2_type2", "scopeEntryIds": [payments, ledger],
                "auditorFirm": "Ledger & Partners LLP",
                "reason": "The client added the ledger to the audit scope.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");

    let exported =
        |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap()["engagement"].clone();
    let open = exported(&handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await);
    let changes = open["assuranceChanges"].as_array().unwrap();
    assert_eq!(changes.len(), 1, "{open}");
    assert_eq!(
        changes[0]["reason"],
        "The client added the ledger to the audit scope."
    );
    assert_eq!(changes[0]["changedByMemberId"], "operator");
    assert_eq!(changes[0].get("changedBy"), None);
    assert!(changes[0]["changedAt"].is_string());
    assert_eq!(
        changes[0]["previous"]["scopeEntries"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        changes[0]["current"]["scopeEntries"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    let dates = |engagement: &Value, name: &str| -> Value {
        engagement["scopeEntries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap()["inScope"]
            .clone()
    };
    assert_eq!(
        dates(&open, "Ledger"),
        json!([{"inScopeFrom": "2026-03-01", "retiredOn": null}])
    );

    let (status, _) = w
        .post(&w.operator, "operator", &path("complete"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let first = handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await;
    w.retire(&ledger, "2026-10-01").await;
    w.sql(&[
        "UPDATE program_scope_periods SET in_scope_from = '2024-06-01' WHERE workspace_id = $1",
    ])
    .await;
    let second = handoff_bytes(&w.app, &w.operator, &w.id, "operator", &id).await;
    assert_eq!(
        String::from_utf8(first).unwrap(),
        String::from_utf8(second.clone()).unwrap()
    );
    let closed = exported(&second);
    assert_eq!(closed["assuranceChanges"], open["assuranceChanges"]);
    assert_eq!(
        dates(&closed, "Ledger"),
        json!([{"inScopeFrom": "2026-03-01", "retiredOn": null}])
    );
}

/// Scope entries count toward the engagement's 50 pinned records, on create and when restated.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scope_entries_count_toward_the_selection_limit() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    let mut entries = Vec::new();
    for index in 0..MAX_SELECTIONS {
        entries.push(w.scope_entry(&format!("System {index:02}")).await);
    }
    let body = |scope: &[String]| {
        json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection], "scopeEntryIds": scope,
        })
    };
    let (status, refused) = w.create("too-many", body(&entries)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    let (status, created) = w.create("fits", body(&entries[..MAX_SELECTIONS - 1])).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let (status, detail) = call(&w.app, &format!("{ENGAGEMENTS}/{id}"), &w.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");

    let path = format!("{ENGAGEMENTS}/{id}/assurance");
    let (status, refused) = w
        .post(
            &w.operator,
            "operator",
            &path,
            json!({
                "assuranceType": "soc2_type2", "scopeEntryIds": entries,
            }),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("audit_selection_limit")),
        "{refused}"
    );
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_engagement_scope_entries WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&w.id)
    .bind(&id)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!(stored, (MAX_SELECTIONS - 1) as i64);
    let (status, restated) = w
        .post(
            &w.operator,
            "operator",
            &path,
            json!({
                "assuranceType": "soc2_type2", "scopeEntryIds": &entries[1..],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restated}");
}

/// Continuity lists a repository selected at upgrade only when it was in scope during the period.
/// A member's listing or verification that selects the bootstrap repository records the
/// selection, so one never collected and taken out of scope inside the period is listed with its
/// gap. A repository first collected after the period is not listed for it, whether it was taken
/// out of scope later or is still selected.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn continuity_lists_an_upgrade_selection_only_when_it_was_in_scope_during_the_period() {
    let w = Workspace::new().await;
    let selection = w.check("approved-change", "2026-02-10T12:00:00Z").await;
    w.sql(&[
        "INSERT INTO github_repositories (workspace_id, installation_id, repository_id, full_name, accessible, decision, decided_name, decided_at, reason, decided_by_member_id)
         VALUES ($1, 8, 45, 'northwind/late', true, 'out_of_scope', 'northwind/late', '2026-11-01T00:00:00Z', 'Archived', 'operator')",
        "INSERT INTO github_repositories (workspace_id, installation_id, repository_id, full_name, accessible, decision, decided_name, decided_at)
         VALUES ($1, 9, 46, 'northwind/late-kept', true, 'selected', 'northwind/late-kept', '2026-08-15T00:00:00Z')",
        "INSERT INTO access_events (workspace_id, member_id, kind, github_repository_id, occurred_at)
         VALUES ($1, 'operator', 'github_repository_out_of_scope', 45, '2026-11-01T00:00:00Z')",
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id, checkpoint)
         VALUES ($1, 8, 45, '2026-08-10T00:00:00Z'), ($1, 9, 46, '2026-08-10T00:00:00Z')",
        "INSERT INTO github_collection_runs (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids)
         VALUES ($1, 8, 45, '2026-08-01T00:00:00Z', '2026-08-10T00:00:00Z', 0, '{}'),
                ($1, 9, 46, '2026-08-01T00:00:00Z', '2026-08-10T00:00:00Z', 0, '{}')",
        "INSERT INTO connector_health_events (workspace_id, provider, state, recorded_at)
         VALUES ($1, 'github', 'verified', '2025-12-01T00:00:00Z')",
    ])
    .await;
    let mut connection = w.pool.acquire().await.unwrap();
    let selected = crate::github_repositories::select_at_upgrade(
        &mut connection,
        &w.id,
        NonZeroU64::new(10).unwrap(),
        NonZeroU64::new(47).unwrap(),
        "northwind/bootstrap",
        Some("operator"),
    )
    .await
    .unwrap();
    assert!(selected);
    drop(connection);
    w.sql(&[
        "UPDATE github_repositories SET decided_at = '2025-12-01T00:00:00Z' WHERE workspace_id = $1 AND repository_id = 47",
        "UPDATE access_events SET occurred_at = '2025-12-01T00:00:00Z'
         WHERE workspace_id = $1 AND kind = 'github_repository_selected' AND github_repository_id = 47",
        "UPDATE github_repositories SET decision = 'out_of_scope', reason = 'Archived', decided_by_member_id = 'operator',
             decided_at = '2026-05-01T00:00:00Z' WHERE workspace_id = $1 AND repository_id = 47",
        "INSERT INTO access_events (workspace_id, member_id, kind, github_repository_id, occurred_at)
         VALUES ($1, 'operator', 'github_repository_out_of_scope', 47, '2026-05-01T00:00:00Z')",
    ])
    .await;
    let (status, engagement) = w
        .create("continuity", json!({
            "assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
            "selections": [selection],
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let path = format!(
        "{ENGAGEMENTS}/{}/continuity",
        engagement["id"].as_str().unwrap()
    );
    let (status, continuity) = call(&w.app, &path, &w.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{continuity}");
    let checks = continuity["checks"].as_array().unwrap();
    let listed: Vec<&str> = checks
        .iter()
        .map(|check| check["repositoryId"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["47"], "{continuity}");
    assert_eq!(checks[0]["gaps"], 1, "{continuity}");
}

/// Both sides read the selected checks by their latest disposition, and the counts follow each one
/// the reviewer records.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_review_summary_follows_each_disposition_the_reviewer_records() {
    let w = Workspace::new().await;
    let mut selections = Vec::new();
    for id in ["first-change", "second-change", "third-change"] {
        selections.push(w.check(id, "2026-03-10T12:00:00Z").await);
    }
    // An external report selected beside the checks counts the same way.
    let tester = sign_in(&w.app, &w.pool, &w.id, "tester", Role::Tester, None).await;
    let (status, finding) = w
        .post(
            &w.operator,
            "operator",
            FINDINGS,
            json!({"requestId": "finding", "title": "Synthetic external assessment",
                "scope": "Fixture", "testerMemberId": "tester", "remediationOwnerMemberId": "operator"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    let finding_id = finding["id"].as_str().unwrap().to_owned();
    let (status, report) = w
        .post(
            &tester,
            "tester",
            &format!("{FINDINGS}/{finding_id}/reports"),
            json!({"requestId": "report", "assessedOn": "2026-03-10", "outcome": "finding_confirmed",
                "documentReference": "fixture-report.pdf",
                "documentDigest": format!("sha256:{}", "a".repeat(64)), "summary": "Synthetic report"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{report}");
    selections.push(json!({"kind": "report", "findingId": finding_id, "reportId": report["id"]}));
    let (status, created) = w
        .create(
            "summary",
            json!({"assuranceType": "soc2_type2", "periodFrom": "2026-01-01", "periodUntil": "2026-07-01",
                "selections": selections}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    release(&w.app, &w.operator, &created).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let detail = format!("{ENGAGEMENTS}/{id}");
    let summary = |cookie: &str| {
        let detail = detail.clone();
        let cookie = cookie.to_owned();
        let app = w.app.clone();
        async move {
            let (status, body) = call(&app, &detail, &cookie, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["reviewSummary"].clone()
        }
    };
    assert_eq!(
        summary(&w.auditor).await,
        json!({
            "accepted": 0,
            "flagged": 0,
            "waitingForReview": 4,
            "notProvided": 0,
            "byKind": [
                {"kind": "check", "total": 3, "accepted": 0, "waitingForReview": 3, "flagged": 0, "notProvided": 0},
                {"kind": "report", "total": 1, "accepted": 0, "waitingForReview": 1, "flagged": 0, "notProvided": 0}
            ]
        })
    );
    let feedback = format!("{detail}/feedback");
    for (request, selection, disposition) in [
        ("accept", &selections[0], "accepted"),
        ("flag", &selections[1], "exception_noted"),
        ("ask-more", &selections[3], "follow_up_requested"),
    ] {
        let (status, body) = w
            .post(
                &w.auditor,
                "auditor",
                &feedback,
                json!({"requestId": request, "action": "disposition", "selection": selection,
                    "disposition": disposition, "rationale": "Reviewed the pinned evidence."}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    // A follow-up question is a comment, not a disposition: the item still waits for review.
    let (status, body) = w
        .post(
            &w.auditor,
            "auditor",
            &feedback,
            json!({"requestId": "question", "action": "follow_up", "selection": &selections[2],
                "prompt": "Who approved this change?"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let expected = json!({
        "accepted": 1,
        "flagged": 2,
        "waitingForReview": 1,
        "notProvided": 0,
        "byKind": [
            {"kind": "check", "total": 3, "accepted": 1, "waitingForReview": 1, "flagged": 1, "notProvided": 0},
            {"kind": "report", "total": 1, "accepted": 0, "waitingForReview": 0, "flagged": 1, "notProvided": 0}
        ]
    });
    assert_eq!(summary(&w.auditor).await, expected);
    assert_eq!(summary(&w.operator).await, expected);
    // A later disposition replaces the earlier one for the same item.
    let (status, body) = w
        .post(
            &w.auditor,
            "auditor",
            &feedback,
            json!({"requestId": "accept-after-all", "action": "disposition", "selection": &selections[1],
                "disposition": "accepted", "rationale": "The exception was cleared."}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        summary(&w.auditor).await,
        json!({
            "accepted": 2,
            "flagged": 1,
            "waitingForReview": 1,
            "notProvided": 0,
            "byKind": [
                {"kind": "check", "total": 3, "accepted": 2, "waitingForReview": 1, "flagged": 0, "notProvided": 0},
                {"kind": "report", "total": 1, "accepted": 0, "waitingForReview": 0, "flagged": 1, "notProvided": 0}
            ]
        })
    );
}
