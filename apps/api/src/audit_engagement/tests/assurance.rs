use std::borrow::Cow;

use super::*;
use crate::handoff_package::{
    format::HANDOFF_FILE,
    tests::{files, signed_app},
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
        .find(|(name, _)| name == HANDOFF_FILE)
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
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        sqlx::migrate!().run(&pool).await.unwrap();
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

    async fn scope_entry(&self, name: &str) -> String {
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO program_scope_entries (workspace_id, kind, name, description, created_by_member_id, request_id)
             VALUES ($1, 'system', $2, 'Customer payments', 'operator', $2) RETURNING id",
        )
        .bind(&self.id)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .unwrap()
        .to_string()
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
            sqlx::query(
                "INSERT INTO program_policy_publications (workspace_id, policy_id, revision, published_by_member_id, request_id, effective_from)
                 VALUES ($1, $2, $3, 'operator', $4, $5::date)",
            )
            .bind(&self.id)
            .bind(id)
            .bind(revision)
            .bind(format!("publish-{revision}"))
            .bind(effective_from)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        id.to_string()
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
    let base = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    let name: String = format!("oc_types_migration_{}", access::random_token().unwrap())
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .take(48)
        .collect();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
    let pool = PgPool::connect_with(base.connect_options().as_ref().clone().database(&name))
        .await
        .unwrap();
    let full = sqlx::migrate!();
    let mut earlier = sqlx::migrate!();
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
    pool.close().await;
    sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .execute(&base)
        .await
        .unwrap();
}

/// handoff.json of the legacy engagement as the release before types exported it.
const LEGACY_HANDOFF: &str = r#"{"formatVersion":1,"engagement":{"id":"legacy-audit","workspaceId":"legacy","title":"Northwind SOC 2 fieldwork","periodFrom":"2025-01-01","periodUntil":"2025-07-01","periodState":"ended","state":"released","accessStartsOn":"2025-07-02","accessEndsOn":"2999-12-31","releasedAt":"2025-07-02T09:30:00Z","completedAt":null,"completedByMemberId":null,"activeReviewers":1,"removedReviewers":0,"reviewItems":0,"itemsToReview":0,"invitedByDisplayName":null,"createdByMemberId":"operator","createdByDisplayName":"Priya Shah","createdAt":"2025-07-02T09:00:00Z","revokedByMemberId":null,"revokedByDisplayName":null,"revokedAt":null},"auditTeam":[{"memberId":"auditor","displayName":"Daniel Okafor","lead":true,"invitedAt":"2025-07-02T09:00:00Z","invitedByMemberId":"operator","invitedByDisplayName":"Priya Shah","removedAt":null,"removedByDisplayName":null,"signedIn":false}],"checks":[],"reports":[],"feedback":[]}"#;

const POINT_IN_TIME: [&str; 3] = ["soc2_type1", "iso27001_stage1", "gdpr_review"];
const PERIOD: [&str; 3] = ["soc2_type2", "iso27001_stage2", "iso27001_surveillance"];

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
        created.push(id);
    }

    let type1 = &created[0];
    let type2 = &created[3];
    let path = format!("{ENGAGEMENTS}/{type2}/assurance");
    let restated = json!({"assuranceType": "iso27001_surveillance", "scopeEntryIds": [ledger]});
    let (status, body) = w.post(&w.auditor, "auditor", &path, restated.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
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
    let (status, engagement) = w
        .post(
            &w.operator,
            "operator",
            &format!("{ENGAGEMENTS}/{type1}/assurance"),
            json!({"assuranceType": "gdpr_review"}),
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
