use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::NaiveDate;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{
        Provider,
        health::{self, HealthChange, HealthState},
        store as checks,
    },
    control_register::tests::{ORIGIN, call, sign_in},
    evidence_store::EvidenceStore,
    framework_packs::{Origin, catalogue, families},
    slack_connector::tests::contract::results_of_a_run,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const CHECKLIST: &str = "/api/workspace/setup-checklist";
const POLICIES: &str = "/api/program/policies";
const PROGRAM_SCOPE: &str = "/api/program/scope";
const STATEMENTS: &str = "/api/program/applicability-statements";
const VENDORS: &str = "/api/vendors";
const RISKS: &str = "/api/program/risks";
const ENGAGEMENTS: &str = "/api/audit-engagements";
const MINE: &str = "/api/policy-acknowledgements";
const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const CUSTOM_PACK: &str = "custom/internal-ops/2026";

struct Fixture {
    _root: Option<TempDir>,
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    approver: String,
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(EvidenceStore::open(root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    Fixture {
        _root: Some(root),
        pool,
        app,
        workspace,
        operator,
        approver,
    }
}

impl Fixture {
    fn actor(&self, member: &str, request: &str) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member,"requestId":request})
    }

    /// Gives every program responsibility to the operator.
    async fn assign_every_responsibility(&self) {
        for key in [
            "program",
            "information_security",
            "infrastructure",
            "people_operations",
            "privacy",
        ] {
            let mut body = self.actor("operator", &format!("hold-{key}"));
            body["expectedRevision"] = json!(0);
            body["name"] = json!(key);
            body["description"] = json!("Held by the operator.");
            body["holderMemberId"] = json!("operator");
            let response = self
                .app
                .clone()
                .oneshot(
                    Request::put(format!("/api/program/responsibilities/{key}"))
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, &self.operator)
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{key}");
        }
    }

    async fn checklist(&self) -> Value {
        let (status, checklist) = call(&self.app, CHECKLIST, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{checklist}");
        checklist
    }

    async fn activate_soc2(&self) {
        let mut body = self.actor("operator", "activate-soc2");
        body["active"] = json!(true);
        let (status, activated) = call(
            &self.app,
            &format!(
                "/api/framework-packs/shipped/{}/{}/activation",
                SOC2.0, SOC2.1
            ),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{activated}");
    }

    /// Writes a control owned by `owner`, due for review on a set day.
    async fn create_control_owned_by(
        &self,
        request: &str,
        applicability: &str,
        owner: &str,
    ) -> String {
        let mut body = self.actor("operator", request);
        body["title"] = json!(format!("Control {request}"));
        body["objective"] = json!("Changes to production are approved.");
        body["scope"] = json!("Production");
        body["ownerMemberId"] = json!(owner);
        body["applicability"] = json!(applicability);
        if applicability == "excluded" {
            body["applicabilityRationale"] = json!("No production system in scope.");
        }
        body["nextReviewOn"] = json!("2027-03-01");
        let (status, created) =
            call(&self.app, "/api/controls", Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["control"]["id"].as_str().unwrap().to_owned()
    }

    /// Writes a control owned by the operator, due for review on a set day.
    async fn create_control(&self, request: &str, applicability: &str) -> String {
        self.create_control_owned_by(request, applicability, "operator")
            .await
    }

    /// Another isolated workspace sharing the same app and database pool.
    async fn other_workspace(&self) -> Fixture {
        let workspace = access::random_token().unwrap();
        let operator = sign_in(
            &self.pool,
            &self.app,
            &workspace,
            "operator",
            Role::Operator,
        )
        .await;
        let approver = sign_in(
            &self.pool,
            &self.app,
            &workspace,
            "approver",
            Role::Operator,
        )
        .await;
        Fixture {
            _root: None,
            pool: self.pool.clone(),
            app: self.app.clone(),
            workspace,
            operator,
            approver,
        }
    }

    async fn today(&self) -> NaiveDate {
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn create_scope_entry(
        &self,
        request: &str,
        kind: &str,
        name: &str,
        from: NaiveDate,
    ) -> (String, String) {
        let mut body = self.actor("operator", request);
        body["kind"] = json!(kind);
        body["name"] = json!(name);
        body["description"] = json!("Synthetic scope fixture.");
        body["inScopeFrom"] = json!(from);
        let (status, created) =
            call(&self.app, PROGRAM_SCOPE, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        (
            created["entry"]["id"].as_str().unwrap().to_owned(),
            created["entry"]["latestPeriodId"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
    }

    async fn create_statement(&self, request: &str, control_ids: &[&str]) {
        let entries: Vec<Value> = control_ids
            .iter()
            .map(|id| {
                json!({
                    "controlId": id,
                    "controlRevision": 1,
                    "rationale": "In scope for the program.",
                    "implementationStatus": "implemented"
                })
            })
            .collect();
        let mut body = self.actor("operator", request);
        body["title"] = json!(format!("Statement {request}"));
        body["entries"] = json!(entries);
        let (status, created) = call(&self.app, STATEMENTS, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }

    async fn map_requirement(&self, pack: &str, identifier: &str, control: &str, request: &str) {
        let mut body = self.actor("operator", request);
        body["requirementIdentifier"] = json!(identifier);
        body["controlId"] = json!(control);
        let (status, mapped) = call(
            &self.app,
            &format!("/api/framework-packs/{pack}/mappings"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{mapped}");
    }

    async fn add_evidence_item(
        &self,
        control: &str,
        request: &str,
        name: &str,
        need: &str,
        cadence: &str,
        interval: Option<&str>,
    ) -> Value {
        let mut body = self.actor("operator", request);
        body["name"] = json!(name);
        body["description"] = json!("Synthetic evidence requirement.");
        body["type"] = json!("record");
        body["cadence"] = json!(cadence);
        body["interval"] = json!(interval);
        body["providingRole"] = json!("Engineering");
        body["need"] = json!(need);
        body["requiredWhen"] = Value::Null;
        body["rule"] = Value::Null;
        let (status, created) = call(
            &self.app,
            &format!("/api/controls/{control}/evidence-items"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["item"].clone()
    }

    async fn upload_document(&self, name: &str) -> String {
        let bytes = format!("%PDF-1.7 synthetic {name}").into_bytes();
        let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!(
                    "/api/documents?workspaceId={}&memberId=operator&requestId=upload-{name}&title={name}\
                     &classification=confidential&ownerMemberId=operator&fileName={name}.pdf&sha256={digest}",
                    self.workspace
                ))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &self.operator)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(bytes))
                .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["document"]["id"].as_str().unwrap().to_owned()
    }

    async fn link_evidence_document(
        &self,
        control: &str,
        item_id: &str,
        request: &str,
        document_id: &str,
        evidence_on: NaiveDate,
    ) {
        let mut body = self.actor("operator", request);
        body["documentId"] = json!(document_id);
        body["version"] = json!(1);
        body["evidenceOn"] = json!(evidence_on);
        let (status, linked) = call(
            &self.app,
            &format!("/api/controls/{control}/evidence-items/{item_id}/documents"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
    }

    async fn create_policy(&self, request: &str, title: &str) -> String {
        let mut body = self.actor("operator", request);
        body["title"] = json!(title);
        body["content"] = json!("Changes to production are approved before release.");
        let (status, created) = call(&self.app, POLICIES, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["revision"]["policyId"].as_str().unwrap().to_owned()
    }

    async fn link_policy(&self, policy: &str, control: &str, request: &str) {
        let mut body = self.actor("operator", request);
        body["controlIds"] = json!([control]);
        let (status, linked) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/controls"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
    }

    async fn approve_policy_in_force(
        &self,
        policy: &str,
        revision: i32,
        request: &str,
        effective_from: NaiveDate,
    ) {
        let mut body = self.actor("approver", request);
        body["decision"] = json!("approved");
        body["reason"] = json!("Ready for the workspace.");
        body["effectiveFrom"] = json!(effective_from);
        let (status, approved) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/revisions/{revision}/review"),
            Some(&self.approver),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
    }

    async fn assign_policy(
        &self,
        policy: &str,
        revision: i32,
        recipient: &str,
        request: &str,
    ) -> String {
        let mut body = self.actor("operator", request);
        body["recipientMemberId"] = json!(recipient);
        let (status, assigned) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/revisions/{revision}/acknowledgements"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{assigned}");
        assigned["assignment"]["id"].as_str().unwrap().to_owned()
    }

    async fn acknowledge_policy(
        &self,
        cookie: &str,
        member: &str,
        assignment_id: &str,
        request: &str,
    ) {
        let detail_path = format!("{MINE}/{assignment_id}");
        let (status, detail) = call(&self.app, &detail_path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        let digest = detail["policy"]["revisionDigest"].as_str().unwrap();
        let mut body = self.actor(member, request);
        body["revisionDigest"] = json!(digest);
        let (status, acked) = call(
            &self.app,
            &format!("{detail_path}/acknowledge"),
            Some(cookie),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{acked}");
    }

    async fn set_connector_health(&self, provider: Provider, state: HealthState) {
        let mut tx = self.pool.begin().await.unwrap();
        health::record(
            &mut tx,
            &self.workspace,
            provider,
            HealthChange {
                state,
                reason: None,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn record_slack_run(&self) {
        let mut tx = self.pool.begin().await.unwrap();
        for result in results_of_a_run(false).await {
            checks::record(&mut tx, &self.workspace, &result)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
    }

    async fn create_vendor(&self, request: &str, name: &str) -> Value {
        let mut body = self.actor("operator", request);
        body["name"] = json!(name);
        body["service"] = json!("Hosted service");
        body["ownerMemberId"] = json!("operator");
        body["dataShared"] = json!("none");
        body["processingRole"] = json!("none");
        body["country"] = json!("Ireland");
        let (status, created) = call(&self.app, VENDORS, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["vendor"].clone()
    }

    async fn tier_vendor(&self, vendor: &Value, request: &str) -> Value {
        let mut body = self.actor("operator", request);
        body["expectedRevision"] = vendor["revision"].clone();
        body["answers"] = json!({"system_access": "no", "service_dependency": "no"});
        let (status, tiered) = call(
            &self.app,
            &format!("{VENDORS}/{}/tier", vendor["id"].as_str().unwrap()),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{tiered}");
        tiered["vendor"].clone()
    }

    async fn create_risk(
        &self,
        request: &str,
        title: &str,
        likelihood: Option<&str>,
        impact: Option<&str>,
        treatment: Option<Value>,
    ) -> Value {
        let mut body = self.actor("operator", request);
        body["title"] = json!(title);
        body["riskStatement"] = json!("An outage could delay production releases.");
        body["ownerMemberId"] = json!("operator");
        body["likelihood"] = json!(likelihood);
        body["impact"] = json!(impact);
        body["treatment"] = treatment.unwrap_or(Value::Null);
        let (status, created) = call(&self.app, RISKS, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["risk"].clone()
    }

    async fn create_check_selection(&self, check_id: &str) -> Value {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, 'Approved change', 'Fixture', 'northwind/payments-api', '2026-01-09T12:00:00Z', 'passed', 'Fixture')",
        )
        .bind(&self.workspace)
        .bind(check_id)
        .execute(&self.pool)
        .await
        .unwrap();
        let (status, review) = call(
            &self.app,
            &format!("/api/checks/{check_id}/review"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{review}");
        json!({
            "kind": "check",
            "checkId": check_id,
            "evidenceRevisionDigest": review["evidenceRevisionDigest"],
        })
    }

    async fn create_engagement(
        &self,
        request: &str,
        lead: Option<&str>,
        selection: &Value,
    ) -> String {
        let mut body = self.actor("operator", request);
        body["title"] = json!(format!("Engagement {request}"));
        body["periodFrom"] = json!("2026-01-01");
        body["periodUntil"] = json!("2026-02-01");
        body["accessStartsOn"] = json!("2026-01-01");
        body["accessEndsOn"] = json!("2999-12-31");
        body["selections"] = json!([selection]);
        if let Some(lead) = lead {
            body["reviewerMemberId"] = json!(lead);
        }
        let (status, created) =
            call(&self.app, ENGAGEMENTS, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["id"].as_str().unwrap().to_owned()
    }

    /// Populates every stage with real workspace records so every available step is done.
    async fn complete_workspace(&self) {
        let today = self.today().await;
        self.import_custom_pack().await;
        self.create_scope_entry("scope-sys", "system", "Payments API", today)
            .await;
        self.create_scope_entry("scope-ent", "entity", "Northwind Ltd", today)
            .await;
        self.create_scope_entry("scope-env", "environment", "Production", today)
            .await;
        self.assign_every_responsibility().await;
        let control = self.create_control("complete-ctrl", "applicable").await;
        self.create_statement("complete-soa", &[&control]).await;
        self.map_requirement(CUSTOM_PACK, "OPS-1", &control, "map-ops-1")
            .await;
        let policy = self
            .create_policy("complete-policy", "Operations policy")
            .await;
        self.link_policy(&policy, &control, "link-ops-policy").await;
        self.approve_policy_in_force(&policy, 1, "approve-ops-policy", today)
            .await;
        let item = self
            .add_evidence_item(
                &control,
                "complete-item",
                "Quarterly access review",
                "required",
                "periodic",
                Some("yearly"),
            )
            .await;
        let doc = self.upload_document("complete-doc").await;
        self.link_evidence_document(
            &control,
            item["id"].as_str().unwrap(),
            "pin-complete-doc",
            &doc,
            today,
        )
        .await;
        let participant = sign_in(
            &self.pool,
            &self.app,
            &self.workspace,
            "staff",
            Role::Participant,
        )
        .await;
        let assignment = self
            .assign_policy(&policy, 1, "staff", "assign-complete")
            .await;
        self.acknowledge_policy(&participant, "staff", &assignment, "ack-complete")
            .await;
        self.set_connector_health(Provider::Slack, HealthState::Verified)
            .await;
        self.record_slack_run().await;
        let vendor = self.create_vendor("complete-vendor", "Cloud Host").await;
        self.tier_vendor(&vendor, "tier-complete-vendor").await;
        self.create_risk(
            "complete-risk",
            "Release failure",
            Some("medium"),
            Some("high"),
            Some(json!({"strategy": "mitigate", "rationale": "Automated checks."})),
        )
        .await;
        sign_in(
            &self.pool,
            &self.app,
            &self.workspace,
            "auditor",
            Role::Reviewer,
        )
        .await;
        let selection = self.create_check_selection("complete-check").await;
        self.create_engagement("complete-eng", Some("auditor"), &selection)
            .await;
    }

    /// Imports a one-requirement custom pack, which is active once imported.
    async fn import_custom_pack(&self) {
        let mut body = self.actor("operator", "import-custom");
        body["format"] = json!("csv");
        body["content"] = json!("identifier,title,parent\nOPS-1,Operational requirement 1,\n");
        body["framework"] = json!("internal-ops");
        body["name"] = json!("Internal operations");
        body["edition"] = json!("2026");
        body["sourceNote"] = json!("Written by the operator");
        body["licenceNote"] = json!("Internal use");
        let (status, imported) = call(
            &self.app,
            "/api/framework-packs/imports",
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{imported}");
        assert_eq!(imported["pack"]["active"], true, "{imported}");
    }
}

fn step<'a>(checklist: &'a Value, key: &str) -> &'a Value {
    checklist["stages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|stage| stage["steps"].as_array().unwrap().iter())
        .find(|step| step["key"] == key)
        .unwrap_or_else(|| panic!("no step {key} in {checklist}"))
}

/// The only count of a step over the workspace, as (done, total).
fn workspace_count(checklist: &Value, key: &str) -> (i64, i64) {
    let counts = step(checklist, key)["counts"].as_array().unwrap();
    assert_eq!(counts.len(), 1, "{key}: {counts:?}");
    assert!(counts[0].get("framework").is_none(), "{key}");
    (
        counts[0]["done"].as_i64().unwrap(),
        counts[0]["total"].as_i64().unwrap(),
    )
}

/// How many frameworks ship: SOC 2's five category packs count once.
fn shipped_frameworks() -> i64 {
    catalogue::all()
        .iter()
        .map(|pack| families::framework_key(Origin::Shipped, pack.framework(), pack.edition()))
        .collect::<std::collections::BTreeSet<_>>()
        .len() as i64
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_program_management_reads_the_checklist() {
    let f = fixture().await;
    for (member, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let session = sign_in(&f.pool, &f.app, &f.workspace, member, role).await;
        let (status, refused) = call(&f.app, CHECKLIST, Some(&session), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member}: {refused}");
    }
    let (status, _) = call(&f.app, CHECKLIST, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_complete_records_never_count_here() {
    let f = fixture().await;
    let other = f.other_workspace().await;
    other.complete_workspace().await;
    assert_eq!(other.checklist().await["complete"], true);
    // Also activate a shipped framework in the other workspace so both pack origins are seeded.
    other.activate_soc2().await;

    let mine = f.checklist().await;
    assert_eq!(mine["complete"], false);
    let available = shipped_frameworks();
    assert_eq!(workspace_count(&mine, "frameworks_active"), (0, available));
    assert_eq!(workspace_count(&mine, "scope_recorded"), (0, 3));
    for key in [
        "applicability_recorded",
        "owners_assigned",
        "reviews_scheduled",
        "policies_acknowledged",
        "connectors_working",
        "vendors_tiered",
        "risks_assessed",
        "auditor_invited",
    ] {
        assert_eq!(workspace_count(&mine, key), (0, 0), "{key}");
        assert_eq!(step(&mine, key)["state"], "to_do", "{key}");
    }
    for key in [
        "requirements_mapped",
        "policies_in_force",
        "evidence_collected",
    ] {
        assert_eq!(step(&mine, key)["counts"], json!([]), "{key}");
        assert_eq!(step(&mine, key)["state"], "to_do", "{key}");
    }
}
