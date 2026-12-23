use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{Days, NaiveDate};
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
    control_register::{
        starter_controls::library,
        tests::{ORIGIN, call, sign_in},
    },
    evidence_store::EvidenceStore,
    framework_packs::{Origin, catalogue, families},
    slack_connector::tests::contract::results_of_a_run,
    test_catalog::tests::{configure_google, record_google},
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

    /// Adopts every starter control the library offers for SOC 2, owned by the operator.
    async fn adopt_soc2_starter_set(&self) {
        let shipped = library::require_valid().unwrap();
        let entries: Vec<&str> = shipped
            .entries
            .iter()
            .filter(|entry| !entry.codes(SOC2.0, SOC2.1).is_empty())
            .map(|entry| entry.id.as_str())
            .collect();
        assert!(!entries.is_empty());
        let mut body = self.actor("operator", "adopt-soc2");
        body["libraryVersion"] = json!(shipped.version);
        body["packs"] = json!([{"framework":SOC2.0,"edition":SOC2.1}]);
        body["entryIds"] = json!(entries);
        body["ownerMemberId"] = json!("operator");
        let (status, adopted) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{adopted}");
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

    async fn retire_scope_entry(
        &self,
        entry_id: &str,
        period_id: &str,
        request: &str,
        retired_on: NaiveDate,
    ) {
        let mut body = self.actor("operator", request);
        body["periodId"] = json!(period_id);
        body["retiredOn"] = json!(retired_on);
        body["reason"] = json!("Decommissioned.");
        let (status, retired) = call(
            &self.app,
            &format!("{PROGRAM_SCOPE}/{entry_id}/retirement"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{retired}");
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

    async fn revise_evidence_item(
        &self,
        control: &str,
        item: &Value,
        request: &str,
        change: Value,
    ) -> Value {
        let mut body = json!({
            "workspaceId": self.workspace,
            "memberId": "operator",
            "requestId": request,
            "expectedRevision": item["revision"],
            "status": item["status"],
            "notApplicableReason": item["notApplicableReason"],
            "name": item["name"],
            "description": item["description"],
            "type": item["type"],
            "cadence": item["cadence"],
            "interval": item["interval"],
            "providingRole": item["providingRole"],
            "need": item["need"],
            "requiredWhen": item["requiredWhen"],
            "rule": item["rule"],
        });
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        let (status, revised) = call(
            &self.app,
            &format!(
                "/api/controls/{control}/evidence-items/{}/revisions",
                item["id"].as_str().unwrap()
            ),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
        revised["item"].clone()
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

    async fn add_policy_revision(&self, policy: &str, expected_revision: i32, request: &str) {
        let mut body = self.actor("operator", request);
        body["expectedRevision"] = json!(expected_revision);
        body["title"] = json!("Updated policy");
        body["content"] = json!("Updated rules for the next period.");
        body["changeClass"] = json!("material");
        let (status, revised) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/revisions"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
    }

    async fn retire_policy(&self, policy: &str, request: &str) {
        let body = self.actor("approver", request);
        let (status, retired) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/retire"),
            Some(&self.approver),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{retired}");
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

    async fn offboard_vendor(&self, vendor: &Value, request: &str, ended_on: NaiveDate) -> Value {
        let mut body = self.actor("operator", request);
        body["expectedRevision"] = vendor["revision"].clone();
        body["endedOn"] = json!(ended_on);
        body["dataDisposition"] = json!("deleted");
        body["confirmation"] = json!("Deletion confirmed.");
        let (status, ended) = call(
            &self.app,
            &format!("{VENDORS}/{}/offboarding", vendor["id"].as_str().unwrap()),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{ended}");
        ended["vendor"].clone()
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

    async fn revise_risk(
        &self,
        risk: &Value,
        request: &str,
        likelihood: Option<&str>,
        impact: Option<&str>,
        treatment: Option<Value>,
    ) -> Value {
        let mut body = self.actor("operator", request);
        body["expectedRevision"] = risk["revision"].clone();
        body["title"] = risk["title"].clone();
        body["riskStatement"] = risk["riskStatement"].clone();
        body["ownerMemberId"] = json!("operator");
        body["likelihood"] = json!(likelihood);
        body["impact"] = json!(impact);
        body["treatment"] = treatment.unwrap_or(Value::Null);
        let (status, revised) = call(
            &self.app,
            &format!("{RISKS}/{}/revisions", risk["id"].as_str().unwrap()),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
        revised["risk"].clone()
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

    async fn invite_reviewer(&self, engagement: &str, member: &str, request: &str) {
        let mut body = self.actor("operator", request);
        body["person"] = json!({"kind": "member", "memberId": member});
        let (status, invited) = call(
            &self.app,
            &format!("{ENGAGEMENTS}/{engagement}/reviewers"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{invited}");
    }

    async fn remove_reviewer(&self, engagement: &str, member: &str) {
        let (status, removed) = call(
            &self.app,
            &format!("{ENGAGEMENTS}/{engagement}/reviewers/{member}/remove"),
            Some(&self.operator),
            Some(json!({"workspaceId": self.workspace, "memberId": "operator"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{removed}");
    }

    async fn revoke_engagement(&self, engagement: &str) {
        let (status, revoked) = call(
            &self.app,
            &format!("{ENGAGEMENTS}/{engagement}/revoke"),
            Some(&self.operator),
            Some(json!({"workspaceId": self.workspace, "memberId": "operator"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{revoked}");
    }

    async fn deactivate_member(&self, member: &str, request: &str) {
        let body = self.actor("operator", request);
        let (status, ended) = call(
            &self.app,
            &format!("/api/members/{member}/deactivate"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ended}");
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

    /// The control adopted from the starter entry that carries SOC 2's first required policy.
    async fn carrier_of_first_required_policy(&self) -> i64 {
        let required = catalogue::required_policies(SOC2.0, SOC2.1);
        assert!(!required.is_empty());
        sqlx::query_scalar(
            "SELECT control_id FROM control_adoption_entries
             WHERE workspace_id = $1 AND library_entry_id = $2",
        )
        .bind(&self.workspace)
        .bind(&required[0].starter_control)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Writes a policy, links it to `control` and approves it in force from today.
    async fn publish_and_link(&self, control: i64) {
        let mut body = self.actor("operator", "required-policy");
        body["title"] = json!("Change management policy");
        body["content"] =
            json!("Changes to production are approved by someone other than the author.");
        let (status, created) = call(&self.app, POLICIES, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let policy = created["revision"]["policyId"].as_str().unwrap().to_owned();
        let mut body = self.actor("operator", "link-required");
        body["controlIds"] = json!([control.to_string()]);
        let (status, linked) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/controls"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
        let today: chrono::NaiveDate =
            sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
                .fetch_one(&self.pool)
                .await
                .unwrap();
        let mut body = self.actor("approver", "approve-required");
        body["decision"] = json!("approved");
        body["reason"] = json!("Ready.");
        body["effectiveFrom"] = json!(today);
        let (status, approved) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/revisions/1/review"),
            Some(&self.approver),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
    }
}

/// Every step of the checklist by its key.
fn steps(checklist: &Value) -> Vec<(String, Value)> {
    checklist["stages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|stage| stage["steps"].as_array().unwrap().iter())
        .map(|step| (step["key"].as_str().unwrap().to_owned(), step.clone()))
        .collect()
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

/// The SOC 2 count of a step a framework judges, as (done, total).
fn soc2_count(checklist: &Value, key: &str) -> (i64, i64) {
    let counts = step(checklist, key)["counts"].as_array().unwrap();
    assert_eq!(counts.len(), 1, "{key}: {counts:?}");
    assert_eq!(counts[0]["framework"]["framework"], SOC2.0, "{key}");
    assert_eq!(counts[0]["framework"]["edition"], SOC2.1, "{key}");
    (
        counts[0]["done"].as_i64().unwrap(),
        counts[0]["total"].as_i64().unwrap(),
    )
}

const NOT_AVAILABLE: [&str; 3] = [
    "training_completed",
    "risks_approved",
    "auditor_request_list_ready",
];

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_fresh_workspace_counts_every_stage_at_zero_and_soc2_with_its_starter_controls_completes_those_steps()
 {
    let f = fixture().await;
    // Another workspace's records never count here.
    let other = access::random_token().unwrap();
    let other_operator = sign_in(&f.pool, &f.app, &other, "operator", Role::Operator).await;
    let body = json!({"workspaceId":other,"memberId":"operator","requestId":"activate-other","active":true});
    let (status, activated) = call(
        &f.app,
        &format!(
            "/api/framework-packs/shipped/{}/{}/activation",
            SOC2.0, SOC2.1
        ),
        Some(&other_operator),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activated}");

    let fresh = f.checklist().await;
    assert_eq!(fresh["complete"], false);
    let keys: Vec<&str> = fresh["stages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|stage| stage["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        keys,
        [
            "frameworks_and_scope",
            "controls_and_owners",
            "policies",
            "evidence",
            "people",
            "systems",
            "vendors",
            "risks",
            "audit"
        ]
    );
    for (key, step) in steps(&fresh) {
        if NOT_AVAILABLE.contains(&key.as_str()) {
            assert_eq!(step["state"], "not_available", "{key}");
            assert_eq!(step["counts"], json!([]), "{key}");
            continue;
        }
        assert_eq!(step["state"], "to_do", "{key}");
        for count in step["counts"].as_array().unwrap() {
            assert_eq!(count["done"], 0, "{key}: {step}");
        }
    }
    let available = shipped_frameworks();
    assert_eq!(workspace_count(&fresh, "frameworks_active"), (0, available));
    assert_eq!(workspace_count(&fresh, "scope_recorded"), (0, 3));
    assert_eq!(workspace_count(&fresh, "owners_assigned"), (0, 0));
    assert_eq!(workspace_count(&fresh, "auditor_invited"), (0, 0));
    for key in [
        "requirements_mapped",
        "policies_in_force",
        "evidence_collected",
    ] {
        assert_eq!(step(&fresh, key)["counts"], json!([]), "{key}");
    }

    // Activating SOC 2 and adopting its starter controls moves frameworks and controls to done,
    // with no tick; policies and evidence read 0 of what SOC 2 requires.
    f.activate_soc2().await;
    f.adopt_soc2_starter_set().await;
    let adopted = f.checklist().await;
    assert_eq!(step(&adopted, "frameworks_active")["state"], "done");
    assert_eq!(
        workspace_count(&adopted, "frameworks_active"),
        (1, available)
    );
    let (mapped, requirements) = soc2_count(&adopted, "requirements_mapped");
    assert!(requirements > 0);
    assert_eq!(mapped, requirements);
    assert_eq!(step(&adopted, "requirements_mapped")["state"], "done");
    let (owned, controls) = workspace_count(&adopted, "owners_assigned");
    assert!(controls > 0);
    assert_eq!(owned, controls);
    assert_eq!(step(&adopted, "owners_assigned")["state"], "done");
    let (in_force, policies) = soc2_count(&adopted, "policies_in_force");
    assert_eq!(in_force, 0);
    assert_eq!(
        policies,
        catalogue::required_policies(SOC2.0, SOC2.1).len() as i64
    );
    assert_eq!(step(&adopted, "policies_in_force")["state"], "to_do");
    let (collected, required) = soc2_count(&adopted, "evidence_collected");
    assert_eq!(collected, 0);
    assert!(required > 0);
    assert_eq!(step(&adopted, "evidence_collected")["state"], "to_do");
    assert_eq!(
        workspace_count(&adopted, "applicability_recorded"),
        (0, controls)
    );
    assert_eq!(adopted["complete"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn publishing_and_linking_one_required_policy_moves_that_count_by_one_and_no_other_step() {
    let f = fixture().await;
    f.activate_soc2().await;
    f.adopt_soc2_starter_set().await;
    let before = f.checklist().await;
    let carrier = f.carrier_of_first_required_policy().await;
    f.publish_and_link(carrier).await;
    let after = f.checklist().await;

    let (was, total) = soc2_count(&before, "policies_in_force");
    assert_eq!(soc2_count(&after, "policies_in_force"), (was + 1, total));
    for ((key, old), (_, new)) in steps(&before).into_iter().zip(steps(&after)) {
        if key == "policies_in_force" {
            continue;
        }
        assert_eq!(old, new, "{key} changed");
    }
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

/// The counts of a step a framework judges, as (framework, done, total).
fn framework_counts(checklist: &Value, key: &str) -> Vec<(String, i64, i64)> {
    step(checklist, key)["counts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|count| {
            (
                count["framework"]["framework"].as_str().unwrap().to_owned(),
                count["done"].as_i64().unwrap(),
                count["total"].as_i64().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_framework_with_nothing_to_count_yet_keeps_its_steps_to_do() {
    let f = fixture().await;
    // SOC 2 activated before its starter controls: no control is mapped, so no evidence document
    // is required yet. That is not done.
    f.activate_soc2().await;
    let activated = f.checklist().await;
    assert_eq!(step(&activated, "frameworks_active")["state"], "done");
    assert_eq!(soc2_count(&activated, "evidence_collected"), (0, 0));
    for key in [
        "requirements_mapped",
        "policies_in_force",
        "evidence_collected",
    ] {
        assert_eq!(step(&activated, key)["state"], "to_do", "{key}");
    }
    assert_eq!(activated["complete"], false);

    // An active custom pack has no required policy and nothing mapped yet: each of its steps
    // reads 0 of what it holds and stays to do, and it counts among the packs to activate.
    f.import_custom_pack().await;
    let with_custom = f.checklist().await;
    let available = shipped_frameworks();
    assert_eq!(
        workspace_count(&with_custom, "frameworks_active"),
        (2, available + 1)
    );
    for (key, custom) in [
        ("requirements_mapped", (0, 1)),
        ("policies_in_force", (0, 0)),
        ("evidence_collected", (0, 0)),
    ] {
        let counts = framework_counts(&with_custom, key);
        assert_eq!(counts.len(), 2, "{key}: {counts:?}");
        assert_eq!(
            counts[1],
            ("internal-ops".to_owned(), custom.0, custom.1),
            "{key}"
        );
        assert_eq!(step(&with_custom, key)["state"], "to_do", "{key}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviews_are_scheduled_while_every_applicable_control_has_a_next_review_date() {
    let f = fixture().await;
    assert_eq!(
        workspace_count(&f.checklist().await, "reviews_scheduled"),
        (0, 0)
    );
    assert_eq!(
        step(&f.checklist().await, "reviews_scheduled")["state"],
        "to_do"
    );
    f.create_control("scheduled", "applicable").await;
    let cleared = f.create_control("cleared", "applicable").await;
    // An excluded control is not reviewed for applicability, so it stays out of the count.
    f.create_control("excluded", "excluded").await;
    let created = f.checklist().await;
    assert_eq!(workspace_count(&created, "reviews_scheduled"), (2, 2));
    assert_eq!(step(&created, "reviews_scheduled")["state"], "done");
    assert_eq!(workspace_count(&created, "owners_assigned"), (3, 3));
    assert_eq!(workspace_count(&created, "applicability_recorded"), (0, 3));

    // A review that leaves the next review date empty takes that control off the schedule.
    let mut body = f.actor("operator", "clear-review");
    body["expectedRevision"] = json!(1);
    body["outcome"] = json!("confirmed_unchanged");
    body["note"] = json!("Still describes what is done.");
    body["nextReviewOn"] = Value::Null;
    let (status, reviewed) = call(
        &f.app,
        &format!("/api/controls/{cleared}/reviews"),
        Some(&f.operator),
        Some(body),
    )
    .await;
    assert!(status.is_success(), "{status}: {reviewed}");
    let after = f.checklist().await;
    assert_eq!(workspace_count(&after, "reviews_scheduled"), (1, 2));
    assert_eq!(step(&after, "reviews_scheduled")["state"], "to_do");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scope_recorded_requires_all_three_kinds_active_today_and_excludes_retired_and_same_day_retired()
 {
    let f = fixture().await;
    let today = f.today().await;
    assert_eq!(
        workspace_count(&f.checklist().await, "scope_recorded"),
        (0, 3)
    );
    assert_eq!(
        step(&f.checklist().await, "scope_recorded")["state"],
        "to_do"
    );

    let (sys_id, sys_period) = f
        .create_scope_entry("sys-1", "system", "Payments API", today)
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "scope_recorded"),
        (1, 3)
    );

    // A scope entry retired on the day it came into scope holds no day, so it never counts.
    let (same_day_id, same_day_period) = f
        .create_scope_entry("ent-same-day", "entity", "Temp Co", today)
        .await;
    f.retire_scope_entry(&same_day_id, &same_day_period, "retire-same-day", today)
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "scope_recorded"),
        (1, 3)
    );

    // A scope entry retired before today does not count either.
    let (past_id, past_period) = f
        .create_scope_entry("env-past", "environment", "Legacy", today - Days::new(10))
        .await;
    f.retire_scope_entry(&past_id, &past_period, "retire-past", today - Days::new(1))
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "scope_recorded"),
        (1, 3)
    );

    f.create_scope_entry("ent-live", "entity", "Northwind Ltd", today)
        .await;
    f.create_scope_entry("env-live", "environment", "Production", today)
        .await;
    let complete = f.checklist().await;
    assert_eq!(workspace_count(&complete, "scope_recorded"), (3, 3));
    assert_eq!(step(&complete, "scope_recorded")["state"], "done");

    // Retiring the only active system today moves scope_recorded back to to_do.
    f.retire_scope_entry(&sys_id, &sys_period, "retire-sys", today)
        .await;
    let reopened = f.checklist().await;
    assert_eq!(workspace_count(&reopened, "scope_recorded"), (2, 3));
    assert_eq!(step(&reopened, "scope_recorded")["state"], "to_do");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn applicability_recorded_follows_only_the_latest_statement_of_applicability() {
    let f = fixture().await;
    let c1 = f.create_control("soa-c1", "applicable").await;
    let c2 = f.create_control("soa-c2", "applicable").await;
    assert_eq!(
        workspace_count(&f.checklist().await, "applicability_recorded"),
        (0, 2)
    );

    f.create_statement("stmt-1", &[&c1]).await;
    let partial = f.checklist().await;
    assert_eq!(workspace_count(&partial, "applicability_recorded"), (1, 2));
    assert_eq!(step(&partial, "applicability_recorded")["state"], "to_do");

    f.create_statement("stmt-2", &[&c1, &c2]).await;
    let covered = f.checklist().await;
    assert_eq!(workspace_count(&covered, "applicability_recorded"), (2, 2));
    assert_eq!(step(&covered, "applicability_recorded")["state"], "done");

    // A newer statement that names fewer controls replaces the earlier one for the checklist.
    f.create_statement("stmt-3", &[&c1]).await;
    let shrunk = f.checklist().await;
    assert_eq!(workspace_count(&shrunk, "applicability_recorded"), (1, 2));
    assert_eq!(step(&shrunk, "applicability_recorded")["state"], "to_do");

    // Adding a control not in the latest statement grows the denominator.
    f.create_control("soa-c3", "applicable").await;
    assert_eq!(
        workspace_count(&f.checklist().await, "applicability_recorded"),
        (1, 3)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn applicability_recorded_completes_for_workspaces_with_more_than_250_controls() {
    let f = fixture().await;
    let mut ids = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_controls (workspace_id, title, objective, scope, owner_member_id,
             applicability, next_review_on, created_by_member_id, request_id)
         SELECT $1, 'Large workspace control ' || n, 'Check readiness.', 'Production', 'operator',
                'applicable', '2027-03-01', 'operator', 'large-soa-ctrl-' || n
         FROM generate_series(1, 260) n
         RETURNING id",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    ids.sort_unstable();
    let id_strings: Vec<String> = ids.iter().map(i64::to_string).collect();
    let id_refs: Vec<&str> = id_strings.iter().map(String::as_str).collect();

    let initial = f.checklist().await;
    assert_eq!(
        workspace_count(&initial, "applicability_recorded"),
        (0, 260)
    );
    assert_eq!(step(&initial, "applicability_recorded")["state"], "to_do");

    // Covering only the old 250-entry ceiling keeps the step open.
    f.create_statement("soa-250", &id_refs[..250]).await;
    let partial = f.checklist().await;
    assert_eq!(
        workspace_count(&partial, "applicability_recorded"),
        (250, 260)
    );
    assert_eq!(step(&partial, "applicability_recorded")["state"], "to_do");
    let (status, work_before) = call(&f.app, "/api/my-work/no_date", Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{work_before}");
    assert!(work_before["group"]["nextCursor"].is_null());
    assert!(
        work_before["group"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["kind"] == "setup_step" && item["id"] == "applicability_recorded"),
        "{work_before}"
    );

    // Covering all 260 controls in the latest statement completes the step across Checklist,
    // My Work, paged statement reads, statement export, and engagement candidate selection.
    let entries: Vec<Value> = id_refs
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
    let mut body = f.actor("operator", "soa-260");
    body["title"] = json!("Full 260-control statement");
    body["entries"] = json!(entries);
    let (status, created) = call(&f.app, STATEMENTS, Some(&f.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["statement"]["entryCount"], 260);
    let statement_id = created["statement"]["id"].as_str().unwrap();

    let covered = f.checklist().await;
    assert_eq!(
        workspace_count(&covered, "applicability_recorded"),
        (260, 260)
    );
    assert_eq!(step(&covered, "applicability_recorded")["state"], "done");
    let (status, work_after) = call(&f.app, "/api/my-work/no_date", Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{work_after}");
    assert!(work_after["group"]["nextCursor"].is_null());
    assert!(
        !work_after["group"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["kind"] == "setup_step" && item["id"] == "applicability_recorded"),
        "{work_after}"
    );

    // Paging through the saved statement returns all 260 pinned controls.
    let detail_base = format!("{STATEMENTS}/{statement_id}");
    let mut url = detail_base.clone();
    let mut paged_count = 0usize;
    loop {
        let (status, page) = call(&f.app, &url, Some(&f.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        paged_count += page["entries"].as_array().unwrap().len();
        match page["nextBefore"].as_str() {
            Some(before) => url = format!("{detail_base}?before={before}"),
            None => break,
        }
    }
    assert_eq!(paged_count, 260);

    let (status, exported) = call(
        &f.app,
        &format!("{detail_base}/export"),
        Some(&f.operator),
        Some(json!({"workspaceId": f.workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(exported["entries"].as_array().unwrap().len(), 260);

    let (status, candidates) = call(
        &f.app,
        "/api/audit-engagements/evidence-candidates?kind=applicability_statement",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{candidates}");
    assert!(
        candidates["items"].as_array().unwrap().iter().any(|item| {
            item["detail"]["statementId"] == statement_id && item["detail"]["entryCount"] == 260
        }),
        "{candidates}"
    );

    // Adding a 261st control not yet in the latest statement reopens the step.
    f.create_control("soa-c261", "applicable").await;
    let reopened = f.checklist().await;
    assert_eq!(
        workspace_count(&reopened, "applicability_recorded"),
        (260, 261)
    );
    assert_eq!(step(&reopened, "applicability_recorded")["state"], "to_do");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_collected_counts_required_active_items_with_current_documents() {
    let f = fixture().await;
    let today = f.today().await;
    f.import_custom_pack().await;
    let control = f.create_control("ev-ctrl", "applicable").await;
    f.map_requirement(CUSTOM_PACK, "OPS-1", &control, "ev-map")
        .await;

    assert_eq!(
        framework_counts(&f.checklist().await, "evidence_collected"),
        vec![("internal-ops".to_owned(), 0, 0)]
    );
    assert_eq!(
        step(&f.checklist().await, "evidence_collected")["state"],
        "to_do"
    );

    // A suggested (non-required) item does not enter the required document count.
    f.add_evidence_item(
        &control,
        "ev-suggested",
        "Optional log",
        "suggested",
        "when_it_happens",
        None,
    )
    .await;
    assert_eq!(
        framework_counts(&f.checklist().await, "evidence_collected"),
        vec![("internal-ops".to_owned(), 0, 0)]
    );

    let required = f
        .add_evidence_item(
            &control,
            "ev-required-1",
            "Annual access review",
            "required",
            "periodic",
            Some("yearly"),
        )
        .await;
    let required_id = required["id"].as_str().unwrap();
    assert_eq!(
        framework_counts(&f.checklist().await, "evidence_collected"),
        vec![("internal-ops".to_owned(), 0, 1)]
    );

    // A stale document does not satisfy a recurring required evidence item.
    let stale_doc = f.upload_document("stale-access-review").await;
    f.link_evidence_document(
        &control,
        required_id,
        "link-stale",
        &stale_doc,
        today - Days::new(400),
    )
    .await;
    assert_eq!(
        framework_counts(&f.checklist().await, "evidence_collected"),
        vec![("internal-ops".to_owned(), 0, 1)]
    );
    assert_eq!(
        step(&f.checklist().await, "evidence_collected")["state"],
        "to_do"
    );

    // A current document moves the evidence step to done.
    let fresh_doc = f.upload_document("current-access-review").await;
    f.link_evidence_document(&control, required_id, "link-fresh", &fresh_doc, today)
        .await;
    let done = f.checklist().await;
    assert_eq!(
        framework_counts(&done, "evidence_collected"),
        vec![("internal-ops".to_owned(), 1, 1)]
    );
    assert_eq!(step(&done, "evidence_collected")["state"], "done");

    // A second required item reopens the step until it is marked not applicable.
    let second = f
        .add_evidence_item(
            &control,
            "ev-required-2",
            "Backup restore test",
            "required",
            "periodic",
            Some("yearly"),
        )
        .await;
    assert_eq!(
        framework_counts(&f.checklist().await, "evidence_collected"),
        vec![("internal-ops".to_owned(), 1, 2)]
    );
    assert_eq!(
        step(&f.checklist().await, "evidence_collected")["state"],
        "to_do"
    );

    f.revise_evidence_item(
        &control,
        &second,
        "ev-not-applicable",
        json!({"status": "not_applicable", "notApplicableReason": "Covered by platform failover."}),
    )
    .await;
    let back_to_done = f.checklist().await;
    assert_eq!(
        framework_counts(&back_to_done, "evidence_collected"),
        vec![("internal-ops".to_owned(), 1, 1)]
    );
    assert_eq!(step(&back_to_done, "evidence_collected")["state"], "done");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policies_acknowledged_counts_live_grants_for_in_force_revisions_only() {
    let f = fixture().await;
    let today = f.today().await;
    let p1 = sign_in(&f.pool, &f.app, &f.workspace, "p1", Role::Participant).await;
    let p2 = sign_in(&f.pool, &f.app, &f.workspace, "p2", Role::Participant).await;
    let _p3 = sign_in(&f.pool, &f.app, &f.workspace, "p3", Role::Participant).await;

    let policy = f.create_policy("ack-policy", "Acceptable use").await;
    f.approve_policy_in_force(&policy, 1, "ack-approve-1", today)
        .await;

    let g1 = f.assign_policy(&policy, 1, "p1", "assign-p1").await;
    let g2 = f.assign_policy(&policy, 1, "p2", "assign-p2").await;
    assert_eq!(
        workspace_count(&f.checklist().await, "policies_acknowledged"),
        (0, 2)
    );

    f.acknowledge_policy(&p1, "p1", &g1, "ack-p1").await;
    assert_eq!(
        workspace_count(&f.checklist().await, "policies_acknowledged"),
        (1, 2)
    );
    assert_eq!(
        step(&f.checklist().await, "policies_acknowledged")["state"],
        "to_do"
    );

    f.acknowledge_policy(&p2, "p2", &g2, "ack-p2").await;
    let done = f.checklist().await;
    assert_eq!(workspace_count(&done, "policies_acknowledged"), (2, 2));
    assert_eq!(step(&done, "policies_acknowledged")["state"], "done");

    // A revision scheduled for the future is not in force, so grants for it are excluded.
    f.add_policy_revision(&policy, 1, "ack-rev-2").await;
    f.approve_policy_in_force(&policy, 2, "ack-approve-2", today + Days::new(30))
        .await;
    f.assign_policy(&policy, 2, "p3", "assign-p3-scheduled")
        .await;
    let still_done = f.checklist().await;
    assert_eq!(
        workspace_count(&still_done, "policies_acknowledged"),
        (2, 2)
    );
    assert_eq!(step(&still_done, "policies_acknowledged")["state"], "done");

    // Revoking a participant ends their live grant, so it drops out of the denominator.
    f.assign_policy(&policy, 1, "p3", "assign-p3-in-force")
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "policies_acknowledged"),
        (2, 3)
    );
    crate::members::codes::revoke(&f.pool, &f.workspace, "p3")
        .await
        .unwrap();
    let after_revoke = f.checklist().await;
    assert_eq!(
        workspace_count(&after_revoke, "policies_acknowledged"),
        (2, 2)
    );
    assert_eq!(
        step(&after_revoke, "policies_acknowledged")["state"],
        "done"
    );

    // Retiring the policy takes rev 1 out of force, so its acknowledgements no longer count.
    f.retire_policy(&policy, "retire-ack-policy").await;
    let retired = f.checklist().await;
    assert_eq!(workspace_count(&retired, "policies_acknowledged"), (0, 0));
    assert_eq!(step(&retired, "policies_acknowledged")["state"], "to_do");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connectors_working_counts_healthy_set_up_connectors_and_excludes_disconnected_ones() {
    let f = fixture().await;
    assert_eq!(
        workspace_count(&f.checklist().await, "connectors_working"),
        (0, 0)
    );

    // Set up but never run: counted in total, not working.
    f.set_connector_health(Provider::Slack, HealthState::Verified)
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "connectors_working"),
        (0, 1)
    );
    assert_eq!(
        step(&f.checklist().await, "connectors_working")["state"],
        "to_do"
    );

    // Completed run while verified: healthy and done.
    f.record_slack_run().await;
    let healthy = f.checklist().await;
    assert_eq!(workspace_count(&healthy, "connectors_working"), (1, 1));
    assert_eq!(step(&healthy, "connectors_working")["state"], "done");

    // Degraded or failing (revoked) connectors hold the step open.
    f.set_connector_health(Provider::Slack, HealthState::Degraded)
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "connectors_working"),
        (0, 1)
    );
    f.set_connector_health(Provider::Slack, HealthState::Revoked)
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "connectors_working"),
        (0, 1)
    );
    f.set_connector_health(Provider::Slack, HealthState::Verified)
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "connectors_working"),
        (1, 1)
    );

    // A second connector that has not run holds the step open until it completes a run.
    configure_google(&f.pool, &f.workspace).await;
    assert_eq!(
        workspace_count(&f.checklist().await, "connectors_working"),
        (1, 2)
    );
    record_google(&f.pool, &f.workspace, "2026-11-19T10:00:00Z", None).await;
    let both = f.checklist().await;
    assert_eq!(workspace_count(&both, "connectors_working"), (2, 2));
    assert_eq!(step(&both, "connectors_working")["state"], "done");

    // Disconnecting Google Workspace removes it from both numerator and denominator even though
    // its completed run stays stored.
    f.set_connector_health(Provider::GoogleWorkspace, HealthState::NotConfigured)
        .await;
    let one_left = f.checklist().await;
    assert_eq!(workspace_count(&one_left, "connectors_working"), (1, 1));
    assert_eq!(step(&one_left, "connectors_working")["state"], "done");

    f.set_connector_health(Provider::Slack, HealthState::NotConfigured)
        .await;
    let none = f.checklist().await;
    assert_eq!(workspace_count(&none, "connectors_working"), (0, 0));
    assert_eq!(step(&none, "connectors_working")["state"], "to_do");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendors_tiered_counts_open_vendors_with_a_tier_and_excludes_ended_vendors() {
    let f = fixture().await;
    let today = f.today().await;
    assert_eq!(
        workspace_count(&f.checklist().await, "vendors_tiered"),
        (0, 0)
    );

    let a = f.create_vendor("v-a", "Cloud Host").await;
    let b = f.create_vendor("v-b", "Mail Relay").await;
    assert_eq!(
        workspace_count(&f.checklist().await, "vendors_tiered"),
        (0, 2)
    );

    let a = f.tier_vendor(&a, "tier-a").await;
    assert_eq!(
        workspace_count(&f.checklist().await, "vendors_tiered"),
        (1, 2)
    );
    assert_eq!(
        step(&f.checklist().await, "vendors_tiered")["state"],
        "to_do"
    );

    let b = f.tier_vendor(&b, "tier-b").await;
    let done = f.checklist().await;
    assert_eq!(workspace_count(&done, "vendors_tiered"), (2, 2));
    assert_eq!(step(&done, "vendors_tiered")["state"], "done");

    // An untiered vendor reopens the step, and ending it excludes it from the count.
    let c = f.create_vendor("v-c", "Trial Tool").await;
    assert_eq!(
        workspace_count(&f.checklist().await, "vendors_tiered"),
        (2, 3)
    );
    f.offboard_vendor(&c, "end-c", today).await;
    let after_end = f.checklist().await;
    assert_eq!(workspace_count(&after_end, "vendors_tiered"), (2, 2));
    assert_eq!(step(&after_end, "vendors_tiered")["state"], "done");

    // Ending the remaining tiered vendors leaves nothing to count, which is to_do.
    f.offboard_vendor(&a, "end-a", today).await;
    f.offboard_vendor(&b, "end-b", today).await;
    let empty = f.checklist().await;
    assert_eq!(workspace_count(&empty, "vendors_tiered"), (0, 0));
    assert_eq!(step(&empty, "vendors_tiered")["state"], "to_do");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risks_assessed_follows_the_latest_risk_revision_for_likelihood_impact_and_treatment() {
    let f = fixture().await;
    assert_eq!(
        workspace_count(&f.checklist().await, "risks_assessed"),
        (0, 0)
    );

    // Missing treatment stays to_do.
    let r1 = f
        .create_risk(
            "r1-v1",
            "Release outage",
            Some("medium"),
            Some("high"),
            None,
        )
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "risks_assessed"),
        (0, 1)
    );

    // Revision 2 adds treatment: assessed and done.
    let treatment = json!({"strategy": "mitigate", "rationale": "Automated checks."});
    let r1 = f
        .revise_risk(
            &r1,
            "r1-v2",
            Some("medium"),
            Some("high"),
            Some(treatment.clone()),
        )
        .await;
    let assessed = f.checklist().await;
    assert_eq!(workspace_count(&assessed, "risks_assessed"), (1, 1));
    assert_eq!(step(&assessed, "risks_assessed")["state"], "done");

    // Revision 3 clears treatment: only the latest snapshot counts, so it returns to to_do.
    let r1 = f
        .revise_risk(&r1, "r1-v3", Some("medium"), Some("high"), None)
        .await;
    let cleared = f.checklist().await;
    assert_eq!(workspace_count(&cleared, "risks_assessed"), (0, 1));
    assert_eq!(step(&cleared, "risks_assessed")["state"], "to_do");

    // Restoring treatment on revision 4 moves it back to done; a second risk missing impact
    // stays unassessed until impact is added.
    f.revise_risk(
        &r1,
        "r1-v4",
        Some("medium"),
        Some("high"),
        Some(treatment.clone()),
    )
    .await;
    let r2 = f
        .create_risk(
            "r2-v1",
            "Vendor lock-in",
            Some("low"),
            None,
            Some(treatment.clone()),
        )
        .await;
    assert_eq!(
        workspace_count(&f.checklist().await, "risks_assessed"),
        (1, 2)
    );
    f.revise_risk(&r2, "r2-v2", Some("low"), Some("medium"), Some(treatment))
        .await;
    let both = f.checklist().await;
    assert_eq!(workspace_count(&both, "risks_assessed"), (2, 2));
    assert_eq!(step(&both, "risks_assessed")["state"], "done");
    assert_eq!(step(&both, "risks_approved")["state"], "not_available");

    // An accepted risk asks for an approval of its current revision that is not past its review date.
    let accepted = f
        .create_risk(
            "r3-v1",
            "Shared office network",
            Some("low"),
            Some("low"),
            Some(json!({"strategy": "accept", "rationale": "No production access."})),
        )
        .await;
    let waiting = f.checklist().await;
    assert_eq!(workspace_count(&waiting, "risks_approved"), (0, 1));
    assert_eq!(step(&waiting, "risks_approved")["state"], "to_do");
    let today = f.today().await;
    for (request, review_on, approved) in [
        ("past", today - Days::new(1), (0, 1)),
        ("current", today, (1, 1)),
    ] {
        sqlx::query(
            "WITH proposed AS (
                 INSERT INTO program_risk_acceptances
                     (workspace_id, risk_id, risk_revision, reason_code, reason, review_on,
                      proposed_by_member_id, request_id)
                 VALUES ($1, $2::bigint, 1, 'RESIDUAL_RISK_WITHIN_APPETITE', 'Low.', $3, 'operator', $4)
                 RETURNING workspace_id, risk_id, id
             )
             INSERT INTO program_risk_acceptance_decisions
                 (workspace_id, risk_id, acceptance_id, decision, reason, decided_by_member_id, request_id)
             SELECT workspace_id, risk_id, id, 'approved', 'Agreed.', 'approver', $4 FROM proposed",
        )
        .bind(&f.workspace)
        .bind(accepted["id"].as_str().unwrap())
        .bind(review_on)
        .bind(request)
        .execute(&f.pool)
        .await
        .unwrap();
        assert_eq!(
            workspace_count(&f.checklist().await, "risks_approved"),
            approved
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn auditor_invited_excludes_removed_reviewers_and_revoked_engagements() {
    let f = fixture().await;
    sign_in(&f.pool, &f.app, &f.workspace, "auditor", Role::Reviewer).await;
    sign_in(
        &f.pool,
        &f.app,
        &f.workspace,
        "second_auditor",
        Role::Reviewer,
    )
    .await;
    let selection = f.create_check_selection("eng-check").await;

    let e1 = f.create_engagement("eng-1", None, &selection).await;
    assert_eq!(
        workspace_count(&f.checklist().await, "auditor_invited"),
        (0, 1)
    );
    assert_eq!(
        step(&f.checklist().await, "auditor_invited")["state"],
        "to_do"
    );

    f.invite_reviewer(&e1, "auditor", "invite-auditor").await;
    let invited = f.checklist().await;
    assert_eq!(workspace_count(&invited, "auditor_invited"), (1, 1));
    assert_eq!(step(&invited, "auditor_invited")["state"], "done");

    // Removing the reviewer excludes them via removed_at IS NULL.
    f.remove_reviewer(&e1, "auditor").await;
    let removed = f.checklist().await;
    assert_eq!(workspace_count(&removed, "auditor_invited"), (0, 1));
    assert_eq!(step(&removed, "auditor_invited")["state"], "to_do");

    // Re-inviting another reviewer satisfies the step; a second engagement without a reviewer
    // still leaves auditor_invited done (done with one), until e1 is revoked.
    f.invite_reviewer(&e1, "second_auditor", "invite-second")
        .await;
    let e2 = f.create_engagement("eng-2", None, &selection).await;
    let two = f.checklist().await;
    assert_eq!(workspace_count(&two, "auditor_invited"), (1, 2));
    assert_eq!(step(&two, "auditor_invited")["state"], "done");

    // Revoking e1 excludes it from both numerator and denominator via revoked_at IS NULL.
    f.revoke_engagement(&e1).await;
    let after_revoke = f.checklist().await;
    assert_eq!(workspace_count(&after_revoke, "auditor_invited"), (0, 1));
    assert_eq!(step(&after_revoke, "auditor_invited")["state"], "to_do");

    f.revoke_engagement(&e2).await;
    assert_eq!(
        workspace_count(&f.checklist().await, "auditor_invited"),
        (0, 0)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn owners_assigned_drops_when_a_controls_owner_is_deactivated() {
    let f = fixture().await;
    sign_in(&f.pool, &f.app, &f.workspace, "owner_b", Role::Operator).await;
    sign_in(&f.pool, &f.app, &f.workspace, "owner_c", Role::Operator).await;
    f.create_control_owned_by("ctrl-op", "applicable", "operator")
        .await;
    f.create_control_owned_by("ctrl-b", "applicable", "owner_b")
        .await;
    f.create_control_owned_by("ctrl-c", "applicable", "owner_c")
        .await;
    let before = f.checklist().await;
    assert_eq!(workspace_count(&before, "owners_assigned"), (3, 3));
    assert_eq!(step(&before, "owners_assigned")["state"], "done");

    // Deactivating an owner removes them from the workspace, so their control loses its owner.
    f.deactivate_member("owner_b", "deactivate-owner-b").await;
    let after_deactivate = f.checklist().await;
    assert_eq!(
        workspace_count(&after_deactivate, "owners_assigned"),
        (2, 3)
    );
    assert_eq!(step(&after_deactivate, "owners_assigned")["state"], "to_do");

    // Moving a remaining owner to a role that may not own controls also drops their control out.
    let mut role_change = f.actor("operator", "demote-owner-c");
    role_change["role"] = json!("participant");
    let (status, changed) = call(
        &f.app,
        "/api/members/owner_c/role",
        Some(&f.operator),
        Some(role_change),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let after_demote = f.checklist().await;
    assert_eq!(workspace_count(&after_demote, "owners_assigned"), (1, 3));
    assert_eq!(step(&after_demote, "owners_assigned")["state"], "to_do");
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_workspace_reaches_complete_from_real_records_and_reopens_when_a_record_changes() {
    let f = fixture().await;
    f.complete_workspace().await;
    let done = f.checklist().await;
    assert_eq!(done["complete"], true, "{done}");
    for (key, entry) in steps(&done) {
        if NOT_AVAILABLE.contains(&key.as_str()) {
            assert_eq!(entry["state"], "not_available", "{key}");
            assert_eq!(entry["counts"], json!([]), "{key}");
        } else {
            assert_eq!(entry["state"], "done", "{key}: {entry}");
        }
    }

    // Adding one untiered vendor reopens the checklist immediately without any tick.
    f.create_vendor("reopen-vendor", "New Vendor").await;
    let reopened = f.checklist().await;
    assert_eq!(reopened["complete"], false);
    assert_eq!(step(&reopened, "vendors_tiered")["state"], "to_do");
    assert_eq!(workspace_count(&reopened, "vendors_tiered"), (1, 2));
}
