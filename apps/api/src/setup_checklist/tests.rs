use std::path::Path;

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::{
        starter_controls::library,
        tests::{ORIGIN, call, sign_in},
    },
    framework_packs::catalogue,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const CHECKLIST: &str = "/api/workspace/setup-checklist";
const POLICIES: &str = "/api/program/policies";
const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    approver: String,
}

async fn fixture() -> Fixture {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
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

const NOT_AVAILABLE: [&str; 2] = ["training_completed", "risks_approved"];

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
    let available = catalogue::all().len() as i64;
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
