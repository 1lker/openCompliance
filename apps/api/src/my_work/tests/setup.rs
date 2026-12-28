use super::*;
use crate::{
    connector_contract::{
        Provider,
        health::{self, HealthChange, HealthState},
        store as checks,
    },
    slack_connector::tests::contract::results_of_a_run,
};

const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");

async fn set_presets(pool: &PgPool, workspace: &str, member: &str, presets: &[Preset]) {
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
}

async fn sign_in_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    set_presets(pool, workspace, member, presets).await;
    cookie
}

/// Fetches every item in `/api/my-work/no_date`, following `nextCursor` until the last page.
async fn all_no_date_items(app: &Router, cookie: &str) -> Vec<Value> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let path = match &cursor {
            Some(token) => format!("{MY_WORK}/no_date?cursor={}", token.replace('|', "%7C")),
            None => format!("{MY_WORK}/no_date"),
        };
        let (status, page) = call(app, &path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let batch = page["group"]["items"].as_array().unwrap();
        items.extend(batch.iter().cloned());
        cursor = page["group"]["nextCursor"].as_str().map(str::to_owned);
        pages += 1;
        assert!(pages <= 20, "unexpectedly many no_date pages");
        if cursor.is_none() {
            break;
        }
    }
    items
}

async fn setup_step_items(app: &Router, cookie: &str) -> Vec<Value> {
    all_no_date_items(app, cookie)
        .await
        .into_iter()
        .filter(|item| item["kind"] == "setup_step")
        .collect()
}

fn step_ids(items: &[Value]) -> Vec<String> {
    let mut ids: Vec<String> = items
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

async fn activate(app: &Router, workspace: &str, actor: (&str, &str), pack: (&str, &str)) {
    let (status, body) = call(
        app,
        &format!(
            "/api/framework-packs/shipped/{}/{}/activation",
            pack.0, pack.1
        ),
        Some(actor.1),
        Some(json!({
            "workspaceId": workspace,
            "memberId": actor.0,
            "requestId": format!("activate-{}", pack.0),
            "active": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn setup_steps_match_role_capabilities_and_leave_as_each_step_completes() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let manager = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "manager",
        &[Preset::ComplianceManager],
    )
    .await;
    let admin = sign_in_presets(&pool, &app, &workspace, "admin", &[Preset::Administrator]).await;
    let both = sign_in(&pool, &app, &workspace, "both", Role::Operator).await;
    let owner = sign_in_presets(&pool, &app, &workspace, "owner", &[Preset::ControlOwner]).await;
    let contributor = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "contributor",
        &[Preset::Contributor],
    )
    .await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;

    // 1. Fresh workspace visibility by capability.
    let (status, manager_work) = call(&app, MY_WORK, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{manager_work}");
    for group in ["overdue", "dueToday", "dueSoon", "upcoming", "waiting"] {
        assert_eq!(manager_work["groups"][group]["total"], 0, "{group}");
    }
    let manager_steps = setup_step_items(&app, &manager).await;
    assert_eq!(
        step_ids(&manager_steps),
        [
            "auditor_invited",
            "frameworks_active",
            "responsibilities_assigned",
            "risks_assessed",
            "scope_recorded",
            "vendors_tiered",
        ]
    );
    for item in &manager_steps {
        assert_eq!(item["primaryAction"], "complete_setup", "{item}");
        assert_eq!(item["dueOn"], Value::Null, "{item}");
        assert_eq!(item["waitingSince"], Value::Null, "{item}");
    }

    let admin_steps = setup_step_items(&app, &admin).await;
    assert_eq!(step_ids(&admin_steps), ["connectors_working"]);
    assert_eq!(admin_steps[0]["parentId"], "none");
    assert_eq!(admin_steps[0]["title"], "Connect a source");
    assert_eq!(admin_steps[0]["primaryAction"], "complete_setup");

    let (status, both_work) = call(&app, MY_WORK, Some(&both), None).await;
    assert_eq!(status, StatusCode::OK, "{both_work}");
    let both_steps = setup_step_items(&app, &both).await;
    assert_eq!(
        step_ids(&both_steps),
        [
            "auditor_invited",
            "connectors_working",
            "frameworks_active",
            "responsibilities_assigned",
            "risks_assessed",
            "scope_recorded",
            "vendors_tiered",
        ]
    );
    assert_eq!(
        both_work["asked"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|kind| **kind == "setup_step")
            .count(),
        1
    );

    for (label, cookie) in [
        ("control_owner", &owner),
        ("contributor", &contributor),
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        assert!(
            setup_step_items(&app, cookie).await.is_empty(),
            "{label} should see no setup_step items"
        );
    }

    // 2. Activating SOC 2 removes frameworks_active and surfaces requirements_mapped (starter).
    activate(&app, &workspace, ("manager", &manager), SOC2).await;
    let steps_after_fw = setup_step_items(&app, &manager).await;
    assert!(!step_ids(&steps_after_fw).contains(&"frameworks_active".to_owned()));
    let req_step = steps_after_fw
        .iter()
        .find(|item| item["id"] == "requirements_mapped")
        .unwrap_or_else(|| panic!("{steps_after_fw:?}"));
    assert_eq!(req_step["parentId"], "starter");
    assert_eq!(req_step["title"], "Add starter controls");

    // 3. Recording all three scope kinds removes scope_recorded.
    for (index, (kind, name)) in [
        ("system", "Payments API"),
        ("entity", "Northwind Ltd"),
        ("environment", "Production"),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, created) = call(
            &app,
            "/api/program/scope",
            Some(&manager),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "manager",
                "requestId": format!("scope-{index}"),
                "kind": kind,
                "name": name,
                "description": "Synthetic scope entry.",
                "inScopeFrom": today,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let has_scope = step_ids(&setup_step_items(&app, &manager).await)
            .contains(&"scope_recorded".to_owned());
        assert_eq!(has_scope, index < 2, "scope step after index {index}");
    }

    // 4. A control asks for a statement of applicability only once a framework that uses one is active;
    //    recording the statement removes the step.
    let (status, created_ctrl) = call(
        &app,
        "/api/controls",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-ctrl-1",
            "title": "Change approval",
            "objective": "Approve production changes.",
            "scope": "Production",
            "ownerMemberId": "manager",
            "applicability": "applicable",
            "nextReviewOn": ahead(today, 90),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_ctrl}");
    let control_id = created_ctrl["control"]["id"].as_str().unwrap().to_owned();
    assert!(
        !step_ids(&setup_step_items(&app, &manager).await)
            .contains(&"applicability_recorded".to_owned())
    );
    activate(
        &app,
        &workspace,
        ("manager", &manager),
        ("iso-iec-27001", "2022"),
    )
    .await;
    assert!(
        step_ids(&setup_step_items(&app, &manager).await)
            .contains(&"applicability_recorded".to_owned())
    );
    let (status, soa) = call(
        &app,
        "/api/program/applicability-statements",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-soa-1",
            "title": "Initial SoA",
            "entries": [{
                "controlId": control_id,
                "controlRevision": 1,
                "rationale": "Applicable to production.",
                "implementationStatus": "implemented",
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{soa}");
    assert!(
        !step_ids(&setup_step_items(&app, &manager).await)
            .contains(&"applicability_recorded".to_owned())
    );

    // 5. Creating a vendor switches vendors_tiered to "tier"; tiering removes it.
    let (status, created_vendor) = call(
        &app,
        "/api/vendors",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-vendor-1",
            "name": "Northwind Cloud",
            "service": "Hosted compute",
            "ownerMemberId": "manager",
            "dataShared": "none",
            "processingRole": "none",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_vendor}");
    let vendor_id = created_vendor["vendor"]["id"].as_str().unwrap();
    let vendor_step = setup_step_items(&app, &manager)
        .await
        .into_iter()
        .find(|item| item["id"] == "vendors_tiered")
        .unwrap();
    assert_eq!(vendor_step["parentId"], "tier");
    assert_eq!(vendor_step["title"], "Tier vendors");
    let (status, tiered) = call(
        &app,
        &format!("/api/vendors/{vendor_id}/tier"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-vendor-tier",
            "expectedRevision": created_vendor["vendor"]["revision"],
            "answers": {"system_access": "no", "service_dependency": "no"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tiered}");
    assert!(
        !step_ids(&setup_step_items(&app, &manager).await).contains(&"vendors_tiered".to_owned())
    );

    // 6. Assessing a risk removes risks_assessed.
    let (status, risk) = call(
        &app,
        "/api/program/risks",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-risk-1",
            "title": "Release outage",
            "riskStatement": "An outage could disrupt customer billing.",
            "ownerMemberId": "manager",
            "likelihood": "medium",
            "impact": "high",
            "treatment": {"strategy": "mitigate", "rationale": "Automated deployment checks."},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert!(
        !step_ids(&setup_step_items(&app, &manager).await).contains(&"risks_assessed".to_owned())
    );

    // A risk adopted as a draft carries a rating nobody chose, so the step waits until it is reassessed.
    let (status, library) = call(&app, "/api/starter-risks", Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{library}");
    let (status, adopted) = call(
        &app,
        "/api/starter-risks/adoptions",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-risk-draft",
            "libraryVersion": library["version"],
            "entryIds": ["phishing"],
            "ownerMemberId": "manager",
            "asDrafts": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    assert!(
        step_ids(&setup_step_items(&app, &manager).await).contains(&"risks_assessed".to_owned())
    );
    let draft = adopted["adoption"]["created"][0]["riskId"]
        .as_str()
        .unwrap();
    // The register's filters do not count it as rated or treated either. A draft of the first library version, from
    // before the setup made any, reads as it always has: the update changes no record.
    for (from_setup, filter, listed) in [
        (false, "rating=high", true),
        (false, "treatment=mitigate", true),
        (true, "rating=high", false),
        (true, "rating=not_assessed", true),
        (true, "treatment=mitigate", false),
        (true, "treatment=not_set", true),
    ] {
        sqlx::query(
            "UPDATE starter_risk_adoptions SET as_drafts=$2, library_version=CASE WHEN $2 THEN 2 ELSE 1 END
             WHERE workspace_id=$1",
        )
        .bind(&workspace)
        .bind(from_setup)
        .execute(&pool)
        .await
        .unwrap();
        let waits = step_ids(&setup_step_items(&app, &manager).await)
            .contains(&"risks_assessed".to_owned());
        assert_eq!(waits, from_setup);
        let path = format!("/api/program/risks?{filter}&sort=rating_desc");
        let (status, page) = call(&app, &path, Some(&manager), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let risks = page["risks"].as_array().unwrap();
        assert_eq!(
            risks.iter().any(|risk| risk["id"] == draft),
            listed,
            "{filter}: {page}"
        );
    }
    // Nor does the downloaded file, whose matrix cells are the register's.
    for (cell, rows) in [("unassessed", 1), ("inherent-5-5", 0)] {
        let path = format!("/api/program/risks/export?matrix={cell}");
        let file = crate::control_register::tests::export_csv(&app, &path, &manager).await;
        assert_eq!(file.matches(",yes,").count(), rows, "{cell}: {file}");
    }
    // Nor does a frozen risk assessment, which auditors read, state that rating or treatment.
    let (status, frozen) = call(
        &app,
        "/api/program/risks/snapshots",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-risk-snapshot",
            "title": "First assessment",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{frozen}");
    let entry = frozen["snapshot"]["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["riskId"] == draft)
        .unwrap();
    for field in [
        "likelihood",
        "impact",
        "likelihoodScore",
        "impactScore",
        "treatment",
    ] {
        assert_eq!(entry[field], serde_json::Value::Null, "{field}");
    }
    let (status, confirmed) = call(
        &app,
        &format!("/api/program/risks/{draft}/revisions"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-risk-confirm",
            "expectedRevision": 1,
            "title": "Phishing",
            "riskStatement": "Someone could hand over a password.",
            "ownerMemberId": "manager",
            "likelihood": "high",
            "impact": "high",
            "treatment": {"strategy": "mitigate", "rationale": "Training."},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{confirmed}");
    assert!(
        !step_ids(&setup_step_items(&app, &manager).await).contains(&"risks_assessed".to_owned())
    );

    // 7. Creating an engagement without an auditor switches auditor_invited to "invite";
    //    inviting an auditor removes it.
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'setup-eng-check', 'Approved change', 'Fixture', 'northwind/api',
                 '2026-01-09T12:00:00Z', 'passed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, check_review) = call(
        &app,
        "/api/checks/setup-eng-check/review",
        Some(&manager),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_review}");
    let (status, created_eng) = call(
        &app,
        "/api/audit-engagements",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-eng-1",
            "title": "FY2026 SOC 2",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-12-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [{
                "kind": "check",
                "checkId": "setup-eng-check",
                "evidenceRevisionDigest": check_review["evidenceRevisionDigest"],
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_eng}");
    let eng_id = created_eng["id"].as_str().unwrap();
    let auditor_step = setup_step_items(&app, &manager)
        .await
        .into_iter()
        .find(|item| item["id"] == "auditor_invited")
        .unwrap();
    assert_eq!(auditor_step["parentId"], "invite");
    assert_eq!(auditor_step["title"], "Invite an auditor");
    let (status, invited) = call(
        &app,
        &format!("/api/audit-engagements/{eng_id}/reviewers"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "setup-invite-1",
            "person": {"kind": "member", "memberId": "reviewer"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{invited}");
    assert!(
        !step_ids(&setup_step_items(&app, &manager).await).contains(&"auditor_invited".to_owned())
    );

    // 8. A verified connector with zero runs (NeverRun) keeps connectors_working ("check");
    //    recording a healthy run removes it for admin.
    {
        let mut tx = pool.begin().await.unwrap();
        health::record(
            &mut tx,
            &workspace,
            Provider::Slack,
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let never_run_steps = setup_step_items(&app, &admin).await;
    assert_eq!(step_ids(&never_run_steps), ["connectors_working"]);
    assert_eq!(never_run_steps[0]["parentId"], "check");
    assert_eq!(never_run_steps[0]["title"], "Check connectors");

    {
        let mut tx = pool.begin().await.unwrap();
        for result in results_of_a_run(false).await {
            checks::record(&mut tx, &workspace, &result).await.unwrap();
        }
        tx.commit().await.unwrap();
    }
    assert!(setup_step_items(&app, &admin).await.is_empty());
}
