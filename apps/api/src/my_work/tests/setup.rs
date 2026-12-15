use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
};

use axum::{
    body::{Body, to_bytes},
    http::{Request, header},
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;

use super::*;
use crate::{
    connector_contract::{
        Provider,
        health::{self, HealthChange, HealthState},
        store as checks,
    },
    control_register::starter_controls::library,
    evidence_store::EvidenceStore,
    framework_packs::catalogue,
    slack_connector::tests::contract::results_of_a_run,
};

const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const REASSIGN_OWNER: &str = "/api/controls/reassign-owner";

fn app_with_store(pool: &PgPool) -> (Router, TempDir) {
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
    (app, root)
}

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

async fn setup_items_of_kind(app: &Router, cookie: &str, kind: &str) -> Vec<Value> {
    all_no_date_items(app, cookie)
        .await
        .into_iter()
        .filter(|item| item["kind"] == kind)
        .collect()
}

async fn activate_soc2(app: &Router, workspace: &str, actor: (&str, &str)) {
    let (status, body) = call(
        app,
        &format!(
            "/api/framework-packs/shipped/{}/{}/activation",
            SOC2.0, SOC2.1
        ),
        Some(actor.1),
        Some(json!({
            "workspaceId": workspace,
            "memberId": actor.0,
            "requestId": "activate-soc2",
            "active": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn upload_document(app: &Router, workspace: &str, actor: (&str, &str), name: &str) -> String {
    let bytes = format!("%PDF-1.7 synthetic {name}").into_bytes();
    let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
    let response = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/documents?workspaceId={workspace}&memberId={}&requestId=upload-{name}\
                 &title={name}&classification=confidential&ownerMemberId={}&fileName={name}.pdf\
                 &sha256={digest}",
                actor.0, actor.0
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, actor.1)
            .header(header::CONTENT_TYPE, "application/pdf")
            .body(Body::from(bytes))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["document"]["id"].as_str().unwrap().to_owned()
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
    activate_soc2(&app, &workspace, ("manager", &manager)).await;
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

    // 4. Adding a control surfaces applicability_recorded; recording SoA removes it.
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn soc2_starter_setup_evidence_and_policy_move_on_bulk_owner_reassignment() {
    let pool = pool().await;
    let (app, _root) = app_with_store(&pool);
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let manager1 = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "manager1",
        &[Preset::ComplianceManager],
    )
    .await;
    let manager2 = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "manager2",
        &[Preset::ComplianceManager],
    )
    .await;
    let alice = sign_in_presets(&pool, &app, &workspace, "alice", &[Preset::ControlOwner]).await;
    let carol = sign_in_presets(&pool, &app, &workspace, "carol", &[Preset::ControlOwner]).await;
    let contributor = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "contributor",
        &[Preset::Contributor],
    )
    .await;

    activate_soc2(&app, &workspace, ("manager1", &manager1)).await;

    // Partition SOC 2 starter controls:
    // - Alice (ControlOwner) gets 1 policy carrier (to verify fallback to managers) + all non-carrier controls.
    // - Manager1 (ComplianceManager) gets the remaining policy carriers (at least 7 in SOC 2).
    let required_policies = catalogue::required_policies(SOC2.0, SOC2.1);
    assert!(required_policies.len() >= 4);
    let alice_carrier_entry = required_policies[0].starter_control.as_str();
    let manager1_carrier_entries: BTreeSet<&str> = required_policies[1..]
        .iter()
        .map(|item| item.starter_control.as_str())
        .collect();
    let shipped = library::require_valid().unwrap();
    let soc2_entries: Vec<&str> = shipped
        .entries
        .iter()
        .filter(|entry| !entry.codes(SOC2.0, SOC2.1).is_empty())
        .map(|entry| entry.id.as_str())
        .collect();
    let alice_entries: Vec<&str> = soc2_entries
        .iter()
        .copied()
        .filter(|entry| !manager1_carrier_entries.contains(entry))
        .collect();
    let manager1_entries: Vec<&str> = soc2_entries
        .iter()
        .copied()
        .filter(|entry| manager1_carrier_entries.contains(entry))
        .collect();
    assert!(alice_entries.contains(&alice_carrier_entry));
    assert!(manager1_entries.len() >= 3);

    for (request_id, owner, entries) in [
        ("adopt-alice", "alice", &alice_entries),
        ("adopt-manager1", "manager1", &manager1_entries),
    ] {
        let (status, adopted) = call(
            &app,
            "/api/starter-controls/adoptions",
            Some(&manager1),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "manager1",
                "requestId": request_id,
                "libraryVersion": shipped.version,
                "packs": [{"framework": SOC2.0, "edition": SOC2.1}],
                "entryIds": entries,
                "ownerMemberId": owner,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{adopted}");
    }

    // 1. Alice sees setup_evidence for her controls, never setup_policy or setup_step.
    let alice_evidence = setup_items_of_kind(&app, &alice, "setup_evidence").await;
    assert!(!alice_evidence.is_empty());
    assert!(
        setup_items_of_kind(&app, &alice, "setup_policy")
            .await
            .is_empty()
    );
    assert!(setup_step_items(&app, &alice).await.is_empty());
    for item in &alice_evidence {
        assert_eq!(item["primaryAction"], "collect_evidence", "{item}");
        assert_eq!(item["revision"], 1, "{item}");
        assert_eq!(item["dueOn"], Value::Null, "{item}");
        assert_eq!(item["waitingSince"], Value::Null, "{item}");
    }

    // Linking a document to one of Alice's required evidence items removes that exact row.
    let first_ev = &alice_evidence[0];
    let first_ev_id = first_ev["id"].as_str().unwrap().to_owned();
    let first_ev_control = first_ev["parentId"].as_str().unwrap().to_owned();
    let doc_id = upload_document(&app, &workspace, ("alice", &alice), "alice-ev-1").await;
    let (status, linked) = call(
        &app,
        &format!("/api/controls/{first_ev_control}/evidence-items/{first_ev_id}/documents"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "link-alice-ev-1",
            "documentId": doc_id,
            "version": 1,
            "evidenceOn": today,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let alice_evidence_after_link = setup_items_of_kind(&app, &alice, "setup_evidence").await;
    assert_eq!(alice_evidence_after_link.len(), alice_evidence.len() - 1);
    assert!(
        !alice_evidence_after_link
            .iter()
            .any(|item| item["id"] == first_ev_id.as_str())
    );

    // 2. setup_policy ownership & fallback:
    //    - Alice's carrier control falls back to both ComplianceManagers.
    //    - Manager1's carrier controls go only to Manager1, not Manager2.
    let alice_carrier_id: i64 = sqlx::query_scalar(
        "SELECT control_id FROM control_adoption_entries
         WHERE workspace_id = $1 AND library_entry_id = $2",
    )
    .bind(&workspace)
    .bind(alice_carrier_entry)
    .fetch_one(&pool)
    .await
    .unwrap();
    let alice_carrier_str = alice_carrier_id.to_string();

    let manager1_policies = setup_items_of_kind(&app, &manager1, "setup_policy").await;
    let manager2_policies = setup_items_of_kind(&app, &manager2, "setup_policy").await;
    let manager1_policy_ids: BTreeSet<String> = manager1_policies
        .iter()
        .map(|item| {
            assert_eq!(item["primaryAction"], "publish_policy", "{item}");
            item["id"].as_str().unwrap().to_owned()
        })
        .collect();
    let manager2_policy_ids: BTreeSet<String> = manager2_policies
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        manager1_policy_ids.len(),
        required_policies.len(),
        "{manager1_policies:?}"
    );
    assert!(manager1_policy_ids.contains(&alice_carrier_str));
    assert_eq!(
        manager2_policy_ids,
        BTreeSet::from([alice_carrier_str.clone()])
    );

    // Publishing an in-force policy linked to one of Manager1's carrier controls removes it.
    let manager1_only_carriers: Vec<String> = manager1_policy_ids
        .iter()
        .filter(|id| *id != &alice_carrier_str)
        .cloned()
        .collect();
    assert!(manager1_only_carriers.len() >= 3);
    let published_carrier = &manager1_only_carriers[0];
    let (status, created_pol) = call(
        &app,
        "/api/program/policies",
        Some(&manager1),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager1",
            "requestId": "setup-pol-1",
            "title": "Risk management policy",
            "content": "Risks are assessed annually.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_pol}");
    let policy_id = created_pol["revision"]["policyId"].as_str().unwrap();
    let (status, linked_pol) = call(
        &app,
        &format!("/api/program/policies/{policy_id}/controls"),
        Some(&manager1),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager1",
            "requestId": "setup-pol-link-1",
            "controlIds": [published_carrier],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_pol}");
    let (status, approved_pol) = call(
        &app,
        &format!("/api/program/policies/{policy_id}/revisions/1/review"),
        Some(&manager2),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager2",
            "requestId": "setup-pol-approve-1",
            "decision": "approved",
            "reason": "Ready for use.",
            "effectiveFrom": today,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved_pol}");
    let manager1_policies_after_pub: BTreeSet<String> =
        setup_items_of_kind(&app, &manager1, "setup_policy")
            .await
            .into_iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect();
    assert!(!manager1_policies_after_pub.contains(published_carrier));
    assert_eq!(
        manager1_policies_after_pub.len(),
        required_policies.len() - 1
    );

    // 3. IAN-147 Acceptance 4 end-to-end: bulk-reassign 10 of Alice's controls to Carol.
    let mut by_control: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for item in &alice_evidence_after_link {
        by_control
            .entry(item["parentId"].as_str().unwrap().to_owned())
            .or_default()
            .push(item["id"].as_str().unwrap().to_owned());
    }
    assert!(
        by_control.len() >= 10,
        "expected >= 10 controls with missing required evidence, found {}",
        by_control.len()
    );
    let ten_controls: Vec<String> = by_control.keys().take(10).cloned().collect();
    let moved_evidence_ids: BTreeSet<String> = ten_controls
        .iter()
        .flat_map(|control_id| by_control[control_id].iter().cloned())
        .collect();
    assert!(moved_evidence_ids.len() >= 10);
    assert!(
        setup_items_of_kind(&app, &carol, "setup_evidence")
            .await
            .is_empty()
    );

    let (status, bulk_ev) = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager1),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager1",
            "requestId": "move-10-controls-to-carol",
            "controlIds": ten_controls,
            "ownerMemberId": "carol",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bulk_ev}");
    assert_eq!(bulk_ev["updated"].as_array().unwrap().len(), 10);
    assert_eq!(bulk_ev["skipped"], json!([]));

    let alice_remaining_ids: BTreeSet<String> = setup_items_of_kind(&app, &alice, "setup_evidence")
        .await
        .into_iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    for moved in &moved_evidence_ids {
        assert!(
            !alice_remaining_ids.contains(moved),
            "still on Alice: {moved}"
        );
    }
    let carol_items = setup_items_of_kind(&app, &carol, "setup_evidence").await;
    let carol_ids: BTreeSet<String> = carol_items
        .iter()
        .map(|item| {
            assert_eq!(item["revision"], 2, "{item}");
            item["id"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(carol_ids, moved_evidence_ids);

    // 4. Bulk-reassign 2 carrier controls between ComplianceManagers -> setup_policy moves cleanly.
    let two_carriers = vec![
        manager1_only_carriers[1].clone(),
        manager1_only_carriers[2].clone(),
    ];
    let (status, bulk_pol) = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager1),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager1",
            "requestId": "move-2-carriers-to-manager2",
            "controlIds": two_carriers,
            "ownerMemberId": "manager2",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bulk_pol}");
    assert_eq!(bulk_pol["updated"].as_array().unwrap().len(), 2);

    let manager1_final_pols: BTreeSet<String> =
        setup_items_of_kind(&app, &manager1, "setup_policy")
            .await
            .into_iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect();
    let manager2_final_items = setup_items_of_kind(&app, &manager2, "setup_policy").await;
    let manager2_final_pols: BTreeSet<String> = manager2_final_items
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    for moved in &two_carriers {
        assert!(!manager1_final_pols.contains(moved));
        assert!(manager2_final_pols.contains(moved));
        let item = manager2_final_items
            .iter()
            .find(|item| item["id"] == moved.as_str())
            .unwrap();
        assert_eq!(item["revision"], 2, "{item}");
    }

    // Contributor sees zero setup items of any kind.
    assert!(all_no_date_items(&app, &contributor).await.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn setup_evidence_pages_past_thirty_items_and_due_work_excludes_setup() {
    let pool = pool().await;
    let (app, _root) = app_with_store(&pool);
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let alice = sign_in_presets(&pool, &app, &workspace, "alice", &[Preset::ControlOwner]).await;

    activate_soc2(&app, &workspace, ("manager", &manager)).await;
    let (status, created_ctrl) = call(
        &app,
        "/api/controls",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "paged-ctrl",
            "title": "Evidence pagination control",
            "objective": "Verify paging across more than thirty required evidence items.",
            "scope": "Production",
            "ownerMemberId": "alice",
            "applicability": "applicable",
            "nextReviewOn": ahead(today, 365),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_ctrl}");
    let control_id = created_ctrl["control"]["id"].as_str().unwrap().to_owned();
    let (status, mapped) = call(
        &app,
        &format!(
            "/api/framework-packs/shipped/{}/{}/mappings",
            SOC2.0, SOC2.1
        ),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "map-cc1-1",
            "requirementIdentifier": "CC1.1",
            "controlId": control_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");

    let mut expected_ids = BTreeSet::new();
    let mut monthly_item_id = String::new();
    for index in 0..35 {
        let (cadence, interval) = if index == 0 {
            ("periodic", Some("monthly"))
        } else {
            ("when_it_happens", None)
        };
        let (status, created_item) = call(
            &app,
            &format!("/api/controls/{control_id}/evidence-items"),
            Some(&manager),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "manager",
                "requestId": format!("ev-item-{index:02}"),
                "name": format!("Required evidence {index:02}"),
                "description": "Synthetic required evidence item.",
                "type": "record",
                "cadence": cadence,
                "interval": interval,
                "providingRole": "Engineering",
                "need": "required",
                "requiredWhen": Value::Null,
                "rule": Value::Null,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created_item}");
        let item_id = created_item["item"]["id"].as_str().unwrap().to_owned();
        if index == 0 {
            monthly_item_id = item_id.clone();
        }
        expected_ids.insert(item_id);
    }

    // 1. Page across >30 setup_evidence items via /api/my-work/no_date?cursor=... with no duplicates or drops.
    let (status, page1) = call(&app, &format!("{MY_WORK}/no_date"), Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["group"]["total"], 35);
    assert_eq!(page1["group"]["items"].as_array().unwrap().len(), PAGE_SIZE);
    let cursor = page1["group"]["nextCursor"]
        .as_str()
        .expect("expected nextCursor on page 1");
    let (status, page2) = call(
        &app,
        &format!("{MY_WORK}/no_date?cursor={}", cursor.replace('|', "%7C")),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(page2["group"]["total"], 35);
    assert_eq!(page2["group"]["items"].as_array().unwrap().len(), 5);
    assert!(page2["group"]["nextCursor"].is_null());

    let seen_order: Vec<String> = page1["group"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(page2["group"]["items"].as_array().unwrap().iter())
        .map(|item| {
            assert_eq!(item["kind"], "setup_evidence");
            item["id"].as_str().unwrap().to_owned()
        })
        .collect();
    let mut sorted_order = seen_order.clone();
    sorted_order.sort();
    assert_eq!(seen_order, sorted_order, "no_date pages out of byte order");
    let seen_set: BTreeSet<String> = seen_order.into_iter().collect();
    assert_eq!(seen_set, expected_ids);

    // 2. Periodic staleness: fresh evidence removes item; stale (> 1 month) returns it to My work.
    let doc_id = upload_document(&app, &workspace, ("alice", &alice), "monthly-doc").await;
    let (status, linked) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-items/{monthly_item_id}/documents"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "link-monthly",
            "documentId": doc_id,
            "version": 1,
            "evidenceOn": today,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let (_, after_fresh) = call(&app, &format!("{MY_WORK}/no_date"), Some(&alice), None).await;
    assert_eq!(after_fresh["group"]["total"], 34);
    sqlx::query(
        "UPDATE control_document_pins SET evidence_on = $2
         WHERE workspace_id = $1 AND control_id = $3::bigint",
    )
    .bind(&workspace)
    .bind(behind(today, 70))
    .bind(&control_id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, after_stale) = call(&app, &format!("{MY_WORK}/no_date"), Some(&alice), None).await;
    assert_eq!(after_stale["group"]["total"], 35);

    // 3. due_work returns zero setup items for both program management and control owners.
    let mut connection = pool.acquire().await.unwrap();
    for (member_id, presets) in [
        ("manager", UNCHANGED_INTERNAL_MEMBER.as_slice()),
        ("alice", std::slice::from_ref(&Preset::ControlOwner)),
    ] {
        let member = access::Member::new(&workspace, member_id, Role::Operator, presets);
        let due = due_work(&mut connection, &member, Some(7), None)
            .await
            .unwrap();
        assert!(
            due.items.is_empty(),
            "setup items must never appear in due_work for {member_id}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn setup_evidence_excludes_rule_matched_and_explicitly_linked_checks_on_current_revision() {
    let pool = pool().await;
    let (app, _root) = app_with_store(&pool);
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let alice = sign_in_presets(&pool, &app, &workspace, "alice", &[Preset::ControlOwner]).await;

    activate_soc2(&app, &workspace, ("manager", &manager)).await;
    let (status, created_ctrl) = call(
        &app,
        "/api/controls",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "mw-check-cov-ctrl",
            "title": "Check-covered setup control",
            "objective": "Verify My work setup agrees on check-covered evidence items.",
            "scope": "Production",
            "ownerMemberId": "alice",
            "applicability": "applicable",
            "nextReviewOn": ahead(today, 365),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_ctrl}");
    let control_id = created_ctrl["control"]["id"].as_str().unwrap().to_owned();
    let (status, mapped) = call(
        &app,
        &format!(
            "/api/framework-packs/shipped/{}/{}/mappings",
            SOC2.0, SOC2.1
        ),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "mw-map-cc1-1",
            "requirementIdentifier": "CC1.1",
            "controlId": control_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");

    let add_item = |req: &'static str, name: &'static str, rule: Option<&'static str>| {
        let app = app.clone();
        let ws = workspace.clone();
        let mgr = manager.clone();
        let cid = control_id.clone();
        async move {
            let (status, created) = call(
                &app,
                &format!("/api/controls/{cid}/evidence-items"),
                Some(&mgr),
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "manager",
                    "requestId": req,
                    "name": name,
                    "description": "Required automated evidence.",
                    "type": "automated",
                    "cadence": "continuous",
                    "interval": Value::Null,
                    "providingRole": "Engineering",
                    "need": "required",
                    "requiredWhen": Value::Null,
                    "rule": rule,
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["item"]["id"].as_str().unwrap().to_owned()
        }
    };
    let rule_item_id = add_item(
        "mw-item-rule",
        "Rule-matched approval check",
        Some("github.change-approval@1"),
    )
    .await;
    let explicit_item_id = add_item("mw-item-explicit", "Explicit branch check", None).await;
    let uncovered_item_id = add_item("mw-item-uncovered", "Uncovered item", None).await;

    let setup_ids = || {
        let app = app.clone();
        let alice = alice.clone();
        async move {
            setup_items_of_kind(&app, &alice, "setup_evidence")
                .await
                .into_iter()
                .map(|item| item["id"].as_str().unwrap().to_owned())
                .collect::<BTreeSet<_>>()
        }
    };

    // Initially all three required items appear in alice's My work queue.
    assert_eq!(
        setup_ids().await,
        BTreeSet::from([
            rule_item_id.clone(),
            explicit_item_id.clone(),
            uncovered_item_id.clone(),
        ])
    );

    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'mw-na','MW approval NA','Synthetic','org/app',statement_timestamp(),'not_applicable','github.change-approval@1'),
                ($1,'mw-rule-pass','MW approval pass','Synthetic','org/app',statement_timestamp(),'passed','github.change-approval@1'),
                ($1,'mw-exp-pass','MW branch pass','Synthetic','org/app',statement_timestamp(),'passed','github.branch-protection@1')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let digest_of = |check_id: &'static str| {
        let app = app.clone();
        let mgr = manager.clone();
        async move {
            let (status, review) = call(
                &app,
                &format!("/api/checks/{check_id}/review"),
                Some(&mgr),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{review}");
            review["evidenceRevisionDigest"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let na_digest = digest_of("mw-na").await;
    let rule_digest = digest_of("mw-rule-pass").await;
    let exp_digest = digest_of("mw-exp-pass").await;

    // A not_applicable check never clears the rule-matched item from My work.
    let (status, _) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-links"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "expectedRevision": 1,
            "checkId": "mw-na",
            "evidenceRevisionDigest": na_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(setup_ids().await.len(), 3);

    // Passing rule-matched check + explicitly linked check clear those two items, leaving only uncovered.
    let (status, _) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-links"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "expectedRevision": 1,
            "checkId": "mw-rule-pass",
            "evidenceRevisionDigest": rule_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-items/{explicit_item_id}/checks"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "mw-link-exp",
            "checkId": "mw-exp-pass",
            "evidenceRevisionDigest": exp_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        setup_ids().await,
        BTreeSet::from([uncovered_item_id.clone()])
    );

    // Revising the control to revision 2 brings both rev-1 check-covered items back to My work.
    let (status, revised) = call(
        &app,
        &format!("/api/controls/{control_id}/revisions"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "mw-rev-2",
            "expectedRevision": 1,
            "title": "Check-covered setup control",
            "objective": "Revised objective.",
            "scope": "Production",
            "ownerMemberId": "alice",
            "applicability": "applicable",
            "nextReviewOn": ahead(today, 365),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(
        setup_ids().await,
        BTreeSet::from([
            rule_item_id.clone(),
            explicit_item_id.clone(),
            uncovered_item_id.clone(),
        ])
    );

    // Re-link explicit check on revision 2 -> clears explicit_item_id; tombstoning it brings it back.
    let (status, _) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-items/{explicit_item_id}/checks"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "mw-link-exp-rev2",
            "checkId": "mw-exp-pass",
            "evidenceRevisionDigest": exp_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        setup_ids().await,
        BTreeSet::from([rule_item_id.clone(), uncovered_item_id.clone()])
    );

    sqlx::query(
        "UPDATE checks SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = 'mw-exp-pass'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        setup_ids().await,
        BTreeSet::from([rule_item_id, explicit_item_id, uncovered_item_id])
    );
}
