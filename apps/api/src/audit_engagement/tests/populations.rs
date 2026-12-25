use std::io::Cursor;

use super::*;
use crate::handoff_package::{
    format::{HANDOFF_FILE, MANIFEST_FILE},
    test_support::files,
    verify::verify,
};

async fn window(
    pool: &PgPool,
    workspace: &str,
    repository: i64,
    from: &str,
    until: &str,
    checks: &[String],
    failure: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO github_collection_checkpoints (workspace_id,installation_id,repository_id)
         VALUES ($1,7,$2) ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(repository)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_collection_runs (workspace_id,installation_id,repository_id,
             window_from,window_until,captured,check_ids,failure)
         VALUES ($1,7,$2,$3::text::timestamptz,$4::text::timestamptz,$5,$6,to_jsonb($7::text))",
    )
    .bind(workspace)
    .bind(repository)
    .bind(from)
    .bind(until)
    .bind(checks.len() as i64)
    .bind(checks)
    .bind(failure)
    .execute(pool)
    .await
    .unwrap();
}

/// An Okta run over `org` that finished at `at`; `complete` says whether it read every administrator.
async fn okta_run(pool: &PgPool, workspace: &str, org: &str, at: &str, complete: bool) {
    let administrators = json!([
        {"userId":"00uada","roles":[
            {"roleType":"SUPER_ADMIN","label":"Super Administrator","groupId":null},
            {"roleType":"CUSTOM","label":"Help desk","groupId":"00gdesk","inactive":true}]},
        {"userId":"00ugone","roles":[{"roleType":"ORG_ADMIN","label":null,"groupId":null}]}
    ]);
    let receipt = json!({"inputs":{
        "administrators": if complete { administrators } else { Value::Null },
        "accounts": [{"userId":"00uada","login":"ada@northwind.example","status":"SUSPENDED",
            "factors":[],"authenticatorEnrollments":null,"groupIds":["00gdesk"]}]}});
    sqlx::query(
        "INSERT INTO okta_runs (workspace_id, org, trigger, started_at, finished_at, outcome,
             complete, check_id, receipt, administrators_read_at)
         VALUES ($1, $2, 'scheduled', $3::text::timestamptz, $3::text::timestamptz,
             'insufficient_evidence', false, 'okta-check', $4,
             CASE WHEN $5 THEN $3::text::timestamptz END)",
    )
    .bind(workspace)
    .bind(org)
    .bind(at)
    .bind(sqlx::types::Json(receipt))
    .bind(complete)
    .execute(pool)
    .await
    .unwrap();
}

/// The administrators of Okta and Entra ID become a population only from a run that read all of
/// them since the period started, and the audit team sees none before it is released.
async fn administrators_are_listed_only_from_a_full_read(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    populations: &str,
    operator: &str,
    reviewer: &str,
) {
    let mut generate = json!({"workspaceId":workspace,"memberId":"operator",
        "kind":"administrator_accounts","directory":"okta"});
    // No run at all, and a kind that has no directory.
    assert_eq!(
        call(app, populations, operator, Some(generate.clone()))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let mut other_kind = generate.clone();
    other_kind["kind"] = json!("people_joined");
    assert_eq!(
        call(app, populations, operator, Some(other_kind)).await.0,
        StatusCode::BAD_REQUEST
    );

    // A full read before the period, one of another org, and one in the period that stopped
    // early: none of them is a list to sample from.
    let org = "northwind.okta.example";
    okta_run(pool, workspace, org, "2025-12-31T23:00:00Z", true).await;
    okta_run(
        pool,
        workspace,
        "old.okta.example",
        "2026-01-01T12:00:00Z",
        true,
    )
    .await;
    okta_run(pool, workspace, org, "2026-01-02T08:00:00Z", false).await;
    let source = |listed: &Value| {
        listed["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["directory"] == "okta")
            .cloned()
            .unwrap()
    };
    let (_, listed) = call(app, populations, operator, None).await;
    assert_eq!(source(&listed).get("readAt"), None, "{listed}");
    // The last run missed a part, so another run alone is no help.
    assert_eq!(source(&listed).get("needsRun"), None, "{listed}");
    assert_eq!(
        call(app, populations, operator, Some(generate.clone())).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"administrators_not_read_in_full"})
        )
    );

    // The last full read in the period counts, not a later one outside it.
    okta_run(pool, workspace, org, "2026-01-02T09:00:00Z", true).await;
    okta_run(pool, workspace, org, "2026-01-02T10:00:00Z", true).await;
    okta_run(pool, workspace, org, "2026-01-09T10:00:00Z", true).await;
    let (_, listed) = call(app, populations, operator, None).await;
    assert_eq!(source(&listed)["readAt"], "2026-01-02T10:00:00Z");
    let (status, created) = call(app, populations, operator, Some(generate.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let population = &created["population"];
    assert_eq!(population["rowCount"], 2);
    assert_eq!(population["periodUntil"], "2026-01-02T10:00:00Z");
    assert_eq!(population["completeness"], "incomplete");
    let rule = population["rule"].as_str().unwrap();
    assert!(
        rule.contains(org) && rule.contains("2026-01-02T10:00:00Z"),
        "{rule}"
    );
    let path = format!("{populations}/{}", population["id"].as_str().unwrap());
    let (_, detail) = call(app, &path, operator, None).await;
    assert_eq!(detail["rows"][0]["label"], "ada@northwind.example");
    assert_eq!(
        detail["rows"][0]["facts"],
        json!({"userId":"00uada","login":"ada@northwind.example","status":"SUSPENDED","roles":[
            {"role":"Super Administrator","type":"SUPER_ADMIN","throughGroup":null,"inactive":false},
            {"role":"Help desk","type":"CUSTOM","throughGroup":"00gdesk","inactive":true}]})
    );
    assert_eq!(detail["rows"][1]["label"], "00ugone");

    // Not released, so the audit team neither lists nor opens it, and it never generates one.
    let (_, seen) = call(app, populations, reviewer, None).await;
    assert_eq!(seen["sources"], json!([]));
    assert!(!seen.to_string().contains("Okta"), "{seen}");
    assert_eq!(
        call(app, &path, reviewer, None).await.0,
        StatusCode::NOT_FOUND
    );
    generate["memberId"] = json!("reviewer");
    assert_eq!(
        call(app, populations, reviewer, Some(generate.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Entra ID: the first full read after the period, with members, guests and applications, and
    // roster entries that hold no role left out.
    let role = |held: &str, on_demand: bool| json!([{"role":"Global Administrator","held":held,"scope":"tenant","onDemand":on_demand}]);
    let holder = |id: &str, name: &str, kind: &str, roles: Value| {
        json!({"objectId":id,"displayName":name,"userPrincipalName":null,"enabled":null,
            "kind":kind,"roles":roles,"exclusion":null})
    };
    let id = |last: u32| format!("00000000-0000-4000-8000-{last:012}");
    let evidence = json!({"capability":{"satisfied":0,"total":0},
        "enforcement":{"satisfied":0,"total":0},"securityDefaults":null,
        "eligibleAssignments":"read","eligibleGroupMembers":"read","registrationDetails":"read",
        "conditionalAccess":"read","differences":[],
        "accounts":[{"objectId":id(1),"displayName":"Lena Vogel",
            "userPrincipalName":"lena@northwind.example","enabled":false,
            "roles":role("group", true),"capability":"not_read","registered":null,"methods":[],
            "enforcement":"not_determined","enforcedBy":null,"policies":[],
            "outcome":"insufficient_evidence","excluded":null,
            "accountObservedAt":"2026-01-05T00:00:00Z","rolesObservedAt":"2026-01-05T00:00:00Z",
            "registrationObservedAt":"2026-01-05T00:00:00Z",
            "enforcementObservedAt":"2026-01-05T00:00:00Z"}],
        "otherHolders":[holder(&id(2), "Sam Okafor", "guest", role("active", false)),
            holder(&id(3), "Northwind deploy", "service_principal", role("active", false)),
            holder(&id(4), "No role", "excluded", json!([]))]});
    // A run from before the update does not say whether it read everyone: another run is enough.
    sqlx::query(
        "INSERT INTO entra_runs (workspace_id, tenant_id, started_at, finished_at, complete,
             lease_expires_at, administrators_recorded)
         VALUES ($1, $2, '2026-01-04', '2026-01-04', true, '2026-01-04', false)",
    )
    .bind(workspace)
    .bind(id(9))
    .execute(pool)
    .await
    .unwrap();
    let (_, listed) = call(app, populations, operator, None).await;
    assert!(
        listed["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|source| source["directory"] == "entra" && source["needsRun"] == true),
        "{listed}"
    );
    sqlx::query(
        "INSERT INTO entra_runs (workspace_id, tenant_id, started_at, finished_at, complete,
             evidence, check_id, lease_expires_at, administrators_read_at)
         VALUES ($1, $2, '2026-01-05', '2026-01-05', false, $3, 'entra-check', '2026-01-05',
             '2026-01-05T00:00:00Z')",
    )
    .bind(workspace)
    .bind(id(9))
    .bind(sqlx::types::Json(evidence))
    .execute(pool)
    .await
    .unwrap();
    generate["memberId"] = json!("operator");
    generate["directory"] = json!("entra");
    let (status, created) = call(app, populations, operator, Some(generate.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["population"]["rowCount"], 3);
    let path = format!(
        "{populations}/{}",
        created["population"]["id"].as_str().unwrap()
    );
    let (_, detail) = call(app, &path, operator, None).await;
    let facts = |row: usize| &detail["rows"][row]["facts"];
    assert_eq!(detail["rows"][0]["label"], "lena@northwind.example");
    assert_eq!(facts(0)["enabled"], false);
    assert_eq!(facts(0)["roles"], role("group", true));
    assert_eq!(facts(1)["accountType"], "guest");
    assert_eq!(facts(2)["accountType"], "application");
    let no_licence = "no licence for Privileged Identity Management";
    let rule = |population: &Value| {
        population["population"]["rule"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(!rule(&created).contains(no_licence));
    // A tenant without the licence has no eligible holders, and the rule says so.
    sqlx::query(
        "UPDATE entra_runs SET evidence = evidence || '{\"eligibleAssignments\":\"refused\"}'
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
    let (status, created) = call(app, populations, operator, Some(generate)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(rule(&created).contains(no_licence));
}

/// The ordinals `sha256-rank-v1` takes, computed here independently of the server.
fn ranked(seed: &str, digest: &str, rows: i32) -> Vec<i32> {
    let mut ranks: Vec<(String, i32)> = (1..=rows)
        .map(|ordinal| {
            let hash = Sha256::digest(format!("{seed}:{digest}:{ordinal}").as_bytes());
            (
                hash.iter().map(|byte| format!("{byte:02x}")).collect(),
                ordinal,
            )
        })
        .collect();
    ranks.sort();
    ranks.into_iter().map(|(_, ordinal)| ordinal).collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_audit_team_samples_a_frozen_population_the_operator_released() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "reviewer", Role::Reviewer, None).await;
    let unassigned = sign_in(&app, &pool, &workspace, "unassigned", Role::Reviewer, None).await;
    let foreign = sign_in(&app, &pool, &beta, "operator", Role::Operator, None).await;

    let first = capture(&pool, &workspace, 91, Some("2026-01-01T10:00:00Z")).await;
    let second = capture(&pool, &workspace, 92, Some("2026-01-02T22:00:00Z")).await;
    let later = capture(&pool, &workspace, 93, Some("2026-01-05T00:00:00Z")).await;
    window(
        &pool,
        &workspace,
        800,
        "2026-01-01T00:00:00Z",
        "2026-01-03T00:00:00Z",
        &[first.clone(), second.clone()],
        None,
    )
    .await;
    window(
        &pool,
        &workspace,
        800,
        "2026-01-03T00:00:00Z",
        "2026-01-06T00:00:00Z",
        std::slice::from_ref(&later),
        None,
    )
    .await;
    // A second repository collected for the first day only.
    window(
        &pool,
        &workspace,
        801,
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        &[],
        None,
    )
    .await;
    for (name, joined) in [("Ada Joiner", "2026-01-02"), ("Earlier Hire", "2025-12-01")] {
        sqlx::query(
            "INSERT INTO policy_directory_people (workspace_id, display_name, joined_on)
             VALUES ($1, $2, $3::date)",
        )
        .bind(&workspace)
        .bind(name)
        .bind(joined)
        .execute(&pool)
        .await
        .unwrap();
    }

    let selected = check_selection(&app, &operator, &first).await;
    let input = json!({"workspaceId":workspace,"memberId":"operator","requestId":"population-engagement",
        "title":"Change approval audit","reviewerMemberId":"reviewer","periodFrom":"2026-01-01",
        "periodUntil":"2026-01-03","accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31",
        "selections":[selected]});
    let (status, engagement) = call(&app, ENGAGEMENTS, &operator, Some(input)).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement = release(&app, &operator, &engagement).await;
    let id = engagement["id"].as_str().unwrap();
    let populations = format!("{ENGAGEMENTS}/{id}/populations");
    let operator_binding = json!({"workspaceId":workspace,"memberId":"operator"});
    let reviewer_binding = json!({"workspaceId":workspace,"memberId":"reviewer"});

    // The operator sees what it can generate from; the audit team sees nothing yet.
    let (status, listed) = call(&app, &populations, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["populations"], json!([]));
    let sources = listed["sources"].as_array().unwrap();
    assert!(sources.iter().any(|source| source["repositoryId"] == "800"));
    let (status, listed) = call(&app, &populations, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["populations"], json!([]));
    assert_eq!(listed["sources"], json!([]));

    // Generate: only pull requests merged in the period, complete because windows cover it.
    let mut generate = operator_binding.clone();
    generate["kind"] = json!("github_merged_pull_requests");
    generate["repositoryId"] = json!("800");
    let (status, created) = call(&app, &populations, &operator, Some(generate.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let population = &created["population"];
    assert_eq!(population["rowCount"], 2);
    assert_eq!(population["version"], 1);
    assert_eq!(population["latest"], true);
    assert_eq!(population["completeness"], "complete");
    assert_eq!(population["gaps"], json!([]));
    assert_eq!(population["releasedAt"], Value::Null);
    assert_eq!(population["periodFrom"], "2026-01-01T00:00:00Z");
    assert_eq!(population["periodUntil"], "2026-01-03T00:00:00Z");
    let population_id = population["id"].as_str().unwrap().to_owned();
    let digest = population["digest"].as_str().unwrap().to_owned();
    let path = format!("{populations}/{population_id}");
    let (status, detail) = call(&app, &path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let rows = detail["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["itemKey"], "pull_request:91");
    assert_eq!(rows[0]["facts"]["checkId"], first.as_str());
    assert_eq!(rows[1]["itemKey"], "pull_request:92");
    assert_eq!(rows[0]["drawId"], Value::Null);
    assert_eq!(detail["nextAfter"], Value::Null);

    // Not released: the audit team cannot read or sample it.
    let draws = format!("{path}/draws");
    let mut random = reviewer_binding.clone();
    random["method"] = json!("random");
    random["size"] = json!(1);
    random["seed"] = json!("auditor-seed");
    assert_eq!(
        call(&app, &path, &reviewer, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, &draws, &reviewer, Some(random.clone())).await.0,
        StatusCode::NOT_FOUND
    );
    // Only the audit team draws.
    let mut operator_draw = random.clone();
    operator_draw["memberId"] = json!("operator");
    assert_eq!(
        call(&app, &draws, &operator, Some(operator_draw)).await.0,
        StatusCode::FORBIDDEN
    );

    let release_path = format!("{path}/release");
    let (status, released) = call(
        &app,
        &release_path,
        &operator,
        Some(operator_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    assert!(released["population"]["releasedAt"].is_string());
    let (status, again) = call(
        &app,
        &release_path,
        &operator,
        Some(operator_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["population"], released["population"]);

    // A random draw is the documented ranking of the seed and digest.
    let (status, drawn) = call(&app, &draws, &reviewer, Some(random.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{drawn}");
    let expected = ranked("auditor-seed", &digest, 2)[0];
    assert_eq!(drawn["draw"]["ordinals"], json!([expected]));
    assert_eq!(drawn["draw"]["method"], "random");
    assert_eq!(drawn["draw"]["algorithm"], "sha256-rank-v1");
    assert_eq!(drawn["draw"]["populationDigest"], digest.as_str());
    assert_eq!(drawn["population"]["sampleCount"], 1);
    random["size"] = json!(2);
    assert_eq!(
        call(&app, &draws, &reviewer, Some(random.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"sample_too_large"}))
    );
    let remaining = 3 - expected;
    let mut manual = reviewer_binding.clone();
    manual["method"] = json!("manual");
    manual["ordinals"] = json!([expected]);
    assert_eq!(
        call(&app, &draws, &reviewer, Some(manual.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"sample_too_large"}))
    );
    manual["ordinals"] = json!([3]);
    assert_eq!(
        call(&app, &draws, &reviewer, Some(manual.clone())).await.0,
        StatusCode::BAD_REQUEST
    );
    manual["ordinals"] = json!([remaining]);
    let (status, picked) = call(&app, &draws, &reviewer, Some(manual)).await;
    assert_eq!(status, StatusCode::CREATED, "{picked}");
    assert_eq!(picked["draw"]["seed"], Value::Null);
    assert_eq!(picked["population"]["sampleCount"], 2);
    assert_eq!(picked["population"]["outstandingSamples"], 0);

    // Both sides read the same rows and draws.
    let (_, seen_by_operator) = call(&app, &path, &operator, None).await;
    let (status, seen_by_reviewer) = call(&app, &path, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{seen_by_reviewer}");
    assert_eq!(seen_by_operator["rows"], seen_by_reviewer["rows"]);
    assert_eq!(seen_by_reviewer["draws"].as_array().unwrap().len(), 2);
    for row in seen_by_reviewer["rows"].as_array().unwrap() {
        assert!(row["drawId"].is_string(), "{row}");
        assert_eq!(row["evidence"], "held");
    }

    // The export carries every row and the population digest.
    let response = send(&app, &format!("{path}/export"), Some(&reviewer), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-population-digest"], digest.as_str());
    let csv = String::from_utf8(
        to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(csv.starts_with("\u{feff}ordinal,item,label,occurred_at,sampled_by_draw,facts\r\n"));
    assert_eq!(csv.lines().count(), 3);

    // Outside the team, outside the workspace: missing.
    assert_eq!(
        call(&app, &path, &unassigned, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, &path, &foreign, None).await.0,
        StatusCode::NOT_FOUND
    );
    let mut foreign_generate = generate.clone();
    foreign_generate["workspaceId"] = json!(beta);
    assert_eq!(
        call(&app, &populations, &foreign, Some(foreign_generate))
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Generating again is a new version; the old one keeps its samples.
    let (status, regenerated) = call(&app, &populations, &operator, Some(generate.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{regenerated}");
    assert_eq!(regenerated["population"]["version"], 2);
    assert_eq!(regenerated["population"]["digest"], digest.as_str());
    let (_, old) = call(&app, &path, &operator, None).await;
    assert_eq!(old["population"]["latest"], false);
    assert_eq!(old["population"]["sampleCount"], 2);

    // Nobody changes a frozen population or its rows, not even through the database.
    assert!(
        sqlx::query("UPDATE audit_engagement_populations SET completeness = 'complete', rule = 'x' WHERE workspace_id = $1 AND id = $2::bigint")
            .bind(&workspace).bind(&population_id).execute(&pool).await.is_err()
    );
    assert!(
        sqlx::query("DELETE FROM audit_engagement_population_rows WHERE workspace_id = $1 AND population_id = $2::bigint")
            .bind(&workspace).bind(&population_id).execute(&pool).await.is_err()
    );
    assert!(
        sqlx::query("DELETE FROM audit_engagement_population_samples WHERE workspace_id = $1 AND population_id = $2::bigint")
            .bind(&workspace).bind(&population_id).execute(&pool).await.is_err()
    );

    // A repository collected for part of the period is incomplete, with the gap named. GitHub has
    // no health event in this workspace, so the uncovered day reads as not connected.
    let mut partial = operator_binding.clone();
    partial["kind"] = json!("github_merged_pull_requests");
    partial["repositoryId"] = json!("801");
    let (status, incomplete) = call(&app, &populations, &operator, Some(partial)).await;
    assert_eq!(status, StatusCode::CREATED, "{incomplete}");
    assert_eq!(incomplete["population"]["completeness"], "incomplete");
    assert_eq!(
        incomplete["population"]["gaps"],
        json!([{"from":"2026-01-02T00:00:00Z","until":"2026-01-03T00:00:00Z","state":"not_connected"}])
    );

    // The People register is kept by hand: unverified, never complete. An outside auditor whom only
    // the sign-in put there did not join, and the rule says that they are left out.
    sqlx::query(
        "INSERT INTO policy_directory_people (workspace_id, member_id, display_name, joined_on)
         VALUES ($1, 'reviewer', 'Outside Auditor', '2026-01-02')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut joined = operator_binding.clone();
    joined["kind"] = json!("people_joined");
    let (status, people) = call(&app, &populations, &operator, Some(joined.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{people}");
    assert_eq!(people["population"]["completeness"], "unverified");
    assert_eq!(people["population"]["rowCount"], 1);
    let rule = people["population"]["rule"].as_str().unwrap();
    assert!(rule.ends_with("left out: 1 in this period."), "{rule}");
    let people_path = format!(
        "{populations}/{}",
        people["population"]["id"].as_str().unwrap()
    );
    let (_, people_detail) = call(&app, &people_path, &operator, None).await;
    assert_eq!(people_detail["rows"][0]["label"], "Ada Joiner");

    // Invalid requests and a control the engagement does not hold.
    let mut no_repository = operator_binding.clone();
    no_repository["kind"] = json!("github_merged_pull_requests");
    assert_eq!(
        call(&app, &populations, &operator, Some(no_repository))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut unknown_repository = generate.clone();
    unknown_repository["repositoryId"] = json!("999");
    assert_eq!(
        call(&app, &populations, &operator, Some(unknown_repository))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let mut outside_control = joined;
    outside_control["controlId"] = json!("123456");
    assert_eq!(
        call(&app, &populations, &operator, Some(outside_control)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"control_not_in_engagement"})
        )
    );
    // The audit team never generates or releases.
    let mut reviewer_generate = generate;
    reviewer_generate["memberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &populations, &reviewer, Some(reviewer_generate))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            &release_path,
            &reviewer,
            Some(reviewer_binding.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    administrators_are_listed_only_from_a_full_read(
        &app,
        &pool,
        &workspace,
        &populations,
        &operator,
        &reviewer,
    )
    .await;

    // The handoff package carries the released population with its draws, never the unreleased
    // versions, and its digest is the SHA-256 of the canonical rows it ships.
    let root = format!("{ENGAGEMENTS}/{id}");
    let (status, preview) = call(&app, &format!("{root}/export-preview"), &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["sections"]["populations"], 1, "{preview}");
    assert_eq!(preview["sections"]["populationSamples"], 2, "{preview}");
    let response = send(
        &app,
        &format!("{root}/export"),
        Some(&reviewer),
        Some(reviewer_binding),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let package = to_bytes(response.into_body(), 64 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    let (status, history) = call(&app, &format!("{root}/exports"), &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();
    let report = verify(&mut Cursor::new(&package), Some(&fingerprint));
    assert!(report.passed(), "{}", report.render());
    let entries = files(&package);
    let entry = |name: &str| {
        entries
            .iter()
            .find(|(path, _)| path == name)
            .unwrap_or_else(|| panic!("missing archive entry {name}"))
            .1
            .clone()
    };
    let manifest: Value = serde_json::from_slice(&entry(MANIFEST_FILE)).unwrap();
    let section = manifest["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|section| section["name"] == "populationsAndSampling")
        .unwrap();
    assert_eq!(section["status"], "included", "{section}");
    let handoff: Value = serde_json::from_slice(&entry(HANDOFF_FILE)).unwrap();
    let packaged = handoff["populations"].as_array().unwrap();
    assert_eq!(packaged.len(), 1, "{packaged:?}");
    let packaged = &packaged[0];
    assert_eq!(packaged["id"], population_id.as_str());
    assert_eq!(packaged["version"], 1);
    assert_eq!(packaged["digest"], digest.as_str());
    assert_eq!(packaged["draws"].as_array().unwrap().len(), 2);
    assert_eq!(packaged["draws"][0]["seed"], "auditor-seed");
    assert!(packaged["generatedBy"].get("active").is_none());
    let json_file = format!("populations/{population_id}/v1/population.json");
    let csv_file = format!("populations/{population_id}/v1/population.csv");
    assert_eq!(packaged["jsonFile"], json_file.as_str());
    assert_eq!(packaged["csvFile"], csv_file.as_str());
    let canonical = entry(&json_file);
    let hex: String = Sha256::digest(&canonical)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(format!("sha256:{hex}"), digest);
    let canonical: Value = serde_json::from_slice(&canonical).unwrap();
    assert_eq!(canonical["rows"].as_array().unwrap().len(), 2);
    assert_eq!(String::from_utf8(entry(&csv_file)).unwrap(), csv);

    // A sampled leaver shares their offboarding record with the audit team; the rest of the
    // population stays a list of names, and so does every leaver outside the team's engagement.
    for name in ["Lee Leaver", "Unsampled Leaver"] {
        let person: i64 = sqlx::query_scalar(
            "INSERT INTO policy_directory_people
                 (workspace_id, display_name, email, active, joined_on, left_on, left_at)
             VALUES ($1, $2, lower(replace($2, ' ', '.')) || '@example.com', false, '2025-01-01', '2026-01-02', '2026-01-02T12:00:00Z')
             RETURNING id",
        )
        .bind(&workspace)
        .bind(name)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO policy_directory_person_departures
                 (workspace_id, person_id, left_on, left_at, reason)
             VALUES ($1, $2, '2026-01-02', '2026-01-02T12:00:00Z', 'Left in the HR roster')",
        )
        .bind(&workspace)
        .bind(person)
        .execute(&pool)
        .await
        .unwrap();
    }
    // A reviewer with a department is an employee who audits internally, and stays in.
    sqlx::query(
        "DELETE FROM policy_directory_people WHERE workspace_id = $1 AND member_id = 'reviewer'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, member_id, display_name, department, active, joined_on, left_on, left_at)
         VALUES ($1, 'reviewer', 'Internal Auditor', 'Finance', false, '2025-01-01', '2026-01-02',
                 '2026-01-02T12:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut left = operator_binding.clone();
    left["kind"] = json!("people_left");
    let (status, leavers) = call(&app, &populations, &operator, Some(left)).await;
    assert_eq!(status, StatusCode::CREATED, "{leavers}");
    assert_eq!(leavers["population"]["rowCount"], 3);
    let leavers_path = format!(
        "{populations}/{}",
        leavers["population"]["id"].as_str().unwrap()
    );
    let sampled = format!("{leavers_path}/samples/1/offboarding");
    let (status, released) = call(
        &app,
        &format!("{leavers_path}/release"),
        &operator,
        Some(operator_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    // Released but not sampled: nobody reads a record through the population.
    assert_eq!(
        call(&app, &sampled, &reviewer, None).await.0,
        StatusCode::NOT_FOUND
    );
    let mut pick = json!({"workspaceId":workspace,"memberId":"reviewer"});
    pick["method"] = json!("manual");
    pick["ordinals"] = json!([1]);
    let (status, picked) = call(
        &app,
        &format!("{leavers_path}/draws"),
        &reviewer,
        Some(pick),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{picked}");
    assert_eq!(picked["population"]["outstandingSamples"], 1);
    let (status, shared) = call(&app, &sampled, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{shared}");
    assert_eq!(shared["record"]["person"]["displayName"], "Lee Leaver");
    assert_eq!(shared["record"]["person"]["email"], Value::Null);
    assert_eq!(shared["record"]["reason"], "");
    assert_eq!(shared["record"]["samples"][0]["engagementId"], id);
    let (status, missing) = call(
        &app,
        &format!("{leavers_path}/samples/2/offboarding"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for outsider in [&unassigned, &foreign] {
        assert_eq!(
            call(&app, &sampled, outsider, None).await,
            (StatusCode::NOT_FOUND, missing.clone())
        );
    }

    // A sample whose row is not its own evidence becomes an evidence request in the same draw,
    // and a person added to the register afterwards never joins the frozen population.
    sqlx::query(
        "INSERT INTO policy_directory_people (workspace_id, display_name, joined_on)
         VALUES ($1, 'Late Addition', '2026-01-02')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = call(
        &app,
        &format!("{people_path}/release"),
        &operator,
        Some(operator_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The joiner's onboarding checklist is shared by the sample, and only by it.
    sqlx::query(
        "INSERT INTO new_hires (workspace_id, person_id, start_on, added_by_member_id)
         SELECT workspace_id, id, joined_on, 'operator' FROM policy_directory_people
         WHERE workspace_id = $1 AND display_name = 'Ada Joiner'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let checklist = format!("{people_path}/samples/1/new-hire");
    let unsampled = call(&app, &checklist, &reviewer, None).await;
    assert_eq!(unsampled.0, StatusCode::NOT_FOUND);
    let mut pick = json!({"workspaceId":workspace,"memberId":"reviewer"});
    pick["method"] = json!("manual");
    pick["ordinals"] = json!([1]);
    let (status, drawn) = call(&app, &format!("{people_path}/draws"), &reviewer, Some(pick)).await;
    assert_eq!(status, StatusCode::CREATED, "{drawn}");
    assert_eq!(drawn["population"]["rowCount"], 1);
    assert_eq!(drawn["population"]["outstandingSamples"], 1);
    let (_, sampled) = call(&app, &people_path, &operator, None).await;
    assert_eq!(sampled["rows"][0]["newHireRecord"], true);
    let (status, shared) = call(&app, &checklist, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{shared}");
    assert_eq!(shared["record"]["person"]["displayName"], "Ada Joiner");
    assert_eq!(shared["record"]["person"]["email"], Value::Null);
    for outsider in [&unassigned, &foreign] {
        assert_eq!(call(&app, &checklist, outsider, None).await, unsampled);
    }
    // Taking it off the list does not take it out of the sample.
    sqlx::query(
        "UPDATE new_hires SET dismissed_at = now(), dismissed_by_member_id = 'operator',
                dismissed_reason = 'Added by mistake'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, shared) = call(&app, &checklist, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{shared}");
    assert_eq!(shared["record"]["dismissed"], true);
    assert_eq!(
        shared["record"]["dismissals"][0]["reason"],
        "Added by mistake"
    );
    assert_eq!(sampled["rows"].as_array().unwrap().len(), 1);
    assert_eq!(sampled["rows"][0]["evidence"], "outstanding");
    let (status, requests) = call(&app, &format!("{root}/requests"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{requests}");
    let opened: Vec<&Value> = requests["requests"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|request| request["populationId"] == people["population"]["id"])
        .collect();
    assert_eq!(opened.len(), 1, "{requests}");
    assert_eq!(opened[0]["sampleOrdinal"], 1);
    assert_eq!(opened[0]["number"], sampled["rows"][0]["requestNumber"]);
    // The person's name stays in the app: what notices and the digest send is the sample's number.
    let one = format!("{root}/requests/{}", opened[0]["id"].as_str().unwrap());
    for (path, cookie, input) in [
        (
            "assign",
            &operator,
            json!({"workspaceId":workspace,"memberId":"operator","ownerMemberId":"operator"}),
        ),
        (
            "messages",
            &reviewer,
            json!({"workspaceId":workspace,"memberId":"reviewer","thread":"shared","body":"Any news?"}),
        ),
    ] {
        let (status, body) = call(&app, &format!("{one}/{path}"), cookie, Some(input)).await;
        assert!(status.is_success(), "{body}");
    }
    let sent: Vec<String> = sqlx::query_scalar(
        "SELECT target_title FROM notification_events
         WHERE workspace_id = $1 AND target_kind = 'audit_request'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(sent, ["Sample 1"]);
    let (_, work) = call(&app, "/api/my-work?kind=audit_request", &operator, None).await;
    assert!(work.to_string().contains(r#""title":"Sample 1""#), "{work}");
    // A roster of no engagement is not a source.
    let mut no_roster = operator_binding.clone();
    no_roster["kind"] = json!("policy_acknowledgements");
    no_roster["rosterId"] = json!("999999999");
    assert_eq!(
        call(&app, &populations, &operator, Some(no_roster)).await.0,
        StatusCode::NOT_FOUND
    );
    // The leaver's record does not settle the sample: its request stays open.
    assert!(
        requests["requests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|request| request["populationId"] == leavers["population"]["id"]),
        "{requests}"
    );
}
