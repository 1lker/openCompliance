use super::*;

/// Every row of a group as (kind, id, count), in the order the response lists them.
fn rows(body: &Value, group: &str) -> Vec<(String, String, i64)> {
    body["groups"][group]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
                item["count"].as_i64().unwrap(),
            )
        })
        .collect()
}

fn row(kind: &str, id: impl ToString, count: i64) -> (String, String, i64) {
    (kind.to_owned(), id.to_string(), count)
}

/// The rows of `group` that are not setup steps.
fn non_setup_rows(body: &Value, group: &str) -> Vec<(String, String, i64)> {
    rows(body, group)
        .into_iter()
        .filter(|(kind, _, _)| kind != "setup_step")
        .collect()
}

/// The rows of `group` that are not exception decisions, and the IDs of the exceptions the member
/// is asked to decide: an internal approver is asked about every pending proposal they neither
/// made nor own.
fn rows_and_decisions(body: &Value, group: &str) -> (Vec<(String, String, i64)>, Vec<String>) {
    let (decisions, other): (Vec<_>, Vec<_>) = rows(body, group)
        .into_iter()
        .partition(|(kind, _, _)| kind == "exception_decision");
    (other, decisions.into_iter().map(|(_, id, _)| id).collect())
}

async fn check(pool: &PgPool, workspace: &str, id: &str, status: &str, checked_at: &str) {
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,$2,'Synthetic check','northwind/payments-api',$3::timestamptz,$4::check_status,'rule')",
    )
    .bind(workspace)
    .bind(id)
    .bind(checked_at)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_failing_check_is_every_operators_work_until_someone_follows_it() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;

    check(
        &pool,
        &workspace,
        "Branch protection on main",
        "failed",
        "2026-11-28T09:00:00Z",
    )
    .await;
    check(
        &pool,
        &workspace,
        "Signed commits required",
        "insufficient_evidence",
        "2026-11-30T09:00:00Z",
    )
    .await;
    check(
        &pool,
        &workspace,
        "Secret scanning enabled",
        "passed",
        "2026-11-29T09:00:00Z",
    )
    .await;

    for operator in [&priya, &marcus] {
        let (status, body) = call(&app, MY_WORK, Some(operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            rows(&body, "waiting"),
            [
                row("failed_check", "Branch protection on main", 1),
                row("insufficient_evidence", "Signed commits required", 1),
            ]
        );
        let failed = &body["groups"]["waiting"]["items"][0];
        assert_eq!(failed["primaryAction"], "open_check");
        assert_eq!(failed["checkId"], "Branch protection on main");
        assert_eq!(failed["waitingSince"], "2026-11-28");
        assert_eq!(failed["dueOn"], Value::Null);
    }
    let (_, body) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(rows(&body, "waiting"), []);

    // Once a remediation task follows a failure, it is that owner's work, not everyone's.
    seed::remediation(
        &pool,
        &workspace,
        "Dependency review required",
        7,
        "marcus-lee",
    )
    .await;
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("failed_check", "Branch protection on main", 1),
            row("insufficient_evidence", "Signed commits required", 1),
        ]
    );
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    let remediation_item = body["groups"]["noDate"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "remediation_task")
        .unwrap_or_else(|| panic!("{body}"));
    assert_eq!(remediation_item["title"], "Dependency review required");

    // An exception waiting for its decision follows a failure as well. One that was never decided
    // and is past its expiry follows nothing, so its failure is everyone's work again.
    let pending = seed::exception(
        &pool,
        &workspace,
        "Backup encryption",
        8,
        "marcus-lee",
        "1 day",
        "5 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Log retention",
        9,
        "marcus-lee",
        "9 days",
        "-1 day",
    )
    .await;
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    let (waiting, decisions) = rows_and_decisions(&body, "waiting");
    assert_eq!(
        waiting,
        [
            row("failed_check", "Log retention", 1),
            row("failed_check", "Branch protection on main", 1),
            row("insufficient_evidence", "Signed commits required", 1),
        ]
    );
    assert_eq!(decisions, [pending.to_string()]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviews_in_one_group_are_one_row_with_their_count_and_the_register_filters_to_them() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;

    let mut overdue = Vec::new();
    for (title, days) in [
        ("Access review", 9),
        ("Backup restore test", 2),
        ("Vendor review", 5),
    ] {
        overdue
            .push(seed::control(&pool, &workspace, "priya-shah", title, behind(today, days)).await);
    }
    let due_soon = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Incident drill",
        ahead(today, 3),
    )
    .await;
    let mut upcoming = Vec::new();
    for (title, days) in [("Asset inventory", 60), ("Malware protection", 90)] {
        upcoming
            .push(seed::control(&pool, &workspace, "priya-shah", title, ahead(today, days)).await);
    }
    let colleagues = seed::control(
        &pool,
        &workspace,
        "marcus-lee",
        "Change approval",
        behind(today, 4),
    )
    .await;
    let mut due_today = Vec::new();
    for title in ["Key rotation", "Network review"] {
        due_today.push(seed::control(&pool, &workspace, "priya-shah", title, today).await);
    }
    let colleagues_today =
        seed::control(&pool, &workspace, "marcus-lee", "Change window", today).await;

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "overdue"),
        [row("control_review", overdue[0], 3)]
    );
    assert_eq!(body["groups"]["overdue"]["total"], 1);
    assert_eq!(body["groups"]["overdue"]["records"], 3);
    assert_eq!(
        body["groups"]["overdue"]["items"][0]["dueOn"],
        json!(behind(today, 9))
    );
    assert_eq!(
        rows(&body, "dueToday"),
        [row("control_review", sorted(&due_today)[0].clone(), 2)]
    );
    assert_eq!(rows(&body, "dueSoon"), [row("control_review", due_soon, 1)]);
    assert_eq!(
        rows(&body, "upcoming"),
        [row("control_review", upcoming[0], 2)]
    );
    let (_, page) = call(&app, &format!("{MY_WORK}/overdue"), Some(&priya), None).await;
    assert_eq!(page["group"], body["groups"]["overdue"]);
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(
        rows(&body, "overdue"),
        [row("control_review", colleagues, 1)]
    );

    // The grouped row opens the register filtered to exactly the controls it counts.
    // The register reads a review due today as My work does, whatever the due-soon window, so a
    // row's filter never lists the day's reviews under another group.
    for (state, expected) in [
        ("overdue", sorted(&overdue)),
        ("due_today", sorted(&due_today)),
        ("due_soon", sorted(&[due_soon])),
        ("upcoming", sorted(&upcoming)),
    ] {
        let path = format!("/api/controls?owner=priya-shah&review={state}");
        let (status, body) = call(&app, &path, Some(&priya), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(control_ids(&body), expected, "{state}");
    }
    let (_, body) = call(&app, "/api/controls?review=overdue", Some(&priya), None).await;
    assert_eq!(
        control_ids(&body),
        sorted(&[overdue.as_slice(), &[colleagues]].concat())
    );
    let (_, body) = call(&app, "/api/controls?review=due_today", Some(&priya), None).await;
    assert_eq!(
        control_ids(&body),
        sorted(&[due_today.as_slice(), &[colleagues_today]].concat())
    );
    for bad in [
        "/api/controls?review=late",
        "/api/controls?owner=Priya%20Shah",
    ] {
        assert_eq!(
            call(&app, bad, Some(&priya), None).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }

    // Reminders still list each review on its own; with a window set, those due today are due soon.
    let member = access::Member::new(
        &workspace,
        "priya-shah",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let mut connection = pool.acquire().await.unwrap();
    let due = due_work(&mut connection, &member, Some(7), None)
        .await
        .unwrap();
    assert_eq!(due.items.len(), 6);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_group_reports_the_records_its_rows_stand_for_when_the_grouped_row_is_on_a_later_page() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;

    // Three overdue reviews are one row. It ranks after thirty-two older evidence requests, so
    // the first page holds none of the records it stands for.
    let mut controls = Vec::new();
    for (title, days) in [
        ("Access review", 3),
        ("Backup restore test", 2),
        ("Vendor review", 1),
    ] {
        controls
            .push(seed::control(&pool, &workspace, "priya-shah", title, behind(today, days)).await);
    }
    for i in 0..32_u64 {
        seed::evidence_request(
            &pool,
            &workspace,
            controls[0],
            "priya-shah",
            &format!("Request {i:02}"),
            behind(today, 10 + i % 5),
        )
        .await;
    }

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let overdue = &body["groups"]["overdue"];
    assert_eq!(overdue["total"], 33, "{body}");
    assert_eq!(overdue["records"], 35, "{body}");
    let first_page = rows(&body, "overdue");
    assert_eq!(first_page.len(), 30);
    assert!(first_page.iter().all(|(_, _, count)| *count == 1));
    let cursor = overdue["nextCursor"].as_str().expect("a second page");
    for group in ["dueToday", "dueSoon", "upcoming", "waiting", "noDate"] {
        assert_eq!(
            body["groups"][group]["records"], body["groups"][group]["total"],
            "{group}"
        );
    }

    let (status, page) = call(
        &app,
        &format!("{MY_WORK}/overdue?cursor={cursor}"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["group"]["total"], 33, "{page}");
    assert_eq!(page["group"]["records"], 35, "{page}");
    let counts: Vec<i64> = page["group"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["count"].as_i64().unwrap())
        .collect();
    assert_eq!(counts, [1, 1, 3]);

    // Everyone lists a row per record and reports the same records.
    let (status, everyone) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{everyone}");
    assert_eq!(everyone["groups"]["overdue"]["total"], 35, "{everyone}");
    assert_eq!(everyone["groups"]["overdue"]["records"], 35, "{everyone}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operators_are_asked_for_approvals_owners_and_connections_that_need_attention() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;
    let today = today(&pool).await;

    let policy: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id,created_by_member_id,request_id,owner_member_id)
         VALUES ($1,'priya-shah','policy','priya-shah') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id)
         VALUES ($1,$2,1,'Acceptable use policy','Synthetic policy text','priya-shah')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_submissions (workspace_id,policy_id,revision,submitted_at,submitted_by_member_id,request_id)
         VALUES ($1,$2,1,'2026-12-01T10:00:00Z','priya-shah','submit')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    let unowned = seed::control(
        &pool,
        &workspace,
        "sofia-rossi",
        "Clean desk",
        ahead(today, 30),
    )
    .await;
    for (state, recorded_at) in [
        ("verified", "2026-11-20T08:00:00Z"),
        ("degraded", "2026-12-02T08:00:00Z"),
    ] {
        sqlx::query(
            "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
             VALUES ($1,'github',$2,$3::timestamptz)",
        )
        .bind(&workspace)
        .bind(state)
        .bind(recorded_at)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id,provider,state) VALUES ($1,'slack','verified')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("policy_approval", policy, 1),
            row("connector_attention", "github", 1)
        ]
    );
    let waiting = &body["groups"]["waiting"]["items"];
    assert_eq!(waiting[0]["primaryAction"], "review_policy");
    assert_eq!(waiting[0]["revision"], 1);
    assert_eq!(waiting[0]["waitingSince"], "2026-12-01");
    assert_eq!(waiting[1]["primaryAction"], "open_connection");
    assert_eq!(waiting[1]["title"], "GitHub");
    assert_eq!(waiting[1]["waitingSince"], "2026-12-02");
    assert_eq!(
        non_setup_rows(&body, "noDate"),
        [row("control_owner", unowned, 1)]
    );
    let control_owner_item = body["groups"]["noDate"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "control_owner")
        .unwrap();
    assert_eq!(control_owner_item["primaryAction"], "assign_owner");

    let (_, body) = call(&app, MY_WORK, Some(&sofia), None).await;
    assert_eq!(rows(&body, "waiting"), []);
    assert_eq!(rows(&body, "noDate"), []);

    // A reviewed revision, a healthy connection and an operator owner leave the queue.
    sqlx::query(
        "INSERT INTO program_policy_reviews (workspace_id,policy_id,revision,decision,reason,reviewed_by_member_id,request_id)
         VALUES ($1,$2,1,'approved','Reviewed','priya-shah','review')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO connector_health_events (workspace_id,provider,state) VALUES ($1,'github','verified')")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE program_controls SET owner_member_id='priya-shah' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(unowned)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(rows(&body, "waiting"), []);
    assert!(
        !rows(&body, "noDate")
            .iter()
            .any(|(kind, _, _)| kind == "control_owner")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_okta_connection_that_needs_attention_is_named_okta() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
         VALUES ($1,'okta','revoked','2026-12-02T08:00:00Z'::timestamptz)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [row("connector_attention", "okta", 1)]
    );
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["primaryAction"], "open_connection");
    assert_eq!(item["title"], "Okta");

    // Only workspace administration is asked for the connection.
    let marta = sign_in(&pool, &app, &workspace, "marta-ruiz", Role::Operator).await;
    set_presets(&pool, &workspace, "marta-ruiz", "compliance_manager").await;
    let (status, body) = call(&app, MY_WORK, Some(&marta), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(rows(&body, "waiting").is_empty(), "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rippling_connection_that_needs_attention_is_named_rippling() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
         VALUES ($1,'rippling','revoked','2026-12-02T08:00:00Z'::timestamptz)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [row("connector_attention", "rippling", 1)]
    );
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["primaryAction"], "open_connection");
    assert_eq!(item["title"], "Rippling");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_jumpcloud_connection_that_needs_attention_is_named_jumpcloud() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
         VALUES ($1,'jumpcloud','revoked','2026-12-02T08:00:00Z'::timestamptz)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [row("connector_attention", "jumpcloud", 1)]
    );
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["primaryAction"], "open_connection");
    assert_eq!(item["title"], "JumpCloud");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_knowbe4_connection_that_needs_attention_is_named_knowbe4() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
         VALUES ($1,'knowbe4','revoked','2026-12-09T08:00:00Z'::timestamptz)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [row("connector_attention", "knowbe4", 1)]
    );
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["primaryAction"], "open_connection");
    assert_eq!(item["title"], "KnowBe4");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_connector_failure_stays_followed_across_runs_of_its_rule_and_target() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let first = "2026-11-20T09:00:00Z";
    let second = "2026-11-25T09:00:00Z";

    // An exception approved on the first run covered the second when it arrived.
    let digest = seed::connector_run(&pool, &workspace, "Bucket A, run 1", "bucket-a", first).await;
    let approved = seed::propose(&pool, &workspace, "Bucket A, run 1", &digest, "marcus-lee").await;
    seed::approve(&pool, &workspace, approved).await;
    let covered =
        seed::connector_run(&pool, &workspace, "Bucket A, run 2", "bucket-a", second).await;
    sqlx::query(
        "INSERT INTO check_exception_coverage
            (workspace_id,check_id,exception_id,covered_check_id,rule_version,covered_evidence_revision_digest)
         VALUES ($1,'Bucket A, run 1',$2,'Bucket A, run 2','1',$3)",
    )
    .bind(&workspace)
    .bind(approved)
    .bind(&covered)
    .execute(&pool)
    .await
    .unwrap();

    // A remediation task opened on the first run follows every later failure of its subject.
    seed::connector_run(&pool, &workspace, "Bucket B, run 1", "bucket-b", first).await;
    seed::connector_run(&pool, &workspace, "Bucket B, run 2", "bucket-b", second).await;
    sqlx::query(
        "INSERT INTO remediation_tasks
            (workspace_id,source_kind,source_id,failure_check_id,first_failure_check_id,owner_member_id,
             opened_by,assigned_by,severity,default_due_on,due_on)
         VALUES ($1,'connector_check',connector_check_subject($1,'Bucket B, run 1'),'Bucket B, run 1',
                 'Bucket B, run 1','marcus-lee','marcus-lee','marcus-lee','high',DATE '2027-01-15',DATE '2027-01-15')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // An exception a reviewer can still decide on the first run blocks a proposal on the second.
    let digest = seed::connector_run(&pool, &workspace, "Bucket C, run 1", "bucket-c", first).await;
    let decidable =
        seed::propose(&pool, &workspace, "Bucket C, run 1", &digest, "marcus-lee").await;
    seed::connector_run(&pool, &workspace, "Bucket C, run 2", "bucket-c", second).await;

    // A proposal whose run's evidence has moved can no longer be decided, so it follows nothing.
    seed::connector_run(&pool, &workspace, "Bucket D, run 1", "bucket-d", first).await;
    let moved = format!("sha256:{}", "0".repeat(64));
    seed::propose(&pool, &workspace, "Bucket D, run 1", &moved, "marcus-lee").await;
    // So does one the member asking proposed and owns, though they are never asked to decide it.
    seed::connector_run(&pool, &workspace, "Bucket E, run 1", "bucket-e", first).await;
    seed::propose(&pool, &workspace, "Bucket E, run 1", &moved, "priya-shah").await;

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (mut waiting, decisions) = rows_and_decisions(&body, "waiting");
    waiting.sort();
    assert_eq!(
        waiting,
        [
            row("failed_check", "Bucket D, run 1", 1),
            row("failed_check", "Bucket E, run 1", 1)
        ]
    );
    // The proposal that can still be decided is the approver's to decide; the moved one is not.
    assert_eq!(decisions, [decidable.to_string()]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_current_revision_of_a_policy_in_use_waits_for_approval() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;

    let mut policies = Vec::new();
    for (title, revisions) in [("Acceptable use policy", 2), ("Clean desk policy", 1)] {
        let policy: i64 = sqlx::query_scalar(
            "INSERT INTO program_policies (workspace_id,created_by_member_id,request_id,owner_member_id)
             VALUES ($1,'priya-shah',$2,'priya-shah') RETURNING id",
        )
        .bind(&workspace)
        .bind(title)
        .fetch_one(&pool)
        .await
        .unwrap();
        for revision in 1..=revisions {
            sqlx::query(
                "INSERT INTO program_policy_revisions
                    (workspace_id,policy_id,revision,title,content,created_by_member_id,request_id)
                 VALUES ($1,$2,$3,$4,'Synthetic policy text','priya-shah',
                         CASE WHEN $3>1 THEN 'revise-'||$3 END)",
            )
            .bind(&workspace)
            .bind(policy)
            .bind(revision)
            .bind(title)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO program_policy_submissions
                    (workspace_id,policy_id,revision,submitted_at,submitted_by_member_id,request_id)
                 VALUES ($1,$2,$3,TIMESTAMPTZ '2026-12-01T10:00:00Z'+$3*interval '1 day','priya-shah',$4)",
            )
            .bind(&workspace)
            .bind(policy)
            .bind(revision)
            .bind(format!("submit-{revision}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        policies.push(policy);
    }
    // The second policy is retired while its only revision waits.
    sqlx::query(
        "UPDATE program_policies SET retired_at=statement_timestamp(),retired_by_member_id='priya-shah',
                retirement_request_id='retire'
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(policies[1])
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [row("policy_approval", policies[0], 1)]
    );
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["revision"], 2);
    assert_eq!(item["waitingSince"], "2026-12-03");
    assert_eq!(body["groups"]["waiting"]["total"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn work_whose_owner_left_or_lost_access_is_every_operators() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;
    let today = today(&pool).await;

    seed::remediation(
        &pool,
        &workspace,
        "Dependency review required",
        7,
        "marcus-lee",
    )
    .await;
    let expired = seed::exception(
        &pool,
        &workspace,
        "Log retention",
        8,
        "marcus-lee",
        "9 days",
        "-3 days",
    )
    .await;
    seed::approve(&pool, &workspace, expired).await;
    let control = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Access review",
        ahead(today, 90),
    )
    .await;
    let request = seed::evidence_request(
        &pool,
        &workspace,
        control,
        "sofia-rossi",
        "Upload the access review export",
        ahead(today, 20),
    )
    .await;

    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    let kinds = |body: &Value| -> Vec<String> {
        flat_without_setup(body)
            .into_iter()
            .map(|(_, kind, _)| kind)
            .collect()
    };
    assert_eq!(kinds(&body), ["control_review"]);
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(kinds(&body), ["expired_exception", "remediation_task"]);

    // Marcus is no longer an operator and Sofia left: someone with access is still asked.
    sqlx::query("UPDATE workspace_members SET role='participant' WHERE workspace_id=$1 AND member_id='marcus-lee'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id=$1 AND member_id='sofia-rossi'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        flat_without_setup(&body),
        [
            entry("overdue", "expired_exception", "Log retention"),
            entry("upcoming", "evidence_request", "Access review"),
            entry("upcoming", "control_review", "Access review"),
            entry("noDate", "remediation_task", "Dependency review required"),
        ]
    );
    let orphaned = &body["groups"]["upcoming"]["items"][0];
    assert_eq!(orphaned["id"], json!(request.to_string()));
    assert_eq!(orphaned["primaryAction"], "assign_owner");
    assert_eq!(orphaned["parentId"], json!(control.to_string()));
}

/// Gives an internal member these presets, as "Change presets" does.
async fn set_presets(pool: &PgPool, workspace: &str, member: &str, presets: &str) {
    sqlx::query(
        "UPDATE workspace_members SET presets = string_to_array($3, ',')::member_preset[]
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn work_whose_owner_lost_the_capability_for_it_goes_only_to_members_who_hold_it() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let cara = sign_in(&pool, &app, &workspace, "cara-diaz", Role::Operator).await;
    let omar = sign_in(&pool, &app, &workspace, "omar-haddad", Role::Operator).await;
    let dan = sign_in(&pool, &app, &workspace, "dan-okafor", Role::Operator).await;
    set_presets(&pool, &workspace, "omar-haddad", "control_owner").await;
    set_presets(&pool, &workspace, "dan-okafor", "contributor").await;
    let today = today(&pool).await;

    seed::remediation(
        &pool,
        &workspace,
        "Dependency review required",
        7,
        "marcus-lee",
    )
    .await;
    let expired = seed::exception(
        &pool,
        &workspace,
        "Log retention",
        8,
        "marcus-lee",
        "9 days",
        "-3 days",
    )
    .await;
    seed::approve(&pool, &workspace, expired).await;
    let control = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Access review",
        ahead(today, 90),
    )
    .await;
    let request = seed::evidence_request(
        &pool,
        &workspace,
        control,
        "cara-diaz",
        "Upload the access review export",
        ahead(today, 20),
    )
    .await;
    let kinds = |body: &Value| -> Vec<String> {
        flat_without_setup(body)
            .into_iter()
            .map(|(_, kind, _)| kind)
            .collect()
    };
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(kinds(&body), ["expired_exception", "remediation_task"]);
    let (_, body) = call(&app, MY_WORK, Some(&cara), None).await;
    assert_eq!(kinds(&body), ["evidence_request"]);

    // Marcus and Cara stay operators but keep only workspace administration: Marcus may no longer
    // follow up an exception or do a remediation task, and Cara may no longer be asked for evidence.
    set_presets(&pool, &workspace, "marcus-lee", "administrator").await;
    set_presets(&pool, &workspace, "cara-diaz", "administrator").await;
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        flat_without_setup(&body),
        [
            entry("overdue", "expired_exception", "Log retention"),
            entry("upcoming", "evidence_request", "Access review"),
            entry("upcoming", "control_review", "Access review"),
            entry("noDate", "remediation_task", "Dependency review required"),
        ]
    );
    let orphaned = &body["groups"]["upcoming"]["items"][0];
    assert_eq!(orphaned["id"], json!(request.to_string()));
    assert_eq!(orphaned["primaryAction"], "assign_owner");
    let orphaned_remediation = body["groups"]["noDate"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "remediation_task")
        .unwrap();
    assert_eq!(orphaned_remediation["primaryAction"], "assign_owner");
    // Two sources ask Priya for evidence requests, remediation tasks, and setup steps; each kind
    // is named once.
    let asked: Vec<&str> = body["asked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|kind| kind.as_str().unwrap())
        .collect();
    for kind in ["evidence_request", "remediation_task", "setup_step"] {
        assert_eq!(
            asked.iter().filter(|asked| **asked == kind).count(),
            1,
            "{asked:?}"
        );
    }

    // Members who may not reassign the work are not asked for it, nor are its former owners.
    // Administrators still see only their own connector setup step; non-admin presets see nothing.
    for (name, member, has_connector_setup) in [
        ("marcus-lee", &marcus, true),
        ("cara-diaz", &cara, true),
        ("omar-haddad", &omar, false),
        ("dan-okafor", &dan, false),
    ] {
        let (status, body) = call(&app, MY_WORK, Some(member), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(flat_without_setup(&body), [], "{name}");
        if !has_connector_setup {
            assert_eq!(flat(&body), [], "{name}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_risk_without_an_operator_owner_is_every_operators_to_assign() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;

    // The latest revision names the owner: Sofia is no operator, and a revision moves a risk either way.
    seed::risk(&pool, &workspace, "priya-shah", "Phishing").await;
    seed::risk(&pool, &workspace, "sofia-rossi", "Unpatched laptops").await;
    seed::risk(&pool, &workspace, "former-member", "Supplier outage").await;
    let moved_to_operator = seed::risk(&pool, &workspace, "sofia-rossi", "Data loss").await;
    seed::revise_risk(&pool, &workspace, moved_to_operator, 2, "marcus-lee").await;
    let moved_away = seed::risk(&pool, &workspace, "priya-shah", "Insider misuse").await;
    seed::revise_risk(&pool, &workspace, moved_away, 2, "sofia-rossi").await;

    // The risks asked for, as (title, revision, action) by title: ids sort as text, so the order is not the test's.
    let asked = |body: &Value| -> Vec<(String, i64, String)> {
        let mut asked: Vec<_> = body["groups"]["noDate"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["kind"] == "risk_owner")
            .map(|item| {
                (
                    item["title"].as_str().unwrap().to_owned(),
                    item["revision"].as_i64().unwrap(),
                    item["primaryAction"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        asked.sort();
        asked
    };
    let ask = |title: &str, revision: i64| (title.to_owned(), revision, "assign_owner".to_owned());
    for operator in [&priya, &marcus] {
        let (status, body) = call(&app, MY_WORK, Some(operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            asked(&body),
            [
                ask("Insider misuse", 2),
                ask("Supplier outage", 1),
                ask("Unpatched laptops", 1),
            ]
        );
    }
    let (_, body) = call(&app, MY_WORK, Some(&sofia), None).await;
    assert_eq!(asked(&body), []);

    // A demoted owner's risks join the list for the operators who remain.
    sqlx::query("UPDATE workspace_members SET role='reviewer' WHERE workspace_id=$1 AND member_id='priya-shah'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(
        asked(&body),
        [
            ask("Insider misuse", 2),
            ask("Phishing", 1),
            ask("Supplier outage", 1),
            ask("Unpatched laptops", 1),
        ]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_revoked_connection_waits_on_every_operator_until_it_is_verified_again() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;

    // Each connection's latest event decides: Azure and 1Password are revoked, Slack was verified
    // and then revoked, BambooHR is degraded, Deel is revoked, AWS was revoked and then verified
    // again, and Google Workspace was never set up.
    for (provider, state, recorded_at) in [
        ("azure", "revoked", "2026-12-01T08:00:00Z"),
        ("slack", "verified", "2026-11-20T08:00:00Z"),
        ("slack", "revoked", "2026-12-02T08:00:00Z"),
        ("onepassword", "revoked", "2026-12-03T08:00:00Z"),
        ("bamboohr", "degraded", "2026-12-03T08:00:00Z"),
        ("deel", "revoked", "2026-12-04T08:00:00Z"),
        ("aws", "revoked", "2026-11-25T08:00:00Z"),
        ("aws", "verified", "2026-11-26T08:00:00Z"),
        ("google_workspace", "not_configured", "2026-11-20T08:00:00Z"),
    ] {
        sqlx::query(
            "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
             VALUES ($1,$2,$3,$4::timestamptz)",
        )
        .bind(&workspace)
        .bind(provider)
        .bind(state)
        .bind(recorded_at)
        .execute(&pool)
        .await
        .unwrap();
    }

    for operator in [&priya, &marcus] {
        let (status, body) = call(&app, MY_WORK, Some(operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            rows(&body, "waiting"),
            [
                row("connector_attention", "azure", 1),
                row("connector_attention", "slack", 1),
                row("connector_attention", "bamboohr", 1),
                row("connector_attention", "onepassword", 1),
                row("connector_attention", "deel", 1),
            ]
        );
        let waiting = &body["groups"]["waiting"]["items"];
        assert_eq!(waiting[0]["title"], "Azure");
        assert_eq!(waiting[0]["primaryAction"], "open_connection");
        assert_eq!(waiting[0]["waitingSince"], "2026-12-01");
        assert_eq!(waiting[1]["title"], "Slack");
        assert_eq!(waiting[1]["waitingSince"], "2026-12-02");
        assert_eq!(waiting[2]["title"], "BambooHR");
        assert_eq!(waiting[2]["waitingSince"], "2026-12-03");
        assert_eq!(waiting[3]["title"], "1Password");
        assert_eq!(waiting[3]["primaryAction"], "open_connection");
        assert_eq!(waiting[3]["waitingSince"], "2026-12-03");
        assert_eq!(waiting[4]["title"], "Deel");
        assert_eq!(waiting[4]["waitingSince"], "2026-12-04");
    }
    let (_, body) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(rows(&body, "waiting"), []);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_failed_pull_request_approval_stays_in_my_work_when_a_later_pull_request_is_checked() {
    use std::num::NonZeroU64;

    use crate::{
        github_approval::ApprovalSnapshot,
        github_store,
        github_tests::rules::BRANCH_PROTECTED,
        github_transport::{Capture, Repository},
    };

    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;

    let snapshot = |approved_sha: &str, dismissal_complete: bool| -> ApprovalSnapshot {
        serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": "2026-11-28T09:00:00Z",
            "headSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "reviewsComplete": true,
            "dismissalHistoryComplete": dismissal_complete,
            "reviews": [{
                "id": 11,
                "reviewerId": 2,
                "reviewerLogin": "octocat",
                "submittedAt": "2026-11-28T08:30:00Z",
                "state": "approved",
                "commitSha": approved_sha
            }],
            "dismissals": if dismissal_complete { json!([]) } else { Value::Null }
        }))
        .unwrap()
    };
    let failed_snapshot = || snapshot("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true);
    let insufficient_snapshot = || snapshot("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false);
    let passed_snapshot = || snapshot("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true);

    let capture_pr = |repo_owner: &'static str,
                      repo_name: &'static str,
                      repo_id: Option<u64>,
                      number: u64,
                      snap: ApprovalSnapshot,
                      checked_at: &'static str| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            let stored = github_store::store_capture(
                &mut tx,
                None,
                &workspace,
                &Repository {
                    owner: repo_owner,
                    name: repo_name,
                },
                NonZeroU64::new(number).unwrap(),
                Capture {
                    repository_id: repo_id.and_then(NonZeroU64::new),
                    snapshot: snap,
                    review_failure: None,
                    dismissal_failure: None,
                },
            )
            .await
            .unwrap();
            sqlx::query(
                "UPDATE checks SET checked_at = $3::timestamptz
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&workspace)
            .bind(&stored.check_id)
            .bind(checked_at)
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            stored.check_id
        }
    };

    // PR #102 fails, then PR #103 on the same repository records insufficient evidence.
    let pr_102 = capture_pr(
        "northwind",
        "payments-api",
        Some(77),
        102,
        failed_snapshot(),
        "2026-11-28T10:00:00Z",
    )
    .await;
    let pr_103 = capture_pr(
        "northwind",
        "payments-api",
        Some(77),
        103,
        insufficient_snapshot(),
        "2026-11-28T11:00:00Z",
    )
    .await;

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("failed_check", &pr_102, 1),
            row("insufficient_evidence", &pr_103, 1),
        ]
    );

    // A later passing PR #104 on the same repository keeps both PR #102 and PR #103 in My work.
    capture_pr(
        "northwind",
        "payments-api",
        Some(77),
        104,
        passed_snapshot(),
        "2026-11-28T12:00:00Z",
    )
    .await;
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("failed_check", &pr_102, 1),
            row("insufficient_evidence", &pr_103, 1),
        ]
    );

    // A later passing capture of PR #103 itself (even after a repository rename keeping the same
    // repository ID) clears PR #103 from My work while leaving PR #102 listed.
    capture_pr(
        "northwind",
        "payments-core",
        Some(77),
        103,
        passed_snapshot(),
        "2026-11-28T13:00:00Z",
    )
    .await;
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(rows(&body, "waiting"), [row("failed_check", &pr_102, 1)]);

    // Captures without a numeric repository ID (such as the approval example) also stay separate
    // per pull request on the same repository slug.
    let example_102 = capture_pr(
        "example",
        "approval-demo",
        None,
        102,
        failed_snapshot(),
        "2026-11-29T10:00:00Z",
    )
    .await;
    let example_103 = capture_pr(
        "example",
        "approval-demo",
        None,
        103,
        insufficient_snapshot(),
        "2026-11-29T11:00:00Z",
    )
    .await;
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("failed_check", &pr_102, 1),
            row("failed_check", &example_102, 1),
            row("insufficient_evidence", &example_103, 1),
        ]
    );

    // Per-repository GitHub rules keep newest-result-per-target grouping: a later passing run on
    // the same repository clears the earlier failed run.
    super::github_installation::record_github_check(
        &pool,
        &workspace,
        "branch-protected-fail",
        BRANCH_PROTECTED,
        "77",
        "northwind/payments-core",
        "failed",
        "2026-11-28T10:00:00Z",
        None,
    )
    .await;
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        rows(&body, "waiting").contains(&row("failed_check", "branch-protected-fail", 1)),
        "{body}"
    );

    super::github_installation::record_github_check(
        &pool,
        &workspace,
        "branch-protected-pass",
        BRANCH_PROTECTED,
        "77",
        "northwind/payments-core",
        "passed",
        "2026-11-28T14:00:00Z",
        None,
    )
    .await;
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("failed_check", &pr_102, 1),
            row("failed_check", &example_102, 1),
            row("insufficient_evidence", &example_103, 1),
        ]
    );
}
