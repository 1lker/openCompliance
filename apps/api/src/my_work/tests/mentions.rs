use serde_json::Value;

use super::*;

const COMMENTS: &str = "/api/comments";

async fn sign_in_with(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    cookie
}

fn thread_path(kind: &str, id: &str) -> String {
    format!("{COMMENTS}?recordKind={kind}&recordId={id}")
}

fn mentions(body: &Value) -> Vec<(String, String, String)> {
    flat(body)
        .into_iter()
        .filter(|(_, kind, _)| kind == "mention")
        .collect()
}

fn mention_items(body: &Value) -> Vec<Value> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| body["groups"][group]["items"].as_array().unwrap().clone())
    .filter(|item| item["kind"] == "mention")
    .collect()
}

fn member_ids(people: &Value) -> Vec<String> {
    let mut ids: Vec<String> = people
        .as_array()
        .unwrap()
        .iter()
        .map(|person| person["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_mention_on_a_record_asks_the_member_until_they_reply_or_mark_it_done() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let owner = sign_in_with(&pool, &app, &workspace, "owner", &[Preset::ControlOwner]).await;
    let contributor = sign_in_with(
        &pool,
        &app,
        &workspace,
        "contributor",
        &[Preset::Contributor],
    )
    .await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "manager", Role::Operator).await;

    let (status, control) = call(
        &app,
        "/api/controls",
        Some(&manager),
        Some(json!({
            "workspaceId":workspace,"memberId":"manager","requestId":"mention-control",
            "title":"Change approval","objective":"Require independent approval before release.",
            "scope":"Production releases","ownerMemberId":"owner","applicability":"applicable",
            "nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();
    let path = thread_path("control", &control_id);

    // Who may read the record may comment; everyone else sees nothing. A reviewer reads no
    // control, so no control's comments either.
    for cookie in [&reviewer, &contributor] {
        assert_eq!(
            call(&app, &path, Some(cookie), None).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
    }
    assert_eq!(
        call(&app, &path, Some(&foreign), None).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    assert_eq!(
        call(
            &app,
            &thread_path("task", &control_id),
            Some(&manager),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, thread) = call(&app, &path, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    assert_eq!(thread["total"], 0);
    assert_eq!(thread["record"]["title"], "Change approval");
    assert_eq!(member_ids(&thread["mentionable"]), ["owner"]);

    let comment = |request: &str, member: &str, body: &str, mentions: &[&str]| {
        json!({
            "workspaceId":workspace,"memberId":member,"requestId":request,
            "recordKind":"control","recordId":control_id,"body":body,
            "mentionMemberIds":mentions
        })
    };
    // A mention of a member who may not read the record is refused, not saved.
    assert_eq!(
        call(
            &app,
            COMMENTS,
            Some(&manager),
            Some(comment(
                "c-0",
                "manager",
                "@contributor look",
                &["contributor"]
            ))
        )
        .await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"mention_not_readable"})
        )
    );
    assert_eq!(
        call(
            &app,
            COMMENTS,
            Some(&manager),
            Some(comment("c-blank", "manager", "   ", &[]))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let first = comment(
        "c-1",
        "manager",
        "@owner can you attach the release log?",
        &["owner", "owner", "manager"],
    );
    let (status, created) = call(&app, COMMENTS, Some(&manager), Some(first.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(member_ids(&created["mentions"]), ["owner"]);
    assert_eq!(created["mentionOpen"], false);
    // A retry answers the saved comment; the same request ID with other content is refused.
    let (status, replayed) = call(&app, COMMENTS, Some(&manager), Some(first)).await;
    assert_eq!((status, &replayed), (StatusCode::OK, &created));
    assert_eq!(
        call(
            &app,
            COMMENTS,
            Some(&manager),
            Some(comment("c-1", "manager", "Something else", &[]))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // The mention asks the owner in My work, and only the owner.
    let (status, work) = call(&app, MY_WORK, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    assert_eq!(
        mentions(&work),
        [entry("waiting", "mention", "Change approval")]
    );
    let item = &mention_items(&work)[0];
    assert_eq!(item["parentId"], format!("control:{control_id}"));
    assert!(
        item["detail"]
            .as_str()
            .unwrap()
            .contains("can you attach the release log?"),
        "{item}"
    );
    let (_, manager_work) = call(&app, MY_WORK, Some(&manager), None).await;
    assert!(mentions(&manager_work).is_empty());
    let (_, owner_thread) = call(&app, &path, Some(&owner), None).await;
    assert_eq!(owner_thread["threads"][0]["comment"]["mentionOpen"], true);

    // Replying on the record answers the mention.
    let (status, reply) = call(
        &app,
        COMMENTS,
        Some(&owner),
        Some(comment("c-2", "owner", "Attached it.", &[])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    let (_, work) = call(&app, MY_WORK, Some(&owner), None).await;
    assert!(mentions(&work).is_empty(), "{work}");

    // Marking a mention done answers it too; only the mentioned member may.
    let (_, second) = call(
        &app,
        COMMENTS,
        Some(&manager),
        Some(comment(
            "c-3",
            "manager",
            "@owner thanks, one more",
            &["owner"],
        )),
    )
    .await;
    let second_id = second["id"].as_str().unwrap();
    let done_path = format!("{COMMENTS}/{second_id}/done");
    assert_eq!(
        call(
            &app,
            &done_path,
            Some(&manager),
            Some(json!({"workspaceId":workspace,"memberId":"manager"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (_, work) = call(&app, MY_WORK, Some(&owner), None).await;
    assert_eq!(mentions(&work).len(), 1);
    let (status, marked) = call(
        &app,
        &done_path,
        Some(&owner),
        Some(json!({"workspaceId":workspace,"memberId":"owner"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{marked}");
    assert_eq!(marked["mentionOpen"], false);
    let (_, work) = call(&app, MY_WORK, Some(&owner), None).await;
    assert!(mentions(&work).is_empty(), "{work}");

    // Each comment opens a thread; threads read newest first, with the count of every comment.
    let (_, thread) = call(&app, &path, Some(&owner), None).await;
    assert_eq!(thread["total"], 3);
    assert_eq!(thread["openThreads"], 3);
    let bodies: Vec<&str> = thread["threads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|thread| thread["comment"]["body"].as_str().unwrap())
        .collect();
    assert_eq!(
        bodies,
        [
            "@owner thanks, one more",
            "Attached it.",
            "@owner can you attach the release log?"
        ]
    );
}

/// The open thread counts of `kind` that `cookie`'s member reads, as `(record ID, open threads)`.
async fn open_counts(app: &Router, cookie: &str, kind: &str) -> Vec<(String, i64)> {
    let (status, body) = call(
        app,
        &format!("{COMMENTS}/open-threads?recordKind={kind}"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut counts: Vec<(String, i64)> = body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            (
                record["recordId"].as_str().unwrap().to_owned(),
                record["openThreads"].as_i64().unwrap(),
            )
        })
        .collect();
    counts.sort();
    counts
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn open_thread_counts_cover_only_the_records_the_member_reads() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let sofia = sign_in(&pool, &app, &workspace, "sofia", Role::Participant).await;
    let omar = sign_in(&pool, &app, &workspace, "omar", Role::Participant).await;
    let due = NaiveDate::from_ymd_opt(2027, 3, 1).unwrap();

    let control = seed::control(&pool, &workspace, "manager", "Change approval", due).await;
    let risk = seed::risk(&pool, &workspace, "manager", "Payments outage").await;
    let policy: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id,created_by_member_id,request_id,owner_member_id)
         VALUES ($1,'manager','policy','manager') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id)
         VALUES ($1,$2,1,'Acceptable use policy','Synthetic policy text','manager')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    let sofias =
        seed::evidence_request(&pool, &workspace, control, "sofia", "Release log", due).await;
    let omars =
        seed::evidence_request(&pool, &workspace, control, "omar", "Access review", due).await;

    let records = [
        ("control", control),
        ("policy", policy),
        ("risk", risk),
        ("evidence_request", sofias),
        ("evidence_request", omars),
    ];
    for (index, (kind, id)) in records.into_iter().enumerate() {
        let (status, created) = call(
            &app,
            COMMENTS,
            Some(&manager),
            Some(json!({
                "workspaceId":workspace,"memberId":"manager","requestId":format!("open-{index}"),
                "recordKind":kind,"recordId":id.to_string(),"body":"Is this current?",
                "mentionMemberIds":[]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{kind} {created}");
    }
    let one = |id: i64| (id.to_string(), 1);

    // The operator reads every record, so every open thread counts.
    assert_eq!(open_counts(&app, &manager, "control").await, [one(control)]);
    assert_eq!(open_counts(&app, &manager, "policy").await, [one(policy)]);
    assert_eq!(open_counts(&app, &manager, "risk").await, [one(risk)]);
    let mut both = vec![one(sofias), one(omars)];
    both.sort();
    assert_eq!(open_counts(&app, &manager, "evidence_request").await, both);

    // A reviewer reads none of these records, so none of their threads.
    for kind in ["control", "policy", "risk", "evidence_request"] {
        assert!(
            open_counts(&app, &reviewer, kind).await.is_empty(),
            "{kind}"
        );
    }

    // A participant counts only the threads on the evidence requests assigned to them.
    assert_eq!(
        open_counts(&app, &sofia, "evidence_request").await,
        [one(sofias)]
    );
    assert_eq!(
        open_counts(&app, &omar, "evidence_request").await,
        [one(omars)]
    );
}
