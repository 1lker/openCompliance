use std::time::Duration;

use super::*;
use crate::{
    capabilities::Preset,
    notifications::config::{Config, Webhook},
};

const COMMENTS: &str = "/api/comments";

/// A server that queues mention notifications to a webhook; nothing in these tests sends them.
fn app_with_notifications(pool: &PgPool, workspace: &str) -> Router {
    app(pool, Some(workspace)).layer(Extension(Arc::new(Config {
        smtp: None,
        webhook: Some(Webhook {
            url: "http://127.0.0.1:9/hook".parse().unwrap(),
            secret: b"synthetic-webhook-secret-of-32-bytes-or-more".to_vec(),
        }),
        public_origin: ORIGIN.into(),
        due_soon_days: None,
        digest_hour_utc: 0,
        max_attempts: 1,
        retry_after: Duration::ZERO,
    })))
}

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

fn thread_path(rule: &str) -> String {
    format!("{COMMENTS}?recordKind=test&recordId={rule}")
}

fn comment(workspace: &str, member: &str, request: &str, body: &str, extra: Value) -> Value {
    let mut comment = json!({
        "workspaceId":workspace,"memberId":member,"requestId":request,
        "recordKind":"test","recordId":GITHUB,"body":body,"mentionMemberIds":[]
    });
    comment
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    comment
}

fn ids(people: &Value) -> Vec<&str> {
    let mut ids: Vec<&str> = people
        .as_array()
        .unwrap()
        .iter()
        .map(|person| person["id"].as_str().unwrap())
        .collect();
    ids.sort();
    ids
}

fn mention_parents(work: &Value) -> Vec<String> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
    .filter(|item| item["kind"] == "mention")
    .map(|item| item["parentId"].as_str().unwrap().to_owned())
    .collect()
}

async fn open_thread_counts(app: &Router, cookie: &str) -> Value {
    let (status, counts) = get(
        app,
        &format!("{COMMENTS}/open-threads?recordKind=test"),
        cookie,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{counts}");
    counts["records"].clone()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn comments_on_a_test_follow_who_reads_it_and_a_mention_links_to_the_test() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = app_with_notifications(&pool, &workspace);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let owner = sign_in_with(&pool, &app, &workspace, "owner", &[Preset::ControlOwner]).await;
    let contributor = sign_in_with(
        &pool,
        &app,
        &workspace,
        "contributor",
        &[Preset::Contributor],
    )
    .await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let path = thread_path(GITHUB);
    let not_found = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));

    // Who may read the test reads its comments; everyone else reads nothing.
    assert_eq!(get(&app, &path, &tester).await.0, StatusCode::FORBIDDEN);
    for cookie in [&contributor, &participant, &reviewer] {
        assert_eq!(get(&app, &path, cookie).await, not_found);
    }
    assert_eq!(
        get(&app, &thread_path("unknown.rule"), &operator).await,
        not_found
    );
    assert_eq!(
        get(&app, &thread_path("not%20a%20rule"), &operator).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, thread) = get(&app, &path, &operator).await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    assert_eq!(thread["record"]["kind"], "test");
    assert_eq!(thread["record"]["id"], GITHUB);
    assert_eq!(
        thread["record"]["title"],
        find(SHIPPED, GITHUB).unwrap().rule.title
    );
    assert_eq!(thread["canComment"], true);
    assert_eq!(ids(&thread["mentionable"]), ["owner"]);

    // A mention of a member who may not read the test is refused.
    assert_eq!(
        post(
            &app,
            COMMENTS,
            &operator,
            comment(
                &workspace,
                "operator",
                "t-0",
                "@contributor look",
                json!({"mentionMemberIds":["contributor"]})
            ),
        )
        .await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"mention_not_readable"})
        )
    );
    let body = "@owner the last run missed two merges";
    let (status, created) = post(
        &app,
        COMMENTS,
        &operator,
        comment(
            &workspace,
            "operator",
            "t-1",
            body,
            json!({"mentionMemberIds":["owner"]}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let comment_id = created["id"].as_str().unwrap().to_owned();

    // The mentioned member is asked in My work and gets a mention that links to the test's
    // comments, without the comment's text.
    let (status, work) = get(&app, "/api/my-work", &owner).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    assert_eq!(mention_parents(&work), [format!("test:{GITHUB}")]);
    let messages: Vec<Value> = sqlx::query_scalar(
        "SELECT message FROM notification_deliveries
         WHERE workspace_id = $1 AND recipient_member_id = 'owner' AND event = 'mention'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert_eq!(
        messages[0]["linkPath"],
        format!("/tests?rule={GITHUB}&tab=comments")
    );
    assert_eq!(messages[0]["recordKind"], "test");
    assert!(!messages[0].to_string().contains("missed two merges"));

    // A reviewer reads a test one shared result at a time, while its comments cover the whole
    // rule: even with a result of the test shared with them in an open engagement, its comments
    // read like a missing record, and they take no part.
    let check = record_github(
        &pool,
        &workspace,
        1,
        "2026-11-18T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    select_for_reviewer(&pool, &workspace, "reviewer", &check).await;
    assert_eq!(get(&app, &path, &reviewer).await, not_found);
    let (status, _) = post(
        &app,
        COMMENTS,
        &reviewer,
        comment(&workspace, "reviewer", "t-2", "Noted", json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let resolve = format!("{COMMENTS}/{comment_id}/resolve");
    let (status, _) = post(
        &app,
        &resolve,
        &reviewer,
        json!({"workspaceId":workspace,"memberId":"reviewer"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(open_thread_counts(&app, &reviewer).await, json!([]));
    assert_eq!(
        open_thread_counts(&app, &operator).await,
        json!([{"recordId":GITHUB,"openThreads":1}])
    );

    // Another workspace has its own discussion of the test, and this workspace's comment reads
    // there exactly like one that does not exist.
    let (status, theirs) = get(&app, &path, &foreign).await;
    assert_eq!(status, StatusCode::OK, "{theirs}");
    assert_eq!(theirs["total"], 0);
    assert_eq!(open_thread_counts(&app, &foreign).await, json!([]));
    let change = json!({"workspaceId":foreign_workspace,"memberId":"operator"});
    let missing = post(
        &app,
        &format!("{COMMENTS}/999999999999/resolve"),
        &foreign,
        change.clone(),
    )
    .await;
    assert_eq!(missing, not_found);
    assert_eq!(post(&app, &resolve, &foreign, change).await, missing);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_resolved_thread_stays_readable_names_who_resolved_it_and_leaves_the_open_count() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let owner = sign_in_with(&pool, &app, &workspace, "owner", &[Preset::ControlOwner]).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'owner', 'Ayse Kaya')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let path = thread_path(GITHUB);
    let say = |cookie: &str, member: &str, request: &str, body: &str, extra: Value| {
        let app = app.clone();
        let cookie = cookie.to_owned();
        let body = comment(&workspace, member, request, body, extra);
        async move {
            let (status, created) = post(&app, COMMENTS, &cookie, body).await;
            (status, created)
        }
    };

    let (status, first) = say(
        &operator,
        "operator",
        "r-1",
        "Why did this fail?",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_id = first["id"].as_str().unwrap().to_owned();
    let (status, reply) = say(
        &owner,
        "owner",
        "r-2",
        "A merge skipped review.",
        json!({"replyToId":first_id}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert_eq!(reply["replyToId"], first_id.as_str());
    let reply_id = reply["id"].as_str().unwrap().to_owned();
    let (status, second) = say(
        &operator,
        "operator",
        "r-3",
        "@owner can you add the exception?",
        json!({"mentionMemberIds":["owner"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let second_id = second["id"].as_str().unwrap().to_owned();
    // A reply answers a thread on the same record, never a reply or another record's thread.
    for (request, reply_to, record) in [
        ("r-4", reply_id.as_str(), GITHUB),
        ("r-5", first_id.as_str(), GOOGLE),
    ] {
        let mut body = comment(
            &workspace,
            "owner",
            request,
            "Elsewhere",
            json!({"replyToId":reply_to}),
        );
        body["recordId"] = json!(record);
        assert_eq!(
            post(&app, COMMENTS, &owner, body).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
    }

    let (status, thread) = get(&app, &path, &owner).await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    assert_eq!(thread["total"], 3);
    assert_eq!(thread["openThreads"], 2);
    let threads = thread["threads"].as_array().unwrap();
    assert_eq!(threads.len(), 2);
    assert_eq!(threads[0]["comment"]["id"], second_id.as_str());
    assert_eq!(threads[0]["comment"]["mentionOpen"], true);
    assert_eq!(threads[1]["comment"]["id"], first_id.as_str());
    assert_eq!(threads[1]["replies"][0]["id"], reply_id.as_str());
    assert_eq!(threads[1]["resolution"], Value::Null);
    assert_eq!(
        open_thread_counts(&app, &owner).await,
        json!([{"recordId":GITHUB,"openThreads":2}])
    );
    let (_, work) = get(&app, "/api/my-work", &owner).await;
    assert_eq!(mention_parents(&work), [format!("test:{GITHUB}")]);

    // A member who takes part resolves the thread: it stays readable and names who resolved it
    // and when; its mention no longer asks, and it takes no reply until it is reopened.
    let change = |member: &str| json!({"workspaceId":workspace,"memberId":member});
    assert_eq!(
        post(
            &app,
            &format!("{COMMENTS}/{reply_id}/resolve"),
            &owner,
            change("owner")
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let resolve = format!("{COMMENTS}/{second_id}/resolve");
    let (status, resolved) = post(&app, &resolve, &owner, change("owner")).await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    assert_eq!(resolved["resolution"]["by"]["id"], "owner");
    assert_eq!(resolved["resolution"]["by"]["displayName"], "Ayse Kaya");
    assert!(resolved["resolution"]["at"].is_string(), "{resolved}");
    assert_eq!(resolved["comment"]["mentionOpen"], false);
    let (status, again) = post(&app, &resolve, &operator, change("operator")).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["resolution"], resolved["resolution"]);
    let (_, thread) = get(&app, &path, &operator).await;
    assert_eq!(thread["total"], 3);
    assert_eq!(thread["openThreads"], 1);
    assert_eq!(thread["threads"][0]["resolution"], resolved["resolution"]);
    assert_eq!(
        thread["threads"][0]["comment"]["body"],
        "@owner can you add the exception?"
    );
    assert_eq!(
        open_thread_counts(&app, &operator).await,
        json!([{"recordId":GITHUB,"openThreads":1}])
    );
    let (_, work) = get(&app, "/api/my-work", &owner).await;
    assert!(mention_parents(&work).is_empty(), "{work}");
    assert_eq!(
        say(
            &owner,
            "owner",
            "r-6",
            "Added it.",
            json!({"replyToId":second_id})
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"comment_thread_resolved"})
        )
    );

    // Reopening brings the thread, and the mention nobody answered, back.
    let (status, reopened) = post(
        &app,
        &format!("{COMMENTS}/{second_id}/reopen"),
        &operator,
        change("operator"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reopened}");
    assert_eq!(reopened["resolution"], Value::Null);
    assert_eq!(
        open_thread_counts(&app, &operator).await,
        json!([{"recordId":GITHUB,"openThreads":2}])
    );
    let (_, work) = get(&app, "/api/my-work", &owner).await;
    assert_eq!(mention_parents(&work), [format!("test:{GITHUB}")]);

    // Adding, resolving and reopening are workspace activity on the test, without the text.
    let (status, activity) = get(
        &app,
        &format!("/api/workspace/activity?recordType=test&recordId={GITHUB}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events: Vec<(&str, &str)> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["kind"].as_str().unwrap(),
                event["recordComment"]["commentId"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        events,
        [
            ("record_comment_thread_reopened", second_id.as_str()),
            ("record_comment_thread_resolved", second_id.as_str()),
            ("record_comment_added", second_id.as_str()),
            ("record_comment_added", reply_id.as_str()),
            ("record_comment_added", first_id.as_str()),
        ]
    );
    let first_event = &activity["events"][0];
    assert_eq!(first_event["recordComment"]["recordKind"], "test");
    assert_eq!(first_event["recordComment"]["recordId"], GITHUB);
    assert_eq!(
        first_event["recordComment"]["recordTitle"],
        find(SHIPPED, GITHUB).unwrap().rule.title
    );
    assert!(
        !activity.to_string().contains("can you add the exception"),
        "{activity}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_author_edits_and_deletes_a_comment_and_a_deleted_one_keeps_its_replies() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let owner = sign_in_with(&pool, &app, &workspace, "owner", &[Preset::ControlOwner]).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let path = thread_path(GITHUB);
    let say = |cookie: &str, member: &str, request: &str, body: &str, extra: Value| {
        let app = app.clone();
        let cookie = cookie.to_owned();
        let body = comment(&workspace, member, request, body, extra);
        async move { post(&app, COMMENTS, &cookie, body).await }
    };
    let edit = |id: &str, member: &str, body: &str| {
        (
            format!("{COMMENTS}/{id}/edit"),
            json!({"workspaceId":workspace,"memberId":member,"body":body}),
        )
    };
    let delete = |id: &str, member: &str| {
        (
            format!("{COMMENTS}/{id}/delete"),
            json!({"workspaceId":workspace,"memberId":member}),
        )
    };
    let not_found = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));

    let (status, first) = say(
        &operator,
        "operator",
        "e-1",
        "@owner Why did this fail?",
        json!({"mentionMemberIds":["owner"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["editedAt"], Value::Null);
    assert_eq!(first["deleted"], false);
    let first_id = first["id"].as_str().unwrap().to_owned();
    let (status, reply) = say(
        &owner,
        "owner",
        "e-2",
        "A merge skipped review.",
        json!({"replyToId":first_id}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    let reply_id = reply["id"].as_str().unwrap().to_owned();
    let (status, lone) = say(&owner, "owner", "e-3", "Looking now.", json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{lone}");
    let lone_id = lone["id"].as_str().unwrap().to_owned();

    // Another member, and a member of another workspace, read the comment as missing.
    let (to, body) = edit(&first_id, "owner", "Rewritten");
    assert_eq!(post(&app, &to, &owner, body).await, not_found);
    let (to, body) = delete(&first_id, "owner");
    assert_eq!(post(&app, &to, &owner, body).await, not_found);
    let (to, _) = edit(&first_id, "operator", "Rewritten");
    let foreign_body = json!({"workspaceId":foreign_workspace,"memberId":"operator","body":"x"});
    assert_eq!(post(&app, &to, &foreign, foreign_body).await, not_found);
    let (to, body) = edit(&first_id, "operator", " ");
    assert_eq!(
        post(&app, &to, &operator, body).await.0,
        StatusCode::BAD_REQUEST
    );

    // The author edits: the text and when it was edited change, its mentions stay.
    let (to, body) = edit(
        &first_id,
        "operator",
        "@owner Why did the review check fail?",
    );
    let (status, edited) = post(&app, &to, &operator, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["body"], "@owner Why did the review check fail?");
    assert!(edited["editedAt"].is_string(), "{edited}");
    assert_eq!(ids(&edited["mentions"]), ["owner"]);
    let (status, again) = post(&app, &to, &operator, body).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["editedAt"], edited["editedAt"]);

    // Deleting the comment that opens a thread with a reply keeps the thread, without the text,
    // and its mention no longer asks anyone.
    let (to, body) = delete(&first_id, "operator");
    let (status, deleted) = post(&app, &to, &operator, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["body"], "");
    assert_eq!(deleted["mentionOpen"], false);
    assert_eq!(post(&app, &to, &operator, body).await.0, StatusCode::OK);
    let (to, body) = edit(&first_id, "operator", "Back again");
    assert_eq!(post(&app, &to, &operator, body).await, not_found);
    let (_, work) = get(&app, "/api/my-work", &owner).await;
    assert!(mention_parents(&work).is_empty(), "{work}");

    // A thread with no comment left disappears; the totals count what still shows.
    let (to, body) = delete(&lone_id, "owner");
    assert_eq!(post(&app, &to, &owner, body).await.0, StatusCode::OK);
    let (status, thread) = get(&app, &path, &operator).await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    assert_eq!(thread["total"], 1);
    assert_eq!(thread["openThreads"], 1);
    let threads = thread["threads"].as_array().unwrap();
    assert_eq!(threads.len(), 1, "{thread}");
    assert_eq!(threads[0]["comment"]["id"], first_id.as_str());
    assert_eq!(threads[0]["comment"]["deleted"], true);
    assert_eq!(threads[0]["replies"][0]["id"], reply_id.as_str());

    // Once its last reply is deleted too, the thread is gone and takes no reply.
    let (to, body) = delete(&reply_id, "owner");
    assert_eq!(post(&app, &to, &owner, body).await.0, StatusCode::OK);
    let (_, thread) = get(&app, &path, &operator).await;
    assert_eq!(thread["total"], 0);
    assert_eq!(thread["openThreads"], 0);
    assert_eq!(thread["threads"], json!([]));
    assert_eq!(open_thread_counts(&app, &operator).await, json!([]));
    assert_eq!(
        say(
            &owner,
            "owner",
            "e-4",
            "Late reply",
            json!({"replyToId":first_id})
        )
        .await,
        not_found
    );

    // Editing and deleting are workspace activity, without the text.
    let (status, activity) = get(
        &app,
        &format!("/api/workspace/activity?recordType=test&recordId={GITHUB}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let kinds: Vec<&str> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "record_comment_deleted",
            "record_comment_deleted",
            "record_comment_deleted",
            "record_comment_edited",
            "record_comment_added",
            "record_comment_added",
            "record_comment_added",
        ]
    );
    assert!(!activity.to_string().contains("review check"), "{activity}");
}

/// A server like [`app`] that keeps files in `store`.
fn app_with_storage(
    pool: &PgPool,
    workspace: &str,
    store: crate::evidence_store::EvidenceStore,
) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: Some(github_connection(workspace) as Arc<dyn std::any::Any + Send + Sync>),
        },
        Path::new("/nonexistent"),
    )
}

async fn attach(
    app: &Router,
    cookie: &str,
    path: &str,
    content_type: &str,
    bytes: &[u8],
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn download(app: &Router, cookie: &str, path: &str) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_comment_file_is_read_by_whoever_reads_the_comment_kept_by_cleanup_and_goes_with_the_comment()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let store = crate::evidence_store::EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let app = app_with_storage(&pool, &workspace, store.clone());
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let owner = sign_in_with(&pool, &app, &workspace, "owner", &[Preset::ControlOwner]).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    let (status, posted) = post(
        &app,
        COMMENTS,
        &operator,
        comment(
            &workspace,
            "operator",
            "f-1",
            "The failing run, attached.",
            json!({}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{posted}");
    let id = posted["id"].as_str().unwrap().to_owned();
    let upload = |member: &str, request: &str, name: &str| {
        format!(
            "{COMMENTS}/{id}/files?workspaceId={workspace}&memberId={member}&requestId={request}&fileName={name}"
        )
    };
    // Bytes unique to this run, so no other row in a shared database names them.
    let bytes = format!("%PDF-1.7 comment file {workspace}").into_bytes();

    // Only the author attaches a file.
    let (status, refused) = attach(
        &app,
        &owner,
        &upload("owner", "f-owner", "run.pdf"),
        "application/pdf",
        &bytes,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    let (status, file) = attach(
        &app,
        &operator,
        &upload("operator", "f-2", "run.pdf"),
        "application/pdf",
        &bytes,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{file}");
    assert_eq!(file["fileName"], "run.pdf");
    assert_eq!(file["contentType"], "application/pdf");
    let (status, again) = attach(
        &app,
        &operator,
        &upload("operator", "f-2", "run.pdf"),
        "application/pdf",
        &bytes,
    )
    .await;
    assert_eq!((status, &again), (StatusCode::OK, &file));
    let file_id = file["id"].as_str().unwrap().to_owned();

    // The thread lists it, and every member who reads the comment downloads it.
    let (status, thread) = get(&app, &thread_path(GITHUB), &owner).await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    let listed = thread["threads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["comment"]["id"] == id.as_str())
        .unwrap();
    assert_eq!(listed["comment"]["files"], json!([file]));
    let file_path = format!("{COMMENTS}/{id}/files/{file_id}");
    assert_eq!(
        download(&app, &owner, &file_path).await,
        (StatusCode::OK, bytes.clone())
    );
    // Another workspace's comment and file answer exactly like ones that do not exist.
    let missing = download(
        &app,
        &foreign,
        &format!("{COMMENTS}/{id}/files/999999999999"),
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(download(&app, &foreign, &file_path).await, missing);
    assert_eq!(
        download(&app, &owner, &format!("{COMMENTS}/{id}/files/999999999999")).await,
        missing
    );
    let foreign_upload = format!(
        "{COMMENTS}/{id}/files?workspaceId={foreign_workspace}&memberId=operator&requestId=f-3&fileName=run.pdf"
    );
    let (status, refused) =
        attach(&app, &foreign, &foreign_upload, "application/pdf", &bytes).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    let (status, absent) = attach(
        &app,
        &foreign,
        &foreign_upload.replace(&format!("/{id}/"), "/999999999999/"),
        "application/pdf",
        &bytes,
    )
    .await;
    assert_eq!((status, &absent), (StatusCode::NOT_FOUND, &refused));

    // Storage clean-up keeps a file only a comment names.
    let digest = crate::evidence_store::sha256(&bytes);
    open_compliance_controls::evidence_documents::discard_unreferenced_object(
        &pool, &store, &digest,
    )
    .await;
    crate::evidence_retention::cleanup_unreferenced_blobs(
        &pool,
        Some(&store),
        std::slice::from_ref(&digest),
    )
    .await;
    assert_eq!(store.read(&digest).await.unwrap(), bytes);
    assert_eq!(
        download(&app, &owner, &file_path).await,
        (StatusCode::OK, bytes.clone())
    );

    // Deleting the comment takes its file with it.
    let (status, deleted) = post(
        &app,
        &format!("{COMMENTS}/{id}/delete"),
        &operator,
        json!({"workspaceId":workspace,"memberId":"operator"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["files"], json!([]));
    let (status, _) = download(&app, &owner, &file_path).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(store.read(&digest).await.is_err());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_reviewer_reads_no_control_comment_file_and_a_resolved_thread_takes_no_file() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let store = crate::evidence_store::EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let app = app_with_storage(&pool, &workspace, store);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;

    let (status, control) = post(
        &app,
        "/api/controls",
        &operator,
        json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"file-control",
            "title":"Change approval","objective":"Require independent approval before release.",
            "scope":"Production releases","ownerMemberId":"operator","applicability":"applicable",
            "nextReviewOn":"2027-03-01"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();
    let (status, posted) = post(
        &app,
        COMMENTS,
        &operator,
        comment(
            &workspace,
            "operator",
            "cf-1",
            "The approval record.",
            json!({"recordKind":"control","recordId":control_id}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{posted}");
    let id = posted["id"].as_str().unwrap().to_owned();
    let (status, thread) = get(
        &app,
        &format!("{COMMENTS}?recordKind=control&recordId={control_id}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    assert!(thread["fileLimits"]["maxBytes"].is_u64(), "{thread}");
    let upload = |request: &str| {
        format!(
            "{COMMENTS}/{id}/files?workspaceId={workspace}&memberId=operator&requestId={request}&fileName=approval.pdf"
        )
    };
    let bytes = format!("%PDF-1.7 control comment file {workspace}").into_bytes();
    let (status, file) = attach(&app, &operator, &upload("cf-2"), "application/pdf", &bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{file}");
    let file_path = format!("{COMMENTS}/{id}/files/{}", file["id"].as_str().unwrap());
    assert_eq!(
        download(&app, &operator, &file_path).await,
        (StatusCode::OK, bytes.clone())
    );

    // A reviewer reads no control's comments, so no file on one: it answers like a missing file.
    let missing = download(
        &app,
        &reviewer,
        &format!("{COMMENTS}/{id}/files/999999999999"),
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(download(&app, &reviewer, &file_path).await, missing);

    // A resolved thread takes no new file.
    let (status, resolved) = post(
        &app,
        &format!("{COMMENTS}/{id}/resolve"),
        &operator,
        json!({"workspaceId":workspace,"memberId":"operator"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    assert_eq!(
        attach(&app, &operator, &upload("cf-3"), "application/pdf", &bytes).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"comment_thread_resolved"})
        )
    );
}
