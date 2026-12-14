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
    let other_reviewer = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;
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

    // A reviewer reads the comments of a test once one of its results is shared with them in
    // an open engagement, and takes no part: no mentions, no comments, no resolving.
    let check = record_github(
        &pool,
        &workspace,
        1,
        "2026-11-18T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    select_for_reviewer(&pool, &workspace, "reviewer", &check).await;
    let (status, shared) = get(&app, &path, &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{shared}");
    assert_eq!(shared["canComment"], false);
    assert_eq!(shared["mentionable"], json!([]));
    assert_eq!(shared["threads"][0]["comment"]["body"], body);
    assert_eq!(get(&app, &path, &other_reviewer).await, not_found);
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
    assert_eq!(
        open_thread_counts(&app, &reviewer).await,
        json!([{"recordId":GITHUB,"openThreads":1}])
    );
    assert_eq!(
        get(
            &app,
            &format!("{COMMENTS}/open-threads?recordKind=test"),
            &other_reviewer
        )
        .await
        .1["records"],
        json!([])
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

    let (status, first) = say(&operator, "operator", "r-1", "Why did this fail?", json!({})).await;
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
