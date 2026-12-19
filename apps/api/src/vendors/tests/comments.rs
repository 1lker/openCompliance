//! A reviewer reads the comments of the vendors their open engagement selects, and nothing else.

use super::*;

const COMMENTS: &str = "/api/comments";

fn thread_path(vendor: &Value) -> String {
    format!(
        "{COMMENTS}?recordKind=vendor&recordId={}",
        vendor["id"].as_str().unwrap()
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reviewer_reads_comments_only_on_vendors_their_open_engagement_selects() {
    let fx = fixture(None).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let other_reviewer = sign_in(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "auditor-two",
        Role::Reviewer,
    )
    .await;
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let not_found = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let test = "/api/comments?recordKind=test&recordId=github.change-approval";
    let totals = "/api/comments/open-threads?recordKind=test&includeResolved=true";
    let mut input = json!({
        "workspaceId":fx.workspace,"memberId":"priya","requestId":"test-comment",
        "recordKind":"test","recordId":"github.change-approval","body":"Question",
        "mentionMemberIds":[]
    });
    let (status, root) = call(&fx.app, COMMENTS, Some(&fx.operator), Some(input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{root}");
    let id = root["id"].as_str().unwrap();
    input["replyToId"] = json!(id);
    input["requestId"] = json!("test-reply");
    input["body"] = json!("Answer");
    let (status, reply) = call(&fx.app, COMMENTS, Some(&fx.operator), Some(input)).await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert_eq!(call(&fx.app, test, Some(&reviewer), None).await, not_found);
    for token in [&reviewer, &foreign] {
        let (status, counts) = call(&fx.app, totals, Some(token), None).await;
        assert_eq!(status, StatusCode::OK, "{counts}");
        assert_eq!(counts["records"], json!([]));
    }
    // The same rule exists in both catalogues, but its discussion belongs to one workspace.
    let (status, empty) = call(&fx.app, test, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["total"], 0);
    assert_eq!(empty["threads"], json!([]));
    for (action, open) in [("resolve", 0), ("reopen", 1)] {
        let path = format!("{COMMENTS}/{id}/{action}");
        let body = |workspace: &str| Some(json!({"workspaceId":workspace,"memberId":"priya"}));
        assert_eq!(
            call(&fx.app, &path, Some(&foreign), body(&foreign_workspace)).await,
            not_found
        );
        let (status, thread) = call(&fx.app, &path, Some(&fx.operator), body(&fx.workspace)).await;
        assert_eq!(status, StatusCode::OK, "{thread}");
        assert_eq!(thread["resolution"].is_null(), open == 1);
        let (status, counts) = call(&fx.app, totals, Some(&fx.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{counts}");
        assert_eq!(
            counts["records"],
            json!([{"recordId":"github.change-approval","total":2,"openThreads":open}])
        );
    }
    for kind in [
        "record_comment_added",
        "record_comment_thread_resolved",
        "record_comment_thread_reopened",
    ] {
        let (status, activity) = call(
            &fx.app,
            &format!("/api/workspace/activity?kind={kind}"),
            Some(&fx.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{activity}");
        let record = &activity["events"][0]["recordComment"];
        assert_eq!(record["recordKind"], "test");
        assert_eq!(record["recordId"], "github.change-approval");
        assert!(record["recordTitle"].is_string());
    }

    let selected = fx
        .create("selected", "Payments processor", "none", "processor")
        .await;
    let unselected = fx
        .create("unselected", "Payroll provider", "none", "processor")
        .await;
    for (request, vendor) in [("v-1", &selected), ("v-2", &unselected)] {
        let (status, created) = call(
            &fx.app,
            COMMENTS,
            Some(&fx.operator),
            Some(json!({
                "workspaceId":fx.workspace,"memberId":"priya","requestId":request,
                "recordKind":"vendor","recordId":vendor["id"],"body":"Ask for the new SOC 2 report.",
                "mentionMemberIds":[]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }
    // Before an engagement selects the vendor, the reviewer reads nothing.
    assert_eq!(
        call(&fx.app, &thread_path(&selected), Some(&reviewer), None).await,
        not_found
    );
    let (status, engagement) = fx
        .engagement(
            json!({
                "workspaceId":fx.workspace,"memberId":"priya","requestId":"audit",
                "title":"2026 SOC 2 audit","reviewerMemberId":"auditor",
                "periodFrom":"2026-01-01","periodUntil":"2027-01-01",
                "selections":[],"vendorIds":[selected["id"]]
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");

    let (status, thread) = call(&fx.app, &thread_path(&selected), Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    assert_eq!(thread["record"]["title"], "Payments processor");
    assert_eq!(thread["canComment"], false);
    assert_eq!(thread["mentionable"], json!([]));
    assert_eq!(thread["threads"].as_array().unwrap().len(), 1);
    assert_eq!(
        call(&fx.app, &thread_path(&unselected), Some(&reviewer), None).await,
        not_found
    );
    assert_eq!(
        call(
            &fx.app,
            &thread_path(&selected),
            Some(&other_reviewer),
            None
        )
        .await,
        not_found
    );
    let (status, counts) = call(
        &fx.app,
        &format!("{COMMENTS}/open-threads?recordKind=vendor"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{counts}");
    assert_eq!(
        counts["records"],
        json!([{"recordId":selected["id"],"openThreads":1,"total":1}])
    );

    // A reviewer takes no part in the discussion.
    let (status, _) = call(
        &fx.app,
        COMMENTS,
        Some(&reviewer),
        Some(json!({
            "workspaceId":fx.workspace,"memberId":"auditor","requestId":"v-3",
            "recordKind":"vendor","recordId":selected["id"],"body":"Received.",
            "mentionMemberIds":[]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another workspace's vendor reads exactly like a vendor that does not exist.
    let missing = call(
        &fx.app,
        &format!("{COMMENTS}?recordKind=vendor&recordId=999999999999"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(missing, not_found);
    assert_eq!(
        call(&fx.app, &thread_path(&selected), Some(&foreign), None).await,
        missing
    );
}
