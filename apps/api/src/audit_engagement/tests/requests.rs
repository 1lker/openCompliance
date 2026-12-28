use std::io::Cursor;

use super::{handoff_package::put_json, *};
use crate::handoff_package::{
    format::{HANDOFF_FILE, MANIFEST_FILE},
    test_support::files,
    verify::verify,
};

/// The audit request rows of the member's My work, as (action, detail).
async fn work(app: &Router, cookie: &str) -> Vec<(String, String)> {
    let (status, body) = call(app, "/api/my-work?kind=audit_request", cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = |item: &Value, field: &str| item[field].as_str().unwrap().to_owned();
    body["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap())
        .map(|item| (text(item, "primaryAction"), text(item, "detail")))
        .collect()
}

fn row(action: &str, detail: &str) -> (String, String) {
    (action.to_owned(), detail.to_owned())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_audit_team_sees_only_sent_answers_and_the_shared_thread_of_its_requests() {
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
    let second = sign_in(&app, &pool, &workspace, "second", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "reviewer", Role::Reviewer, None).await;
    let unassigned = sign_in(&app, &pool, &workspace, "unassigned", Role::Reviewer, None).await;
    let foreign = sign_in(&app, &pool, &beta, "operator", Role::Operator, None).await;

    let checked = capture(&pool, &workspace, 71, Some("2026-01-01T10:00:00Z")).await;
    let selected = check_selection(&app, &operator, &checked).await;
    let input = json!({"workspaceId":workspace,"memberId":"operator","requestId":"request-engagement",
        "title":"Request audit","reviewerMemberId":"reviewer","periodFrom":"2026-01-01",
        "periodUntil":"2026-01-03","accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31",
        "selections":[selected]});
    let (status, engagement) = call(&app, ENGAGEMENTS, &operator, Some(input)).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    // The period is over, and still no work of the new plan is late.
    let plan_path = format!(
        "{ENGAGEMENTS}/{}/phases",
        engagement["id"].as_str().unwrap()
    );
    let (status, plan) = call(&app, &plan_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{plan}");
    let phases = plan["phases"].as_array().unwrap();
    assert!(
        phases.iter().all(|phase| phase["status"] != "late"),
        "{plan}"
    );
    // Dates someone moved since they were read are not put back; the ones read now can be moved.
    let dates: Value = phases
        .iter()
        .map(|phase| json!({"kind":phase["kind"],"startsOn":phase["startsOn"],"endsOn":phase["endsOn"]}))
        .collect();
    let mut moved = dates.clone();
    moved[0]["endsOn"] = json!("2199-01-01");
    let mut later = dates.clone();
    later[0]["endsOn"] = json!("2199-02-01");
    let save = |to: &Value, read: &Value| {
        let body = json!({"workspaceId":workspace,"memberId":"operator","phases":to,"expectedPhases":read});
        put_json(&app, &plan_path, &operator, body)
    };
    let (status, saved) = save(&moved, &dates).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(
        save(&later, &dates).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    assert_eq!(save(&moved, &dates).await.0, StatusCode::OK);
    assert_eq!(save(&later, &moved).await.0, StatusCode::OK);
    let engagement = release(&app, &operator, &engagement).await;
    let id = engagement["id"].as_str().unwrap();
    let requests = format!("{ENGAGEMENTS}/{id}/requests");
    let by = |member: &str| json!({"workspaceId":workspace,"memberId":member});
    let with = |member: &str, extra: Value| {
        let mut body = by(member);
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };

    // The audit team cannot ask for something by a day that has passed.
    let ask = json!({"title":"  Access review evidence ","detail":"Q1 access review sign-off"});
    let mut late = ask.clone();
    late["auditorDueOn"] = json!("2026-02-01");
    let (status, _) = call(&app, &requests, &reviewer, Some(with("reviewer", late))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The audit team asks; the request is numbered within the engagement.
    let ask = with("reviewer", ask);
    let (status, made) = call(&app, &requests, &reviewer, Some(ask.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["request"]["number"], 1);
    assert_eq!(made["request"]["title"], "Access review evidence");
    assert_eq!(made["request"]["state"], "open");
    assert_eq!(made["request"]["requestedByRole"], "reviewer");
    assert_eq!(made["request"]["owner"], Value::Null);
    assert_eq!(made["request"]["internalDueState"], "none");
    // Sent again because the answer got lost, it is still the one request.
    let (status, again) = call(&app, &requests, &reviewer, Some(ask)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["request"]["id"], made["request"]["id"]);
    let request = made["request"]["id"].as_str().unwrap().to_owned();
    let one = format!("{requests}/{request}");
    // Its day passes while it waits on the organization.
    sqlx::query(
        "UPDATE audit_engagement_requests SET auditor_due_on='2026-02-01' WHERE workspace_id=$1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // Until someone owns it, everyone who manages the program is asked to share it out.
    for cookie in [&operator, &second] {
        assert_eq!(work(&app, cookie).await, [row("assign_owner", "1 request")]);
    }

    // A control outside the engagement and a sample that was never drawn are refused.
    let (status, refused) = call(
        &app,
        &requests,
        &reviewer,
        Some(with(
            "reviewer",
            json!({"title":"Other","controlId":"999999"}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    let (status, _) = call(
        &app,
        &requests,
        &reviewer,
        Some(with(
            "reviewer",
            json!({"title":"Sample","populationId":"999999","sampleOrdinal":1}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Importing a list twice adds each key once.
    let rows = json!({"rows":[
        {"key":"PBC-1","title":"Org chart"},
        {"key":"PBC-2","title":"Change policy","detail":"Current version","auditorDueOn":"2026-02-10"}
    ]});
    let (status, imported) = call(
        &app,
        &format!("{requests}/import"),
        &operator,
        Some(with("operator", rows.clone())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(
        (imported["created"].clone(), imported["skipped"].clone()),
        (json!(2), json!(0))
    );
    let (status, imported) = call(
        &app,
        &format!("{requests}/import"),
        &reviewer,
        Some(with("reviewer", rows)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(
        (imported["created"].clone(), imported["skipped"].clone()),
        (json!(0), json!(2))
    );
    // A list is no way around the day either: the audit team adds nothing that is already late.
    let late = json!({"rows":[
        {"key":"PBC-3","title":"Risk register"},
        {"key":"PBC-4","title":"Asset list","auditorDueOn":"2026-02-10"}
    ]});
    let (status, _) = call(
        &app,
        &format!("{requests}/import"),
        &reviewer,
        Some(with("reviewer", late)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        &format!("{requests}/import"),
        &operator,
        Some(with(
            "operator",
            json!({"rows":[{"key":"X","title":"a"},{"key":"X","title":"b"}]}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The organization assigns an owner, talks internally, and prepares an answer.
    let (status, assigned) = call(
        &app,
        &format!("{one}/assign"),
        &operator,
        Some(with(
            "operator",
            json!({"ownerMemberId":"second","internalDueOn":"2026-01-25"}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{assigned}");
    assert_eq!(assigned["request"]["owner"]["id"], "second");
    assert_eq!(assigned["request"]["internalDueState"], "overdue");
    // An assignment made on the request as it was before that is refused; the same one sent again is not.
    for (owner, expected) in [
        ("operator", StatusCode::CONFLICT),
        ("second", StatusCode::OK),
    ] {
        let unread = json!({"ownerMemberId":owner,"internalDueOn":"2026-01-25",
            "expected":{"ownerMemberId":null,"internalDueOn":null}});
        let assign = format!("{one}/assign");
        let (status, body) = call(&app, &assign, &operator, Some(with("operator", unread))).await;
        assert_eq!(status, expected, "{body}");
    }
    let (status, _) = call(
        &app,
        &format!("{one}/assign"),
        &operator,
        Some(with("operator", json!({"ownerMemberId":"reviewer"}))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an owner must be an operator"
    );
    // Only a member who may open and answer the request may own it.
    sign_in(&app, &pool, &workspace, "engineer", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'engineer'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = call(
        &app,
        &format!("{one}/assign"),
        &operator,
        Some(with("operator", json!({"ownerMemberId":"engineer"}))),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let to_assign = row("assign_owner", "2 requests");
    assert_eq!(
        work(&app, &second).await,
        [
            row("answer_audit_request", "Request audit"),
            to_assign.clone()
        ]
    );
    assert_eq!(
        work(&app, &operator).await,
        std::slice::from_ref(&to_assign)
    );
    for (cookie, member, thread, body) in [
        (
            &second,
            "second",
            "internal",
            "Pulling the sign-off from the drive",
        ),
        (
            &reviewer,
            "reviewer",
            "shared",
            "Include the reviewer names",
        ),
    ] {
        let (status, posted) = call(
            &app,
            &format!("{one}/messages"),
            cookie,
            Some(with(member, json!({"thread":thread,"body":body}))),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{posted}");
    }

    // An owner who no longer manages the program cannot answer: the request goes back to those who
    // do, who are told of what follows, and can still change it without naming a new owner.
    let set_presets = async |presets: &str| {
        sqlx::query(
            "UPDATE workspace_members SET presets = $2::text::member_preset[]
             WHERE workspace_id = $1 AND member_id = 'second'",
        )
        .bind(&workspace)
        .bind(presets)
        .execute(&pool)
        .await
        .unwrap();
    };
    let presets: String = sqlx::query_scalar(
        "SELECT presets::text FROM workspace_members WHERE workspace_id = $1 AND member_id = 'second'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    set_presets("{control_owner}").await;
    assert_eq!(
        work(&app, &operator).await,
        [row("assign_owner", "3 requests")]
    );
    for (path, input) in [
        ("assign", json!({"ownerMemberId":"second"})),
        (
            "messages",
            json!({"thread":"internal","body":"Who takes this?"}),
        ),
    ] {
        let path = format!("{one}/{path}");
        let (status, body) = call(&app, &path, &operator, Some(with("operator", input))).await;
        assert!(status.is_success(), "{body}");
    }
    set_presets(&presets).await;
    let (status, _) = call(
        &app,
        &format!("{one}/messages"),
        &reviewer,
        Some(with("reviewer", json!({"thread":"internal","body":"peek"}))),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, prepared) = call(
        &app,
        &format!("{one}/answers"),
        &second,
        Some(with(
            "second",
            json!({"note":"Signed access review for Q1","sourceReference":"https://drive.example/q1"}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{prepared}");
    assert_eq!(prepared["request"]["state"], "in_review");
    let answer = prepared["answers"][0]["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{one}/answers"),
        &operator,
        Some(with("operator", json!({"note":"A second draft"}))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "one answer waits at a time");

    // The audit team sees neither the draft nor the internal thread, and reads the request as open.
    let (status, seen) = call(&app, &one, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(seen["request"]["state"], "open");
    assert_eq!(seen["request"]["owner"], Value::Null);
    assert_eq!(seen["request"]["internalDueOn"], Value::Null);
    assert_eq!(seen["request"]["internalDueState"], "none");
    assert_eq!(seen["request"]["dueState"], "overdue");
    assert_eq!(seen["answers"], json!([]));
    assert_eq!(seen["messages"].as_array().unwrap().len(), 1);
    assert_eq!(seen["messages"][0]["thread"], "shared");
    let (status, _) = call(
        &app,
        &format!("{one}/answers/{answer}/decision"),
        &reviewer,
        Some(with("reviewer", json!({"decision":"accepted"}))),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an unsent answer cannot be decided"
    );

    // Someone other than the preparer is asked to send it; the audit team is asked nothing yet.
    assert_eq!(
        work(&app, &operator).await,
        [
            row("send_audit_answer", "Ready to send · Request audit"),
            to_assign.clone()
        ]
    );
    assert_eq!(work(&app, &second).await, std::slice::from_ref(&to_assign));
    assert!(work(&app, &reviewer).await.is_empty());

    // The preparer cannot send their own answer unless they say they are the only operator.
    let send = format!("{one}/answers/{answer}/send");
    let (status, refused) = call(&app, &send, &second, Some(by("second"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "answer_sender_is_preparer");
    let (status, _) = call(
        &app,
        &send,
        &operator,
        Some(with("operator", json!({"singleOperator":true}))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, sent) = call(&app, &send, &operator, Some(by("operator"))).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    assert_eq!(sent["request"]["state"], "submitted");
    assert_eq!(sent["answers"][0]["sentBy"]["id"], "operator");

    assert_eq!(
        work(&app, &reviewer).await,
        [row(
            "decide_audit_answer",
            "Answer to review · Request audit"
        )]
    );
    assert!(work(&app, &unassigned).await.is_empty());

    // The audit team returns it with a reason; the organization answers again; the team accepts.
    let decide = format!("{one}/answers/{answer}/decision");
    let (status, _) = call(
        &app,
        &decide,
        &reviewer,
        Some(with("reviewer", json!({"decision":"returned"}))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a return needs a reason");
    let (status, returned) = call(
        &app,
        &decide,
        &reviewer,
        Some(with(
            "reviewer",
            json!({"decision":"returned","reason":"Missing the reviewer names"}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{returned}");
    assert_eq!(returned["request"]["state"], "returned");
    assert_eq!(
        work(&app, &second).await,
        [
            row("answer_audit_request", "Returned · Request audit"),
            to_assign
        ]
    );
    assert!(work(&app, &reviewer).await.is_empty());
    let (status, again) = call(
        &app,
        &format!("{one}/answers"),
        &operator,
        Some(with("operator", json!({"note":"With reviewer names"}))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    let second_answer = again["answers"][1]["id"].as_str().unwrap().to_owned();
    // While another member may send it, saying they are the only operator does not let them.
    assert_eq!(again["anotherSender"], true);
    let (status, refused) = call(
        &app,
        &format!("{one}/answers/{second_answer}/send"),
        &operator,
        Some(with("operator", json!({"singleOperator":true}))),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "answer_sender_is_preparer");
    set_presets("{contributor}").await;
    let (status, sent) = call(
        &app,
        &format!("{one}/answers/{second_answer}/send"),
        &operator,
        Some(with("operator", json!({"singleOperator":true}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    assert_eq!(sent["answers"][1]["singleOperator"], true);
    let (status, accepted) = call(
        &app,
        &format!("{one}/answers/{second_answer}/decision"),
        &reviewer,
        Some(with("reviewer", json!({"decision":"accepted"}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["request"]["state"], "accepted");
    assert_eq!(accepted["answers"].as_array().unwrap().len(), 2);
    assert_eq!(accepted["answers"][0]["decision"], "returned");
    let (status, _) = call(
        &app,
        &format!("{one}/withdraw"),
        &reviewer,
        Some(by("reviewer")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an accepted request stays accepted"
    );

    // A discarded draft returns the request to open; the audit team may withdraw it.
    let other = format!("{requests}/{}", {
        let (_, listed) = call(&app, &requests, &operator, None).await;
        listed["requests"][1]["id"].as_str().unwrap().to_owned()
    });
    let (status, drafted) = call(
        &app,
        &format!("{other}/answers"),
        &operator,
        Some(with("operator", json!({"note":"Org chart v3"}))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{drafted}");
    let draft = drafted["answers"][0]["id"].as_str().unwrap().to_owned();
    let (status, discarded) = call(
        &app,
        &format!("{other}/answers/{draft}/discard"),
        &operator,
        Some(by("operator")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{discarded}");
    assert_eq!(discarded["request"]["state"], "open");
    assert!(discarded["answers"][0]["discardedAt"].is_string());
    let (status, withdrawn) = call(
        &app,
        &format!("{other}/withdraw"),
        &reviewer,
        Some(by("reviewer")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["request"]["state"], "withdrawn");
    assert_eq!(withdrawn["answers"], json!([]));

    // Each step told the side it left waiting, and an internal note never told the audit team.
    let told: Vec<(String, Value)> = sqlx::query_as(
        "SELECT event_kind, recipient_scope FROM notification_events
         WHERE workspace_id = $1 AND target_kind = 'audit_request' ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    let managers = json!({"kind":"capability","name":"program_management"});
    let owner = json!({"kind":"members","ids":["second"]});
    let audit_team = json!({"kind":"engagement_reviewers","engagementId":id});
    let expected = [
        ("audit_request_asked", &managers),
        ("assignment", &owner),
        ("audit_request_message", &owner),
        ("audit_request_message", &owner),
        ("audit_request_message", &managers),
        ("audit_request_answered", &audit_team),
        ("audit_request_returned", &owner),
        ("audit_request_answered", &audit_team),
    ]
    .map(|(kind, scope)| (kind.to_owned(), scope.clone()));
    assert_eq!(told, expected);

    // Once the audit team's access is over, an answer would wait on nobody.
    for (ends_on, waiting) in [("2026-01-02", false), ("2999-12-31", true)] {
        sqlx::query(
            "UPDATE audit_engagements SET access_ends_on = $3::text::date
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&workspace)
        .bind(id)
        .bind(ends_on)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(!work(&app, &operator).await.is_empty(), waiting);
    }

    // Messages and answers are kept.
    let message_update = sqlx::query(
        "UPDATE audit_engagement_request_messages SET body = 'edited' WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await;
    assert!(message_update.is_err());
    let answer_update = sqlx::query(
        "UPDATE audit_engagement_request_answers SET note = 'edited' WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await;
    assert!(answer_update.is_err());

    // Nobody outside the engagement reads its requests.
    for cookie in [&unassigned, &foreign] {
        let (status, _) = call(&app, &requests, cookie, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(&app, &one, cookie, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, listed) = call(&app, &requests, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["requests"].as_array().unwrap().len(), 3);
    assert!(
        listed["requests"]
            .as_array()
            .unwrap()
            .iter()
            .all(|request| request["importKey"].is_null())
    );

    // The handoff package carries the request list as the audit team sees it.
    let root = format!("{ENGAGEMENTS}/{id}");
    let (status, preview) = call(&app, &format!("{root}/export-preview"), &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["sections"]["requests"], 3, "{preview}");
    let response = super::send(
        &app,
        &format!("{root}/export"),
        Some(&reviewer),
        Some(by("reviewer")),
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
        .find(|section| section["name"] == "requestList")
        .unwrap();
    assert_eq!(section["status"], "included", "{section}");
    let handoff_bytes = entry(HANDOFF_FILE);
    let handoff: Value = serde_json::from_slice(&handoff_bytes).unwrap();
    let packaged = handoff["requests"].as_array().unwrap();
    assert_eq!(packaged.len(), 3, "{packaged:?}");
    let first = &packaged[0];
    assert_eq!(first["number"], 1);
    assert_eq!(first["state"], "accepted");
    assert_eq!(first["owner"], Value::Null);
    assert_eq!(first["internalDueOn"], Value::Null);
    assert_eq!(first["answers"].as_array().unwrap().len(), 2);
    assert_eq!(first["answers"][0]["decision"], "returned");
    assert_eq!(first["answers"][1]["decision"], "accepted");
    assert!(
        first["messages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|message| message["thread"] == "shared")
    );
    // Internal notes never reach the package.
    let text = String::from_utf8(handoff_bytes).unwrap();
    assert!(!text.contains("Pulling the sign-off from the drive"));

    // A new engagement takes over the requests and the team, and nothing the earlier one settled.
    let carry_over = format!("{root}/carry-over");
    let (status, _) = call(&app, &carry_over, &reviewer, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let missing = call(
        &app,
        &format!("{ENGAGEMENTS}/unknown/carry-over"),
        &foreign,
        None,
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, &carry_over, &foreign, None).await, missing);
    // The earlier audit pinned two controls; one was retired before its period ended.
    sqlx::query(
        "WITH made AS (
             INSERT INTO program_controls
                 (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
                  created_by_member_id,created_at,request_id,
                  retired_at,retired_by_member_id,retirement_request_id)
             SELECT $1,title,'Objective','Scope','operator','applicable','2027-01-01',
                    'operator','2026-01-01T00:00:00Z',title,
                    retired_at::timestamptz,CASE WHEN retired_at IS NOT NULL THEN 'operator' END,
                    CASE WHEN retired_at IS NOT NULL THEN title END
             FROM (VALUES ('Kept control',NULL),('Old control','2026-01-02T00:00:00Z'))
                  AS control (title,retired_at)
             RETURNING id)
         INSERT INTO audit_engagement_controls
             (workspace_id,engagement_id,control_id,control_revision,selected_by_member_id)
         SELECT $1,$2,id,1,'operator' FROM made",
    )
    .bind(&workspace)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    set_presets("{control_owner}").await;
    let (status, offer) = call(&app, &carry_over, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{offer}");
    let controls = offer["controls"].as_array().unwrap();
    assert_eq!(controls.len(), 1, "{offer}");
    assert_eq!(controls[0]["title"], "Kept control");
    assert_eq!(
        offer["leftOut"],
        json!([{"kind":"control","title":"Old control"}])
    );
    let offered = offer["requests"].as_array().unwrap();
    assert_eq!(offered.len(), 2, "a withdrawn request is not offered");
    assert_eq!(offered[0]["owner"]["id"], "second");
    assert_eq!(offered[0]["ownerAnswers"], false);
    assert_eq!(offered[0]["detail"], "Q1 access review sign-off");
    let ids: Vec<&Value> = offered.iter().map(|request| &request["id"]).collect();
    let next = |request: &str, reviewers: Value, requests: Value| {
        with(
            "operator",
            json!({"requestId":request,"title":"Next audit","reviewerMemberId":"reviewer",
                "otherReviewerMemberIds":reviewers,"periodFrom":"2026-01-01",
                "periodUntil":"2026-01-03","accessStartsOn":"2026-01-01",
                "accessEndsOn":"2999-12-31","selections":[selected],
                "carriedRequests":{"engagementId":id,"requestIds":requests}}),
        )
    };
    let withdrawn_id = &withdrawn["request"]["id"];
    for (request, reviewers, requests, expected) in [
        ("next-withdrawn", json!([]), json!([withdrawn_id]), 409),
        ("next-member", json!(["second"]), json!(ids), 404),
    ] {
        let input = next(request, reviewers, requests);
        let (status, body) = call(&app, ENGAGEMENTS, &operator, Some(input)).await;
        assert_eq!(status.as_u16(), expected, "{body}");
    }
    let mut leaderless = next("next-leaderless", json!(["unassigned"]), json!(ids));
    leaderless["reviewerMemberId"] = Value::Null;
    let (status, body) = call(&app, ENGAGEMENTS, &operator, Some(leaderless)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let mut elsewhere = next("next-foreign", json!([]), json!(ids));
    elsewhere["workspaceId"] = json!(beta);
    elsewhere["reviewerMemberId"] = Value::Null;
    elsewhere["selections"] = json!([check_selection(&app, &foreign, &{
        capture(&pool, &beta, 72, Some("2026-01-01T10:00:00Z")).await
    })
    .await]);
    let (status, body) = call(&app, ENGAGEMENTS, &foreign, Some(elsewhere)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    for (request, owner) in [("next-1", Value::Null), ("next-2", json!("second"))] {
        if !owner.is_null() {
            set_presets(&presets).await;
        }
        let input = next(request, json!(["unassigned"]), json!(ids));
        let (status, made) = call(&app, ENGAGEMENTS, &operator, Some(input)).await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
        assert_eq!(made["state"], "draft");
        assert_eq!(made["activeReviewers"], 2);
        let root = format!("{ENGAGEMENTS}/{}", made["id"].as_str().unwrap());
        let (status, asked) = call(&app, &format!("{root}/requests"), &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{asked}");
        let asked = asked["requests"].as_array().unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[0]["title"], "Access review evidence");
        assert_eq!(asked[0]["detail"], "Q1 access review sign-off");
        assert_eq!(asked[0]["owner"]["id"], owner);
        for request in asked {
            assert_eq!(request["state"], "open");
            assert_eq!(request["sentAnswers"], 0);
            assert_eq!(request["messageCount"], 0);
            assert_eq!(request["auditorDueOn"], Value::Null);
            assert_eq!(request["internalDueOn"], Value::Null);
        }
        // Nobody works on them before the release.
        assert!(
            work(&app, &second)
                .await
                .iter()
                .all(|(_, detail)| !detail.contains("Next audit"))
        );
        // Ending someone's access takes them off the team; the next audit still names them.
        let team = async || {
            let (status, offer) = call(&app, &format!("{root}/carry-over"), &operator, None).await;
            assert_eq!(status, StatusCode::OK, "{offer}");
            let team = offer["reviewers"].as_array().unwrap();
            team.iter()
                .find(|entry| entry["person"]["id"] == "unassigned")
                .map(|entry| entry["availability"].clone())
        };
        assert_eq!(team().await, Some(json!("available")));
        if request == "next-2" {
            sqlx::query(
                "DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'unassigned'",
            )
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
            assert_eq!(team().await, Some(json!("no_access")));
        }
    }
}
