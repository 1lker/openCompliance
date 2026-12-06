use chrono::{Days, Utc};

use super::*;

const RISKS: &str = "/api/program/risks";

async fn database() -> PgPool {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
}

fn signed_app(pool: &PgPool) -> Router {
    crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

/// A UTC date `days` from today, as the API writes dates.
fn in_days(days: u64) -> String {
    Utc::now()
        .date_naive()
        .checked_add_days(Days::new(days))
        .unwrap()
        .to_string()
}

async fn record_risk(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    request: &str,
    owner: &str,
    strategy: &str,
) -> Value {
    let (status, created) = call(
        app,
        RISKS,
        Some(cookie),
        Some(json!({
            "workspaceId":workspace,"memberId":member,"requestId":request,
            "title":format!("Risk {request}"),"riskStatement":"A provider outage could delay payouts.",
            "ownerMemberId":owner,"likelihood":"low","impact":"medium",
            "treatment":{"strategy":strategy,"rationale":"Retained exposure is reviewed monthly."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["risk"]["acceptance"], Value::Null);
    created["risk"].clone()
}

fn proposal(
    workspace: &str,
    member: &str,
    request: &str,
    revision: &Value,
    review_on: &str,
) -> Value {
    json!({
        "workspaceId":workspace,"memberId":member,"requestId":request,"expectedRevision":revision,
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
        "reason":" Residual exposure sits below the approved threshold. ","reviewOn":review_on
    })
}

fn decision(
    workspace: &str,
    member: &str,
    request: &str,
    kind: &str,
    single_operator: bool,
) -> Value {
    json!({
        "workspaceId":workspace,"memberId":member,"requestId":request,"decision":kind,
        "reason":"Reviewed against the risk appetite statement.","singleOperator":single_operator
    })
}

/// The newest activity event of `kind` the member can read.
async fn activity_event(app: &Router, cookie: &str, kind: &str) -> Value {
    let (status, page) = call(app, "/api/workspace/activity", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == kind)
        .cloned()
        .unwrap_or_else(|| panic!("no {kind} event in {page}"))
}

/// Every My work item of `kind` the member is asked to do, across the groups.
async fn work_items(app: &Router, cookie: &str, kind: &str) -> Vec<Value> {
    let (status, work) = call(app, "/api/my-work", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap().clone())
        .filter(|item| item["kind"] == kind)
        .collect()
}

/// Only an internal approver who neither proposed the acceptance nor owns the risk decides it: the
/// external auditor and a member without approval are refused on every risk acceptance route, the
/// proposer and the risk owner are told why, a stale decision is rejected, another workspace reads
/// as missing, and the activity log records the proposer, the approver and the rule.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_independent_internal_approver_decides_a_risk_acceptance_and_no_one_else() {
    let pool = database().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let recorder = sign_in(&pool, &app, &workspace, "recorder", Role::Operator).await;
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let contributor = sign_in(&pool, &app, &workspace, "contributor", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner','contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'contributor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let auditor = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "approver", Role::Operator).await;

    let risk = record_risk(
        &app, &recorder, &workspace, "recorder", "accepted", "owner", "accept",
    )
    .await;
    let path = format!("{RISKS}/{}/acceptances", risk["id"].as_str().unwrap());
    let review_on = in_days(90);
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));

    // The auditor and a member who does not manage the program cannot propose one.
    for (cookie, member) in [(&auditor, "auditor"), (&contributor, "contributor")] {
        assert_eq!(
            call(
                &app,
                &path,
                Some(cookie),
                Some(proposal(
                    &workspace,
                    member,
                    "p",
                    &risk["revision"],
                    &review_on
                ))
            )
            .await,
            wrong_role,
            "{member}"
        );
    }
    // A review date must be after today in UTC.
    assert_eq!(
        call(
            &app,
            &path,
            Some(&recorder),
            Some(proposal(
                &workspace,
                "recorder",
                "today",
                &risk["revision"],
                &in_days(0)
            ))
        )
        .await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"invalid_review_date"})
        )
    );
    let body = proposal(
        &workspace,
        "recorder",
        "propose",
        &risk["revision"],
        &review_on,
    );
    let (status, proposed) = call(&app, &path, Some(&recorder), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let acceptance = &proposed["risk"]["acceptance"];
    assert_eq!(acceptance["state"], "pending");
    assert_eq!(acceptance["reasonCode"], "RESIDUAL_RISK_WITHIN_APPETITE");
    assert_eq!(
        acceptance["reason"],
        "Residual exposure sits below the approved threshold."
    );
    assert_eq!(acceptance["reviewOn"], json!(review_on));
    assert_eq!(acceptance["proposedBy"]["id"], "recorder");
    assert_eq!(acceptance["decision"], Value::Null);
    let acceptance_id = acceptance["id"].as_str().unwrap().to_owned();
    // An exact retry answers with the original; a changed one is refused; a second proposal waits.
    let (status, replayed) = call(&app, &path, Some(&recorder), Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["risk"]["acceptance"]["id"], json!(acceptance_id));
    let mut changed = body.clone();
    changed["reasonCode"] = json!("PROPORTIONALITY_COST_VS_IMPACT");
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    assert_eq!(
        call(
            &app,
            &path,
            Some(&approver),
            Some(proposal(
                &workspace,
                "approver",
                "again",
                &risk["revision"],
                &review_on
            ))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"acceptance_pending"}))
    );
    // My work asks an independent approver to decide it, never the proposer or the risk owner.
    let asked = work_items(&app, &approver, "risk_acceptance_decision").await;
    assert_eq!(asked.len(), 1, "{asked:?}");
    for (cookie, member) in [(&recorder, "recorder"), (&owner, "owner")] {
        let asked = work_items(&app, cookie, "risk_acceptance_decision").await;
        assert!(asked.is_empty(), "{member}: {asked:?}");
    }

    let decide = format!("{path}/{acceptance_id}/decision");
    // The auditor and a member without approval are refused; another workspace reads as missing.
    for (cookie, member) in [(&auditor, "auditor"), (&contributor, "contributor")] {
        assert_eq!(
            call(
                &app,
                &decide,
                Some(cookie),
                Some(decision(&workspace, member, "d", "approved", false))
            )
            .await,
            wrong_role,
            "{member}"
        );
    }
    assert_eq!(
        call(
            &app,
            &decide,
            Some(&foreign),
            Some(decision(
                &foreign_workspace,
                "approver",
                "d",
                "approved",
                false
            ))
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    // The proposer and the risk owner are told why; neither may reject alone.
    for (cookie, member, refusal) in [
        (&recorder, "recorder", "approver_is_proposer"),
        (&owner, "owner", "approver_is_risk_owner"),
    ] {
        for kind in ["approved", "rejected"] {
            assert_eq!(
                call(
                    &app,
                    &decide,
                    Some(cookie),
                    Some(decision(&workspace, member, "d", kind, false))
                )
                .await,
                (StatusCode::FORBIDDEN, json!({"error":refusal})),
                "{member} {kind}"
            );
        }
        assert_eq!(
            call(
                &app,
                &decide,
                Some(cookie),
                Some(decision(&workspace, member, "d", "rejected", true))
            )
            .await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"})),
            "{member}"
        );
    }
    // An independent approver cannot claim the single-operator mark.
    assert_eq!(
        call(
            &app,
            &decide,
            Some(&approver),
            Some(decision(&workspace, "approver", "mark", "approved", true))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    let (status, approved) = call(
        &app,
        &decide,
        Some(&approver),
        Some(decision(
            &workspace, "approver", "approve", "approved", false,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let decided = &approved["risk"]["acceptance"];
    assert_eq!(decided["state"], "approved");
    assert_eq!(decided["decision"]["decision"], "approved");
    assert_eq!(decided["decision"]["decidedBy"]["id"], "approver");
    assert_eq!(decided["decision"]["singleOperator"], false);
    let (status, replayed) = call(
        &app,
        &decide,
        Some(&approver),
        Some(decision(
            &workspace, "approver", "approve", "approved", false,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(
        call(
            &app,
            &decide,
            Some(&owner),
            Some(decision(&workspace, "owner", "late", "approved", true))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"acceptance_already_decided"})
        )
    );
    assert_eq!(
        call(
            &app,
            &path,
            Some(&recorder),
            Some(proposal(
                &workspace,
                "recorder",
                "early",
                &risk["revision"],
                &review_on
            ))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"acceptance_in_force"}))
    );
    let (status, listed) = call(&app, RISKS, Some(&recorder), None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["risks"][0]["acceptance"], *decided);

    // The activity log names the proposer, the approver and the rule.
    let proposed_event = activity_event(&app, &recorder, "risk_acceptance_proposed").await;
    assert_eq!(proposed_event["memberId"], "recorder");
    assert_eq!(proposed_event["riskId"], risk["id"]);
    assert_eq!(
        proposed_event["riskAcceptance"]["proposedBy"]["id"],
        "recorder"
    );
    assert_eq!(proposed_event["riskAcceptance"]["singleOperator"], false);
    let approved_event = activity_event(&app, &recorder, "risk_acceptance_approved").await;
    assert_eq!(approved_event["memberId"], "approver");
    assert_eq!(approved_event["riskTitle"], risk["title"]);
    assert_eq!(
        approved_event["riskAcceptance"]["proposedBy"]["id"],
        "recorder"
    );
    assert_eq!(
        approved_event["riskAcceptance"]["reasonCode"],
        "RESIDUAL_RISK_WITHIN_APPETITE"
    );
    assert_eq!(approved_event["riskAcceptance"]["singleOperator"], false);

    // A risk treated otherwise is not accepted.
    let mitigated = record_risk(
        &app,
        &recorder,
        &workspace,
        "recorder",
        "mitigated",
        "owner",
        "mitigate",
    )
    .await;
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{}/acceptances", mitigated["id"].as_str().unwrap()),
            Some(&recorder),
            Some(proposal(
                &workspace,
                "recorder",
                "mitigated",
                &mitigated["revision"],
                &review_on
            )),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"treatment_not_accept"})
        )
    );

    // A proposal for a revision the risk has moved past is stale: it cannot be decided, and reads
    // as superseded, so a new acceptance of the current revision is needed.
    let stale = record_risk(
        &app, &recorder, &workspace, "recorder", "stale", "owner", "accept",
    )
    .await;
    let stale_path = format!("{RISKS}/{}/acceptances", stale["id"].as_str().unwrap());
    let (status, stale_proposed) = call(
        &app,
        &stale_path,
        Some(&recorder),
        Some(proposal(
            &workspace,
            "recorder",
            "stale",
            &stale["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{stale_proposed}");
    let stale_id = stale_proposed["risk"]["acceptance"]["id"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            &stale_path,
            Some(&recorder),
            Some(proposal(
                &workspace,
                "recorder",
                "old",
                &json!(0),
                &review_on
            ))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    let (status, revised) = call(
        &app,
        &format!("{RISKS}/{}/revisions", stale["id"].as_str().unwrap()),
        Some(&recorder),
        Some(json!({
            "workspaceId":workspace,"memberId":"recorder","requestId":"reassess","expectedRevision":1,
            "title":"Risk stale","riskStatement":"A provider outage could delay payouts.",
            "ownerMemberId":"owner","likelihood":"high","impact":"medium",
            "treatment":{"strategy":"accept","rationale":"Retained exposure is reviewed monthly."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["risk"]["acceptance"]["state"], "superseded");
    assert_eq!(
        call(
            &app,
            &format!("{stale_path}/{stale_id}/decision"),
            Some(&approver),
            Some(decision(&workspace, "approver", "stale", "approved", false))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    assert_eq!(
        call(
            &app,
            &stale_path,
            Some(&recorder),
            Some(proposal(
                &workspace,
                "recorder",
                "behind",
                &json!(1),
                &review_on
            ))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
}

/// On a team of one, the proposer who owns the risk approves it alone only with the "no
/// independent approver" mark, which the decision, the activity log, the engagement auditor's
/// read-only view and the signed handoff all carry. An accepted risk past its review date returns
/// to the owner's queue, and a pending acceptance is asked only of independent approvers.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_single_operator_accepts_a_risk_only_with_the_mark_and_the_auditor_reads_it() {
    let pool = database().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let solo = sign_in(&pool, &app, &workspace, "solo", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let auditor = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;

    let risk = record_risk(&app, &solo, &workspace, "solo", "solo", "solo", "accept").await;
    let path = format!("{RISKS}/{}/acceptances", risk["id"].as_str().unwrap());
    let (status, proposed) = call(
        &app,
        &path,
        Some(&solo),
        Some(proposal(
            &workspace,
            "solo",
            "solo",
            &risk["revision"],
            &in_days(30),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let acceptance_id = proposed["risk"]["acceptance"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // A pending acceptance is asked of the independent approver, never of its proposer.
    let asked = work_items(&app, &approver, "risk_acceptance_decision").await;
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0]["id"], risk["id"]);
    assert_eq!(asked[0]["parentId"], json!(acceptance_id));
    assert_eq!(asked[0]["primaryAction"], "decide_risk_acceptance");
    assert!(
        work_items(&app, &solo, "risk_acceptance_decision")
            .await
            .is_empty()
    );

    let decide = format!("{path}/{acceptance_id}/decision");
    assert_eq!(
        call(
            &app,
            &decide,
            Some(&solo),
            Some(decision(&workspace, "solo", "plain", "approved", false))
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"approver_is_proposer"})
        )
    );
    let (status, approved) = call(
        &app,
        &decide,
        Some(&solo),
        Some(decision(&workspace, "solo", "alone", "approved", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(
        approved["risk"]["acceptance"]["decision"]["singleOperator"],
        true
    );
    assert_eq!(
        approved["risk"]["acceptance"]["decision"]["decidedBy"]["id"],
        "solo"
    );
    // A retry with another mark is refused.
    assert_eq!(
        call(
            &app,
            &decide,
            Some(&solo),
            Some(decision(&workspace, "solo", "alone", "approved", false))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let event = activity_event(&app, &solo, "risk_acceptance_approved").await;
    assert_eq!(event["riskAcceptance"]["singleOperator"], true);
    assert!(
        work_items(&app, &approver, "risk_acceptance_decision")
            .await
            .is_empty()
    );

    // The engagement's auditor reads the selected risk with its acceptance and the mark, with no
    // membership status, and cannot decide it; the signed handoff carries the same record.
    let binding = json!({"workspaceId":workspace,"memberId":"solo"});
    let (status, vendor) = call(
        &app,
        "/api/vendors",
        Some(&solo),
        Some(json!({
            "workspaceId":workspace,"memberId":"solo","requestId":"vendor","name":"Courier Mail",
            "service":"Synthetic hosted service","ownerMemberId":"solo","dataShared":"none",
            "processingRole":"none","country":"Ireland"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{vendor}");
    let (status, engagement) = call(
        &app,
        "/api/audit-engagements",
        Some(&solo),
        Some(json!({
            "workspaceId":workspace,"memberId":"solo","requestId":"audit","title":"Risk audit",
            "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2027-01-01",
            "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31",
            "selections":[],"vendorIds":[vendor["vendor"]["id"]]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement = engagement["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/release"),
        Some(&solo),
        Some(binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let add = format!("/api/audit-engagements/{engagement}/evidence");
    let mut adding = binding.clone();
    adding["riskIds"] = json!(["999999999"]);
    assert_eq!(
        call(&app, &add, Some(&solo), Some(adding.clone())).await.0,
        StatusCode::CONFLICT
    );
    adding["riskIds"] = json!([risk["id"]]);
    let (status, added) = call(&app, &add, Some(&solo), Some(adding.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(
        call(&app, &add, Some(&solo), Some(adding)).await.0,
        StatusCode::OK
    );
    let (status, detail) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}"),
        Some(&auditor),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let selected = &detail["risks"][0];
    assert_eq!(selected["id"], risk["id"]);
    assert_eq!(selected["revision"], 1);
    assert_eq!(selected["acceptance"]["proposedBy"]["id"], "solo");
    assert_eq!(
        selected["acceptance"]["reasonCode"],
        "RESIDUAL_RISK_WITHIN_APPETITE"
    );
    assert_eq!(selected["acceptance"]["reviewOn"], json!(in_days(30)));
    assert_eq!(
        selected["acceptance"]["decision"]["decidedBy"]["id"],
        "solo"
    );
    assert_eq!(selected["acceptance"]["decision"]["singleOperator"], true);
    assert_eq!(
        selected["acceptance"]["decision"]["decidedBy"].get("active"),
        None
    );
    assert_eq!(selected["owner"].get("active"), None);
    assert_eq!(
        call(
            &app,
            &decide,
            Some(&auditor),
            Some(decision(
                &workspace, "auditor", "auditor", "rejected", false
            ))
        )
        .await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let (status, handoff) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/export"),
        Some(&solo),
        Some(binding),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_eq!(handoff["risks"][0]["acceptance"], selected["acceptance"]);

    // Past its review date, the accepted risk returns to its owner's queue, and only theirs while
    // they manage the program.
    assert!(
        work_items(&app, &solo, "risk_acceptance_review")
            .await
            .is_empty()
    );
    sqlx::query(
        "UPDATE program_risk_acceptances SET review_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let due = work_items(&app, &solo, "risk_acceptance_review").await;
    assert_eq!(due.len(), 1, "{due:?}");
    assert_eq!(due[0]["id"], risk["id"]);
    assert_eq!(
        due[0]["dueOn"],
        json!(Utc::now().date_naive().pred_opt().unwrap().to_string())
    );
    assert!(
        work_items(&app, &approver, "risk_acceptance_review")
            .await
            .is_empty()
    );
    let (status, listed) = call(&app, RISKS, Some(&solo), None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["risks"][0]["acceptance"]["state"], "review_due");
    let (status, renewed) = call(
        &app,
        &path,
        Some(&solo),
        Some(proposal(
            &workspace,
            "solo",
            "renew",
            &risk["revision"],
            &in_days(60),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{renewed}");
    assert_eq!(renewed["risk"]["acceptance"]["state"], "pending");
    assert!(
        work_items(&app, &solo, "risk_acceptance_review")
            .await
            .is_empty()
    );
}
