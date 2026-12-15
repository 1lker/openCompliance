use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::{
    access::{self, Role},
    control_register::tests::{ORIGIN, call, sign_in, sign_in_for},
    remediation_tasks::tests::record_google_run,
};

async fn person(pool: &PgPool, workspace: &str, member: Option<&str>) -> Value {
    sqlx::query_scalar::<_, Option<Value>>(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        person_json("$1::text", "$2::text")
    )))
    .bind(workspace)
    .bind(member)
    .fetch_one(pool)
    .await
    .unwrap()
    .unwrap_or(Value::Null)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn people_are_named_from_their_own_workspace_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    for (space, member, role) in [
        (&workspace, "named", Role::Operator),
        (&workspace, "unnamed", Role::Reviewer),
        (&workspace, "email-only", Role::Operator),
        (&workspace, "former", Role::Tester),
        (&other_workspace, "named", Role::Operator),
        (&other_workspace, "elsewhere", Role::Operator),
    ] {
        crate::members::codes::issue_code(&pool, space, member, role, None)
            .await
            .unwrap();
    }
    crate::members::codes::revoke(&pool, &workspace, "former")
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, 'named', 'Priya Shah', NULL), ($1, 'former', 'Marco Alvarez', NULL),
                ($1, 'email-only', NULL, 'email-only@example.invalid'),
                ($2, 'named', 'Someone Else', NULL), ($2, 'unnamed', 'Daniel Okafor', NULL),
                ($2, 'elsewhere', 'Lena Fischer', NULL)
         ON CONFLICT (workspace_id, member_id) DO UPDATE
             SET display_name = EXCLUDED.display_name, contact_email = EXCLUDED.contact_email",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();

    for (member, expected) in [
        (
            Some("named"),
            json!({"id":"named","displayName":"Priya Shah","active":true}),
        ),
        (
            Some("unnamed"),
            json!({"id":"unnamed","displayName":"","active":true}),
        ),
        (
            Some("email-only"),
            json!({"id":"email-only","displayName":"email-only@example.invalid","active":true}),
        ),
        (
            Some("former"),
            json!({"id":"former","displayName":"Marco Alvarez","active":false}),
        ),
        (
            Some("elsewhere"),
            json!({"id":"elsewhere","displayName":"","active":false}),
        ),
        (None, Value::Null),
    ] {
        assert_eq!(
            person(&pool, &workspace, member).await,
            expected,
            "{member:?}"
        );
    }
    let named: PersonRef =
        serde_json::from_value(person(&pool, &other_workspace, Some("named")).await).unwrap();
    assert_eq!(named.display_name, "Someone Else");
}

/// Every person object in `value`: an object with a display name.
fn people_in(value: &Value) -> Vec<&Value> {
    match value {
        Value::Object(map) => {
            let own = map.contains_key("displayName").then_some(value);
            own.into_iter()
                .chain(map.values().flat_map(people_in))
                .collect()
        }
        Value::Array(items) => items.iter().flat_map(people_in).collect(),
        _ => Vec::new(),
    }
}

/// Asserts that `body`, a response `role` got from `path`, names somebody, names only members of
/// the session workspace (`here` ends their names) and carries membership status for an operator
/// only. Covers person objects and the plain `*DisplayName` strings alike.
fn assert_names_session_workspace_only(role: &str, path: &str, body: &Value, here: &str) {
    fn plain_names<'a>(value: &'a Value, found: &mut Vec<(&'a str, &'a str)>) {
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    if let (true, Some(name)) = (key.ends_with("DisplayName"), item.as_str()) {
                        found.push((key, name));
                    }
                    plain_names(item, found);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| plain_names(item, found)),
            _ => {}
        }
    }
    let people = people_in(body);
    let mut plain = Vec::new();
    plain_names(body, &mut plain);
    assert!(
        people
            .iter()
            .any(|person| person["displayName"].as_str().unwrap().ends_with(here)),
        "{role} {path} names nobody: {body}"
    );
    for person in people {
        let name = person["displayName"].as_str().unwrap();
        assert!(
            name.ends_with(here),
            "{role} {path} named {person} from another workspace"
        );
        if person.get("id").is_some() {
            assert_eq!(
                person.get("active").is_some(),
                role == "operator",
                "{role} {path}: membership status of {person}"
            );
        }
    }
    for (key, name) in plain {
        assert!(
            name.ends_with(here),
            "{role} {path}: {key} {name:?} is not a member of the session workspace"
        );
    }
}

async fn routes_app(pool: &PgPool) -> axum::Router {
    crate::app(
        crate::AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: access::AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        std::path::Path::new("unused"),
    )
}

async fn created(app: &axum::Router, path: &str, cookie: &str, body: Value) -> Value {
    let (status, response) = call(app, path, Some(cookie), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{path}: {response}");
    response
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_route_names_people_from_the_session_workspace_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let app = routes_app(&pool).await;
    let w = access::random_token().unwrap();
    let x = access::random_token().unwrap();
    // Each member's name ends with their workspace, so a name read from any other workspace (this
    // run's second one or one left by an earlier run) is caught.
    let here = format!("of {w}");
    let mut failed_check = None;
    let mut cookies = std::collections::HashMap::new();
    for space in [&w, &x] {
        for (member, role) in [
            ("op", Role::Operator),
            ("owner", Role::Operator),
            ("apr", Role::Operator),
            ("tst", Role::Tester),
            ("rev", Role::Reviewer),
            ("chk", Role::Reviewer),
        ] {
            // The check reviewer may read a failed check of the session workspace, recorded once
            // the workspace has members.
            if space == &w && member == "chk" {
                failed_check = Some(
                    record_google_run(
                        &pool,
                        &w,
                        "C03northwind",
                        chrono::Utc::now() - chrono::Duration::hours(2),
                        &[true, false],
                        None,
                    )
                    .await,
                );
            }
            let check = failed_check.as_deref().filter(|_| space == &w);
            let cookie = sign_in_for(&pool, &app, space, member, role, check).await;
            if space == &w {
                cookies.insert(member, cookie);
            }
            sqlx::query(
                "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
            )
            .bind(space)
            .bind(member)
            .bind(format!("{member} of {space}"))
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    let failed_check = failed_check.unwrap();
    let (op, tst, rev, chk) = (
        &cookies["op"],
        &cookies["tst"],
        &cookies["rev"],
        &cookies["chk"],
    );
    let binding = |member: &str, request: &str| json!({"workspaceId": w, "memberId": member, "requestId": request});
    let with = |mut body: Value, fields: Value| {
        body.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        body
    };

    let finding = created(
        &app,
        "/api/external-findings",
        op,
        with(
            binding("op", "names-finding"),
            json!({
                "title": "Payment API penetration test", "scope": "Checkout API",
                "testerMemberId": "tst", "remediationOwnerMemberId": "owner"
            }),
        ),
    )
    .await;
    let finding_path = format!("/api/external-findings/{}", finding["id"].as_str().unwrap());
    let report = created(
        &app,
        &format!("{finding_path}/reports"),
        tst,
        with(
            binding("tst", "names-report"),
            json!({
                "assessedOn": "2026-01-10", "documentReference": "pentest-2026-01.pdf",
                "documentDigest": format!("sha256:{}", "a".repeat(64)),
                "summary": "Session tokens outlive sign-out", "outcome": "finding_confirmed"
            }),
        ),
    )
    .await;
    let due: String = sqlx::query_scalar("SELECT ((now() AT TIME ZONE 'UTC')::date + 7)::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    let today: String = sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut vendor = created(
        &app,
        "/api/vendors",
        op,
        with(
            binding("op", "names-vendor"),
            json!({
                "name": "Courier Mail", "service": "Transactional email", "ownerMemberId": "owner",
                "dataShared": "none", "processingRole": "none", "country": "Ireland"
            }),
        ),
    )
    .await["vendor"]
        .clone();
    let vendor_path = format!("/api/vendors/{}", vendor["id"].as_str().unwrap());
    let mut vendor_finding = Value::Null;
    for (step, request, fields) in [
        (
            "tier",
            "names-tier",
            json!({"answers": {"system_access": "no", "service_dependency": "no"}}),
        ),
        (
            "approval",
            "names-approve",
            json!({"approvedOn": today, "conditions": "Annual report on file"}),
        ),
        ("use", "names-use", json!({})),
        (
            "reviews",
            "names-review",
            json!({
                "reviewedOn": today, "decision": "continue",
                "findings": [{"title": "No breach notice window", "description": "The contract sets none."}]
            }),
        ),
    ] {
        let mut body = with(binding("op", request), fields);
        body["expectedRevision"] = vendor["revision"].clone();
        let step_response = created(&app, &format!("{vendor_path}/{step}"), op, body).await;
        vendor = step_response["vendor"].clone();
        if step == "reviews" {
            vendor_finding = step_response["review"]["findings"][0]["id"].clone();
        }
    }
    // The vendor finding's remediation item is owned by a member of this workspace.
    let (status, item) = call(
        &app,
        "/api/remediations",
        Some(op),
        Some(with(
            binding("op", "names-vendor-remediation"),
            json!({
                "sourceKind": "vendor_finding", "sourceId": vendor_finding,
                "ownerMemberId": "owner", "severity": "high"
            }),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{item}");
    let selection = json!({"kind": "report", "findingId": finding["id"], "reportId": report["id"]});
    let engagement = created(
        &app,
        "/api/audit-engagements",
        op,
        with(
            binding("op", "names-engagement"),
            json!({
                "title": "January sample", "periodFrom": "2026-01-01", "periodUntil": "2026-02-01",
                "accessStartsOn": "2026-01-01", "accessEndsOn": "2999-12-31",
                "reviewerMemberId": "rev", "selections": [selection], "vendorIds": [vendor["id"]]
            }),
        ),
    )
    .await;
    let engagement_path = format!(
        "/api/audit-engagements/{}",
        engagement["id"].as_str().unwrap()
    );
    let (status, released) = call(
        &app,
        &format!("{engagement_path}/release"),
        Some(op),
        Some(json!({"workspaceId": w, "memberId": "op"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let (status, task) = call(
        &app,
        "/api/remediations",
        Some(op),
        Some(with(
            binding("op", "names-remediation"),
            json!({
                "sourceKind": "external_finding", "sourceId": finding["id"],
                "ownerMemberId": "owner", "severity": "high", "dueOn": due,
                "dueReason": "Agreed with the owner."
            }),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    created(&app, &format!("{engagement_path}/feedback"), rev, with(binding("rev", "names-follow-up"), json!({
        "action": "follow_up", "selection": selection, "prompt": "Please confirm the report date."
    })))
    .await;
    created(&app, "/api/controls", op, with(binding("op", "names-control"), json!({
        "title": "Quarterly access review", "objective": "Review production access.",
        "scope": "Production accounts", "ownerMemberId": "owner", "applicability": "applicable",
        "nextReviewOn": "2026-01-02"
    })))
    .await;
    let scope = created(
        &app,
        "/api/program/scope",
        op,
        with(
            binding("op", "names-scope"),
            json!({
                "kind": "system", "name": "Checkout", "description": "Payment capture"
            }),
        ),
    )
    .await;
    created(&app, "/api/program/risks", op, with(binding("op", "names-risk"), json!({
        "title": "Delayed settlement", "riskStatement": "A provider outage could delay payouts.",
        "ownerMemberId": "owner", "scopeEntryIds": [scope["entry"]["id"]],
        "likelihood": "medium", "impact": "high",
        "treatment": {"strategy": "accept", "rationale": "Review the exposure monthly."}
    })))
    .await;
    created(
        &app,
        "/api/program/policies",
        op,
        with(
            binding("op", "names-policy"),
            json!({
                "title": "Release approval policy", "content": "Record every release decision."
            }),
        ),
    )
    .await;

    let (status, review) = call(
        &app,
        &format!("/api/checks/{failed_check}/review"),
        Some(op),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"].as_str().unwrap();
    let exceptions = format!("/api/checks/{failed_check}/exceptions");
    let expires = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let (status, proposed) = call(
        &app,
        &exceptions,
        Some(op),
        Some(with(
            binding("op", "names-exception"),
            json!({
                "evidenceRevisionDigest": digest, "ownerMemberId": "owner", "expiresAt": expires,
                "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
                "reason": "Hardware keys ship next month."
            }),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    assert_names_session_workspace_only("operator", "propose exception", &proposed, &here);
    let (status, decided) = call(
        &app,
        &format!(
            "{exceptions}/{}/decision",
            proposed["exception"]["id"].as_str().unwrap()
        ),
        Some(&cookies["apr"]),
        Some(with(
            binding("apr", "names-decision"),
            json!({
                "evidenceRevisionDigest": digest, "decision": "approved",
                "reason": "Compensating review is in place."
            }),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_names_session_workspace_only("operator", "decide exception", &decided, &here);
    let exception_read = format!("{exceptions}?evidenceRevisionDigest={digest}");

    let report_path = format!(
        "{engagement_path}/findings/{}/reports/{}",
        finding["id"].as_str().unwrap(),
        report["id"].as_str().unwrap()
    );
    let picker = format!("/api/workspace/members?workspaceId={w}&memberId=op&role=operator");
    let routes: Vec<(&str, &String, Vec<String>)> = vec![
        (
            "operator",
            op,
            vec![
                "/api/external-findings".into(),
                finding_path.clone(),
                "/api/audit-engagements".into(),
                engagement_path.clone(),
                format!("{engagement_path}/feedback"),
                report_path.clone(),
                "/api/controls".into(),
                "/api/workspace/readiness/needs-attention".into(),
                "/api/workspace/activity".into(),
                "/api/program/scope".into(),
                "/api/program/risks".into(),
                "/api/program/policies".into(),
                picker,
                "/api/vendors".into(),
                vendor_path.clone(),
                format!("{vendor_path}/revisions"),
                "/api/remediations".into(),
                exception_read.clone(),
                "/api/workspace/readiness/exceptions".into(),
            ],
        ),
        (
            "tester",
            tst,
            vec!["/api/external-findings".into(), finding_path.clone()],
        ),
        ("check reviewer", chk, vec![exception_read]),
        (
            "reviewer",
            rev,
            vec![
                "/api/audit-engagements".into(),
                engagement_path.clone(),
                format!("{engagement_path}/feedback"),
                report_path,
                "/api/vendors".into(),
                vendor_path.clone(),
                format!("{vendor_path}/revisions"),
            ],
        ),
    ];
    for (role, cookie, paths) in routes {
        for path in paths {
            let (status, body) = call(&app, &path, Some(cookie), None).await;
            assert_eq!(status, StatusCode::OK, "{role} {path}: {body}");
            assert_names_session_workspace_only(role, &path, &body, &here);
        }
    }

    // The reviewer's vendor reads are in Activity by now; each names the reviewer.
    let (status, activity) = call(
        &app,
        "/api/workspace/activity?reads=include",
        Some(op),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let vendor_read = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "audit_vendor_read")
        .unwrap_or_else(|| panic!("no vendor read in {activity}"));
    assert_eq!(vendor_read["member"]["displayName"], format!("rev {here}"));
    assert_names_session_workspace_only("operator", "activity", &activity, &here);

    // The vendor finding's remediation owner is named like every person, with status for
    // operators only.
    for (role, cookie) in [("operator", op), ("reviewer", rev)] {
        let (status, page) = call(&app, &vendor_path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{role}: {page}");
        let owner = &page["reviews"][0]["findings"][0]["remediation"]["owner"];
        assert_eq!(
            owner["displayName"],
            format!("owner {here}"),
            "{role}: {page}"
        );
        assert_eq!(
            owner.get("active").is_some(),
            role == "operator",
            "{role}: {owner}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_owner_who_stays_as_a_reviewer_is_still_a_member() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let app = routes_app(&pool).await;
    let w = access::random_token().unwrap();
    let op = sign_in(&pool, &app, &w, "op", Role::Operator).await;
    for owner in ["keeper", "gone"] {
        sign_in(&pool, &app, &w, owner, Role::Operator).await;
        created(&app, "/api/controls", &op, json!({
            "workspaceId": w, "memberId": "op", "requestId": format!("owned-by-{owner}"),
            "title": format!("Control of {owner}"), "objective": "Review production access.",
            "scope": "Production accounts", "ownerMemberId": owner, "applicability": "applicable",
            "nextReviewOn": "2026-01-02"
        }))
        .await;
        crate::members::codes::revoke(&pool, &w, owner)
            .await
            .unwrap();
    }
    sign_in(&pool, &app, &w, "keeper", Role::Reviewer).await;

    let (_, controls) = call(&app, "/api/controls", Some(&op), None).await;
    let (_, attention) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&op),
        None,
    )
    .await;
    for (owner, member) in [("keeper", true), ("gone", false)] {
        let control = controls["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|control| control["ownerMemberId"] == owner)
            .unwrap();
        assert_eq!(control["owner"]["active"], member, "{control}");
        assert_eq!(control["ownerActive"], false, "{control}");
        let row = people_in(&attention)
            .into_iter()
            .find(|person| person["id"] == owner)
            .unwrap_or_else(|| panic!("{owner} missing from {attention}"));
        assert_eq!(row["active"], member, "{attention}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn email_only_profile_falls_back_across_members_assignments_activity_and_audit() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let app = routes_app(&pool).await;
    let w = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &w, "op-admin", Role::Operator).await;
    let fallback = sign_in(&pool, &app, &w, "m-fallback", Role::Operator).await;
    let _reviewer = sign_in(&pool, &app, &w, "rev-only", Role::Reviewer).await;

    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, 'op-admin', 'Priya Shah', 'priya@example.invalid'),
                ($1, 'm-fallback', NULL, 'fallback-only@example.invalid'),
                ($1, 'rev-only', NULL, 'reviewer-fallback@example.invalid')
         ON CONFLICT (workspace_id, member_id) DO UPDATE
             SET display_name = EXCLUDED.display_name, contact_email = EXCLUDED.contact_email",
    )
    .bind(&w)
    .execute(&pool)
    .await
    .unwrap();

    // 1. GET /api/workspace/members (unfiltered + prefix search by contact_email when display_name IS NULL).
    let (status, picker) = call(
        &app,
        &format!("/api/workspace/members?workspaceId={w}&memberId=op-admin&role=operator"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{picker}");
    let fallback_picker = picker["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["memberId"] == "m-fallback")
        .unwrap_or_else(|| panic!("m-fallback missing from {picker}"));
    assert_eq!(
        fallback_picker["displayName"], "fallback-only@example.invalid",
        "{fallback_picker}"
    );
    assert_eq!(
        fallback_picker["contactEmail"], "fallback-only@example.invalid",
        "{fallback_picker}"
    );

    let (status, prefixed) = call(
        &app,
        &format!(
            "/api/workspace/members?workspaceId={w}&memberId=op-admin&role=operator&prefix=fallback-only"
        ),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{prefixed}");
    assert_eq!(prefixed["memberIds"], json!(["m-fallback"]), "{prefixed}");
    assert_eq!(
        prefixed["members"][0]["displayName"], "fallback-only@example.invalid",
        "{prefixed}"
    );

    // 2. GET /api/members (unfiltered + search).
    let (status, directory) = call(
        &app,
        "/api/members?search=fallback-only",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{directory}");
    let members = directory["members"].as_array().unwrap();
    assert_eq!(members.len(), 1, "{directory}");
    assert_eq!(members[0]["memberId"], "m-fallback");
    assert_eq!(members[0]["displayName"], "fallback-only@example.invalid");
    assert_eq!(members[0]["contactEmail"], "fallback-only@example.invalid");

    // 3. Record an activity event and audit engagement as m-fallback (display_name IS NULL).
    created(
        &app,
        "/api/program/scope",
        &fallback,
        json!({
            "workspaceId": w,
            "memberId": "m-fallback",
            "requestId": "fallback-scope-1",
            "kind": "system",
            "name": "Fallback Service",
            "description": "Created by an email-only profile."
        }),
    )
    .await;

    let (status, activity) = call(
        &app,
        "/api/workspace/activity?q=fallback-only@example.invalid",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    assert!(
        events.iter().any(|event| {
            let person = if event["actor"].is_object() {
                &event["actor"]
            } else {
                &event["member"]
            };
            person["id"] == "m-fallback" && person["displayName"] == "fallback-only@example.invalid"
        }),
        "Workspace Activity search must find email-only profile by fallback email: {activity}"
    );

    // 4. Audit engagement dual-field parity (createdByDisplayName matches createdBy.displayName,
    // and reviewer team displayName falls back to contact_email).
    let control = created(
        &app,
        "/api/controls",
        &fallback,
        json!({
            "workspaceId": w,
            "memberId": "m-fallback",
            "requestId": "fallback-control-1",
            "title": "Fallback access review",
            "scope": "Production",
            "objective": "Verify email-only profile fallback.",
            "ownerMemberId": "m-fallback",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        }),
    )
    .await;
    let control_id = control["control"]["id"].as_str().unwrap();
    let engagement = created(
        &app,
        "/api/audit-engagements",
        &fallback,
        json!({
            "workspaceId": w,
            "memberId": "m-fallback",
            "requestId": "fallback-engagement-1",
            "title": "Fallback Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "rev-only",
            "selections": [],
            "controlIds": [control_id]
        }),
    )
    .await;
    let engagement_id = engagement["id"].as_str().unwrap();
    let (status, detail) = call(
        &app,
        &format!("/api/audit-engagements/{engagement_id}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["engagement"]["createdBy"]["displayName"], "fallback-only@example.invalid",
        "{detail}"
    );
    assert_eq!(
        detail["engagement"]["createdByDisplayName"], "fallback-only@example.invalid",
        "createdByDisplayName must match createdBy.displayName: {detail}"
    );
    let rev = detail["reviewers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["memberId"] == "rev-only")
        .unwrap_or_else(|| panic!("rev-only missing from {detail}"));
    assert_eq!(
        rev["displayName"], "reviewer-fallback@example.invalid",
        "{rev}"
    );
    assert_eq!(
        rev["invitedByDisplayName"], "fallback-only@example.invalid",
        "{rev}"
    );
}
