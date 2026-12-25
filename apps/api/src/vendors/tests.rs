use std::path::Path;

use axum::{
    Extension, Router,
    body::Body,
    http::{Request, header},
};
use chrono::{Days, NaiveDate};
use open_compliance_connectors::{connector_inventory, vendor_apps};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    access::AccessPolicy,
    connector_contract::Provider,
    control_register::tests::{ORIGIN, call, export_csv, import_csv, outcomes, sign_in},
    github_routes::tests::harness::skewed_pool,
    my_work,
};

mod comments;

const VENDORS: &str = "/api/vendors";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    today: NaiveDate,
}

fn router(pool: &PgPool) -> Router {
    crate::app(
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

/// The app on the same database with its clock at noon UTC on `day`, through the database
/// clock seam. Sessions signed in on the real clock stay valid on an earlier day.
async fn app_on(day: NaiveDate) -> (Router, PgPool) {
    let noon = day.and_hms_opt(12, 0, 0).unwrap().and_utc();
    let offset = format!("{} seconds", (noon - Utc::now()).num_seconds());
    let pool = skewed_pool(DATABASE, &offset).await;
    (router(&pool), pool)
}

/// A review date far enough back that the review, and the next one it schedules, are in the
/// past on every day the tests run.
fn past_review_day() -> NaiveDate {
    NaiveDate::from_ymd_opt(2025, 3, 3).unwrap()
}

/// An approval before `past_review_day`, so that review sets the schedule.
fn past_approval_day() -> NaiveDate {
    NaiveDate::from_ymd_opt(2025, 2, 3).unwrap()
}

async fn fixture(due_soon_days: Option<u16>) -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    fixture_on(pool, due_soon_days).await
}

/// The fixture on a migrated database of the caller's.
async fn fixture_on(pool: PgPool, due_soon_days: Option<u16>) -> Fixture {
    let workspace = access::random_token().unwrap();
    let app = router(&pool);
    let app = match due_soon_days {
        Some(days) => app.layer(Extension(DueSoonWindow::of(days))),
        None => app,
    };
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name) VALUES ($1,'priya','Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let today = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(&pool)
        .await
        .unwrap();
    Fixture {
        pool,
        app,
        workspace,
        operator,
        today,
    }
}

impl Fixture {
    fn vendor_body(&self, request: &str, name: &str, data_shared: &str, role: &str) -> Value {
        json!({
            "workspaceId":self.workspace,"memberId":"priya","requestId":request,
            "name":name,"service":"Synthetic hosted service","ownerMemberId":"priya",
            "dataShared":data_shared,"processingRole":role,"country":"Ireland"
        })
    }

    /// Creates an engagement with an access window that stays open for the whole test. When
    /// `release` is set the audit team can open it, as an operator's release does.
    async fn engagement(&self, mut body: Value, release: bool) -> (StatusCode, Value) {
        let window = body.as_object_mut().unwrap();
        window
            .entry("accessStartsOn")
            .or_insert(json!("2026-01-01"));
        window.entry("accessEndsOn").or_insert(json!("2999-12-31"));
        let (status, created) = call(
            &self.app,
            "/api/audit-engagements",
            Some(&self.operator),
            Some(body),
        )
        .await;
        if status == StatusCode::CREATED && release {
            let (status, released) = self.engagement_command(&created, "release").await;
            assert_eq!(status, StatusCode::OK, "{released}");
        }
        (status, created)
    }

    async fn engagement_command(&self, engagement: &Value, command: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!(
                "/api/audit-engagements/{}/{command}",
                engagement["id"].as_str().unwrap()
            ),
            Some(&self.operator),
            Some(json!({"workspaceId":self.workspace,"memberId":"priya"})),
        )
        .await
    }

    async fn create(&self, request: &str, name: &str, data_shared: &str, role: &str) -> Value {
        let (status, body) = call(
            &self.app,
            VENDORS,
            Some(&self.operator),
            Some(self.vendor_body(request, name, data_shared, role)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["vendor"].clone()
    }

    async fn change(
        &self,
        vendor: &Value,
        path: &str,
        request: &str,
        extra: Value,
    ) -> (StatusCode, Value) {
        let mut body = json!({
            "workspaceId":self.workspace,"memberId":"priya","requestId":request,
            "expectedRevision":vendor["revision"]
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let path = format!("{VENDORS}/{}/{path}", vendor["id"].as_str().unwrap());
        call(&self.app, &path, Some(&self.operator), Some(body)).await
    }

    async fn changed(&self, vendor: &Value, path: &str, request: &str, extra: Value) -> Value {
        let (status, body) = self.change(vendor, path, request, extra).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {body}");
        body["vendor"].clone()
    }

    async fn tier(&self, vendor: &Value, access: &str, dependency: &str) -> Value {
        self.changed(
            vendor,
            "tier",
            &format!("tier-{}", vendor["revision"]),
            json!({"answers":{"system_access":access,"service_dependency":dependency}}),
        )
        .await
    }

    async fn approve(&self, vendor: &Value, extra: Value) -> (StatusCode, Value) {
        let mut body =
            json!({"approvedOn":self.today.to_string(),"conditions":"Annual report on file"});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        self.change(
            vendor,
            "approval",
            &format!("approve-{}", vendor["revision"]),
            body,
        )
        .await
    }

    async fn in_use(&self, vendor: &Value) -> Value {
        self.in_use_since(vendor, self.today).await
    }

    /// Approves the vendor on `approved_on` and marks it in use.
    async fn in_use_since(&self, vendor: &Value, approved_on: NaiveDate) -> Value {
        let (status, approved) = self
            .approve(
                vendor,
                json!({
                    "approvedOn":approved_on.to_string(),
                    "dpaExemptionReason":"Covered by the master agreement"
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
        self.changed(&approved["vendor"], "use", "start-use", json!({}))
            .await
    }

    async fn document_version(&self, title: &str) -> Value {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO evidence_documents (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
             VALUES ($1,$2,'confidential','priya','priya',$2) RETURNING id",
        )
        .bind(&self.workspace)
        .bind(title)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO evidence_document_versions (workspace_id,document_id,version,content_digest,size_bytes,
                 content_type,file_name,uploaded_by_member_id,request_id)
             VALUES ($1,$2,1,repeat('a',64),1024,'application/pdf','report.pdf','priya',$3)",
        )
        .bind(&self.workspace)
        .bind(id)
        .bind(format!("version-{id}"))
        .execute(&self.pool)
        .await
        .unwrap();
        json!({"documentId":id.to_string(),"version":1})
    }

    async fn read(&self, vendor: &Value) -> Value {
        let path = format!("{VENDORS}/{}", vendor["id"].as_str().unwrap());
        let (status, body) = call(&self.app, &path, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// Records a review of the vendor and returns its status and body.
    async fn review(&self, vendor: &Value, request: &str, extra: Value) -> (StatusCode, Value) {
        let mut body = json!({"reviewedOn":self.today.to_string(),"decision":"continue"});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        self.change(vendor, "reviews", request, body).await
    }
}

fn ids(rows: &Value) -> Vec<String> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_reads_only_selected_vendors_and_other_roles_are_refused() {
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
    let tester = sign_in(&fx.pool, &fx.app, &fx.workspace, "tester", Role::Tester).await;
    let participant = sign_in(&fx.pool, &fx.app, &fx.workspace, "staff", Role::Participant).await;
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let selected = fx
        .create("selected", "Payments processor", "none", "processor")
        .await;
    let unselected = fx
        .create("unselected", "Payroll provider", "none", "processor")
        .await;
    let engagement = |request: &str, vendors: Value| {
        json!({
            "workspaceId":fx.workspace,"memberId":"priya","requestId":request,"title":"2026 SOC 2 audit",
            "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2027-01-01",
            "selections":[],"vendorIds":vendors
        })
    };
    let (status, created) = fx
        .engagement(engagement("audit", json!([selected["id"]])), true)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, detail) = call(
        &fx.app,
        &format!("/api/audit-engagements/{}", created["id"].as_str().unwrap()),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["vendorIds"], json!([selected["id"]]));

    let selected_path = format!("{VENDORS}/{}", selected["id"].as_str().unwrap());
    let unselected_path = format!("{VENDORS}/{}", unselected["id"].as_str().unwrap());
    let (status, body) = call(&fx.app, &selected_path, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["vendor"]["name"], "Payments processor");
    let (status, _) = call(&fx.app, &unselected_path, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&fx.app, &selected_path, Some(&other_reviewer), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, page) = call(&fx.app, VENDORS, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&page["vendors"]), [selected["id"].as_str().unwrap()]);
    let exported = format!("{VENDORS}/export");
    let file = export_csv(&fx.app, &exported, &reviewer).await;
    assert_eq!(file.lines().count(), 2, "{file}");
    assert!(file.contains("Payments processor"), "{file}");
    let file = export_csv(&fx.app, &exported, &foreign).await;
    assert_eq!(file.lines().count(), 1, "{file}");

    let write = fx.vendor_body("refused", "Refused", "none", "none");
    for cookie in [&reviewer, &tester, &participant] {
        let (status, _) = call(&fx.app, VENDORS, Some(cookie), Some(write.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &fx.app,
            &format!("{selected_path}/approval"),
            Some(cookie),
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    for cookie in [&tester, &participant] {
        assert_eq!(
            call(&fx.app, VENDORS, Some(cookie), None).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&fx.app, &selected_path, Some(cookie), None).await.0,
            StatusCode::FORBIDDEN
        );
    }
    // Another workspace's vendor is indistinguishable from a missing one.
    assert_eq!(
        call(&fx.app, &selected_path, Some(&foreign), None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, foreign_page) = call(&fx.app, VENDORS, Some(&foreign), None).await;
    assert_eq!(foreign_page["total"], 0);
    let mut change = json!({
        "workspaceId":foreign_workspace,"memberId":"priya","requestId":"foreign","expectedRevision":1,
        "answers":{"system_access":"no","service_dependency":"no"}
    });
    let (status, _) = call(
        &fx.app,
        &format!("{selected_path}/tier"),
        Some(&foreign),
        Some(change.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    change["workspaceId"] = json!(fx.workspace);
    let (status, _) = call(
        &fx.app,
        &format!("{selected_path}/tier"),
        Some(&foreign),
        Some(change),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // An engagement cannot select another workspace's vendor.
    let foreign_vendor = {
        let mut body = fx.vendor_body("foreign-vendor", "Foreign", "none", "none");
        body["workspaceId"] = json!(foreign_workspace);
        let (status, body) = call(&fx.app, VENDORS, Some(&foreign), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["vendor"]["id"].clone()
    };
    let (status, _) = fx
        .engagement(
            engagement("foreign-selection", json!([foreign_vendor])),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // A revoked engagement no longer grants the reviewer access. It was their only engagement,
    // so their audit sign-in ends with it.
    let (status, _) = fx.engagement_command(&created, "revoke").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        call(&fx.app, &selected_path, Some(&reviewer), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Risk back links stay with operators.
    let request = Request::get("/api/program/risks/1/vendor-findings")
        .header(header::COOKIE, &reviewer)
        .body(Body::empty())
        .unwrap();
    let response = fx.app.clone().oneshot(request).await.unwrap();
    assert!(response.status().is_client_error());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_owner_gets_overdue_reviews_and_expired_certificates_in_my_work_and_the_digest() {
    let fx = fixture(None).await;
    let omar = sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let Ok(rule) = tiering::rule() else {
        panic!("tiering rule")
    };
    let reviewed_on = past_review_day();
    let due = rule.next_review(Tier::Low, reviewed_on).unwrap();
    let hosting = fx.create("hosting", "Hosting", "none", "none").await;
    let hosting = fx.tier(&hosting, "no", "no").await;
    let hosting = fx.in_use_since(&hosting, past_approval_day()).await;
    let (status, recorded) = fx
        .change(
            &hosting,
            "reviews",
            "hosting-review",
            json!({
                "reviewedOn":reviewed_on.to_string(),"decision":"continue",
                "certificate":{"name":"ISO/IEC 27001 certificate","expiresOn":due.to_string()}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    let mut body = fx.vendor_body("omars", "Payroll", "none", "none");
    body["ownerMemberId"] = json!("omar");
    let (status, omars) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{omars}");
    let omars = fx.tier(&omars["vendor"], "no", "no").await;
    let omars = fx.in_use(&omars).await;
    let ended = fx.create("ended", "Old mailer", "none", "none").await;
    let ended = fx.tier(&ended, "no", "no").await;
    let ended = fx.in_use(&ended).await;
    fx.changed(
        &ended,
        "offboarding",
        "offboard",
        json!({"endedOn":fx.today.to_string(),"dataDisposition":"deleted","confirmation":"Deletion certificate received"}),
    )
    .await;

    // One day past the review date and the certificate's expiry, both are the owner's overdue work.
    let (app, pool) = app_on(due + Days::new(1)).await;
    let (status, work) = call(&app, "/api/my-work", Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let overdue: Vec<(String, String, String, String)> = work["groups"]["overdue"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
                item["primaryAction"].as_str().unwrap().to_owned(),
                item["dueOn"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let hosting_id = hosting["id"].as_str().unwrap().to_owned();
    let expected = |kind: &str| {
        (
            kind.to_owned(),
            hosting_id.clone(),
            "record_vendor_review".to_owned(),
            due.to_string(),
        )
    };
    assert!(overdue.contains(&expected("vendor_review")), "{work}");
    assert!(overdue.contains(&expected("vendor_certificate")), "{work}");
    // Only the owner's vendors, and never an ended one.
    for group in ["overdue", "dueToday", "dueSoon", "upcoming"] {
        for item in work["groups"][group]["items"].as_array().unwrap() {
            if item["kind"] == "vendor_review" || item["kind"] == "vendor_certificate" {
                assert_eq!(item["id"], hosting["id"], "{group}: {item}");
            }
        }
    }
    let (_, omars_work) = call(&app, "/api/my-work", Some(&omar), None).await;
    assert_eq!(
        omars_work["groups"]["upcoming"]["items"][0]["id"],
        omars["id"]
    );

    // The daily digest is built from the same queue.
    let mut connection = pool.acquire().await.unwrap();
    let owner = Member::new(
        &fx.workspace,
        "priya",
        Role::Operator,
        &open_compliance_core::capabilities::UNCHANGED_INTERNAL_MEMBER,
    );
    let digest = my_work::due_work(&mut connection, &owner, None, None)
        .await
        .unwrap();
    let lines: Vec<(&str, NaiveDate, bool)> = digest
        .items
        .iter()
        .map(|item| (item.title.as_str(), item.due_on, item.overdue))
        .collect();
    assert_eq!(lines, [("Hosting", due, true), ("Hosting", due, true)]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_never_sees_the_risk_links_of_findings() {
    let fx = fixture(None).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let (status, risk) = call(
        &fx.app,
        "/api/program/risks",
        Some(&fx.operator),
        Some(json!({
            "workspaceId":fx.workspace,"memberId":"priya","requestId":"vendor-risk",
            "title":"Processor breach","riskStatement":"A processor incident.","ownerMemberId":"priya"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let vendor = fx
        .create("linked", "Payroll provider", "none", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let (status, _) = fx
        .change(
            &vendor,
            "reviews",
            "review",
            json!({
                "reviewedOn":fx.today.to_string(),"decision":"continue",
                "findings":[{"title":"Breach window","riskId":risk["risk"]["id"]}]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = fx
        .engagement(
            json!({
                "workspaceId":fx.workspace,"memberId":"priya","requestId":"audit","title":"Audit",
                "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2027-01-01",
                "selections":[],"vendorIds":[vendor["id"]]
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let path = format!("{VENDORS}/{}", vendor["id"].as_str().unwrap());
    let operator_finding = fx.read(&vendor).await["reviews"][0]["findings"][0].clone();
    assert_eq!(operator_finding["riskId"], risk["risk"]["id"]);
    let (status, body) = call(&fx.app, &path, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let finding = &body["reviews"][0]["findings"][0];
    assert_eq!(finding["title"], "Breach window");
    assert!(
        finding["riskId"].is_null() && finding["riskTitle"].is_null(),
        "{finding}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn approver_only_sees_finding_risk_links_for_readable_risks() {
    let fx = fixture(None).await;
    let (status, added) = call(
        &fx.app,
        "/api/members",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "add-approver-alex",
            "newMemberId": "alex",
            "displayName": "Alex Approver",
            "contactEmail": null,
            "role": "operator",
            "presets": ["approver"],
            "oidcSubject": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    let access_code = added["accessCode"]["code"].as_str().unwrap();
    let sign_in_response = fx
        .app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": access_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sign_in_response.status(), StatusCode::NO_CONTENT);
    let approver = sign_in_response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let create_risk = |req: &str, title: &str, owner: &str, strategy: &str| {
        let app = fx.app.clone();
        let workspace = fx.workspace.clone();
        let operator = fx.operator.clone();
        let req = req.to_owned();
        let title = title.to_owned();
        let owner = owner.to_owned();
        let strategy = strategy.to_owned();
        async move {
            let (status, created) = call(
                &app,
                "/api/program/risks",
                Some(&operator),
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "priya",
                    "requestId": req,
                    "title": title,
                    "riskStatement": "Synthetic risk statement.",
                    "ownerMemberId": owner,
                    "likelihood": "low",
                    "impact": "medium",
                    "treatment": {
                        "strategy": strategy,
                        "rationale": "Tracked in the risk register."
                    }
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["risk"]["id"].as_str().unwrap().to_owned()
        }
    };

    let unreadable_id = create_risk(
        "vendor-unreadable-risk",
        "Sensitive unowned manager risk",
        "priya",
        "mitigate",
    )
    .await;
    let owned_id = create_risk(
        "vendor-owned-risk",
        "Approver owned risk",
        "alex",
        "mitigate",
    )
    .await;
    let acceptance_id = create_risk(
        "vendor-acceptance-risk",
        "Governance acceptance risk",
        "priya",
        "accept",
    )
    .await;
    let review_on = fx.today.checked_add_days(Days::new(30)).unwrap();
    let (status, proposed) = call(
        &fx.app,
        &format!("/api/program/risks/{acceptance_id}/acceptances"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "vendor-acceptance-proposal",
            "expectedRevision": 1,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Residual exposure stays within appetite.",
            "reviewOn": review_on.to_string()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");

    let reassigned_id = create_risk(
        "vendor-reassigned-risk",
        "Reassigned away risk",
        "alex",
        "mitigate",
    )
    .await;
    let (status, revised) = call(
        &fx.app,
        &format!("/api/program/risks/{reassigned_id}/revisions"),
        Some(&fx.operator),
        Some(json!({
            "expectedRevision": 1,
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "vendor-reassigned-rev2",
            "title": "Reassigned away risk",
            "riskStatement": "Synthetic risk statement.",
            "ownerMemberId": "priya",
            "likelihood": "low",
            "impact": "medium",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Tracked in the risk register."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");

    let vendor = fx
        .create("approver-linked", "Ledger cloud", "none", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let report = fx.document_version("SOC 2 report").await;
    let (status, recorded) = fx
        .change(
            &vendor,
            "reviews",
            "approver-review",
            json!({
                "reviewedOn": fx.today.to_string(),
                "report": report,
                "decision": "continue",
                "findings": [
                    {"title": "Unowned manager risk finding", "riskId": unreadable_id},
                    {"title": "Approver owned risk finding", "riskId": owned_id},
                    {"title": "Governance acceptance finding", "riskId": acceptance_id},
                    {"title": "Reassigned away finding", "riskId": reassigned_id},
                    {"title": "Unlinked finding"}
                ]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");

    let assert_no_risk_link = |finding: &Value| {
        assert!(
            finding["riskId"].is_null() && finding["riskTitle"].is_null(),
            "{finding}"
        );
    };
    let assert_risk_link = |finding: &Value, id: &str, title: &str| {
        assert_eq!(finding["riskId"], id, "{finding}");
        assert_eq!(finding["riskTitle"], title, "{finding}");
    };

    let detail = fx.read(&vendor).await;
    let recorded_findings = recorded["review"]["findings"].as_array().unwrap();
    let detail_findings = detail["reviews"][0]["findings"].as_array().unwrap();
    let expected_links = [
        (0, unreadable_id.as_str(), "Sensitive unowned manager risk"),
        (1, owned_id.as_str(), "Approver owned risk"),
        (2, acceptance_id.as_str(), "Governance acceptance risk"),
        (3, reassigned_id.as_str(), "Reassigned away risk"),
    ];
    for findings in [recorded_findings, detail_findings] {
        assert_eq!(findings.len(), 5);
        for (index, id, title) in expected_links {
            assert_risk_link(&findings[index], id, title);
        }
        assert_no_risk_link(&findings[4]);
    }

    let path = format!("{VENDORS}/{}", vendor["id"].as_str().unwrap());
    let (status, body) = call(&fx.app, &path, Some(&approver), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["reviews"][0]["report"]["documentId"],
        report["documentId"]
    );
    assert_eq!(body["reviews"][0]["documentsNotShared"], 0);
    let approver_findings = body["reviews"][0]["findings"].as_array().unwrap();
    assert_eq!(approver_findings.len(), 5);
    assert_no_risk_link(&approver_findings[0]);
    assert_risk_link(&approver_findings[1], &owned_id, "Approver owned risk");
    assert_risk_link(
        &approver_findings[2],
        &acceptance_id,
        "Governance acceptance risk",
    );
    assert_no_risk_link(&approver_findings[3]);
    assert_no_risk_link(&approver_findings[4]);

    for (risk_id, expected_status) in [
        (&unreadable_id, StatusCode::NOT_FOUND),
        (&reassigned_id, StatusCode::NOT_FOUND),
        (&owned_id, StatusCode::OK),
        (&acceptance_id, StatusCode::OK),
    ] {
        let (status, risk_body) = call(
            &fx.app,
            &format!("/api/program/risks/{risk_id}"),
            Some(&approver),
            None,
        )
        .await;
        assert_eq!(status, expected_status, "{risk_id}: {risk_body}");
    }
}

/// Another workspace never sees a workspace's catalog vendor through `?catalogVendorId=` or direct
/// reads, and a reviewer sees `securityPageUrl` and `catalogVendorId` only on selected vendors.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn catalog_vendor_id_lookup_and_reads_enforce_workspace_and_reviewer_isolation() {
    let fx = fixture(None).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;

    let mut selected_body = fx.vendor_body("stripe", "Stripe", "none", "processor");
    selected_body["contacts"] = json!([{"name":"Alex","email":"alex@example.invalid"}]);
    selected_body["catalogVendorId"] = json!("stripe");
    selected_body["securityPageUrl"] = json!("https://docs.stripe.com/security");
    let (status, selected) = call(&fx.app, VENDORS, Some(&fx.operator), Some(selected_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{selected}");
    let selected = &selected["vendor"];

    let mut unselected_body = fx.vendor_body("github", "GitHub", "none", "processor");
    unselected_body["catalogVendorId"] = json!("github");
    unselected_body["securityPageUrl"] = json!("https://github.com/security");
    let (status, unselected) =
        call(&fx.app, VENDORS, Some(&fx.operator), Some(unselected_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{unselected}");
    let unselected = &unselected["vendor"];

    // Another workspace's lookup is empty and its direct reads match a missing record byte-for-byte.
    let (status, foreign_list) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=stripe"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{foreign_list}");
    assert_eq!(foreign_list["total"], 0);
    assert_eq!(foreign_list["vendors"], json!([]));

    let selected_path = format!("{VENDORS}/{}", selected["id"].as_str().unwrap());
    let (missing_status, missing_body) = call(
        &fx.app,
        &format!("{VENDORS}/999999999"),
        Some(&foreign),
        None,
    )
    .await;
    let (foreign_status, foreign_body) = call(&fx.app, &selected_path, Some(&foreign), None).await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_body, missing_body);

    let (missing_rev_status, missing_rev_body) = call(
        &fx.app,
        &format!("{VENDORS}/999999999/revisions"),
        Some(&foreign),
        None,
    )
    .await;
    let (foreign_rev_status, foreign_rev_body) = call(
        &fx.app,
        &format!("{selected_path}/revisions"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(missing_rev_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_rev_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_rev_body, missing_rev_body);

    suggestions_stay_decided_and_in_their_workspace(&fx, &foreign).await;
    dora_register::keeps_its_facts_in_its_workspace(&fx, &foreign, selected).await;

    // A reviewer reads securityPageUrl and catalogVendorId only on vendors in their open engagement.
    let (status, engagement) = fx
        .engagement(
            json!({
                "workspaceId":fx.workspace,"memberId":"priya","requestId":"audit-catalog",
                "title":"2026 SOC 2 audit","reviewerMemberId":"auditor",
                "periodFrom":"2026-01-01","periodUntil":"2027-01-01",
                "selections":[],"vendorIds":[selected["id"]]
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");

    let (status, reviewer_stripe) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=stripe"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviewer_stripe}");
    assert_eq!(reviewer_stripe["total"], 1);
    assert_eq!(
        reviewer_stripe["vendors"][0]["securityPageUrl"],
        "https://docs.stripe.com/security"
    );
    assert_eq!(reviewer_stripe["vendors"][0]["catalogVendorId"], "stripe");

    let (status, reviewer_github) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=github"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviewer_github}");
    assert_eq!(reviewer_github["total"], 0);
    assert_eq!(reviewer_github["vendors"], json!([]));

    let (status, reviewer_detail) = call(&fx.app, &selected_path, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{reviewer_detail}");
    assert_eq!(
        reviewer_detail["vendor"]["securityPageUrl"],
        "https://docs.stripe.com/security"
    );
    assert_eq!(reviewer_detail["vendor"]["catalogVendorId"], "stripe");
    assert_eq!(
        reviewer_detail["revisions"][0]["securityPageUrl"],
        "https://docs.stripe.com/security"
    );
    assert_eq!(reviewer_detail["revisions"][0]["catalogVendorId"], "stripe");

    let (status, reviewer_revs) = call(
        &fx.app,
        &format!("{selected_path}/revisions"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviewer_revs}");
    assert_eq!(
        reviewer_revs["revisions"][0]["securityPageUrl"],
        "https://docs.stripe.com/security"
    );
    assert_eq!(reviewer_revs["revisions"][0]["catalogVendorId"], "stripe");
    assert_eq!(selected["contacts"][0]["name"], "Alex");
    assert_eq!(reviewer_stripe["vendors"][0]["contacts"], json!([]));
    assert_eq!(reviewer_detail["vendor"]["contacts"], json!([]));
    assert_eq!(reviewer_detail["revisions"][0]["contacts"], json!([]));
    assert_eq!(reviewer_revs["revisions"][0]["contacts"], json!([]));

    let unselected_path = format!("{VENDORS}/{}", unselected["id"].as_str().unwrap());
    assert_eq!(
        call(&fx.app, &unselected_path, Some(&reviewer), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Two people who finish the first setup together do not each add the same catalog vendor.
    let mut twice = fx.vendor_body("twice", "Stripe", "none", "none");
    twice["catalogVendorId"] = json!("stripe");
    twice["onlyIfNew"] = json!(true);
    let (status, refused) = call(&fx.app, VENDORS, Some(&fx.operator), Some(twice)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "already_on_register");

    // A vendor proposed without its data, role and country is no fact yet: it takes no tier and no approval until
    // someone states all three.
    let mut open = fx.vendor_body("open", "Open Host", "none", "none");
    for field in ["dataShared", "processingRole", "country"] {
        open.as_object_mut().unwrap().remove(field);
    }
    let (status, open) = call(&fx.app, VENDORS, Some(&fx.operator), Some(open)).await;
    assert_eq!(status, StatusCode::CREATED, "{open}");
    let open = &open["vendor"];
    for field in ["dataShared", "processingRole", "country"] {
        assert_eq!(open[field], Value::Null, "{field}");
    }
    let answers = json!({"answers":{"system_access":"no","service_dependency":"no"}});
    let (status, refused) = fx.change(open, "tier", "open-tier", answers).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "vendor_details_required");
    let (status, refused) = fx.approve(open, json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "vendor_details_required");
    assert_eq!(fx.read(open).await["vendor"]["status"], "proposed");
}

/// Suggestions skip what the register holds, stay dismissed over a later read of the source, end
/// once added under any name, and are neither read nor decided from another workspace.
async fn suggestions_stay_decided_and_in_their_workspace(fx: &Fixture, foreign: &str) {
    const SUGGESTIONS: &str = "/api/vendors/suggestions";
    async fn read_apps(fx: &Fixture) {
        let app = |name: &str, is_custom| vendor_apps::App {
            name: name.to_owned(),
            is_custom,
        };
        let read = vendor_apps::AppsRead::Read(vec![
            app("Stripe", false),
            app("Slack SSO", false),
            app("Northwind Dental", false),
            app("Payroll portal", true),
        ]);
        let mut connection = fx.pool.acquire().await.unwrap();
        vendor_apps::record(&mut connection, &fx.workspace, Provider::Okta, &read)
            .await
            .unwrap();
    }
    let names = |list: &Value| -> Vec<String> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap().to_owned())
            .collect()
    };
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id, provider, state)
         VALUES ($1, 'okta', 'verified')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    read_apps(fx).await;
    let mut connection = fx.pool.acquire().await.unwrap();
    let stored = "SELECT name FROM vendor_app_sightings WHERE workspace_id = $1 ORDER BY name";
    let kept: Vec<String> = sqlx::query_scalar(stored)
        .bind(&fx.workspace)
        .fetch_all(&mut *connection)
        .await
        .unwrap();
    assert_eq!(kept, ["Northwind Dental", "Slack SSO", "Stripe"]);

    let (status, open) = call(&fx.app, SUGGESTIONS, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{open}");
    assert_eq!(
        names(&open["suggestions"]),
        ["Northwind Dental", "Okta", "Slack"]
    );
    let (_, elsewhere) = call(&fx.app, SUGGESTIONS, Some(foreign), None).await;
    assert_eq!(elsewhere["suggestions"], json!([]));

    let dismiss = format!("{SUGGESTIONS}/dismiss");
    let decision = json!({
        "workspaceId": fx.workspace, "memberId": "priya", "key": "catalog:slack"
    });
    let mut from_elsewhere = decision.clone();
    from_elsewhere["workspaceId"] = elsewhere["access"]["workspaceId"].clone();
    let (status, _) = call(&fx.app, &dismiss, Some(foreign), Some(from_elsewhere)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = call(&fx.app, &dismiss, Some(&fx.operator), Some(decision)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let mut added = fx.vendor_body("suggested", "Northwind", "none", "none");
    added["suggestionKey"] = json!("app:northwinddental");
    let (status, body) = call(&fx.app, VENDORS, Some(&fx.operator), Some(added)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    read_apps(fx).await;
    let (_, decided) = call(&fx.app, SUGGESTIONS, Some(&fx.operator), None).await;
    assert_eq!(names(&decided["suggestions"]), ["Okta"]);
    assert_eq!(names(&decided["dismissed"]), ["Slack"]);

    connector_inventory::store::set_connected(
        &mut connection,
        &fx.workspace,
        Provider::Okta,
        false,
        "priya",
    )
    .await
    .unwrap();
    let kept: Vec<String> = sqlx::query_scalar(stored)
        .bind(&fx.workspace)
        .fetch_all(&mut *connection)
        .await
        .unwrap();
    assert!(kept.is_empty());
}

/// A reviewer sees an examined document of a review only while that version is shared, and not
/// withdrawn, in an open engagement they review; the others are counted, never named.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_sees_only_the_examined_documents_shared_with_their_engagement() {
    let fx = fixture(None).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let vendor = fx
        .create("payroll", "Payroll provider", "none", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let report = fx.document_version("Ledger SOC 2 Type II report").await;
    let questionnaire = fx.document_version("Ledger security questionnaire").await;
    let (status, recorded) = fx
        .review(
            &vendor,
            "review",
            json!({"report":report,"questionnaire":questionnaire}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    let (status, control) = call(
        &fx.app,
        "/api/controls",
        Some(&fx.operator),
        Some(json!({
            "workspaceId":fx.workspace,"memberId":"priya","requestId":"control","title":"Supplier security",
            "scope":"Production","objective":"Review suppliers yearly.","ownerMemberId":"priya",
            "applicability":"applicable","nextReviewOn":"2027-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control = control["control"]["id"].as_str().unwrap().to_owned();
    let (status, pinned) = call(
        &fx.app,
        &format!("/api/controls/{control}/document-pins"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId":fx.workspace,"memberId":"priya","requestId":"pin","expectedRevision":1,
            "documentId":report["documentId"],"version":1,"evidenceOn":"2026-01-12"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned}");
    let (status, engagement) = fx
        .engagement(
            json!({
                "workspaceId":fx.workspace,"memberId":"priya","requestId":"audit","title":"Supplier audit",
                "reviewerMemberId":"auditor","periodFrom":"2026-01-10","periodUntil":"2026-01-20",
                "selections":[],"vendorIds":[vendor["id"]],
                "documentVersionSelections":[{"controlId":control,"pinId":pinned["pin"]["id"]}]
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");

    let path = format!("{VENDORS}/{}", vendor["id"].as_str().unwrap());
    let (status, shared) = call(&fx.app, &path, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{shared}");
    let review = &shared["reviews"][0];
    assert_eq!(review["report"]["documentId"], report["documentId"]);
    assert!(review["questionnaire"].is_null(), "{review}");
    assert_eq!(review["documentsNotShared"], 1);
    assert!(!shared.to_string().contains("Ledger security questionnaire"));
    let operator_review = &fx.read(&vendor).await["reviews"][0];
    assert_eq!(
        operator_review["questionnaire"]["documentId"],
        questionnaire["documentId"]
    );
    assert_eq!(operator_review["documentsNotShared"], 0);

    // Program management without the documents reads that a document is linked, not its name.
    // An approver, who decides on the vendor, keeps the name.
    let nora = sign_in(&fx.pool, &fx.app, &fx.workspace, "nora", Role::Operator).await;
    let approver = sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Narrow', $2) RETURNING id
         )
         UPDATE workspace_members
         SET presets = CASE member_id WHEN 'nora' THEN '{contributor}' ELSE '{approver}' END::member_preset[],
             custom_role_id = CASE member_id WHEN 'nora' THEN (SELECT id FROM added) END
         WHERE workspace_id = $1 AND member_id IN ('nora', 'omar')",
    )
    .bind(&fx.workspace)
    .bind(json!([{"capability":"program_management","reach":"workspace"}]))
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, unnamed) = call(&fx.app, &path, Some(&nora), None).await;
    assert_eq!(status, StatusCode::OK, "{unnamed}");
    let linked = &unnamed["reviews"][0]["report"];
    assert_eq!(linked["documentId"], report["documentId"]);
    assert!(linked.get("title").is_none() && linked.get("fileName").is_none());
    let (status, named) = call(&fx.app, &path, Some(&approver), None).await;
    assert_eq!(status, StatusCode::OK, "{named}");
    assert_eq!(named["reviews"][0]["report"], operator_review["report"]);
    assert_eq!(
        named["reviews"][0]["report"]["title"],
        "Ledger SOC 2 Type II report"
    );
    // The approver still decides on the vendor when a custom role adds program management.
    sqlx::query(
        "UPDATE workspace_members SET custom_role_id = (
            SELECT custom_role_id FROM workspace_members
            WHERE workspace_id = $1 AND member_id = 'nora')
         WHERE workspace_id = $1 AND member_id = 'omar'",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, both) = call(&fx.app, &path, Some(&approver), None).await;
    assert_eq!(status, StatusCode::OK, "{both}");
    assert_eq!(both["reviews"][0]["report"], operator_review["report"]);

    // Withdrawing the version from the engagement hides it again.
    let (status, withdrawn) = call(
        &fx.app,
        &format!(
            "/api/audit-engagements/{}/documents/{}/versions/1/withdraw",
            engagement["id"].as_str().unwrap(),
            report["documentId"].as_str().unwrap()
        ),
        Some(&fx.operator),
        Some(json!({"workspaceId":fx.workspace,"memberId":"priya","reason":"Out of audit scope"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    let (_, hidden) = call(&fx.app, &path, Some(&reviewer), None).await;
    assert!(hidden["reviews"][0]["report"].is_null(), "{hidden}");
    assert_eq!(hidden["reviews"][0]["documentsNotShared"], 2);
    assert!(!hidden.to_string().contains("Ledger SOC 2 Type II report"));
}

/// Each engagement is judged on its own: a vendor stays readable to a reviewer while any open
/// engagement they are on selects it, and is refused, and left out of their list, once the
/// engagement that selected it has closed to them.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reviewer_loses_a_vendor_when_the_engagement_that_selected_it_closes_to_them() {
    let fx = fixture(None).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let cases = [
        "current",
        "removed",
        "completed",
        "ended",
        "scheduled",
        "unreleased",
    ];
    let mut vendors = Vec::new();
    let mut engagements = Vec::new();
    for case in cases {
        let vendor = fx
            .create(case, &format!("{case} processor"), "none", "processor")
            .await;
        let (starts_on, ends_on) = if case == "scheduled" {
            ("2999-01-01", "2999-12-31")
        } else {
            ("2026-01-01", "2999-12-31")
        };
        let (status, engagement) = fx
            .engagement(
                json!({
                    "workspaceId":fx.workspace,"memberId":"priya","requestId":case,"title":format!("{case} audit"),
                    "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2027-01-01",
                    "accessStartsOn":starts_on,"accessEndsOn":ends_on,
                    "selections":[],"vendorIds":[vendor["id"]]
                }),
                case != "unreleased",
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{engagement}");
        vendors.push(vendor);
        engagements.push(engagement);
    }
    let engagement = |case: &str| &engagements[cases.iter().position(|c| *c == case).unwrap()];
    let path = |case: &str| {
        let vendor = &vendors[cases.iter().position(|c| *c == case).unwrap()];
        format!("{VENDORS}/{}", vendor["id"].as_str().unwrap())
    };

    let (status, removed) = call(
        &fx.app,
        &format!(
            "/api/audit-engagements/{}/reviewers/auditor/remove",
            engagement("removed")["id"].as_str().unwrap()
        ),
        Some(&fx.operator),
        Some(json!({"workspaceId":fx.workspace,"memberId":"priya"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    let (status, completed) = fx
        .engagement_command(engagement("completed"), "complete")
        .await;
    assert_eq!(status, StatusCode::OK, "{completed}");
    sqlx::query(
        "UPDATE audit_engagements SET access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fx.workspace)
    .bind(engagement("ended")["id"].as_str().unwrap())
    .execute(&fx.pool)
    .await
    .unwrap();

    let (status, body) = call(&fx.app, &path("current"), Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for case in &cases[1..] {
        let (status, body) = call(&fx.app, &path(case), Some(&reviewer), None).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::NOT_FOUND, json!("not_found")),
            "{case}"
        );
    }
    let (status, page) = call(&fx.app, VENDORS, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&page["vendors"]), [vendors[0]["id"].as_str().unwrap()]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn list_filters_by_status_tier_and_owner_and_scopes_owners_by_role() {
    let fx = fixture(None).await;
    let _omar = sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name) VALUES ($1,'omar','Omar Haddad')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&fx.pool, &fx.app, &fx.workspace, "tester", Role::Tester).await;
    let participant = sign_in(&fx.pool, &fx.app, &fx.workspace, "staff", Role::Participant).await;

    let create_owned = |req: &str, name: &str, owner: &str, data_shared: &str, role: &str| {
        let mut body = fx.vendor_body(req, name, data_shared, role);
        body["ownerMemberId"] = json!(owner);
        body
    };

    let (status, body) = call(
        &fx.app,
        VENDORS,
        Some(&fx.operator),
        Some(create_owned(
            "f-high",
            "Courier Mail",
            "priya",
            "personal",
            "subprocessor",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let v_high_in_use = fx.tier(&body["vendor"], "no", "no").await;
    let v_high_in_use = fx.in_use(&v_high_in_use).await;

    let (status, body) = call(
        &fx.app,
        VENDORS,
        Some(&fx.operator),
        Some(create_owned("f-low", "Docs Vault", "omar", "none", "none")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let v_low_proposed = fx.tier(&body["vendor"], "no", "no").await;

    let (status, body) = call(
        &fx.app,
        VENDORS,
        Some(&fx.operator),
        Some(create_owned(
            "f-untiered",
            "Ledger Payroll",
            "priya",
            "none",
            "processor",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, approved) = fx.approve(&body["vendor"], json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let v_untiered_approved = approved["vendor"].clone();

    let (status, body) = call(
        &fx.app,
        VENDORS,
        Some(&fx.operator),
        Some(create_owned(
            "f-ended",
            "Legacy Fax",
            "omar",
            "none",
            "none",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let v_ended = fx.tier(&body["vendor"], "no", "no").await;
    let v_ended = fx.in_use(&v_ended).await;
    let v_ended = fx
        .changed(
            &v_ended,
            "offboarding",
            "f-end-1",
            json!({"endedOn": fx.today.to_string(), "dataDisposition": "deleted", "confirmation": "Confirmed"}),
        )
        .await;

    let owner_ids = |page: &Value| -> Vec<String> {
        page["owners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|owner| owner["id"].as_str().unwrap().to_owned())
            .collect()
    };

    let (status, all) = call(&fx.app, VENDORS, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert_eq!(all["total"], 4);
    assert_eq!(owner_ids(&all), ["omar", "priya"]);

    let (status, by_status) = call(
        &fx.app,
        "/api/vendors?status=proposed,ended",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_status}");
    assert_eq!(by_status["total"], 2);
    assert_eq!(
        ids(&by_status["vendors"]),
        [
            v_ended["id"].as_str().unwrap(),
            v_low_proposed["id"].as_str().unwrap()
        ]
    );
    // Facet options keep every owner in the view even while filtered.
    assert_eq!(owner_ids(&by_status), ["omar", "priya"]);

    let (status, untiered) =
        call(&fx.app, "/api/vendors?tier=none", Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{untiered}");
    assert_eq!(untiered["total"], 1);
    assert_eq!(
        ids(&untiered["vendors"]),
        [v_untiered_approved["id"].as_str().unwrap()]
    );

    let (status, high_or_none) = call(
        &fx.app,
        "/api/vendors?tier=high,none",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{high_or_none}");
    assert_eq!(high_or_none["total"], 2);
    assert_eq!(
        ids(&high_or_none["vendors"]),
        [
            v_untiered_approved["id"].as_str().unwrap(),
            v_high_in_use["id"].as_str().unwrap()
        ]
    );

    let (status, combined) = call(
        &fx.app,
        "/api/vendors?owner=omar&status=ended&tier=low",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{combined}");
    assert_eq!(combined["total"], 1);
    assert_eq!(ids(&combined["vendors"]), [v_ended["id"].as_str().unwrap()]);

    let (status, subs) = call(
        &fx.app,
        "/api/vendors?view=subprocessors",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{subs}");
    assert_eq!(owner_ids(&subs), ["priya"]);

    for bad in [
        "/api/vendors?status=unknown",
        "/api/vendors?status=in_use,",
        "/api/vendors?tier=critical",
        "/api/vendors?owner=bad%20member!",
    ] {
        let (status, body) = call(&fx.app, bad, Some(&fx.operator), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }

    let (status, created_eng) = fx
        .engagement(
            json!({
                "workspaceId": fx.workspace, "memberId": "priya", "requestId": "eng-filter",
                "title": "2026 audit", "reviewerMemberId": "auditor",
                "periodFrom": "2026-01-01", "periodUntil": "2027-01-01",
                "selections": [], "vendorIds": [v_high_in_use["id"]]
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created_eng}");

    let (status, rev_page) = call(&fx.app, VENDORS, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{rev_page}");
    assert_eq!(owner_ids(&rev_page), ["priya"]);
    assert!(rev_page["owners"][0].get("active").is_none());

    let (status, rev_other_owner) =
        call(&fx.app, "/api/vendors?owner=omar", Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{rev_other_owner}");
    assert_eq!(rev_other_owner["total"], 0);
    assert_eq!(ids(&rev_other_owner["vendors"]), Vec::<&str>::new());

    for denied in [&tester, &participant] {
        let (status, body) = call(&fx.app, "/api/vendors?status=in_use", Some(denied), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    // An imported vendor waits for its own review, whatever the file says; one on the register
    // keeps its status, tier and owner.
    let path = format!("{VENDORS}/{}", v_high_in_use["id"].as_str().unwrap());
    let before = call(&fx.app, &path, Some(&fx.operator), None).await;
    let file = json!({"workspaceId":fx.workspace,"memberId":"priya","defaultOwnerMemberId":"priya",
        "csv":"name,service,owner,data_shared,processing_role,country,status\n\
            Parcel Print,Labels,Omar Haddad,personal,processor,Ireland,in_use\n\
            COURIER MAIL,Other,omar,none,none,,\n\
            Blank Service,,,none,none,,\n"});
    let preview = import_csv(
        &fx.app,
        &format!("{VENDORS}/import"),
        &fx.operator,
        &file,
        1,
    )
    .await;
    assert_eq!(outcomes(&preview), ["new", "existing", "problem"]);
    assert_eq!(preview["unusedColumns"], json!(["status"]));
    assert_eq!(preview["rows"][2]["problems"][0]["code"], "required");
    let after = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(after.1["vendor"], before.1["vendor"]);
    let (_, proposed) = call(
        &fx.app,
        "/api/vendors?status=proposed&owner=omar",
        Some(&fx.operator),
        None,
    )
    .await;
    assert!(proposed.to_string().contains("Parcel Print"), "{proposed}");

    // A downloaded file holds the filtered list and is a file the import reads.
    let exported = format!("{VENDORS}/export?separator=semicolon");
    let some = export_csv(&fx.app, &format!("{exported}&status=ended"), &fx.operator).await;
    assert!(some.contains("\r\nLegacy Fax;"), "{some}");
    assert_eq!(some.lines().count(), 2, "{some}");
    let mut file = file;
    file["csv"] = json!(export_csv(&fx.app, &exported, &fx.operator).await);
    let import = format!("{VENDORS}/import/preview");
    let (status, preview) = call(&fx.app, &import, Some(&fx.operator), Some(file)).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(outcomes(&preview), ["existing"; 5], "{preview}");
}

mod catalog;
mod dora_register;
mod public_signals;
mod questions;
mod remediation;
mod ux_audit_fixes;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn transfer_assessments_are_workspace_bound_and_replay_safe() {
    let f = fixture(None).await;
    let vendor = f.create("host", "Host", "personal", "processor").await;
    let route = "transfer-assessments";
    let path = format!("{VENDORS}/{}/{route}", vendor["id"].as_str().unwrap());
    let mut input = json!({
        "destination":"DE", "description":"Account hosting", "mechanism":"Contract",
        "risks":"Access by public authorities", "safeguards":"Local keys",
        "residualRisk":"Metadata exposure", "decision":"suspend"
    });
    let submit = |body| f.change(&vendor, route, "transfer", body);
    assert_eq!(submit(input.clone()).await.0, StatusCode::BAD_REQUEST);
    input["destination"] = json!("US");
    input["expectedRevision"] = json!(2);
    assert_eq!(submit(input.clone()).await.0, StatusCode::CONFLICT);
    input["expectedRevision"] = json!(1);
    let saved = submit(input.clone()).await;
    assert_eq!(saved.0, StatusCode::OK, "{saved:?}");
    assert_eq!(submit(input.clone()).await, saved);
    input["decision"] = json!("proceed");
    assert_eq!(submit(input.clone()).await.0, StatusCode::CONFLICT);
    let (status, page) = call(&f.app, &path, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["records"].as_array().unwrap().len(), 1);
    assert_eq!(page["records"][0]["id"], saved.1);
    assert_eq!(page["records"][0]["decision"], "suspend");
    let other = fixture(None).await;
    for body in [None, Some(input)] {
        let result = if let Some(body) = body {
            other.change(&vendor, route, "transfer", body).await
        } else {
            call(&other.app, &path, Some(&other.operator), None).await
        };
        assert_eq!(result.0, StatusCode::NOT_FOUND);
    }
}
