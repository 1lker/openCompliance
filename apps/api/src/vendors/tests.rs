use std::path::Path;

use axum::{
    Extension, Router,
    body::Body,
    http::{Request, header},
};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    access::AccessPolicy,
    control_register::{
        TITLE_MAX,
        tests::{ORIGIN, call, sign_in},
    },
    github_routes::tests::harness::skewed_pool,
    my_work,
};

mod bulk_owner;
mod comments;
mod reviewer_reads;
mod sections;
mod sort;

const VENDORS: &str = "/api/vendors";
const ATTENTION: &str = "/api/workspace/readiness/needs-attention";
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

    async fn edit(&self, vendor: &Value, request: &str, extra: Value) -> (StatusCode, Value) {
        let mut body = self.vendor_body(request, "Status page", "personal", "none");
        body["expectedRevision"] = vendor["revision"].clone();
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let path = format!("{VENDORS}/{}/revisions", vendor["id"].as_str().unwrap());
        call(&self.app, &path, Some(&self.operator), Some(body)).await
    }

    async fn read(&self, vendor: &Value) -> Value {
        let path = format!("{VENDORS}/{}", vendor["id"].as_str().unwrap());
        let (status, body) = call(&self.app, &path, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn attention(&self) -> Value {
        let (status, body) = call(&self.app, ATTENTION, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["groups"].clone()
    }

    /// The kinds of the operator's My work items, in any group, for the vendor.
    async fn my_work_kinds(&self, vendor: &Value) -> Vec<String> {
        let (status, work) = call(&self.app, "/api/my-work", Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{work}");
        let mut kinds: Vec<String> = work["groups"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|group| group["items"].as_array().unwrap())
            .filter(|item| item["id"] == vendor["id"])
            .map(|item| item["kind"].as_str().unwrap().to_owned())
            .collect();
        kinds.sort();
        kinds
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

fn group_ids(groups: &Value, group: &str) -> Vec<String> {
    ids(&groups[group]["rows"])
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
async fn vendor_with_personal_data_needs_dpa_reference_or_recorded_reason_to_be_approved() {
    let fx = fixture(None).await;
    for shared in ["personal", "special_category"] {
        let vendor = fx
            .create(
                &format!("payroll-{shared}"),
                "Payroll provider",
                shared,
                "processor",
            )
            .await;
        let (status, _) = fx.approve(&vendor, json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = fx
            .approve(&vendor, json!({"dpaExemptionReason":"   "}))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(fx.read(&vendor).await["vendor"]["status"], "proposed");
        let (status, approved) = fx
            .approve(
                &vendor,
                json!({"dpaExemptionReason":"Standard contractual clauses signed instead"}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
        let approved = &approved["vendor"];
        assert_eq!(approved["status"], "approved");
        assert_eq!(approved["approvedByMemberId"], "priya");
        assert_eq!(approved["approvedBy"]["displayName"], "Priya Shah");
        assert_eq!(approved["approvedOn"], fx.today.to_string());
        assert_eq!(approved["approvalConditions"], "Annual report on file");
        assert_eq!(approved["revision"], 2);
    }
    let mut body = fx.vendor_body("with-dpa", "Mail delivery", "personal", "subprocessor");
    body["dpaReference"] = json!("DPA-2026-14");
    body["dpaSignedOn"] = json!("2026-01-15");
    let (_, created) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
    let (status, approved) = fx.approve(&created["vendor"], json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");

    let internal = fx
        .create("internal", "Status page", "internal", "none")
        .await;
    let (status, approved) = fx.approve(&internal, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    // An approved vendor cannot start receiving personal data without the reference or reason.
    let mut edit = fx.vendor_body("to-personal", "Status page", "personal", "none");
    edit["expectedRevision"] = approved["vendor"]["revision"].clone();
    let path = format!("{VENDORS}/{}/revisions", internal["id"].as_str().unwrap());
    let (status, _) = call(&fx.app, &path, Some(&fx.operator), Some(edit.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A stale revision is refused.
    edit["dataShared"] = json!("internal");
    edit["expectedRevision"] = json!(1);
    let (status, body) = call(&fx.app, &path, Some(&fx.operator), Some(edit)).await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("revision_changed"))
    );

    // The edit records the reason by the same rule as approval: a blank one is no reason.
    let approved = &approved["vendor"];
    let (status, body) = fx.edit(approved, "no-reason", json!({})).await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("dpa_reference_required"))
    );
    let (status, _) = fx
        .edit(approved, "blank-reason", json!({"dpaExemptionReason":"  "}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let reason = "Standard contractual clauses cover the transfer";
    let (status, edited) = fx
        .edit(
            approved,
            "with-reason",
            json!({"dpaExemptionReason":reason}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(
        (
            &edited["vendor"]["dataShared"],
            &edited["vendor"]["dpaExemptionReason"]
        ),
        (&json!("personal"), &json!(reason))
    );
    // In use, the edit states the vendor's fields: leaving out the reason removes it, which the
    // rule refuses until an agreement reference takes its place.
    let in_use = fx
        .changed(&edited["vendor"], "use", "start-use", json!({}))
        .await;
    let (status, _) = fx.edit(&in_use, "drop-reason", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, edited) = fx
        .edit(
            &in_use,
            "with-dpa",
            json!({"dpaReference":"DPA-2026-31","dpaSignedOn":"2026-03-01"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert!(edited["vendor"]["dpaExemptionReason"].is_null());
    assert_eq!(edited["vendor"]["status"], "in_use");

    // Its sections answer under the same workspace boundary, and a renewal follows the current agreement.
    sections::vendor_sections_hide_foreign_vendors_and_reject_foreign_references().await;
    sections::retrying_a_replaced_agreement_never_restores_the_old_renewal().await;
    sections::renewal_assignment_requires_the_current_agreement_and_its_own_vendor().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_linked_data_processing_agreement_counts_as_having_one() {
    let fx = fixture(None).await;
    let mut body = fx.vendor_body("linked-dpa", "Mail delivery", "personal", "processor");
    body["dpaUrl"] = json!("https://mail.example.com/legal/dpa");
    let (status, created) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, approved) = fx.approve(&created["vendor"], json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    assert!(approved["vendor"]["dpaExemptionReason"].is_null());

    // Without the link, the same vendor still needs a reference or a recorded reason.
    let unlinked = fx
        .create("unlinked-dpa", "Mail delivery", "personal", "processor")
        .await;
    let (status, body) = fx.approve(&unlinked, json!({})).await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("dpa_reference_required"))
    );

    // An approved vendor cannot drop the link without giving a reference or a reason.
    let (status, body) = fx
        .edit(&approved["vendor"], "drop-link", json!({"dpaUrl": null}))
        .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("dpa_reference_required"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tier_answers_set_the_tier_and_next_review_date_by_the_documented_rule() {
    let fx = fixture(None).await;
    let Ok(rule) = tiering::rule() else {
        panic!("tiering rule")
    };
    let approved_on = fx.today - Days::new(1);
    let cases = [
        ("none", "no", "no", Tier::Low),
        ("none", "yes", "no", Tier::Medium),
        ("internal", "no", "no", Tier::Medium),
        ("personal", "no", "no", Tier::High),
        ("special_category", "no", "no", Tier::High),
        ("none", "no", "yes", Tier::Medium),
    ];
    for (index, (shared, access, dependency, tier)) in cases.into_iter().enumerate() {
        let vendor = fx
            .create(&format!("tiered-{index}"), "Analytics", shared, "none")
            .await;
        assert_eq!(vendor["reviewState"], "not_scheduled");
        let tiered = fx.tier(&vendor, access, dependency).await;
        assert_eq!(tiered["tier"], json!(tier), "case {index}");
        assert_eq!(tiered["tierAssessedOn"], fx.today.to_string());
        // The tier is set while proposed; the review schedule starts with approval.
        assert!(tiered["nextReviewOn"].is_null(), "case {index}");
        let approved = fx.in_use_since(&tiered, approved_on).await;
        let expected = rule.next_review(tier, approved_on).unwrap();
        assert_eq!(
            approved["nextReviewOn"],
            expected.to_string(),
            "case {index}"
        );
        assert_eq!(approved["reviewState"], "upcoming");
    }
    let vendor = fx.create("bad-answers", "Analytics", "none", "none").await;
    for answers in [
        json!({"system_access":"yes"}),
        json!({"system_access":"maybe","service_dependency":"no"}),
        json!({"system_access":"yes","service_dependency":"no","extra":"yes"}),
    ] {
        let (status, _) = fx
            .change(&vendor, "tier", "bad", json!({"answers":answers}))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // Changing the data shared re-applies the rule to the recorded answers.
    let tiered = fx.tier(&vendor, "no", "no").await;
    assert_eq!(tiered["tier"], "low");
    let mut edit = fx.vendor_body("edit-shared", "Analytics", "personal", "none");
    edit["expectedRevision"] = tiered["revision"].clone();
    edit["dpaReference"] = json!("DPA-9");
    edit["dpaSignedOn"] = json!("2026-02-01");
    let path = format!("{VENDORS}/{}/revisions", vendor["id"].as_str().unwrap());
    let (status, edited) = call(&fx.app, &path, Some(&fx.operator), Some(edit.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(edited["vendor"]["tier"], "high");
    // Replaying the exact request returns the original revision.
    let (status, replay) = call(&fx.app, &path, Some(&fx.operator), Some(edit)).await;
    assert_eq!(
        (status, &replay["vendor"]["revision"]),
        (StatusCode::OK, &edited["vendor"]["revision"])
    );
}

/// Success flow: three vendors of different tiers, approval, a review that examines a received
/// report version and records a finding, and the overdue list once the review date has passed.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_one_day_past_its_review_date_is_listed_as_overdue() {
    let fx = fixture(None).await;
    let high = fx
        .create("high", "Payments processor", "personal", "processor")
        .await;
    let medium = fx.create("medium", "Ticketing", "internal", "none").await;
    let low = fx.create("low", "Office plants", "none", "none").await;
    let high = fx.tier(&high, "yes", "yes").await;
    let medium = fx.tier(&medium, "no", "no").await;
    let low = fx.tier(&low, "no", "no").await;
    assert_eq!(
        [&high["tier"], &medium["tier"], &low["tier"]],
        [&json!("high"), &json!("medium"), &json!("low")]
    );
    let high = fx.in_use_since(&high, past_approval_day()).await;
    let medium = fx.in_use_since(&medium, past_approval_day()).await;
    fx.in_use(&low).await;

    // A high-tier review must examine a report or certificate. The reviews use fixed past dates
    // and the reads move the database clock, so the test is the same on every calendar day.
    let report = fx.document_version("SOC 2 Type II report 2026").await;
    let Ok(rule) = tiering::rule() else {
        panic!("tiering rule")
    };
    let reviewed_on = past_review_day();
    let due = rule.next_review(Tier::High, reviewed_on).unwrap();
    let review = |vendor: &Value, reviewed_on: NaiveDate, report: Option<&Value>| {
        json!({
            "reviewedOn":reviewed_on.to_string(),"report":report,"decision":"continue_with_conditions",
            "notes":"Encryption at rest confirmed","findings":[{"title":"Sub-service carve-out not tested"}]
        })
        .as_object()
        .map(|body| {
            let mut body = body.clone();
            body.insert("expectedRevision".into(), vendor["revision"].clone());
            Value::Object(body)
        })
        .unwrap()
    };
    let (status, body) = fx
        .change(
            &high,
            "reviews",
            "no-report",
            review(&high, reviewed_on, None),
        )
        .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("review_evidence_required"))
    );
    let (status, body) = fx
        .change(
            &high,
            "reviews",
            "tomorrow",
            review(&high, fx.today + Days::new(1), Some(&report)),
        )
        .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("review_date_in_future"))
    );
    let (status, recorded) = fx
        .change(
            &high,
            "reviews",
            "high-review",
            review(&high, reviewed_on, Some(&report)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(
        recorded["review"]["report"]["documentId"],
        report["documentId"]
    );
    assert_eq!(recorded["review"]["report"]["version"], 1);
    assert_eq!(recorded["review"]["findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        recorded["vendor"]["lastReviewedOn"],
        reviewed_on.to_string()
    );
    assert_eq!(recorded["vendor"]["nextReviewOn"], due.to_string());
    let (status, medium_review) = fx
        .change(
            &medium,
            "reviews",
            "medium-review",
            review(&medium, reviewed_on, Some(&report)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{medium_review}");

    // On its review date the vendor is due, not overdue; one day later it is overdue.
    let high_id = high["id"].as_str().unwrap();
    let path = format!("{VENDORS}/{high_id}");
    for (day, state, listed) in [
        (due, "upcoming", false),
        (due + Days::new(1), "overdue", true),
    ] {
        let (app, _) = app_on(day).await;
        let (status, detail) = call(&app, &path, Some(&fx.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["vendor"]["reviewState"], state, "{day}");
        let (status, attention) = call(&app, ATTENTION, Some(&fx.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{attention}");
        let overdue = &attention["groups"]["vendorReviewsOverdue"]["rows"];
        assert_eq!(ids(overdue).iter().any(|id| id == high_id), listed, "{day}");
        if listed {
            let row = overdue
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == high_id)
                .unwrap();
            assert_eq!(row["recordKind"], "vendor");
            assert_eq!(row["since"], due.to_string());
        }
    }
    let (_, page) = call(&fx.app, VENDORS, Some(&fx.operator), None).await;
    assert_eq!(page["total"], 3);
    let detail = fx.read(&high).await;
    assert_eq!(detail["reviews"].as_array().unwrap().len(), 1);
    assert!(detail["revisions"].as_array().unwrap().len() >= 5);

    // Reviews of an untiered vendor have no rule to follow.
    let untiered = fx.create("courier", "Courier", "none", "none").await;
    let (status, body) = fx
        .change(
            &untiered,
            "reviews",
            "untiered",
            review(&untiered, fx.today, None),
        )
        .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("tier_required"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn certificate_is_expiring_within_the_due_soon_setting_and_expired_after_its_date() {
    let window = 30;
    let fx = fixture(Some(window)).await;
    let without_window = fixture(None).await;
    let mut states = Vec::new();
    for (index, expires_on) in [
        fx.today + Days::new(u64::from(window) + 1),
        fx.today + Days::new(u64::from(window)),
        fx.today,
        fx.today - Days::new(1),
    ]
    .into_iter()
    .enumerate()
    {
        let vendor = fx
            .create(
                &format!("certified-{index}"),
                "Cloud host",
                "internal",
                "none",
            )
            .await;
        let vendor = fx.tier(&vendor, "no", "no").await;
        let (status, approved) = fx.approve(&vendor, json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
        let document = fx
            .document_version(&format!("ISO/IEC 27001 certificate {index}"))
            .await;
        let (status, recorded) = fx
            .review(
                &approved["vendor"],
                "certificate",
                json!({"certificate":{
                    "name":"ISO/IEC 27001 certificate","expiresOn":expires_on.to_string(),"document":document
                }}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{recorded}");
        states.push((
            vendor["id"].clone(),
            recorded["vendor"]["certificateState"].clone(),
        ));
    }
    assert_eq!(
        states
            .iter()
            .map(|(_, state)| state.clone())
            .collect::<Vec<_>>(),
        [
            json!("valid"),
            json!("expiring"),
            json!("expiring"),
            json!("expired")
        ]
    );
    let groups = fx.attention().await;
    assert_eq!(
        ids(&groups["vendorCertificatesExpiring"]["rows"]),
        [states[2].0.as_str().unwrap(), states[1].0.as_str().unwrap()]
    );
    assert_eq!(
        ids(&groups["vendorCertificatesExpired"]["rows"]),
        [states[3].0.as_str().unwrap()]
    );

    // Without the setting nothing is expiring, but an expired certificate is still expired.
    let vendor = without_window
        .create("certified", "Cloud host", "internal", "none")
        .await;
    let vendor = without_window.tier(&vendor, "no", "no").await;
    let document = without_window
        .document_version("ISO/IEC 27001 certificate")
        .await;
    let (status, recorded) = without_window
        .review(
            &vendor,
            "certificate",
            json!({"certificate":{
                "name":"ISO/IEC 27001 certificate","expiresOn":without_window.today.to_string(),"document":document
            }}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["vendor"]["certificateState"], "valid");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn finding_links_to_a_risk_and_the_risk_links_back() {
    let fx = fixture(None).await;
    let (status, risk) = call(
        &fx.app,
        "/api/program/risks",
        Some(&fx.operator),
        Some(json!({
            "workspaceId":fx.workspace,"memberId":"priya","requestId":"vendor-risk",
            "title":"Processor breach exposes payroll data","riskStatement":"A processor incident could expose payroll records.",
            "ownerMemberId":"priya"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap();
    let vendor = fx
        .create("payroll", "Payroll provider", "none", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let finding = |risk: &str| {
        json!({
            "reviewedOn":fx.today.to_string(),"decision":"continue",
            "findings":[{"title":"Breach notification window too long","description":"72 hours requested","riskId":risk}]
        })
    };
    let (status, _) = fx
        .change(&vendor, "reviews", "unknown-risk", finding("999999999"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, recorded) = fx
        .change(&vendor, "reviews", "linked", finding(risk_id))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    let finding = &recorded["review"]["findings"][0];
    assert_eq!(finding["riskId"], risk_id);
    assert_eq!(
        finding["riskTitle"],
        "Processor breach exposes payroll data"
    );
    let detail = fx.read(&vendor).await;
    assert_eq!(detail["reviews"][0]["findings"][0]["riskId"], risk_id);
    let (status, back) = call(
        &fx.app,
        &format!("/api/program/risks/{risk_id}/vendor-findings"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{back}");
    assert_eq!(back["findings"][0]["id"], finding["id"]);
    assert_eq!(back["findings"][0]["vendorId"], vendor["id"]);
    assert_eq!(back["findings"][0]["vendorName"], "Payroll provider");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn subprocessor_view_lists_exactly_the_subprocessors_in_use() {
    let fx = fixture(None).await;
    let in_use = fx
        .create("sub-in-use", "Email delivery", "none", "subprocessor")
        .await;
    let in_use = fx.in_use(&in_use).await;
    let approved = fx
        .create("sub-approved", "SMS delivery", "none", "subprocessor")
        .await;
    let (status, _) = fx.approve(&approved, json!({})).await;
    assert_eq!(status, StatusCode::CREATED);
    fx.create("sub-proposed", "Fax delivery", "none", "subprocessor")
        .await;
    let processor = fx.create("processor", "Hosting", "none", "processor").await;
    fx.in_use(&processor).await;
    let ended = fx
        .create("sub-ended", "Old mailer", "none", "subprocessor")
        .await;
    let ended = fx.in_use(&ended).await;
    let ended = fx
        .changed(
            &ended,
            "offboarding",
            "offboard",
            json!({"endedOn":fx.today.to_string(),"dataDisposition":"deleted","confirmation":"Deletion certificate received"}),
        )
        .await;
    assert_eq!(ended["status"], "ended");
    assert_eq!(ended["dataDisposition"], "deleted");
    let (status, view) = call(
        &fx.app,
        "/api/vendors?view=subprocessors",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(ids(&view["vendors"]), [in_use["id"].as_str().unwrap()]);
    assert_eq!(view["total"], 1);
    // The ended vendor keeps its history and refuses further changes.
    let detail = fx.read(&ended).await;
    assert_eq!(detail["revisions"].as_array().unwrap().len(), 4);
    let (status, _) = fx
        .change(
            &ended,
            "tier",
            "late",
            json!({"answers":{"system_access":"no","service_dependency":"no"}}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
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
async fn review_findings_are_bounded_by_the_vendor_write_body_limit() {
    let fx = fixture(None).await;
    let vendor = fx.create("hosting", "Hosting", "none", "none").await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let findings = |count: usize, description: &str| -> Vec<Value> {
        (0..count)
            .map(|index| json!({"title":format!("Finding {index}"),"description":description}))
            .collect()
    };
    let review = |findings: Vec<Value>| json!({"reviewedOn":fx.today.to_string(),"decision":"continue","findings":findings});
    // Valid fields, but more than the 32 KiB every vendor write accepts.
    let large = review(findings(PAGE_SIZE, &"é".repeat(TEXT_MAX)));
    assert!(serde_json::to_vec(&large).unwrap().len() > crate::control_register::BODY_LIMIT);
    let (status, _) = fx.change(&vendor, "reviews", "large", large).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(fx.read(&vendor).await["reviews"], json!([]));
    // The count itself has no cap of its own.
    let (status, recorded) = fx
        .change(
            &vendor,
            "reviews",
            "many",
            review(findings(PAGE_SIZE + 1, "Short")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(
        recorded["review"]["findings"].as_array().unwrap().len(),
        PAGE_SIZE + 1
    );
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

const LINK_FIELDS: [&str; 5] = [
    "website",
    "trustPageUrl",
    "securityPageUrl",
    "dpaUrl",
    "subprocessorsUrl",
];

/// A vendor keeps the legal entity and the five links it was given, and an edit changes them as
/// it changes any field. A link is an https URL with a host and no credentials; the legal entity
/// and the links stay within the register's title and text limits.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_vendor_keeps_its_legal_entity_and_its_https_links() {
    let fx = fixture(None).await;
    let longest_link = format!("https://paperlane.example/{}", "a".repeat(TEXT_MAX - 26));
    let mut body = fx.vendor_body("paperlane-links", "Paperlane", "none", "none");
    body.as_object_mut().unwrap().extend(
        json!({
            "legalEntity":"  Paperlane GmbH ","website":"https://paperlane.example",
            "trustPageUrl":"https://trust.paperlane.example/",
            "securityPageUrl":"  https://paperlane.example/security  ",
            "dpaUrl":longest_link,
            "subprocessorsUrl":"https://paperlane.example/legal/subprocessors"
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let (status, created) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let detail = fx.read(&created["vendor"]).await;
    let vendor = &detail["vendor"];
    assert_eq!(vendor["legalEntity"], "Paperlane GmbH");
    assert_eq!(vendor["website"], "https://paperlane.example");
    assert_eq!(vendor["trustPageUrl"], "https://trust.paperlane.example/");
    assert_eq!(
        vendor["securityPageUrl"],
        "https://paperlane.example/security"
    );
    assert_eq!(vendor["dpaUrl"], json!(longest_link));
    assert_eq!(
        vendor["subprocessorsUrl"],
        "https://paperlane.example/legal/subprocessors"
    );
    // The register's list, detail history and revisions route carry the same six fields.
    let (status, list) = call(&fx.app, VENDORS, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let listed = list["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == vendor["id"])
        .unwrap();
    let rev_path = format!("{VENDORS}/{}/revisions", vendor["id"].as_str().unwrap());
    let (status, rev_page) = call(&fx.app, &rev_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{rev_page}");
    for field in LINK_FIELDS.into_iter().chain(["legalEntity"]) {
        assert_eq!(listed[field], vendor[field], "list {field}");
        assert_eq!(
            detail["revisions"][0][field], vendor[field],
            "history {field}"
        );
        assert_eq!(
            rev_page["revisions"][0][field], vendor[field],
            "revisions {field}"
        );
    }

    let (status, edited) = fx
        .edit(
            vendor,
            "paperlane-links-edit",
            json!({
                "dataShared":"none","legalEntity":"Paperlane Inc.",
                "website":"https://paperlane.example/de",
                "securityPageUrl":"https://paperlane.example/security/v2"
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    let vendor = &fx.read(&edited["vendor"]).await["vendor"];
    assert_eq!(vendor["legalEntity"], "Paperlane Inc.");
    assert_eq!(vendor["website"], "https://paperlane.example/de");
    assert_eq!(
        vendor["securityPageUrl"],
        "https://paperlane.example/security/v2"
    );
    for link in ["trustPageUrl", "dpaUrl", "subprocessorsUrl"] {
        assert!(vendor[link].is_null(), "{link}: {vendor}");
    }
    // The first revision keeps what it was saved with, and a revision that is not an edit keeps what
    // the edit saved.
    let detail = fx.read(vendor).await;
    assert_eq!(detail["revisions"][1]["legalEntity"], "Paperlane GmbH");
    assert_eq!(
        detail["revisions"][1]["trustPageUrl"],
        "https://trust.paperlane.example/"
    );
    assert_eq!(
        detail["revisions"][1]["securityPageUrl"],
        "https://paperlane.example/security"
    );
    let tiered = fx.tier(vendor, "no", "no").await;
    assert_eq!(tiered["legalEntity"], "Paperlane Inc.");
    assert_eq!(tiered["website"], "https://paperlane.example/de");
    assert_eq!(
        tiered["securityPageUrl"],
        "https://paperlane.example/security/v2"
    );
    assert!(tiered["trustPageUrl"].is_null(), "{tiered}");
    // An edit that leaves them out or passes whitespace clears them, and an invalid link is refused.
    let (status, cleared) = fx
        .edit(
            &tiered,
            "paperlane-links-clear",
            json!({"dataShared":"none","securityPageUrl":"   "}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{cleared}");
    let cleared = &fx.read(&cleared["vendor"]).await["vendor"];
    for field in LINK_FIELDS.into_iter().chain(["legalEntity"]) {
        assert!(cleared[field].is_null(), "{field}: {cleared}");
    }
    for (index, (field, value)) in [
        ("website", json!("http://paperlane.example")),
        ("trustPageUrl", json!("https:paperlane.example")),
        (
            "securityPageUrl",
            json!("http://paperlane.example/security"),
        ),
        (
            "securityPageUrl",
            json!("https://paperlane.example/a\u{7}b"),
        ),
        ("dpaUrl", json!("https://paperlane.example/a\u{7}b")),
        ("legalEntity", json!("a".repeat(TITLE_MAX + 1))),
    ]
    .into_iter()
    .enumerate()
    {
        let mut extra = json!({"dataShared":"none"});
        extra[field] = value;
        let (status, answer) = fx
            .edit(cleared, &format!("refused-edit-{index}"), extra)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {answer}");
    }

    let refused = [
        ("website", json!("http://paperlane.example")),
        ("trustPageUrl", json!("javascript:alert(1)")),
        (
            "securityPageUrl",
            json!("http://paperlane.example/security"),
        ),
        ("securityPageUrl", json!("javascript:alert(1)")),
        (
            "securityPageUrl",
            json!("https://someone:secret@paperlane.example/security"),
        ),
        ("securityPageUrl", json!("https:paperlane.example")),
        ("securityPageUrl", json!("https:///paperlane.example")),
        ("securityPageUrl", json!("https://@paperlane.example")),
        ("securityPageUrl", json!(format!("{longest_link}a"))),
        (
            "dpaUrl",
            json!("https://someone:secret@paperlane.example/dpa"),
        ),
        ("subprocessorsUrl", json!("paperlane.example/subprocessors")),
        ("website", json!("https://paper lane.example")),
        ("website", json!("https:paperlane.example")),
        ("trustPageUrl", json!("https:/settings")),
        ("dpaUrl", json!("https:\\settings")),
        ("subprocessorsUrl", json!("https:///paperlane.example")),
        ("website", json!("https://@paperlane.example")),
        ("trustPageUrl", json!("https://:@paperlane.example")),
        ("dpaUrl", json!("https://paperlane.example/a\u{7}b")),
        ("dpaUrl", json!(format!("{longest_link}a"))),
        ("legalEntity", json!("a".repeat(TITLE_MAX + 1))),
    ];
    for (index, (field, value)) in refused.into_iter().enumerate() {
        let mut body = fx.vendor_body(&format!("refused-{index}"), "Paperlane", "none", "none");
        body[field] = value;
        let (status, answer) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {answer}");
    }
}

/// A vendor stores a normalized optional catalog ID immutably across edits and renames, and
/// `GET /api/vendors?catalogVendorId=` matches it even after it has been renamed.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_keeps_normalized_catalog_vendor_id_across_renames_and_filters_by_it() {
    let fx = fixture(None).await;
    // Hand-typed vendors without a catalog ID, or with blank whitespace, store null.
    let manual = fx
        .create("manual-vendor", "Custom Vendor", "none", "none")
        .await;
    assert!(manual["catalogVendorId"].is_null(), "{manual}");
    let mut blank_body = fx.vendor_body("blank-catalog", "Blank Catalog", "none", "none");
    blank_body["catalogVendorId"] = json!("   ");
    let (status, blank_created) =
        call(&fx.app, VENDORS, Some(&fx.operator), Some(blank_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{blank_created}");
    assert!(
        blank_created["vendor"]["catalogVendorId"].is_null(),
        "{blank_created}"
    );

    // A catalog vendor ID is trimmed and lowercased on create and normalized before replay check.
    let mut ms_body = fx.vendor_body("ms-365", "Microsoft 365", "none", "subprocessor");
    ms_body["catalogVendorId"] = json!("  Microsoft-365  ");
    ms_body["securityPageUrl"] = json!("https://www.microsoft.com/en-us/security");
    let (status, created) = call(&fx.app, VENDORS, Some(&fx.operator), Some(ms_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let ms = &created["vendor"];
    assert_eq!(ms["catalogVendorId"], "microsoft-365");
    assert_eq!(
        ms["securityPageUrl"],
        "https://www.microsoft.com/en-us/security"
    );

    let mut replay_body = fx.vendor_body("ms-365", "Microsoft 365", "none", "subprocessor");
    replay_body["catalogVendorId"] = json!("microsoft-365");
    replay_body["securityPageUrl"] = json!("https://www.microsoft.com/en-us/security");
    let (status, replayed) = call(&fx.app, VENDORS, Some(&fx.operator), Some(replay_body)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["vendor"]["id"], ms["id"]);
    assert_eq!(replayed["vendor"]["catalogVendorId"], "microsoft-365");

    let mut conflict_body = fx.vendor_body("ms-365", "Microsoft 365", "none", "subprocessor");
    conflict_body["catalogVendorId"] = json!("microsoft-azure");
    conflict_body["securityPageUrl"] = json!("https://www.microsoft.com/en-us/security");
    let (status, conflict) = call(&fx.app, VENDORS, Some(&fx.operator), Some(conflict_body)).await;
    assert_eq!(
        (status, conflict["error"].clone()),
        (StatusCode::CONFLICT, json!("request_id_reused"))
    );

    // Another catalog vendor in the same workspace must not match the filter.
    let mut gh_body = fx.vendor_body("github", "GitHub", "none", "processor");
    gh_body["catalogVendorId"] = json!("github");
    let (status, gh) = call(&fx.app, VENDORS, Some(&fx.operator), Some(gh_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{gh}");

    // Renaming the vendor preserves its catalog ID on current state and every revision.
    let (status, renamed) = fx
        .edit(
            ms,
            "rename-ms",
            json!({
                "name":"Office Suite","dataShared":"none","processingRole":"subprocessor",
                "securityPageUrl":"https://www.microsoft.com/security"
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{renamed}");
    let renamed = &renamed["vendor"];
    assert_eq!(renamed["name"], "Office Suite");
    assert_eq!(renamed["catalogVendorId"], "microsoft-365");

    let detail = fx.read(renamed).await;
    assert_eq!(detail["vendor"]["catalogVendorId"], "microsoft-365");
    assert_eq!(detail["revisions"][0]["catalogVendorId"], "microsoft-365");
    assert_eq!(detail["revisions"][1]["catalogVendorId"], "microsoft-365");

    let rev_path = format!("{VENDORS}/{}/revisions", renamed["id"].as_str().unwrap());
    let (status, rev_page) = call(&fx.app, &rev_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{rev_page}");
    assert_eq!(rev_page["revisions"][0]["catalogVendorId"], "microsoft-365");
    assert_eq!(rev_page["revisions"][1]["catalogVendorId"], "microsoft-365");

    // Lookup by catalogVendorId finds the renamed vendor, ignoring surrounding whitespace and case.
    for query in [
        "catalogVendorId=microsoft-365",
        "catalogVendorId=%20Microsoft-365%20",
    ] {
        let (status, page) = call(
            &fx.app,
            &format!("{VENDORS}?{query}"),
            Some(&fx.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{query}: {page}");
        assert_eq!(page["total"], 1, "{query}: {page}");
        assert_eq!(
            ids(&page["vendors"]),
            [renamed["id"].as_str().unwrap()],
            "{query}"
        );
        assert_eq!(page["vendors"][0]["name"], "Office Suite");
        assert_eq!(page["vendors"][0]["catalogVendorId"], "microsoft-365");
    }

    // Valid slug with no rows returns an empty page; blank parameter is treated as unfiltered.
    let (status, empty) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=unknown-slug"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["total"], 0);
    assert_eq!(empty["vendors"], json!([]));

    let (status, all_page) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=%20%20"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{all_page}");
    assert_eq!(all_page["total"], 4);

    // Filter combines with view=subprocessors.
    let (status, none_in_use) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=microsoft-365&view=subprocessors"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{none_in_use}");
    assert_eq!(none_in_use["total"], 0);
    fx.in_use(renamed).await;
    let (status, sub_in_use) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=microsoft-365&view=subprocessors"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sub_in_use}");
    assert_eq!(sub_in_use["total"], 1);
    assert_eq!(
        ids(&sub_in_use["vendors"]),
        [renamed["id"].as_str().unwrap()]
    );

    // Invalid slugs are refused on both POST /api/vendors and GET /api/vendors?catalogVendorId=.
    let too_long = "a".repeat(TITLE_MAX + 1);
    let invalid_slugs = [
        ("bad_slug", "bad_slug"),
        ("-leading", "-leading"),
        ("trailing-", "trailing-"),
        ("double--hyphen", "double--hyphen"),
        ("bad slug", "bad%20slug"),
        ("a/b", "a%2Fb"),
        ("foo.bar", "foo.bar"),
        (too_long.as_str(), too_long.as_str()),
    ];
    for (index, (raw, encoded)) in invalid_slugs.into_iter().enumerate() {
        let mut body = fx.vendor_body(&format!("bad-slug-{index}"), "Bad Slug", "none", "none");
        body["catalogVendorId"] = json!(raw);
        let (status, answer) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "create {raw}: {answer}");

        let (status, answer) = call(
            &fx.app,
            &format!("{VENDORS}?catalogVendorId={encoded}"),
            Some(&fx.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "list {raw}: {answer}");
    }
}

/// An offboarded catalog vendor can be added again with the same catalogVendorId, and POST never
/// returns 409 for a duplicate catalogVendorId.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn offboarded_and_existing_catalog_vendors_can_be_added_again_without_conflict() {
    let fx = fixture(None).await;
    let mut first_body = fx.vendor_body("stripe-1", "Stripe", "none", "processor");
    first_body["catalogVendorId"] = json!("stripe");
    let (status, first) = call(&fx.app, VENDORS, Some(&fx.operator), Some(first_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first = &first["vendor"];
    assert_eq!(first["catalogVendorId"], "stripe");

    let first_in_use = fx.in_use(first).await;
    let ended = fx
        .changed(
            &first_in_use,
            "offboarding",
            "offboard-stripe-1",
            json!({
                "endedOn":fx.today.to_string(),"dataDisposition":"deleted",
                "confirmation":"Deletion certificate received"
            }),
        )
        .await;
    assert_eq!(ended["status"], "ended");
    assert_eq!(ended["catalogVendorId"], "stripe");

    // Re-adding after offboarding succeeds with 201 Created.
    let mut second_body = fx.vendor_body("stripe-2", "Stripe", "none", "processor");
    second_body["catalogVendorId"] = json!("stripe");
    let (status, second) = call(&fx.app, VENDORS, Some(&fx.operator), Some(second_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let second = &second["vendor"];
    assert_eq!(second["catalogVendorId"], "stripe");
    assert_eq!(second["status"], "proposed");

    let (status, page) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=stripe"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 2);
    assert_eq!(
        ids(&page["vendors"]),
        [
            second["id"].as_str().unwrap(),
            first["id"].as_str().unwrap()
        ]
    );
    assert_eq!(page["vendors"][0]["status"], "proposed");
    assert_eq!(page["vendors"][1]["status"], "ended");

    // Adding another vendor while an active one already has the same catalogVendorId also succeeds
    // with 201 (soft redirect lives in the picker; POST never returns 409).
    let mut third_body = fx.vendor_body("stripe-3", "Stripe EU", "none", "processor");
    third_body["catalogVendorId"] = json!("stripe");
    let (status, third) = call(&fx.app, VENDORS, Some(&fx.operator), Some(third_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{third}");
    let third = &third["vendor"];
    assert_eq!(third["catalogVendorId"], "stripe");

    let (status, page) = call(
        &fx.app,
        &format!("{VENDORS}?catalogVendorId=stripe"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 3);
    assert_eq!(
        ids(&page["vendors"]),
        [
            third["id"].as_str().unwrap(),
            second["id"].as_str().unwrap(),
            first["id"].as_str().unwrap()
        ]
    );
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn history_pages_past_the_first_revisions() {
    let fx = fixture(None).await;
    let mut vendor = fx.create("hosting", "Hosting", "none", "none").await;
    for index in 0..PAGE_SIZE {
        let (status, edited) = fx
            .edit(
                &vendor,
                &format!("edit-{index}"),
                json!({"dataShared":"none","country":format!("Country {index}")}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{edited}");
        vendor = edited["vendor"].clone();
    }
    let detail = fx.read(&vendor).await;
    let revisions = detail["revisions"].as_array().unwrap();
    assert_eq!(revisions.len(), PAGE_SIZE);
    assert_eq!(revisions[0]["revision"], PAGE_SIZE + 1);
    let cursor = detail["revisionsNextBefore"].as_str().unwrap();
    assert_eq!(cursor, "2");
    let path = format!("{VENDORS}/{}/revisions", vendor["id"].as_str().unwrap());
    let (status, page) = call(
        &fx.app,
        &format!("{path}?before={cursor}"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["revisions"][0]["revision"], 1);
    assert_eq!(page["revisions"].as_array().unwrap().len(), 1);
    assert!(page["nextBefore"].is_null());
    let (status, _) = call(
        &fx.app,
        &format!("{path}?before=0"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Review dates start at approval. A proposed vendor has none and needs no attention, even with
/// an old review and an expired certificate; approval sets the date by the tier rule; a tier
/// change after approval, by new answers or by new data shared, restarts it from today.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_dates_start_at_approval_and_a_tier_change_after_approval_restarts_them_today() {
    let fx = fixture(None).await;
    let Ok(rule) = tiering::rule() else {
        panic!("tiering rule")
    };
    let approved_on = fx.today - Days::new(30);
    for (index, retier) in ["answers", "data shared"].into_iter().enumerate() {
        let vendor = fx
            .create(&format!("proposed-{index}"), "Hosting", "none", "none")
            .await;
        let vendor = fx.tier(&vendor, "no", "no").await;
        let id = vendor["id"].as_str().unwrap().to_owned();
        let (status, recorded) = fx
            .review(
                &vendor,
                "old-review",
                json!({
                    "reviewedOn":past_review_day().to_string(),
                    "certificate":{"name":"ISO/IEC 27001 certificate","expiresOn":past_review_day().to_string()}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{recorded}");
        let proposed = &recorded["vendor"];
        assert_eq!(proposed["status"], "proposed");
        assert!(proposed["nextReviewOn"].is_null(), "{proposed}");
        assert_eq!(proposed["reviewState"], "not_scheduled");
        let groups = fx.attention().await;
        for group in [
            "vendorReviewsOverdue",
            "vendorReviewsDueSoon",
            "vendorCertificatesExpiring",
            "vendorCertificatesExpired",
        ] {
            assert!(!group_ids(&groups, group).contains(&id), "{group}");
        }
        assert_eq!(fx.my_work_kinds(&vendor).await, Vec::<String>::new());

        let (status, approved) = fx
            .approve(proposed, json!({"approvedOn":approved_on.to_string()}))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
        let approved = &approved["vendor"];
        assert_eq!(
            approved["nextReviewOn"],
            rule.next_review(Tier::Low, approved_on)
                .unwrap()
                .to_string()
        );
        assert_eq!(approved["reviewState"], "upcoming");
        assert!(group_ids(&fx.attention().await, "vendorCertificatesExpired").contains(&id));
        assert_eq!(
            fx.my_work_kinds(&vendor).await,
            ["vendor_certificate", "vendor_review"]
        );

        let retiered = if retier == "answers" {
            fx.tier(approved, "yes", "no").await
        } else {
            let (status, edited) = fx
                .edit(
                    approved,
                    "more-data",
                    json!({"name":"Hosting","dataShared":"internal"}),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{edited}");
            edited["vendor"].clone()
        };
        assert_eq!(retiered["tier"], "medium", "{retier}");
        assert_eq!(retiered["tierAssessedOn"], fx.today.to_string(), "{retier}");
        assert_eq!(
            retiered["nextReviewOn"],
            rule.next_review(Tier::Medium, fx.today)
                .unwrap()
                .to_string(),
            "{retier}"
        );
        // Any other change keeps the date.
        let in_use = fx.changed(&retiered, "use", "start-use", json!({})).await;
        assert_eq!(in_use["nextReviewOn"], retiered["nextReviewOn"], "{retier}");
    }
}

/// A certificate counts towards what the tier requires a review to examine only with its document
/// version; a typed name alone is kept as a note.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_typed_certificate_without_its_document_does_not_meet_the_tier() {
    let fx = fixture(None).await;
    let vendor = fx
        .create("ticketing", "Ticketing", "internal", "none")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    assert_eq!(vendor["tier"], "medium");
    let typed = json!({
        "name":"ISO/IEC 27001 certificate","expiresOn":(fx.today + Days::new(200)).to_string()
    });
    let (status, body) = fx
        .review(&vendor, "typed", json!({"certificate":typed}))
        .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("review_evidence_required"))
    );
    // Beside a questionnaire, the typed certificate is kept as a note.
    let questionnaire = fx.document_version("Security questionnaire 2026").await;
    let (status, noted) = fx
        .review(
            &vendor,
            "noted",
            json!({"certificate":typed,"questionnaire":questionnaire}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{noted}");
    assert_eq!(
        noted["review"]["certificate"]["name"],
        "ISO/IEC 27001 certificate"
    );
    assert!(noted["review"]["certificate"]["document"].is_null());
    let document = fx.document_version("ISO/IEC 27001 certificate").await;
    let mut certificate = typed.clone();
    certificate["document"] = document.clone();
    let (status, recorded) = fx
        .review(
            &noted["vendor"],
            "with-document",
            json!({"certificate":certificate}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(
        recorded["review"]["certificate"]["document"]["documentId"],
        document["documentId"]
    );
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tiering_questions_serve_plain_help_alongside_framework_sources() {
    let fx = fixture(None).await;
    let vendor = fx.create("tier-help", "Help Host", "none", "none").await;

    for path in [
        VENDORS.to_owned(),
        format!("{VENDORS}/{}", vendor["id"].as_str().unwrap()),
    ] {
        let (status, body) = call(&fx.app, &path, Some(&fx.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["tiering"]["formatVersion"], 2, "{path}");
        let questions = body["tiering"]["questions"]
            .as_array()
            .expect("tiering questions array");
        assert!(!questions.is_empty(), "{path}");
        for question in questions {
            let help = question["help"]
                .as_str()
                .expect("tier question plain help string");
            let source = question["source"]
                .as_str()
                .expect("tier question source string");
            assert!(!help.trim().is_empty(), "{path}: empty help on {question}");
            assert!(
                !source.trim().is_empty(),
                "{path}: empty source on {question}"
            );
            assert_ne!(
                help.trim(),
                source.trim(),
                "{path}: plain help must not just repeat framework references"
            );
        }
    }
}

mod catalog;
mod offboarding;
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
