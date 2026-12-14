//! A reviewer's reads of a vendor are recorded against the engagement that grants them.

use std::{fs, os::unix::fs::PermissionsExt};

use axum::body::to_bytes;
use tempfile::TempDir;

use super::*;
use crate::evidence_store::EvidenceStore;

const ENGAGEMENTS: &str = "/api/audit-engagements";
const ACTIVITY: &str = "/api/workspace/activity";

/// A vendor read event: member, kind, engagement and vendor.
type VendorRead = (String, String, String, String);

/// The vendor read events of the workspace.
async fn vendor_reads(pool: &PgPool, workspace: &str) -> Vec<VendorRead> {
    sqlx::query_as(
        "SELECT member_id, kind, audit_engagement_id, audit_item_id FROM access_events
         WHERE workspace_id=$1
           AND kind IN ('audit_vendor_read','audit_vendor_revisions_read','audit_vendor_comments_read')",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The workspace has recorded exactly `expected`, whatever the order of the events of one read.
async fn assert_reads(fx: &Fixture, expected: &[VendorRead]) {
    let mut recorded = vendor_reads(&fx.pool, &fx.workspace).await;
    recorded.sort();
    let mut expected = expected.to_vec();
    expected.sort();
    assert_eq!(recorded, expected);
}

fn read(member: &str, kind: &str, engagement: &str, vendor: &Value) -> VendorRead {
    (
        member.to_owned(),
        kind.to_owned(),
        engagement.to_owned(),
        vendor["id"].as_str().unwrap().to_owned(),
    )
}

/// An engagement of the operator's workspace, released to the audit team, that selects `vendors`
/// for `reviewer`.
async fn engage(fx: &Fixture, request: &str, reviewer: &str, vendors: &[&Value]) -> String {
    let (status, created) = fx
        .engagement(
            json!({
                "workspaceId":fx.workspace,"memberId":"priya","requestId":request,"title":"2026 SOC 2 audit",
                "reviewerMemberId":reviewer,"periodFrom":"2026-01-01","periodUntil":"2027-01-01",
                "selections":[],"vendorIds":vendors.iter().map(|vendor| vendor["id"].clone()).collect::<Vec<_>>()
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["id"].as_str().unwrap().to_owned()
}

async fn revoke(fx: &Fixture, engagement: &str) {
    let (status, revoked) = fx
        .engagement_command(&json!({"id":engagement}), "revoke")
        .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
}

/// The path of vendor `vendor`'s own page of `suffix` (empty for the vendor itself).
fn vendor_path(vendor: &Value, suffix: &str) -> String {
    format!("{VENDORS}/{}{suffix}", vendor["id"].as_str().unwrap())
}

/// Exercises one vendor read route (`path` of a vendor) for every kind of reader.
async fn recorded_for_reviewers_only(path: impl Fn(&Value) -> String, kind: &str) {
    let fx = fixture(None).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let outsider = sign_in(&fx.pool, &fx.app, &fx.workspace, "outsider", Role::Reviewer).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name) VALUES ($1,'auditor','Anna Berg')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "auditor",
        Role::Reviewer,
    )
    .await;
    let selected = fx
        .create("selected", "Payments processor", "none", "processor")
        .await;
    let selected = fx.tier(&selected, "no", "no").await;
    let unselected = fx
        .create("unselected", "Payroll provider", "none", "processor")
        .await;
    let first = engage(&fx, "first", "auditor", &[&selected]).await;

    // An operator reads the register as part of their work: nothing is recorded as a reviewer read.
    let (status, _) = call(&fx.app, &path(&selected), Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(vendor_reads(&fx.pool, &fx.workspace).await.is_empty());

    // The reviewer's read names the engagement that grants it and the vendor.
    let (status, body) = call(&fx.app, &path(&selected), Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut expected = vec![read("auditor", kind, &first, &selected)];
    assert_reads(&fx, &expected).await;

    // Workspace Activity lists it for the operator like any other reviewer read when reads are included.
    let (status, activity) = call(
        &fx.app,
        &format!("{ACTIVITY}?reads=include"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let listed = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == kind)
        .unwrap_or_else(|| panic!("{kind} is not listed in {activity}"));
    assert_eq!(listed["memberId"], "auditor");
    assert_eq!(
        listed["member"],
        json!({"id":"auditor","displayName":"Anna Berg","active":true})
    );
    assert_eq!(listed["auditEngagementId"], first);
    assert_eq!(listed["auditItemId"], selected["id"]);
    assert_eq!(listed["vendorName"], "Payments processor");
    assert_eq!(listed["auditEngagementTitle"], "2026 SOC 2 audit");

    // A vendor reachable through two open engagements is recorded against each of them.
    let second = engage(&fx, "second", "auditor", &[&selected]).await;
    let (status, _) = call(&fx.app, &path(&selected), Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK);
    expected.push(read("auditor", kind, &first, &selected));
    expected.push(read("auditor", kind, &second, &selected));
    assert_reads(&fx, &expected).await;

    // A reviewer without the vendor in an open engagement of theirs finds nothing, as for a missing vendor, and leaves nothing.
    let (status, _) = call(&fx.app, &path(&unselected), Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&fx.app, &path(&selected), Some(&outsider), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_reads(&fx, &expected).await;

    // Another workspace's vendor is indistinguishable from a missing one.
    let (status, _) = call(&fx.app, &path(&selected), Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_reads(&fx, &expected).await;
    assert!(vendor_reads(&fx.pool, &foreign_workspace).await.is_empty());

    // Only the engagements still open take part.
    revoke(&fx, &first).await;
    let (status, _) = call(&fx.app, &path(&selected), Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK);
    expected.push(read("auditor", kind, &second, &selected));
    assert_reads(&fx, &expected).await;
    // Their last engagement ends their audit sign-in, so there is no one left to read.
    revoke(&fx, &second).await;
    let (status, _) = call(&fx.app, &path(&selected), Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_reads(&fx, &expected).await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reading_a_vendor_is_recorded_for_reviewers_only() {
    recorded_for_reviewers_only(|vendor| vendor_path(vendor, ""), "audit_vendor_read").await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reading_vendor_history_is_recorded_for_reviewers_only() {
    recorded_for_reviewers_only(
        |vendor| vendor_path(vendor, "/revisions"),
        "audit_vendor_revisions_read",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reading_vendor_comments_is_recorded_for_reviewers_only() {
    recorded_for_reviewers_only(
        |vendor| {
            format!(
                "/api/comments?recordKind=vendor&recordId={}",
                vendor["id"].as_str().unwrap()
            )
        },
        "audit_vendor_comments_read",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_page_of_vendor_history_a_reviewer_reads_is_recorded() {
    let fx = fixture(None).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let vendor = fx
        .create("payments", "Payments processor", "none", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    assert_eq!(vendor["revision"], 2);
    let engagement = engage(&fx, "audit", "auditor", &[&vendor]).await;
    let history = format!("{VENDORS}/{}/revisions", vendor["id"].as_str().unwrap());
    for path in [history.clone(), format!("{history}?before=2")] {
        let (status, page) = call(&fx.app, &path, Some(&reviewer), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
    }
    let kind = "audit_vendor_revisions_read";
    let page = read("auditor", kind, &engagement, &vendor);
    assert_reads(&fx, &[page.clone(), page]).await;
    // A page the request refuses as malformed is not a read.
    let (status, _) = call(
        &fx.app,
        &format!("{history}?before=0"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(vendor_reads(&fx.pool, &fx.workspace).await.len(), 2);
}

const VENDOR_READ_KINDS: [&str; 3] = [
    "audit_vendor_read",
    "audit_vendor_revisions_read",
    "audit_vendor_comments_read",
];

/// The check that keeps a vendor read to its engagement and vendor.
const VENDOR_READ_TARGET_CHECK: &str = "access_events_audit_vendor_target_check";

/// An access event of `kind` for the auditor, with the target columns as given.
async fn insert_event(
    fx: &Fixture,
    kind: &str,
    engagement: Option<&str>,
    item: Option<&str>,
    check: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id, check_id)
         VALUES ($1, 'auditor', $2, $3, $4, $5)",
    )
    .bind(&fx.workspace)
    .bind(kind)
    .bind(engagement)
    .bind(item)
    .bind(check)
    .execute(&fx.pool)
    .await
    .map(|_| ())
}

/// The database holds a vendor read to the engagement and the vendor it names, whatever writes it.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_vendor_read_must_name_its_engagement_and_vendor() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let vendor = fx
        .create("payments", "Payments processor", "none", "processor")
        .await;
    let engagement = engage(&fx, "audit", "auditor", &[&vendor]).await;
    let named = Some(engagement.as_str());
    let vendor_id = vendor["id"].as_str().unwrap();
    let refused = [
        (None, Some(vendor_id), None),
        (named, None, None),
        (named, Some("0"), None),
        (named, Some("012"), None),
        (named, Some("vendor-1"), None),
        (named, Some("12\n"), None),
        (named, Some(vendor_id), Some("check-1")),
    ];
    for kind in VENDOR_READ_KINDS {
        insert_event(&fx, kind, named, Some(vendor_id), None)
            .await
            .unwrap();
        for (engagement_id, item, check) in refused {
            let error = insert_event(&fx, kind, engagement_id, item, check)
                .await
                .unwrap_err();
            let constraint = error
                .as_database_error()
                .and_then(|error| error.constraint());
            assert_eq!(
                constraint,
                Some(VENDOR_READ_TARGET_CHECK),
                "{kind} with engagement {engagement_id:?}, item {item:?}, check {check:?}"
            );
        }
    }
    let accepted = VENDOR_READ_KINDS
        .map(|kind| read("auditor", kind, &engagement, &vendor))
        .to_vec();
    assert_reads(&fx, &accepted).await;
}

const REPORT: &[u8] = b"%PDF-1.7 synthetic vendor assurance report";

async fn download(app: &Router, path: &str, cookie: &str) -> (StatusCode, Vec<u8>) {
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
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

/// The recorded downloads of the workspace, oldest first: member, engagement (if any), document.
async fn downloads(pool: &PgPool, workspace: &str) -> Vec<(String, Option<String>, i64)> {
    sqlx::query_as(
        "SELECT member_id, audit_engagement_id, document_id FROM access_events
         WHERE workspace_id=$1 AND kind='document_downloaded' ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A reviewer can download the document a review examined only through the engagement that shares
/// its version, and that download names the engagement.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn downloading_an_examined_document_is_recorded_against_the_engagement() {
    let fx = fixture(None).await;
    let root = TempDir::new().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let digest = store.write(REPORT.to_vec()).await.unwrap();
    let app = crate::app(
        AppState {
            pool: fx.pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let outsider = sign_in(&fx.pool, &fx.app, &fx.workspace, "outsider", Role::Reviewer).await;
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "auditor",
        Role::Reviewer,
    )
    .await;
    let vendor = fx
        .create("payroll", "Payroll provider", "none", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let report = fx.document_version("Payroll SOC 2 Type II report").await;
    let document = report["documentId"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE evidence_document_versions SET content_digest=$3, size_bytes=$4
         WHERE (workspace_id,document_id,version)=($1,$2,1)",
    )
    .bind(&fx.workspace)
    .bind(document.parse::<i64>().unwrap())
    .bind(&digest)
    .bind(i64::try_from(REPORT.len()).unwrap())
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, recorded) = fx.review(&vendor, "review", json!({"report":report})).await;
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
            "documentId":document,"version":1,"evidenceOn":"2026-01-12"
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
    let engagement = engagement["id"].as_str().unwrap().to_owned();

    // The review shows the reviewer the examined document.
    let (status, shared) = call(
        &app,
        &format!("{VENDORS}/{}", vendor["id"].as_str().unwrap()),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{shared}");
    assert_eq!(shared["reviews"][0]["report"]["documentId"], document);

    // The document library refuses a reviewer; the engagement is the way to the bytes.
    let (status, _) = download(
        &app,
        &format!("/api/documents/{document}/versions/1/download"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(downloads(&fx.pool, &fx.workspace).await.is_empty());

    let path = format!("{ENGAGEMENTS}/{engagement}/documents/{document}/versions/1/download");
    let (status, bytes) = download(&app, &path, &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, REPORT);
    let expected = vec![(
        "auditor".to_owned(),
        Some(engagement.clone()),
        document.parse::<i64>().unwrap(),
    )];
    assert_eq!(downloads(&fx.pool, &fx.workspace).await, expected);

    // A reviewer of no engagement that shares it, and another workspace, read nothing and leave nothing.
    let (status, _) = download(&app, &path, &outsider).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = download(&app, &path, &foreign).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(downloads(&fx.pool, &fx.workspace).await, expected);
    assert!(downloads(&fx.pool, &foreign_workspace).await.is_empty());
}
