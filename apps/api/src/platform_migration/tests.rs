use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use open_compliance_core::canonical_json::{sha256_hex, sha256_prefixed};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction, postgres::PgPoolOptions};
use tower::ServiceExt;

use super::test_support::{build_tar_gz, gzip_bytes};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    evidence_documents::discard_unreferenced_object,
    evidence_store::{EvidenceStore, MAX_OBJECT_BYTES},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const MIGRATIONS: &str = "/api/migrations";
const MIGRATIONS_PREVIEW: &str = "/api/migrations/preview";

/// The exact deterministic CISO Assistant `backup-full` fixture archive shared with Playwright and live shots.
const FIXTURE_ARCHIVE: &[u8] =
    include_bytes!("../../../web/tests/fixtures/ciso-assistant-backup-full.tar.gz");

const CTRL_ACCESS_ID: &str = "40000000-0000-4000-8000-000000000001";
const CTRL_DEPRECATED_ID: &str = "40000000-0000-4000-8000-000000000002";
const EV_VALID_ID: &str = "50000000-0000-4000-8000-000000000001";
const REV_OUTSIDE_BEFORE_ID: &str = "51000000-0000-4000-8000-000000000002";
const REV_DISALLOWED_XLSX_ID: &str = "51000000-0000-4000-8000-000000000003";
const REV_OVERSIZED_PDF_ID: &str = "51000000-0000-4000-8000-000000000004";
const REV_EMPTY_TXT_ID: &str = "51000000-0000-4000-8000-000000000005";
const REV_MISSING_FILE_ID: &str = "51000000-0000-4000-8000-000000000006";
const REV_OUTSIDE_UNTIL_ID: &str = "51000000-0000-4000-8000-000000000007";
const RA_CC61_ID: &str = "71000000-0000-4000-8000-000000000001";
const TASK_NODE_ID: &str = "81000000-0000-4000-8000-000000000001";
const RISK_SCENARIO_ID: &str = "90000000-0000-4000-8000-000000000001";

async fn db_pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn temp_store() -> (tempfile::TempDir, EvidenceStore) {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    (root, store)
}

fn app_with(pool: PgPool, evidence_store: Option<EvidenceStore>, public_demo: bool) -> Router {
    let state = AppState {
        pool,
        evidence_store,
        access: AccessPolicy::new(ORIGIN, public_demo, public_demo).unwrap(),
        oidc: None,
        github: None,
    };
    crate::app(state, Path::new("unused"))
}

fn object_count(root: &Path) -> usize {
    fs::read_dir(root.join("objects"))
        .map(|entries| entries.count())
        .unwrap_or(0)
}

async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// Builds a raw ustar `.tar.gz` without `tar::Header::set_path` validation so tests can construct
/// adversarial paths like `../escape.txt` or absolute paths.
fn build_raw_ustar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, data) in entries {
        let mut header = [0_u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let checksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(checksum.as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    gzip_bytes(&tar)
}

async fn set_member_email(pool: &PgPool, workspace: &str, member: &str, email: &str) {
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, $2, 'Priya Shah', $3)
         ON CONFLICT (workspace_id, member_id)
         DO UPDATE SET contact_email = EXCLUDED.contact_email",
    )
    .bind(workspace)
    .bind(member)
    .bind(email)
    .execute(pool)
    .await
    .unwrap();
}

async fn get_raw(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn get_json(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    let (status, bytes) = get_raw(app, path, cookie).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn post_archive(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    content_type: &str,
    bytes: Vec<u8>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn count_workspace_rows(pool: &PgPool, table: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE workspace_id = $1"
    )))
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn has_finding(items: &[Value], predicate: impl Fn(&Value) -> bool) -> bool {
    items.iter().any(predicate)
}

fn contains_raw_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 36 {
        return false;
    }
    for window in bytes.windows(36) {
        let hyphens_ok =
            window[8] == b'-' && window[13] == b'-' && window[18] == b'-' && window[23] == b'-';
        if !hyphens_ok {
            continue;
        }
        let hex_ok = window
            .iter()
            .enumerate()
            .all(|(i, &b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
        if hex_ok {
            return true;
        }
    }
    false
}

fn assert_clean_title(title: &str) {
    assert!(
        !contains_raw_uuid(title),
        "title must not contain a raw 36-char UUID: {title}"
    );
    assert!(
        !title.contains("->") && !title.contains("<-") && !title.contains("<->"),
        "title must not contain ASCII arrows: {title}"
    );
}

/// Builds a compact CISO Assistant `backup-full` archive for targeted scenario tests (v2 updates, minimal runs).
fn build_minimal_update_archive(include_v2_revision: bool) -> Vec<u8> {
    let valid_pdf = b"%PDF-1.7\n% Northwind synthetic Q3 2026 access review sign-off\n";
    let v2_pdf = b"%PDF-1.7\n% Northwind synthetic Q3 2026 access review sign-off revision 2\n";
    let mut objects = vec![
        json!({
            "model": "core.folder",
            "pk": "10000000-0000-4000-8000-000000000001",
            "fields": { "name": "Northwind Security Program" }
        }),
        json!({
            "model": "iam.user",
            "pk": "20000000-0000-4000-8000-000000000001",
            "fields": { "email": "priya@northwind.example" }
        }),
        json!({
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "AC-01",
                "name": "Quarterly production access review",
                "description": "Review privileged production accounts every quarter and remove stale access.",
                "status": "active",
                "folder": "10000000-0000-4000-8000-000000000001",
                "owner": ["20000000-0000-4000-8000-000000000001"],
                "evidences": [EV_VALID_ID]
            }
        }),
        json!({
            "model": "core.evidence",
            "pk": EV_VALID_ID,
            "fields": {
                "name": "Q3 production access review sign-off",
                "ref_id": "EV-2026-Q3",
                "owner": ["20000000-0000-4000-8000-000000000001"],
                "applied_controls": [CTRL_ACCESS_ID],
                "created_at": "2026-08-15T14:30:00Z"
            }
        }),
        json!({
            "model": "core.evidencerevision",
            "pk": "51000000-0000-4000-8000-000000000001",
            "fields": {
                "evidence": EV_VALID_ID,
                "version": 1,
                "original_filename": "q3-access-review.pdf",
                "attachment_hash": sha256_hex(valid_pdf),
                "created_at": "2026-08-15T14:30:00Z"
            }
        }),
        json!({
            "model": "doc_management.documentcontainer",
            "pk": "60000000-0000-4000-8000-000000000001",
            "fields": {
                "name": "Access Control Policy",
                "ref_id": "POL-AC-01",
                "applied_controls": [CTRL_ACCESS_ID]
            }
        }),
        json!({
            "model": "doc_management.manageddocument",
            "pk": "61000000-0000-4000-8000-000000000001",
            "fields": {
                "container": "60000000-0000-4000-8000-000000000001",
                "title": "Access Control Policy",
                "owner": "20000000-0000-4000-8000-000000000001",
                "status": "published"
            }
        }),
        json!({
            "model": "doc_management.documentrevision",
            "pk": "62000000-0000-4000-8000-000000000001",
            "fields": {
                "document": "61000000-0000-4000-8000-000000000001",
                "version_number": 1,
                "title": "Access Control Policy",
                "content": "<h1>Access Control Policy</h1><p>Production systems require least-privilege access and quarterly review.</p>",
                "status": "published",
                "published_at": "2026-08-01T12:00:00Z"
            }
        }),
    ];
    let v1_path = format!("attachments/evidence-revisions/{EV_VALID_ID}_v1_q3-access-review.pdf");
    let v2_path =
        format!("attachments/evidence-revisions/{EV_VALID_ID}_v2_q3-access-review-v2.pdf");
    let mut entries: Vec<(String, Vec<u8>)> = vec![(v1_path, valid_pdf.to_vec())];
    if include_v2_revision {
        objects.push(json!({
            "model": "core.evidencerevision",
            "pk": "51000000-0000-4000-8000-000000000099",
            "fields": {
                "evidence": EV_VALID_ID,
                "version": 2,
                "original_filename": "q3-access-review-v2.pdf",
                "attachment_hash": sha256_hex(v2_pdf),
                "created_at": "2026-09-10T10:00:00Z"
            }
        }));
        entries.push((v2_path, v2_pdf.to_vec()));
    }
    let backup_gz = gzip_bytes(&serde_json::to_vec(&objects).unwrap());
    let mut tar_entries: Vec<(&str, &[u8])> = vec![("backup.json.gz", backup_gz.as_slice())];
    for (path, bytes) in &entries {
        tar_entries.push((path.as_str(), bytes.as_slice()));
    }
    build_tar_gz(&tar_entries)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn preview_names_preserved_missing_unsupported_outside_period_and_mutates_nothing() {
    let pool = db_pool().await;
    let (store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    set_member_email(&pool, &workspace, "priya", "priya@northwind.example").await;

    let path = format!(
        "{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant\
         &fileName=northwind-ciso-assistant-backup-full.tar.gz\
         &periodFrom=2026-07-01&periodUntil=2026-10-01\
         &defaultClassification=confidential&defaultNextReviewOn=2027-03-01"
    );
    let (status, body) = post_archive(
        &app,
        &path,
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sourcePlatform"], "ciso_assistant");
    assert_eq!(body["archiveDigest"], sha256_prefixed(FIXTURE_ARCHIVE));
    assert_eq!(body["alreadyImported"], false);
    assert!(body["existingImportId"].is_null());
    assert_eq!(
        body["observationPeriod"],
        json!({"kind": "period", "periodFrom": "2026-07-01", "periodUntil": "2026-10-01"})
    );

    // 1. Preserved records: controls with external_code, valid evidence doc/version/pin, plain-text policy, and links.
    let preserved = body["preservedRecords"].as_array().unwrap();
    assert!(
        has_finding(preserved, |item| {
            item["sourceId"] == CTRL_ACCESS_ID
                && item["sourceCode"] == "AC-01"
                && item["targetEntityType"] == "program_control"
                && item["action"] == "create"
        }),
        "expected preserved AC-01 control: {preserved:#?}"
    );
    assert!(
        has_finding(preserved, |item| {
            item["sourceId"] == CTRL_DEPRECATED_ID
                && item["sourceCode"] == "LEG-09"
                && item["targetEntityType"] == "program_control"
        }),
        "expected preserved LEG-09 deprecated control: {preserved:#?}"
    );
    assert!(
        has_finding(preserved, |item| {
            item["targetEntityType"] == "evidence_document_version"
                && item["governingDate"] == "2026-08-15"
        }),
        "expected preserved in-period evidence version: {preserved:#?}"
    );
    assert!(
        has_finding(preserved, |item| {
            item["targetEntityType"] == "control_document_pin"
                && item["governingDate"] == "2026-08-15"
        }),
        "expected preserved control-document pin: {preserved:#?}"
    );
    assert!(
        has_finding(preserved, |item| {
            item["targetEntityType"] == "program_policy" && item["label"] == "Access Control Policy"
        }),
        "expected preserved plain-text policy: {preserved:#?}"
    );
    assert!(
        has_finding(preserved, |item| {
            item["targetEntityType"] == "framework_requirement_mapping"
                && item["sourceCode"] == "CC6.1"
                && item["frameworkKey"] == "aicpa-soc2-security"
        }) && has_finding(preserved, |item| {
            item["targetEntityType"] == "framework_requirement_mapping"
                && item["sourceCode"] == "A.5.1"
                && item["frameworkKey"] == "iso-iec-27001"
        }) && has_finding(preserved, |item| {
            item["targetEntityType"] == "framework_requirement_mapping"
                && item["sourceCode"] == "GV.OC-01"
                && item["frameworkKey"] == "nist-csf"
        }),
        "expected preserved CC6.1, A.5.1 and GV.OC-01 mappings with frameworkKey: {preserved:#?}"
    );
    for item in preserved {
        assert_clean_title(item["label"].as_str().unwrap());
    }
    assert!(
        has_finding(preserved, |item| {
            item["targetEntityType"] == "program_policy_control_link"
        }),
        "expected preserved policy-control link: {preserved:#?}"
    );

    // 2. Missing links: unmapped code, section requirement, dangling ID, missing attachment, owner.
    // (NIST CSF 2.0 in the shared fixture now maps to the shipped `nist-csf` pack; unmapped
    // framework handling is checked directly below with an unshipped edition.)
    let missing = body["missingLinks"].as_array().unwrap();
    for expected_reason in [
        "unmapped_requirement_code",
        "requirement_is_section",
        "unresolved_owner_email",
    ] {
        assert!(
            has_finding(missing, |item| item["reasonCode"] == expected_reason),
            "expected missing link reason `{expected_reason}` in {missing:#?}"
        );
    }
    assert!(
        has_finding(missing, |item| {
            item["sourceId"] == REV_MISSING_FILE_ID
                && item["reasonCode"] == "missing_attachment_file"
        }),
        "expected missing attachment finding in {missing:#?}"
    );
    assert!(
        has_finding(missing, |item| {
            item["reasonCode"] == "dangling_source_reference"
                && item["sourceEntityType"] == "requirement_mapping"
                && item["frameworkKey"] == "aicpa-soc2-security"
        }),
        "expected dangling-control requirement_mapping finding with frameworkKey in {missing:#?}"
    );
    assert!(
        has_finding(missing, |item| {
            item["reasonCode"] == "requirement_is_section"
                && item["frameworkKey"] == "aicpa-soc2-security"
        }) && has_finding(missing, |item| {
            item["reasonCode"] == "unmapped_requirement_code"
                && item["frameworkKey"] == "aicpa-soc2-security"
        }),
        "expected frameworkKey on matched requirement findings: {missing:#?}"
    );
    for item in missing {
        assert_clean_title(item["sourceLabel"].as_str().unwrap());
    }

    // An unshipped framework edition still reports `unmapped_framework` with a null frameworkKey.
    let unmapped_objects = json!([
        {
            "model": "core.folder",
            "pk": "10000000-0000-4000-8000-000000000099",
            "fields": { "name": "Cardholder Security Program" }
        },
        {
            "model": "core.framework",
            "pk": "30000000-0000-4000-8000-000000000099",
            "fields": {
                "urn": "urn:intuitem:risk:framework:pci-dss-4.0",
                "ref_id": "PCI-DSS-4.0",
                "name": "PCI DSS 4.0"
            }
        },
        {
            "model": "core.requirementnode",
            "pk": "31000000-0000-4000-8000-000000000099",
            "fields": {
                "framework": "30000000-0000-4000-8000-000000000099",
                "urn": "urn:intuitem:risk:req_node:pci-dss-4.0:1.2.1",
                "ref_id": "1.2.1",
                "name": "Network security controls",
                "assessable": true
            }
        },
        {
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "PCI-01",
                "name": "Network segmentation review",
                "description": "Review firewall rules.",
                "status": "active",
                "folder": "10000000-0000-4000-8000-000000000099"
            }
        },
        {
            "model": "core.requirementassessment",
            "pk": "71000000-0000-4000-8000-000000000099",
            "fields": {
                "requirement": "31000000-0000-4000-8000-000000000099",
                "applied_controls": [CTRL_ACCESS_ID],
                "result": "compliant"
            }
        }
    ]);
    let unmapped_gz = gzip_bytes(&serde_json::to_vec(&unmapped_objects).unwrap());
    let unmapped_archive = build_tar_gz(&[("backup.json.gz", unmapped_gz.as_slice())]);
    let (status, unmapped_preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        unmapped_archive,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unmapped_preview}");
    assert!(
        has_finding(
            unmapped_preview["missingLinks"].as_array().unwrap(),
            |item| { item["reasonCode"] == "unmapped_framework" && item["frameworkKey"].is_null() }
        ),
        "expected unmapped_framework with null frameworkKey: {unmapped_preview:#?}"
    );

    // 3. Unsupported fields, files, policies, and entities.
    let unsupported = body["unsupportedItems"].as_array().unwrap();
    assert!(
        has_finding(unsupported, |item| {
            item["sourceId"] == REV_DISALLOWED_XLSX_ID
                && item["reasonCode"] == "unsupported_file_type"
        }),
        "expected disallowed .xlsx file finding in {unsupported:#?}"
    );
    assert!(
        has_finding(unsupported, |item| {
            item["sourceId"] == REV_OVERSIZED_PDF_ID && item["reasonCode"] == "file_too_large"
        }),
        "expected oversized (>8 MiB) file finding in {unsupported:#?}"
    );
    assert!(
        has_finding(unsupported, |item| {
            item["sourceId"] == REV_EMPTY_TXT_ID && item["reasonCode"] == "empty_file"
        }),
        "expected 0-byte file finding in {unsupported:#?}"
    );
    assert!(
        has_finding(unsupported, |item| {
            item["reasonCode"] == "policy_exceeds_char_limit"
                && item["sourceLabel"]
                    .as_str()
                    .is_some_and(|s| s.contains("Enterprise Security Handbook"))
        }),
        "expected >16,000-char policy finding in {unsupported:#?}"
    );
    assert!(
        has_finding(unsupported, |item| {
            item["sourceLabel"]
                .as_str()
                .is_some_and(|s| s.contains("Signed Acceptable Use PDF"))
        }),
        "expected binary-only policy finding in {unsupported:#?}"
    );
    assert!(
        has_finding(unsupported, |item| item["category"] == "unsupported_field"),
        "expected unsupported control field finding in {unsupported:#?}"
    );
    assert!(
        has_finding(unsupported, |item| {
            item["category"] == "unsupported_entity" && item["sourceId"] == RISK_SCENARIO_ID
        }),
        "expected unsupported Django model finding in {unsupported:#?}"
    );

    // 4. Evidence outside the selected half-open observation period [2026-07-01, 2026-10-01).
    let outside = body["outsidePeriodEvidence"].as_array().unwrap();
    assert!(
        has_finding(outside, |item| {
            item["category"] == "outside_period"
                && item["governingDate"] == "2026-03-20"
                && item["sourceId"] == REV_OUTSIDE_BEFORE_ID
        }),
        "expected before-period evidence (2026-03-20) in {outside:#?}"
    );
    assert!(
        has_finding(outside, |item| {
            item["category"] == "outside_period"
                && item["governingDate"] == "2026-10-01"
                && item["sourceId"] == REV_OUTSIDE_UNTIL_ID
        }),
        "expected periodUntil boundary evidence (2026-10-01) in {outside:#?}"
    );

    // 5. Provenance-only (no-inferred-pass) items.
    let provenance = body["provenanceOnlyItems"].as_array().unwrap();
    assert!(
        has_finding(provenance, |item| {
            item["category"] == "no_inferred_pass"
                && item["reasonCode"] == "source_assessment_status_not_imported"
                && item["sourceLabel"] == "2026 SOC 2 Readiness Audit"
                && item["frameworkKey"] == "aicpa-soc2-security"
        }) && has_finding(provenance, |item| {
            item["category"] == "no_inferred_pass"
                && item["reasonCode"] == "source_assessment_status_not_imported"
                && item["sourceLabel"] == "2026 ISO 27001 Readiness Audit"
                && item["frameworkKey"] == "iso-iec-27001"
        }),
        "expected ComplianceAssessments with frameworkKey in provenanceOnlyItems: {provenance:#?}"
    );
    assert!(
        has_finding(provenance, |item| {
            item["category"] == "no_inferred_pass"
                && item["reasonCode"] == "source_assessment_verdict_not_imported"
                && item["sourceId"] == RA_CC61_ID
                && item["frameworkKey"] == "aicpa-soc2-security"
        }),
        "expected compliant RequirementAssessment with frameworkKey in provenanceOnlyItems: {provenance:#?}"
    );
    assert!(
        has_finding(provenance, |item| {
            item["category"] == "no_inferred_pass"
                && item["reasonCode"] == "source_task_result_not_imported"
                && item["sourceId"] == TASK_NODE_ID
        }),
        "expected completed TaskNode in provenanceOnlyItems: {provenance:#?}"
    );
    for bucket in [unsupported, outside, provenance] {
        for item in bucket {
            assert_clean_title(item["sourceLabel"].as_str().unwrap());
        }
    }

    // Preview mutates ZERO workspace tables and writes ZERO files to EvidenceStore.
    assert_eq!(object_count(store_root.path()), 0);
    for table in [
        "program_controls",
        "evidence_documents",
        "evidence_document_versions",
        "control_document_pins",
        "program_policies",
        "framework_requirement_mappings",
        "program_policy_control_links",
        "checks",
        "control_evidence_links",
        "migration_imports",
        "migration_source_links",
        "migration_unresolved_items",
    ] {
        assert_eq!(
            count_workspace_rows(&pool, table, &workspace).await,
            0,
            "preview must not mutate {table}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn confirm_persists_records_report_source_links_and_enforces_no_inferred_pass() {
    let pool = db_pool().await;
    let (store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    set_member_email(&pool, &workspace, "priya", "priya@northwind.example").await;

    // Digest mismatch is rejected cleanly before writing anything.
    let bad_digest_path = format!(
        "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=mig-bad-digest\
         &sourcePlatform=ciso_assistant&expectedArchiveDigest=sha256:{}",
        "0".repeat(64)
    );
    let (status, bad_body) = post_archive(
        &app,
        &bad_digest_path,
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{bad_body}");
    assert_eq!(bad_body["error"], "archive_digest_mismatch");
    assert_eq!(
        count_workspace_rows(&pool, "migration_imports", &workspace).await,
        0
    );

    // Confirm with matching expectedArchiveDigest and half-open observation period.
    let expected_digest = sha256_prefixed(FIXTURE_ARCHIVE);
    let confirm_path = format!(
        "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=mig-run-1\
         &sourcePlatform=ciso_assistant\
         &fileName=northwind-ciso-assistant-backup-full.tar.gz\
         &periodFrom=2026-07-01&periodUntil=2026-10-01\
         &defaultClassification=confidential&defaultNextReviewOn=2027-03-01\
         &expectedArchiveDigest={expected_digest}"
    );
    let (status, created) = post_archive(
        &app,
        &confirm_path,
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["alreadyImported"], false);
    let import_id = created["import"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["import"]["status"], "completed");
    assert_eq!(created["import"]["archiveDigest"], expected_digest);

    // Controls persisted with external_code and applicability (deprecated -> excluded).
    assert_eq!(
        count_workspace_rows(&pool, "program_controls", &workspace).await,
        2
    );
    let (status, controls_body) = get_json(&app, "/api/controls", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{controls_body}");
    let controls = controls_body["controls"].as_array().unwrap();
    let ac01 = controls
        .iter()
        .find(|c| c["externalCode"] == "AC-01")
        .expect("AC-01 control with externalCode");
    assert_eq!(ac01["applicability"], "applicable");
    let leg09 = controls
        .iter()
        .find(|c| c["externalCode"] == "LEG-09")
        .expect("LEG-09 control with externalCode");
    assert_eq!(leg09["applicability"], "excluded");

    // Only the valid in-period evidence document/version/pin is stored; disallowed/oversized/empty/outside-period are skipped.
    assert_eq!(
        count_workspace_rows(&pool, "evidence_documents", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "evidence_document_versions", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "control_document_pins", &workspace).await,
        1
    );
    assert_eq!(object_count(store_root.path()), 1);

    // Valid HTML policy converted to clean plain text (<= 16,000 chars, draft only, never promoted to in_force).
    assert_eq!(
        count_workspace_rows(&pool, "program_policies", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "program_policy_publications", &workspace).await,
        0,
        "imported policy must remain draft until reviewed and published in Open Compliance"
    );
    assert_eq!(
        count_workspace_rows(&pool, "program_policy_control_links", &workspace).await,
        1
    );
    let policy_content: String = sqlx::query_scalar(
        "SELECT content FROM program_policy_revisions WHERE workspace_id = $1 LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!policy_content.is_empty() && policy_content.chars().count() <= 16_000);
    assert!(!policy_content.contains("<h1>") && !policy_content.contains("<p>"));
    assert!(!policy_content.contains("**") && !policy_content.contains('`'));

    // Valid control<->requirement mappings persisted (CC6.1, A.5.1 and NIST CSF 2.0 GV.OC-01).
    assert_eq!(
        count_workspace_rows(&pool, "framework_requirement_mappings", &workspace).await,
        3
    );

    // NO-INFERRED-PASS: source compliant RequirementAssessments and completed TaskNodes NEVER create passing checks
    // or control_evidence_links or falsely met requirements!
    for forbidden_table in [
        "checks",
        "control_evidence_links",
        "connector_check_records",
        "custom_rule_results",
    ] {
        assert_eq!(
            count_workspace_rows(&pool, forbidden_table, &workspace).await,
            0,
            "migration must never populate {forbidden_table}"
        );
    }
    let (status, readiness) = get_json(
        &app,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/readiness",
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    assert_eq!(
        readiness["readiness"]["figure"]["met"], 0,
        "source compliant assessments/tasks must never mark requirements met: {readiness}"
    );
    assert_eq!(readiness["readiness"]["checks"]["met"], 0);
    assert_eq!(readiness["readiness"]["checks"]["total"], 0);

    // Post-import report links every migrated record to its CISO Assistant source ID and explains every unresolved item.
    let (status, report) =
        get_json(&app, &format!("{MIGRATIONS}/{import_id}"), Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let links = report["sourceLinks"].as_array().unwrap();
    assert!(
        has_finding(links, |l| {
            l["sourceId"] == CTRL_ACCESS_ID
                && l["sourceCode"] == "AC-01"
                && l["targetEntityType"] == "program_control"
                && l["targetId"] == ac01["id"]
                && l["disposition"] == "created"
        }),
        "report must link source control ID to target control ID: {links:#?}"
    );
    assert!(
        has_finding(links, |l| {
            l["targetEntityType"] == "evidence_document_version" && l["disposition"] == "created"
        }),
        "report must link source evidence version: {links:#?}"
    );
    assert!(
        has_finding(links, |l| {
            l["targetEntityType"] == "program_policy" && l["disposition"] == "created"
        }),
        "report must link source policy: {links:#?}"
    );
    assert!(
        has_finding(links, |l| {
            l["targetEntityType"] == "framework_requirement_mapping"
                && l["sourceCode"] == "CC6.1"
                && l["frameworkKey"] == "aicpa-soc2-security"
        }) && has_finding(links, |l| {
            l["targetEntityType"] == "framework_requirement_mapping"
                && l["sourceCode"] == "A.5.1"
                && l["frameworkKey"] == "iso-iec-27001"
        }) && has_finding(links, |l| {
            l["targetEntityType"] == "framework_requirement_mapping"
                && l["sourceCode"] == "GV.OC-01"
                && l["frameworkKey"] == "nist-csf"
        }),
        "report sourceLinks must preserve frameworkKey on requirement mappings: {links:#?}"
    );
    for link in links {
        assert_clean_title(link["sourceLabel"].as_str().unwrap());
    }

    let unresolved = report["unresolvedItems"].as_array().unwrap();
    assert!(!unresolved.is_empty());
    for item in unresolved {
        assert!(!item["sourceId"].as_str().unwrap().is_empty());
        assert!(!item["reasonCode"].as_str().unwrap().is_empty());
        assert!(!item["detail"].as_str().unwrap().is_empty());
        assert_clean_title(item["sourceLabel"].as_str().unwrap());
    }
    assert!(
        has_finding(unresolved, |item| {
            item["sourceEntityType"] == "requirement_mapping"
                && item["reasonCode"] == "dangling_source_reference"
                && item["frameworkKey"] == "aicpa-soc2-security"
        }) && has_finding(unresolved, |item| {
            item["sourceEntityType"] == "compliance_assessment"
                && item["sourceLabel"] == "2026 SOC 2 Readiness Audit"
                && item["frameworkKey"] == "aicpa-soc2-security"
        }) && has_finding(unresolved, |item| {
            item["sourceEntityType"] == "compliance_assessment"
                && item["sourceLabel"] == "2026 ISO 27001 Readiness Audit"
                && item["frameworkKey"] == "iso-iec-27001"
        }),
        "persisted unresolvedItems must retain frameworkKey on requirement mappings and assessments: {unresolved:#?}"
    );
    for required_category in [
        "missing_link",
        "unsupported_field",
        "unsupported_entity",
        "outside_period",
        "no_inferred_pass",
    ] {
        assert!(
            has_finding(unresolved, |item| item["category"] == required_category),
            "expected category `{required_category}` in persisted unresolvedItems: {unresolved:#?}"
        );
    }

    // List endpoint returns the import summary and storage metadata.
    let (status, list) = get_json(&app, MIGRATIONS, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["documentStorageAvailable"], true);
    assert_eq!(list["maxEvidenceFileBytes"], MAX_OBJECT_BYTES);
    let imports = list["imports"].as_array().unwrap();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0]["id"], import_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reimporting_same_or_updated_archive_never_duplicates_evidence_controls_or_policies() {
    let pool = db_pool().await;
    let (store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    set_member_email(&pool, &workspace, "priya", "priya@northwind.example").await;

    let run = |request_id: &str| {
        format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId={request_id}\
             &sourcePlatform=ciso_assistant&periodFrom=2026-07-01&periodUntil=2026-10-01"
        )
    };

    // First import.
    let (status, first) = post_archive(
        &app,
        &run("mig-idem-1"),
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_id = first["import"]["id"].as_str().unwrap().to_owned();

    // Previewing the exact same archive now flags alreadyImported = true.
    let (status, preview_again) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&periodFrom=2026-07-01&periodUntil=2026-10-01"),
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview_again}");
    assert_eq!(preview_again["alreadyImported"], true);
    assert_eq!(preview_again["existingImportId"], first_id);

    // Re-importing the exact same archive with a NEW requestId returns 200 OK and duplicates NOTHING.
    let (status, replay_new_req) = post_archive(
        &app,
        &run("mig-idem-2"),
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay_new_req}");
    assert_eq!(replay_new_req["alreadyImported"], true);
    assert_eq!(replay_new_req["import"]["id"], first_id);

    // Re-importing with the SAME requestId and SAME archive also returns 200 OK.
    let (status, replay_same_req) = post_archive(
        &app,
        &run("mig-idem-1"),
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay_same_req}");
    assert_eq!(replay_same_req["alreadyImported"], true);
    assert_eq!(replay_same_req["import"]["id"], first_id);

    assert_eq!(
        count_workspace_rows(&pool, "migration_imports", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "program_controls", &workspace).await,
        2
    );
    assert_eq!(
        count_workspace_rows(&pool, "evidence_documents", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "evidence_document_versions", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "control_document_pins", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "program_policies", &workspace).await,
        1
    );
    assert_eq!(object_count(store_root.path()), 1);

    // Reusing the SAME requestId with a DIFFERENT archive returns 409 request_id_reused.
    let updated_archive = build_minimal_update_archive(true);
    let (status, conflict) = post_archive(
        &app,
        &run("mig-idem-1"),
        Some(&operator),
        "application/gzip",
        updated_archive.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "request_id_reused");

    // Importing an UPDATED archive (same v1 file + new v2 file, same control & policy) with a new requestId:
    // reuses existing control, document, v1 version/pin, and policy, and adds ONLY v2 version + v2 pin!
    let (status, second) = post_archive(
        &app,
        &run("mig-idem-3"),
        Some(&operator),
        "application/gzip",
        updated_archive,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["alreadyImported"], false);
    assert_eq!(second["import"]["counts"]["controlsCreated"], 0);
    assert_eq!(second["import"]["counts"]["controlsReused"], 1);
    assert_eq!(second["import"]["counts"]["evidenceDocumentsCreated"], 0);
    assert_eq!(second["import"]["counts"]["evidenceDocumentsReused"], 1);
    assert_eq!(second["import"]["counts"]["evidenceVersionsCreated"], 1);
    assert_eq!(second["import"]["counts"]["evidenceVersionsReused"], 1);
    assert_eq!(second["import"]["counts"]["controlDocumentPinsCreated"], 1);
    assert_eq!(second["import"]["counts"]["controlDocumentPinsReused"], 1);
    assert_eq!(second["import"]["counts"]["policiesCreated"], 0);
    assert_eq!(second["import"]["counts"]["policiesReused"], 1);

    assert_eq!(
        count_workspace_rows(&pool, "program_controls", &workspace).await,
        2
    );
    assert_eq!(
        count_workspace_rows(&pool, "evidence_documents", &workspace).await,
        1
    );
    assert_eq!(
        count_workspace_rows(&pool, "evidence_document_versions", &workspace).await,
        2,
        "v1 must be deduplicated by content_digest so only v2 is added"
    );
    assert_eq!(
        count_workspace_rows(&pool, "control_document_pins", &workspace).await,
        2,
        "v1 pin must be deduplicated so only v2 pin is added"
    );
    assert_eq!(
        count_workspace_rows(&pool, "program_policies", &workspace).await,
        1
    );
    assert_eq!(object_count(store_root.path()), 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn observation_period_as_of_and_invalid_windows_follow_evidence_window_rules() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    // Point-in-time asOfOn=2026-08-15 includes 2026-03-20 and 2026-08-15, excludes 2026-10-01.
    let (status, preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&asOfOn=2026-08-15"),
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(
        preview["observationPeriod"],
        json!({"kind": "as_of", "asOfOn": "2026-08-15"})
    );
    let outside = preview["outsidePeriodEvidence"].as_array().unwrap();
    assert!(has_finding(outside, |i| i["governingDate"] == "2026-10-01"));
    assert!(
        !has_finding(outside, |i| i["governingDate"] == "2026-03-20"),
        "asOfOn=2026-08-15 must include 2026-03-20"
    );
    assert!(
        !has_finding(outside, |i| i["governingDate"] == "2026-08-15"),
        "asOfOn=2026-08-15 must include 2026-08-15"
    );

    // Invalid observation period combinations return 400 invalid_request.
    for invalid_query in [
        "sourcePlatform=ciso_assistant&periodFrom=2026-07-01",
        "sourcePlatform=ciso_assistant&periodUntil=2026-10-01",
        "sourcePlatform=ciso_assistant&periodFrom=2026-10-01&periodUntil=2026-07-01",
        "sourcePlatform=ciso_assistant&periodFrom=2026-07-01&periodUntil=2026-07-01",
        "sourcePlatform=ciso_assistant&periodFrom=2026-07-01&periodUntil=2026-10-01&asOfOn=2026-08-15",
    ] {
        let (status, body) = post_archive(
            &app,
            &format!("{MIGRATIONS_PREVIEW}?{invalid_query}"),
            Some(&operator),
            "application/gzip",
            FIXTURE_ARCHIVE.to_vec(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "query `{invalid_query}` should be rejected: {body}"
        );
    }

    // Confirm with includeOutsidePeriodEvidence=true stores the valid outside-period documents too.
    let (status, created) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=mig-include-outside\
             &sourcePlatform=ciso_assistant&periodFrom=2026-07-01&periodUntil=2026-10-01\
             &includeOutsidePeriodEvidence=true"
        ),
        Some(&operator),
        "application/gzip",
        FIXTURE_ARCHIVE.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        count_workspace_rows(&pool, "evidence_documents", &workspace).await,
        3,
        "includeOutsidePeriodEvidence=true should import valid in-period and outside-period documents"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cross_workspace_404_is_byte_identical_roles_are_refused_and_storage_unavailable_returns_503()
 {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace_a = access::random_token().unwrap();
    let workspace_b = access::random_token().unwrap();

    let operator_a = sign_in(&pool, &app, &workspace_a, "priya", Role::Operator, &[]).await;
    let operator_b = sign_in(&pool, &app, &workspace_b, "priya", Role::Operator, &[]).await;
    let compliance_mgr = sign_in(
        &pool,
        &app,
        &workspace_a,
        "mia",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let control_owner = sign_in(
        &pool,
        &app,
        &workspace_a,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contributor = sign_in(
        &pool,
        &app,
        &workspace_a,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let admin_only = sign_in(
        &pool,
        &app,
        &workspace_a,
        "ada",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let reviewer = sign_in(&pool, &app, &workspace_a, "reviewer", Role::Reviewer, &[]).await;
    let tester = sign_in(&pool, &app, &workspace_a, "tester", Role::Tester, &[]).await;
    let participant = sign_in(
        &pool,
        &app,
        &workspace_a,
        "participant",
        Role::Participant,
        &[],
    )
    .await;

    let minimal = build_minimal_update_archive(false);
    let (status, created) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace_a}&memberId=priya&requestId=mig-iso-1&sourcePlatform=ciso_assistant"
        ),
        Some(&operator_a),
        "application/gzip",
        minimal.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let import_id = created["import"]["id"].as_str().unwrap();

    // Cross-workspace GET /api/migrations/{id} MUST return 404 with a byte-identical body to a missing import!
    let (foreign_status, foreign_bytes) = get_raw(
        &app,
        &format!("{MIGRATIONS}/{import_id}"),
        Some(&operator_b),
    )
    .await;
    let (missing_status, missing_bytes) =
        get_raw(&app, &format!("{MIGRATIONS}/999999999"), Some(&operator_b)).await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(
        foreign_bytes, missing_bytes,
        "another workspace's import must return a byte-identical 404 body to a missing import"
    );

    // Cross-workspace list sees zero imports from workspace_a.
    let (status, list_b) = get_json(&app, MIGRATIONS, Some(&operator_b)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_b["imports"].as_array().unwrap().len(), 0);

    // Cross-workspace POST targeting workspace_a returns 404.
    let (status, _) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace_a}&memberId=priya&requestId=mig-cross-write&sourcePlatform=ciso_assistant"
        ),
        Some(&operator_b),
        "application/gzip",
        minimal.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // memberId mismatch returns 403 session_binding_mismatch.
    let (status, mismatch) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace_a}&memberId=someone-else&requestId=mig-mismatch&sourcePlatform=ciso_assistant"
        ),
        Some(&operator_a),
        "application/gzip",
        minimal.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{mismatch}");
    assert_eq!(mismatch["error"], "session_binding_mismatch");

    // Unauthenticated gets 401 on all 4 routes.
    assert_eq!(
        get_json(&app, MIGRATIONS, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_json(&app, &format!("{MIGRATIONS}/{import_id}"), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_archive(
            &app,
            &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
            None,
            "application/gzip",
            minimal.clone(),
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_archive(
            &app,
            &format!(
                "{MIGRATIONS}?workspaceId={workspace_a}&memberId=priya&requestId=unauth&sourcePlatform=ciso_assistant"
            ),
            None,
            "application/gzip",
            minimal.clone(),
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // Non-program-management presets & external roles get 403 role_not_allowed on all 4 routes.
    for cookie in [
        &control_owner,
        &contributor,
        &admin_only,
        &reviewer,
        &tester,
        &participant,
    ] {
        let (status, body) = get_json(&app, MIGRATIONS, Some(cookie)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "role_not_allowed");

        let (status, body) =
            get_json(&app, &format!("{MIGRATIONS}/{import_id}"), Some(cookie)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "role_not_allowed");

        let (status, body) = post_archive(
            &app,
            &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
            Some(cookie),
            "application/gzip",
            minimal.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "role_not_allowed");

        let (status, body) = post_archive(
            &app,
            &format!(
                "{MIGRATIONS}?workspaceId={workspace_a}&memberId=priya&requestId=denied&sourcePlatform=ciso_assistant"
            ),
            Some(cookie),
            "application/gzip",
            minimal.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "role_not_allowed");
    }

    // ComplianceManager preset IS admitted.
    let (status, _) = get_json(&app, MIGRATIONS, Some(&compliance_mgr)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&compliance_mgr),
        "application/gzip",
        minimal.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Public demo mode refuses with 404.
    let demo_app = app_with(pool.clone(), None, true);
    assert_eq!(
        get_json(&demo_app, MIGRATIONS, None).await.0,
        StatusCode::NOT_FOUND
    );

    // Without EvidenceStore: list reports documentStorageAvailable=false, preview still works, confirm returns 503 with zero mutations.
    let no_store_app = app_with(pool.clone(), None, false);
    let ws_no_store = access::random_token().unwrap();
    let op_no_store = sign_in(
        &pool,
        &no_store_app,
        &ws_no_store,
        "priya",
        Role::Operator,
        &[],
    )
    .await;
    let (status, list_no_store) = get_json(&no_store_app, MIGRATIONS, Some(&op_no_store)).await;
    assert_eq!(status, StatusCode::OK, "{list_no_store}");
    assert_eq!(list_no_store["documentStorageAvailable"], false);

    let (status, _) = post_archive(
        &no_store_app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&op_no_store),
        "application/gzip",
        minimal.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = post_archive(
        &no_store_app,
        &format!(
            "{MIGRATIONS}?workspaceId={ws_no_store}&memberId=priya&requestId=mig-no-store&sourcePlatform=ciso_assistant"
        ),
        Some(&op_no_store),
        "application/gzip",
        minimal,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "document_storage_unavailable");
    assert_eq!(
        count_workspace_rows(&pool, "program_controls", &ws_no_store).await,
        0
    );
    assert_eq!(
        count_workspace_rows(&pool, "migration_imports", &ws_no_store).await,
        0
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn malformed_empty_oversized_and_unsafe_archives_are_refused() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let preview_url = format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant");

    // Empty body -> 400 archive_empty.
    let (status, body) = post_archive(
        &app,
        &preview_url,
        Some(&operator),
        "application/gzip",
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "archive_empty");

    // Non-gzip garbage -> 400 archive_invalid.
    let (status, body) = post_archive(
        &app,
        &preview_url,
        Some(&operator),
        "application/gzip",
        b"not a gzip stream".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "archive_invalid");

    // Oversized compressed upload (> 8 MiB) -> 413 archive_too_large JSON.
    let (status, body) = post_archive(
        &app,
        &preview_url,
        Some(&operator),
        "application/gzip",
        vec![0x1f; MAX_OBJECT_BYTES + 1],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["error"], "archive_too_large");

    // Tar missing backup.json.gz -> 400 archive_invalid.
    let missing_dump = build_tar_gz(&[("backup-manifest.jsonl", b"")]);
    let (status, body) = post_archive(
        &app,
        &preview_url,
        Some(&operator),
        "application/gzip",
        missing_dump,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "archive_invalid");

    // Path traversal inside tar -> 400 archive_invalid.
    let backup_gz = gzip_bytes(b"[]");
    let traversal =
        build_raw_ustar_gz(&[("backup.json.gz", &backup_gz), ("../escape.txt", b"unsafe")]);
    let (status, body) = post_archive(
        &app,
        &preview_url,
        Some(&operator),
        "application/gzip",
        traversal,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "archive_invalid");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn uk_gdpr_archive_maps_to_uk_gdpr_pack_and_never_activates_eu_gdpr() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    let objects = json!([
        {
            "model": "core.folder",
            "pk": "10000000-0000-4000-8000-000000000011",
            "fields": { "name": "UK Privacy Program" }
        },
        {
            "model": "core.framework",
            "pk": "30000000-0000-4000-8000-000000000011",
            "fields": {
                "urn": "urn:intuitem:risk:framework:uk-gdpr",
                "ref_id": "UK-GDPR",
                "name": "UK GDPR"
            }
        },
        {
            "model": "core.requirementnode",
            "pk": "31000000-0000-4000-8000-000000000011",
            "fields": {
                "framework": "30000000-0000-4000-8000-000000000011",
                "urn": "urn:intuitem:risk:req_node:uk-gdpr:annex-1",
                "ref_id": "ANNEX-1",
                "name": "Recognised legitimate interests",
                "assessable": true
            }
        },
        {
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "UK-01",
                "name": "UK lawful basis assessment",
                "description": "Review recognised legitimate interests annually.",
                "status": "active",
                "folder": "10000000-0000-4000-8000-000000000011"
            }
        },
        {
            "model": "core.requirementassessment",
            "pk": "71000000-0000-4000-8000-000000000011",
            "fields": {
                "requirement": "31000000-0000-4000-8000-000000000011",
                "applied_controls": [CTRL_ACCESS_ID],
                "result": "not_assessed"
            }
        }
    ]);
    let backup_gz = gzip_bytes(&serde_json::to_vec(&objects).unwrap());
    let archive = build_tar_gz(&[("backup.json.gz", backup_gz.as_slice())]);

    let (status, preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        archive.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let preserved = preview["preservedRecords"].as_array().unwrap();
    assert!(
        has_finding(preserved, |item| {
            item["targetEntityType"] == "framework_requirement_mapping"
                && item["sourceCode"] == "ANNEX-1"
                && item["frameworkKey"] == "uk-gdpr"
        }),
        "expected ANNEX-1 to map cleanly under uk-gdpr with frameworkKey in preview: {preview:#?}"
    );
    let missing = preview["missingLinks"].as_array().unwrap();
    assert!(
        !has_finding(missing, |item| {
            item["reasonCode"] == "unmapped_requirement_code"
                || item["reasonCode"] == "unmapped_framework"
        }),
        "UK GDPR ANNEX-1 must not be unmapped: {missing:#?}"
    );

    let (status, created) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=mig-uk-gdpr\
             &sourcePlatform=ciso_assistant"
        ),
        Some(&operator),
        "application/gzip",
        archive,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let activated_frameworks: Vec<String> = sqlx::query_scalar(
        "SELECT framework FROM framework_packs WHERE workspace_id = $1 ORDER BY framework",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        activated_frameworks,
        vec!["uk-gdpr".to_owned()],
        "must activate uk-gdpr and NEVER eu-gdpr"
    );
    assert_eq!(
        count_workspace_rows(&pool, "framework_requirement_mappings", &workspace).await,
        1
    );
    let links = created["sourceLinks"].as_array().unwrap();
    assert!(
        has_finding(links, |l| {
            l["targetEntityType"] == "framework_requirement_mapping"
                && l["sourceCode"] == "ANNEX-1"
                && l["frameworkKey"] == "uk-gdpr"
        }),
        "persisted UK GDPR requirement mapping link must carry frameworkKey uk-gdpr: {links:#?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn duplicate_model_pk_imports_first_entry_and_records_duplicate_source_record() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    let dup_policy_pk = "61000000-0000-4000-8000-000000000055";
    let objects = json!([
        {
            "model": "core.folder",
            "pk": "10000000-0000-4000-8000-000000000001",
            "fields": { "name": "Duplicate Check Program" }
        },
        {
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "AC-01",
                "name": "Primary access review",
                "description": "First control entry must be kept.",
                "status": "active",
                "folder": "10000000-0000-4000-8000-000000000001"
            }
        },
        {
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "AC-01-DUP",
                "name": "Duplicate access review",
                "description": "Second control entry must be skipped as duplicate_source_record.",
                "status": "active",
                "folder": "10000000-0000-4000-8000-000000000001"
            }
        },
        {
            "model": "core.policy",
            "pk": dup_policy_pk,
            "fields": {
                "name": "Primary access policy",
                "description": "<p>First policy entry must be kept.</p>",
                "status": "published"
            }
        },
        {
            "model": "core.policy",
            "pk": dup_policy_pk,
            "fields": {
                "name": "Duplicate access policy",
                "description": "<p>Second policy entry must be skipped.</p>",
                "status": "published"
            }
        }
    ]);
    let backup_gz = gzip_bytes(&serde_json::to_vec(&objects).unwrap());
    let archive = build_tar_gz(&[("backup.json.gz", backup_gz.as_slice())]);

    let (status, preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        archive.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["counts"]["controlsCreated"], 1);
    assert_eq!(preview["counts"]["policiesCreated"], 1);
    let unsupported = preview["unsupportedItems"].as_array().unwrap();
    assert!(
        has_finding(unsupported, |item| {
            item["reasonCode"] == "duplicate_source_record"
                && item["sourceId"] == CTRL_ACCESS_ID
                && item["detail"].as_str().is_some_and(|d| {
                    d.contains("core.appliedcontrol") && d.contains(CTRL_ACCESS_ID)
                })
        }),
        "expected duplicate_source_record for duplicate control: {unsupported:#?}"
    );
    assert!(
        has_finding(unsupported, |item| {
            item["reasonCode"] == "duplicate_source_record"
                && item["sourceId"] == dup_policy_pk
                && item["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("core.policy") && d.contains(dup_policy_pk))
        }),
        "expected duplicate_source_record for duplicate policy: {unsupported:#?}"
    );

    let (status, created) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=mig-dup-pk\
             &sourcePlatform=ciso_assistant"
        ),
        Some(&operator),
        "application/gzip",
        archive,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["import"]["counts"]["controlsCreated"], 1);
    assert_eq!(created["import"]["counts"]["policiesCreated"], 1);
    assert_eq!(
        count_workspace_rows(&pool, "program_controls", &workspace).await,
        1,
        "must not insert duplicate program_controls rows"
    );
    assert_eq!(
        count_workspace_rows(&pool, "program_policies", &workspace).await,
        1,
        "must not insert duplicate program_policies rows"
    );

    let stored_title: String =
        sqlx::query_scalar("SELECT title FROM program_controls WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_title, "Primary access review");

    let links = created["sourceLinks"].as_array().unwrap();
    let control_links = links
        .iter()
        .filter(|l| l["targetEntityType"] == "program_control")
        .count();
    let policy_links = links
        .iter()
        .filter(|l| l["targetEntityType"] == "program_policy")
        .count();
    assert_eq!(control_links, 1);
    assert_eq!(policy_links, 1);

    let unresolved = created["unresolvedItems"].as_array().unwrap();
    assert!(
        has_finding(unresolved, |item| {
            item["reasonCode"] == "duplicate_source_record" && item["sourceId"] == CTRL_ACCESS_ID
        }),
        "persisted report must include duplicate_source_record for control: {unresolved:#?}"
    );
    assert!(
        has_finding(unresolved, |item| {
            item["reasonCode"] == "duplicate_source_record" && item["sourceId"] == dup_policy_pk
        }),
        "persisted report must include duplicate_source_record for policy: {unresolved:#?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn nul_and_control_characters_in_folder_name_and_metadata_succeed_in_preview_and_import() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    let valid_pdf = b"%PDF-1.7\n% synthetic evidence\n";
    let objects = json!([
        {
            "model": "core.folder",
            "pk": "10000000-0000-4000-8000-000000000001",
            "fields": { "name": "Northwind\u{0000}Sec\u{0007}Ops" }
        },
        {
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "AC-01",
                "name": "Quarterly\u{0000} access review",
                "description": "Line one.\nLine two\u{0000} kept.",
                "status": "active\u{0000}",
                "category": "technical\u{0000}",
                "folder": "10000000-0000-4000-8000-000000000001",
                "evidences": [EV_VALID_ID]
            }
        },
        {
            "model": "core.evidence",
            "pk": EV_VALID_ID,
            "fields": {
                "name": "Access\u{0000} sign-off",
                "ref_id": "EV-01",
                "status": "approved\u{0000}",
                "applied_controls": [CTRL_ACCESS_ID],
                "created_at": "2026-08-15T14:30:00Z"
            }
        },
        {
            "model": "core.evidencerevision",
            "pk": "51000000-0000-4000-8000-000000000001",
            "fields": {
                "evidence": EV_VALID_ID,
                "version": 1,
                "original_filename": "q3-access-review.pdf",
                "review_status": "approved\u{0000}",
                "attachment_hash": sha256_hex(valid_pdf),
                "created_at": "2026-08-15T14:30:00Z"
            }
        }
    ]);
    let manifest_line = json!({
        "id": "51000000-0000-4000-8000-000000000001",
        "evidence_id": EV_VALID_ID,
        "version": 1,
        "filename": "q3-access-review.pdf\u{0000}",
        "size": valid_pdf.len(),
        "attachment_hash": sha256_hex(valid_pdf),
        "created_at": "2026-08-15T14:30:00Z\u{0000}"
    })
    .to_string();
    let backup_gz = gzip_bytes(&serde_json::to_vec(&objects).unwrap());
    let ev_path = format!("attachments/evidence-revisions/{EV_VALID_ID}_v1_q3-access-review.pdf");
    let archive = build_tar_gz(&[
        ("backup.json.gz", backup_gz.as_slice()),
        ("backup-manifest.jsonl", manifest_line.as_bytes()),
        (ev_path.as_str(), valid_pdf.as_slice()),
    ]);

    let (status, preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        archive.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let ws_name = preview["sourceWorkspaceName"].as_str().unwrap();
    assert!(!ws_name.contains('\0') && !ws_name.contains('\u{0007}'));

    let (status, created) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=mig-nul-chars\
             &sourcePlatform=ciso_assistant"
        ),
        Some(&operator),
        "application/gzip",
        archive,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "preview 200 must never lead to import 500: {created}"
    );

    let (title, objective, scope): (String, String, String) = sqlx::query_as(
        "SELECT title, objective, scope FROM program_controls WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!title.contains('\0') && !title.chars().any(char::is_control));
    assert!(!objective.contains('\0') && objective.contains('\n'));
    assert!(!scope.contains('\0') && !scope.chars().any(char::is_control));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn zero_revision_evidence_orphan_doc_revision_and_rejected_core_policy_emit_unresolved_items()
{
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    let placeholder_ev_pk = "50000000-0000-4000-8000-000000000088";
    let orphan_doc_rev_pk = "62000000-0000-4000-8000-000000000088";
    let empty_core_pol_pk = "61000000-0000-4000-8000-000000000077";

    let objects = json!([
        {
            "model": "core.folder",
            "pk": "10000000-0000-4000-8000-000000000001",
            "fields": { "name": "No Silent Drop Program" }
        },
        {
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "AC-01",
                "name": "Quarterly production access review",
                "description": "Review access every quarter.",
                "status": "active",
                "folder": "10000000-0000-4000-8000-000000000001"
            }
        },
        {
            "model": "core.evidence",
            "pk": placeholder_ev_pk,
            "fields": {
                "name": "Pending audit screenshot",
                "applied_controls": [CTRL_ACCESS_ID],
                "created_at": "2026-08-15T14:30:00Z"
            }
        },
        {
            "model": "doc_management.documentrevision",
            "pk": orphan_doc_rev_pk,
            "fields": {
                "document": "61000000-0000-4000-8000-999999999988",
                "version_number": 1,
                "title": "Orphan policy draft",
                "content": "<p>Orphan policy text.</p>"
            }
        },
        {
            "model": "core.policy",
            "pk": empty_core_pol_pk,
            "fields": {
                "name": "Empty standalone policy",
                "description": "",
                "applied_controls": [CTRL_ACCESS_ID]
            }
        }
    ]);
    let backup_gz = gzip_bytes(&serde_json::to_vec(&objects).unwrap());
    let archive = build_tar_gz(&[("backup.json.gz", backup_gz.as_slice())]);

    let (status, preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        archive.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");

    let preview_all: Vec<&Value> = preview["missingLinks"]
        .as_array()
        .unwrap()
        .iter()
        .chain(preview["unsupportedItems"].as_array().unwrap())
        .collect();
    let expected_ev_link_id = format!("{CTRL_ACCESS_ID}:{placeholder_ev_pk}");
    let expected_pol_link_id = format!("{empty_core_pol_pk}:{CTRL_ACCESS_ID}");

    assert!(
        preview_all.iter().any(|item| {
            item["sourceId"] == placeholder_ev_pk
                && item["reasonCode"] == "evidence_without_revision"
        }),
        "zero-revision/no-link core.evidence must emit evidence_without_revision: {preview_all:#?}"
    );
    assert!(
        preview_all.iter().any(|item| {
            item["sourceId"] == expected_ev_link_id
                && item["reasonCode"] == "evidence_not_imported_for_link"
        }),
        "skipped control pin on zero-revision evidence must emit evidence_not_imported_for_link: {preview_all:#?}"
    );
    assert!(
        preview_all.iter().any(|item| {
            item["sourceId"] == orphan_doc_rev_pk
                && item["reasonCode"] == "dangling_source_reference"
        }),
        "orphan documentrevision must emit dangling_source_reference: {preview_all:#?}"
    );
    assert!(
        preview_all.iter().any(|item| {
            item["sourceId"] == expected_pol_link_id
                && item["reasonCode"] == "policy_not_imported_for_link"
        }),
        "rejected standalone core.policy must emit policy_not_imported_for_link: {preview_all:#?}"
    );

    let (status, created) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=mig-no-drops\
             &sourcePlatform=ciso_assistant"
        ),
        Some(&operator),
        "application/gzip",
        archive,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let unresolved = created["unresolvedItems"].as_array().unwrap();
    assert!(has_finding(unresolved, |item| item["sourceId"] == placeholder_ev_pk));
    assert!(has_finding(unresolved, |item| item["sourceId"] == expected_ev_link_id));
    assert!(has_finding(unresolved, |item| {
        item["sourceId"] == orphan_doc_rev_pk && item["reasonCode"] == "dangling_source_reference"
    }));
    assert!(has_finding(unresolved, |item| {
        item["sourceId"] == expected_pol_link_id
            && item["reasonCode"] == "policy_not_imported_for_link"
    }));
}

/// Builds a minimal CISO Assistant archive containing one evidence document with `pdf_bytes`.
fn build_single_evidence_archive(file_name: &str, pdf_bytes: &[u8]) -> Vec<u8> {
    let objects = json!([
        {
            "model": "core.folder",
            "pk": "10000000-0000-4000-8000-000000000001",
            "fields": { "name": "Evidence Lock Program" }
        },
        {
            "model": "core.appliedcontrol",
            "pk": CTRL_ACCESS_ID,
            "fields": {
                "ref_id": "AC-01",
                "name": "Quarterly production access review",
                "description": "Review privileged accounts every quarter.",
                "status": "active",
                "folder": "10000000-0000-4000-8000-000000000001",
                "evidences": [EV_VALID_ID]
            }
        },
        {
            "model": "core.evidence",
            "pk": EV_VALID_ID,
            "fields": {
                "name": "Concurrent lock verification evidence",
                "ref_id": "EV-LOCK-01",
                "applied_controls": [CTRL_ACCESS_ID],
                "created_at": "2026-08-15T14:30:00Z"
            }
        },
        {
            "model": "core.evidencerevision",
            "pk": "51000000-0000-4000-8000-000000000001",
            "fields": {
                "evidence": EV_VALID_ID,
                "version": 1,
                "original_filename": file_name,
                "attachment_hash": sha256_hex(pdf_bytes),
                "created_at": "2026-08-15T14:30:00Z"
            }
        }
    ]);
    let backup_gz = gzip_bytes(&serde_json::to_vec(&objects).unwrap());
    let attachment_path = format!("attachments/evidence-revisions/{EV_VALID_ID}_v1_{file_name}");
    build_tar_gz(&[
        ("backup.json.gz", backup_gz.as_slice()),
        (attachment_path.as_str(), pdf_bytes),
    ])
}

/// Inserts an uncommitted `migration_imports` row holding the `(workspace_id, member_id, request_id)`
/// unique-index lock so a concurrent `POST /api/migrations` pauses right after writing its evidence
/// blobs to `EvidenceStore` and before committing its database transaction.
async fn begin_migration_insert_blocker(
    pool: &PgPool,
    workspace: &str,
    member_id: &str,
    request_id: &str,
) -> Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO migration_imports (
             workspace_id, source_platform, source_workspace_id, archive_digest,
             include_outside_period_evidence, default_classification, default_next_review_on,
             status, summary_counts, imported_by_member_id, request_id
         )
         VALUES (
             $1, 'ciso_assistant', 'blocker-source', $2,
             false, 'confidential', DATE '2026-12-01',
             'completed', '{}'::jsonb, $3, $4
         )",
    )
    .bind(workspace)
    .bind("0".repeat(64))
    .bind(member_id)
    .bind(request_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx
}

async fn wait_for_blob_written(
    store: &EvidenceStore,
    digest: &str,
    import_task: &tokio::task::JoinHandle<(StatusCode, Value)>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if store.read(digest).await.is_ok() {
            return;
        }
        assert!(
            !import_task.is_finished(),
            "migration task finished before writing expected blob {digest}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for migration to write blob {digest}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn discard_unreferenced_waits_for_concurrent_uncommitted_migration_on_the_same_digest() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store.clone()), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    // 1. Committed migration: discard_unreferenced must wait on the shared advisory lock while
    // the migration transaction is uncommitted, and keep the blob once the migration commits.
    let commit_bytes = format!("%PDF-1.7\n% concurrent commit lock {workspace}\n").into_bytes();
    let commit_digest = sha256_hex(&commit_bytes);
    let commit_archive = build_single_evidence_archive("commit-lock.pdf", &commit_bytes);
    let commit_req_id = "mig-lock-commit";

    let blocker_tx =
        begin_migration_insert_blocker(&pool, &workspace, "priya", commit_req_id).await;
    let app_clone = app.clone();
    let operator_clone = operator.clone();
    let path = format!(
        "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId={commit_req_id}\
         &sourcePlatform=ciso_assistant"
    );
    let import_task = tokio::spawn(async move {
        post_archive(
            &app_clone,
            &path,
            Some(&operator_clone),
            "application/gzip",
            commit_archive,
        )
        .await
    });

    wait_for_blob_written(&store, &commit_digest, &import_task).await;

    // Launch discard_unreferenced concurrently while the migration transaction is still uncommitted.
    let pool_clone = pool.clone();
    let store_clone = store.clone();
    let digest_clone = commit_digest.clone();
    let cleaner = tokio::spawn(async move {
        discard_unreferenced_object(&pool_clone, &store_clone, &digest_clone).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let cleaner_finished_early = cleaner.is_finished();
    let blob_present_while_uncommitted = store.read(&commit_digest).await.is_ok();

    // Release the blocker so the migration commits its version row and releases the shared lock.
    blocker_tx.rollback().await.unwrap();
    let (status, created) = tokio::time::timeout(Duration::from_secs(5), import_task)
        .await
        .expect("migration completes after blocker rollback")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), cleaner)
        .await
        .expect("cleaner completes after migration commit")
        .unwrap();

    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(
        !cleaner_finished_early,
        "discard_unreferenced did not wait for uncommitted migration holding the shared lock"
    );
    assert!(
        blob_present_while_uncommitted,
        "discard_unreferenced deleted the blob before the migration committed"
    );
    assert_eq!(
        store.read(&commit_digest).await.unwrap(),
        commit_bytes,
        "committed migration blob was removed by concurrent discard_unreferenced"
    );
    let doc_id = created["sourceLinks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|link| link["targetEntityType"] == "evidence_document_version")
        .unwrap()["targetId"]
        .as_str()
        .unwrap();
    let (download_status, downloaded) = get_raw(
        &app,
        &format!("/api/documents/{doc_id}/versions/1/download"),
        Some(&operator),
    )
    .await;
    assert_eq!(download_status, StatusCode::OK);
    assert_eq!(downloaded, commit_bytes);

    // 2. Rolled-back migration: discard_unreferenced waits until the failing migration rolls back,
    // sees no committed reference, and removes the unreferenced blob.
    let rollback_bytes = format!("%PDF-1.7\n% concurrent rollback lock {workspace}\n").into_bytes();
    let rollback_digest = sha256_hex(&rollback_bytes);
    let rollback_archive = build_single_evidence_archive("rollback-lock.pdf", &rollback_bytes);
    let rollback_req_id = "mig-lock-rollback";

    let blocker_tx2 =
        begin_migration_insert_blocker(&pool, &workspace, "priya", rollback_req_id).await;
    let app_clone2 = app.clone();
    let operator_clone2 = operator.clone();
    let path2 = format!(
        "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId={rollback_req_id}\
         &sourcePlatform=ciso_assistant"
    );
    let import_task2 = tokio::spawn(async move {
        post_archive(
            &app_clone2,
            &path2,
            Some(&operator_clone2),
            "application/gzip",
            rollback_archive,
        )
        .await
    });

    wait_for_blob_written(&store, &rollback_digest, &import_task2).await;

    let pool_clone2 = pool.clone();
    let store_clone2 = store.clone();
    let digest_clone2 = rollback_digest.clone();
    let cleaner2 = tokio::spawn(async move {
        discard_unreferenced_object(&pool_clone2, &store_clone2, &digest_clone2).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let cleaner2_finished_early = cleaner2.is_finished();

    // Commit the blocker so the migration hits a unique violation, rolls back, and cleans up.
    blocker_tx2.commit().await.unwrap();
    let (status2, _) = tokio::time::timeout(Duration::from_secs(5), import_task2)
        .await
        .expect("failing migration completes after blocker commit")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), cleaner2)
        .await
        .expect("cleaner completes after migration rollback")
        .unwrap();

    assert_eq!(status2, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !cleaner2_finished_early,
        "discard_unreferenced did not wait for uncommitted failing migration"
    );
    assert!(
        store.read(&rollback_digest).await.is_err(),
        "unreferenced blob was left behind after rolled-back migration"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn failing_migration_cleans_up_blob_after_rollback_on_a_single_connection_pool() {
    let pool = db_pool().await;
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let single_pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    let (_store_root, store) = temp_store();
    let app = app_with(single_pool.clone(), Some(store.clone()), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    let orphan_bytes = format!("%PDF-1.7\n% single-connection rollback {workspace}\n").into_bytes();
    let orphan_digest = sha256_hex(&orphan_bytes);
    let archive = build_single_evidence_archive("single-conn-fail.pdf", &orphan_bytes);
    let req_id = "mig-single-conn-fail";

    // Hold the blocker on the separate setup pool so the migration exercises the 1-connection pool.
    let blocker_tx = begin_migration_insert_blocker(&pool, &workspace, "priya", req_id).await;
    let app_clone = app.clone();
    let operator_clone = operator.clone();
    let path = format!(
        "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId={req_id}\
         &sourcePlatform=ciso_assistant"
    );
    let import_task = tokio::spawn(async move {
        post_archive(
            &app_clone,
            &path,
            Some(&operator_clone),
            "application/gzip",
            archive,
        )
        .await
    });

    wait_for_blob_written(&store, &orphan_digest, &import_task).await;

    // Commit the blocker so persist_plan_tx fails after writing the blob; execute_import must await
    // tx.rollback().await before discard_unreferenced_object acquires the single pooled connection.
    blocker_tx.commit().await.unwrap();
    let (status, _) = tokio::time::timeout(Duration::from_secs(5), import_task)
        .await
        .expect("failing migration must not deadlock on a 1-connection pool")
        .unwrap();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        store.read(&orphan_digest).await.is_err(),
        "orphan blob was not removed after single-connection migration failure"
    );
    single_pool.close().await;
}

const MIGRATIONS_UPLOADS: &str = "/api/migrations/uploads";

fn temp_upload_config(
    max_staged_archive_bytes: Option<u64>,
) -> (tempfile::TempDir, super::uploads::MigrationUploadConfig) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let config = super::uploads::MigrationUploadConfig::for_tests(
        dir.path().to_path_buf(),
        max_staged_archive_bytes,
    );
    (dir, config)
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn create_upload_session(
    app: &Router,
    cookie: &str,
    platform: &str,
    file_name: Option<&str>,
) -> (StatusCode, Value) {
    let payload = json!({
        "sourcePlatform": platform,
        "fileName": file_name,
    });
    let (status, bytes) = send_raw(
        app,
        Method::POST,
        MIGRATIONS_UPLOADS,
        Some(cookie),
        Some("application/json"),
        serde_json::to_vec(&payload).unwrap(),
    )
    .await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn put_upload_chunk(
    app: &Router,
    cookie: &str,
    upload_id: &str,
    offset: u64,
    chunk: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    send_raw(
        app,
        Method::PUT,
        &format!("{MIGRATIONS_UPLOADS}/{upload_id}/chunks?offset={offset}"),
        Some(cookie),
        Some("application/octet-stream"),
        chunk,
    )
    .await
}

fn build_large_ciso_backup_over_16_mib() -> (Vec<u8>, [String; 3]) {
    use super::test_support::{build_tar_gz_stored, incompressible_pdf_bytes};

    // Three 6 MiB high-entropy PDFs -> > 18 MiB compressed (exceeds 8 MiB single-request limit)
    // AND > 18 MiB decompressed (exceeds 16 MiB single-request tar cap).
    let pdf1 = incompressible_pdf_bytes(6 * 1024 * 1024, 11);
    let pdf2 = incompressible_pdf_bytes(6 * 1024 * 1024, 22);
    let pdf3 = incompressible_pdf_bytes(6 * 1024 * 1024, 33);
    let digests = [sha256_hex(&pdf1), sha256_hex(&pdf2), sha256_hex(&pdf3)];

    let dump = gzip_bytes(
        &serde_json::to_vec(&json!([
            {
                "model": "core.folder",
                "pk": "10000000-0000-4000-8000-000000000436",
                "fields": { "name": "Large Backup Org", "content_type": "GL" }
            },
            {
                "model": "core.appliedcontrol",
                "pk": "40000000-0000-4000-8000-000000000436",
                "fields": {
                    "ref_id": "LG-01",
                    "name": "Quarterly access review archive",
                    "description": "Control linked to three large PDF evidence files.",
                    "status": "active",
                    "folder": "10000000-0000-4000-8000-000000000436"
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000431",
                "fields": {
                    "name": "Q1 Access Review Pack",
                    "applied_controls": ["40000000-0000-4000-8000-000000000436"]
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000432",
                "fields": {
                    "name": "Q2 Access Review Pack",
                    "applied_controls": ["40000000-0000-4000-8000-000000000436"]
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000433",
                "fields": {
                    "name": "Q3 Access Review Pack",
                    "applied_controls": ["40000000-0000-4000-8000-000000000436"]
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000431",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000431",
                    "version": 1,
                    "attachment": "q1-pack.pdf",
                    "created_at": "2026-03-15T10:00:00Z"
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000432",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000432",
                    "version": 1,
                    "attachment": "q2-pack.pdf",
                    "created_at": "2026-06-15T10:00:00Z"
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000433",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000433",
                    "version": 1,
                    "attachment": "q3-pack.pdf",
                    "created_at": "2026-09-15T10:00:00Z"
                }
            }
        ]))
        .unwrap(),
    );

    let archive = build_tar_gz_stored(&[
        ("backup.json.gz", &dump),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000431_v1_q1-pack.pdf",
            &pdf1,
        ),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000432_v1_q2-pack.pdf",
            &pdf2,
        ),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000433_v1_q3-pack.pdf",
            &pdf3,
        ),
    ]);
    assert!(archive.len() > MAX_OBJECT_BYTES);
    assert!(archive.len() > super::constants::MAX_ARCHIVE_TAR_BYTES);
    (archive, digests)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn chunked_upload_rehearses_and_imports_ciso_backup_larger_than_8_mib_idempotently() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let (_upload_dir, upload_config) = temp_upload_config(None);
    let app = app_with(pool.clone(), Some(store.clone()), false)
        .layer(axum::Extension(upload_config.clone()));
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    // GET /api/migrations exposes maxChunkBytes (8 MiB) and maxStagedArchiveBytes (null when unset).
    let (status, list_body) = get_json(&app, MIGRATIONS, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_body["maxArchiveBytes"], MAX_OBJECT_BYTES);
    assert_eq!(list_body["maxChunkBytes"], MAX_OBJECT_BYTES);
    assert!(list_body["maxStagedArchiveBytes"].is_null());

    let (archive, expected_pdf_digests) = build_large_ciso_backup_over_16_mib();
    let expected_archive_digest = sha256_prefixed(&archive);

    // Direct single-request preview still refuses > 8 MiB with 413 archive_too_large.
    let (status, direct_err) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        archive.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(direct_err["error"], "archive_too_large");

    // 1. Open chunked upload session.
    let (status, created) = create_upload_session(
        &app,
        &operator,
        "ciso_assistant",
        Some("large-backup-full.tar.gz"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let upload_id = created["uploadId"].as_str().unwrap().to_owned();
    assert_eq!(created["uploadedBytes"], 0);
    assert_eq!(created["chunkCount"], 0);
    assert_eq!(created["maxChunkBytes"], MAX_OBJECT_BYTES);
    assert!(created["maxStagedArchiveBytes"].is_null());

    // 2. Upload archive in chunks <= MAX_OBJECT_BYTES (8 MiB each).
    let mut offset: u64 = 0;
    let mut expected_chunks = 0_i64;
    for slice in archive.chunks(MAX_OBJECT_BYTES) {
        let (status, bytes) =
            put_upload_chunk(&app, &operator, &upload_id, offset, slice.to_vec()).await;
        assert_eq!(status, StatusCode::OK);
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        offset += slice.len() as u64;
        expected_chunks += 1;
        assert_eq!(body["uploadedBytes"], offset);
        assert_eq!(body["chunkCount"], expected_chunks);
    }
    assert!(expected_chunks >= 3);

    // 3. Dry-run preview via uploadId performs zero writes and inherits session fileName.
    let (status, preview_bytes) = send_raw(
        &app,
        Method::POST,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&uploadId={upload_id}"),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let preview: Value = serde_json::from_slice(&preview_bytes).unwrap();
    assert_eq!(preview["archiveDigest"], expected_archive_digest);
    assert_eq!(preview["archiveFileName"], "large-backup-full.tar.gz");
    assert_eq!(preview["alreadyImported"], false);
    assert_eq!(preview["counts"]["controlsCreated"], 1);
    assert_eq!(preview["counts"]["evidenceDocumentsCreated"], 3);
    assert_eq!(preview["counts"]["evidenceVersionsCreated"], 3);
    assert_eq!(preview["counts"]["controlDocumentPinsCreated"], 3);

    let controls_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM program_controls WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(controls_before, 0);

    // 4. Confirm import reusing the exact same uploadId (no re-upload needed).
    let (status, run_bytes) = send_raw(
        &app,
        Method::POST,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=large-import-1\
             &sourcePlatform=ciso_assistant&uploadId={upload_id}\
             &expectedArchiveDigest={expected_archive_digest}"
        ),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let report: Value = serde_json::from_slice(&run_bytes).unwrap();
    assert_eq!(report["alreadyImported"], false);
    assert_eq!(report["import"]["archiveDigest"], expected_archive_digest);
    assert_eq!(
        report["import"]["archiveFileName"],
        "large-backup-full.tar.gz"
    );
    assert_eq!(report["import"]["counts"]["controlsCreated"], 1);
    assert_eq!(report["import"]["counts"]["evidenceDocumentsCreated"], 3);
    assert_eq!(report["import"]["counts"]["evidenceVersionsCreated"], 3);
    assert_eq!(report["import"]["counts"]["controlDocumentPinsCreated"], 3);
    let import_id = report["import"]["id"].as_str().unwrap().to_owned();

    // Every migrated PDF blob is persisted in EvidenceStore with exact digest.
    for digest in &expected_pdf_digests {
        let stored = store.read(digest).await.unwrap();
        assert_eq!(stored.len(), 6 * 1024 * 1024);
    }

    // 5. Idempotent re-run with a new requestId reuses the existing import (200 OK, zero duplicates).
    let (status, replay_bytes) = send_raw(
        &app,
        Method::POST,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=large-import-2\
             &sourcePlatform=ciso_assistant&uploadId={upload_id}\
             &expectedArchiveDigest={expected_archive_digest}"
        ),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let replay: Value = serde_json::from_slice(&replay_bytes).unwrap();
    assert_eq!(replay["alreadyImported"], true);
    assert_eq!(replay["import"]["id"], import_id);

    // 6. Cleanup DELETE removes both DB session and disk staging file.
    let (status, delete_body) = send_raw(
        &app,
        Method::DELETE,
        &format!("{MIGRATIONS_UPLOADS}/{upload_id}"),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(delete_body.is_empty());
    assert!(
        !upload_config
            .directory()
            .join(format!("{upload_id}.part"))
            .exists(),
        "staged upload file was not unlinked on DELETE"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn chunked_upload_enforces_roles_cross_workspace_404_limits_and_validation() {
    let pool = db_pool().await;
    let (_upload_dir, upload_config) = temp_upload_config(Some(1024));
    let app = app_with(pool.clone(), None, false).layer(axum::Extension(upload_config));
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let op_a = sign_in(&pool, &app, &ws_a, "priya", Role::Operator, &[]).await;
    let op_b = sign_in(&pool, &app, &ws_b, "elena", Role::Operator, &[]).await;
    let reviewer_a = sign_in(&pool, &app, &ws_a, "sam", Role::Reviewer, &[]).await;
    let tester_a = sign_in(&pool, &app, &ws_a, "tessa", Role::Tester, &[]).await;
    let participant_a = sign_in(&pool, &app, &ws_a, "pat", Role::Participant, &[]).await;

    // GET /api/migrations reports configured maxStagedArchiveBytes.
    let (status, list_body) = get_json(&app, MIGRATIONS, Some(&op_a)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_body["maxStagedArchiveBytes"], 1024);

    // Non-operator roles receive 403 role_not_allowed on upload creation.
    for cookie in [&reviewer_a, &tester_a, &participant_a] {
        let (status, body) = create_upload_session(&app, cookie, "ciso_assistant", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");
    }

    // Create a session in workspace A and append 512 bytes.
    let (status, created) =
        create_upload_session(&app, &op_a, "ciso_assistant", Some("small.tar.gz")).await;
    assert_eq!(status, StatusCode::CREATED);
    let upload_id = created["uploadId"].as_str().unwrap().to_owned();
    let missing_id = "00000000000000000000000000000000";

    // Wrong offset returns 409 upload_offset_mismatch.
    let (status, bytes) = put_upload_chunk(&app, &op_a, &upload_id, 10, b"hello".to_vec()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        "upload_offset_mismatch"
    );

    // Empty chunk returns 400 archive_empty.
    let (status, bytes) = put_upload_chunk(&app, &op_a, &upload_id, 0, Vec::new()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        "archive_empty"
    );

    // Append 512 bytes succeeds.
    let (status, _) = put_upload_chunk(&app, &op_a, &upload_id, 0, vec![0x42; 512]).await;
    assert_eq!(status, StatusCode::OK);

    // Exceeding configured OPEN_COMPLIANCE_MIGRATION_MAX_ARCHIVE_BYTES (1024) returns 413 archive_too_large.
    let (status, bytes) = put_upload_chunk(&app, &op_a, &upload_id, 512, vec![0x43; 513]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        "archive_too_large"
    );

    // Platform mismatch on preview?uploadId returns 400 invalid_request.
    let (status, bytes) = send_raw(
        &app,
        Method::POST,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=drata&uploadId={upload_id}"),
        Some(&op_a),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        "invalid_request"
    );

    // Non-empty body with uploadId returns 400 invalid_request.
    let (status, bytes) = send_raw(
        &app,
        Method::POST,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&uploadId={upload_id}"),
        Some(&op_a),
        Some("application/gzip"),
        b"non-empty".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        "invalid_request"
    );

    // Non-operator roles receive 403 role_not_allowed on chunk append and delete.
    for cookie in [&reviewer_a, &tester_a, &participant_a] {
        let (status, bytes) = put_upload_chunk(&app, cookie, &upload_id, 512, b"x".to_vec()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "role_not_allowed"
        );
        let (status, bytes) = send_raw(
            &app,
            Method::DELETE,
            &format!("{MIGRATIONS_UPLOADS}/{upload_id}"),
            Some(cookie),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "role_not_allowed"
        );
    }

    // Cross-workspace isolation: workspace B gets 404 byte-identical to missing uploadId on ALL four uploadId endpoints.
    let (s_other_put, b_other_put) =
        put_upload_chunk(&app, &op_b, &upload_id, 0, b"x".to_vec()).await;
    let (s_miss_put, b_miss_put) =
        put_upload_chunk(&app, &op_b, missing_id, 0, b"x".to_vec()).await;
    assert_eq!(s_other_put, StatusCode::NOT_FOUND);
    assert_eq!(s_miss_put, StatusCode::NOT_FOUND);
    assert_eq!(b_other_put, b_miss_put);

    let (s_other_prev, b_other_prev) = send_raw(
        &app,
        Method::POST,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&uploadId={upload_id}"),
        Some(&op_b),
        None,
        Vec::new(),
    )
    .await;
    let (s_miss_prev, b_miss_prev) = send_raw(
        &app,
        Method::POST,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&uploadId={missing_id}"),
        Some(&op_b),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(s_other_prev, StatusCode::NOT_FOUND);
    assert_eq!(s_miss_prev, StatusCode::NOT_FOUND);
    assert_eq!(b_other_prev, b_miss_prev);

    let (s_other_run, b_other_run) = send_raw(
        &app,
        Method::POST,
        &format!(
            "{MIGRATIONS}?workspaceId={ws_b}&memberId=elena&requestId=cross-ws-1\
             &sourcePlatform=ciso_assistant&uploadId={upload_id}"
        ),
        Some(&op_b),
        None,
        Vec::new(),
    )
    .await;
    let (s_miss_run, b_miss_run) = send_raw(
        &app,
        Method::POST,
        &format!(
            "{MIGRATIONS}?workspaceId={ws_b}&memberId=elena&requestId=cross-ws-2\
             &sourcePlatform=ciso_assistant&uploadId={missing_id}"
        ),
        Some(&op_b),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(s_other_run, StatusCode::NOT_FOUND);
    assert_eq!(s_miss_run, StatusCode::NOT_FOUND);
    assert_eq!(b_other_run, b_miss_run);

    let (s_other_del, b_other_del) = send_raw(
        &app,
        Method::DELETE,
        &format!("{MIGRATIONS_UPLOADS}/{upload_id}"),
        Some(&op_b),
        None,
        Vec::new(),
    )
    .await;
    let (s_miss_del, b_miss_del) = send_raw(
        &app,
        Method::DELETE,
        &format!("{MIGRATIONS_UPLOADS}/{missing_id}"),
        Some(&op_b),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(s_other_del, StatusCode::NOT_FOUND);
    assert_eq!(s_miss_del, StatusCode::NOT_FOUND);
    assert_eq!(b_other_del, b_miss_del);

    // Expired upload session answers 404 byte-identical to missing uploadId.
    sqlx::query(
        "UPDATE migration_upload_sessions
         SET updated_at = statement_timestamp() - interval '9 hours'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&ws_a)
    .bind(&upload_id)
    .execute(&pool)
    .await
    .unwrap();
    let (s_exp, b_exp) = send_raw(
        &app,
        Method::POST,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&uploadId={upload_id}"),
        Some(&op_a),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(s_exp, StatusCode::NOT_FOUND);
    assert_eq!(b_exp, b_miss_prev);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn drata_recorded_snapshot_rehearses_imports_idempotently_and_never_infers_passes() {
    use super::drata_snapshot::test_support::{
        build_minimal_drata_update_bundle, recorded_drata_v2_bundle, recorded_drata_v2_json,
    };

    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let (_upload_dir, upload_config) = temp_upload_config(None);
    let app =
        app_with(pool.clone(), Some(store.clone()), false).layer(axum::Extension(upload_config));
    let ws = access::random_token().unwrap();
    let ws_other = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &ws, "priya", Role::Operator, &[]).await;
    let other_operator = sign_in(&pool, &app, &ws_other, "elena", Role::Operator, &[]).await;
    set_member_email(&pool, &ws, "priya", "priya@northwind.example").await;

    let bundle = recorded_drata_v2_bundle();
    let expected_digest = sha256_prefixed(&bundle);

    // 1. Dry-run preview of recorded Drata v2 .tar.gz bundle with observation period [2026-07-01, 2026-10-01).
    let preview_uri = format!(
        "{MIGRATIONS_PREVIEW}?sourcePlatform=drata&fileName=drata-northwind.tar.gz\
         &periodFrom=2026-07-01&periodUntil=2026-10-01&defaultClassification=confidential\
         &defaultNextReviewOn=2027-01-15"
    );
    let (status, preview) = post_archive(
        &app,
        &preview_uri,
        Some(&operator),
        "application/gzip",
        bundle.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["sourcePlatform"], "drata");
    assert_eq!(preview["sourceWorkspaceId"], "101");
    assert_eq!(preview["sourceWorkspaceName"], "Northwind Security Program");
    assert_eq!(preview["archiveDigest"], expected_digest);
    assert_eq!(preview["alreadyImported"], false);
    assert_eq!(preview["counts"]["controlsCreated"], 2);
    assert_eq!(preview["counts"]["evidenceDocumentsCreated"], 1);
    assert_eq!(preview["counts"]["evidenceVersionsCreated"], 1);
    assert_eq!(preview["counts"]["controlDocumentPinsCreated"], 1);
    assert_eq!(preview["counts"]["policiesCreated"], 1);
    assert_eq!(preview["counts"]["policyControlLinksCreated"], 1);
    assert!(
        preview["counts"]["requirementMappingsCreated"]
            .as_i64()
            .unwrap()
            >= 2
    );
    assert!(preview["counts"]["missingLinks"].as_i64().unwrap() > 0);
    assert!(preview["counts"]["unsupportedItems"].as_i64().unwrap() > 0);
    assert_eq!(preview["counts"]["outsidePeriodEvidence"], 2);
    assert!(preview["counts"]["provenanceOnlyItems"].as_i64().unwrap() > 0);

    // Dry-run performs zero database writes.
    let controls_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM program_controls WHERE workspace_id = $1")
            .bind(&ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(controls_before, 0);

    // 2. Confirm import via chunked upload session (proving unified chunked path for Drata).
    let (status, upload_created) =
        create_upload_session(&app, &operator, "drata", Some("drata-northwind.tar.gz")).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(upload_created["sourcePlatform"], "drata");
    let upload_id = upload_created["uploadId"].as_str().unwrap().to_owned();

    let mid = bundle.len() / 2;
    let (s1, _) = put_upload_chunk(&app, &operator, &upload_id, 0, bundle[..mid].to_vec()).await;
    assert_eq!(s1, StatusCode::OK);
    let (s2, _) = put_upload_chunk(
        &app,
        &operator,
        &upload_id,
        mid as u64,
        bundle[mid..].to_vec(),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);

    let run_uri = format!(
        "{MIGRATIONS}?workspaceId={ws}&memberId=priya&requestId=drata-run-1\
         &sourcePlatform=drata&uploadId={upload_id}\
         &periodFrom=2026-07-01&periodUntil=2026-10-01&defaultClassification=confidential\
         &defaultNextReviewOn=2027-01-15&expectedArchiveDigest={expected_digest}"
    );
    let (status, run_bytes) = send_raw(
        &app,
        Method::POST,
        &run_uri,
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let report: Value = serde_json::from_slice(&run_bytes).unwrap();
    assert_eq!(report["alreadyImported"], false);
    assert_eq!(report["import"]["sourcePlatform"], "drata");
    assert_eq!(report["import"]["archiveDigest"], expected_digest);
    assert_eq!(report["import"]["counts"]["controlsCreated"], 2);
    assert_eq!(report["import"]["counts"]["evidenceDocumentsCreated"], 1);
    assert_eq!(report["import"]["counts"]["policiesCreated"], 1);
    let import_id = report["import"]["id"].as_str().unwrap().to_owned();

    // Verify external_code ('DCF-1002') preserved on program_controls and backdated filedAt on pin.
    let ext_codes: Vec<String> = sqlx::query_scalar(
        "SELECT external_code FROM program_controls
         WHERE workspace_id = $1 AND external_code IS NOT NULL
         ORDER BY external_code",
    )
    .bind(&ws)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(ext_codes.contains(&"DCF-1002".to_owned()));

    let pin_dates: Vec<chrono::NaiveDate> =
        sqlx::query_scalar("SELECT evidence_on FROM control_document_pins WHERE workspace_id = $1")
            .bind(&ws)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        pin_dates,
        vec![chrono::NaiveDate::from_ymd_opt(2026, 8, 15).unwrap()]
    );

    // No-inferred-pass invariant: zero passing checks, connector checks, custom rule results,
    // control evidence links, policy reviews, or policy publications created.
    for table in [
        "checks",
        "connector_check_records",
        "custom_rule_results",
        "control_evidence_links",
        "program_policy_reviews",
        "program_policy_publications",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        )))
        .bind(&ws)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "Drata migration must never insert into {table}");
    }

    // 3. Exact idempotent re-run returns 200 OK with alreadyImported=true and zero duplicates.
    let rerun_uri = format!(
        "{MIGRATIONS}?workspaceId={ws}&memberId=priya&requestId=drata-run-2\
         &sourcePlatform=drata&uploadId={upload_id}\
         &periodFrom=2026-07-01&periodUntil=2026-10-01&defaultClassification=confidential\
         &defaultNextReviewOn=2027-01-15&expectedArchiveDigest={expected_digest}"
    );
    let (status, rerun_bytes) = send_raw(
        &app,
        Method::POST,
        &rerun_uri,
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rerun: Value = serde_json::from_slice(&rerun_bytes).unwrap();
    assert_eq!(rerun["alreadyImported"], true);
    assert_eq!(rerun["import"]["id"], import_id);

    // Clean up upload session.
    let (del_status, _) = send_raw(
        &app,
        Method::DELETE,
        &format!("{MIGRATIONS_UPLOADS}/{upload_id}"),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(del_status, StatusCode::NO_CONTENT);

    // 4. Cross-workspace GET /api/migrations/{id} returns 404 byte-identical to missing import.
    let (s_other, b_other) = get_raw(
        &app,
        &format!("{MIGRATIONS}/{import_id}"),
        Some(&other_operator),
    )
    .await;
    let (s_missing, b_missing) = get_raw(
        &app,
        &format!("{MIGRATIONS}/999999999"),
        Some(&other_operator),
    )
    .await;
    assert_eq!(s_other, StatusCode::NOT_FOUND);
    assert_eq!(s_missing, StatusCode::NOT_FOUND);
    assert_eq!(b_other, b_missing);

    // 5. Incremental Drata update reuses control/document/v1/policy and creates only v2 + v2 pin.
    let update_bundle = build_minimal_drata_update_bundle(true);
    let (status, update_report) = post_archive(
        &app,
        &format!(
            "{MIGRATIONS}?workspaceId={ws}&memberId=priya&requestId=drata-update-1\
             &sourcePlatform=drata&fileName=drata-update.tar.gz\
             &periodFrom=2026-07-01&periodUntil=2026-10-01"
        ),
        Some(&operator),
        "application/gzip",
        update_bundle,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(update_report["import"]["counts"]["controlsCreated"], 0);
    assert_eq!(update_report["import"]["counts"]["controlsReused"], 1);
    assert_eq!(
        update_report["import"]["counts"]["evidenceDocumentsCreated"],
        0
    );
    assert_eq!(
        update_report["import"]["counts"]["evidenceDocumentsReused"],
        1
    );
    assert_eq!(
        update_report["import"]["counts"]["evidenceVersionsCreated"],
        1
    );
    assert_eq!(
        update_report["import"]["counts"]["evidenceVersionsReused"],
        1
    );
    assert_eq!(
        update_report["import"]["counts"]["controlDocumentPinsCreated"],
        1
    );
    assert_eq!(
        update_report["import"]["counts"]["controlDocumentPinsReused"],
        1
    );
    assert_eq!(update_report["import"]["counts"]["policiesCreated"], 0);
    assert_eq!(update_report["import"]["counts"]["policiesReused"], 1);

    // 6. Standalone Drata JSON snapshot previews cleanly via application/json in a fresh workspace.
    let ws_json = access::random_token().unwrap();
    let op_json = sign_in(&pool, &app, &ws_json, "priya", Role::Operator, &[]).await;
    let (status, json_preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=drata&fileName=drata-snapshot.json"),
        Some(&op_json),
        "application/json",
        recorded_drata_v2_json(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_preview["sourcePlatform"], "drata");
    assert_eq!(json_preview["counts"]["controlsCreated"], 1);
    assert_eq!(json_preview["counts"]["policiesCreated"], 1);
    assert!(
        json_preview["counts"]["provenanceOnlyItems"]
            .as_i64()
            .unwrap()
            > 0
    );
}

fn compressible_csv_bytes(target_size: usize, label: &str) -> Vec<u8> {
    let header = b"account,role,reviewed_on,disposition,batch\n";
    let row = format!("member-001,operator,2026-08-15,approved,{label}\n");
    assert!(target_size >= header.len());
    let mut out = Vec::with_capacity(target_size);
    out.extend_from_slice(header);
    while out.len() + row.len() <= target_size {
        out.extend_from_slice(row.as_bytes());
    }
    if out.len() < target_size {
        out.resize(target_size - 1, b'a');
        out.push(b'\n');
    }
    assert_eq!(out.len(), target_size);
    out
}

fn build_compressible_ciso_backup_over_8_mib_and_two_x_ratio() -> (Vec<u8>, Vec<(String, usize)>) {
    use super::test_support::incompressible_pdf_bytes;

    // Two 4.5 MiB high-entropy PDFs + four 4 MiB compressible CSVs -> > 8 MiB compressed,
    // > 25 MiB decompressed (> 2x ratio), every individual file under 8 MiB (`MAX_OBJECT_BYTES`).
    let pdf1 = incompressible_pdf_bytes(4_718_592, 501);
    let pdf2 = incompressible_pdf_bytes(4_718_592, 502);
    let csv1 = compressible_csv_bytes(4 * 1024 * 1024, "q1");
    let csv2 = compressible_csv_bytes(4 * 1024 * 1024, "q2");
    let csv3 = compressible_csv_bytes(4 * 1024 * 1024, "q3");
    let csv4 = compressible_csv_bytes(4 * 1024 * 1024, "q4");

    let expected_files = vec![
        (sha256_hex(&pdf1), pdf1.len()),
        (sha256_hex(&pdf2), pdf2.len()),
        (sha256_hex(&csv1), csv1.len()),
        (sha256_hex(&csv2), csv2.len()),
        (sha256_hex(&csv3), csv3.len()),
        (sha256_hex(&csv4), csv4.len()),
    ];
    let payload_total: usize = expected_files.iter().map(|(_, len)| *len).sum();

    let dump = gzip_bytes(
        &serde_json::to_vec(&json!([
            {
                "model": "core.folder",
                "pk": "10000000-0000-4000-8000-000000000501",
                "fields": { "name": "Compressible Backup Org", "content_type": "GL" }
            },
            {
                "model": "core.appliedcontrol",
                "pk": "40000000-0000-4000-8000-000000000501",
                "fields": {
                    "ref_id": "CMP-01",
                    "name": "Quarterly access and user export archive",
                    "description": "Control linked to PDF and compressible CSV evidence files.",
                    "status": "active",
                    "folder": "10000000-0000-4000-8000-000000000501"
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000501",
                "fields": {
                    "name": "Q1 Access Pack",
                    "applied_controls": ["40000000-0000-4000-8000-000000000501"]
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000502",
                "fields": {
                    "name": "Q2 Access Pack",
                    "applied_controls": ["40000000-0000-4000-8000-000000000501"]
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000503",
                "fields": {
                    "name": "Q1 User Export CSV",
                    "applied_controls": ["40000000-0000-4000-8000-000000000501"]
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000504",
                "fields": {
                    "name": "Q2 User Export CSV",
                    "applied_controls": ["40000000-0000-4000-8000-000000000501"]
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000505",
                "fields": {
                    "name": "Q3 User Export CSV",
                    "applied_controls": ["40000000-0000-4000-8000-000000000501"]
                }
            },
            {
                "model": "core.evidence",
                "pk": "50000000-0000-4000-8000-000000000506",
                "fields": {
                    "name": "Q4 User Export CSV",
                    "applied_controls": ["40000000-0000-4000-8000-000000000501"]
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000501",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000501",
                    "version": 1,
                    "attachment": "q1-pack.pdf",
                    "created_at": "2026-03-15T10:00:00Z"
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000502",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000502",
                    "version": 1,
                    "attachment": "q2-pack.pdf",
                    "created_at": "2026-06-15T10:00:00Z"
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000503",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000503",
                    "version": 1,
                    "attachment": "q1-users.csv",
                    "created_at": "2026-03-20T10:00:00Z"
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000504",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000504",
                    "version": 1,
                    "attachment": "q2-users.csv",
                    "created_at": "2026-06-20T10:00:00Z"
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000505",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000505",
                    "version": 1,
                    "attachment": "q3-users.csv",
                    "created_at": "2026-09-20T10:00:00Z"
                }
            },
            {
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000506",
                "fields": {
                    "evidence": "50000000-0000-4000-8000-000000000506",
                    "version": 1,
                    "attachment": "q4-users.csv",
                    "created_at": "2026-10-20T10:00:00Z"
                }
            }
        ]))
        .unwrap(),
    );

    let archive = build_tar_gz(&[
        ("backup.json.gz", &dump),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000501_v1_q1-pack.pdf",
            &pdf1,
        ),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000502_v1_q2-pack.pdf",
            &pdf2,
        ),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000503_v1_q1-users.csv",
            &csv1,
        ),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000504_v1_q2-users.csv",
            &csv2,
        ),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000505_v1_q3-users.csv",
            &csv3,
        ),
        (
            "attachments/evidence-revisions/50000000-0000-4000-8000-000000000506_v1_q4-users.csv",
            &csv4,
        ),
    ]);
    assert!(archive.len() > MAX_OBJECT_BYTES);
    assert!(payload_total > archive.len() * 2);
    (archive, expected_files)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn chunked_upload_rehearses_and_imports_compressible_backup_over_two_x_ratio() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let (_upload_dir, upload_config) = temp_upload_config(None);
    let app =
        app_with(pool.clone(), Some(store.clone()), false).layer(axum::Extension(upload_config));
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    let (archive, expected_files) = build_compressible_ciso_backup_over_8_mib_and_two_x_ratio();
    let expected_archive_digest = sha256_prefixed(&archive);

    let (status, created) = create_upload_session(
        &app,
        &operator,
        "ciso_assistant",
        Some("compressible-backup.tar.gz"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let upload_id = created["uploadId"].as_str().unwrap().to_owned();

    let mut offset: u64 = 0;
    for slice in archive.chunks(MAX_OBJECT_BYTES) {
        let (status, _) =
            put_upload_chunk(&app, &operator, &upload_id, offset, slice.to_vec()).await;
        assert_eq!(status, StatusCode::OK);
        offset += slice.len() as u64;
    }

    // Dry-run preview must succeed on a compressible > 8 MiB (> 2x ratio) staged upload.
    let (status, preview_bytes) = send_raw(
        &app,
        Method::POST,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant&uploadId={upload_id}"),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "compressible > 8 MiB staged preview failed: {}",
        String::from_utf8_lossy(&preview_bytes)
    );
    let preview: Value = serde_json::from_slice(&preview_bytes).unwrap();
    assert_eq!(preview["archiveDigest"], expected_archive_digest);
    assert_eq!(preview["counts"]["controlsCreated"], 1);
    assert_eq!(preview["counts"]["evidenceDocumentsCreated"], 6);
    assert_eq!(preview["counts"]["evidenceVersionsCreated"], 6);
    assert_eq!(preview["counts"]["controlDocumentPinsCreated"], 6);

    // Confirmed import reuses the staged upload and persists all six evidence blobs.
    let (status, run_bytes) = send_raw(
        &app,
        Method::POST,
        &format!(
            "{MIGRATIONS}?workspaceId={workspace}&memberId=priya&requestId=compressible-import-1\
             &sourcePlatform=ciso_assistant&uploadId={upload_id}\
             &expectedArchiveDigest={expected_archive_digest}"
        ),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "compressible > 8 MiB staged import failed: {}",
        String::from_utf8_lossy(&run_bytes)
    );
    let report: Value = serde_json::from_slice(&run_bytes).unwrap();
    assert_eq!(report["import"]["archiveDigest"], expected_archive_digest);
    assert_eq!(report["import"]["counts"]["controlsCreated"], 1);
    assert_eq!(report["import"]["counts"]["evidenceDocumentsCreated"], 6);
    assert_eq!(report["import"]["counts"]["evidenceVersionsCreated"], 6);
    assert_eq!(report["import"]["counts"]["controlDocumentPinsCreated"], 6);

    for (digest, expected_len) in &expected_files {
        let stored = store.read(digest).await.unwrap();
        assert_eq!(stored.len(), *expected_len);
    }

    let (del_status, _) = send_raw(
        &app,
        Method::DELETE,
        &format!("{MIGRATIONS_UPLOADS}/{upload_id}"),
        Some(&operator),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(del_status, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn chunked_upload_rejects_per_entry_gzip_bombs_and_single_request_bomb() {
    use super::{
        constants::{MAX_ARCHIVE_TAR_BYTES, MAX_BACKUP_JSON_BYTES, MAX_MANIFEST_BYTES},
        drata_snapshot::DRATA_SNAPSHOT_JSON_NAME,
    };

    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let (_upload_dir, upload_config) = temp_upload_config(None);
    let app = app_with(pool.clone(), Some(store), false).layer(axum::Extension(upload_config));
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    let valid_dump = gzip_bytes(b"[]");

    // 1. Staged CISO backup whose `backup.json.gz` expands past `MAX_BACKUP_JSON_BYTES`.
    let mut oversized_backup_json = Vec::with_capacity(MAX_BACKUP_JSON_BYTES + 4096);
    oversized_backup_json.push(b'[');
    oversized_backup_json.resize(MAX_BACKUP_JSON_BYTES + 4095, b' ');
    oversized_backup_json.push(b']');
    let backup_json_gz = gzip_bytes(&oversized_backup_json);
    let backup_json_bomb = build_tar_gz(&[("backup.json.gz", &backup_json_gz)]);

    // 2. Staged CISO backup whose `backup-manifest.jsonl` exceeds `MAX_MANIFEST_BYTES`.
    let oversized_manifest = vec![b'\n'; MAX_MANIFEST_BYTES + 4096];
    let manifest_bomb = build_tar_gz(&[
        ("backup.json.gz", &valid_dump),
        ("backup-manifest.jsonl", &oversized_manifest),
    ]);

    // 3. Staged CISO backup whose single evidence entry expands past `MAX_ARCHIVE_TAR_BYTES`.
    let giant_entry = vec![b'A'; MAX_ARCHIVE_TAR_BYTES + 4096];
    let ciso_entry_bomb = build_tar_gz(&[
        ("backup.json.gz", &valid_dump),
        (
            "attachments/evidence-revisions/ev1_v1_bomb.txt",
            &giant_entry,
        ),
    ]);

    // 4. Staged Drata bundle whose `drata-snapshot.json` exceeds `MAX_BACKUP_JSON_BYTES`.
    let mut oversized_drata_json = Vec::with_capacity(MAX_BACKUP_JSON_BYTES + 4096);
    oversized_drata_json.push(b'{');
    oversized_drata_json.resize(MAX_BACKUP_JSON_BYTES + 4095, b' ');
    oversized_drata_json.push(b'}');
    let drata_json_bomb = build_tar_gz(&[(DRATA_SNAPSHOT_JSON_NAME, &oversized_drata_json)]);

    for (platform, name, bomb) in [
        (
            "ciso_assistant",
            "backup-json-bomb.tar.gz",
            backup_json_bomb,
        ),
        ("ciso_assistant", "manifest-bomb.tar.gz", manifest_bomb),
        ("ciso_assistant", "entry-bomb.tar.gz", ciso_entry_bomb),
        ("drata", "drata-json-bomb.tar.gz", drata_json_bomb),
    ] {
        let (status, created) = create_upload_session(&app, &operator, platform, Some(name)).await;
        assert_eq!(status, StatusCode::CREATED);
        let upload_id = created["uploadId"].as_str().unwrap().to_owned();
        let (put_status, _) = put_upload_chunk(&app, &operator, &upload_id, 0, bomb).await;
        assert_eq!(put_status, StatusCode::OK);

        let (prev_status, prev_bytes) = send_raw(
            &app,
            Method::POST,
            &format!("{MIGRATIONS_PREVIEW}?sourcePlatform={platform}&uploadId={upload_id}"),
            Some(&operator),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(
            prev_status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "expected 413 for {name}, got {prev_status}: {}",
            String::from_utf8_lossy(&prev_bytes)
        );
        let err: Value = serde_json::from_slice(&prev_bytes).unwrap();
        assert_eq!(err["error"], "archive_too_large");

        let (del_status, _) = send_raw(
            &app,
            Method::DELETE,
            &format!("{MIGRATIONS_UPLOADS}/{upload_id}"),
            Some(&operator),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(del_status, StatusCode::NO_CONTENT);
    }

    // 5. Single-request gzip bomb (> 16 MiB decompressed, < 1 MiB compressed) -> 413 archive_too_large.
    let zeros = vec![0_u8; MAX_ARCHIVE_TAR_BYTES + 4096];
    let single_request_bomb = gzip_bytes(&zeros);
    assert!(single_request_bomb.len() < 1024 * 1024);
    let (status, err) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        single_request_bomb,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{err}");
    assert_eq!(err["error"], "archive_too_large");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn preview_handles_repeated_script_tags_in_policy_html() {
    let pool = db_pool().await;
    let (_store_root, store) = temp_store();
    let app = app_with(pool.clone(), Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;

    // 60,000 repeated `<script></script>` tags (~1.02 MiB uncompressed, ~3 KiB gzipped),
    // reproducing the A6-01 fuzz trigger through the real preview route.
    let policy_html = format!(
        "{}<p>Enforce least privilege across production.</p>",
        "<script></script>".repeat(60_000)
    );
    let objects = json!([
        {
            "model": "core.policy",
            "pk": "a6010000-0000-4000-8000-000000000001",
            "fields": {
                "name": "Access Control Policy",
                "description": policy_html,
                "status": "published"
            }
        }
    ]);
    let backup_gz = gzip_bytes(&serde_json::to_vec(&objects).unwrap());
    let archive = build_tar_gz(&[("backup.json.gz", backup_gz.as_slice())]);

    let (status, preview) = post_archive(
        &app,
        &format!("{MIGRATIONS_PREVIEW}?sourcePlatform=ciso_assistant"),
        Some(&operator),
        "application/gzip",
        archive,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["counts"]["policiesCreated"], 1, "{preview}");
    assert!(
        preview["preservedRecords"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["targetEntityType"] == "program_policy"
                && item["label"] == "Access Control Policy"),
        "expected policy to be preserved after stripping repeated script tags: {preview}"
    );
}
