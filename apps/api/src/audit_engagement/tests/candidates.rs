use std::collections::BTreeSet;

use super::*;

const CANDIDATES: &str = "/api/audit-engagements/evidence-candidates";
const TIE_AT: &str = "2026-01-15T12:00:00.123456Z";
const ONE_US_BEFORE_TIE: &str = "2026-01-15T12:00:00.123455Z";
const PROWLER_SCAN1_AT: &str = "2026-01-12T01:00:00.987654Z";
const EARLIER: &str = "2026-01-10T08:00:00.654321Z";
const LATER: &str = "2026-01-20T15:30:00.246810Z";

fn hex_prefix_16(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn encode_query_component(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_candidates_searches_filters_and_pages_every_kind() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;

    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );

    let op = sign_in(&app, &pool, &ws, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &ws, "reviewer", Role::Reviewer, None).await;
    let tester = sign_in(&app, &pool, &ws, "tester", Role::Tester, None).await;
    let foreign = sign_in(&app, &pool, &other_ws, "operator", Role::Operator, None).await;
    let demo_member = format!("demo-cand-{}", &ws[..12]);
    let demo_op = sign_in(
        &app,
        &pool,
        access::DEMO_WORKSPACE,
        &demo_member,
        Role::Operator,
        None,
    )
    .await;

    // Access checks: 401 unauthenticated, 403 for reviewer/tester.
    assert_eq!(
        send(&app, CANDIDATES, None, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    assert_eq!(call(&app, CANDIDATES, &reviewer, None).await, wrong_role);
    assert_eq!(call(&app, CANDIDATES, &tester, None).await, wrong_role);

    // 1. API token + custom rule + self-reported check, GitHub connector check, and wildcard decoy check.
    let token_public_id = hex_prefix_16(&ws);
    let token_id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens
             (workspace_id, public_id, secret_digest, name, scopes, created_by_member_id,
              created_at, expires_at, request_id)
         VALUES ($1, $2, decode(repeat('ab', 32), 'hex'), 'ci-uploader',
                 ARRAY['push_results', 'upload_evidence']::text[], 'operator',
                 '2026-01-01T00:00:00Z'::timestamptz, '2099-01-01T00:00:00Z'::timestamptz, 'tok-1')
         RETURNING id",
    )
    .bind(&ws)
    .bind(&token_public_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO custom_rules
             (workspace_id, id, title, description, passes_when, fails_when,
              cadence_hours, created_by_member_id, request_id)
         VALUES ($1, 'backup.verify', 'Nightly backup verification', 'Checks DB backups',
                 'Backup succeeded', 'Backup missing', 24, 'operator', 'rule-1')",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();

    for (id, title, repo, checked_at, status) in [
        (
            "chk-pass",
            "Self-reported backup check 100%_needle",
            "billing-db",
            TIE_AT,
            "passed",
        ),
        (
            "chk-fail",
            "GitHub branch protection",
            "acme/api",
            EARLIER,
            "failed",
        ),
        (
            "chk-decoy",
            "Check 100Xneedle decoy",
            "acme/decoy",
            EARLIER,
            "passed",
        ),
    ] {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, $3, 'Fixture', $4, $5::text::timestamptz, $6::text::check_status, 'Fixture')",
        )
        .bind(&ws)
        .bind(id)
        .bind(title)
        .bind(repo)
        .bind(checked_at)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO custom_rule_results
             (workspace_id, check_id, rule_id, api_token_id, idempotency_key, request_digest,
              subject, reported_outcome, observed_at, coverage, coverage_reason)
         VALUES ($1, 'chk-pass', 'backup.verify', $2, 'push-1', decode(repeat('cd', 32), 'hex'),
                 'billing-db', 'passed', $3::text::timestamptz, 'complete', NULL)",
    )
    .bind(&ws)
    .bind(token_id)
    .bind(TIE_AT)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, 'chk-fail', 'github', 'branch-protection', '1', 'acme/api', 'acme/api',
                 'complete', '{}', '{}'::jsonb)",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();

    // 2. #330 Prowler scan findings across two scans (supersession by newer finding + by not_assessed scope + active exception).
    for (id, title, observed_at) in [
        ("prw-s1-f1", "S3 public access scan1", PROWLER_SCAN1_AT),
        ("prw-s1-f2", "IAM root MFA scan1", PROWLER_SCAN1_AT),
        ("prw-s2-f1", "S3 public access scan2", TIE_AT),
    ] {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, $3, 'Prowler finding', 'aws:111122223333', $4::text::timestamptz, 'failed', 'Prowler')",
        )
        .bind(&ws)
        .bind(id)
        .bind(title)
        .bind(observed_at)
        .execute(&pool)
        .await
        .unwrap();
    }

    let scan1_id: i64 = sqlx::query_scalar(
        "INSERT INTO prowler_scan_imports
             (workspace_id, source_sha256, source_size_bytes, file_name, scanner_version,
              ocsf_schema_version, account_id, account_source, observed_from, observed_at,
              finding_count, passed_count, failed_count, muted_count, insufficient_evidence_count,
              imported_by_member_id, imported_at)
         VALUES ($1, repeat('1', 64), 1024, 'scan1.json', '5.53.0', '1.5.0', '111122223333',
                 'prowler_settings', '2026-01-12T00:00:00Z'::timestamptz, $2::text::timestamptz,
                 2, 0, 2, 0, 0, 'operator', '2026-01-12T02:00:00Z'::timestamptz)
         RETURNING id",
    )
    .bind(&ws)
    .bind(PROWLER_SCAN1_AT)
    .fetch_one(&pool)
    .await
    .unwrap();

    let scan2_id: i64 = sqlx::query_scalar(
        "INSERT INTO prowler_scan_imports
             (workspace_id, source_sha256, source_size_bytes, file_name, scanner_version,
              ocsf_schema_version, account_id, account_source, observed_from, observed_at,
              finding_count, passed_count, failed_count, muted_count, insufficient_evidence_count,
              imported_by_member_id, imported_at)
         VALUES ($1, repeat('2', 64), 1024, 'scan2.json', '5.53.0', '1.5.0', '111122223333',
                 'prowler_settings', '2026-01-18T00:00:00Z'::timestamptz, '2026-01-18T01:00:00Z'::timestamptz,
                 1, 0, 1, 0, 0, 'operator', '2026-01-18T02:00:00Z'::timestamptz)
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();

    for (scan_id, idx, uid, check_code, service, resource_id, title, observed_at, check_id) in [
        (
            scan1_id,
            0,
            "uid-1a",
            "s3_bucket_public_access",
            "s3",
            "arn:aws:s3:::bucket-a",
            "S3 public access scan1",
            PROWLER_SCAN1_AT,
            "prw-s1-f1",
        ),
        (
            scan1_id,
            1,
            "uid-1b",
            "iam_root_mfa",
            "iam",
            "arn:aws:iam::111122223333:root",
            "IAM root MFA scan1",
            PROWLER_SCAN1_AT,
            "prw-s1-f2",
        ),
        (
            scan2_id,
            0,
            "uid-2a",
            "s3_bucket_public_access",
            "s3",
            "arn:aws:s3:::bucket-a",
            "S3 public access scan2",
            TIE_AT,
            "prw-s2-f1",
        ),
    ] {
        sqlx::query(
            "INSERT INTO prowler_scan_findings
                 (workspace_id, scan_id, finding_index, finding_uid, prowler_check_id, region,
                  service, resource_id, check_title, observed_at, raw_status_code,
                  scanner_suppressed, suppression_note, reported_verdict, check_id)
             VALUES ($1, $2, $3, $4, $5, 'us-east-1', $6, $7, $8, $9::text::timestamptz,
                     'FAIL', false, NULL, 'fail', $10)",
        )
        .bind(&ws)
        .bind(scan_id)
        .bind(idx)
        .bind(uid)
        .bind(check_code)
        .bind(service)
        .bind(resource_id)
        .bind(title)
        .bind(observed_at)
        .bind(check_id)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Mark iam_root_mfa not_assessed in latest scan (scan2) so prw-s1-f2 becomes superseded by scope.
    sqlx::query(
        "INSERT INTO prowler_scan_scope_assessments
             (workspace_id, scan_id, item_kind, item_key, assessment_state, verdict,
              finding_count, passed_count, failed_count, muted_count, insufficient_evidence_count)
         VALUES ($1, $2, 'check', 'iam_root_mfa', 'not_assessed', NULL, 0, 0, 0, 0, 0)",
    )
    .bind(&ws)
    .bind(scan2_id)
    .execute(&pool)
    .await
    .unwrap();

    // Active approved exception on prw-s2-f1 -> exceptionActive = true, effectiveVerdict = "excepted".
    let receipt_digest = format!("sha256:{}", "a".repeat(64));
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'prw-s2-f1', $2, '{}'::jsonb)",
    )
    .bind(&ws)
    .bind(&receipt_digest)
    .execute(&pool)
    .await
    .unwrap();
    let exception_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
             (workspace_id, check_id, evidence_revision_digest, owner_member_id, reason,
              expires_at, proposed_by_member_id, request_id)
         VALUES ($1, 'prw-s2-f1', $2, 'operator', 'Compensating WAF in place',
                 '2099-01-01T00:00:00Z'::timestamptz, 'operator', 'exc-prop-1')
         RETURNING id",
    )
    .bind(&ws)
    .bind(&receipt_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
             (workspace_id, check_id, exception_id, decision, reason, decided_by_member_id, request_id)
         VALUES ($1, 'prw-s2-f1', $2, 'approved', 'Approved by risk owner', 'operator', 'exc-dec-1')",
    )
    .bind(&ws)
    .bind(exception_id)
    .execute(&pool)
    .await
    .unwrap();

    // 3. Control with revision 1 + revision 2 (revised control title).
    let control_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
             (workspace_id, title, objective, scope, owner_member_id, applicability,
              next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Original Control Title', 'Objective', 'Scope', 'operator',
                 'applicable', DATE '2027-01-01', 'operator', 'ctrl-1')
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         VALUES ($1, $2, 2, jsonb_build_object('title', 'Revised Access Control Title'),
                 'operator', 'ctrl-rev-2')",
    )
    .bind(&ws)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();

    // 4. Legacy control_prowler_evidence on revised control (stale freshness > 24h).
    let prowler_ev_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_prowler_evidence
             (workspace_id, control_id, control_revision, scanner_version, account_id, check_id,
              resource_id, observed_at, source_digest, reported_verdict, reported_coverage,
              submitted_by_member_id, recorded_at, request_id)
         VALUES ($1, $2, 2, '5.53.0', '111122223333', 's3_account_level_public_access_blocks',
                 'arn:aws:s3:us-east-1:111122223333:account', '2026-01-13T00:00:00Z'::timestamptz,
                 'sha256:' || repeat('4', 64), 'pass', 'complete', 'operator',
                 '2026-01-15T00:00:00Z'::timestamptz, 'prw-legacy-1')
         RETURNING id",
    )
    .bind(&ws)
    .bind(control_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // 5. External reports: custodian-backed + file-backed (document_reference IS NULL, file_id IS NOT NULL).
    let finding_id: String = sqlx::query_scalar(
        "INSERT INTO external_findings
             (workspace_id, id, created_by_member_id, request_id, title, scope,
              tester_member_id, remediation_owner_member_id)
         VALUES ($1, 'finding-1', 'operator', 'find-1', 'Annual Penetration Test', 'External API',
                 'tester', 'operator')
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_finding_reports
             (workspace_id, finding_id, id, revision_number, recorded_by_member_id, request_id,
              assessed_on, recorded_at, document_reference, document_digest, summary, outcome)
         VALUES ($1, $2, 'rep-custodian', 1, 'tester', 'rep-1', DATE '2026-01-15',
                 $3::text::timestamptz, 'PENTEST-2026-01.pdf', 'sha256:' || repeat('5', 64),
                 'Initial report summary', 'finding_confirmed')",
    )
    .bind(&ws)
    .bind(&finding_id)
    .bind(TIE_AT)
    .execute(&pool)
    .await
    .unwrap();
    let report_file_id: i64 = sqlx::query_scalar(
        "INSERT INTO external_finding_report_files
             (workspace_id, finding_id, content_digest, size_bytes, content_type, file_name,
              uploaded_by_member_id, request_id)
         VALUES ($1, $2, repeat('6', 64), 2048, 'application/pdf', 'retest-report.pdf',
                 'tester', 'rep-file-1')
         RETURNING id",
    )
    .bind(&ws)
    .bind(&finding_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_finding_reports
             (workspace_id, finding_id, id, revision_number, recorded_by_member_id, request_id,
              assessed_on, recorded_at, document_reference, file_id, document_digest, summary, outcome)
         VALUES ($1, $2, 'rep-file', 2, 'tester', 'rep-2', DATE '2026-01-16',
                 '2026-01-16T00:00:00Z'::timestamptz, NULL, $3, 'sha256:' || repeat('6', 64),
                 'Retest verified fixed', 'resolved')",
    )
    .bind(&ws)
    .bind(&finding_id)
    .bind(report_file_id)
    .execute(&pool)
    .await
    .unwrap();

    // 6. Manual evidence on revised control.
    sqlx::query(
        "INSERT INTO control_manual_evidence
             (workspace_id, control_id, control_revision, title, document_reference,
              document_digest, evidence_on, recorded_at, submitted_by_member_id, request_id)
         VALUES ($1, $2, 2, 'Manual access attestation', 'ATTEST-2026.pdf',
                 'sha256:' || repeat('7', 64), DATE '2026-01-14',
                 '2026-01-14T10:00:00Z'::timestamptz, 'operator', 'man-1')",
    )
    .bind(&ws)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();

    // 7. Document versions: v1 uploaded through API token (older -> newerVersionExists=true) on rev 2,
    //    and v2 uploaded by member (latest -> newerVersionExists=false, no uploadedThrough) on rev 1.
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'SOC 2 Evidence Pack', 'internal', 'operator', 'operator', 'doc-1')
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    let v1_digest = "8".repeat(64);
    let v2_digest = "9".repeat(64);
    sqlx::query(
        "INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, api_token_id, request_id)
         VALUES ($1, $2, 1, $3, 512, 'application/pdf', 'token-upload-v1.pdf', 'operator', $4, 'ver-1'),
                ($1, $2, 2, $5, 640, 'application/pdf', 'member-upload-v2.pdf', 'operator', NULL, 'ver-2')",
    )
    .bind(&ws)
    .bind(doc_id)
    .bind(&v1_digest)
    .bind(token_id)
    .bind(&v2_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_document_pins
             (workspace_id, control_id, control_revision, document_id, document_version,
              content_digest, evidence_on, pinned_by_member_id, pinned_at, request_id)
         VALUES ($1, $2, 2, $3, 1, $4, DATE '2026-01-14', 'operator',
                 '2026-01-14T11:00:00Z'::timestamptz, 'pin-1'),
                ($1, $2, 1, $3, 2, $5, DATE '2026-01-14', 'operator',
                 '2026-01-14T12:00:00Z'::timestamptz, 'pin-2')",
    )
    .bind(&ws)
    .bind(control_id)
    .bind(doc_id)
    .bind(&v1_digest)
    .bind(&v2_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 8. Policies: one published (included) and one unpublished draft (excluded).
    let pub_policy_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id, created_by_member_id, owner_member_id, request_id)
         VALUES ($1, 'operator', 'operator', 'pol-pub')
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions
             (workspace_id, policy_id, revision, title, content, created_by_member_id)
         VALUES ($1, $2, 1, 'Published Information Security Policy', 'Policy text', 'operator')",
    )
    .bind(&ws)
    .bind(pub_policy_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_reviews
             (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
         VALUES ($1, $2, 1, 'approved', 'Reviewed', 'operator', 'pol-rev-1')",
    )
    .bind(&ws)
    .bind(pub_policy_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_publications
             (workspace_id, policy_id, revision, published_at, published_by_member_id,
              effective_from, request_id)
         VALUES ($1, $2, 1, $3::text::timestamptz, 'operator', DATE '2026-01-01', 'pol-pub-1')",
    )
    .bind(&ws)
    .bind(pub_policy_id)
    .bind(TIE_AT)
    .execute(&pool)
    .await
    .unwrap();

    let draft_policy_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id, created_by_member_id, owner_member_id, request_id)
         VALUES ($1, 'operator', 'operator', 'pol-draft')
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions
             (workspace_id, policy_id, revision, title, content, created_by_member_id)
         VALUES ($1, $2, 1, 'Unpublished Draft Policy', 'Draft text', 'operator')",
    )
    .bind(&ws)
    .bind(draft_policy_id)
    .execute(&pool)
    .await
    .unwrap();

    // 9. Program risk.
    sqlx::query(
        "INSERT INTO program_risks
             (workspace_id, title, risk_statement, owner_member_id, likelihood, impact,
              treatment_strategy, treatment_rationale, created_at, created_by_member_id, request_id)
         VALUES ($1, 'Third-party outage risk', 'Vendor downtime impact', 'operator',
                 'medium', 'high', 'mitigate', 'Multi-region failover',
                 '2026-01-14T13:00:00Z'::timestamptz, 'operator', 'risk-1')",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();

    // 10. Internal audit.
    let audit_id: i64 = sqlx::query_scalar(
        "INSERT INTO internal_audits (workspace_id, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'operator', 'ia-1', decode(repeat('11', 32), 'hex'))
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO internal_audit_revisions
             (workspace_id, audit_id, revision, title, scope, criteria, planned_date, status,
              auditor_name, independence_note, revised_by_member_id, revised_at, request_id, request_digest)
         VALUES ($1, $2, 1, 'Q1 ISO Internal Audit', 'Cloud infrastructure', 'ISO 27001',
                 DATE '2026-02-01', 'planned', 'External Auditor', 'Independent', 'operator',
                 '2026-01-14T14:00:00Z'::timestamptz, 'ia-rev-1', decode(repeat('12', 32), 'hex'))",
    )
    .bind(&ws)
    .bind(audit_id)
    .execute(&pool)
    .await
    .unwrap();

    // 11. Management review.
    let review_id: i64 = sqlx::query_scalar(
        "INSERT INTO management_reviews (workspace_id, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'operator', 'mr-1', decode(repeat('21', 32), 'hex'))
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO management_review_revisions
             (workspace_id, review_id, revision, title, review_date, status, attendees, inputs,
              revised_by_member_id, revised_at, request_id, request_digest)
         VALUES ($1, $2, 1, 'Q1 Leadership Review', DATE '2026-01-14', 'draft', '[]'::jsonb,
                 '[]'::jsonb, 'operator', '2026-01-14T15:00:00Z'::timestamptz, 'mr-rev-1',
                 decode(repeat('22', 32), 'hex'))",
    )
    .bind(&ws)
    .bind(review_id)
    .execute(&pool)
    .await
    .unwrap();

    // 12. Nonconformity.
    let nc_id: i64 = sqlx::query_scalar(
        "INSERT INTO nonconformities
             (workspace_id, source_kind, discovered_on, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'incident', DATE '2026-01-11', 'operator', 'nc-1', decode(repeat('31', 32), 'hex'))
         RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
             (workspace_id, nonconformity_id, revision, title, description, severity,
              owner_member_id, due_on, status, revised_by_member_id, revised_at, request_id, request_digest)
         VALUES ($1, $2, 1, 'Missing access log retention', 'Retention dropped below 90 days',
                 'high', 'operator', DATE '2026-02-15', 'open', 'operator',
                 $3::text::timestamptz, 'nc-rev-1', decode(repeat('32', 32), 'hex'))",
    )
    .bind(&ws)
    .bind(nc_id)
    .bind(ONE_US_BEFORE_TIE)
    .execute(&pool)
    .await
    .unwrap();

    // 13. Applicability statements: one complete (1 entry, included) and one empty (0 entries, excluded).
    let stmt_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_at, created_by_member_id, request_id)
         VALUES ($1, '2026 Statement of Applicability', $2::text::timestamptz, 'operator', 'stmt-1')
         RETURNING id",
    )
    .bind(&ws)
    .bind(LATER)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_entries
             (workspace_id, statement_id, control_id, control_revision)
         VALUES ($1, $2, $3, 2)",
    )
    .bind(&ws)
    .bind(stmt_id)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_at, created_by_member_id, request_id)
         VALUES ($1, 'Empty Statement', $2::text::timestamptz, 'operator', 'stmt-empty')",
    )
    .bind(&ws)
    .bind(LATER)
    .execute(&pool)
    .await
    .unwrap();

    // 14. Workspace B matching record to verify strict workspace isolation.
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'foreign-chk', 'Self-reported backup check 100%_needle', 'Foreign',
                 'foreign/repo', $2::text::timestamptz, 'failed', 'Fixture')",
    )
    .bind(&other_ws)
    .bind(LATER)
    .execute(&pool)
    .await
    .unwrap();

    // A. Unfiltered listing returns all 18 eligible items (no draft policy, no empty statement,
    //    no workspace B leak, and #330 prowler findings NOT duplicated as check).
    let (status, all_page) = call(&app, &format!("{CANDIDATES}?limit=100"), &op, None).await;
    assert_eq!(status, StatusCode::OK, "{all_page}");
    let all_items = all_page["items"].as_array().unwrap();
    assert_eq!(all_items.len(), 19, "{all_page}");
    assert!(all_page["nextCursor"].is_null());
    assert!(
        all_items
            .iter()
            .all(|item| item["title"] != "Unpublished Draft Policy")
    );
    assert!(
        all_items
            .iter()
            .all(|item| item["title"] != "Empty Statement")
    );
    assert!(all_items.iter().all(|item| item["key"] != "foreign-chk"));

    // Verify strict (sortAt DESC, detail.kind ASC, key ASC) order on unfiltered response.
    for pair in all_items.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        let a_at = chrono::DateTime::parse_from_rfc3339(a["sortAt"].as_str().unwrap()).unwrap();
        let b_at = chrono::DateTime::parse_from_rfc3339(b["sortAt"].as_str().unwrap()).unwrap();
        let a_kind = a["detail"]["kind"].as_str().unwrap();
        let b_kind = b["detail"]["kind"].as_str().unwrap();
        let a_key = a["key"].as_str().unwrap();
        let b_key = b["key"].as_str().unwrap();
        assert!(
            a_at > b_at || (a_at == b_at && (a_kind, a_key) < (b_kind, b_key)),
            "out of order: {a} before {b}"
        );
    }

    // B. Per-kind filters return ONLY that kind; `kind=prowler` returns BOTH prowler_finding & prowler_evidence.
    for (filter, expected_kinds, expected_count) in [
        ("check", vec!["check"], 3usize),
        ("report", vec!["report"], 2),
        ("manual_evidence", vec!["manual_evidence"], 1),
        ("document_version", vec!["document_version"], 2),
        ("control", vec!["control"], 1),
        ("prowler", vec!["prowler_finding", "prowler_evidence"], 4),
        ("policy", vec!["policy"], 1),
        ("risk", vec!["risk"], 1),
        ("internal_audit", vec!["internal_audit"], 1),
        ("management_review", vec!["management_review"], 1),
        ("nonconformity", vec!["nonconformity"], 1),
        (
            "applicability_statement",
            vec!["applicability_statement"],
            1,
        ),
    ] {
        let (status, page) = call(&app, &format!("{CANDIDATES}?kind={filter}"), &op, None).await;
        assert_eq!(status, StatusCode::OK, "kind={filter}: {page}");
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), expected_count, "kind={filter}: {page}");
        for item in items {
            let kind = item["detail"]["kind"].as_str().unwrap();
            assert!(
                expected_kinds.contains(&kind),
                "kind={filter} returned unexpected item kind {kind}"
            );
        }
    }

    // Verify rich detail payloads on special records:
    // - Self-reported check + GitHub provider check + no Prowler finding duplication.
    let (_, checks_page) = call(&app, &format!("{CANDIDATES}?kind=check"), &op, None).await;
    let check_items = checks_page["items"].as_array().unwrap();
    let self_rep = check_items
        .iter()
        .find(|item| item["key"] == "chk-pass")
        .unwrap();
    assert_eq!(
        self_rep["detail"]["selfReported"]["ruleId"],
        "backup.verify"
    );
    assert_eq!(
        self_rep["detail"]["selfReported"]["tokenName"],
        "ci-uploader"
    );
    assert!(self_rep["detail"].get("provider").is_none());
    let gh_chk = check_items
        .iter()
        .find(|item| item["key"] == "chk-fail")
        .unwrap();
    assert_eq!(gh_chk["detail"]["provider"], "github");
    assert!(gh_chk["detail"].get("selfReported").is_none());

    // - File-backed report omits documentReference and includes fileName; custodian omits fileName.
    let (_, reports_page) = call(&app, &format!("{CANDIDATES}?kind=report"), &op, None).await;
    let report_items = reports_page["items"].as_array().unwrap();
    let file_rep = report_items
        .iter()
        .find(|item| item["detail"]["reportId"] == "rep-file")
        .unwrap();
    assert_eq!(file_rep["detail"]["fileName"], "retest-report.pdf");
    assert!(file_rep["detail"].get("documentReference").is_none());
    assert_eq!(file_rep["detail"]["outcome"], "resolved");
    let cust_rep = report_items
        .iter()
        .find(|item| item["detail"]["reportId"] == "rep-custodian")
        .unwrap();
    assert_eq!(
        cust_rep["detail"]["documentReference"],
        "PENTEST-2026-01.pdf"
    );
    assert!(cust_rep["detail"].get("fileName").is_none());

    // - Document versions: token upload vs member upload, newerVersionExists, revised control title.
    let (_, docs_page) = call(
        &app,
        &format!("{CANDIDATES}?kind=document_version"),
        &op,
        None,
    )
    .await;
    let doc_items = docs_page["items"].as_array().unwrap();
    let v1_item = doc_items
        .iter()
        .find(|item| item["detail"]["version"] == 1)
        .unwrap();
    assert_eq!(v1_item["detail"]["uploadedThrough"], "ci-uploader");
    assert_eq!(v1_item["detail"]["newerVersionExists"], true);
    assert_eq!(
        v1_item["detail"]["controlTitle"],
        "Revised Access Control Title"
    );
    let v2_item = doc_items
        .iter()
        .find(|item| item["detail"]["version"] == 2)
        .unwrap();
    assert!(v2_item["detail"].get("uploadedThrough").is_none());
    assert_eq!(v2_item["detail"]["newerVersionExists"], false);
    assert_eq!(v2_item["detail"]["controlTitle"], "Original Control Title");

    // - Prowler findings (supersession + exceptionActive + effectiveVerdict) and legacy Prowler evidence.
    let (_, prowler_page) = call(&app, &format!("{CANDIDATES}?kind=prowler"), &op, None).await;
    let prowler_items = prowler_page["items"].as_array().unwrap();
    let s2_f1 = prowler_items
        .iter()
        .find(|item| item["key"] == "prw-s2-f1")
        .unwrap();
    assert_eq!(s2_f1["detail"]["superseded"], false);
    assert_eq!(s2_f1["detail"]["exceptionActive"], true);
    assert_eq!(s2_f1["detail"]["effectiveVerdict"], "excepted");
    let s1_f1 = prowler_items
        .iter()
        .find(|item| item["key"] == "prw-s1-f1")
        .unwrap();
    assert_eq!(s1_f1["detail"]["superseded"], true);
    assert_eq!(s1_f1["detail"]["exceptionActive"], false);
    assert_eq!(s1_f1["detail"]["effectiveVerdict"], "failed");
    let s1_f2 = prowler_items
        .iter()
        .find(|item| item["key"] == "prw-s1-f2")
        .unwrap();
    assert_eq!(s1_f2["detail"]["superseded"], true);
    let legacy = prowler_items
        .iter()
        .find(|item| item["detail"]["kind"] == "prowler_evidence")
        .unwrap();
    assert_eq!(legacy["title"], format!("Prowler result {prowler_ev_id}"));
    assert_eq!(
        legacy["detail"]["controlTitle"],
        "Revised Access Control Title"
    );
    assert_eq!(legacy["detail"]["freshnessAtImport"], "stale");

    // - Manual evidence, policy, risk, governance records, and applicability statement details.
    let manual = all_items
        .iter()
        .find(|item| item["detail"]["kind"] == "manual_evidence")
        .unwrap();
    assert_eq!(
        manual["detail"]["controlTitle"],
        "Revised Access Control Title"
    );
    assert_eq!(manual["detail"]["documentReference"], "ATTEST-2026.pdf");

    let policy = all_items
        .iter()
        .find(|item| item["detail"]["kind"] == "policy")
        .unwrap();
    assert_eq!(policy["detail"]["latestPublishedRevision"], 1);
    assert_eq!(policy["detail"]["effectiveFrom"], "2026-01-01");
    assert!(policy["detail"]["retiredAt"].is_null());

    let risk = all_items
        .iter()
        .find(|item| item["detail"]["kind"] == "risk")
        .unwrap();
    assert_eq!(risk["detail"]["revision"], 1);
    assert_eq!(risk["detail"]["likelihood"], "medium");
    assert_eq!(risk["detail"]["impact"], "high");
    assert_eq!(risk["detail"]["treatmentStrategy"], "mitigate");

    let audit = all_items
        .iter()
        .find(|item| item["detail"]["kind"] == "internal_audit")
        .unwrap();
    assert_eq!(audit["detail"]["status"], "planned");
    assert_eq!(audit["detail"]["plannedDate"], "2026-02-01");
    assert!(audit["detail"]["auditDate"].is_null());

    let review = all_items
        .iter()
        .find(|item| item["detail"]["kind"] == "management_review")
        .unwrap();
    assert_eq!(review["detail"]["status"], "draft");
    assert_eq!(review["detail"]["reviewDate"], "2026-01-14");

    let nc = all_items
        .iter()
        .find(|item| item["detail"]["kind"] == "nonconformity")
        .unwrap();
    assert_eq!(nc["detail"]["status"], "open");
    assert_eq!(nc["detail"]["severity"], "high");
    assert_eq!(nc["detail"]["discoveredOn"], "2026-01-11");
    assert_eq!(nc["detail"]["dueOn"], "2026-02-15");

    let stmt = all_items
        .iter()
        .find(|item| item["detail"]["kind"] == "applicability_statement")
        .unwrap();
    assert_eq!(stmt["detail"]["entryCount"], 1);

    // C. Search matches case-insensitively and treats % and _ literally (no LIKE wildcarding).
    let (status, literal_search) = call(
        &app,
        &format!("{CANDIDATES}?search=100%25_NEEDLE"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{literal_search}");
    let literal_keys: Vec<&str> = literal_search["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["key"].as_str().unwrap())
        .collect();
    assert_eq!(literal_keys, vec!["chk-pass"]);

    // Search matches file name on report, revised control title on manual/doc/prowler_evidence, and repository.
    let (_, by_file) = call(
        &app,
        &format!("{CANDIDATES}?search=retest-report.pdf"),
        &op,
        None,
    )
    .await;
    assert_eq!(by_file["items"].as_array().unwrap().len(), 1);
    assert_eq!(by_file["items"][0]["detail"]["reportId"], "rep-file");

    let (_, by_ctrl_title) = call(
        &app,
        &format!("{CANDIDATES}?search=revised%20access%20control"),
        &op,
        None,
    )
    .await;
    let ctrl_kinds: BTreeSet<&str> = by_ctrl_title["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["detail"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        ctrl_kinds,
        BTreeSet::from([
            "control",
            "manual_evidence",
            "document_version",
            "prowler_evidence"
        ])
    );

    // Legacy prowler_evidence matches its returned title (`Prowler result <id>`) case-insensitively.
    let (status, by_prowler_title) = call(
        &app,
        &format!(
            "{CANDIDATES}?search={}",
            encode_query_component(&format!("Prowler result {prowler_ev_id}"))
        ),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_prowler_title}");
    let by_prowler_items = by_prowler_title["items"].as_array().unwrap();
    assert_eq!(by_prowler_items.len(), 1, "{by_prowler_title}");
    assert_eq!(by_prowler_items[0]["detail"]["kind"], "prowler_evidence");
    let prowler_ev_id_str = prowler_ev_id.to_string();
    assert_eq!(
        by_prowler_items[0]["detail"]["prowlerEvidenceId"],
        prowler_ev_id_str.as_str()
    );

    let (status, by_prowler_prefix) = call(
        &app,
        &format!("{CANDIDATES}?search=prowler%20result"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_prowler_prefix}");
    assert!(
        by_prowler_prefix["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["detail"]["kind"] == "prowler_evidence"
                    && item["detail"]["prowlerEvidenceId"] == prowler_ev_id_str.as_str()
            }),
        "expected legacy prowler_evidence in {by_prowler_prefix}"
    );

    // Every seeded candidate's own returned title matches when searched.
    for expected in all_items {
        let expected_title = expected["title"].as_str().unwrap();
        let expected_kind = expected["detail"]["kind"].as_str().unwrap();
        let expected_key = expected["key"].as_str().unwrap();
        let (status, by_title) = call(
            &app,
            &format!(
                "{CANDIDATES}?limit=100&search={}",
                encode_query_component(expected_title)
            ),
            &op,
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "title search {expected_title:?}: {by_title}"
        );
        assert!(
            by_title["items"].as_array().unwrap().iter().any(|item| {
                item["detail"]["kind"] == expected_kind && item["key"] == expected_key
            }),
            "searching returned title {expected_title:?} missed ({expected_kind}, {expected_key}): {by_title}"
        );
    }

    // D. Result filter keeps only failed check-backed kinds and excludes non-check kinds.
    let (status, failed_only) = call(&app, &format!("{CANDIDATES}?result=failed"), &op, None).await;
    assert_eq!(status, StatusCode::OK, "{failed_only}");
    let failed_keys: BTreeSet<&str> = failed_only["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        failed_keys,
        BTreeSet::from(["chk-fail", "prw-s1-f1", "prw-s1-f2", "prw-s2-f1"])
    );

    // Result filter on legacy prowler_evidence maps pass -> passed.
    let (status, passed_prowler) = call(
        &app,
        &format!("{CANDIDATES}?kind=prowler&result=passed"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{passed_prowler}");
    assert_eq!(passed_prowler["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        passed_prowler["items"][0]["detail"]["kind"],
        "prowler_evidence"
    );

    // E. Empty-branch short-circuit returns 200 empty page (never 500), and DEMO_WORKSPACE is
    //    refused with 404 by the shared route guard (matching every private engagement route).
    for empty_query in [
        "kind=policy&result=failed",
        "kind=risk,applicability_statement&result=passed",
    ] {
        let (status, empty_combo) =
            call(&app, &format!("{CANDIDATES}?{empty_query}"), &op, None).await;
        assert_eq!(status, StatusCode::OK, "{empty_query}: {empty_combo}");
        assert_eq!(empty_combo["items"], json!([]));
        assert!(empty_combo["nextCursor"].is_null());
    }

    let hidden = (StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    assert_eq!(
        call(&app, &format!("{CANDIDATES}?kind=prowler"), &demo_op, None).await,
        hidden
    );
    assert_eq!(call(&app, CANDIDATES, &demo_op, None).await, hidden);

    // F. Keyset pagination with limit=2 across ties on TIE_AT walks all 18 items with zero duplicates or gaps.
    let mut paged: Vec<(String, String)> = Vec::new();
    let mut cursor: Option<(String, String, String)> = None;
    let mut pages = 0usize;
    loop {
        let uri = match &cursor {
            Some((sort_at, kind, key)) => format!(
                "{CANDIDATES}?limit=2&afterSortAt={}&afterKind={}&afterKey={}",
                encode_query_component(sort_at),
                encode_query_component(kind),
                encode_query_component(key),
            ),
            None => format!("{CANDIDATES}?limit=2"),
        };
        let (status, page) = call(&app, &uri, &op, None).await;
        assert_eq!(status, StatusCode::OK, "page {pages}: {page}");
        pages += 1;
        for item in page["items"].as_array().unwrap() {
            paged.push((
                item["detail"]["kind"].as_str().unwrap().to_owned(),
                item["key"].as_str().unwrap().to_owned(),
            ));
        }
        if page["nextCursor"].is_null() {
            break;
        }
        cursor = Some((
            page["nextCursor"]["sortAt"].as_str().unwrap().to_owned(),
            page["nextCursor"]["kind"].as_str().unwrap().to_owned(),
            page["nextCursor"]["key"].as_str().unwrap().to_owned(),
        ));
    }
    let expected_order: Vec<(String, String)> = all_items
        .iter()
        .map(|item| {
            (
                item["detail"]["kind"].as_str().unwrap().to_owned(),
                item["key"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(pages, 10);
    assert_eq!(paged, expected_order);

    // Keyset pagination with limit=1 crosses every consecutive boundary: 1 us timestamp steps,
    // same-timestamp same-kind ties, and same-timestamp cross-kind ties, with zero skips/duplicates.
    let mut paged_by_1: Vec<(String, String)> = Vec::new();
    let mut seen_by_1: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cursor_1: Option<(String, String, String)> = None;
    let mut prev_item: Option<(chrono::DateTime<chrono::FixedOffset>, String)> = None;
    let mut crossed_one_microsecond = false;
    let mut crossed_same_kind_tie = false;
    let mut crossed_cross_kind_tie = false;
    let mut pages_1 = 0usize;
    loop {
        let uri = match &cursor_1 {
            Some((sort_at, kind, key)) => format!(
                "{CANDIDATES}?limit=1&afterSortAt={}&afterKind={}&afterKey={}",
                encode_query_component(sort_at),
                encode_query_component(kind),
                encode_query_component(key),
            ),
            None => format!("{CANDIDATES}?limit=1"),
        };
        let (status, page) = call(&app, &uri, &op, None).await;
        assert_eq!(status, StatusCode::OK, "limit=1 page {pages_1}: {page}");
        pages_1 += 1;
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "limit=1 page {pages_1}: {page}");
        let item = &items[0];
        let curr_at =
            chrono::DateTime::parse_from_rfc3339(item["sortAt"].as_str().unwrap()).unwrap();
        let curr_kind = item["detail"]["kind"].as_str().unwrap().to_owned();
        let curr_key = item["key"].as_str().unwrap().to_owned();
        if let Some((prev_at, prev_kind)) = &prev_item {
            if *prev_at - curr_at == chrono::Duration::microseconds(1) {
                crossed_one_microsecond = true;
            }
            if *prev_at == curr_at {
                if *prev_kind == curr_kind {
                    crossed_same_kind_tie = true;
                } else {
                    crossed_cross_kind_tie = true;
                }
            }
        }
        prev_item = Some((curr_at, curr_kind.clone()));
        assert!(
            seen_by_1.insert((curr_kind.clone(), curr_key.clone())),
            "duplicate candidate at limit=1 page {pages_1}: ({curr_kind}, {curr_key})"
        );
        paged_by_1.push((curr_kind, curr_key));
        if page["nextCursor"].is_null() {
            break;
        }
        cursor_1 = Some((
            page["nextCursor"]["sortAt"].as_str().unwrap().to_owned(),
            page["nextCursor"]["kind"].as_str().unwrap().to_owned(),
            page["nextCursor"]["key"].as_str().unwrap().to_owned(),
        ));
    }
    assert_eq!(pages_1, expected_order.len());
    assert_eq!(paged_by_1, expected_order);
    assert!(
        crossed_one_microsecond,
        "expected a page transition across a 1 microsecond timestamp difference"
    );
    assert!(
        crossed_same_kind_tie,
        "expected a page transition across a same-timestamp same-kind tie"
    );
    assert!(
        crossed_cross_kind_tie,
        "expected a page transition across a same-timestamp cross-kind tie"
    );

    // G. Workspace B sees only its own record.
    let (status, foreign_page) = call(&app, CANDIDATES, &foreign, None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_page}");
    assert_eq!(foreign_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(foreign_page["items"][0]["key"], "foreign-chk");

    // H. Invalid query parameters return 400.
    let bad_req = (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    for bad in [
        "limit=0",
        "limit=101",
        "search=%00",
        "kind=",
        "kind=check,",
        "kind=prowler_finding",
        "kind=unknown",
        "result=",
        "result=excepted",
        "afterSortAt=2026-01-15T12:00:00Z",
        "afterSortAt=2026-01-15T12:00:00Z&afterKind=check",
        "afterSortAt=2026-01-15T12:00:00.000000001Z&afterKind=check&afterKey=chk-1",
        "afterSortAt=2026-01-15T12:00:00Z&afterKind=prowler&afterKey=chk-1",
        "afterSortAt=2026-01-15T12:00:00Z&afterKind=check&afterKey=",
        "unknownParam=1",
    ] {
        assert_eq!(
            call(&app, &format!("{CANDIDATES}?{bad}"), &op, None).await,
            bad_req,
            "query {bad}"
        );
    }
}
