//! Migration 0573 in the remediation upgrade fixture.
use super::*;

pub(super) async fn seed(f: &Fixture) {
    for sql in [
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         SELECT $1, id, id, 'private detail', 'app',
                CASE WHEN id = 'proof' THEN '2026-01-02' ELSE '2026-01-01' END::timestamptz,
                CASE WHEN id = 'proof' THEN 'passed' ELSE 'failed' END::check_status,
                'heroku-admins-mfa-or-sso'
         FROM unnest(ARRAY['held','selected','proven','proof','open']) AS id",
        "INSERT INTO connector_check_records
            (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
             coverage, coverage_reasons, record)
         SELECT workspace_id, id, 'heroku', rule, 'v1',
                CASE WHEN id = 'proof' THEN 'proven' ELSE id END, id, 'complete', '{}',
                jsonb_build_object('target', id)
         FROM checks WHERE workspace_id = $1 AND rule = 'heroku-admins-mfa-or-sso'",
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         SELECT workspace_id, check_id, check_id, 'policy', 'detail', now(), provider
         FROM connector_check_records WHERE workspace_id = $1 AND provider = 'heroku'",
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         SELECT workspace_id, check_id, 'sha256:' || repeat('a', 64), record
         FROM connector_check_records WHERE workspace_id = $1 AND provider = 'heroku'",
        "INSERT INTO evidence_legal_holds
            (workspace_id, evidence_class, record_id, title, reason, placed_by_member_id, request_id)
         VALUES ($1, 'connector_receipts', 'held', 'Hold', 'Investigation', 'operator', 'hold')",
        "INSERT INTO audit_engagements
            (workspace_id, id, title, period_from, period_until, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'audit', 'Audit', '2026-01-01', '2026-02-01', 'operator', 'audit', sha256('audit'))",
        "INSERT INTO audit_engagement_checks
            (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
         SELECT workspace_id, 'audit', check_id, evidence_revision_digest, '2026-01-01'
         FROM review_evidence_receipts WHERE workspace_id = $1 AND check_id = 'selected'",
        "INSERT INTO remediation_tasks
            (workspace_id, source_kind, source_id, failure_check_id, first_failure_check_id,
             owner_member_id, opened_by, assigned_by, severity, default_due_on, due_on)
         SELECT workspace_id, 'connector_check', connector_check_subject(workspace_id, id), id, id,
                'owner1', 'operator', 'operator', 'medium', current_date, current_date
         FROM checks WHERE workspace_id = $1 AND id IN ('open', 'proven')",
    ] {
        sqlx::query(sql).bind(&f.workspace).execute(&f.pool).await.unwrap();
    }
}

pub(super) async fn verify(f: &Fixture, operator: &str) {
    let w = &f.workspace;
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT c.id FROM checks c
         JOIN removed_connector_check_records r ON (r.workspace_id, r.check_id) = (c.workspace_id, c.id)
         JOIN review_evidence_receipts e ON (e.workspace_id, e.check_id) = (c.workspace_id, c.id)
         WHERE c.workspace_id = $1 AND r.provider = 'heroku' AND c.tombstoned_at IS NOT NULL
           AND NOT EXISTS (SELECT FROM connector_check_records WHERE workspace_id = $1 AND provider = 'heroku')
           AND EXISTS (SELECT FROM observations WHERE workspace_id = $1 AND check_id = c.id)
               = (c.id IN ('held','selected'))
           AND CASE WHEN c.id IN ('held','selected')
               THEN c.description = 'private detail' AND r.record->'record' = e.evidence
                    AND e.evidence->>'target' = c.id AND e.tombstoned_at IS NULL
               ELSE c.description <> 'private detail' AND r.record IS NULL AND e.tombstoned_at IS NOT NULL
                    AND e.evidence = jsonb_build_object('tombstoned', true, 'originalDigest', e.evidence_revision_digest)
               END
         ORDER BY c.id",
    ).bind(w).fetch_all(&f.pool).await.unwrap();
    assert_eq!(ids, ["held", "open", "proof", "proven", "selected"]);

    let proven: bool = sqlx::query_scalar(
        "SELECT t.proof_check_id = 'proof' AND t.verified_at = c.checked_at
         FROM remediation_tasks t JOIN checks c ON (c.workspace_id, c.id) = (t.workspace_id, t.proof_check_id)
         WHERE t.workspace_id = $1 AND t.failure_check_id = 'proven'",
    ).bind(w).fetch_one(&f.pool).await.unwrap();
    assert!(proven);
    let open: i64 = sqlx::query_scalar(
        "SELECT id FROM remediation_tasks WHERE workspace_id = $1 AND failure_check_id = 'open'
         AND proof_check_id IS NULL AND verified_at IS NULL",
    )
    .bind(w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let (status, closed) = f
        .call(
            &format!("/api/remediations/{open}/close"),
            operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Connector removed."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "closed_without_proof");

    sqlx::query("UPDATE checks SET retention_due_at = now() WHERE workspace_id = $1 AND id IN ('held','selected')")
        .bind(w).execute(&f.pool).await.unwrap();
    for (request, expected) in [
        ("protected", vec!["held", "selected"]),
        ("released", vec!["selected"]),
        ("completed", vec![]),
    ] {
        if request == "released" {
            sqlx::query("UPDATE evidence_legal_holds SET released_at = now(), released_by_member_id = 'operator',
                         release_reason = 'Finished' WHERE workspace_id = $1 AND record_id = 'held'")
                .bind(w).execute(&f.pool).await.unwrap();
        }
        if request == "completed" {
            sqlx::query("UPDATE audit_engagements SET completed_at = now(), completed_by_member_id = 'operator'
                         WHERE workspace_id = $1 AND id = 'audit'")
                .bind(w).execute(&f.pool).await.unwrap();
        }
        let (status, result) = f
            .call(
                "/api/retention/run",
                operator,
                Some(
                    json!({"workspaceId": w, "memberId": "operator", "requestId": request,
                        "evidenceClass": "connector_receipts", "reason": "Expire due receipts"}),
                ),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["heldCount"], expected.len(), "{result}");
        let kept: Vec<String> = sqlx::query_scalar(
            "SELECT check_id FROM removed_connector_check_records WHERE workspace_id = $1 AND record IS NOT NULL ORDER BY check_id",
        ).bind(w).fetch_all(&f.pool).await.unwrap();
        assert_eq!(kept, expected, "{result}");
    }
    let expired: Vec<String> = sqlx::query_scalar(
        "SELECT r.check_id FROM removed_connector_check_records r
         JOIN review_evidence_receipts e USING (workspace_id, check_id)
         JOIN evidence_retention_tombstones t ON t.workspace_id = r.workspace_id AND t.record_id = r.check_id
         WHERE r.workspace_id = $1 AND r.record IS NULL AND e.tombstoned_at IS NOT NULL
           AND t.original_digest = e.evidence_revision_digest
           AND NOT EXISTS (SELECT FROM observations WHERE workspace_id = $1 AND check_id = r.check_id)
         ORDER BY r.check_id",
    )
    .bind(w)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(expired, ["held", "selected"]);
}
