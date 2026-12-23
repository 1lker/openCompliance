-- The primary key of each table starts with the same columns in the same order.
DROP INDEX change_record_evidence_documents_by_change;
DROP INDEX internal_audit_findings_by_audit;
DROP INDEX management_review_actions_by_review;
DROP INDEX nonconformity_effectiveness_reviews_by_nonconformity;
-- The unique index `trust_center_document_downloads_bucket` starts with the same columns.
DROP INDEX trust_center_document_downloads_by_document;

-- The runs that recorded a check, which the primary key (run first) can only find by reading every
-- link of the workspace.
CREATE INDEX github_scheduled_check_run_checks_by_check
    ON github_scheduled_check_run_checks (workspace_id, check_id);
