-- Everyone who edited a Statement of Applicability draft, so none of them can approve it as an
-- independent approver. The version itself keeps only its creator and its latest editor.
CREATE TABLE iso27001_soa_draft_editors (
    workspace_id text NOT NULL,
    soa_version_id bigint NOT NULL,
    member_id text NOT NULL,
    first_edited_at timestamptz NOT NULL DEFAULT statement_timestamp()
        CHECK (isfinite(first_edited_at)),
    PRIMARY KEY (workspace_id, soa_version_id, member_id),
    FOREIGN KEY (workspace_id, soa_version_id)
        REFERENCES iso27001_soa_versions (workspace_id, id)
);

-- Drafts open at the upgrade keep the editors that Activity still names.
INSERT INTO iso27001_soa_draft_editors (workspace_id, soa_version_id, member_id, first_edited_at)
SELECT version.workspace_id, version.id, event.member_id, min(event.occurred_at)
FROM iso27001_soa_versions version
JOIN access_events event
  ON event.workspace_id = version.workspace_id
 AND event.kind = 'iso27001_soa_draft_updated'
 AND event.audit_item_id = version.id::text
WHERE version.status = 'draft' AND event.member_id IS NOT NULL
GROUP BY version.workspace_id, version.id, event.member_id;
