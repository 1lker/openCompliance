//! Field inventory for open-compliance-workspace-v1. No runtime entry point.
//! Every exported path is relative to the selected workspace. Rows outside
//! that path are always excluded (other workspace), even for shared objects.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Installation,
    Secret,
    SignIn,
    Operational,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class<T> {
    Export(T),
    Never(Reason),
    InstallationLevel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Root,
    Workspace,
    // Same-named columns on the child and parent, in foreign key order.
    Parent(&'static str, &'static [&'static str]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Portable,
    // Requires a typed projection (structured data, URLs or access-sensitive
    // values). Never copy the raw value or follow unchecked references.
    Project,
}

struct Table {
    name: &'static str,
    scope: Class<Owner>,
    fields: &'static [(Class<Field>, &'static [&'static str])],
}

mod v1;

fn sensitive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "sealed",
        "token",
        "hash",
        "secret",
        "password",
        "credential",
        "private_key",
        "checksum",
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "fingerprint",
        "digest",
    ]
    .iter()
    .any(|marker| name.contains(marker))
}

/// Called immediately after migration on the recovery test's empty source.
pub async fn assert_inventory(pool: &sqlx::PgPool) {
    // Include SQLx's ledger, domains (by declared type name), partitions and
    // even a zero-column table. Ordinary views are derived, never row sources.
    type Column = (String, Option<String>, Option<String>, Option<bool>);
    let columns: Vec<Column> = sqlx::query_as(
        "SELECT c.relname::text, a.attname::text, t.typname::text, a.attnotnull
         FROM pg_class c
         LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
         LEFT JOIN pg_type t ON t.oid=a.atttypid
         WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p','f','m')",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut schema = BTreeMap::new();
    for (table, name, ty, required) in columns {
        let fields = schema.entry(table).or_insert_with(BTreeMap::new);
        if let Some(name) = name {
            fields.insert(name, (ty.unwrap(), required.unwrap()));
        }
    }

    let mut inventory = BTreeMap::new();
    for table in v1::TABLES {
        assert!(
            inventory.insert(table.name, table).is_none(),
            "duplicate {}",
            table.name
        );
    }
    assert_eq!(inventory["workspaces"].scope, Class::Export(Owner::Root));
    for name in schema.keys() {
        assert!(
            inventory.contains_key(name.as_str()),
            "unclassified table {name}"
        );
    }

    assert_evidence_files_are_referenced(pool).await;

    for (&name, table) in &inventory {
        let mut remaining = schema
            .get(name)
            .unwrap_or_else(|| panic!("stale table {name}"))
            .clone();
        let mut exported = Vec::new();
        for &(class, fields) in table.fields {
            for &field in fields {
                let (ty, _) = remaining
                    .remove(field)
                    .unwrap_or_else(|| panic!("unknown or duplicate {name}.{field}"));
                if let Class::Export(_) = class {
                    let calendar = matches!(
                        (name, field),
                        ("member_notification_settings", "digest_cadence")
                            | (
                                "workspace_notification_settings",
                                "digest_hour_utc" | "weekly_digest_day"
                            )
                    );
                    assert!(
                        (calendar || !sensitive(field)) && !sensitive(&ty),
                        "sensitive {name}.{field} ({ty})"
                    );
                    exported.push(field);
                }
            }
        }
        assert!(remaining.is_empty(), "unclassified {name}: {remaining:?}");
        let Class::Export(owner) = table.scope else {
            assert!(exported.is_empty(), "export from excluded {name}");
            continue;
        };
        let key = match owner {
            Owner::Root => {
                assert_eq!(name, "workspaces");
                "id"
            }
            Owner::Workspace => "workspace_id",
            Owner::Parent(parent, keys) => {
                assert_parent_key(pool, name, parent, keys).await;
                for &field in keys {
                    let parent_exports_key =
                        inventory[parent].fields.iter().any(|(class, fields)| {
                            matches!(class, Class::Export(_)) && fields.contains(&field)
                        });
                    assert!(
                        parent_exports_key && exported.contains(&field) && schema[name][field].1,
                        "missing join key {name}.{field} to {parent}"
                    );
                }
                let mut ancestor = parent;
                let mut seen = vec![name];
                loop {
                    assert!(!seen.contains(&ancestor), "ownership cycle from {name}");
                    seen.push(ancestor);
                    match inventory[ancestor].scope {
                        Class::Export(Owner::Workspace | Owner::Root) => break,
                        Class::Export(Owner::Parent(next, _)) => ancestor = next,
                        _ => panic!("excluded ancestor of {name}"),
                    }
                }
                continue;
            }
        };
        assert!(
            exported.contains(&key) && schema[name][key].0 == "text" && schema[name][key].1,
            "missing workspace path for {name}"
        );
    }
}

/// Columns with a digest that keep no stored file of their own: a digest of a record, a request or a
/// file that was only read, or one of a document that its own record keeps.
const DIGESTS_WITHOUT_A_FILE: [&str; 70] = [
    "ai_assistant_write_receipts.key_digest",
    "ai_assistant_write_receipts.request_digest",
    "applicability_statement_receipt_links.evidence_revision_digest",
    "audit_engagement_checks.evidence_revision_digest",
    "audit_engagement_document_versions.content_digest",
    "audit_engagement_feedback.evidence_revision_digest",
    "audit_engagement_feedback.manual_document_digest",
    "audit_engagement_github_population.capture_digest",
    "audit_engagement_github_samples.evidence_revision_digest",
    "audit_engagement_policy_rosters.revision_digest",
    "audit_engagement_policy_rosters.roster_digest",
    "audit_engagement_policy_versions.revision_digest",
    "audit_engagement_population_draws.population_digest",
    "audit_engagement_populations.digest",
    "audit_handoff_exports.package_digest",
    "bitbucket_manual_evidence.digest",
    "change_import_batches.csv_digest",
    "check_drafts.evidence_revision_digest",
    "check_exception_coverage.covered_evidence_revision_digest",
    "check_exception_proposals.evidence_revision_digest",
    "check_exception_retests.evidence_revision_digest",
    "check_exception_retests.proof_evidence_revision_digest",
    "control_adoptions.request_digest",
    "control_document_pins.content_digest",
    "control_evidence_item_documents.content_digest",
    "control_evidence_links.evidence_revision_digest",
    "control_evidence_request_submissions.content_digest",
    "control_evidence_request_submissions.document_digest",
    "control_manual_evidence.document_digest",
    "control_prowler_evidence.source_digest",
    "dsr_erasure_retained_items.original_digest",
    "evidence_object_removals.digest",
    "evidence_redactions.evidence_revision_digest",
    "evidence_redactions.original_digest",
    "evidence_redactions.redacted_digest",
    "evidence_retention_tombstones.original_digest",
    "external_finding_reports.document_digest",
    "external_finding_reports.file_digest",
    "framework_editor_requests.digest",
    "framework_packs.content_digest",
    "framework_packs.move_digest",
    "installation_identity.source_backup_digest",
    "isms_register_approvals.content_digest",
    "iso27001_soa_versions.content_digest",
    "migration_imports.archive_digest",
    "migration_source_links.content_digest",
    "people_joins_screening_imports.source_sha256",
    "people_joins_training_imports.source_sha256",
    "policy_acknowledgement_assignments.revision_digest",
    "policy_acknowledgement_links.revision_digest",
    "policy_acknowledgements.acknowledged_revision_digest",
    "policy_distribution_recipients.acknowledged_revision_digest",
    "policy_distribution_rounds.revision_digest",
    "policy_pictures.digest",
    "processing_activity_exports.content_digest",
    "program_risk_assessment_snapshots.content_digest",
    "questionnaire_answer_imports.content_digest",
    "restore_drills.source_backup_digest",
    "review_dispositions.evidence_revision_digest",
    "review_evidence_receipts.capture_digest",
    "review_evidence_receipts.evidence_revision_digest",
    "review_follow_ups.evidence_revision_digest",
    "review_mutation_requests.evidence_revision_digest",
    "security_questionnaires.file_digest",
    "signing_confirmations.source_hash",
    "starter_control_updates.request_digest",
    "starter_risk_adoptions.request_digest",
    "trust_center_access_request_documents.content_digest",
    "trust_center_documents.content_digest",
    "vulnerability_import_batches.csv_digest",
];

/// A stored file is removed once `evidence_object_references` names no live record for it. A column
/// that keeps a file's digest and is missing there would lose its files.
async fn assert_evidence_files_are_referenced(pool: &sqlx::PgPool) {
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname || '.' || a.attname FROM pg_class c
         JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum > 0 AND NOT a.attisdropped
         WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p')
           AND a.atttypid='text'::regtype AND a.attname ~ '(digest|sha256|hash)$'
           AND NOT EXISTS (SELECT FROM pg_rewrite r JOIN pg_depend d
                           ON d.classid='pg_rewrite'::regclass AND d.objid=r.oid
                           WHERE r.ev_class='evidence_object_references'::regclass
                             AND d.refclassid='pg_class'::regclass AND d.refobjid=c.oid
                             AND d.refobjsubid=a.attnum)
         ORDER BY (c.relname || '.' || a.attname) COLLATE \"C\"",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        missing, DIGESTS_WITHOUT_A_FILE,
        "add a column that keeps a stored file's digest to the view evidence_object_references, or here if it keeps none"
    );
}

async fn assert_parent_key(pool: &sqlx::PgPool, name: &str, parent: &str, keys: &[&str]) {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_constraint f
         WHERE f.contype='f' AND f.convalidated
           AND f.conrelid=to_regclass('public.' || $1)
           AND f.confrelid=to_regclass('public.' || $2)
           AND ARRAY(SELECT a.attname::text FROM unnest(f.conkey) WITH ORDINALITY k(n,i)
                     JOIN pg_attribute a ON a.attrelid=f.conrelid AND a.attnum=k.n ORDER BY i)=$3
           AND ARRAY(SELECT a.attname::text FROM unnest(f.confkey) WITH ORDINALITY k(n,i)
                     JOIN pg_attribute a ON a.attrelid=f.confrelid AND a.attnum=k.n ORDER BY i)=$3)",
    )
    .bind(name)
    .bind(parent)
    .bind(keys)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(valid, "invalid parent key for {name}");
}
