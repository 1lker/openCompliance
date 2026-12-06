//! Dry-run planner for CISO Assistant `backup-full` migrations.
//! Performs read-only workspace lookups (zero mutations) to classify every source record into:
//! preserved records, missing links, unsupported fields/files/entities, outside-period evidence,
//! and provenance-only (`no_inferred_pass`) items.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde_json::{Map, Value};
use sqlx::{FromRow, PgConnection};

use crate::{
    ApiFailure,
    access::{self, Member},
    control_register::CONTROL_OWNERS,
    evidence_documents::{
        self, Classification, ImportFileError, settings::DocumentLimits, unsafe_file_name_char,
    },
    evidence_store,
    framework_packs::{Origin, REQUIREMENT_IS_SECTION, catalogue},
};

use super::{
    archive::{AttachmentPayload, DjangoObject, ManifestEntry, ParsedArchive, truncate_chars},
    constants::{EXTERNAL_CODE_MAX, SOURCE_ID_MAX, TEXT_MAX, TITLE_MAX},
    html::{PolicyTextOutcome, convert_policy_html},
    types::{
        MigrationCounts, MigrationFindingCategory, MigrationFindingItem,
        MigrationObservationPeriod, MigrationPreviewPreservedItem, MigrationPreviewResponse,
        MigrationRecordAction, MigrationSourcePlatform, checked_inc,
    },
};

const KNOWN_MODELS: [&str; 16] = [
    "iam.user",
    "core.user",
    "core.folder",
    "core.framework",
    "core.requirementnode",
    "core.appliedcontrol",
    "core.policy",
    "core.evidence",
    "core.evidencerevision",
    "core.complianceassessment",
    "core.requirementassessment",
    "core.tasktemplate",
    "core.tasknode",
    "doc_management.documentcontainer",
    "doc_management.manageddocument",
    "doc_management.documentrevision",
];

/// Validated operator options shared between preview and confirm.
#[derive(Clone, Debug)]
pub struct MigrationOptions {
    pub source_platform: MigrationSourcePlatform,
    pub archive_file_name: Option<String>,
    pub observation_period: Option<MigrationObservationPeriod>,
    pub include_outside_period_evidence: bool,
    pub default_classification: Classification,
    pub default_next_review_on: NaiveDate,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct PackKey {
    pub(crate) origin: PackOriginKey,
    pub(crate) framework: String,
    pub(crate) edition: String,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum PackOriginKey {
    Shipped,
    Custom,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedControl {
    pub(crate) source_id: String,
    pub(crate) external_code: Option<String>,
    pub(crate) title: String,
    pub(crate) objective: String,
    pub(crate) scope: String,
    pub(crate) owner_member_id: String,
    pub(crate) excluded: bool,
    pub(crate) applicability_rationale: Option<String>,
    pub(crate) next_review_on: NaiveDate,
    pub(crate) existing_control_id: Option<i64>,
    pub(crate) source_metadata: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedEvidenceVersion {
    pub(crate) revision_source_id: String,
    pub(crate) source_version: String,
    pub(crate) file_name: String,
    pub(crate) content_type: String,
    pub(crate) content_digest: String,
    pub(crate) bytes: Vec<u8>,
    pub(crate) governing_date: NaiveDate,
    pub(crate) existing_version: Option<i32>,
    pub(crate) source_metadata: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedEvidenceDocument {
    pub(crate) source_id: String,
    pub(crate) title: String,
    pub(crate) owner_member_id: String,
    pub(crate) classification: Classification,
    pub(crate) existing_document_id: Option<i64>,
    pub(crate) versions: Vec<PlannedEvidenceVersion>,
    pub(crate) source_metadata: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedPin {
    pub(crate) source_id: String,
    pub(crate) control_source_id: String,
    pub(crate) evidence_source_id: String,
    pub(crate) content_digest: String,
    pub(crate) evidence_on: NaiveDate,
    pub(crate) label: String,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedPolicy {
    pub(crate) source_id: String,
    pub(crate) source_version: String,
    pub(crate) title: String,
    pub(crate) content: String,
    pub(crate) content_digest: String,
    pub(crate) owner_member_id: String,
    pub(crate) existing_policy_id: Option<i64>,
    pub(crate) source_metadata: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedRequirementMapping {
    pub(crate) source_id: String,
    pub(crate) control_source_id: String,
    pub(crate) pack: PackKey,
    pub(crate) identifier: String,
    pub(crate) label: String,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedPolicyControlLink {
    pub(crate) source_id: String,
    pub(crate) policy_source_id: String,
    pub(crate) control_source_id: String,
    pub(crate) label: String,
}

/// Complete dry-run plan used directly both to render preview responses and to execute imports.
#[derive(Clone, Debug)]
pub(crate) struct MigrationPlan {
    pub(crate) archive_digest: String,
    pub(crate) source_workspace_id: String,
    pub(crate) source_workspace_name: Option<String>,
    pub(crate) already_imported: bool,
    pub(crate) existing_import_id: Option<i64>,
    pub(crate) counts: MigrationCounts,
    pub(crate) preserved_records: Vec<MigrationPreviewPreservedItem>,
    pub(crate) missing_links: Vec<MigrationFindingItem>,
    pub(crate) unsupported_items: Vec<MigrationFindingItem>,
    pub(crate) outside_period_evidence: Vec<MigrationFindingItem>,
    pub(crate) provenance_only_items: Vec<MigrationFindingItem>,
    pub(crate) controls: Vec<PlannedControl>,
    pub(crate) evidence_documents: Vec<PlannedEvidenceDocument>,
    pub(crate) pins: Vec<PlannedPin>,
    pub(crate) policies: Vec<PlannedPolicy>,
    pub(crate) requirement_mappings: Vec<PlannedRequirementMapping>,
    pub(crate) policy_control_links: Vec<PlannedPolicyControlLink>,
}

impl MigrationPlan {
    pub(crate) fn into_preview_response(
        self,
        access: Member,
        options: &MigrationOptions,
    ) -> MigrationPreviewResponse {
        MigrationPreviewResponse {
            access,
            source_platform: options.source_platform,
            source_workspace_id: self.source_workspace_id,
            source_workspace_name: self.source_workspace_name,
            archive_file_name: options.archive_file_name.clone(),
            archive_digest: format!("sha256:{}", self.archive_digest),
            already_imported: self.already_imported,
            existing_import_id: self.existing_import_id.map(|id| id.to_string()),
            observation_period: options.observation_period,
            include_outside_period_evidence: options.include_outside_period_evidence,
            default_classification: options.default_classification,
            default_next_review_on: options.default_next_review_on,
            counts: self.counts,
            preserved_records: self.preserved_records,
            missing_links: self.missing_links,
            unsupported_items: self.unsupported_items,
            outside_period_evidence: self.outside_period_evidence,
            provenance_only_items: self.provenance_only_items,
        }
    }

    /// All unresolved and provenance-only findings persisted into `migration_unresolved_items`.
    pub(crate) fn all_unresolved_findings(&self) -> Vec<&MigrationFindingItem> {
        self.missing_links
            .iter()
            .chain(&self.unsupported_items)
            .chain(&self.outside_period_evidence)
            .chain(&self.provenance_only_items)
            .collect()
    }
}

/// Maps a CISO Assistant framework's URN, `ref_id`, or `name` to one of Open Compliance's shipped
/// framework packs `(framework, edition)`. Returns `None` for unshipped frameworks (such as NIST
/// CSF or legacy ISO 27001:2013).
pub fn match_shipped_framework(
    urn: Option<&str>,
    ref_id: Option<&str>,
    name: Option<&str>,
) -> Option<(&'static str, &'static str)> {
    let candidates: Vec<String> = [urn, ref_id, name]
        .into_iter()
        .flatten()
        .map(normalize_token)
        .filter(|token| !token.is_empty())
        .collect();
    for token in &candidates {
        if token.contains("soc2") || token.contains("soc-2") || token.contains("aicpa-soc2") {
            return Some(("aicpa-soc2-security", "2017"));
        }
        if token.contains("27001") && token.contains("2022") && !token.contains("2013") {
            return Some(("iso-iec-27001", "2022"));
        }
        if token.contains("gdpr") || token.contains("2016-679") {
            return Some(("eu-gdpr", "2016-679"));
        }
        if token.contains("kvkk") || token.contains("6698") {
            return Some(("tr-kvkk", "6698-2024"));
        }
        if token.contains("big-rehberi") || token.contains("tr-big-rehberi") {
            return Some(("tr-big-rehberi", "1.1-2026-03"));
        }
        if token.contains("essential-eight") || token.contains("essential8") {
            return Some(("au-essential-eight", "2023-11-ism-2026.09.4"));
        }
    }
    None
}

fn normalize_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_owned()
}

#[derive(FromRow)]
struct ExistingLinkRow {
    source_entity_type: String,
    source_id: String,
    source_version: String,
    target_id: String,
}

#[derive(FromRow)]
struct WorkspacePackRow {
    id: i64,
    origin: Origin,
    framework: String,
    edition: String,
    name: String,
    active: bool,
}

#[derive(FromRow)]
struct WorkspaceRequirementRow {
    pack_id: i64,
    id: i64,
    identifier: String,
    is_section: bool,
}

#[derive(Clone)]
struct PackRequirementLookup {
    /// Map from uppercase normalized identifier -> `(canonical_identifier, is_section, db_requirement_id)`.
    requirements: HashMap<String, (String, bool, Option<i64>)>,
}

struct WorkspaceSnapshot {
    existing_import_id: Option<i64>,
    owner_emails: HashMap<String, String>,
    source_links: HashMap<(String, String, String), ExistingLinkRow>,
    document_digests: HashMap<(i64, String), i32>,
    existing_pins: HashMap<(i64, i64, String, NaiveDate), (i64, i32)>,
    existing_req_mappings: HashMap<(i64, i64), i64>,
    existing_policy_links: HashMap<(i64, i64), i64>,
    pack_lookups: HashMap<PackKey, PackRequirementLookup>,
    active_custom_packs: Vec<(PackKey, String)>,
}

async fn load_workspace_snapshot(
    connection: &mut PgConnection,
    member: &Member,
    archive: &ParsedArchive,
    options: &MigrationOptions,
) -> Result<WorkspaceSnapshot, ApiFailure> {
    let (period_from, period_until, as_of_on) = options
        .observation_period
        .map(MigrationObservationPeriod::to_columns)
        .unwrap_or((None, None, None));

    let existing_import_id = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM migration_imports
         WHERE workspace_id = $1
           AND source_platform = $2
           AND archive_digest = $3
           AND observation_period_from IS NOT DISTINCT FROM $4
           AND observation_period_until IS NOT DISTINCT FROM $5
           AND observation_as_of_on IS NOT DISTINCT FROM $6
           AND include_outside_period_evidence = $7
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(options.source_platform.as_str())
    .bind(&archive.archive_digest)
    .bind(period_from)
    .bind(period_until)
    .bind(as_of_on)
    .bind(options.include_outside_period_evidence)
    .fetch_optional(&mut *connection)
    .await
    .map_err(access::unavailable)?;

    let owner_rows = sqlx::query_as::<_, (String, String)>(&format!(
        "SELECT lower(btrim(p.contact_email)), m.member_id
         FROM workspace_members m
         JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (m.workspace_id, m.member_id)
         WHERE m.workspace_id = $1
           AND p.contact_email IS NOT NULL
           AND p.deactivated_at IS NULL
           AND {}
         ORDER BY m.member_id",
        CONTROL_OWNERS.member_sql("m")
    ))
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let mut owner_emails = HashMap::new();
    for (email, member_id) in owner_rows {
        owner_emails.entry(email).or_insert(member_id);
    }

    let link_rows = sqlx::query_as::<_, ExistingLinkRow>(
        "SELECT source_entity_type, source_id, source_version, target_id
         FROM migration_source_links
         WHERE workspace_id = $1 AND source_platform = $2 AND source_workspace_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(options.source_platform.as_str())
    .bind(&archive.source_workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let mut source_links = HashMap::new();
    for row in link_rows {
        source_links.insert(
            (
                row.source_entity_type.clone(),
                row.source_id.clone(),
                row.source_version.clone(),
            ),
            row,
        );
    }

    let doc_version_rows = sqlx::query_as::<_, (i64, String, i32)>(
        "SELECT document_id, content_digest, version
         FROM evidence_document_versions
         WHERE workspace_id = $1
         ORDER BY version ASC",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let mut document_digests = HashMap::new();
    for (doc_id, digest, version) in doc_version_rows {
        document_digests.entry((doc_id, digest)).or_insert(version);
    }

    let pin_rows = sqlx::query_as::<_, (i64, i64, String, NaiveDate, i64, i32)>(
        "SELECT control_id, document_id, content_digest, evidence_on, id, document_version
         FROM control_document_pins
         WHERE workspace_id = $1
         ORDER BY id ASC",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let mut existing_pins = HashMap::new();
    for (control_id, doc_id, digest, evidence_on, pin_id, version) in pin_rows {
        existing_pins
            .entry((control_id, doc_id, digest, evidence_on))
            .or_insert((pin_id, version));
    }

    let req_mapping_rows = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT requirement_id, control_id, id
         FROM framework_requirement_mappings
         WHERE workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let existing_req_mappings: HashMap<(i64, i64), i64> = req_mapping_rows
        .into_iter()
        .map(|(req_id, ctrl_id, id)| ((req_id, ctrl_id), id))
        .collect();

    let policy_link_rows = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT policy_id, control_id, id
         FROM program_policy_control_links
         WHERE workspace_id = $1 AND unlinked_at IS NULL",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let existing_policy_links: HashMap<(i64, i64), i64> = policy_link_rows
        .into_iter()
        .map(|(policy_id, ctrl_id, id)| ((policy_id, ctrl_id), id))
        .collect();

    let pack_rows = sqlx::query_as::<_, WorkspacePackRow>(
        "SELECT p.id, p.origin, p.framework, p.edition, p.name,
                COALESCE(latest.active, false) AS active
         FROM framework_packs p
         LEFT JOIN LATERAL (
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1
         ) latest ON TRUE
         WHERE p.workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;

    let req_rows = sqlx::query_as::<_, WorkspaceRequirementRow>(&format!(
        "SELECT r.pack_id, r.id, r.identifier, ({REQUIREMENT_IS_SECTION}) AS is_section
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1"
    ))
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;

    let mut reqs_by_pack: HashMap<i64, Vec<WorkspaceRequirementRow>> = HashMap::new();
    for row in req_rows {
        reqs_by_pack.entry(row.pack_id).or_default().push(row);
    }

    let mut pack_lookups: HashMap<PackKey, PackRequirementLookup> = HashMap::new();
    let mut active_custom_packs = Vec::new();

    for pack in pack_rows {
        let key = PackKey {
            origin: match pack.origin {
                Origin::Shipped => PackOriginKey::Shipped,
                Origin::Custom => PackOriginKey::Custom,
            },
            framework: pack.framework.clone(),
            edition: pack.edition.clone(),
        };
        if pack.origin == Origin::Custom && pack.active {
            active_custom_packs.push((key.clone(), pack.name.clone()));
        }
        let mut req_map = HashMap::new();
        if let Some(rows) = reqs_by_pack.remove(&pack.id) {
            for r in rows {
                req_map.insert(
                    r.identifier.to_ascii_uppercase(),
                    (r.identifier, r.is_section, Some(r.id)),
                );
            }
        }
        pack_lookups.insert(
            key,
            PackRequirementLookup {
                requirements: req_map,
            },
        );
    }

    // Seed any shipped packs not yet recorded in this workspace so dry-run preview accurately
    // validates requirement identifiers and section flags.
    for (framework, edition) in [
        ("aicpa-soc2-security", "2017"),
        ("iso-iec-27001", "2022"),
        ("eu-gdpr", "2016-679"),
        ("tr-kvkk", "6698-2024"),
        ("tr-big-rehberi", "1.1-2026-03"),
        ("au-essential-eight", "2023-11-ism-2026.09.4"),
    ] {
        let key = PackKey {
            origin: PackOriginKey::Shipped,
            framework: framework.to_owned(),
            edition: edition.to_owned(),
        };
        if !pack_lookups.contains_key(&key)
            && let Some(reqs) = catalogue::shipped_requirements(framework, edition)
        {
            let mut req_map = HashMap::new();
            for (identifier, is_section) in reqs {
                req_map.insert(
                    identifier.to_ascii_uppercase(),
                    (identifier, is_section, None),
                );
            }
            pack_lookups.insert(
                key,
                PackRequirementLookup {
                    requirements: req_map,
                },
            );
        }
    }

    Ok(WorkspaceSnapshot {
        existing_import_id,
        owner_emails,
        source_links,
        document_digests,
        existing_pins,
        existing_req_mappings,
        existing_policy_links,
        pack_lookups,
        active_custom_packs,
    })
}

enum ResolvedRequirement {
    Mappable {
        pack: PackKey,
        identifier: String,
        db_requirement_id: Option<i64>,
    },
    Section {
        pack_label: String,
        identifier: String,
    },
    UnmappedCode {
        pack_label: String,
        code: String,
    },
    UnmappedFramework {
        framework_label: String,
    },
    DanglingFramework {
        framework_pk: String,
    },
}

/// Builds a complete dry-run migration plan from a parsed CISO Assistant archive.
pub(crate) async fn build_plan(
    connection: &mut PgConnection,
    member: &Member,
    limits: &DocumentLimits,
    archive: &ParsedArchive,
    options: &MigrationOptions,
) -> Result<MigrationPlan, ApiFailure> {
    let snapshot = load_workspace_snapshot(connection, member, archive, options).await?;
    let window = options
        .observation_period
        .and_then(MigrationObservationPeriod::into_window);

    let mut counts = MigrationCounts::default();
    let mut preserved_records = Vec::new();
    let mut missing_links = Vec::new();
    let mut unsupported_items = Vec::new();
    let mut outside_period_evidence = Vec::new();
    let mut provenance_only_items = Vec::new();

    let overflow = || access::unavailable(sqlx::Error::Protocol("migration count overflow".into()));

    // 1. Index source objects by Django model.
    let mut user_emails: BTreeMap<String, String> = BTreeMap::new();
    let mut folder_names: BTreeMap<String, String> = BTreeMap::new();
    let mut frameworks: BTreeMap<String, &DjangoObject> = BTreeMap::new();
    let mut requirement_nodes: BTreeMap<String, &DjangoObject> = BTreeMap::new();
    let mut applied_controls: Vec<&DjangoObject> = Vec::new();
    let mut core_policies: Vec<&DjangoObject> = Vec::new();
    let mut evidences: BTreeMap<String, &DjangoObject> = BTreeMap::new();
    let mut evidence_revisions: Vec<&DjangoObject> = Vec::new();
    let mut compliance_assessments: Vec<&DjangoObject> = Vec::new();
    let mut requirement_assessments: Vec<&DjangoObject> = Vec::new();
    let mut task_templates: BTreeMap<String, &DjangoObject> = BTreeMap::new();
    let mut task_nodes: Vec<&DjangoObject> = Vec::new();
    let mut doc_containers: BTreeMap<String, &DjangoObject> = BTreeMap::new();
    let mut managed_docs: BTreeMap<String, &DjangoObject> = BTreeMap::new();
    let mut doc_revisions: Vec<&DjangoObject> = Vec::new();

    for obj in &archive.objects {
        match obj.model.as_str() {
            "iam.user" | "core.user" => {
                if let Some(email) = str_field(&obj.fields, "email") {
                    user_emails.insert(obj.pk.clone(), email.to_ascii_lowercase());
                }
            }
            "core.folder" => {
                if let Some(name) = str_field(&obj.fields, "name") {
                    folder_names.insert(obj.pk.clone(), name.to_owned());
                }
            }
            "core.framework" => {
                frameworks.insert(obj.pk.clone(), obj);
            }
            "core.requirementnode" => {
                requirement_nodes.insert(obj.pk.clone(), obj);
            }
            "core.appliedcontrol" => {
                let is_policy = str_field(&obj.fields, "category")
                    .is_some_and(|cat| cat.eq_ignore_ascii_case("policy"));
                if is_policy {
                    core_policies.push(obj);
                } else {
                    applied_controls.push(obj);
                }
            }
            "core.policy" => {
                core_policies.push(obj);
            }
            "core.evidence" => {
                evidences.insert(obj.pk.clone(), obj);
            }
            "core.evidencerevision" => {
                evidence_revisions.push(obj);
            }
            "core.complianceassessment" => {
                compliance_assessments.push(obj);
            }
            "core.requirementassessment" => {
                requirement_assessments.push(obj);
            }
            "core.tasktemplate" => {
                task_templates.insert(obj.pk.clone(), obj);
            }
            "core.tasknode" => {
                task_nodes.push(obj);
            }
            "doc_management.documentcontainer" => {
                doc_containers.insert(obj.pk.clone(), obj);
            }
            "doc_management.manageddocument" => {
                managed_docs.insert(obj.pk.clone(), obj);
            }
            "doc_management.documentrevision" => {
                doc_revisions.push(obj);
            }
            other if !KNOWN_MODELS.contains(&other) => {
                let label = object_label(obj, other);
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: other.to_owned(),
                        source_id: clamp_source_id(&obj.pk),
                        source_label: label,
                        category: MigrationFindingCategory::UnsupportedEntity,
                        reason_code: "unsupported_source_model".to_owned(),
                        detail: format!(
                            "CISO Assistant model '{other}' has no target table in v1 migration."
                        ),
                        governing_date: None,
                    },
                )
                .map_err(|()| overflow())?;
            }
            _ => {}
        }
    }

    // 2. Resolve frameworks and requirement nodes.
    let mut matched_frameworks: HashMap<String, PackKey> = HashMap::new();
    let mut unmapped_frameworks: HashMap<String, String> = HashMap::new();

    for (fw_pk, fw) in &frameworks {
        let urn = str_field(&fw.fields, "urn");
        let ref_id = str_field(&fw.fields, "ref_id");
        let name = str_field(&fw.fields, "name");
        let label = name.or(ref_id).or(urn).unwrap_or(fw_pk.as_str()).to_owned();

        if let Some((framework, edition)) = match_shipped_framework(urn, ref_id, name) {
            matched_frameworks.insert(
                fw_pk.clone(),
                PackKey {
                    origin: PackOriginKey::Shipped,
                    framework: framework.to_owned(),
                    edition: edition.to_owned(),
                },
            );
        } else if let Some(custom_key) =
            match_custom_pack(&snapshot.active_custom_packs, urn, ref_id, name)
        {
            matched_frameworks.insert(fw_pk.clone(), custom_key);
        } else {
            unmapped_frameworks.insert(fw_pk.clone(), label.clone());
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "framework".to_owned(),
                    source_id: clamp_source_id(fw_pk),
                    source_label: clamp_source_id(&label),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "unmapped_framework".to_owned(),
                    detail: format!(
                        "Framework '{label}' does not match any shipped or active custom framework pack."
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
        }
    }

    let mut resolved_requirements: HashMap<String, ResolvedRequirement> = HashMap::new();
    for (req_pk, req) in &requirement_nodes {
        let fw_pk = str_field(&req.fields, "framework");
        let Some(fw_pk) = fw_pk else {
            resolved_requirements.insert(
                req_pk.clone(),
                ResolvedRequirement::DanglingFramework {
                    framework_pk: String::new(),
                },
            );
            continue;
        };
        if let Some(pack_key) = matched_frameworks.get(fw_pk) {
            let raw_code = requirement_code_from_node(req);
            let pack_label = format!("{}/{}", pack_key.framework, pack_key.edition);
            if let Some(lookup) = snapshot.pack_lookups.get(pack_key) {
                if let Some((canonical, is_section, db_req_id)) =
                    resolve_code_in_pack(lookup, &raw_code)
                {
                    if is_section {
                        resolved_requirements.insert(
                            req_pk.clone(),
                            ResolvedRequirement::Section {
                                pack_label,
                                identifier: canonical,
                            },
                        );
                    } else {
                        resolved_requirements.insert(
                            req_pk.clone(),
                            ResolvedRequirement::Mappable {
                                pack: pack_key.clone(),
                                identifier: canonical,
                                db_requirement_id: db_req_id,
                            },
                        );
                    }
                } else {
                    resolved_requirements.insert(
                        req_pk.clone(),
                        ResolvedRequirement::UnmappedCode {
                            pack_label,
                            code: raw_code,
                        },
                    );
                }
            }
        } else if let Some(fw_label) = unmapped_frameworks.get(fw_pk) {
            resolved_requirements.insert(
                req_pk.clone(),
                ResolvedRequirement::UnmappedFramework {
                    framework_label: fw_label.clone(),
                },
            );
        } else {
            resolved_requirements.insert(
                req_pk.clone(),
                ResolvedRequirement::DanglingFramework {
                    framework_pk: fw_pk.to_owned(),
                },
            );
        }
    }

    // 3. Plan controls (`core.appliedcontrol`).
    let mut planned_controls = Vec::new();
    let mut valid_control_map: HashMap<String, usize> = HashMap::new();
    let mut control_evidence_edges: BTreeSet<(String, String)> = BTreeSet::new();

    for ctrl in &applied_controls {
        let raw_title = str_field(&ctrl.fields, "name").unwrap_or("");
        let clean_title = sanitize_single_line(raw_title);
        if clean_title.is_empty() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl.pk),
                    source_label: clamp_source_id(&ctrl.pk),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "empty_control_title".to_owned(),
                    detail: "Control has an empty title and cannot be imported.".to_owned(),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }
        let title = if clean_title.chars().count() > TITLE_MAX {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl.pk),
                    source_label: clamp_source_id(&truncate_chars(&clean_title, TITLE_MAX)),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "field_truncated".to_owned(),
                    detail: format!(
                        "Control title exceeded {TITLE_MAX} characters and was truncated."
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            truncate_chars(&clean_title, TITLE_MAX)
        } else {
            clean_title
        };

        let external_code = match str_field(&ctrl.fields, "ref_id") {
            Some(raw_code) if !raw_code.is_empty() => {
                if raw_code.chars().count() <= EXTERNAL_CODE_MAX
                    && !raw_code.chars().any(unsafe_file_name_char)
                {
                    Some(raw_code.to_owned())
                } else {
                    push_finding(
                        &mut unsupported_items,
                        &mut counts.unsupported_items,
                        MigrationFindingItem {
                            source_entity_type: "control".to_owned(),
                            source_id: clamp_source_id(&ctrl.pk),
                            source_label: clamp_source_id(&title),
                            category: MigrationFindingCategory::UnsupportedField,
                            reason_code: "invalid_external_code".to_owned(),
                            detail: format!(
                                "Control ref_id exceeded {EXTERNAL_CODE_MAX} characters or contained disallowed control characters and was omitted."
                            ),
                            governing_date: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                    None
                }
            }
            _ => None,
        };

        let raw_objective = str_field(&ctrl.fields, "description")
            .filter(|desc| !desc.is_empty())
            .unwrap_or(&title);
        let clean_objective = sanitize_multiline(raw_objective);
        let objective = if clean_objective.is_empty() {
            title.clone()
        } else if clean_objective.chars().count() > TEXT_MAX {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl.pk),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "field_truncated".to_owned(),
                    detail: format!(
                        "Control description exceeded {TEXT_MAX} characters and was truncated."
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            truncate_chars(&clean_objective, TEXT_MAX)
        } else {
            clean_objective
        };

        let scope = str_field(&ctrl.fields, "folder")
            .and_then(|folder_pk| folder_names.get(folder_pk))
            .map(|name| truncate_chars(&format!("CISO Assistant domain: {name}"), TEXT_MAX))
            .unwrap_or_else(|| "Migrated from CISO Assistant".to_owned());

        let status = str_field(&ctrl.fields, "status").unwrap_or("active");
        let excluded = status.eq_ignore_ascii_case("deprecated");
        let applicability_rationale =
            excluded.then(|| "Migrated from CISO Assistant with status deprecated.".to_owned());

        let owner_member_id = resolve_owner(
            &ctrl.fields,
            "control",
            &ctrl.pk,
            &title,
            &user_emails,
            &snapshot.owner_emails,
            &member.member_id,
            &mut missing_links,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        // Surface any non-empty unsupported CISO Assistant control fields explicitly.
        let unsupported_fields = collect_non_empty_fields(
            &ctrl.fields,
            &[
                "eta",
                "expiry_date",
                "start_date",
                "priority",
                "effort",
                "control_impact",
                "cost",
                "csf_function",
                "filtering_labels",
                "assets",
                "reference_control",
                "objectives",
                "security_exceptions",
            ],
        );
        if !unsupported_fields.is_empty() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl.pk),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "unsupported_field".to_owned(),
                    detail: format!(
                        "Unsupported CISO Assistant control fields not stored in Open Compliance: {}.",
                        unsupported_fields.join(", ")
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        for ev_pk in string_list_field(&ctrl.fields, "evidences") {
            control_evidence_edges.insert((ctrl.pk.clone(), ev_pk));
        }

        let existing_control_id = snapshot
            .source_links
            .get(&("control".to_owned(), ctrl.pk.clone(), String::new()))
            .and_then(|link| link.target_id.parse::<i64>().ok());
        let action = if existing_control_id.is_some() {
            checked_inc(&mut counts.controls_reused).map_err(|()| overflow())?;
            MigrationRecordAction::Reuse
        } else {
            checked_inc(&mut counts.controls_created).map_err(|()| overflow())?;
            MigrationRecordAction::Create
        };

        preserved_records.push(MigrationPreviewPreservedItem {
            source_entity_type: "control".to_owned(),
            source_id: clamp_source_id(&ctrl.pk),
            source_version: None,
            source_code: external_code.clone(),
            label: title.clone(),
            target_entity_type: "program_control".to_owned(),
            action,
            existing_target_id: existing_control_id.map(|id| id.to_string()),
            governing_date: None,
            content_digest: None,
            detail: Some(if excluded {
                "Applicability: excluded (deprecated in CISO Assistant)".to_owned()
            } else {
                "Applicability: applicable".to_owned()
            }),
        });

        let index = planned_controls.len();
        valid_control_map.insert(ctrl.pk.clone(), index);
        planned_controls.push(PlannedControl {
            source_id: ctrl.pk.clone(),
            external_code,
            title,
            objective,
            scope,
            owner_member_id,
            excluded,
            applicability_rationale,
            next_review_on: options.default_next_review_on,
            existing_control_id,
            source_metadata: serde_json::json!({
                "sourceStatus": status,
                "category": str_field(&ctrl.fields, "category"),
            }),
        });
    }

    // Reconcile control <-> evidence edges from `core.evidence.applied_controls`.
    for (ev_pk, ev) in &evidences {
        for ctrl_pk in string_list_field(&ev.fields, "applied_controls") {
            control_evidence_edges.insert((ctrl_pk, ev_pk.clone()));
        }
    }

    // Validate control <-> evidence edges for dangling IDs and group valid controls per evidence.
    let mut controls_by_evidence: HashMap<String, Vec<String>> = HashMap::new();
    for (ctrl_pk, ev_pk) in &control_evidence_edges {
        let has_ctrl = valid_control_map.contains_key(ctrl_pk);
        let has_ev = evidences.contains_key(ev_pk);
        if !has_ctrl || !has_ev {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "control_evidence_link".to_owned(),
                    source_id: clamp_source_id(&format!("{ctrl_pk}:{ev_pk}")),
                    source_label: clamp_source_id(&format!("Control {ctrl_pk} -> Evidence {ev_pk}")),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "dangling_source_reference".to_owned(),
                    detail: if !has_ctrl {
                        format!(
                            "Evidence '{ev_pk}' references control '{ctrl_pk}' which is absent or skipped."
                        )
                    } else {
                        format!(
                            "Control '{ctrl_pk}' references evidence '{ev_pk}' which is absent from backup.json.gz."
                        )
                    },
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }
        controls_by_evidence
            .entry(ev_pk.clone())
            .or_default()
            .push(ctrl_pk.clone());
    }

    // 4. Plan evidence documents, evidence revisions, and control-document pins.
    let mut manifest_by_rev_id: HashMap<&str, &ManifestEntry> = HashMap::new();
    let mut manifest_by_key: HashMap<(&str, i32), &ManifestEntry> = HashMap::new();
    for entry in &archive.manifest {
        manifest_by_rev_id.insert(entry.id.as_str(), entry);
        manifest_by_key.insert((entry.evidence_id.as_str(), entry.version), entry);
    }

    // Sort revisions deterministically by (evidence_pk, version, pk).
    let mut sorted_revisions: Vec<&DjangoObject> = evidence_revisions.clone();
    sorted_revisions.sort_by(|a, b| {
        let a_ev = str_field(&a.fields, "evidence").unwrap_or("");
        let b_ev = str_field(&b.fields, "evidence").unwrap_or("");
        let a_ver = int_field(&a.fields, "version").unwrap_or(1);
        let b_ver = int_field(&b.fields, "version").unwrap_or(1);
        (a_ev, a_ver, a.pk.as_str()).cmp(&(b_ev, b_ver, b.pk.as_str()))
    });

    // Check evidence-level unsupported fields and URL-only evidence without revisions.
    let mut evidence_has_revision: BTreeSet<String> = BTreeSet::new();
    for rev in &sorted_revisions {
        if let Some(ev_pk) = str_field(&rev.fields, "evidence") {
            evidence_has_revision.insert(ev_pk.to_owned());
        }
    }
    let mut evidence_owners: HashMap<String, String> = HashMap::new();
    let mut evidence_titles: HashMap<String, String> = HashMap::new();

    for (ev_pk, ev) in &evidences {
        let raw_name = str_field(&ev.fields, "name")
            .or_else(|| str_field(&ev.fields, "ref_id"))
            .unwrap_or(ev_pk.as_str());
        let clean = sanitize_single_line(raw_name);
        let title = if clean.is_empty() {
            truncate_chars(ev_pk, TITLE_MAX)
        } else if clean.chars().count() > TITLE_MAX {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(ev_pk),
                    source_label: clamp_source_id(&truncate_chars(&clean, TITLE_MAX)),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "field_truncated".to_owned(),
                    detail: format!(
                        "Evidence title exceeded {TITLE_MAX} characters and was truncated."
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            truncate_chars(&clean, TITLE_MAX)
        } else {
            clean
        };

        let owner_member_id = resolve_owner(
            &ev.fields,
            "evidence",
            ev_pk,
            &title,
            &user_emails,
            &snapshot.owner_emails,
            &member.member_id,
            &mut missing_links,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;
        evidence_owners.insert(ev_pk.clone(), owner_member_id);
        evidence_titles.insert(ev_pk.clone(), title.clone());

        let unsupported_ev_fields = collect_non_empty_fields(
            &ev.fields,
            &["description", "expiry_date", "filtering_labels"],
        );
        if !unsupported_ev_fields.is_empty() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(ev_pk),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "unsupported_field".to_owned(),
                    detail: format!(
                        "Unsupported CISO Assistant evidence fields not stored on Open Compliance documents: {}.",
                        unsupported_ev_fields.join(", ")
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        if !evidence_has_revision.contains(ev_pk) && str_field(&ev.fields, "link").is_some() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(ev_pk),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "unsupported_evidence_link".to_owned(),
                    detail: "External URL evidence without a downloadable file attachment cannot be stored in Open Compliance's evidence store.".to_owned(),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
        }
    }

    let mut versions_by_evidence: BTreeMap<String, Vec<PlannedEvidenceVersion>> = BTreeMap::new();
    let mut seen_digests_by_evidence: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut handled_manifest_ids: BTreeSet<String> = BTreeSet::new();

    for rev in sorted_revisions {
        let Some(ev_pk) = str_field(&rev.fields, "evidence") else {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: clamp_source_id(&rev.pk),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "dangling_source_reference".to_owned(),
                    detail: "Evidence revision has no parent evidence reference.".to_owned(),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        };
        let Some(ev) = evidences.get(ev_pk) else {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: clamp_source_id(&rev.pk),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "dangling_source_reference".to_owned(),
                    detail: format!("Evidence revision references missing evidence '{ev_pk}'."),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        };

        let version_num = int_field(&rev.fields, "version")
            .filter(|v| *v > 0)
            .unwrap_or(1);
        let manifest_entry = manifest_by_rev_id
            .get(rev.pk.as_str())
            .or_else(|| manifest_by_key.get(&(ev_pk, version_num)))
            .copied();
        if let Some(entry) = manifest_entry {
            handled_manifest_ids.insert(entry.id.clone());
        }

        let ev_title = evidence_titles
            .get(ev_pk)
            .cloned()
            .unwrap_or_else(|| ev_pk.to_owned());

        let declared_attachment = str_field(&rev.fields, "attachment");
        let declared_orig_name = str_field(&rev.fields, "original_filename");
        let declared_link = str_field(&rev.fields, "link");

        // URL-only evidence revision without an attachment file.
        if declared_attachment.is_none()
            && declared_orig_name.is_none()
            && manifest_entry.is_none()
            && declared_link.is_some()
        {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: clamp_source_id(&format!("{ev_title} (v{version_num})")),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "unsupported_evidence_link".to_owned(),
                    detail: "External URL evidence revision has no binary file and cannot be stored in Open Compliance's evidence store.".to_owned(),
                    governing_date: parse_governing_date(rev, manifest_entry, ev),
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let expected_name = declared_orig_name
            .or_else(|| manifest_entry.map(|m| m.filename.as_str()))
            .or_else(|| declared_attachment.and_then(|path| path.rsplit('/').next()));

        let found_attachment = expected_name
            .and_then(|name| {
                let candidate =
                    format!("attachments/evidence-revisions/{ev_pk}_v{version_num}_{name}");
                archive.attachments_by_path.get(&candidate)
            })
            .or_else(|| {
                archive
                    .attachments_by_key
                    .get(&(ev_pk.to_owned(), version_num))
                    .and_then(|path| archive.attachments_by_path.get(path))
            });

        let governing_date_opt = parse_governing_date(rev, manifest_entry, ev);

        let Some(attachment) = found_attachment else {
            let missing_name = expected_name.unwrap_or("(unnamed attachment)");
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: clamp_source_id(&format!("{ev_title} ({missing_name})")),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "missing_attachment_file".to_owned(),
                    detail: format!(
                        "Attachment file '{missing_name}' for evidence '{ev_pk}' version {version_num} is missing from attachments/evidence-revisions/."
                    ),
                    governing_date: governing_date_opt,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        };

        let file_name = expected_name
            .unwrap_or(attachment.file_name.as_str())
            .to_owned();
        let rev_label = clamp_source_id(&format!("{ev_title} ({file_name})"));

        let bytes = match &attachment.payload {
            AttachmentPayload::Oversized { declared_size } => {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_revision".to_owned(),
                        source_id: clamp_source_id(&rev.pk),
                        source_label: rev_label,
                        category: MigrationFindingCategory::UnsupportedField,
                        reason_code: "file_too_large".to_owned(),
                        detail: format!(
                            "File '{file_name}' is {declared_size} bytes, exceeding Open Compliance's {} byte evidence store limit.",
                            limits.max_bytes()
                        ),
                        governing_date: governing_date_opt,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }
            AttachmentPayload::Bytes(bytes) => bytes,
        };

        if let Some(expected_size) = manifest_entry.and_then(|m| m.size)
            && bytes.len() as u64 != expected_size
        {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: rev_label,
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "attachment_size_mismatch".to_owned(),
                    detail: format!(
                        "Manifest size ({expected_size} bytes) does not match archive file size ({} bytes).",
                        bytes.len()
                    ),
                    governing_date: governing_date_opt,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let actual_digest = evidence_store::sha256(bytes);
        let declared_hash = str_field(&rev.fields, "attachment_hash")
            .or_else(|| manifest_entry.and_then(|m| m.attachment_hash.as_deref()))
            .map(|h| h.trim().trim_start_matches("sha256:").to_ascii_lowercase())
            .filter(|h| !h.is_empty());
        if let Some(declared) = declared_hash
            && declared != actual_digest
        {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: rev_label,
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "attachment_digest_mismatch".to_owned(),
                    detail: format!(
                        "File '{file_name}' SHA-256 digest does not match the digest declared in the CISO Assistant export."
                    ),
                    governing_date: governing_date_opt,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let verified = match evidence_documents::verify_import_file(limits, &file_name, bytes) {
            Ok(verified) => verified,
            Err(ImportFileError::Empty) => {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_revision".to_owned(),
                        source_id: clamp_source_id(&rev.pk),
                        source_label: rev_label,
                        category: MigrationFindingCategory::ValidationRejected,
                        reason_code: "empty_file".to_owned(),
                        detail: format!(
                            "File '{file_name}' is 0 bytes and cannot be stored in Open Compliance's evidence store."
                        ),
                        governing_date: governing_date_opt,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }
            Err(ImportFileError::TooLarge) => {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_revision".to_owned(),
                        source_id: clamp_source_id(&rev.pk),
                        source_label: rev_label,
                        category: MigrationFindingCategory::UnsupportedField,
                        reason_code: "file_too_large".to_owned(),
                        detail: format!(
                            "File '{file_name}' is {} bytes, exceeding Open Compliance's {} byte evidence store limit.",
                            bytes.len(),
                            limits.max_bytes()
                        ),
                        governing_date: governing_date_opt,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }
            Err(ImportFileError::UnsafeFileName) => {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_revision".to_owned(),
                        source_id: clamp_source_id(&rev.pk),
                        source_label: rev_label,
                        category: MigrationFindingCategory::ValidationRejected,
                        reason_code: "unsafe_file_name".to_owned(),
                        detail: format!(
                            "File name '{file_name}' contains control or bidirectional characters or exceeds 255 characters."
                        ),
                        governing_date: governing_date_opt,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }
            Err(ImportFileError::UnsupportedType) => {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_revision".to_owned(),
                        source_id: clamp_source_id(&rev.pk),
                        source_label: rev_label,
                        category: MigrationFindingCategory::UnsupportedField,
                        reason_code: "unsupported_file_type".to_owned(),
                        detail: format!(
                            "File '{file_name}' is outside Open Compliance's 5 verified evidence types ({}).",
                            limits.content_types().join(", ")
                        ),
                        governing_date: governing_date_opt,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }
        };

        let Some(governing_date) = governing_date_opt else {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: rev_label,
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "missing_collection_date".to_owned(),
                    detail: "Evidence revision lacks a valid collection timestamp (created_at)."
                        .to_owned(),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        };

        // Observation period filtering using `audit_engagement::period::EvidenceWindow`.
        if let Some(win) = window
            && !win.contains(governing_date)
        {
            let period_desc = match options.observation_period {
                Some(MigrationObservationPeriod::Period {
                    period_from,
                    period_until,
                }) => format!("[{period_from}, {period_until})"),
                Some(MigrationObservationPeriod::AsOf { as_of_on }) => {
                    format!("on or before {as_of_on}")
                }
                None => String::new(),
            };
            push_finding(
                &mut outside_period_evidence,
                &mut counts.outside_period_evidence,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: rev_label.clone(),
                    category: MigrationFindingCategory::OutsidePeriod,
                    reason_code: "outside_observation_period".to_owned(),
                    detail: if options.include_outside_period_evidence {
                        format!(
                            "Evidence dated {governing_date} falls outside the selected observation period ({period_desc}); included per operator option."
                        )
                    } else {
                        format!(
                            "Evidence dated {governing_date} falls outside the selected observation period ({period_desc}) and will not be imported."
                        )
                    },
                    governing_date: Some(governing_date),
                },
            )
            .map_err(|()| overflow())?;
            if !options.include_outside_period_evidence {
                continue;
            }
        }

        let existing_doc_id = snapshot
            .source_links
            .get(&(
                "evidence_document".to_owned(),
                ev_pk.to_owned(),
                String::new(),
            ))
            .and_then(|link| link.target_id.parse::<i64>().ok());

        let existing_version = existing_doc_id.and_then(|doc_id| {
            snapshot
                .document_digests
                .get(&(doc_id, verified.digest.clone()))
                .copied()
        });
        let duplicate_in_batch = !seen_digests_by_evidence
            .entry(ev_pk.to_owned())
            .or_default()
            .insert(verified.digest.clone());

        if existing_version.is_some() || duplicate_in_batch {
            checked_inc(&mut counts.evidence_versions_reused).map_err(|()| overflow())?;
        } else {
            checked_inc(&mut counts.evidence_versions_created).map_err(|()| overflow())?;
        }

        preserved_records.push(MigrationPreviewPreservedItem {
            source_entity_type: "evidence_version".to_owned(),
            source_id: clamp_source_id(&rev.pk),
            source_version: Some(version_num.to_string()),
            source_code: None,
            label: format!("{ev_title} — {}", verified.file_name),
            target_entity_type: "evidence_document_version".to_owned(),
            action: if existing_version.is_some() || duplicate_in_batch {
                MigrationRecordAction::Reuse
            } else {
                MigrationRecordAction::Create
            },
            existing_target_id: existing_doc_id.map(|id| id.to_string()),
            governing_date: Some(governing_date),
            content_digest: Some(format!("sha256:{}", verified.digest)),
            detail: Some(format!("{}, {} bytes", verified.content_type, bytes.len())),
        });

        versions_by_evidence
            .entry(ev_pk.to_owned())
            .or_default()
            .push(PlannedEvidenceVersion {
                revision_source_id: rev.pk.clone(),
                source_version: version_num.to_string(),
                file_name: verified.file_name,
                content_type: verified.content_type,
                content_digest: verified.digest,
                bytes: bytes.clone(),
                governing_date,
                existing_version,
                source_metadata: serde_json::json!({
                    "evidenceId": ev_pk,
                    "sourceVersion": version_num,
                    "reviewStatus": str_field(&rev.fields, "review_status"),
                    "taskNode": str_field(&rev.fields, "task_node"),
                }),
            });
    }

    // Any manifest entry whose revision wasn't in `backup.json.gz` and whose file is missing.
    for entry in &archive.manifest {
        if handled_manifest_ids.contains(&entry.id) {
            continue;
        }
        let expected_path = format!(
            "attachments/evidence-revisions/{}_v{}_{}",
            entry.evidence_id, entry.version, entry.filename
        );
        if !archive.attachments_by_path.contains_key(&expected_path)
            && !archive
                .attachments_by_key
                .contains_key(&(entry.evidence_id.clone(), entry.version))
        {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "evidence_revision".to_owned(),
                    source_id: clamp_source_id(&entry.id),
                    source_label: clamp_source_id(&entry.filename),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "missing_attachment_file".to_owned(),
                    detail: format!(
                        "Manifest entry '{}' references missing attachment '{}'.",
                        entry.id, expected_path
                    ),
                    governing_date: entry.created_at.as_deref().and_then(parse_date_utc),
                },
            )
            .map_err(|()| overflow())?;
        }
    }

    // Build planned evidence documents and control-document pins.
    let mut planned_documents = Vec::new();
    let mut planned_pins = Vec::new();
    let mut planned_pin_keys: BTreeSet<(String, String, String, NaiveDate)> = BTreeSet::new();

    for (ev_pk, versions) in versions_by_evidence {
        if versions.is_empty() {
            continue;
        }
        let existing_doc_id = snapshot
            .source_links
            .get(&("evidence_document".to_owned(), ev_pk.clone(), String::new()))
            .and_then(|link| link.target_id.parse::<i64>().ok());
        let title = evidence_titles
            .get(&ev_pk)
            .cloned()
            .unwrap_or_else(|| truncate_chars(&ev_pk, TITLE_MAX));
        let owner_member_id = evidence_owners
            .get(&ev_pk)
            .cloned()
            .unwrap_or_else(|| member.member_id.clone());

        let doc_action = if existing_doc_id.is_some() {
            checked_inc(&mut counts.evidence_documents_reused).map_err(|()| overflow())?;
            MigrationRecordAction::Reuse
        } else {
            checked_inc(&mut counts.evidence_documents_created).map_err(|()| overflow())?;
            MigrationRecordAction::Create
        };

        preserved_records.push(MigrationPreviewPreservedItem {
            source_entity_type: "evidence_document".to_owned(),
            source_id: clamp_source_id(&ev_pk),
            source_version: None,
            source_code: evidences
                .get(&ev_pk)
                .and_then(|ev| str_field(&ev.fields, "ref_id"))
                .map(|code| truncate_chars(code, EXTERNAL_CODE_MAX)),
            label: title.clone(),
            target_entity_type: "evidence_document".to_owned(),
            action: doc_action,
            existing_target_id: existing_doc_id.map(|id| id.to_string()),
            governing_date: versions.last().map(|v| v.governing_date),
            content_digest: versions
                .last()
                .map(|v| format!("sha256:{}", v.content_digest)),
            detail: Some(format!("{} version(s)", versions.len())),
        });

        // Plan control-document pins for every linked valid control.
        if let Some(ctrl_pks) = controls_by_evidence.get(&ev_pk) {
            for ctrl_pk in ctrl_pks {
                let ctrl = &planned_controls[valid_control_map[ctrl_pk]];
                for ver in &versions {
                    let dedup_key = (
                        ctrl_pk.clone(),
                        ev_pk.clone(),
                        ver.content_digest.clone(),
                        ver.governing_date,
                    );
                    if !planned_pin_keys.insert(dedup_key) {
                        continue;
                    }
                    let existing_pin = match (ctrl.existing_control_id, existing_doc_id) {
                        (Some(ctrl_id), Some(doc_id)) => snapshot
                            .existing_pins
                            .get(&(
                                ctrl_id,
                                doc_id,
                                ver.content_digest.clone(),
                                ver.governing_date,
                            ))
                            .copied(),
                        _ => None,
                    };
                    let pin_action = if existing_pin.is_some() {
                        checked_inc(&mut counts.control_document_pins_reused)
                            .map_err(|()| overflow())?;
                        MigrationRecordAction::Reuse
                    } else {
                        checked_inc(&mut counts.control_document_pins_created)
                            .map_err(|()| overflow())?;
                        MigrationRecordAction::Create
                    };
                    let pin_source_id =
                        clamp_source_id(&format!("{ctrl_pk}:{}", ver.revision_source_id));
                    let pin_label =
                        clamp_source_id(&format!("{} <- {}", ctrl.title, ver.file_name));

                    preserved_records.push(MigrationPreviewPreservedItem {
                        source_entity_type: "control_document_pin".to_owned(),
                        source_id: pin_source_id.clone(),
                        source_version: Some(ver.source_version.clone()),
                        source_code: ctrl.external_code.clone(),
                        label: pin_label.clone(),
                        target_entity_type: "control_document_pin".to_owned(),
                        action: pin_action,
                        existing_target_id: existing_pin.map(|(pin_id, _)| pin_id.to_string()),
                        governing_date: Some(ver.governing_date),
                        content_digest: Some(format!("sha256:{}", ver.content_digest)),
                        detail: Some(format!("Evidence date: {}", ver.governing_date)),
                    });

                    planned_pins.push(PlannedPin {
                        source_id: pin_source_id,
                        control_source_id: ctrl_pk.clone(),
                        evidence_source_id: ev_pk.clone(),
                        content_digest: ver.content_digest.clone(),
                        evidence_on: ver.governing_date,
                        label: pin_label,
                    });
                }
            }
        }

        planned_documents.push(PlannedEvidenceDocument {
            source_id: ev_pk.clone(),
            title,
            owner_member_id,
            classification: options.default_classification,
            existing_document_id: existing_doc_id,
            versions,
            source_metadata: serde_json::json!({
                "refId": evidences.get(&ev_pk).and_then(|ev| str_field(&ev.fields, "ref_id")),
                "sourceStatus": evidences.get(&ev_pk).and_then(|ev| str_field(&ev.fields, "status")),
            }),
        });
    }

    // 5. Plan policies (`doc_management.*` and standalone `core.policy` / `category == "policy"`).
    let mut planned_policies = Vec::new();
    let mut valid_policy_map: HashMap<String, usize> = HashMap::new();
    let mut policy_control_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut container_referenced_core_policies: BTreeSet<String> = BTreeSet::new();

    for container in doc_containers.values() {
        for pol_pk in string_list_field(&container.fields, "policies") {
            container_referenced_core_policies.insert(pol_pk);
        }
    }

    let mut revs_by_doc: HashMap<String, Vec<&DjangoObject>> = HashMap::new();
    for rev in &doc_revisions {
        if let Some(doc_pk) = str_field(&rev.fields, "document") {
            revs_by_doc.entry(doc_pk.to_owned()).or_default().push(*rev);
        } else {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "policy_revision".to_owned(),
                    source_id: clamp_source_id(&rev.pk),
                    source_label: clamp_source_id(&rev.pk),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "dangling_source_reference".to_owned(),
                    detail: "Document revision has no parent managed document reference."
                        .to_owned(),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
        }
    }

    for (doc_pk, doc) in &managed_docs {
        let container = str_field(&doc.fields, "container")
            .and_then(|container_pk| doc_containers.get(container_pk).copied());
        let raw_title = str_field(&doc.fields, "title")
            .or_else(|| str_field(&doc.fields, "name"))
            .or_else(|| container.and_then(|c| str_field(&c.fields, "name")))
            .unwrap_or(doc_pk.as_str());
        let title = normalize_policy_title(raw_title, doc_pk, &mut unsupported_items, &mut counts)
            .map_err(|()| overflow())?;

        let owner_member_id = resolve_owner(
            &doc.fields,
            "policy",
            doc_pk,
            &title,
            &user_emails,
            &snapshot.owner_emails,
            &member.member_id,
            &mut missing_links,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        let mut revs = revs_by_doc.remove(doc_pk).unwrap_or_default();
        revs.sort_by(|a, b| {
            let a_ver = revision_sort_key(a);
            let b_ver = revision_sort_key(b);
            a_ver.cmp(&b_ver)
        });

        let Some(latest_rev) = revs.last().copied() else {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(doc_pk),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "empty_policy_content".to_owned(),
                    detail: "Managed document has no revisions to import.".to_owned(),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        };

        let rev_title = str_field(&latest_rev.fields, "title")
            .map(|t| normalize_policy_title(t, doc_pk, &mut unsupported_items, &mut counts))
            .transpose()
            .map_err(|()| overflow())?
            .unwrap_or_else(|| title.clone());
        let rev_version = revision_version_label(latest_rev);
        let raw_content = str_field(&latest_rev.fields, "content");
        let has_binary = str_field(&latest_rev.fields, "file").is_some()
            || str_field(&latest_rev.fields, "pdf_snapshot").is_some();

        let planned = convert_and_plan_policy(
            doc_pk,
            &rev_version,
            &rev_title,
            raw_content,
            has_binary,
            &owner_member_id,
            str_field(&latest_rev.fields, "status"),
            str_field(&latest_rev.fields, "published_at"),
            &snapshot,
            &mut preserved_records,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        let linked_controls: Vec<String> = container
            .map(|c| string_list_field(&c.fields, "applied_controls"))
            .unwrap_or_default();

        if let Some(policy) = planned {
            let index = planned_policies.len();
            valid_policy_map.insert(doc_pk.clone(), index);
            planned_policies.push(policy);
            for ctrl_pk in linked_controls {
                policy_control_edges.insert((doc_pk.clone(), ctrl_pk));
            }
        } else {
            for ctrl_pk in linked_controls {
                push_finding(
                    &mut missing_links,
                    &mut counts.missing_links,
                    MigrationFindingItem {
                        source_entity_type: "policy_control_link".to_owned(),
                        source_id: clamp_source_id(&format!("{doc_pk}:{ctrl_pk}")),
                        source_label: clamp_source_id(&format!("{rev_title} -> Control {ctrl_pk}")),
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "policy_not_imported_for_link".to_owned(),
                        detail: format!(
                            "Policy '{rev_title}' could not be imported, so its link to control '{ctrl_pk}' was not created."
                        ),
                        governing_date: None,
                    },
                )
                .map_err(|()| overflow())?;
            }
        }
    }

    // Standalone `core.policy` or `core.appliedcontrol` with `category == "policy"`.
    for pol in &core_policies {
        if container_referenced_core_policies.contains(&pol.pk) {
            continue;
        }
        let raw_title = str_field(&pol.fields, "name").unwrap_or(&pol.pk);
        let title = normalize_policy_title(raw_title, &pol.pk, &mut unsupported_items, &mut counts)
            .map_err(|()| overflow())?;
        let owner_member_id = resolve_owner(
            &pol.fields,
            "policy",
            &pol.pk,
            &title,
            &user_emails,
            &snapshot.owner_emails,
            &member.member_id,
            &mut missing_links,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;
        let raw_content = str_field(&pol.fields, "description");
        if let Some(policy) = convert_and_plan_policy(
            &pol.pk,
            "1",
            &title,
            raw_content,
            false,
            &owner_member_id,
            str_field(&pol.fields, "status"),
            None,
            &snapshot,
            &mut preserved_records,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?
        {
            let index = planned_policies.len();
            valid_policy_map.insert(pol.pk.clone(), index);
            planned_policies.push(policy);
            for ctrl_pk in string_list_field(&pol.fields, "applied_controls") {
                policy_control_edges.insert((pol.pk.clone(), ctrl_pk));
            }
        }
    }

    // Plan policy <-> control links.
    let mut planned_policy_links = Vec::new();
    for (pol_pk, ctrl_pk) in policy_control_edges {
        let Some(&pol_idx) = valid_policy_map.get(&pol_pk) else {
            continue;
        };
        let Some(&ctrl_idx) = valid_control_map.get(&ctrl_pk) else {
            let pol = &planned_policies[pol_idx];
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "policy_control_link".to_owned(),
                    source_id: clamp_source_id(&format!("{pol_pk}:{ctrl_pk}")),
                    source_label: clamp_source_id(&format!("{} -> Control {ctrl_pk}", pol.title)),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "dangling_source_reference".to_owned(),
                    detail: format!(
                        "Policy '{}' references control '{ctrl_pk}' which is absent or skipped.",
                        pol.title
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        };

        let pol = &planned_policies[pol_idx];
        let ctrl = &planned_controls[ctrl_idx];
        let existing_link_id = match (pol.existing_policy_id, ctrl.existing_control_id) {
            (Some(pid), Some(cid)) => snapshot.existing_policy_links.get(&(pid, cid)).copied(),
            _ => None,
        };
        let action = if existing_link_id.is_some() {
            checked_inc(&mut counts.policy_control_links_reused).map_err(|()| overflow())?;
            MigrationRecordAction::Reuse
        } else {
            checked_inc(&mut counts.policy_control_links_created).map_err(|()| overflow())?;
            MigrationRecordAction::Create
        };
        let source_id = clamp_source_id(&format!("{pol_pk}:{ctrl_pk}"));
        let label = clamp_source_id(&format!("{} <-> {}", pol.title, ctrl.title));
        preserved_records.push(MigrationPreviewPreservedItem {
            source_entity_type: "policy_control_link".to_owned(),
            source_id: source_id.clone(),
            source_version: None,
            source_code: ctrl.external_code.clone(),
            label: label.clone(),
            target_entity_type: "program_policy_control_link".to_owned(),
            action,
            existing_target_id: existing_link_id.map(|id| id.to_string()),
            governing_date: None,
            content_digest: None,
            detail: None,
        });
        planned_policy_links.push(PlannedPolicyControlLink {
            source_id,
            policy_source_id: pol_pk,
            control_source_id: ctrl_pk,
            label,
        });
    }

    // 6. Control <-> framework requirement links + No-Inferred-Pass provenance from
    //    `core.requirementassessment`, `core.complianceassessment`, and `core.tasknode`.
    let mut planned_req_mappings = Vec::new();
    let mut seen_req_mapping_keys: BTreeSet<(String, PackKey, String)> = BTreeSet::new();

    for ca in &compliance_assessments {
        let ca_label = object_label(ca, "compliance_assessment");
        let status = str_field(&ca.fields, "status");
        let ready = bool_field(&ca.fields, "is_ready").unwrap_or(false);
        if ready || status.is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("planned")) {
            let summary = status.unwrap_or("ready");
            push_finding(
                &mut provenance_only_items,
                &mut counts.provenance_only_items,
                MigrationFindingItem {
                    source_entity_type: "compliance_assessment".to_owned(),
                    source_id: clamp_source_id(&ca.pk),
                    source_label: ca_label,
                    category: MigrationFindingCategory::NoInferredPass,
                    reason_code: "source_assessment_status_not_imported".to_owned(),
                    detail: format!(
                        "CISO Assistant compliance assessment status ('{summary}') is kept as provenance only and never produces passed checks or met framework readiness."
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
        }
    }

    for ra in &requirement_assessments {
        let req_pk = str_field(&ra.fields, "requirement");
        let linked_controls = string_list_field(&ra.fields, "applied_controls");

        // A. Map `applied_controls <-> requirement`.
        if let Some(req_pk) = req_pk {
            match resolved_requirements.get(req_pk) {
                Some(ResolvedRequirement::Mappable {
                    pack,
                    identifier,
                    db_requirement_id,
                }) => {
                    for ctrl_pk in &linked_controls {
                        let Some(&ctrl_idx) = valid_control_map.get(ctrl_pk) else {
                            push_finding(
                                &mut missing_links,
                                &mut counts.missing_links,
                                MigrationFindingItem {
                                    source_entity_type: "requirement_mapping".to_owned(),
                                    source_id: clamp_source_id(&format!("{ctrl_pk}:{req_pk}")),
                                    source_label: clamp_source_id(&format!(
                                        "Control {ctrl_pk} -> {identifier}"
                                    )),
                                    category: MigrationFindingCategory::MissingLink,
                                    reason_code: "dangling_source_reference".to_owned(),
                                    detail: format!(
                                        "Requirement assessment '{}' references control '{ctrl_pk}' which is absent or skipped.",
                                        ra.pk
                                    ),
                                    governing_date: None,
                                },
                            )
                            .map_err(|()| overflow())?;
                            continue;
                        };
                        if !seen_req_mapping_keys.insert((
                            ctrl_pk.clone(),
                            pack.clone(),
                            identifier.clone(),
                        )) {
                            continue;
                        }
                        let ctrl = &planned_controls[ctrl_idx];
                        let existing_mapping_id =
                            match (db_requirement_id, ctrl.existing_control_id) {
                                (Some(req_id), Some(ctrl_id)) => snapshot
                                    .existing_req_mappings
                                    .get(&(*req_id, ctrl_id))
                                    .copied(),
                                _ => None,
                            };
                        let action = if existing_mapping_id.is_some() {
                            checked_inc(&mut counts.requirement_mappings_reused)
                                .map_err(|()| overflow())?;
                            MigrationRecordAction::Reuse
                        } else {
                            checked_inc(&mut counts.requirement_mappings_created)
                                .map_err(|()| overflow())?;
                            MigrationRecordAction::Create
                        };
                        let source_id = clamp_source_id(&format!("{ctrl_pk}:{req_pk}"));
                        let label = clamp_source_id(&format!(
                            "{} -> {} {} ({})",
                            ctrl.title, pack.framework, pack.edition, identifier
                        ));
                        preserved_records.push(MigrationPreviewPreservedItem {
                            source_entity_type: "requirement_mapping".to_owned(),
                            source_id: source_id.clone(),
                            source_version: None,
                            source_code: Some(identifier.clone()),
                            label: label.clone(),
                            target_entity_type: "framework_requirement_mapping".to_owned(),
                            action,
                            existing_target_id: existing_mapping_id.map(|id| id.to_string()),
                            governing_date: None,
                            content_digest: None,
                            detail: Some(format!("{}/{}", pack.framework, pack.edition)),
                        });
                        planned_req_mappings.push(PlannedRequirementMapping {
                            source_id,
                            control_source_id: ctrl_pk.clone(),
                            pack: pack.clone(),
                            identifier: identifier.clone(),
                            label,
                        });
                    }
                }
                Some(ResolvedRequirement::Section {
                    pack_label,
                    identifier,
                }) => {
                    for ctrl_pk in &linked_controls {
                        push_finding(
                            &mut missing_links,
                            &mut counts.missing_links,
                            MigrationFindingItem {
                                source_entity_type: "requirement_mapping".to_owned(),
                                source_id: clamp_source_id(&format!("{ctrl_pk}:{req_pk}")),
                                source_label: clamp_source_id(&format!(
                                    "{pack_label} section {identifier}"
                                )),
                                category: MigrationFindingCategory::MissingLink,
                                reason_code: "requirement_is_section".to_owned(),
                                detail: format!(
                                    "Requirement '{identifier}' in {pack_label} is a section heading; Open Compliance only maps controls to leaf requirements."
                                ),
                                governing_date: None,
                            },
                        )
                        .map_err(|()| overflow())?;
                    }
                }
                Some(ResolvedRequirement::UnmappedCode { pack_label, code }) => {
                    for ctrl_pk in &linked_controls {
                        push_finding(
                            &mut missing_links,
                            &mut counts.missing_links,
                            MigrationFindingItem {
                                source_entity_type: "requirement_mapping".to_owned(),
                                source_id: clamp_source_id(&format!("{ctrl_pk}:{req_pk}")),
                                source_label: clamp_source_id(&format!("{pack_label} {code}")),
                                category: MigrationFindingCategory::MissingLink,
                                reason_code: "unmapped_requirement_code".to_owned(),
                                detail: format!(
                                    "Requirement code '{code}' does not exist in Open Compliance pack {pack_label}."
                                ),
                                governing_date: None,
                            },
                        )
                        .map_err(|()| overflow())?;
                    }
                }
                Some(ResolvedRequirement::UnmappedFramework { framework_label }) => {
                    for ctrl_pk in &linked_controls {
                        push_finding(
                            &mut missing_links,
                            &mut counts.missing_links,
                            MigrationFindingItem {
                                source_entity_type: "requirement_mapping".to_owned(),
                                source_id: clamp_source_id(&format!("{ctrl_pk}:{req_pk}")),
                                source_label: clamp_source_id(&format!(
                                    "{framework_label} ({req_pk})"
                                )),
                                category: MigrationFindingCategory::MissingLink,
                                reason_code: "unmapped_framework".to_owned(),
                                detail: format!(
                                    "Requirement '{req_pk}' belongs to unmapped framework '{framework_label}'."
                                ),
                                governing_date: None,
                            },
                        )
                        .map_err(|()| overflow())?;
                    }
                }
                Some(ResolvedRequirement::DanglingFramework { framework_pk }) => {
                    push_finding(
                        &mut missing_links,
                        &mut counts.missing_links,
                        MigrationFindingItem {
                            source_entity_type: "requirement_mapping".to_owned(),
                            source_id: clamp_source_id(&ra.pk),
                            source_label: clamp_source_id(req_pk),
                            category: MigrationFindingCategory::MissingLink,
                            reason_code: "dangling_source_reference".to_owned(),
                            detail: format!(
                                "Requirement node '{req_pk}' references missing framework '{framework_pk}'."
                            ),
                            governing_date: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                }
                None => {
                    push_finding(
                        &mut missing_links,
                        &mut counts.missing_links,
                        MigrationFindingItem {
                            source_entity_type: "requirement_mapping".to_owned(),
                            source_id: clamp_source_id(&ra.pk),
                            source_label: clamp_source_id(req_pk),
                            category: MigrationFindingCategory::MissingLink,
                            reason_code: "dangling_source_reference".to_owned(),
                            detail: format!(
                                "Requirement assessment '{}' references missing requirement node '{req_pk}'.",
                                ra.pk
                            ),
                            governing_date: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                }
            }
        }

        // B. Enforce No-Inferred-Pass on source assessment verdicts / done status / score.
        let result = str_field(&ra.fields, "result");
        let status = str_field(&ra.fields, "status");
        let has_score = ra.fields.get("score").is_some_and(|v| !v.is_null());
        let has_verdict = result
            .is_some_and(|r| !r.is_empty() && !r.eq_ignore_ascii_case("not_assessed"))
            || status.is_some_and(|s| s.eq_ignore_ascii_case("done"))
            || has_score;
        if has_verdict {
            let req_label = req_pk
                .and_then(|pk| requirement_nodes.get(pk))
                .map(|node| requirement_code_from_node(node))
                .filter(|code| !code.is_empty())
                .unwrap_or_else(|| ra.pk.clone());
            let verdict = result.or(status).unwrap_or("scored");
            push_finding(
                &mut provenance_only_items,
                &mut counts.provenance_only_items,
                MigrationFindingItem {
                    source_entity_type: "requirement_assessment".to_owned(),
                    source_id: clamp_source_id(&ra.pk),
                    source_label: clamp_source_id(&format!("Requirement assessment {req_label}")),
                    category: MigrationFindingCategory::NoInferredPass,
                    reason_code: "source_assessment_verdict_not_imported".to_owned(),
                    detail: format!(
                        "CISO Assistant assessment verdict ('{verdict}') is retained as provenance only and never becomes a passed check or control evidence link."
                    ),
                    governing_date: None,
                },
            )
            .map_err(|()| overflow())?;
        }
    }

    for node in &task_nodes {
        let tpl_name = str_field(&node.fields, "task_template")
            .and_then(|pk| task_templates.get(pk))
            .and_then(|tpl| str_field(&tpl.fields, "name"));
        let label = tpl_name
            .or_else(|| str_field(&node.fields, "name"))
            .unwrap_or(node.pk.as_str());
        let status = str_field(&node.fields, "status").unwrap_or("recorded");
        let governing_date = str_field(&node.fields, "due_date")
            .or_else(|| str_field(&node.fields, "scheduled_date"))
            .and_then(parse_date_utc);
        push_finding(
            &mut provenance_only_items,
            &mut counts.provenance_only_items,
            MigrationFindingItem {
                source_entity_type: "task_node".to_owned(),
                source_id: clamp_source_id(&node.pk),
                source_label: clamp_source_id(label),
                category: MigrationFindingCategory::NoInferredPass,
                reason_code: "source_task_result_not_imported".to_owned(),
                detail: format!(
                    "CISO Assistant task occurrence (status '{status}') is retained as provenance only and never becomes a passed check or control evidence link."
                ),
                governing_date,
            },
        )
        .map_err(|()| overflow())?;
    }

    Ok(MigrationPlan {
        archive_digest: archive.archive_digest.clone(),
        source_workspace_id: archive.source_workspace_id.clone(),
        source_workspace_name: archive.source_workspace_name.clone(),
        already_imported: snapshot.existing_import_id.is_some(),
        existing_import_id: snapshot.existing_import_id,
        counts,
        preserved_records,
        missing_links,
        unsupported_items,
        outside_period_evidence,
        provenance_only_items,
        controls: planned_controls,
        evidence_documents: planned_documents,
        pins: planned_pins,
        policies: planned_policies,
        requirement_mappings: planned_req_mappings,
        policy_control_links: planned_policy_links,
    })
}

#[allow(clippy::too_many_arguments)]
fn convert_and_plan_policy(
    source_id: &str,
    source_version: &str,
    title: &str,
    raw_content: Option<&str>,
    has_binary_attachment: bool,
    owner_member_id: &str,
    source_status: Option<&str>,
    source_published_at: Option<&str>,
    snapshot: &WorkspaceSnapshot,
    preserved_records: &mut Vec<MigrationPreviewPreservedItem>,
    unsupported_items: &mut Vec<MigrationFindingItem>,
    counts: &mut MigrationCounts,
) -> Result<Option<PlannedPolicy>, ()> {
    let Some(raw) = raw_content.filter(|text| !text.trim().is_empty()) else {
        let (reason_code, detail) = if has_binary_attachment {
            (
                "binary_only_policy",
                "Binary-only policy files (PDF/DOCX) have no native home in Open Compliance's plain-text policy register.",
            )
        } else {
            (
                "empty_policy_content",
                "Policy has no textual content to import into Open Compliance.",
            )
        };
        push_finding(
            unsupported_items,
            &mut counts.unsupported_items,
            MigrationFindingItem {
                source_entity_type: "policy".to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(title),
                category: MigrationFindingCategory::UnsupportedField,
                reason_code: reason_code.to_owned(),
                detail: detail.to_owned(),
                governing_date: source_published_at.and_then(parse_date_utc),
            },
        )?;
        return Ok(None);
    };

    let conversion = convert_policy_html(raw);
    if conversion.stripped_images > 0 {
        push_finding(
            unsupported_items,
            &mut counts.unsupported_items,
            MigrationFindingItem {
                source_entity_type: "policy".to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(title),
                category: MigrationFindingCategory::UnsupportedField,
                reason_code: "policy_embedded_images_stripped".to_owned(),
                detail: format!(
                    "Stripped {} embedded HTML image(s); Open Compliance policies store plain text only.",
                    conversion.stripped_images
                ),
                governing_date: source_published_at.and_then(parse_date_utc),
            },
        )?;
    }

    let (text, char_count) = match conversion.outcome {
        PolicyTextOutcome::Valid { text, char_count } => (text, char_count),
        PolicyTextOutcome::Empty => {
            push_finding(
                unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(source_id),
                    source_label: clamp_source_id(title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "empty_policy_content".to_owned(),
                    detail: "Policy HTML yielded empty plain text after conversion.".to_owned(),
                    governing_date: source_published_at.and_then(parse_date_utc),
                },
            )?;
            return Ok(None);
        }
        PolicyTextOutcome::ExceedsCharLimit { char_count } => {
            push_finding(
                unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(source_id),
                    source_label: clamp_source_id(title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "policy_exceeds_char_limit".to_owned(),
                    detail: format!(
                        "Converted policy plain text is {char_count} characters, exceeding Open Compliance's 16,000-character limit."
                    ),
                    governing_date: source_published_at.and_then(parse_date_utc),
                },
            )?;
            return Ok(None);
        }
        PolicyTextOutcome::DisallowedCharacters => {
            push_finding(
                unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(source_id),
                    source_label: clamp_source_id(title),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "policy_disallowed_characters".to_owned(),
                    detail: "Converted policy text contains disallowed control characters."
                        .to_owned(),
                    governing_date: source_published_at.and_then(parse_date_utc),
                },
            )?;
            return Ok(None);
        }
        PolicyTextOutcome::UnsupportedMarkup => {
            push_finding(
                unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(source_id),
                    source_label: clamp_source_id(title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "policy_unsupported_markup".to_owned(),
                    detail: "Policy text contains Markdown markers (# headings, **, or backticks) disallowed in Open Compliance plain-text policies.".to_owned(),
                    governing_date: source_published_at.and_then(parse_date_utc),
                },
            )?;
            return Ok(None);
        }
    };

    let content_digest = evidence_store::sha256(text.as_bytes());
    let existing_link =
        snapshot
            .source_links
            .get(&("policy".to_owned(), source_id.to_owned(), String::new()));
    let existing_policy_id = existing_link.and_then(|link| link.target_id.parse::<i64>().ok());

    let action = if existing_policy_id.is_some() {
        checked_inc(&mut counts.policies_reused)?;
        MigrationRecordAction::Reuse
    } else {
        checked_inc(&mut counts.policies_created)?;
        MigrationRecordAction::Create
    };

    preserved_records.push(MigrationPreviewPreservedItem {
        source_entity_type: "policy".to_owned(),
        source_id: clamp_source_id(source_id),
        source_version: Some(source_version.to_owned()),
        source_code: None,
        label: title.to_owned(),
        target_entity_type: "program_policy".to_owned(),
        action,
        existing_target_id: existing_policy_id.map(|id| id.to_string()),
        governing_date: source_published_at.and_then(parse_date_utc),
        content_digest: Some(format!("sha256:{content_digest}")),
        detail: Some(format!(
            "Plain text: {char_count} chars (imported as draft)"
        )),
    });

    Ok(Some(PlannedPolicy {
        source_id: source_id.to_owned(),
        source_version: source_version.to_owned(),
        title: title.to_owned(),
        content: text,
        content_digest,
        owner_member_id: owner_member_id.to_owned(),
        existing_policy_id,
        source_metadata: serde_json::json!({
            "sourceStatus": source_status,
            "sourcePublishedAt": source_published_at,
        }),
    }))
}

#[allow(clippy::too_many_arguments)]
fn resolve_owner(
    fields: &Map<String, Value>,
    entity_type: &str,
    source_id: &str,
    source_label: &str,
    user_emails: &BTreeMap<String, String>,
    workspace_owners: &HashMap<String, String>,
    fallback_member_id: &str,
    missing_links: &mut Vec<MigrationFindingItem>,
    unsupported_items: &mut Vec<MigrationFindingItem>,
    counts: &mut MigrationCounts,
) -> Result<String, ()> {
    let raw_owners = string_list_field(fields, "owner");
    if raw_owners.len() > 1 {
        push_finding(
            unsupported_items,
            &mut counts.unsupported_items,
            MigrationFindingItem {
                source_entity_type: entity_type.to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(source_label),
                category: MigrationFindingCategory::UnsupportedField,
                reason_code: "multiple_owners_not_supported".to_owned(),
                detail: format!(
                    "Open Compliance supports a single owner; {} additional owner(s) were not imported.",
                    raw_owners.len().saturating_sub(1)
                ),
                governing_date: None,
            },
        )?;
    }

    let mut unmatched_emails = Vec::new();
    for owner_ref in &raw_owners {
        let email = if owner_ref.contains('@') {
            Some(owner_ref.trim().to_ascii_lowercase())
        } else {
            user_emails.get(owner_ref).cloned()
        };
        if let Some(email) = email {
            if let Some(member_id) = workspace_owners.get(&email) {
                return Ok(member_id.clone());
            }
            unmatched_emails.push(email);
        } else {
            unmatched_emails.push(owner_ref.clone());
        }
    }

    if !unmatched_emails.is_empty() {
        push_finding(
            missing_links,
            &mut counts.missing_links,
            MigrationFindingItem {
                source_entity_type: entity_type.to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(source_label),
                category: MigrationFindingCategory::MissingLink,
                reason_code: "unresolved_owner_email".to_owned(),
                detail: format!(
                    "Owner ({}) did not match an active Open Compliance control owner; defaulting to importing operator.",
                    unmatched_emails.join(", ")
                ),
                governing_date: None,
            },
        )?;
    }

    Ok(fallback_member_id.to_owned())
}

fn normalize_policy_title(
    raw: &str,
    source_id: &str,
    unsupported_items: &mut Vec<MigrationFindingItem>,
    counts: &mut MigrationCounts,
) -> Result<String, ()> {
    let clean = sanitize_single_line(raw);
    if clean.is_empty() {
        return Ok(truncate_chars(source_id, TITLE_MAX));
    }
    if clean.chars().count() > TITLE_MAX {
        let truncated = truncate_chars(&clean, TITLE_MAX);
        push_finding(
            unsupported_items,
            &mut counts.unsupported_items,
            MigrationFindingItem {
                source_entity_type: "policy".to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(&truncated),
                category: MigrationFindingCategory::UnsupportedField,
                reason_code: "field_truncated".to_owned(),
                detail: format!("Policy title exceeded {TITLE_MAX} characters and was truncated."),
                governing_date: None,
            },
        )?;
        return Ok(truncated);
    }
    Ok(clean)
}

fn match_custom_pack(
    custom_packs: &[(PackKey, String)],
    urn: Option<&str>,
    ref_id: Option<&str>,
    name: Option<&str>,
) -> Option<PackKey> {
    let candidates: Vec<String> = [urn, ref_id, name]
        .into_iter()
        .flatten()
        .map(normalize_token)
        .filter(|token| !token.is_empty())
        .collect();
    for (key, pack_name) in custom_packs {
        let key_fw = normalize_token(&key.framework);
        let key_name = normalize_token(pack_name);
        if candidates.iter().any(|candidate| {
            candidate == &key_fw || candidate == &key_name || candidate.ends_with(&key_fw)
        }) {
            return Some(key.clone());
        }
    }
    None
}

fn requirement_code_from_node(node: &DjangoObject) -> String {
    if let Some(ref_id) = str_field(&node.fields, "ref_id")
        && !ref_id.is_empty()
    {
        return ref_id.to_owned();
    }
    if let Some(urn) = str_field(&node.fields, "urn")
        && let Some(last) = urn.rsplit(':').next()
        && !last.is_empty()
    {
        return last.to_owned();
    }
    node.pk.clone()
}

fn resolve_code_in_pack(
    lookup: &PackRequirementLookup,
    raw_code: &str,
) -> Option<(String, bool, Option<i64>)> {
    let trimmed = raw_code.trim();
    if trimmed.is_empty() {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(found) = lookup.requirements.get(&upper) {
        return Some(found.clone());
    }
    // Normalize GDPR article variants such as "Art. 5" or "Article 5" -> "ART-5".
    let lower = trimmed.to_ascii_lowercase();
    let gdpr_num = lower
        .strip_prefix("article ")
        .or_else(|| lower.strip_prefix("art. "))
        .or_else(|| lower.strip_prefix("art."))
        .or_else(|| lower.strip_prefix("art "))
        .map(str::trim);
    if let Some(num) = gdpr_num {
        let candidate = format!("ART-{}", num.to_ascii_uppercase());
        if let Some(found) = lookup.requirements.get(&candidate) {
            return Some(found.clone());
        }
    }
    None
}

fn parse_governing_date(
    rev: &DjangoObject,
    manifest: Option<&ManifestEntry>,
    evidence: &DjangoObject,
) -> Option<NaiveDate> {
    str_field(&rev.fields, "created_at")
        .and_then(parse_date_utc)
        .or_else(|| {
            manifest
                .and_then(|m| m.created_at.as_deref())
                .and_then(parse_date_utc)
        })
        .or_else(|| str_field(&evidence.fields, "created_at").and_then(parse_date_utc))
}

fn parse_date_utc(raw: &str) -> Option<NaiveDate> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let date = if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        dt.with_timezone(&Utc).date_naive()
    } else if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        date
    } else {
        return None;
    };
    (1..=9999).contains(&date.year()).then_some(date)
}

fn str_field<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    fields
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn int_field(fields: &Map<String, Value>, key: &str) -> Option<i32> {
    match fields.get(key) {
        Some(Value::Number(n)) => n.as_i64().and_then(|v| i32::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse::<i32>().ok(),
        _ => None,
    }
}

fn bool_field(fields: &Map<String, Value>, key: &str) -> Option<bool> {
    fields.get(key).and_then(Value::as_bool)
}

fn string_list_field(fields: &Map<String, Value>, key: &str) -> Vec<String> {
    match fields.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => {
                    let trimmed = s.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                }
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_owned()]
            }
        }
        _ => Vec::new(),
    }
}

fn collect_non_empty_fields(
    fields: &Map<String, Value>,
    keys: &[&'static str],
) -> Vec<&'static str> {
    let mut present = Vec::new();
    for &key in keys {
        let Some(value) = fields.get(key) else {
            continue;
        };
        let non_empty = match value {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(_) => true,
            Value::String(s) => {
                let t = s.trim();
                !t.is_empty() && t != "--"
            }
            Value::Array(arr) => !arr.is_empty(),
            Value::Object(obj) => !obj.is_empty(),
        };
        if non_empty {
            present.push(key);
        }
    }
    present
}

fn revision_sort_key(rev: &DjangoObject) -> (i32, String, String) {
    let version = int_field(&rev.fields, "version_number").unwrap_or(0);
    let created = str_field(&rev.fields, "created_at")
        .unwrap_or("")
        .to_owned();
    (version, created, rev.pk.clone())
}

fn revision_version_label(rev: &DjangoObject) -> String {
    if let Some(version) = str_field(&rev.fields, "version_number") {
        return truncate_chars(version, 128);
    }
    if let Some(version) = int_field(&rev.fields, "version_number") {
        return version.to_string();
    }
    "1".to_owned()
}

fn object_label(obj: &DjangoObject, fallback_kind: &str) -> String {
    let text = str_field(&obj.fields, "name")
        .or_else(|| str_field(&obj.fields, "title"))
        .or_else(|| str_field(&obj.fields, "ref_id"))
        .unwrap_or(fallback_kind);
    clamp_source_id(text)
}

fn sanitize_single_line(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_control() || unsafe_file_name_char(ch) {
                ' '
            } else {
                ch
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_multiline(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
        .collect::<String>()
        .trim()
        .to_owned()
}

fn clamp_source_id(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        "unknown".to_owned()
    } else {
        truncate_chars(trimmed, SOURCE_ID_MAX)
    }
}

fn push_finding(
    target: &mut Vec<MigrationFindingItem>,
    counter: &mut i64,
    item: MigrationFindingItem,
) -> Result<(), ()> {
    checked_inc(counter)?;
    target.push(item);
    Ok(())
}
