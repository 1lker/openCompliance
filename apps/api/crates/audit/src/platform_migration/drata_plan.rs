//! Dry-run planner for Drata Public API v2 migration snapshots.
//!
//! Performs read-only workspace lookups (zero mutations) to produce the exact same
//! [`MigrationPlan`] executed by [`super::execute`] for CISO Assistant backups, classifying every
//! Drata record into: preserved records, missing links, unsupported fields/files/entities,
//! outside-period evidence, and provenance-only (`no_inferred_pass`) items.
//!
//! No-inferred-pass invariant: Drata monitoring test verdicts (`PASSED`, `READY`, `PREAUDIT`,
//! `FAILED`, `ERROR`), framework/control `isReady` flags, and audit statuses are recorded strictly
//! as [`MigrationFindingCategory::NoInferredPass`] provenance items and NEVER populate
//! `checks`, `connector_check_records`, `custom_rule_results`, or `control_evidence_links`.
//!
//! Mapping rules follow Drata Public API v2 (`https://developers.drata.com/openapi/reference/v2/overview/`
//! and `https://developers.drata.com/page-data/openapi/reference/v2/overview/page-data.json`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::NaiveDate;
use serde_json::json;
use sqlx::PgConnection;

use crate::{
    AppError,
    access::Member,
    errors,
    evidence_documents::{self, ImportFileError, settings::DocumentLimits, unsafe_file_name_char},
    evidence_store,
    framework_packs::catalogue,
};

use super::{
    archive::{AttachmentPayload, sanitize_multiline, sanitize_single_line, truncate_chars},
    constants::{EXTERNAL_CODE_MAX, TEXT_MAX, TITLE_MAX},
    drata_snapshot::{
        DRATA_EXPAND_CAP, DrataEvidenceArtifact, DrataPolicyVersion, DrataSubcollection, DrataUser,
        ParsedDrataSnapshot,
    },
    plan::{
        MigrationOptions, MigrationPlan, PackKey, PackOriginKey, PlannedControl,
        PlannedEvidenceDocument, PlannedEvidenceVersion, PlannedPin, PlannedPolicy,
        PlannedPolicyControlLink, PlannedRequirementMapping, WorkspaceSnapshot, clamp_source_id,
        convert_and_plan_policy, file_extension, format_bytes, format_count, format_human_date,
        format_oversized_detail, load_workspace_snapshot_for, match_custom_pack,
        match_shipped_framework, normalize_policy_title, normalize_token, parse_date_utc, plural,
        push_finding, resolve_code_in_pack,
    },
    types::{
        MigrationCounts, MigrationFindingCategory, MigrationFindingItem,
        MigrationObservationPeriod, MigrationPreviewPreservedItem, MigrationRecordAction,
        checked_inc,
    },
};

/// Explicit Drata `FrameworkTagEnum` / slug mappings to Open Compliance shipped packs.
///
/// Every entry is checked dynamically against [`catalogue::find`] so only shipped packs present in
/// this build are matched. Drata's legacy `ISO27001` (2013 edition) is deliberately excluded and
/// never mapped to `iso-iec-27001/2022`; `UK_GDPR` maps strictly to `uk-gdpr`, never `eu-gdpr`.
const DRATA_SHIPPED_TAG_MAP: &[(&str, &str, &str)] = &[
    ("SOC_2", "aicpa-soc2-security", "2017"),
    ("SOC2", "aicpa-soc2-security", "2017"),
    ("ISO270012022", "iso-iec-27001", "2022"),
    ("ISO_27001_2022", "iso-iec-27001", "2022"),
    ("GDPR", "eu-gdpr", "2016-679"),
    ("EU_GDPR", "eu-gdpr", "2016-679"),
    ("UK_GDPR", "uk-gdpr", "2016-679-uk-2026-09-30"),
    ("NIS2", "eu-nis2", "2022-2555-2024-2690"),
    ("EU_NIS2", "eu-nis2", "2022-2555-2024-2690"),
    ("DORA", "eu-dora", "2022-2554-l2-2024-2025"),
    ("EU_DORA", "eu-dora", "2022-2554-l2-2024-2025"),
    ("EU_AI_ACT", "eu-ai-act", "2024-1689-2026-07-27"),
    ("EU_CRA", "eu-cra", "2024-2847"),
    ("CRA", "eu-cra", "2024-2847"),
    ("CYBER_ESSENTIALS", "uk-cyber-essentials", "v3.3"),
    ("CYBER_ESSENTIALS_PLUS", "uk-cyber-essentials", "v3.3"),
    ("UK_CYBER_ESSENTIALS", "uk-cyber-essentials", "v3.3"),
    (
        "ESSENTIAL_EIGHT",
        "au-essential-eight",
        "2023-11-ism-2026.09.4",
    ),
    (
        "AU_ESSENTIAL_EIGHT",
        "au-essential-eight",
        "2023-11-ism-2026.09.4",
    ),
    ("KVKK", "tr-kvkk", "6698-2024"),
    ("TR_KVKK", "tr-kvkk", "6698-2024"),
    ("TR_BIG_REHBERI", "tr-big-rehberi", "1.1-2026-03"),
];

const DRATA_SHIPPED_SLUG_MAP: &[(&str, &str, &str)] = &[
    ("soc-2", "aicpa-soc2-security", "2017"),
    ("soc2", "aicpa-soc2-security", "2017"),
    ("soc-2-2017", "aicpa-soc2-security", "2017"),
    ("iso-27001-2022", "iso-iec-27001", "2022"),
    ("iso27001-2022", "iso-iec-27001", "2022"),
    ("iso-iec-27001-2022", "iso-iec-27001", "2022"),
    ("gdpr", "eu-gdpr", "2016-679"),
    ("eu-gdpr", "eu-gdpr", "2016-679"),
    ("uk-gdpr", "uk-gdpr", "2016-679-uk-2026-09-30"),
    ("nis2", "eu-nis2", "2022-2555-2024-2690"),
    ("nis-2", "eu-nis2", "2022-2555-2024-2690"),
    ("eu-nis2", "eu-nis2", "2022-2555-2024-2690"),
    ("dora", "eu-dora", "2022-2554-l2-2024-2025"),
    ("eu-dora", "eu-dora", "2022-2554-l2-2024-2025"),
    ("eu-ai-act", "eu-ai-act", "2024-1689-2026-07-27"),
    ("eu-cra", "eu-cra", "2024-2847"),
    ("cra", "eu-cra", "2024-2847"),
    ("cyber-essentials", "uk-cyber-essentials", "v3.3"),
    ("cyber-essentials-plus", "uk-cyber-essentials", "v3.3"),
    ("uk-cyber-essentials", "uk-cyber-essentials", "v3.3"),
    (
        "essential-eight",
        "au-essential-eight",
        "2023-11-ism-2026.09.4",
    ),
    (
        "au-essential-eight",
        "au-essential-eight",
        "2023-11-ism-2026.09.4",
    ),
    ("kvkk", "tr-kvkk", "6698-2024"),
    ("tr-kvkk", "tr-kvkk", "6698-2024"),
    ("tr-big-rehberi", "tr-big-rehberi", "1.1-2026-03"),
];

/// Drata `FrameworkTagEnum` values that explicitly represent a legacy or incompatible edition and
/// must never fall back to a shipped pack by display name.
const DRATA_LEGACY_UNMAPPED_TAGS: &[&str] = &["ISO27001", "ISO_27001", "ISO270012013", "CUSTOM"];

/// Maps a Drata framework's `tag` (`FrameworkTagEnum`), `slug`, or `name` to one of Open
/// Compliance's shipped framework packs `(framework, edition)` by exact match only.
/// Never matches by substring and never maps Drata legacy `ISO27001` (2013) onto 2022.
pub fn match_drata_shipped_framework(
    tag: Option<&str>,
    slug: Option<&str>,
    name: Option<&str>,
) -> Option<(&'static str, &'static str)> {
    if let Some(raw_tag) = tag.map(str::trim).filter(|t| !t.is_empty()) {
        let upper = raw_tag.to_ascii_uppercase();
        if DRATA_LEGACY_UNMAPPED_TAGS.contains(&upper.as_str()) {
            return None;
        }
        for &(drata_tag, fw, ed) in DRATA_SHIPPED_TAG_MAP {
            if upper == drata_tag
                && let Some(pack) = catalogue::find(fw, ed)
            {
                return Some((pack.framework(), pack.edition()));
            }
        }
    }

    if let Some(raw_slug) = slug.map(str::trim).filter(|s| !s.is_empty()) {
        let norm_slug = normalize_token(raw_slug);
        if norm_slug == "iso-27001" || norm_slug == "iso27001" || norm_slug == "iso-27001-2013" {
            return None;
        }
        for &(drata_slug, fw, ed) in DRATA_SHIPPED_SLUG_MAP {
            if norm_slug == drata_slug
                && let Some(pack) = catalogue::find(fw, ed)
            {
                return Some((pack.framework(), pack.edition()));
            }
        }
    }

    // Fall back to exact match against `catalogue::all()` identifiers only when neither `tag`
    // nor `slug` identified a distinct unmapped Drata tag (such as `HIPAA` or `PCI4`).
    let tag_present = tag.is_some_and(|t| !t.trim().is_empty());
    if !tag_present {
        return match_shipped_framework(None, slug, name);
    }
    match_shipped_framework(None, slug, None)
}

enum ResolvedDrataRequirement {
    Mappable {
        pack: PackKey,
        pack_name: String,
        identifier: String,
        db_requirement_id: Option<i64>,
    },
    Section {
        pack: PackKey,
        pack_name: String,
        identifier: String,
    },
    UnmappedCode {
        pack: PackKey,
        pack_name: String,
        code: String,
    },
    UnmappedFramework {
        framework_label: String,
        code: String,
    },
}

/// Builds a complete dry-run migration plan from a parsed Drata Public API v2 snapshot.
pub(crate) async fn build_drata_plan(
    connection: &mut PgConnection,
    member: &Member,
    limits: &DocumentLimits,
    parsed: &ParsedDrataSnapshot,
    options: &MigrationOptions,
) -> Result<MigrationPlan, AppError> {
    let snapshot = load_workspace_snapshot_for(
        connection,
        member,
        &parsed.archive_digest,
        &parsed.source_workspace_id,
        options,
    )
    .await?;
    plan_drata_with_snapshot(&snapshot, member, limits, parsed, options)
}

/// Pure dry-run Drata planner operating against a preloaded [`WorkspaceSnapshot`].
pub(crate) fn plan_drata_with_snapshot(
    snapshot: &WorkspaceSnapshot,
    member: &Member,
    limits: &DocumentLimits,
    parsed: &ParsedDrataSnapshot,
    options: &MigrationOptions,
) -> Result<MigrationPlan, AppError> {
    let doc = &parsed.snapshot;
    let window = options
        .observation_period
        .and_then(MigrationObservationPeriod::into_window);

    let mut counts = MigrationCounts::default();
    let mut preserved_records = Vec::new();
    let mut missing_links = Vec::new();
    let mut unsupported_items = Vec::new();
    let mut outside_period_evidence = Vec::new();
    let mut provenance_only_items = Vec::new();

    let overflow =
        || errors::database_unavailable(sqlx::Error::Protocol("migration count overflow".into()));

    // 1. Index Drata users (`id -> lowercased email`) for owner resolution.
    let mut user_emails: BTreeMap<u64, String> = BTreeMap::new();
    for user in &doc.users {
        if let Some(email) = user.email.as_deref().filter(|e| !e.is_empty()) {
            user_emails
                .entry(user.id)
                .or_insert_with(|| email.to_owned());
        }
    }

    // 2. Resolve frameworks and requirements.
    let mut seen_frameworks: HashSet<u64> = HashSet::new();
    let mut matched_frameworks: HashMap<u64, PackKey> = HashMap::new();
    let mut unmapped_frameworks: HashMap<u64, String> = HashMap::new();
    let mut resolved_requirements: HashMap<u64, ResolvedDrataRequirement> = HashMap::new();
    let mut requirement_control_edges: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut seen_requirements: HashSet<u64> = HashSet::new();

    for fw in &doc.frameworks {
        let fw_label = if !fw.name.is_empty() {
            fw.name.clone()
        } else if let Some(tag) = fw.tag.as_deref() {
            tag.to_owned()
        } else if let Some(slug) = fw.slug.as_deref() {
            slug.to_owned()
        } else {
            "Unnamed framework".to_owned()
        };
        if !seen_frameworks.insert(fw.id) {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "framework".to_owned(),
                    source_id: clamp_source_id(&fw.id.to_string()),
                    source_label: clamp_source_id(&fw_label),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "duplicate_source_record".to_owned(),
                    detail: format!(
                        "Drata framework ID {} appeared again in the snapshot.",
                        fw.id
                    ),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let matched_pack = if let Some((framework, edition)) = match_drata_shipped_framework(
            fw.tag.as_deref(),
            fw.slug.as_deref(),
            Some(fw.name.as_str()),
        ) {
            Some(PackKey {
                origin: PackOriginKey::Shipped,
                framework: framework.to_owned(),
                edition: edition.to_owned(),
            })
        } else {
            match_custom_pack(
                &snapshot.active_custom_packs,
                None,
                fw.slug.as_deref().or(fw.tag.as_deref()),
                (!fw.name.is_empty()).then_some(fw.name.as_str()),
            )
        };

        let fw_key = if let Some(pack_key) = matched_pack {
            let key = pack_key.framework.clone();
            matched_frameworks.insert(fw.id, pack_key);
            Some(key)
        } else {
            unmapped_frameworks.insert(fw.id, fw_label.clone());
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "framework".to_owned(),
                    source_id: clamp_source_id(&fw.id.to_string()),
                    source_label: clamp_source_id(&fw_label),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "unmapped_framework".to_owned(),
                    detail: "Framework not matched to an active or shipped pack".to_owned(),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            None
        };

        // No-inferred-pass: Drata `isReady` is recomputed by Open Compliance and never imported.
        if fw.is_ready == Some(true) {
            push_finding(
                &mut provenance_only_items,
                &mut counts.provenance_only_items,
                MigrationFindingItem {
                    source_entity_type: "framework_readiness".to_owned(),
                    source_id: clamp_source_id(&fw.id.to_string()),
                    source_label: clamp_source_id(&fw_label),
                    category: MigrationFindingCategory::NoInferredPass,
                    reason_code: "source_readiness_flag_not_imported".to_owned(),
                    detail: "Drata framework readiness flag (isReady) is kept as provenance only."
                        .to_owned(),
                    governing_date: None,
                    framework_key: fw_key.clone(),
                },
            )
            .map_err(|()| overflow())?;
        }

        for req in &fw.requirements {
            if !seen_requirements.insert(req.id) {
                let req_label = if !req.code.is_empty() {
                    format!("{fw_label} {}", req.code)
                } else {
                    format!("{fw_label} requirement")
                };
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "requirement_node".to_owned(),
                        source_id: clamp_source_id(&req.id.to_string()),
                        source_label: clamp_source_id(&req_label),
                        category: MigrationFindingCategory::ValidationRejected,
                        reason_code: "duplicate_source_record".to_owned(),
                        detail: format!(
                            "Drata requirement ID {} appeared again in the snapshot.",
                            req.id
                        ),
                        governing_date: None,
                        framework_key: fw_key.clone(),
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }

            if req.controls_truncated
                || (req.control_ids.is_empty() && req.controls.len() >= DRATA_EXPAND_CAP)
            {
                let req_label = if !req.code.is_empty() {
                    format!("{fw_label} {}", req.code)
                } else {
                    format!("{fw_label} requirement")
                };
                push_finding(
                    &mut missing_links,
                    &mut counts.missing_links,
                    MigrationFindingItem {
                        source_entity_type: "requirement_mapping".to_owned(),
                        source_id: clamp_source_id(&req.id.to_string()),
                        source_label: clamp_source_id(&req_label),
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "expand_truncation_detected".to_owned(),
                        detail: format!(
                            "Drata requirement controls expand[] reached the {DRATA_EXPAND_CAP}-item cap without companion endpoint pagination."
                        ),
                        governing_date: None,
                        framework_key: fw_key.clone(),
                    },
                )
                .map_err(|()| overflow())?;
            }

            for &ctrl_id in &req.control_ids {
                requirement_control_edges.insert((ctrl_id, req.id));
            }
            for ctrl in &req.controls {
                requirement_control_edges.insert((ctrl.id, req.id));
            }

            let raw_code = if !req.code.is_empty() {
                req.code.clone()
            } else {
                req.id.to_string()
            };

            if let Some(pack_key) = matched_frameworks.get(&fw.id) {
                let pack_name = snapshot
                    .pack_names
                    .get(pack_key)
                    .cloned()
                    .unwrap_or_else(|| pack_key.framework.clone());
                if let Some(lookup) = snapshot.pack_lookups.get(pack_key) {
                    if let Some((canonical, is_section, db_req_id)) =
                        resolve_code_in_pack(lookup, &raw_code)
                    {
                        if is_section {
                            resolved_requirements.insert(
                                req.id,
                                ResolvedDrataRequirement::Section {
                                    pack: pack_key.clone(),
                                    pack_name,
                                    identifier: canonical,
                                },
                            );
                        } else {
                            resolved_requirements.insert(
                                req.id,
                                ResolvedDrataRequirement::Mappable {
                                    pack: pack_key.clone(),
                                    pack_name,
                                    identifier: canonical,
                                    db_requirement_id: db_req_id,
                                },
                            );
                        }
                    } else {
                        resolved_requirements.insert(
                            req.id,
                            ResolvedDrataRequirement::UnmappedCode {
                                pack: pack_key.clone(),
                                pack_name,
                                code: raw_code,
                            },
                        );
                    }
                }
            } else {
                resolved_requirements.insert(
                    req.id,
                    ResolvedDrataRequirement::UnmappedFramework {
                        framework_label: fw_label.clone(),
                        code: raw_code,
                    },
                );
            }
        }
    }

    // 3. Plan controls (`doc.controls`).
    let mut seen_controls: HashSet<u64> = HashSet::new();
    let mut planned_controls = Vec::new();
    let mut valid_control_map: HashMap<u64, usize> = HashMap::new();
    let mut all_control_names: HashMap<u64, String> = HashMap::new();
    let mut control_evidence_edges: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut control_test_edges: BTreeSet<(u64, u64)> = BTreeSet::new();
    type ExtraControlReqMeta = (Option<u64>, Option<String>, Option<String>);
    let mut extra_control_req_meta: HashMap<u64, ExtraControlReqMeta> = HashMap::new();

    for ctrl in &doc.controls {
        if !seen_controls.insert(ctrl.id) {
            let label = if !ctrl.name.is_empty() {
                ctrl.name.clone()
            } else {
                "Duplicate control".to_owned()
            };
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl.id.to_string()),
                    source_label: clamp_source_id(&label),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "duplicate_source_record".to_owned(),
                    detail: format!(
                        "Drata control ID {} appeared again in the snapshot.",
                        ctrl.id
                    ),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let ctrl_source_id = ctrl.id.to_string();
        let clean_title = sanitize_single_line(&ctrl.name);
        if clean_title.is_empty() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl_source_id),
                    source_label: "Control with missing title".to_owned(),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "empty_control_title".to_owned(),
                    detail: "Control has no title and could not be imported".to_owned(),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let title = if clean_title.chars().count() > TITLE_MAX {
            let truncated = truncate_chars(&clean_title, TITLE_MAX);
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl_source_id),
                    source_label: clamp_source_id(&truncated),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "field_truncated".to_owned(),
                    detail: format!("Title truncated to {TITLE_MAX} characters."),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            truncated
        } else {
            clean_title
        };
        all_control_names.insert(ctrl.id, title.clone());

        let external_code = match ctrl.code.as_deref() {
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
                            source_id: clamp_source_id(&ctrl_source_id),
                            source_label: clamp_source_id(&title),
                            category: MigrationFindingCategory::UnsupportedField,
                            reason_code: "invalid_external_code".to_owned(),
                            detail: format!(
                                "Drata control code omitted (must be 1–{EXTERNAL_CODE_MAX} characters without control characters)."
                            ),
                            governing_date: None,
                            framework_key: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                    None
                }
            }
            _ => None,
        };

        let raw_objective = ctrl
            .description
            .as_deref()
            .or(ctrl.activity.as_deref())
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
                    source_id: clamp_source_id(&ctrl_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "field_truncated".to_owned(),
                    detail: format!(
                        "Description truncated to {} characters.",
                        format_count(TEXT_MAX)
                    ),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            truncate_chars(&clean_objective, TEXT_MAX)
        } else {
            clean_objective
        };

        let scope = if ctrl.description.is_some()
            && let Some(activity) = ctrl.activity.as_deref()
            && !activity.is_empty()
        {
            if activity.chars().count() > TEXT_MAX {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "control".to_owned(),
                        source_id: clamp_source_id(&ctrl_source_id),
                        source_label: clamp_source_id(&title),
                        category: MigrationFindingCategory::UnsupportedField,
                        reason_code: "field_truncated".to_owned(),
                        detail: format!(
                            "Activity scope truncated to {} characters.",
                            format_count(TEXT_MAX)
                        ),
                        governing_date: None,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
                truncate_chars(activity, TEXT_MAX)
            } else {
                activity.to_owned()
            }
        } else if let Some(ws_name) = doc.workspace.name.as_deref() {
            truncate_chars(&format!("Drata workspace: {ws_name}"), TEXT_MAX)
        } else {
            "Migrated from Drata".to_owned()
        };

        let excluded = ctrl.archived_at.is_some();
        let applicability_rationale = if excluded {
            if let Some(rationale) = ctrl.rationale.as_deref()
                && !rationale.is_empty()
            {
                if rationale.chars().count() > TEXT_MAX {
                    push_finding(
                        &mut unsupported_items,
                        &mut counts.unsupported_items,
                        MigrationFindingItem {
                            source_entity_type: "control".to_owned(),
                            source_id: clamp_source_id(&ctrl_source_id),
                            source_label: clamp_source_id(&title),
                            category: MigrationFindingCategory::UnsupportedField,
                            reason_code: "field_truncated".to_owned(),
                            detail: format!(
                                "Archive rationale truncated to {} characters.",
                                format_count(TEXT_MAX)
                            ),
                            governing_date: None,
                            framework_key: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                    Some(truncate_chars(rationale, TEXT_MAX))
                } else {
                    Some(rationale.to_owned())
                }
            } else {
                let date_note = ctrl
                    .archived_at
                    .as_deref()
                    .and_then(parse_date_utc)
                    .map(|d| format!(" (archived on {}).", format_human_date(d)))
                    .unwrap_or_else(|| " with archived status.".to_owned());
                Some(format!("Migrated from Drata{date_note}"))
            }
        } else {
            None
        };

        let owner_member_id = resolve_drata_owners(
            ctrl.owners.as_ref(),
            "control",
            &ctrl_source_id,
            &title,
            &user_emails,
            &snapshot.owner_emails,
            &member.member_id,
            &mut missing_links,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        // Surface unsupported Drata control fields explicitly.
        let mut unsupported_fields = Vec::new();
        if ctrl.question.is_some() {
            unsupported_fields.push("question");
        }
        if !ctrl.topics.is_empty() {
            unsupported_fields.push("topics");
        }
        if !ctrl.custom_fields.is_empty() {
            unsupported_fields.push("custom fields");
        }
        if !ctrl.notes.is_empty() {
            unsupported_fields.push("control notes");
        }
        if !ctrl.tickets.is_empty() {
            unsupported_fields.push("external tickets");
        }
        if !unsupported_fields.is_empty() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "control".to_owned(),
                    source_id: clamp_source_id(&ctrl_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "unsupported_field".to_owned(),
                    detail: format!("Fields not stored: {}.", unsupported_fields.join(", ")),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        // No-inferred-pass: Drata control `flags.isReady` is recomputed and never trusted.
        if ctrl.flags.as_ref().and_then(|f| f.is_ready) == Some(true) {
            push_finding(
                &mut provenance_only_items,
                &mut counts.provenance_only_items,
                MigrationFindingItem {
                    source_entity_type: "control_readiness".to_owned(),
                    source_id: clamp_source_id(&ctrl_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::NoInferredPass,
                    reason_code: "source_readiness_flag_not_imported".to_owned(),
                    detail:
                        "Drata control readiness flag (flags.isReady) is kept as provenance only."
                            .to_owned(),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        // Cross-check control -> requirement links and unsupported requirement-level archive metadata.
        for creq in &ctrl.requirements {
            requirement_control_edges.insert((ctrl.id, creq.id));
            extra_control_req_meta.entry(creq.id).or_insert_with(|| {
                (
                    creq.framework_id,
                    creq.code.clone().or_else(|| creq.name.clone()),
                    creq.framework_tag.clone(),
                )
            });
            if creq.archived_at.is_some() || creq.rationale.is_some() {
                let code_label = creq
                    .code
                    .as_deref()
                    .or(creq.name.as_deref())
                    .unwrap_or("requirement");
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "requirement_mapping".to_owned(),
                        source_id: clamp_source_id(&format!("{}:{}", ctrl.id, creq.id)),
                        source_label: clamp_source_id(&format!("{title} — {code_label}")),
                        category: MigrationFindingCategory::UnsupportedField,
                        reason_code: "unsupported_field".to_owned(),
                        detail: "Requirement-level archive status and rationale are not stored in Open Compliance."
                            .to_owned(),
                        governing_date: None,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
            }
        }

        // Reconcile control <-> evidence edges from `evidenceIds` (ignoring Drata's valid/invalid split).
        if let Some(ev_ids) = &ctrl.evidence_ids {
            for &ev_id in ev_ids
                .valid_external_evidence_ids
                .iter()
                .chain(&ev_ids.invalid_external_evidence_ids)
                .chain(&ev_ids.valid_report_ids)
                .chain(&ev_ids.invalid_report_ids)
            {
                control_evidence_edges.insert((ctrl.id, ev_id));
            }
        }

        // Collect control <-> monitoring test links for explicit unmigrated-link reporting.
        if let Some(test_ids) = &ctrl.test_ids {
            for &test_id in test_ids
                .passing
                .iter()
                .chain(&test_ids.failing)
                .chain(&test_ids.monitored)
            {
                control_test_edges.insert((ctrl.id, test_id));
            }
        }

        let existing_control_id = snapshot
            .source_links
            .get(&("control".to_owned(), ctrl_source_id.clone(), String::new()))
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
            source_id: clamp_source_id(&ctrl_source_id),
            source_version: None,
            source_code: external_code.clone(),
            label: title.clone(),
            target_entity_type: "program_control".to_owned(),
            action,
            existing_target_id: existing_control_id.map(|id| id.to_string()),
            governing_date: None,
            content_digest: None,
            detail: Some(if excluded {
                "Excluded (archived in Drata)".to_owned()
            } else {
                "Applicable".to_owned()
            }),
            framework_key: None,
        });

        let index = planned_controls.len();
        valid_control_map.insert(ctrl.id, index);
        planned_controls.push(PlannedControl {
            source_id: ctrl_source_id,
            external_code,
            title,
            objective,
            scope,
            owner_member_id,
            excluded,
            applicability_rationale,
            next_review_on: options.default_next_review_on,
            existing_control_id,
            source_metadata: json!({
                "slug": ctrl.slug,
                "controlTemplateId": ctrl.control_template_id,
                "isCustomSource": ctrl.control_template_id.is_none(),
                "archivedAt": ctrl.archived_at,
                "sourceCreatedAt": ctrl.created_at,
                "sourceUpdatedAt": ctrl.updated_at,
            }),
        });
    }

    // 4. Plan evidence documents, artifact versions, and control-document pins.
    let mut seen_evidence: HashSet<u64> = HashSet::new();
    let mut unique_evidence = Vec::new();
    let mut evidence_by_id: HashMap<u64, &super::drata_snapshot::DrataEvidence> = HashMap::new();
    let mut evidence_names_raw: HashMap<u64, String> = HashMap::new();

    for ev in &doc.evidence {
        let raw_label = if !ev.name.is_empty() {
            ev.name.clone()
        } else {
            "Unnamed evidence".to_owned()
        };
        if !seen_evidence.insert(ev.id) {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(&ev.id.to_string()),
                    source_label: clamp_source_id(&raw_label),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "duplicate_source_record".to_owned(),
                    detail: format!(
                        "Drata evidence ID {} appeared again in the snapshot.",
                        ev.id
                    ),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }
        evidence_names_raw.insert(ev.id, raw_label);
        evidence_by_id.insert(ev.id, ev);
        unique_evidence.push(ev);
        if let Some(controls) = &ev.controls {
            for ctrl in &controls.data {
                control_evidence_edges.insert((ctrl.id, ev.id));
            }
        }
    }

    // Validate control <-> evidence edges and detect unresolved truncation on `evidence.controls`.
    let mut controls_by_evidence: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut reconciled_controls_count: HashMap<u64, u64> = HashMap::new();

    for &(ctrl_id, ev_id) in &control_evidence_edges {
        if let Some(entry) = reconciled_controls_count.get_mut(&ev_id) {
            *entry = entry.checked_add(1).ok_or_else(overflow)?;
        } else {
            reconciled_controls_count.insert(ev_id, 1);
        }

        let has_ctrl = valid_control_map.contains_key(&ctrl_id);
        let has_ev = evidence_by_id.contains_key(&ev_id);
        if !has_ctrl || !has_ev {
            let (source_label, detail) = if has_ctrl {
                let ctrl_title = &planned_controls[valid_control_map[&ctrl_id]].title;
                (
                    format!("{ctrl_title} — missing evidence"),
                    "Referenced Drata evidence record is absent from the snapshot.",
                )
            } else if has_ev {
                let ev_title = evidence_names_raw
                    .get(&ev_id)
                    .map(String::as_str)
                    .unwrap_or("Unnamed evidence");
                let detail = if all_control_names.contains_key(&ctrl_id) {
                    "Referenced control could not be imported."
                } else {
                    "Referenced Drata control is absent from the snapshot."
                };
                (format!("{ev_title} — missing control"), detail)
            } else {
                (
                    "Control evidence link with missing records".to_owned(),
                    "Both referenced Drata control and evidence records are absent from the snapshot.",
                )
            };
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "control_evidence_link".to_owned(),
                    source_id: clamp_source_id(&format!("{ctrl_id}:{ev_id}")),
                    source_label: clamp_source_id(&source_label),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "dangling_source_reference".to_owned(),
                    detail: detail.to_owned(),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }
        controls_by_evidence.entry(ev_id).or_default().push(ctrl_id);
    }

    let mut planned_documents = Vec::new();
    let mut planned_pins = Vec::new();
    let mut planned_pin_keys: BTreeSet<(u64, u64, String, NaiveDate)> = BTreeSet::new();

    for ev in unique_evidence {
        let ev_source_id = ev.id.to_string();
        let clean = sanitize_single_line(&ev.name);
        let title = if clean.is_empty() {
            "Unnamed evidence".to_owned()
        } else if clean.chars().count() > TITLE_MAX {
            let truncated = truncate_chars(&clean, TITLE_MAX);
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(&ev_source_id),
                    source_label: clamp_source_id(&truncated),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "field_truncated".to_owned(),
                    detail: format!("Title truncated to {TITLE_MAX} characters."),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            truncated
        } else {
            clean
        };

        // Warn when `evidence.controls` hit Drata's 10-item cap and `controls[].evidenceIds`
        // reconciliation did not recover every linked control.
        if let Some(controls) = &ev.controls
            && controls.is_truncated()
        {
            let total = controls.total_count.unwrap_or(0);
            let reconciled = reconciled_controls_count.get(&ev.id).copied().unwrap_or(0);
            if reconciled < total {
                push_finding(
                    &mut missing_links,
                    &mut counts.missing_links,
                    MigrationFindingItem {
                        source_entity_type: "evidence".to_owned(),
                        source_id: clamp_source_id(&ev_source_id),
                        source_label: clamp_source_id(&title),
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "expand_truncation_detected".to_owned(),
                        detail: format!(
                            "Drata evidence controls expand[] reported {total} controls ({reconciled} recovered after control evidenceIds reconciliation)."
                        ),
                        governing_date: None,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
            }
        }

        let owner_member_id = resolve_drata_owners(
            ev.owners.as_ref(),
            "evidence",
            &ev_source_id,
            &title,
            &user_emails,
            &snapshot.owner_emails,
            &member.member_id,
            &mut missing_links,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        // Surface unsupported Drata evidence fields explicitly.
        let mut unsupported_ev_fields = Vec::new();
        if ev.description.is_some() {
            unsupported_ev_fields.push("description");
        }
        if ev.implementation_guidance.is_some() {
            unsupported_ev_fields.push("implementation guidance");
        }
        if ev.renewal_date.is_some() {
            unsupported_ev_fields.push("renewal date");
        }
        if let Some(schedule) = ev.renewal_schedule_type.as_deref() {
            let norm = schedule.trim().to_ascii_uppercase();
            if norm == "TWO_MONTHS" || norm == "CUSTOM" {
                unsupported_ev_fields.push("renewal schedule (TWO_MONTHS/CUSTOM)");
            }
        }
        if let Some(sync) = ev.safe_base_sync_status.as_deref()
            && !sync.eq_ignore_ascii_case("NOT_SYNCED")
        {
            unsupported_ev_fields.push("Trust Center sync status");
        }
        if !unsupported_ev_fields.is_empty() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(&ev_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "unsupported_field".to_owned(),
                    detail: format!("Fields not stored: {}.", unsupported_ev_fields.join(", ")),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        if let Some(artifacts_sub) = &ev.artifacts
            && artifacts_sub.is_truncated()
        {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(&ev_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "expand_truncation_detected".to_owned(),
                    detail: format!(
                        "Drata evidence artifacts expand[] reached the {DRATA_EXPAND_CAP}-item cap without companion endpoint pagination."
                    ),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        let mut artifacts: Vec<&DrataEvidenceArtifact> = ev
            .artifacts
            .as_ref()
            .map(|sub| sub.data.iter().collect())
            .unwrap_or_default();

        if artifacts.is_empty() {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "evidence".to_owned(),
                    source_id: clamp_source_id(&ev_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "evidence_without_revision".to_owned(),
                    detail: "Evidence record has no artifact to import".to_owned(),
                    governing_date: ev.created_at.as_deref().and_then(parse_date_utc),
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            if let Some(ctrl_ids) = controls_by_evidence.get(&ev.id) {
                for &ctrl_id in ctrl_ids {
                    let ctrl = &planned_controls[valid_control_map[&ctrl_id]];
                    push_finding(
                        &mut missing_links,
                        &mut counts.missing_links,
                        MigrationFindingItem {
                            source_entity_type: "control_evidence_link".to_owned(),
                            source_id: clamp_source_id(&format!("{ctrl_id}:{}", ev.id)),
                            source_label: clamp_source_id(&format!("{} — {title}", ctrl.title)),
                            category: MigrationFindingCategory::MissingLink,
                            reason_code: "evidence_not_imported_for_link".to_owned(),
                            detail:
                                "Evidence could not be imported, so its control link was skipped"
                                    .to_owned(),
                            governing_date: None,
                            framework_key: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                }
            }
            continue;
        }

        artifacts.sort_by_key(|a| (a.id, a.artifact_version));

        let existing_doc_id = snapshot
            .source_links
            .get(&(
                "evidence_document".to_owned(),
                ev_source_id.clone(),
                String::new(),
            ))
            .and_then(|link| link.target_id.parse::<i64>().ok());

        let mut planned_versions: Vec<PlannedEvidenceVersion> = Vec::new();
        let mut seen_digests: BTreeSet<String> = BTreeSet::new();
        let mut seen_artifact_versions: HashSet<(u64, i32)> = HashSet::new();

        for artifact in artifacts {
            let version_num = artifact.artifact_version.max(1);
            let artifact_source_id = format!("{}:{}", ev.id, artifact.id);
            let artifact_display = build_artifact_file_name(artifact, None);
            let rev_label = clamp_source_id(&format!(
                "{title} ({})",
                if artifact_display.is_empty() {
                    "unnamed artifact"
                } else {
                    &artifact_display
                }
            ));

            if !seen_artifact_versions.insert((artifact.id, version_num)) {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_artifact".to_owned(),
                        source_id: clamp_source_id(&artifact_source_id),
                        source_label: rev_label,
                        category: MigrationFindingCategory::ValidationRejected,
                        reason_code: "duplicate_source_record".to_owned(),
                        detail: format!(
                            "Drata artifact ID {} version {} appeared again.",
                            artifact.id, version_num
                        ),
                        governing_date: None,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }

            // Core Drata collection/effective date: `filedAt` takes precedence over `createdAt`
            // (honoring backdated evidence), then falls back to parent evidence `createdAt`.
            let governing_date_opt = artifact
                .filed_at
                .as_deref()
                .and_then(parse_date_utc)
                .or_else(|| artifact.created_at.as_deref().and_then(parse_date_utc))
                .or_else(|| ev.created_at.as_deref().and_then(parse_date_utc));

            let artifact_type = artifact.artifact_type.trim().to_ascii_uppercase();
            if artifact_type != "S3_FILE" {
                let display_type = if artifact_type.is_empty() {
                    "UNKNOWN"
                } else {
                    &artifact_type
                };
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_artifact".to_owned(),
                        source_id: clamp_source_id(&artifact_source_id),
                        source_label: rev_label,
                        category: MigrationFindingCategory::UnsupportedField,
                        reason_code: "unsupported_artifact_type".to_owned(),
                        detail: format!(
                            "Drata artifact type {display_type} is not a downloadable file and is not imported."
                        ),
                        governing_date: governing_date_opt,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }

            let found_file = artifact
                .bundle_path
                .as_deref()
                .and_then(|path| parsed.bundled_files.get(path));
            let Some(bundled) = found_file else {
                if artifact.bundle_path.is_none()
                    && let Some(declared_size) = artifact.size_bytes
                    && declared_size > limits.max_bytes() as u64
                {
                    push_finding(
                        &mut unsupported_items,
                        &mut counts.unsupported_items,
                        MigrationFindingItem {
                            source_entity_type: "evidence_artifact".to_owned(),
                            source_id: clamp_source_id(&artifact_source_id),
                            source_label: rev_label,
                            category: MigrationFindingCategory::UnsupportedField,
                            reason_code: "file_too_large".to_owned(),
                            detail: format_oversized_detail(
                                declared_size,
                                limits.max_bytes() as u64,
                            ),
                            governing_date: governing_date_opt,
                            framework_key: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                    continue;
                }
                let missing_name = if artifact_display.is_empty() {
                    artifact
                        .bundle_path
                        .as_deref()
                        .unwrap_or("unnamed artifact")
                } else {
                    artifact_display.as_str()
                };
                push_finding(
                    &mut missing_links,
                    &mut counts.missing_links,
                    MigrationFindingItem {
                        source_entity_type: "evidence_artifact".to_owned(),
                        source_id: clamp_source_id(&artifact_source_id),
                        source_label: rev_label,
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "missing_attachment_file".to_owned(),
                        detail: format!(
                            "Version {version_num} file '{missing_name}' is not in the snapshot bundle."
                        ),
                        governing_date: governing_date_opt,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            };

            let file_name = build_artifact_file_name(artifact, Some(bundled.file_name.as_str()));
            let display_file_name = sanitize_single_line(&file_name);
            let rev_label = clamp_source_id(&format!(
                "{title} ({})",
                if display_file_name.is_empty() {
                    "unnamed file"
                } else {
                    &display_file_name
                }
            ));

            let bytes = match &bundled.payload {
                AttachmentPayload::Oversized { declared_size } => {
                    push_finding(
                        &mut unsupported_items,
                        &mut counts.unsupported_items,
                        MigrationFindingItem {
                            source_entity_type: "evidence_artifact".to_owned(),
                            source_id: clamp_source_id(&artifact_source_id),
                            source_label: rev_label,
                            category: MigrationFindingCategory::UnsupportedField,
                            reason_code: "file_too_large".to_owned(),
                            detail: format_oversized_detail(
                                *declared_size,
                                limits.max_bytes() as u64,
                            ),
                            governing_date: governing_date_opt,
                            framework_key: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                    continue;
                }
                AttachmentPayload::Bytes(bytes) => bytes,
            };

            if let Some(expected_size) = artifact.size_bytes
                && bytes.len() as u64 != expected_size
            {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_artifact".to_owned(),
                        source_id: clamp_source_id(&artifact_source_id),
                        source_label: rev_label,
                        category: MigrationFindingCategory::ValidationRejected,
                        reason_code: "attachment_size_mismatch".to_owned(),
                        detail: format!(
                            "Snapshot lists {}; file is {}.",
                            format_bytes(expected_size),
                            format_bytes(bytes.len() as u64)
                        ),
                        governing_date: governing_date_opt,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
                continue;
            }

            let actual_digest = evidence_store::sha256(bytes);
            if let Some(declared) = artifact.sha256.as_deref().filter(|h| !h.is_empty())
                && declared != actual_digest
            {
                push_finding(
                    &mut unsupported_items,
                    &mut counts.unsupported_items,
                    MigrationFindingItem {
                        source_entity_type: "evidence_artifact".to_owned(),
                        source_id: clamp_source_id(&artifact_source_id),
                        source_label: rev_label,
                        category: MigrationFindingCategory::ValidationRejected,
                        reason_code: "attachment_digest_mismatch".to_owned(),
                        detail: "Bundled file digest does not match the snapshot manifest."
                            .to_owned(),
                        governing_date: governing_date_opt,
                        framework_key: None,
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
                            source_entity_type: "evidence_artifact".to_owned(),
                            source_id: clamp_source_id(&artifact_source_id),
                            source_label: rev_label,
                            category: MigrationFindingCategory::ValidationRejected,
                            reason_code: "empty_file".to_owned(),
                            detail: "File is empty (0 bytes)".to_owned(),
                            governing_date: governing_date_opt,
                            framework_key: None,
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
                            source_entity_type: "evidence_artifact".to_owned(),
                            source_id: clamp_source_id(&artifact_source_id),
                            source_label: rev_label,
                            category: MigrationFindingCategory::UnsupportedField,
                            reason_code: "file_too_large".to_owned(),
                            detail: format_oversized_detail(
                                bytes.len() as u64,
                                limits.max_bytes() as u64,
                            ),
                            governing_date: governing_date_opt,
                            framework_key: None,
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
                            source_entity_type: "evidence_artifact".to_owned(),
                            source_id: clamp_source_id(&artifact_source_id),
                            source_label: rev_label,
                            category: MigrationFindingCategory::ValidationRejected,
                            reason_code: "unsafe_file_name".to_owned(),
                            detail:
                                "File name contains disallowed characters or exceeds 255 characters."
                                    .to_owned(),
                            governing_date: governing_date_opt,
                            framework_key: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                    continue;
                }
                Err(ImportFileError::UnsupportedType) => {
                    let detail = file_extension(&display_file_name)
                        .map(|ext| format!(".{ext} files are not supported."))
                        .unwrap_or_else(|| {
                            "File type is outside the allowed evidence formats (PDF, PNG, JPEG, TXT, CSV)"
                                .to_owned()
                        });
                    push_finding(
                        &mut unsupported_items,
                        &mut counts.unsupported_items,
                        MigrationFindingItem {
                            source_entity_type: "evidence_artifact".to_owned(),
                            source_id: clamp_source_id(&artifact_source_id),
                            source_label: rev_label,
                            category: MigrationFindingCategory::UnsupportedField,
                            reason_code: "unsupported_file_type".to_owned(),
                            detail,
                            governing_date: governing_date_opt,
                            framework_key: None,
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
                        source_entity_type: "evidence_artifact".to_owned(),
                        source_id: clamp_source_id(&artifact_source_id),
                        source_label: rev_label,
                        category: MigrationFindingCategory::ValidationRejected,
                        reason_code: "missing_collection_date".to_owned(),
                        detail: "Evidence artifact has no valid filedAt or createdAt date"
                            .to_owned(),
                        governing_date: None,
                        framework_key: None,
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
                    }) => format!(
                        "{} – {}",
                        format_human_date(period_from),
                        format_human_date(period_until)
                    ),
                    Some(MigrationObservationPeriod::AsOf { as_of_on }) => {
                        format!("on or before {}", format_human_date(as_of_on))
                    }
                    None => String::new(),
                };
                push_finding(
                    &mut outside_period_evidence,
                    &mut counts.outside_period_evidence,
                    MigrationFindingItem {
                        source_entity_type: "evidence_artifact".to_owned(),
                        source_id: clamp_source_id(&artifact_source_id),
                        source_label: rev_label.clone(),
                        category: MigrationFindingCategory::OutsidePeriod,
                        reason_code: "outside_observation_period".to_owned(),
                        detail: if options.include_outside_period_evidence {
                            format!(
                                "Dated {} (outside {period_desc}; included per option).",
                                format_human_date(governing_date)
                            )
                        } else {
                            format!(
                                "Dated {} (outside {period_desc}).",
                                format_human_date(governing_date)
                            )
                        },
                        governing_date: Some(governing_date),
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
                if !options.include_outside_period_evidence {
                    continue;
                }
            }

            let existing_version = existing_doc_id.and_then(|doc_id| {
                snapshot
                    .document_digests
                    .get(&(doc_id, verified.digest.clone()))
                    .copied()
            });
            let duplicate_in_batch = !seen_digests.insert(verified.digest.clone());
            let action = if existing_version.is_some() || duplicate_in_batch {
                checked_inc(&mut counts.evidence_versions_reused).map_err(|()| overflow())?;
                MigrationRecordAction::Reuse
            } else {
                checked_inc(&mut counts.evidence_versions_created).map_err(|()| overflow())?;
                MigrationRecordAction::Create
            };

            preserved_records.push(MigrationPreviewPreservedItem {
                source_entity_type: "evidence_version".to_owned(),
                source_id: clamp_source_id(&artifact_source_id),
                source_version: Some(version_num.to_string()),
                source_code: ev
                    .evidence_template_code
                    .as_deref()
                    .map(|c| truncate_chars(c, EXTERNAL_CODE_MAX)),
                label: format!("{title} — {}", verified.file_name),
                target_entity_type: "evidence_document_version".to_owned(),
                action,
                existing_target_id: existing_doc_id.map(|id| id.to_string()),
                governing_date: Some(governing_date),
                content_digest: Some(format!("sha256:{}", verified.digest)),
                detail: Some(format!(
                    "{}, {}",
                    verified.content_type,
                    format_bytes(bytes.len() as u64)
                )),
                framework_key: None,
            });

            planned_versions.push(PlannedEvidenceVersion {
                revision_source_id: artifact_source_id,
                source_version: version_num.to_string(),
                file_name: verified.file_name,
                content_type: verified.content_type,
                content_digest: verified.digest,
                bytes: bytes.clone(),
                governing_date,
                existing_version,
                source_metadata: json!({
                    "evidenceId": ev.id,
                    "artifactId": artifact.id,
                    "artifactVersion": version_num,
                    "filedAt": artifact.filed_at,
                    "createdAt": artifact.created_at,
                    "archivedAt": artifact.archived_at,
                    "evidenceTemplateCode": ev.evidence_template_code,
                }),
            });
        }

        if planned_versions.is_empty() {
            continue;
        }

        let doc_action = if existing_doc_id.is_some() {
            checked_inc(&mut counts.evidence_documents_reused).map_err(|()| overflow())?;
            MigrationRecordAction::Reuse
        } else {
            checked_inc(&mut counts.evidence_documents_created).map_err(|()| overflow())?;
            MigrationRecordAction::Create
        };

        preserved_records.push(MigrationPreviewPreservedItem {
            source_entity_type: "evidence_document".to_owned(),
            source_id: clamp_source_id(&ev_source_id),
            source_version: None,
            source_code: ev
                .evidence_template_code
                .as_deref()
                .map(|c| truncate_chars(c, EXTERNAL_CODE_MAX)),
            label: title.clone(),
            target_entity_type: "evidence_document".to_owned(),
            action: doc_action,
            existing_target_id: existing_doc_id.map(|id| id.to_string()),
            governing_date: planned_versions.last().map(|v| v.governing_date),
            content_digest: planned_versions
                .last()
                .map(|v| format!("sha256:{}", v.content_digest)),
            detail: Some(plural(planned_versions.len(), "version", "versions")),
            framework_key: None,
        });

        if let Some(ctrl_ids) = controls_by_evidence.get(&ev.id) {
            for &ctrl_id in ctrl_ids {
                let ctrl = &planned_controls[valid_control_map[&ctrl_id]];
                for ver in &planned_versions {
                    let dedup_key = (
                        ctrl_id,
                        ev.id,
                        ver.content_digest.clone(),
                        ver.governing_date,
                    );
                    if !planned_pin_keys.insert(dedup_key) {
                        continue;
                    }
                    let existing_pin = match (ctrl.existing_control_id, existing_doc_id) {
                        (Some(cid), Some(did)) => snapshot
                            .existing_pins
                            .get(&(cid, did, ver.content_digest.clone(), ver.governing_date))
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
                    let pin_source_id = clamp_source_id(&format!(
                        "{ctrl_id}:{}:v{}",
                        ver.revision_source_id, ver.source_version
                    ));
                    let pin_label = clamp_source_id(&format!("{} — {}", ctrl.title, ver.file_name));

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
                        detail: Some(format!("Dated {}", format_human_date(ver.governing_date))),
                        framework_key: None,
                    });

                    planned_pins.push(PlannedPin {
                        source_id: pin_source_id,
                        control_source_id: ctrl_id.to_string(),
                        evidence_source_id: ev_source_id.clone(),
                        content_digest: ver.content_digest.clone(),
                        evidence_on: ver.governing_date,
                        label: pin_label,
                    });
                }
            }
        }

        planned_documents.push(PlannedEvidenceDocument {
            source_id: ev_source_id,
            title,
            owner_member_id,
            classification: options.default_classification,
            existing_document_id: existing_doc_id,
            versions: planned_versions,
            source_metadata: json!({
                "evidenceTemplateCode": ev.evidence_template_code,
                "sourceStatus": ev.status,
                "renewalScheduleType": ev.renewal_schedule_type,
            }),
        });
    }

    // 5. Plan policies (`doc.policies`) and policy <-> control links.
    let mut seen_policies: HashSet<u64> = HashSet::new();
    let mut planned_policies: Vec<PlannedPolicy> = Vec::new();
    let mut valid_policy_map: HashMap<u64, usize> = HashMap::new();
    let mut policy_control_edges: BTreeSet<(u64, u64)> = BTreeSet::new();

    for pol in &doc.policies {
        let pol_source_id = pol.id.to_string();
        if !seen_policies.insert(pol.id) {
            let label = if !pol.name.is_empty() {
                pol.name.clone()
            } else {
                "Duplicate policy".to_owned()
            };
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(&pol_source_id),
                    source_label: clamp_source_id(&label),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "duplicate_source_record".to_owned(),
                    detail: format!("Drata policy ID {} appeared again in the snapshot.", pol.id),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let title = normalize_policy_title(
            &pol.name,
            &pol_source_id,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        if pol.controls_expanded == Some(false) {
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(&pol_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "missing_policy_control_expand".to_owned(),
                    detail: "Policy was exported without per-policy expand[]=controls, so control links may be missing."
                        .to_owned(),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        // Surface unsupported Drata policy fields explicitly.
        let mut unsupported_pol_fields = Vec::new();
        if pol.disclaimer.is_some() {
            unsupported_pol_fields.push("disclaimer");
        }
        if pol.scope.is_some() {
            unsupported_pol_fields.push("audience scope");
        }
        if !pol.groups.is_empty() {
            unsupported_pol_fields.push("groups");
        }
        if !pol.custom_fields.is_empty() {
            unsupported_pol_fields.push("custom fields");
        }
        if !pol.week_time_frame_slas.is_empty()
            || !pol.grace_period_slas.is_empty()
            || !pol.p3_matrix_slas.is_empty()
        {
            unsupported_pol_fields.push("policy SLAs");
        }
        if !pol.language_versions.is_empty() {
            unsupported_pol_fields.push("language variants");
        }
        if !unsupported_pol_fields.is_empty() {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(&pol_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "unsupported_field".to_owned(),
                    detail: format!("Fields not stored: {}.", unsupported_pol_fields.join(", ")),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
        }

        let linked_control_ids: Vec<u64> = pol.controls.iter().map(|c| c.id).collect();
        let selected_version = select_policy_version(&pol.versions, pol.current_version_id);

        let Some(ver) = selected_version else {
            let all_discarded = !pol.versions.is_empty()
                && pol.versions.iter().all(|v| {
                    v.policy_version_status
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("DISCARDED"))
                });
            let (reason_code, detail) = if all_discarded {
                (
                    "discarded_policy_version",
                    "Policy only has discarded versions and was not imported.",
                )
            } else {
                (
                    "empty_policy_content",
                    "Policy has no extractable plain text",
                )
            };
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(&pol_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: reason_code.to_owned(),
                    detail: detail.to_owned(),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            emit_skipped_drata_policy_links(
                pol.id,
                &title,
                &linked_control_ids,
                &all_control_names,
                &mut missing_links,
                &mut counts,
            )
            .map_err(|()| overflow())?;
            continue;
        };

        let owner_user = pol.owner.as_ref().or(ver.owner.as_ref());
        let owner_member_id = resolve_single_drata_owner(
            owner_user,
            "policy",
            &pol_source_id,
            &title,
            &user_emails,
            &snapshot.owner_emails,
            &member.member_id,
            &mut missing_links,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        let version_label = format!("{}.{}", ver.version.max(1), ver.sub_version.max(0));
        let policy_type = ver.policy_type.trim().to_ascii_uppercase();

        if policy_type == "EXTERNAL" {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "policy".to_owned(),
                    source_id: clamp_source_id(&pol_source_id),
                    source_label: clamp_source_id(&title),
                    category: MigrationFindingCategory::UnsupportedField,
                    reason_code: "external_policy_not_supported".to_owned(),
                    detail:
                        "Drata EXTERNAL policies reference external links and have no plain-text body to import."
                            .to_owned(),
                    governing_date: ver.published_at.as_deref().and_then(parse_date_utc),
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            emit_skipped_drata_policy_links(
                pol.id,
                &title,
                &linked_control_ids,
                &all_control_names,
                &mut missing_links,
                &mut counts,
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let is_uploaded = policy_type == "UPLOADED";
        let resolved_html: Option<String> = if is_uploaded {
            None
        } else if let Some(inline) = ver.html_content.as_deref() {
            Some(inline.to_owned())
        } else if let Some(path) = ver.html_bundle_path.as_deref() {
            match parsed.bundled_files.get(path) {
                Some(bundled) => match &bundled.payload {
                    AttachmentPayload::Bytes(bytes) => match std::str::from_utf8(bytes) {
                        Ok(text) => Some(text.to_owned()),
                        Err(_) => {
                            push_finding(
                                &mut unsupported_items,
                                &mut counts.unsupported_items,
                                MigrationFindingItem {
                                    source_entity_type: "policy_version".to_owned(),
                                    source_id: clamp_source_id(&format!("{}:{}", pol.id, ver.id)),
                                    source_label: clamp_source_id(&title),
                                    category: MigrationFindingCategory::ValidationRejected,
                                    reason_code: "policy_disallowed_characters".to_owned(),
                                    detail: "Bundled policy HTML file is not valid UTF-8."
                                        .to_owned(),
                                    governing_date: ver
                                        .published_at
                                        .as_deref()
                                        .and_then(parse_date_utc),
                                    framework_key: None,
                                },
                            )
                            .map_err(|()| overflow())?;
                            emit_skipped_drata_policy_links(
                                pol.id,
                                &title,
                                &linked_control_ids,
                                &all_control_names,
                                &mut missing_links,
                                &mut counts,
                            )
                            .map_err(|()| overflow())?;
                            continue;
                        }
                    },
                    AttachmentPayload::Oversized { declared_size } => {
                        push_finding(
                            &mut unsupported_items,
                            &mut counts.unsupported_items,
                            MigrationFindingItem {
                                source_entity_type: "policy_version".to_owned(),
                                source_id: clamp_source_id(&format!("{}:{}", pol.id, ver.id)),
                                source_label: clamp_source_id(&title),
                                category: MigrationFindingCategory::UnsupportedField,
                                reason_code: "file_too_large".to_owned(),
                                detail: format_oversized_detail(
                                    *declared_size,
                                    limits.max_bytes() as u64,
                                ),
                                governing_date: ver
                                    .published_at
                                    .as_deref()
                                    .and_then(parse_date_utc),
                                framework_key: None,
                            },
                        )
                        .map_err(|()| overflow())?;
                        emit_skipped_drata_policy_links(
                            pol.id,
                            &title,
                            &linked_control_ids,
                            &all_control_names,
                            &mut missing_links,
                            &mut counts,
                        )
                        .map_err(|()| overflow())?;
                        continue;
                    }
                },
                None => {
                    push_finding(
                        &mut missing_links,
                        &mut counts.missing_links,
                        MigrationFindingItem {
                            source_entity_type: "policy_version".to_owned(),
                            source_id: clamp_source_id(&format!("{}:{}", pol.id, ver.id)),
                            source_label: clamp_source_id(&title),
                            category: MigrationFindingCategory::MissingLink,
                            reason_code: "missing_attachment_file".to_owned(),
                            detail: format!("Bundled policy HTML file '{path}' is missing."),
                            governing_date: ver.published_at.as_deref().and_then(parse_date_utc),
                            framework_key: None,
                        },
                    )
                    .map_err(|()| overflow())?;
                    emit_skipped_drata_policy_links(
                        pol.id,
                        &title,
                        &linked_control_ids,
                        &all_control_names,
                        &mut missing_links,
                        &mut counts,
                    )
                    .map_err(|()| overflow())?;
                    continue;
                }
            }
        } else {
            None
        };

        let planned = convert_and_plan_policy(
            &pol_source_id,
            &version_label,
            &title,
            resolved_html.as_deref(),
            is_uploaded,
            &owner_member_id,
            ver.policy_version_status
                .as_deref()
                .or(pol.status.as_deref()),
            ver.published_at.as_deref(),
            snapshot,
            &mut preserved_records,
            &mut unsupported_items,
            &mut counts,
        )
        .map_err(|()| overflow())?;

        if let Some(policy) = planned {
            let index = planned_policies.len();
            valid_policy_map.insert(pol.id, index);
            planned_policies.push(policy);
            for ctrl_id in linked_control_ids {
                policy_control_edges.insert((pol.id, ctrl_id));
            }
        } else {
            emit_skipped_drata_policy_links(
                pol.id,
                &title,
                &linked_control_ids,
                &all_control_names,
                &mut missing_links,
                &mut counts,
            )
            .map_err(|()| overflow())?;
        }
    }

    let mut planned_policy_links = Vec::new();
    for (pol_id, ctrl_id) in policy_control_edges {
        let Some(&pol_idx) = valid_policy_map.get(&pol_id) else {
            continue;
        };
        let Some(&ctrl_idx) = valid_control_map.get(&ctrl_id) else {
            let pol = &planned_policies[pol_idx];
            let (source_label, detail) = match all_control_names.get(&ctrl_id) {
                Some(ctrl_name) => (
                    format!("{} — {ctrl_name}", pol.title),
                    "Referenced control could not be imported.",
                ),
                None => (
                    format!("{} — missing control", pol.title),
                    "Referenced Drata control is absent from the snapshot.",
                ),
            };
            push_finding(
                &mut missing_links,
                &mut counts.missing_links,
                MigrationFindingItem {
                    source_entity_type: "policy_control_link".to_owned(),
                    source_id: clamp_source_id(&format!("{pol_id}:{ctrl_id}")),
                    source_label: clamp_source_id(&source_label),
                    category: MigrationFindingCategory::MissingLink,
                    reason_code: "dangling_source_reference".to_owned(),
                    detail: detail.to_owned(),
                    governing_date: None,
                    framework_key: None,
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
        let source_id = clamp_source_id(&format!("{pol_id}:{ctrl_id}"));
        let label = clamp_source_id(&format!("{} — {}", pol.title, ctrl.title));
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
            framework_key: None,
        });
        planned_policy_links.push(PlannedPolicyControlLink {
            source_id,
            policy_source_id: pol_id.to_string(),
            control_source_id: ctrl_id.to_string(),
            label,
        });
    }

    // 6. Plan control <-> framework requirement mappings.
    let mut planned_req_mappings = Vec::new();
    let mut seen_req_mapping_keys: BTreeSet<(u64, PackKey, String)> = BTreeSet::new();

    for (ctrl_id, req_id) in requirement_control_edges {
        let resolved = resolved_requirements.get(&req_id);
        let fallback_resolved = if resolved.is_none() {
            extra_control_req_meta
                .get(&req_id)
                .and_then(|(fw_id, code_opt, fw_tag)| {
                    let code = code_opt.as_deref()?;
                    let pack_key = fw_id
                        .and_then(|id| matched_frameworks.get(&id).cloned())
                        .or_else(|| {
                            match_drata_shipped_framework(fw_tag.as_deref(), None, None).map(
                                |(fw, ed)| PackKey {
                                    origin: PackOriginKey::Shipped,
                                    framework: fw.to_owned(),
                                    edition: ed.to_owned(),
                                },
                            )
                        });
                    if let Some(pack_key) = pack_key {
                        let pack_name = snapshot
                            .pack_names
                            .get(&pack_key)
                            .cloned()
                            .unwrap_or_else(|| pack_key.framework.clone());
                        if let Some(lookup) = snapshot.pack_lookups.get(&pack_key) {
                            return Some(match resolve_code_in_pack(lookup, code) {
                                Some((canonical, true, _)) => ResolvedDrataRequirement::Section {
                                    pack: pack_key,
                                    pack_name,
                                    identifier: canonical,
                                },
                                Some((canonical, false, db_req_id)) => {
                                    ResolvedDrataRequirement::Mappable {
                                        pack: pack_key,
                                        pack_name,
                                        identifier: canonical,
                                        db_requirement_id: db_req_id,
                                    }
                                }
                                None => ResolvedDrataRequirement::UnmappedCode {
                                    pack: pack_key,
                                    pack_name,
                                    code: code.to_owned(),
                                },
                            });
                        }
                    } else if let Some(fw_label) = fw_id
                        .and_then(|id| unmapped_frameworks.get(&id).cloned())
                        .or_else(|| fw_tag.clone())
                    {
                        return Some(ResolvedDrataRequirement::UnmappedFramework {
                            framework_label: fw_label,
                            code: code.to_owned(),
                        });
                    }
                    None
                })
        } else {
            None
        };

        let effective = resolved.or(fallback_resolved.as_ref());
        match effective {
            Some(ResolvedDrataRequirement::Mappable {
                pack,
                pack_name,
                identifier,
                db_requirement_id,
            }) => {
                let Some(&ctrl_idx) = valid_control_map.get(&ctrl_id) else {
                    let (source_label, detail) = match all_control_names.get(&ctrl_id) {
                        Some(ctrl_name) => (
                            format!("{ctrl_name} — {pack_name} {identifier}"),
                            "Referenced control could not be imported.",
                        ),
                        None => (
                            format!("{pack_name} {identifier} — missing control"),
                            "Referenced Drata control is absent from the snapshot.",
                        ),
                    };
                    push_finding(
                        &mut missing_links,
                        &mut counts.missing_links,
                        MigrationFindingItem {
                            source_entity_type: "requirement_mapping".to_owned(),
                            source_id: clamp_source_id(&format!("{ctrl_id}:{req_id}")),
                            source_label: clamp_source_id(&source_label),
                            category: MigrationFindingCategory::MissingLink,
                            reason_code: "dangling_source_reference".to_owned(),
                            detail: detail.to_owned(),
                            governing_date: None,
                            framework_key: Some(pack.framework.clone()),
                        },
                    )
                    .map_err(|()| overflow())?;
                    continue;
                };
                if !seen_req_mapping_keys.insert((ctrl_id, pack.clone(), identifier.clone())) {
                    continue;
                }
                let ctrl = &planned_controls[ctrl_idx];
                let existing_mapping_id = match (db_requirement_id, ctrl.existing_control_id) {
                    (Some(db_req_id), Some(cid)) => snapshot
                        .existing_req_mappings
                        .get(&(*db_req_id, cid))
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
                let source_id = clamp_source_id(&format!("{ctrl_id}:{req_id}"));
                let label =
                    clamp_source_id(&format!("{} — {pack_name} ({identifier})", ctrl.title));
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
                    detail: Some(format!("{pack_name} ({})", pack.edition)),
                    framework_key: Some(pack.framework.clone()),
                });
                planned_req_mappings.push(PlannedRequirementMapping {
                    source_id,
                    control_source_id: ctrl_id.to_string(),
                    pack: pack.clone(),
                    identifier: identifier.clone(),
                    label,
                });
            }
            Some(ResolvedDrataRequirement::Section {
                pack,
                pack_name,
                identifier,
            }) => {
                let detail = match all_control_names.get(&ctrl_id) {
                    Some(ctrl_name) => format!("Control: {ctrl_name}."),
                    None => {
                        "Requirement is a section heading, not a mappable requirement".to_owned()
                    }
                };
                push_finding(
                    &mut missing_links,
                    &mut counts.missing_links,
                    MigrationFindingItem {
                        source_entity_type: "requirement_mapping".to_owned(),
                        source_id: clamp_source_id(&format!("{ctrl_id}:{req_id}")),
                        source_label: clamp_source_id(&format!("{pack_name} section {identifier}")),
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "requirement_is_section".to_owned(),
                        detail,
                        governing_date: None,
                        framework_key: Some(pack.framework.clone()),
                    },
                )
                .map_err(|()| overflow())?;
            }
            Some(ResolvedDrataRequirement::UnmappedCode {
                pack,
                pack_name,
                code,
            }) => {
                let detail = match all_control_names.get(&ctrl_id) {
                    Some(ctrl_name) => {
                        format!("Code {code} is not in {pack_name} (control: {ctrl_name}).")
                    }
                    None => format!("Code {code} is not in {pack_name}."),
                };
                push_finding(
                    &mut missing_links,
                    &mut counts.missing_links,
                    MigrationFindingItem {
                        source_entity_type: "requirement_mapping".to_owned(),
                        source_id: clamp_source_id(&format!("{ctrl_id}:{req_id}")),
                        source_label: clamp_source_id(&format!("{pack_name} {code}")),
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "unmapped_requirement_code".to_owned(),
                        detail,
                        governing_date: None,
                        framework_key: Some(pack.framework.clone()),
                    },
                )
                .map_err(|()| overflow())?;
            }
            Some(ResolvedDrataRequirement::UnmappedFramework {
                framework_label,
                code,
            }) => {
                let detail = match all_control_names.get(&ctrl_id) {
                    Some(ctrl_name) => format!("Control: {ctrl_name}."),
                    None => "Framework not matched to an active or shipped pack".to_owned(),
                };
                push_finding(
                    &mut missing_links,
                    &mut counts.missing_links,
                    MigrationFindingItem {
                        source_entity_type: "requirement_mapping".to_owned(),
                        source_id: clamp_source_id(&format!("{ctrl_id}:{req_id}")),
                        source_label: clamp_source_id(&format!("{framework_label} {code}")),
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "unmapped_framework".to_owned(),
                        detail,
                        governing_date: None,
                        framework_key: None,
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
                        source_id: clamp_source_id(&format!("{ctrl_id}:{req_id}")),
                        source_label: "Requirement mapping with missing requirement".to_owned(),
                        category: MigrationFindingCategory::MissingLink,
                        reason_code: "dangling_source_reference".to_owned(),
                        detail: "Referenced Drata requirement is absent from the snapshot."
                            .to_owned(),
                        governing_date: None,
                        framework_key: None,
                    },
                )
                .map_err(|()| overflow())?;
            }
        }
    }

    // 7. Monitoring tests (strictly NoInferredPass provenance + unmigrated link reporting).
    let mut seen_tests: HashSet<u64> = HashSet::new();
    let mut test_names: HashMap<u64, String> = HashMap::new();

    for test in &doc.monitoring_tests {
        let test_label = if !test.name.is_empty() {
            test.name.clone()
        } else {
            "Unnamed monitoring test".to_owned()
        };
        if !seen_tests.insert(test.test_id) {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "monitoring_test".to_owned(),
                    source_id: clamp_source_id(&test.test_id.to_string()),
                    source_label: clamp_source_id(&test_label),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "duplicate_source_record".to_owned(),
                    detail: format!(
                        "Drata monitoring testId {} appeared again in the snapshot.",
                        test.test_id
                    ),
                    governing_date: None,
                    framework_key: None,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        test_names.insert(test.test_id, test_label.clone());
        for ctrl in &test.controls {
            control_test_edges.insert((ctrl.id, test.test_id));
        }

        let result_status = test
            .check_result_status
            .as_deref()
            .map(humanize_drata_enum)
            .unwrap_or_else(|| "recorded".to_owned());
        let test_source = monitoring_test_source_label(test.test_source.as_deref());
        let draft_suffix = if test.draft == Some(true) {
            " (draft)"
        } else {
            ""
        };
        let governing_date = test
            .last_passed_at
            .as_deref()
            .and_then(parse_date_utc)
            .or_else(|| test.failed_since.as_deref().and_then(parse_date_utc));
        let detail = match test_source {
            Some(source) => format!(
                "Drata {source} monitoring test result: {result_status}{draft_suffix}. Kept as provenance only."
            ),
            None => format!(
                "Drata monitoring test result: {result_status}{draft_suffix}. Kept as provenance only."
            ),
        };

        push_finding(
            &mut provenance_only_items,
            &mut counts.provenance_only_items,
            MigrationFindingItem {
                source_entity_type: "monitoring_test".to_owned(),
                source_id: clamp_source_id(&test.test_id.to_string()),
                source_label: clamp_source_id(&test_label),
                category: MigrationFindingCategory::NoInferredPass,
                reason_code: "source_monitoring_test_not_imported".to_owned(),
                detail,
                governing_date,
                framework_key: None,
            },
        )
        .map_err(|()| overflow())?;
    }

    for (ctrl_id, test_id) in control_test_edges {
        let ctrl_label = all_control_names
            .get(&ctrl_id)
            .map(String::as_str)
            .unwrap_or("Drata control");
        let test_label = test_names
            .get(&test_id)
            .map(String::as_str)
            .unwrap_or("Drata monitoring test");
        push_finding(
            &mut missing_links,
            &mut counts.missing_links,
            MigrationFindingItem {
                source_entity_type: "control_test_link".to_owned(),
                source_id: clamp_source_id(&format!("{ctrl_id}:{test_id}")),
                source_label: clamp_source_id(&format!("{ctrl_label} — {test_label}")),
                category: MigrationFindingCategory::MissingLink,
                reason_code: "unmigrated_monitoring_test_link".to_owned(),
                detail: "Drata monitoring test links cannot create live check evidence in Open Compliance; connect a native connector or custom rule."
                    .to_owned(),
                governing_date: None,
                framework_key: None,
            },
        )
        .map_err(|()| overflow())?;
    }

    // 8. Audits (provenance only; never auto-creates or closes audit engagements).
    let mut seen_audits: HashSet<String> = HashSet::new();
    for audit in &doc.audits {
        let audit_id = if audit.id.is_empty() {
            "unknown".to_owned()
        } else {
            audit.id.clone()
        };
        let fw_key = audit
            .framework_type
            .as_deref()
            .and_then(match_drata_audit_framework_key);
        let audit_label = audit
            .framework_type
            .as_deref()
            .map(|ft| format!("{} audit", humanize_drata_enum(ft)))
            .unwrap_or_else(|| "Drata audit".to_owned());

        if !seen_audits.insert(audit_id.clone()) {
            push_finding(
                &mut unsupported_items,
                &mut counts.unsupported_items,
                MigrationFindingItem {
                    source_entity_type: "audit".to_owned(),
                    source_id: clamp_source_id(&audit_id),
                    source_label: clamp_source_id(&audit_label),
                    category: MigrationFindingCategory::ValidationRejected,
                    reason_code: "duplicate_source_record".to_owned(),
                    detail: "Drata audit appeared again in the snapshot.".to_owned(),
                    governing_date: None,
                    framework_key: fw_key,
                },
            )
            .map_err(|()| overflow())?;
            continue;
        }

        let status = audit
            .status
            .as_deref()
            .map(humanize_drata_enum)
            .unwrap_or_else(|| "recorded".to_owned());
        let range = match (
            audit.start_date.as_deref().and_then(parse_date_utc),
            audit.end_date.as_deref().and_then(parse_date_utc),
        ) {
            (Some(start), Some(end)) => {
                format!(
                    " ({} – {})",
                    format_human_date(start),
                    format_human_date(end)
                )
            }
            (Some(start), None) => format!(" (from {})", format_human_date(start)),
            (None, Some(end)) => format!(" (through {})", format_human_date(end)),
            (None, None) => String::new(),
        };
        let governing_date = audit
            .end_date
            .as_deref()
            .and_then(parse_date_utc)
            .or_else(|| audit.start_date.as_deref().and_then(parse_date_utc));

        push_finding(
            &mut provenance_only_items,
            &mut counts.provenance_only_items,
            MigrationFindingItem {
                source_entity_type: "audit".to_owned(),
                source_id: clamp_source_id(&audit_id),
                source_label: clamp_source_id(&audit_label),
                category: MigrationFindingCategory::NoInferredPass,
                reason_code: "source_audit_status_not_imported".to_owned(),
                detail: format!("Source audit status: {status}{range}. Kept as provenance only."),
                governing_date,
                framework_key: fw_key,
            },
        )
        .map_err(|()| overflow())?;
    }

    // 9. Explicit out-of-scope Drata entities (vendors, risks, devices, personnel, etc.).
    for entity in &doc.unsupported_entities {
        let entity_type = if entity.entity_type.is_empty() {
            "unsupported_entity".to_owned()
        } else {
            entity.entity_type.clone()
        };
        let label = entity
            .name
            .clone()
            .unwrap_or_else(|| format!("Unnamed {}", entity_type.replace('_', " ")));
        let detail = entity.detail.clone().unwrap_or_else(|| {
            format!(
                "Drata {} records are outside supported migration scope.",
                entity_type.replace('_', " ")
            )
        });
        push_finding(
            &mut unsupported_items,
            &mut counts.unsupported_items,
            MigrationFindingItem {
                source_entity_type: truncate_chars(&entity_type, 128),
                source_id: clamp_source_id(&entity.id),
                source_label: clamp_source_id(&label),
                category: MigrationFindingCategory::UnsupportedEntity,
                reason_code: "unsupported_source_entity".to_owned(),
                detail: truncate_chars(&detail, TEXT_MAX),
                governing_date: None,
                framework_key: None,
            },
        )
        .map_err(|()| overflow())?;
    }

    Ok(MigrationPlan {
        archive_digest: parsed.archive_digest.clone(),
        source_workspace_id: parsed.source_workspace_id.clone(),
        source_workspace_name: parsed.source_workspace_name.clone(),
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

fn select_policy_version(
    versions: &[DrataPolicyVersion],
    current_version_id: Option<u64>,
) -> Option<&DrataPolicyVersion> {
    let mut active: Vec<&DrataPolicyVersion> = versions
        .iter()
        .filter(|v| {
            !v.policy_version_status
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("DISCARDED"))
        })
        .collect();
    if active.is_empty() {
        return None;
    }
    if let Some(current_id) = current_version_id
        && let Some(&found) = active.iter().find(|v| v.id == current_id)
    {
        return Some(found);
    }
    if let Some(&found) = active.iter().find(|v| v.current == Some(true)) {
        return Some(found);
    }
    active.sort_by(|a, b| {
        (
            a.version,
            a.sub_version,
            a.published_at.as_deref().unwrap_or(""),
            a.id,
        )
            .cmp(&(
                b.version,
                b.sub_version,
                b.published_at.as_deref().unwrap_or(""),
                b.id,
            ))
    });
    active.last().copied()
}

pub(crate) fn build_artifact_file_name(
    artifact: &DrataEvidenceArtifact,
    bundled_fallback: Option<&str>,
) -> String {
    let ext = artifact
        .extension
        .as_deref()
        .map(|e| e.trim().trim_start_matches('.'))
        .filter(|e| !e.is_empty());
    if let Some(name) = artifact
        .artifact_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        if let Some(ext) = ext {
            let suffix = format!(".{ext}");
            let name_bytes = name.as_bytes();
            let suffix_bytes = suffix.as_bytes();
            if name_bytes.len() >= suffix_bytes.len()
                && name_bytes[name_bytes.len() - suffix_bytes.len()..]
                    .eq_ignore_ascii_case(suffix_bytes)
            {
                return name.to_owned();
            }
            return format!("{name}.{ext}");
        }
        return name.to_owned();
    }
    bundled_fallback.unwrap_or("").to_owned()
}

#[allow(clippy::too_many_arguments)]
fn resolve_drata_owners(
    owners: Option<&DrataSubcollection<DrataUser>>,
    entity_type: &str,
    source_id: &str,
    source_label: &str,
    user_emails: &BTreeMap<u64, String>,
    workspace_owners: &HashMap<String, String>,
    fallback_member_id: &str,
    missing_links: &mut Vec<MigrationFindingItem>,
    unsupported_items: &mut Vec<MigrationFindingItem>,
    counts: &mut MigrationCounts,
) -> Result<String, ()> {
    let Some(owners) = owners else {
        return Ok(fallback_member_id.to_owned());
    };
    if owners.is_truncated() {
        push_finding(
            missing_links,
            &mut counts.missing_links,
            MigrationFindingItem {
                source_entity_type: entity_type.to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(source_label),
                category: MigrationFindingCategory::MissingLink,
                reason_code: "expand_truncation_detected".to_owned(),
                detail: format!(
                    "Drata owners expand[] reached the {DRATA_EXPAND_CAP}-item cap without companion endpoint pagination."
                ),
                governing_date: None,
                framework_key: None,
            },
        )?;
    }
    let total_owners = owners.effective_count();
    if total_owners > 1 {
        let extra = total_owners.checked_sub(1).ok_or(())?;
        let extra_usize = usize::try_from(extra).map_err(|_| ())?;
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
                    "{} not imported.",
                    plural(extra_usize, "additional owner", "additional owners")
                ),
                governing_date: None,
                framework_key: None,
            },
        )?;
    }

    let mut unmatched = Vec::new();
    for owner in &owners.data {
        let email = owner
            .email
            .as_deref()
            .filter(|e| !e.is_empty())
            .map(|e| e.trim().to_ascii_lowercase())
            .or_else(|| user_emails.get(&owner.id).cloned());
        if let Some(email) = email {
            if let Some(member_id) = workspace_owners.get(&email) {
                return Ok(member_id.clone());
            }
            unmatched.push(email);
        } else {
            unmatched.push(format!("user {}", owner.id));
        }
    }

    if !unmatched.is_empty() {
        push_finding(
            missing_links,
            &mut counts.missing_links,
            MigrationFindingItem {
                source_entity_type: entity_type.to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(source_label),
                category: MigrationFindingCategory::MissingLink,
                reason_code: "unresolved_owner_email".to_owned(),
                detail: format!("Unmatched owner: {}.", unmatched.join(", ")),
                governing_date: None,
                framework_key: None,
            },
        )?;
    }

    Ok(fallback_member_id.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn resolve_single_drata_owner(
    owner: Option<&DrataUser>,
    entity_type: &str,
    source_id: &str,
    source_label: &str,
    user_emails: &BTreeMap<u64, String>,
    workspace_owners: &HashMap<String, String>,
    fallback_member_id: &str,
    missing_links: &mut Vec<MigrationFindingItem>,
    counts: &mut MigrationCounts,
) -> Result<String, ()> {
    let Some(owner) = owner else {
        return Ok(fallback_member_id.to_owned());
    };
    let email = owner
        .email
        .as_deref()
        .filter(|e| !e.is_empty())
        .map(|e| e.trim().to_ascii_lowercase())
        .or_else(|| user_emails.get(&owner.id).cloned());
    if let Some(email) = email {
        if let Some(member_id) = workspace_owners.get(&email) {
            return Ok(member_id.clone());
        }
        push_finding(
            missing_links,
            &mut counts.missing_links,
            MigrationFindingItem {
                source_entity_type: entity_type.to_owned(),
                source_id: clamp_source_id(source_id),
                source_label: clamp_source_id(source_label),
                category: MigrationFindingCategory::MissingLink,
                reason_code: "unresolved_owner_email".to_owned(),
                detail: format!("Unmatched owner: {email}."),
                governing_date: None,
                framework_key: None,
            },
        )?;
    }
    Ok(fallback_member_id.to_owned())
}

fn emit_skipped_drata_policy_links(
    policy_id: u64,
    policy_title: &str,
    linked_controls: &[u64],
    all_control_names: &HashMap<u64, String>,
    missing_links: &mut Vec<MigrationFindingItem>,
    counts: &mut MigrationCounts,
) -> Result<(), ()> {
    for &ctrl_id in linked_controls {
        let source_label = match all_control_names.get(&ctrl_id) {
            Some(ctrl_name) => format!("{policy_title} — {ctrl_name}"),
            None => format!("{policy_title} — missing control"),
        };
        push_finding(
            missing_links,
            &mut counts.missing_links,
            MigrationFindingItem {
                source_entity_type: "policy_control_link".to_owned(),
                source_id: clamp_source_id(&format!("{policy_id}:{ctrl_id}")),
                source_label: clamp_source_id(&source_label),
                category: MigrationFindingCategory::MissingLink,
                reason_code: "policy_not_imported_for_link".to_owned(),
                detail: "Policy could not be imported, so its control link was skipped".to_owned(),
                governing_date: None,
                framework_key: None,
            },
        )?;
    }
    Ok(())
}

fn match_drata_audit_framework_key(framework_type: &str) -> Option<String> {
    match framework_type.trim().to_ascii_uppercase().as_str() {
        "SOC_2_TYPE_1" | "SOC_2_TYPE_2" | "SOC_2" => {
            catalogue::find("aicpa-soc2-security", "2017").map(|p| p.framework().to_owned())
        }
        "ISO_27001_2022" | "ISO270012022" => {
            catalogue::find("iso-iec-27001", "2022").map(|p| p.framework().to_owned())
        }
        "GDPR" => catalogue::find("eu-gdpr", "2016-679").map(|p| p.framework().to_owned()),
        "UK_GDPR" => {
            catalogue::find("uk-gdpr", "2016-679-uk-2026-09-30").map(|p| p.framework().to_owned())
        }
        "NIS2" => {
            catalogue::find("eu-nis2", "2022-2555-2024-2690").map(|p| p.framework().to_owned())
        }
        "DORA" => {
            catalogue::find("eu-dora", "2022-2554-l2-2024-2025").map(|p| p.framework().to_owned())
        }
        "EU_AI_ACT" => {
            catalogue::find("eu-ai-act", "2024-1689-2026-07-27").map(|p| p.framework().to_owned())
        }
        "EU_CRA" => catalogue::find("eu-cra", "2024-2847").map(|p| p.framework().to_owned()),
        "CYBER_ESSENTIALS" | "CYBER_ESSENTIALS_PLUS" => {
            catalogue::find("uk-cyber-essentials", "v3.3").map(|p| p.framework().to_owned())
        }
        "ESSENTIAL_EIGHT" => catalogue::find("au-essential-eight", "2023-11-ism-2026.09.4")
            .map(|p| p.framework().to_owned()),
        "KVKK" => catalogue::find("tr-kvkk", "6698-2024").map(|p| p.framework().to_owned()),
        _ => None,
    }
}

fn humanize_drata_enum(raw: &str) -> String {
    sanitize_single_line(raw)
        .replace('_', " ")
        .to_ascii_lowercase()
}

fn monitoring_test_source_label(raw: Option<&str>) -> Option<String> {
    let humanized = humanize_drata_enum(raw?);
    let trimmed = humanized.trim();
    let distinct = trimmed.strip_prefix("drata ").map_or(trimmed, str::trim);
    if distinct.is_empty() || distinct == "drata" {
        None
    } else {
        Some(distinct.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        access::Role,
        evidence_documents::Classification,
        platform_migration::{
            drata_snapshot::parse_drata_snapshot, types::MigrationSourcePlatform,
        },
    };

    use super::*;

    #[test]
    fn monitoring_test_provenance_detail_avoids_repeated_drata_source() {
        let raw_snapshot = serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "workspace": { "id": 101 },
            "monitoringTests": [
                {
                    "testId": 9001,
                    "name": "Built-in uppercase source",
                    "checkResultStatus": "PASSED",
                    "testSource": "DRATA"
                },
                {
                    "testId": 9002,
                    "name": "Built-in lowercase source",
                    "checkResultStatus": "FAILED",
                    "testSource": "drata"
                },
                {
                    "testId": 9003,
                    "name": "Built-in padded mixed-case draft source",
                    "checkResultStatus": "PASSED",
                    "testSource": " Drata ",
                    "draft": true
                },
                {
                    "testId": 9004,
                    "name": "Unspecified source",
                    "checkResultStatus": "PASSED"
                },
                {
                    "testId": 9005,
                    "name": "Empty source in snapshot JSON",
                    "checkResultStatus": "ERROR",
                    "testSource": ""
                },
                {
                    "testId": 9006,
                    "name": "Whitespace source directly in planner",
                    "checkResultStatus": "PASSED"
                },
                {
                    "testId": 9007,
                    "name": "Empty source directly in planner",
                    "checkResultStatus": "PASSED"
                },
                {
                    "testId": 9008,
                    "name": "Custom source",
                    "checkResultStatus": "PASSED",
                    "testSource": "CUSTOM"
                },
                {
                    "testId": 9009,
                    "name": "External source",
                    "checkResultStatus": "FAILED",
                    "testSource": "EXTERNAL"
                },
                {
                    "testId": 9010,
                    "name": "Drata library source",
                    "checkResultStatus": "PASSED",
                    "testSource": "DRATA_LIBRARY"
                }
            ]
        }))
        .unwrap();

        let mut parsed = parse_drata_snapshot(&raw_snapshot).unwrap();
        parsed
            .snapshot
            .monitoring_tests
            .iter_mut()
            .find(|test| test.test_id == 9006)
            .unwrap()
            .test_source = Some("   ".to_owned());
        parsed
            .snapshot
            .monitoring_tests
            .iter_mut()
            .find(|test| test.test_id == 9007)
            .unwrap()
            .test_source = Some(String::new());

        let snapshot = WorkspaceSnapshot {
            existing_import_id: None,
            owner_emails: HashMap::new(),
            source_links: HashMap::new(),
            document_digests: HashMap::new(),
            existing_pins: HashMap::new(),
            existing_req_mappings: HashMap::new(),
            existing_policy_links: HashMap::new(),
            pack_lookups: HashMap::new(),
            pack_names: HashMap::new(),
            active_custom_packs: Vec::new(),
        };
        let member = Member::new("ws-test", "priya", Role::Operator, &[]);
        let limits = DocumentLimits::default();
        let options = MigrationOptions {
            source_platform: MigrationSourcePlatform::Drata,
            archive_file_name: Some("drata-snapshot.json".to_owned()),
            observation_period: None,
            include_outside_period_evidence: false,
            default_classification: Classification::Confidential,
            default_next_review_on: NaiveDate::from_ymd_opt(2027, 3, 1).unwrap(),
        };

        let plan = match plan_drata_with_snapshot(&snapshot, &member, &limits, &parsed, &options) {
            Ok(plan) => plan,
            Err(error) => panic!("expected migration plan, got HTTP {}", error.status()),
        };

        let details_by_id: HashMap<&str, &str> = plan
            .provenance_only_items
            .iter()
            .filter(|item| {
                item.source_entity_type == "monitoring_test"
                    && item.reason_code == "source_monitoring_test_not_imported"
            })
            .map(|item| (item.source_id.as_str(), item.detail.as_str()))
            .collect();

        let cases = [
            ("9001", None, "passed", false),
            ("9002", None, "failed", false),
            ("9003", None, "passed", true),
            ("9004", None, "passed", false),
            ("9005", None, "error", false),
            ("9006", None, "passed", false),
            ("9007", None, "passed", false),
            ("9008", Some("custom"), "passed", false),
            ("9009", Some("external"), "failed", false),
            ("9010", Some("library"), "passed", false),
        ];

        assert_eq!(details_by_id.len(), cases.len());
        let mut baseline_heading: Option<&str> = None;
        for (source_id, expected_source, expected_status, expect_draft) in cases {
            let detail = details_by_id
                .get(source_id)
                .copied()
                .unwrap_or_else(|| panic!("missing monitoring_test provenance item {source_id}"));
            assert!(
                !detail.contains("  "),
                "unexpected double space in detail for testId {source_id}: {detail}"
            );

            let detail_lower = detail.to_ascii_lowercase();
            assert!(
                !detail_lower.contains("drata drata"),
                "repeated Drata word in detail for testId {source_id}: {detail}"
            );

            let Some((heading, rest)) = detail.split_once(':') else {
                panic!("missing outcome separator in detail for testId {source_id}: {detail}");
            };
            let drata_mentions = heading.to_ascii_lowercase().matches("drata").count();
            assert_eq!(
                drata_mentions, 1,
                "expected one Drata mention in heading for testId {source_id}: {detail}"
            );

            let Some(after_drata) = heading.strip_prefix("Drata ") else {
                panic!("expected Drata prefix in heading for testId {source_id}: {detail}");
            };
            let Some((before_monitoring, _)) = after_drata.split_once("monitoring test") else {
                panic!("missing monitoring test label for testId {source_id}: {detail}");
            };
            let actual_source = if before_monitoring.is_empty() {
                None
            } else {
                let Some(source) = before_monitoring.strip_suffix(' ') else {
                    panic!("missing space before monitoring test for {source_id}: {detail}");
                };
                Some(source)
            };
            assert_eq!(
                actual_source, expected_source,
                "unexpected monitoring test source for testId {source_id}: {detail}"
            );

            if expected_source.is_none() {
                if let Some(first) = baseline_heading {
                    assert_eq!(
                        heading, first,
                        "source-free heading diverged for testId {source_id}: {detail}"
                    );
                } else {
                    baseline_heading = Some(heading);
                }
            }

            let outcome = rest.split_once('.').map_or(rest, |(first, _)| first).trim();
            assert!(
                outcome.split_whitespace().any(|t| t == expected_status),
                "missing status {expected_status} in outcome for testId {source_id}: {detail}"
            );
            let has_draft = outcome.contains("(draft)");
            assert_eq!(
                has_draft, expect_draft,
                "unexpected draft marker in outcome for testId {source_id}: {detail}"
            );
        }
    }
}
