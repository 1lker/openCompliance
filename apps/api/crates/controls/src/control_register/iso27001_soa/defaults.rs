//! Embedded ISO/IEC 27001:2022 Annex A catalogue slice and cloud-native SaaS SoA defaults.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::framework_packs::catalogue;

const SHIPPED_DEFAULTS: &str = include_str!("defaults.json");

pub const ISO27001_FRAMEWORK: &str = "iso-iec-27001";
pub const ISO27001_EDITION: &str = "2022";

/// One canonical ISO/IEC 27001:2022 Annex A leaf control, derived from the shipped pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnexAControlSpec {
    pub code: String,
    pub title: String,
    pub domain: String,
    pub position: i32,
}

/// One cloud-native SaaS starting preset keyed by starter control ID.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SoaDefaultPreset {
    pub starter_control_id: String,
    pub default_exclusion: bool,
    pub rationale: String,
    pub flip_trigger: String,
    pub annex_a_codes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DefaultsFile {
    #[allow(dead_code)]
    format_version: u32,
    entries: Vec<SoaDefaultPreset>,
}

/// Operator-reviewable exclusion suggestion attached during `seed-from-adopted`.
/// Entries ALWAYS start `applicable = true` until an operator explicitly confirms exclusion.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedExclusion {
    pub starter_control_id: String,
    pub rationale: String,
    pub flip_trigger: String,
}

/// All 93 canonical ISO/IEC 27001:2022 Annex A leaf controls in shipped pack order (positions 1..=93).
pub fn annex_a_controls() -> &'static [AnnexAControlSpec] {
    static CONTROLS: OnceLock<Vec<AnnexAControlSpec>> = OnceLock::new();
    CONTROLS.get_or_init(|| {
        let pack = catalogue::find(ISO27001_FRAMEWORK, ISO27001_EDITION)
            .expect("shipped iso-iec-27001:2022 pack must be present");
        let mut position = 0_i32;
        pack.file
            .requirements
            .iter()
            .filter_map(|requirement| {
                let domain = requirement.parent.as_deref()?;
                if !matches!(domain, "A.5" | "A.6" | "A.7" | "A.8") {
                    return None;
                }
                position += 1;
                Some(AnnexAControlSpec {
                    code: requirement.identifier.clone(),
                    title: requirement.title.clone(),
                    domain: domain.to_owned(),
                    position,
                })
            })
            .collect()
    })
}

/// Returns whether `code` is one of the 93 canonical ISO/IEC 27001:2022 Annex A leaf identifiers.
pub fn is_valid_annex_a_code(code: &str) -> bool {
    annex_a_controls().iter().any(|spec| spec.code == code)
}

/// The 73 validated cloud-native SaaS SoA starting defaults.
pub fn presets() -> &'static [SoaDefaultPreset] {
    static PRESETS: OnceLock<Vec<SoaDefaultPreset>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        let parsed: DefaultsFile =
            serde_json::from_str(SHIPPED_DEFAULTS).expect("embedded iso27001_soa/defaults.json");
        parsed.entries
    })
}

pub fn preset_for(starter_control_id: &str) -> Option<&'static SoaDefaultPreset> {
    presets()
        .iter()
        .find(|preset| preset.starter_control_id == starter_control_id)
}

/// Deterministic many-to-many seed selector for one Annex A control given the sorted starter
/// control IDs adopted in the workspace that map to this Annex A control.
///
/// Rules:
/// - Sort matched starter control IDs ascending (caller may pass unsorted slice; sorted here).
/// - If any matched adopted starter control has `default_exclusion == false`, pre-fill
///   `justification = Some(first_applicable.rationale)` and `suggested_exclusion = None`.
/// - If every matched adopted starter control has `default_exclusion == true`, leave
///   `justification = None` and attach `suggested_exclusion = Some(...)` from the first sorted
///   starter control. Entries always start `applicable = true` until confirmed by an operator.
/// - If no matched adopted starter control has a preset, return `(None, None)`.
pub(crate) fn select_seed_for_code(
    matched_starter_ids: &[String],
) -> (Option<String>, Option<SuggestedExclusion>) {
    let mut sorted: Vec<&str> = matched_starter_ids.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();

    let matched_presets: Vec<&SoaDefaultPreset> =
        sorted.into_iter().filter_map(preset_for).collect();
    if matched_presets.is_empty() {
        return (None, None);
    }

    if let Some(applicable) = matched_presets
        .iter()
        .find(|preset| !preset.default_exclusion)
    {
        return (Some(applicable.rationale.clone()), None);
    }

    let first_exclusion = matched_presets[0];
    (
        None,
        Some(SuggestedExclusion {
            starter_control_id: first_exclusion.starter_control_id.clone(),
            rationale: first_exclusion.rationale.clone(),
            flip_trigger: first_exclusion.flip_trigger.clone(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};

    use super::*;
    use crate::control_register::{
        applicability_statements::RATIONALE_MAX, starter_controls::library,
    };

    #[test]
    fn annex_a_catalogue_contains_exact_93_controls() {
        let controls = annex_a_controls();
        assert_eq!(controls.len(), 93);
        let codes: HashSet<&str> = controls.iter().map(|spec| spec.code.as_str()).collect();
        assert_eq!(codes.len(), 93);
        assert!(is_valid_annex_a_code("A.5.1"));
        assert!(is_valid_annex_a_code("A.8.34"));
        assert!(!is_valid_annex_a_code("A.5"));
        assert!(!is_valid_annex_a_code("4"));
        assert!(!is_valid_annex_a_code("A.9.1"));
    }

    #[test]
    fn defaults_json_matches_shipped_library_and_iso_27001_pack() {
        let library = library::shipped().expect("shipped library validates");
        let annex_a_set: BTreeSet<&str> = annex_a_controls()
            .iter()
            .map(|spec| spec.code.as_str())
            .collect();
        let all_presets = presets();
        assert_eq!(all_presets.len(), 73);

        let mut seen_starters = HashSet::new();
        let mut covered_annex_a = BTreeSet::new();
        let mut iso_mapped_exclusions: BTreeSet<&str> = BTreeSet::new();
        let mut iso_exclusion_rows: BTreeSet<&str> = BTreeSet::new();

        for preset in all_presets {
            assert!(
                seen_starters.insert(preset.starter_control_id.as_str()),
                "duplicate starterControlId {}",
                preset.starter_control_id
            );

            let entry = library
                .entry(&preset.starter_control_id)
                .unwrap_or_else(|| {
                    panic!(
                        "unknown starterControlId in defaults.json: {}",
                        preset.starter_control_id
                    )
                });

            let rationale_trimmed = preset.rationale.trim();
            assert!(
                !rationale_trimmed.is_empty() && rationale_trimmed.chars().count() <= RATIONALE_MAX,
                "invalid rationale length for {}",
                preset.starter_control_id
            );
            assert!(
                !preset.flip_trigger.trim().is_empty()
                    && preset.flip_trigger.trim().chars().count() <= RATIONALE_MAX,
                "invalid flipTrigger length for {}",
                preset.starter_control_id
            );

            for field in [&preset.rationale, &preset.flip_trigger] {
                let lower = field.to_ascii_lowercase();
                for prohibited in [
                    "© iso",
                    "all rights reserved",
                    "iso/iec 27001:2022(e)",
                    "certified",
                    "compliant",
                    "audit-ready",
                ] {
                    assert!(
                        !lower.contains(prohibited),
                        "prohibited text {prohibited:?} found in {}",
                        preset.starter_control_id
                    );
                }
            }

            let expected_iso_codes: BTreeSet<&str> = entry
                .codes(ISO27001_FRAMEWORK, ISO27001_EDITION)
                .iter()
                .map(String::as_str)
                .filter(|code| annex_a_set.contains(code))
                .collect();
            let actual_iso_codes: BTreeSet<&str> =
                preset.annex_a_codes.iter().map(String::as_str).collect();
            for code in &actual_iso_codes {
                assert!(
                    annex_a_set.contains(code),
                    "unknown Annex A code {code} in {}",
                    preset.starter_control_id
                );
            }
            assert_eq!(
                actual_iso_codes, expected_iso_codes,
                "Annex A mismatch between library.json and defaults.json for {}",
                preset.starter_control_id
            );

            covered_annex_a.extend(actual_iso_codes.iter().copied());
            if preset.default_exclusion && !actual_iso_codes.is_empty() {
                iso_mapped_exclusions.insert(preset.starter_control_id.as_str());
                iso_exclusion_rows.extend(actual_iso_codes.iter().copied());
            }
        }

        assert_eq!(covered_annex_a, annex_a_set);
        assert_eq!(
            iso_mapped_exclusions,
            BTreeSet::from([
                "equipment-protection",
                "outsourced-development",
                "physical-access",
            ])
        );
        assert_eq!(iso_exclusion_rows.len(), 11);
    }

    #[test]
    fn seed_selection_is_deterministic_and_never_auto_excludes() {
        // Multi-control applicable + exclusion -> applicable wins deterministically.
        let (justification, suggested) = select_seed_for_code(&[
            "physical-access".to_owned(),
            "security-policy".to_owned(),
            "access-control-rules".to_owned(),
        ]);
        assert_eq!(
            justification.as_deref(),
            Some(
                preset_for("access-control-rules")
                    .unwrap()
                    .rationale
                    .as_str()
            )
        );
        assert!(suggested.is_none());

        // Only default-exclusion controls -> justification empty, suggestedExclusion populated.
        let (justification, suggested) = select_seed_for_code(&["physical-access".to_owned()]);
        assert!(justification.is_none());
        let suggestion = suggested.expect("suggestion present");
        assert_eq!(suggestion.starter_control_id, "physical-access");
        assert!(!suggestion.rationale.is_empty());
        assert!(!suggestion.flip_trigger.is_empty());

        // Empty list -> neither justification nor suggestion.
        let (justification, suggested) = select_seed_for_code(&[]);
        assert!(justification.is_none());
        assert!(suggested.is_none());
    }
}
