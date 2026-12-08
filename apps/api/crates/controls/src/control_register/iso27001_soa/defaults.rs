//! Embedded ISO/IEC 27001:2022 Annex A catalogue slice and starter control mapping metadata.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{control_register::starter_controls::library, framework_packs::catalogue};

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

/// One starter-control-to-Annex-A mapping entry keyed by starter control ID.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SoaDefaultPreset {
    pub starter_control_id: String,
    pub default_exclusion: bool,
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
/// Entries ALWAYS start `applicable = true` with a blank justification until an operator
/// explicitly confirms exclusion and writes the workspace's own justification.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedExclusion {
    pub starter_control_id: String,
    pub starter_control_title: String,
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

/// The validated starter-control-to-Annex-A mapping entries.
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

/// Determines whether an Annex A control receives an operator-reviewable `SuggestedExclusion`
/// given the starter control IDs adopted in the workspace that map to this Annex A control.
///
/// Rules:
/// - Never produces or suggests any justification text.
/// - If no matched starter control has a preset, or if any matched starter control has
///   `default_exclusion == false`, returns `None`.
/// - If every matched starter control has `default_exclusion == true`, returns
///   `Some(SuggestedExclusion)` carrying the starter control's ID and human title.
pub(crate) fn select_suggested_exclusion(
    matched_starter_ids: &[String],
) -> Option<SuggestedExclusion> {
    let mut sorted: Vec<&str> = matched_starter_ids.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();

    let matched_presets: Vec<&SoaDefaultPreset> =
        sorted.into_iter().filter_map(preset_for).collect();
    if matched_presets.is_empty()
        || matched_presets
            .iter()
            .any(|preset| !preset.default_exclusion)
    {
        return None;
    }

    let first_exclusion = matched_presets[0];
    let starter_control_title = library::shipped()
        .expect("shipped library validates")
        .entry(&first_exclusion.starter_control_id)
        .map(|entry| entry.title.clone())
        .unwrap_or_else(|| first_exclusion.starter_control_id.clone());
    Some(SuggestedExclusion {
        starter_control_id: first_exclusion.starter_control_id.clone(),
        starter_control_title,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};

    use super::*;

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
        assert_eq!(all_presets.len(), 79);

        let expected_library_starters: BTreeSet<&str> = library
            .entries
            .iter()
            .filter(|entry| {
                entry
                    .codes(ISO27001_FRAMEWORK, ISO27001_EDITION)
                    .iter()
                    .any(|code| annex_a_set.contains(code.as_str()))
            })
            .map(|entry| entry.id.as_str())
            .collect();

        let mut seen_starters: BTreeSet<&str> = BTreeSet::new();
        let mut covered_annex_a = BTreeSet::new();
        let mut iso_mapped_exclusions: BTreeSet<&str> = BTreeSet::new();
        let mut iso_exclusion_rows: BTreeSet<&str> = BTreeSet::new();
        let mut exclusion_code_total = 0_usize;

        for preset in all_presets {
            assert!(
                seen_starters.insert(preset.starter_control_id.as_str()),
                "duplicate starterControlId {}",
                preset.starter_control_id
            );
            assert!(
                !preset.annex_a_codes.is_empty(),
                "dead entry with empty annexACodes: {}",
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
            if preset.default_exclusion {
                iso_mapped_exclusions.insert(preset.starter_control_id.as_str());
                exclusion_code_total += actual_iso_codes.len();
                iso_exclusion_rows.extend(actual_iso_codes.iter().copied());
            }
        }

        assert_eq!(seen_starters, expected_library_starters);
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
        assert_eq!(
            exclusion_code_total,
            iso_exclusion_rows.len(),
            "suggested exclusion starter controls must cover pairwise-disjoint Annex A codes"
        );
    }

    #[test]
    fn seed_selection_is_deterministic_and_never_auto_excludes() {
        // Multi-control applicable + exclusion -> no suggested exclusion.
        let suggested = select_suggested_exclusion(&[
            "physical-access".to_owned(),
            "security-policy".to_owned(),
            "access-control-rules".to_owned(),
        ]);
        assert!(suggested.is_none());

        // Applicable-only controls -> no suggested exclusion.
        let suggested = select_suggested_exclusion(&[
            "admin-two-step-verification".to_owned(),
            "authentication-standard".to_owned(),
        ]);
        assert!(suggested.is_none());

        // Only default-exclusion controls -> SuggestedExclusion populated with human title.
        let suggestion = select_suggested_exclusion(&["physical-access".to_owned()])
            .expect("suggestion present");
        assert_eq!(suggestion.starter_control_id, "physical-access");
        assert_eq!(suggestion.starter_control_title, "Physical access to sites");

        // Empty list -> no suggestion.
        assert!(select_suggested_exclusion(&[]).is_none());
    }
}
