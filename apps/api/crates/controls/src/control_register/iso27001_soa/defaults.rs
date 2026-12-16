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
mod tests {}
