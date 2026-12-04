//! Framework packs shipped with the product as data files.

use std::sync::OnceLock;

use super::format::{self, ValidPack};

const SHIPPED: [&str; 3] = [
    include_str!("../../framework-packs/aicpa-soc2-security-2017.json"),
    include_str!("../../framework-packs/iso-iec-27001-2022.json"),
    include_str!("../../framework-packs/eu-gdpr-2016-679.json"),
];

/// Every shipped pack, validated once. A shipped pack that fails validation is a build defect,
/// caught by the catalogue unit test, and is left out rather than served.
pub(crate) fn all() -> &'static [ValidPack] {
    static PACKS: OnceLock<Vec<ValidPack>> = OnceLock::new();
    PACKS.get_or_init(|| {
        SHIPPED
            .iter()
            .filter_map(|text| match format::parse_json(text) {
                Ok(pack) => Some(pack),
                Err(problems) => {
                    tracing::error!(?problems, "Shipped framework pack failed validation");
                    None
                }
            })
            .collect()
    })
}

pub(crate) fn find(framework: &str, edition: &str) -> Option<&'static ValidPack> {
    all()
        .iter()
        .find(|pack| pack.file.framework == framework && pack.file.edition == edition)
}
