//! Frameworks shipped in parts. SOC 2 ships as five packs, one per Trust Services Category, so
//! requirements, mappings and readiness stay per category; every screen and count shows it once.
//! The web app's `frameworkFamilies.ts` names the same parts.

use super::Origin;

/// A framework whose parts each ship as their own pack, by the framework identifiers of those
/// packs, the required part first.
pub struct ShippedFamily {
    pub name: &'static str,
    pub parts: &'static [&'static str],
}

pub const SHIPPED_FAMILIES: &[ShippedFamily] = &[ShippedFamily {
    name: "SOC 2",
    parts: &[
        "aicpa-soc2-security",
        "aicpa-soc2-availability",
        "aicpa-soc2-confidentiality",
        "aicpa-soc2-processing-integrity",
        "aicpa-soc2-privacy",
    ],
}];

/// The family a pack is a part of: only shipped packs are.
pub fn family_of(origin: Origin, framework: &str) -> Option<&'static ShippedFamily> {
    (origin == Origin::Shipped)
        .then(|| {
            SHIPPED_FAMILIES
                .iter()
                .find(|family| family.parts.contains(&framework))
        })
        .flatten()
}

/// What counting frameworks counts a pack as: its family for any part of one, else the pack's
/// own framework identifier and edition.
pub fn framework_key(origin: Origin, framework: &str, edition: &str) -> String {
    match family_of(origin, framework) {
        Some(family) => format!("family:{}", family.name),
        None => format!("{origin:?}:{framework}:{edition}"),
    }
}

/// A SQL condition that holds when the packs `a` and `b` (table aliases) are shipped parts of the
/// same family. The part identifiers are constants of this module, never input.
pub fn same_family_sql(a: &str, b: &str) -> String {
    let families = SHIPPED_FAMILIES
        .iter()
        .map(|family| {
            let parts = family
                .parts
                .iter()
                .map(|part| format!("'{part}'"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("({a}.framework IN ({parts}) AND {b}.framework IN ({parts}))")
        })
        .collect::<Vec<_>>()
        .join(" OR ");
    format!("({a}.origin = 'shipped' AND {b}.origin = 'shipped' AND ({families}))")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework_packs::catalogue;

    #[test]
    fn every_part_is_a_shipped_pack() {
        for family in SHIPPED_FAMILIES {
            for part in family.parts {
                assert!(
                    catalogue::all()
                        .iter()
                        .any(|pack| pack.file.framework == *part),
                    "{part} is not shipped"
                );
            }
        }
    }
}
