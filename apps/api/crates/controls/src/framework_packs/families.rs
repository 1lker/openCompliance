//! Frameworks shipped in parts. SOC 2 ships as five packs, one per Trust Services Category, so
//! requirements, mappings and readiness stay per category; every screen and count shows it once.
//! The web app's `frameworkFamilies.ts` names the same parts.

use super::Origin;

/// A framework whose parts each ship as their own pack, by the framework identifiers of those
/// packs, the required part first.
pub struct ShippedFamily {
    pub id: &'static str,
    pub name: &'static str,
    pub parts: &'static [&'static str],
}

pub const SHIPPED_FAMILIES: &[ShippedFamily] = &[ShippedFamily {
    id: "aicpa-soc2",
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

    /// The start every part's identifier shares, such as `aicpa-soc2-`.
    fn shared_start(parts: &[&'static str]) -> &'static str {
        let first = parts[0];
        let length = (0..first.len())
            .take_while(|&index| {
                first.is_char_boundary(index + 1)
                    && parts
                        .iter()
                        .all(|part| part.get(..=index) == first.get(..=index))
            })
            .count();
        &first[..length]
    }

    /// Every part names a shipped pack, and every shipped pack whose identifier starts as the
    /// family's parts do is listed among them, so no shipped part is shown on its own.
    #[test]
    fn the_parts_and_the_shipped_packs_agree() {
        for family in SHIPPED_FAMILIES {
            for part in family.parts {
                assert!(
                    catalogue::all()
                        .iter()
                        .any(|pack| pack.file.framework == *part),
                    "{part} is not shipped"
                );
            }
            let start = shared_start(family.parts);
            assert!(!start.is_empty());
            for pack in catalogue::all() {
                let framework = pack.file.framework.as_str();
                assert!(
                    !framework.starts_with(start) || family.parts.contains(&framework),
                    "{framework} is shipped but not a part of {}",
                    family.name
                );
            }
        }
    }
}
