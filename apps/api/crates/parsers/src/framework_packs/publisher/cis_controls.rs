//! CIS Critical Security Controls from the CIS Excel workbook (`CIS_Controls_Version_8.1_….xlsx`
//! and version 8, which has the same layout): the `Controls V8.1` sheet, whose header row names
//! the columns, with one row per Control and one per Safeguard.

use std::collections::BTreeMap;

use super::xlsx::{Cells, Workbook};
use super::{fit, one_line, pack, requirement};
use crate::framework_packs::format::{PackFile, RequirementEntry};
use crate::limits::TEXT_MAX;

/// The columns of the controls sheet, found by their header text.
struct Columns {
    control: u32,
    safeguard: u32,
    title: u32,
    description: u32,
    asset: Option<u32>,
    function: Option<u32>,
    /// Implementation Group columns, as (column, `IG1`…).
    groups: Vec<(u32, &'static str)>,
}

fn cell(row: &BTreeMap<u32, String>, column: u32) -> String {
    row.get(&column)
        .map(|text| one_line(text))
        .unwrap_or_default()
}

/// The header row: the first row that names the Control, Safeguard, Title and Description columns.
fn columns(cells: &Cells) -> Option<(u32, Columns)> {
    cells.iter().take(50).find_map(|(number, row)| {
        let find = |names: &[&str]| {
            row.iter()
                .find(|(_, text)| names.contains(&one_line(text).to_lowercase().as_str()))
                .map(|(column, _)| *column)
        };
        Some((
            *number,
            Columns {
                control: find(&["cis control"])?,
                safeguard: find(&["cis safeguard", "cis sub-control"])?,
                title: find(&["title"])?,
                description: find(&["description"])?,
                asset: find(&["asset class", "asset type"]),
                function: find(&["security function"]),
                groups: [("ig1", "IG1"), ("ig2", "IG2"), ("ig3", "IG3")]
                    .into_iter()
                    .filter_map(|(name, label)| Some((find(&[name])?, label)))
                    .collect(),
            },
        ))
    })
}

/// Whether an Implementation Group cell marks its Safeguard: any text but a written "no".
fn marked(text: &str) -> bool {
    !["", "no", "none", "n/a", "-", "0"].contains(&text.to_lowercase().as_str())
}

/// A Control number, `1` to `99`, also when Excel stored it as `1.0`.
fn control_number(text: &str) -> Option<u32> {
    let text = text.strip_suffix(".0").unwrap_or(text);
    text.parse().ok().filter(|number| (1..100).contains(number))
}

/// A Safeguard number as `control.index`. The workbook writes `1.1`, in some editions `1,1`, and
/// a number cell may carry a floating-point tail (`3.2999999999999998`).
fn safeguard_number(text: &str, control: u32) -> Option<(u32, String)> {
    let text = text.replace(',', ".");
    let (major, minor) = text.split_once('.')?;
    if major.parse::<u32>().ok()? != control || minor.is_empty() {
        return None;
    }
    if !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let minor = if minor.len() > 2 {
        let rounded = (format!("0.{minor}").parse::<f64>().ok()? * 100.0).round() as u32;
        let digits = format!("{rounded:02}");
        digits.trim_end_matches('0').to_owned()
    } else {
        minor.to_owned()
    };
    let index: u32 = minor.parse().ok().filter(|index| *index > 0)?;
    Some((index, minor))
}

fn read_sheet(cells: &Cells, header: u32, columns: &Columns) -> Vec<RequirementEntry> {
    let mut requirements: Vec<RequirementEntry> = Vec::new();
    let known = |requirements: &Vec<RequirementEntry>, id: &str| {
        requirements.iter().any(|r| r.identifier == id)
    };
    for (_, row) in cells.range(header + 1..) {
        let Some(control) = control_number(&cell(row, columns.control)) else {
            continue;
        };
        let title = cell(row, columns.title);
        if title.is_empty() {
            continue;
        }
        let parent = control.to_string();
        let safeguard = cell(row, columns.safeguard);
        if safeguard.is_empty() {
            if !known(&requirements, &parent) {
                let overview = cell(row, columns.description);
                requirements.push(requirement(parent, &title, None, &overview, true));
            }
            continue;
        }
        let Some((_, minor)) = safeguard_number(&safeguard, control) else {
            continue;
        };
        // A number cell cannot tell 1.1 from 1.10: a second `1.1` that follows the Control's
        // 1.9 is its 1.10. Any other repeated number is a repeated row and is not read twice.
        let mut identifier = format!("{control}.{minor}");
        if known(&requirements, &identifier)
            && minor.len() == 1
            && known(&requirements, &format!("{control}.9"))
        {
            identifier = format!("{control}.{minor}0");
        }
        if known(&requirements, &identifier) {
            continue;
        }
        if !known(&requirements, &parent) {
            let heading = format!("CIS Control {control}");
            requirements.push(requirement(parent.clone(), &heading, None, "", true));
        }
        let mut facts = String::new();
        for (column, label) in [
            (columns.asset, "Asset class"),
            (columns.function, "Security function"),
        ] {
            let value = column.map(|column| cell(row, column)).unwrap_or_default();
            if !value.is_empty() {
                facts.push_str(&format!(" {label}: {value}."));
            }
        }
        // The description gives way to the facts, so a long one never cuts them off.
        let room = TEXT_MAX.saturating_sub(facts.chars().count());
        let text = format!(
            "{}{facts}",
            fit(&cell(row, columns.description), room, " […]")
        );
        let mut entry = requirement(identifier, &title, Some(parent), &text, false);
        let groups: Vec<&str> = columns
            .groups
            .iter()
            .filter(|(column, _)| marked(&cell(row, *column)))
            .map(|(_, label)| *label)
            .collect();
        if !groups.is_empty() {
            for (name, value) in entry.details.texts() {
                if name == "level" {
                    *value = Some(groups.join(","));
                }
            }
        }
        requirements.push(entry);
    }
    requirements
}

/// The version in a sheet name such as `Controls V8.1`.
fn version(sheet: &str) -> Option<String> {
    let lower = sheet.to_lowercase();
    let rest = &lower[lower.find('v')? + 1..];
    let number: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let number = number.trim_end_matches('.');
    (!number.is_empty() && number.len() <= 12 && number.starts_with(|c: char| c.is_ascii_digit()))
        .then(|| number.to_owned())
}

pub(super) fn read(bytes: Vec<u8>) -> Result<PackFile, &'static str> {
    const WORKBOOK: &str = "CIS Controls workbook";
    const SHEET: &str = "Controls";
    let mut workbook = Workbook::open(bytes).ok_or(WORKBOOK)?;
    let names: Vec<String> = workbook.sheet_names().map(str::to_owned).collect();
    let (sheet, version) = names
        .iter()
        .filter(|name| name.trim().to_lowercase().starts_with("controls"))
        .find_map(|name| Some((name.clone(), version(name.trim_start()[8..].trim())?)))
        .ok_or(SHEET)?;
    let cells = workbook.cells(sheet.trim()).ok_or(SHEET)?;
    let (header, columns) = columns(&cells).ok_or("header row")?;
    let requirements = read_sheet(&cells, header, &columns);
    if !requirements.iter().any(|r| r.section.is_none()) {
        return Err(SHEET);
    }
    // The workbook's own licence sheet opens with the CIS notice; it is kept when present.
    let notice = names
        .iter()
        .find(|name| name.to_lowercase().contains("licen"))
        .and_then(|name| workbook.cells(name.trim()))
        .and_then(|licence| {
            licence
                .values()
                .flat_map(|row| row.values())
                .map(|text| one_line(text))
                .find(|text| text.chars().count() > 40)
        })
        .map(|text| fit(&text, 600, " […]"))
        .unwrap_or_default();
    let source_note = format!(
        "Read from the CIS Critical Security Controls workbook, version {version}, as the operator supplied it: the {} sheet. Each Control is a heading with its overview; each Safeguard is a requirement with its title, its description (cut at 2,000 characters), its asset class and security function, and the Implementation Groups it is marked for. Consult the official CIS document for the full wording.",
        sheet.trim()
    );
    let licence_note = format!(
        "{notice} The CIS Critical Security Controls are © Center for Internet Security, Inc., published under Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0), https://creativecommons.org/licenses/by-nc-nd/4.0/, and the CIS terms of use. Read from the operator's own copy of the unmodified workbook in this workspace; Open Compliance ships no CIS Controls content, and CIS does not endorse this tool."
    );
    Ok(pack(
        "cis-controls",
        "CIS Controls",
        format!("v{version}"),
        format!("CIS Critical Security Controls v{version}"),
        source_note,
        licence_note.trim_start().to_owned(),
        requirements,
    ))
}
