//! VDA ISA from the ENX/VDA Excel workbook (`isa2027-en.xlsx` and its German and earlier
//! editions): the Information Security, Prototype Protection and Data Protection sheets, with
//! chapters, sub-chapters and controls numbered in column C.

use std::collections::BTreeMap;

use super::xlsx::{Cells, Workbook};
use super::{one_line, pack, requirement};
use crate::framework_packs::format::{PackFile, RequirementEntry};

/// Column indexes (0-based) the workbook uses on its control sheets.
const NUMBER: u32 = 2; // C
const QUESTION: u32 = 7; // H
const OBJECTIVE: u32 = 8; // I
const MUST: u32 = 9; // J
const SHOULD: u32 = 10; // K
const HIGH: u32 = 11; // L
const VERY_HIGH: u32 = 12; // M

#[derive(Clone, Copy, PartialEq)]
enum Language {
    English,
    German,
}

/// A control sheet: its English and German names and the requirement columns it uses, as
/// (column, English label, German label).
struct Sheet {
    english: &'static str,
    german: &'static str,
    columns: &'static [(u32, &'static str, &'static str)],
}

const SHEETS: [Sheet; 3] = [
    Sheet {
        english: "Information Security",
        german: "Informationssicherheit",
        columns: &[
            (MUST, "Must", "Muss"),
            (SHOULD, "Should", "Sollte"),
            (HIGH, "For high protection needs", "Bei hohem Schutzbedarf"),
            (
                VERY_HIGH,
                "For very high protection needs",
                "Bei sehr hohem Schutzbedarf",
            ),
        ],
    },
    Sheet {
        english: "Prototype Protection",
        german: "Prototypenschutz",
        columns: &[(MUST, "Must", "Muss"), (SHOULD, "Should", "Sollte")],
    },
    Sheet {
        english: "Data Protection",
        german: "Datenschutz",
        columns: &[(MUST, "Must", "Muss")],
    },
];

/// A number such as `1`, `1.2` or `1.2.3`, with its depth (0, 1 or 2).
fn numbering(text: &str) -> Option<usize> {
    let text = text.trim();
    let parts: Vec<&str> = text.split('.').collect();
    (parts.len() <= 3
        && parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 3 && part.bytes().all(|b| b.is_ascii_digit())
        }))
    .then(|| parts.len() - 1)
}

fn parent_of(number: &str) -> Option<String> {
    number.rsplit_once('.').map(|(parent, _)| parent.to_owned())
}

fn cell(row: &BTreeMap<u32, String>, column: u32) -> &str {
    row.get(&column).map_or("", |text| text.trim())
}

/// The heading text of a chapter row: the question column, else the first text after the number.
fn heading(row: &BTreeMap<u32, String>) -> String {
    let question = cell(row, QUESTION);
    if !question.is_empty() {
        return one_line(question);
    }
    row.range(NUMBER + 1..)
        .map(|(_, text)| text.trim())
        .find(|text| !text.is_empty())
        .map(one_line)
        .unwrap_or_default()
}

/// The edition number from the Cover sheet, such as `2027.1` or `6.0.3`.
fn version(cells: &Cells) -> Option<String> {
    cells.values().flat_map(BTreeMap::values).find_map(|text| {
        let lower = text.to_lowercase();
        let start = lower.find("version")? + "version".len();
        let rest = text[start..].trim_start_matches([':', ' ', '\u{a0}']);
        let number: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let number = number.trim_end_matches('.');
        (number.contains('.') && number.len() <= 12).then(|| number.to_owned())
    })
}

fn read_sheet(
    cells: &Cells,
    sheet: &Sheet,
    language: Language,
    requirements: &mut Vec<RequirementEntry>,
) {
    let known = |requirements: &Vec<RequirementEntry>, id: &str| {
        requirements.iter().any(|r| r.identifier == id)
    };
    for row in cells.values() {
        let number = cell(row, NUMBER);
        let Some(depth) = numbering(number) else {
            continue;
        };
        if known(requirements, number) {
            continue;
        }
        // A missing chapter gets a plain heading so its controls keep their place.
        let mut missing = Vec::new();
        let mut ancestor = parent_of(number);
        while let Some(id) = ancestor {
            if known(requirements, &id) {
                break;
            }
            ancestor = parent_of(&id);
            missing.push(id);
        }
        for id in missing.into_iter().rev() {
            let label = if language == Language::German {
                "Kapitel"
            } else {
                "Chapter"
            };
            requirements.push(requirement(
                id.clone(),
                &format!("{label} {id}"),
                parent_of(&id),
                "",
                true,
            ));
        }
        if depth < 2 {
            let title = heading(row);
            let title = if title.is_empty() {
                number.to_owned()
            } else {
                title
            };
            requirements.push(requirement(
                number.to_owned(),
                &title,
                parent_of(number),
                "",
                true,
            ));
            continue;
        }
        let question = cell(row, QUESTION);
        let objective = cell(row, OBJECTIVE);
        let mut parts = Vec::new();
        if !objective.is_empty() {
            parts.push(objective.to_owned());
        }
        for (column, english, german) in sheet.columns {
            let text = cell(row, *column);
            if !text.is_empty() {
                let label = if language == Language::German {
                    german
                } else {
                    english
                };
                parts.push(format!("{label}: {text}"));
            }
        }
        // A superseded control keeps its number and question but no objective or requirements.
        if question.is_empty() || parts.is_empty() {
            continue;
        }
        requirements.push(requirement(
            number.to_owned(),
            question,
            parent_of(number),
            &parts.join(" "),
            false,
        ));
    }
}

pub(super) fn read(bytes: Vec<u8>) -> Result<PackFile, &'static str> {
    const WORKBOOK: &str = "ISA workbook";
    let mut workbook = Workbook::open(bytes).ok_or(WORKBOOK)?;
    let names: Vec<String> = workbook.sheet_names().map(str::to_owned).collect();
    let has = |name: &str| {
        names
            .iter()
            .any(|sheet| sheet.trim().eq_ignore_ascii_case(name))
    };
    let language = if has(SHEETS[0].english) {
        Language::English
    } else if has(SHEETS[0].german) {
        Language::German
    } else {
        return Err("Information Security");
    };
    let (cover, licence_sheet) = match language {
        Language::English => ("Cover", "License"),
        Language::German => ("Deckblatt", "Lizenz"),
    };
    let version = workbook.cells(cover).as_ref().and_then(version).ok_or(
        if language == Language::German {
            "Deckblatt"
        } else {
            "Cover"
        },
    )?;
    let licence = workbook.cells(licence_sheet).ok_or(licence_sheet)?;
    // The licence sheet opens with the copyright notice and the Data Protection ownership note.
    let notice: Vec<String> = licence
        .values()
        .flat_map(|row| row.values())
        .map(|text| one_line(text))
        .filter(|text| !text.is_empty())
        .take(2)
        .collect();
    let licence_text = licence
        .values()
        .flat_map(|row| row.values())
        .find(|text| {
            let lower = text.to_lowercase();
            ["by-nd", "no derivative", "noderivatives", "keine bearbeitung"]
                .iter()
                .any(|name| lower.contains(name))
        })
        .map(|_| "Licensed under Creative Commons Attribution-NoDerivatives 4.0 International (CC BY-ND 4.0), https://creativecommons.org/licenses/by-nd/4.0/, with the additional terms in the workbook's licence sheet.")
        .ok_or(licence_sheet)?;

    let mut requirements = Vec::new();
    for sheet in &SHEETS {
        let name = if language == Language::German {
            sheet.german
        } else {
            sheet.english
        };
        if let Some(cells) = workbook.cells(name) {
            read_sheet(&cells, sheet, language, &mut requirements);
        }
    }
    if !requirements.iter().any(|r| r.section.is_none()) {
        return Err("Information Security");
    }
    let language_key = if language == Language::German {
        "de"
    } else {
        "en"
    };
    let source_note = match language {
        Language::English => format!(
            "Read from the VDA ISA workbook, version {version}, as the operator supplied it: the Information Security, Prototype Protection and Data Protection sheets. Each control's title is its control question, cut at 160 characters; its description holds the objective and the requirements, cut at 2,000 characters. Maturity levels, reference columns and superseded controls are not read. Consult the official workbook for the full wording."
        ),
        Language::German => format!(
            "Gelesen aus dem VDA-ISA-Arbeitsbuch, Version {version}, wie es der Betreiber bereitgestellt hat: die Blätter Informationssicherheit, Prototypenschutz und Datenschutz. Der Titel eines Controls ist seine Kontrollfrage, gekürzt auf 160 Zeichen; die Beschreibung enthält Ziel und Anforderungen, gekürzt auf 2.000 Zeichen. Reifegrade, Referenzspalten und ersetzte Controls werden nicht gelesen. Maßgeblich ist das offizielle Arbeitsbuch."
        ),
    };
    let licence_note = format!(
        "{} {licence_text} Read from the operator's own copy of the unmodified workbook in this workspace; Open Compliance ships no ISA content, and neither ENX nor the VDA endorses this tool.",
        notice.join(" ")
    );
    Ok(pack(
        "vda-isa",
        "VDA ISA",
        format!("{version}-{language_key}"),
        format!("VDA ISA {version} ({language_key})"),
        source_note,
        licence_note,
        requirements,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{isa_workbook as example, workbook};
    use super::super::{Publisher, parse};
    use crate::framework_packs::format::ProblemCode;

    #[test]
    fn reads_chapters_controls_and_the_licence_notice() {
        let pack = parse(Publisher::VdaIsa, example()).unwrap();
        let file = &pack.file;
        assert_eq!(
            (file.framework.as_str(), file.edition.as_str()),
            ("vda-isa", "2027.1-en")
        );
        let rows: Vec<(&str, &str, Option<&str>)> = file
            .requirements
            .iter()
            .map(|r| (r.identifier.as_str(), r.title.as_str(), r.parent.as_deref()))
            .collect();
        assert_eq!(
            rows,
            [
                ("1", "Example chapter", None),
                ("1.1", "Example sub-chapter", Some("1")),
                (
                    "1.1.1",
                    "To what extent is the example handled?",
                    Some("1.1")
                ),
                ("8", "Chapter 8", None),
                ("8.1", "Chapter 8.1", Some("8")),
                ("8.1.1", "Is the prototype example covered?", Some("8.1")),
                ("9", "Example data chapter", None),
                ("9.1", "Example data sub-chapter", Some("9")),
                ("9.1.1", "Is the data example covered?", Some("9.1")),
            ]
        );
        assert_eq!(
            file.requirements[2].description.as_deref(),
            Some(
                "The example is handled. Must: + First must + Second must Should: + A should For high protection needs: + A high need"
            )
        );
        assert_eq!(
            file.requirements[8].description.as_deref(),
            Some("Data objective. Must: + Data must")
        );
        assert!(file.licence_note.starts_with("© 2026 Example Association The data tab is owned by Example e.V. Licensed under Creative Commons Attribution-NoDerivatives 4.0"));
        assert_eq!(pack.requirement_count(), 3);
    }

    #[test]
    fn a_workbook_without_its_sheets_is_refused_with_the_sheet_named() {
        let field = |bytes: Vec<u8>| {
            let problems = parse(Publisher::VdaIsa, bytes).unwrap_err();
            assert_eq!(problems[0].code, ProblemCode::UnreadablePublisherFile);
            problems[0].field.clone().unwrap()
        };
        assert_eq!(field(b"not a workbook".to_vec()), "ISA workbook");
        assert_eq!(
            field(workbook(&[("Other", vec![])])),
            "Information Security"
        );
        assert_eq!(
            field(workbook(&[("Information Security", vec![])])),
            "Cover"
        );
        assert_eq!(
            field(workbook(&[
                ("Cover", vec![(1, vec![("A", "Version 6.0.3")])]),
                ("Information Security", vec![]),
                (
                    "License",
                    vec![
                        (1, vec![("B", "© Example")]),
                        (5, vec![("B", "CC BY-ND 4.0")])
                    ]
                ),
            ])),
            "Information Security"
        );
    }
}
