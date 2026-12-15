//! Reads cell text from an Excel workbook (Office Open XML): sheet names, shared strings and
//! the cells of a sheet. Formulas are not evaluated; a cell reads as its stored value.

use std::collections::BTreeMap;

use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use super::archive::Archive;

/// Most rows read from one sheet.
pub(crate) const ROWS_MAX: u32 = 20_000;
/// Most columns read from one row (A to CV).
const COLUMNS_MAX: u32 = 100;

/// Cells by row number, then by 0-based column index.
pub(crate) type Cells = BTreeMap<u32, BTreeMap<u32, String>>;

pub(crate) struct Workbook {
    archive: Archive,
    /// Sheet names with their part paths, in workbook order.
    sheets: Vec<(String, String)>,
    shared: Vec<String>,
}

impl Workbook {
    pub(crate) fn open(bytes: Vec<u8>) -> Option<Self> {
        let mut archive = Archive::open(bytes)?;
        let workbook = archive.text("xl/workbook.xml")?;
        let relations = archive.text("xl/_rels/workbook.xml.rels")?;
        let targets = relation_targets(&relations)?;
        let sheets = sheet_names(&workbook)?
            .into_iter()
            .filter_map(|(name, id)| {
                let target = targets.get(&id)?;
                let path = match target.strip_prefix('/') {
                    Some(absolute) => absolute.to_owned(),
                    None => format!("xl/{target}"),
                };
                Some((name, path))
            })
            .collect();
        let shared = match archive.text("xl/sharedStrings.xml") {
            Some(text) => shared_strings(&text)?,
            None => Vec::new(),
        };
        Some(Self {
            archive,
            sheets,
            shared,
        })
    }

    pub(crate) fn sheet_names(&self) -> impl Iterator<Item = &str> {
        self.sheets.iter().map(|(name, _)| name.as_str())
    }

    /// The cells of the sheet named `name` (case-insensitive), or `None` when it is missing or
    /// unreadable.
    pub(crate) fn cells(&mut self, name: &str) -> Option<Cells> {
        let path = self
            .sheets
            .iter()
            .find(|(sheet, _)| sheet.trim().eq_ignore_ascii_case(name))?
            .1
            .clone();
        let text = self.archive.text(&path)?;
        sheet_cells(&text, &self.shared)
    }
}

fn attribute(element: &BytesStart, local: &str) -> Option<String> {
    element
        .attributes()
        .flatten()
        .find(|attribute| attribute.key.local_name().as_ref() == local)
        .and_then(|attribute| attribute.normalized_value(XmlVersion::Implicit1_0).ok())
        .map(|value| value.into_owned())
}

fn reference(reference: &BytesRef) -> Option<char> {
    if let Ok(Some(character)) = reference.resolve_char_ref() {
        return Some(character);
    }
    match reference.xml10_content().as_ref() {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

fn relation_targets(text: &str) -> Option<BTreeMap<String, String>> {
    let mut reader = Reader::from_str(text);
    let mut targets = BTreeMap::new();
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) | Event::Empty(element)
                if element.local_name().as_ref() == "Relationship" =>
            {
                if let (Some(id), Some(target)) =
                    (attribute(&element, "Id"), attribute(&element, "Target"))
                {
                    targets.insert(id, target);
                }
            }
            Event::Eof => return Some(targets),
            _ => {}
        }
    }
}

fn sheet_names(text: &str) -> Option<Vec<(String, String)>> {
    let mut reader = Reader::from_str(text);
    let mut sheets = Vec::new();
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) | Event::Empty(element)
                if element.local_name().as_ref() == "sheet" =>
            {
                if let (Some(name), Some(id)) =
                    (attribute(&element, "name"), attribute(&element, "id"))
                {
                    sheets.push((name, id));
                }
            }
            Event::Eof => return Some(sheets),
            _ => {}
        }
    }
}

/// Text of every `<t>` inside the current element until its end, leaving out phonetic runs.
fn shared_strings(text: &str) -> Option<Vec<String>> {
    let mut reader = Reader::from_str(text);
    let mut strings = Vec::new();
    let mut current: Option<String> = None;
    let mut in_text = false;
    let mut phonetic = 0usize;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) => match element.local_name().as_ref() {
                "si" => current = Some(String::new()),
                "t" => in_text = true,
                "rPh" => phonetic += 1,
                _ => {}
            },
            Event::Empty(element) if element.local_name().as_ref() == "si" => {
                strings.push(String::new());
            }
            Event::End(element) => match element.local_name().as_ref() {
                "si" => strings.push(current.take()?),
                "t" => in_text = false,
                "rPh" => phonetic = phonetic.saturating_sub(1),
                _ => {}
            },
            Event::Text(content) if in_text && phonetic == 0 => {
                current.as_mut()?.push_str(&content.xml10_content());
            }
            Event::CData(content) if in_text && phonetic == 0 => {
                current.as_mut()?.push_str(&content);
            }
            Event::GeneralRef(entity) if in_text && phonetic == 0 => {
                current.as_mut()?.push(reference(&entity)?);
            }
            Event::Eof => return Some(strings),
            _ => {}
        }
    }
}

/// Splits a cell reference such as `AB12` into a 0-based column index and a row number.
fn cell_position(reference: &str) -> Option<(u32, u32)> {
    let split = reference.find(|character: char| character.is_ascii_digit())?;
    let (letters, digits) = reference.split_at(split);
    if letters.is_empty() || letters.len() > 3 {
        return None;
    }
    let mut column = 0u32;
    for byte in letters.bytes() {
        if !byte.is_ascii_uppercase() {
            return None;
        }
        column = column * 26 + u32::from(byte - b'A') + 1;
    }
    Some((column - 1, digits.parse().ok()?))
}

fn sheet_cells(text: &str, shared: &[String]) -> Option<Cells> {
    let mut reader = Reader::from_str(text);
    let mut cells = Cells::new();
    // The position of the cell being read, its type, and the value text gathered so far.
    let mut cell: Option<(u32, u32)> = None;
    let mut kind = String::new();
    let mut value = String::new();
    let mut in_value = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) => match element.local_name().as_ref() {
                "c" => {
                    let (column, row) = cell_position(&attribute(&element, "r")?)?;
                    kind = attribute(&element, "t").unwrap_or_default();
                    value.clear();
                    cell = Some((column, row));
                }
                "v" | "t" => in_value = cell.is_some(),
                _ => {}
            },
            Event::End(element) => match element.local_name().as_ref() {
                "v" | "t" => in_value = false,
                "c" => {
                    let Some((column, row)) = cell.take() else {
                        continue;
                    };
                    let text = match kind.as_str() {
                        "s" => shared.get(value.trim().parse::<usize>().ok()?)?.clone(),
                        _ => std::mem::take(&mut value),
                    };
                    if row > ROWS_MAX {
                        return Some(cells);
                    }
                    if column < COLUMNS_MAX && !text.trim().is_empty() {
                        cells.entry(row).or_default().insert(column, text);
                    }
                }
                _ => {}
            },
            Event::Text(content) if in_value => value.push_str(&content.xml10_content()),
            Event::CData(content) if in_value => {
                value.push_str(&content);
            }
            Event::GeneralRef(entity) if in_value => value.push(reference(&entity)?),
            Event::Eof => return Some(cells),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::column_name;
    use super::super::fixtures::workbook;

    #[test]
    fn reads_shared_inline_and_number_cells_by_position() {
        assert_eq!(super::cell_position("C12"), Some((2, 12)));
        assert_eq!(super::cell_position("AA1"), Some((26, 1)));
        assert_eq!(super::cell_position("12"), None);
        assert_eq!(column_name(26), "AA");
        let bytes = workbook(&[(
            "Data",
            vec![
                (2, vec![("A", "x & <y>"), ("C", "1.2.3")]),
                (5, vec![("H", "Question?")]),
            ],
        )]);
        let mut book = super::Workbook::open(bytes).unwrap();
        assert_eq!(book.sheet_names().collect::<Vec<_>>(), ["Data"]);
        let cells = book.cells("data").unwrap();
        assert_eq!(cells[&2][&0], "x & <y>");
        assert_eq!(cells[&2][&2], "1.2.3");
        assert_eq!(cells[&5][&7], "Question?");
        assert!(book.cells("Other").is_none());

        let inline = r#"<worksheet><sheetData><row r="1"><c r="B1" t="inlineStr"><is><t>a&#233;</t></is></c><c r="C1"><v>4.5</v></c><c r="D1" t="s"><v>0</v></c></row></sheetData></worksheet>"#;
        let shared = super::shared_strings(
            r#"<sst><si><r><t>Rich </t></r><r><t>text</t></r><rPh><t>skip</t></rPh></si></sst>"#,
        )
        .unwrap();
        let cells = super::sheet_cells(inline, &shared).unwrap();
        assert_eq!(cells[&1][&1], "aé");
        assert_eq!(cells[&1][&2], "4.5");
        assert_eq!(cells[&1][&3], "Rich text");
    }
}
