//! Reads cell text from an Excel workbook (Office Open XML): sheet names, shared strings and
//! the cells of a sheet. Formulas are not evaluated; a cell reads as its stored value.

use std::collections::BTreeMap;

use super::xml::{attribute, reference};
use quick_xml::Reader;
use quick_xml::events::Event;

use super::archive::Archive;

/// Most rows read from one sheet.
pub(crate) const ROWS_MAX: u32 = 20_000;
/// Most columns read from one row (A to CV).
pub(crate) const COLUMNS_MAX: u32 = 100;
const VISITOR_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024;
const VISITOR_CELL_BYTES: usize = 4 * 1024 * 1024;
const VISITOR_METADATA_BYTES: usize = 128 * 1024;
const VISITOR_SHEETS: usize = 32;
const VISITOR_TARGET_BYTES: usize = 512;

/// Cells by row number, then by 0-based column index.
pub(crate) type Cells = BTreeMap<u32, BTreeMap<u32, String>>;

pub(crate) struct Workbook {
    archive: Archive,
    /// Sheet names with their part paths, in workbook order.
    sheets: Vec<(String, String)>,
    /// The names of the sheets that are not shown.
    hidden: Vec<String>,
    shared: Vec<String>,
    visitor: bool,
}

impl Workbook {
    pub(crate) fn open(bytes: Vec<u8>) -> Option<Self> {
        Self::read(Archive::open(bytes)?, false)
    }

    pub(crate) fn visitor(bytes: Vec<u8>) -> Option<Self> {
        let mut archive = Archive::open(bytes)?;
        archive.restrict(VISITOR_ARCHIVE_BYTES);
        if archive.names().iter().any(|name| {
            name.rsplit(['/', '\\'])
                .next()
                .is_some_and(|base| base.eq_ignore_ascii_case("vbaProject.bin"))
        }) {
            return None;
        }
        let types = archive.text("[Content_Types].xml")?;
        if !types
            .contains("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml")
        {
            return None;
        }
        Self::read(archive, true)
    }

    fn read(mut archive: Archive, visitor: bool) -> Option<Self> {
        let workbook = archive.text("xl/workbook.xml")?;
        let relations = archive.text("xl/_rels/workbook.xml.rels")?;
        if visitor
            && (workbook.len() > VISITOR_METADATA_BYTES || relations.len() > VISITOR_METADATA_BYTES)
        {
            return None;
        }
        let targets = relation_targets(&relations)?;
        let names = sheet_names(&workbook)?;
        let hidden = names
            .iter()
            .filter(|(_, _, hidden)| *hidden)
            .map(|(name, _, _)| name.clone())
            .collect();
        if visitor
            && (names.len() > VISITOR_SHEETS
                || targets
                    .values()
                    .any(|path| path.len() > VISITOR_TARGET_BYTES))
        {
            return None;
        }
        let sheets = names
            .into_iter()
            .filter_map(|(name, id, _)| {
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
            hidden,
            shared,
            visitor,
        })
    }

    pub(crate) fn sheet_names(&self) -> impl Iterator<Item = &str> {
        self.sheets.iter().map(|(name, _)| name.as_str())
    }

    /// Whether the workbook hides the sheet with exactly this name.
    pub(crate) fn is_hidden(&self, name: &str) -> bool {
        self.hidden.iter().any(|hidden| hidden == name)
    }

    /// The part that holds the sheet named `name` (case-insensitive), and its XML.
    pub(crate) fn sheet_part(&mut self, name: &str) -> Option<(String, String)> {
        let path = self.path(name)?;
        let text = self.archive.text(&path)?;
        Some((path, text))
    }

    /// The text of a part of the package, such as `xl/workbook.xml`.
    pub(crate) fn part(&mut self, path: &str) -> Option<String> {
        self.archive.text(path)
    }

    /// The path of the part that holds the sheet named `name` (case-insensitive).
    pub(crate) fn path(&self, name: &str) -> Option<String> {
        let named = |matches: &dyn Fn(&str) -> bool| {
            self.sheets
                .iter()
                .find(|(sheet, _)| matches(sheet))
                .map(|(_, path)| path.clone())
        };
        // Two sheets may differ only in a trailing space, so the exact name goes first.
        named(&|sheet| sheet == name)
            .or_else(|| named(&|sheet| sheet.trim().eq_ignore_ascii_case(name)))
    }

    /// The cells of the sheet named `name` (case-insensitive), or `None` when it is missing or
    /// unreadable.
    pub(crate) fn cells(&mut self, name: &str) -> Option<Cells> {
        let (_, text) = self.sheet_part(name)?;
        sheet_cells(&text, &self.shared, self.visitor)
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

/// Each sheet's name with its relationship and whether it is hidden.
fn sheet_names(text: &str) -> Option<Vec<(String, String, bool)>> {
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
                    let hidden =
                        attribute(&element, "state").is_some_and(|state| state != "visible");
                    sheets.push((name, id, hidden));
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
pub(crate) fn cell_position(reference: &str) -> Option<(u32, u32)> {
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

fn sheet_cells(text: &str, shared: &[String], visitor: bool) -> Option<Cells> {
    let mut remaining = VISITOR_CELL_BYTES;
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
                        "s" => shared.get(value.trim().parse::<usize>().ok()?)?,
                        // As a person sees it.
                        "b" => {
                            value = match value.trim() {
                                "1" | "true" => "TRUE",
                                "0" | "false" => "FALSE",
                                _ => &value,
                            }
                            .to_owned();
                            &value
                        }
                        _ => &value,
                    };
                    // A single large shared string may be referenced by every cell.
                    if visitor {
                        remaining = remaining.checked_sub(text.len() + 64)?;
                        if row > ROWS_MAX || column >= COLUMNS_MAX {
                            return None;
                        }
                    }
                    if row > ROWS_MAX {
                        return Some(cells);
                    }
                    if column < COLUMNS_MAX && !text.trim().is_empty() {
                        cells.entry(row).or_default().insert(column, text.clone());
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
