//! Whether an Excel workbook only holds data. A file that comes back to people here, and that
//! Excel is told to calculate again, must not reach out by itself: no links to other workbooks or
//! programs, embedded objects, data connections, add-ins or functions that fetch or send anything.
//!
//! Parts are known by their relationships, as Excel finds them, and a kind of part that is not
//! known here is refused. Formulas are read in every part that is XML, whatever its name.

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::framework_packs::publisher::archive::Archive;
use crate::framework_packs::publisher::xml::{attribute, reference};

/// Most a visitor's workbook may unpack to while it is checked.
const VISITOR_BYTES: u64 = 16 * 1024 * 1024;

/// The last part of each relationship type a workbook without active content has.
#[rustfmt::skip]
const PARTS: &[&str] = &[
    // The workbook and what it is made of.
    "officedocument", "worksheet", "chartsheet", "sharedstrings", "styles", "theme", "calcchain",
    "sheetmetadata", "table", "tablesinglecells", "customproperty", "printersettings",
    // Pictures, charts and form controls without code.
    "drawing", "vmldrawing", "image", "hdphoto", "cellimage", "chart", "chartex", "chartstyle",
    "chartcolorstyle", "chartusershapes", "themeoverride", "ctrlprop", "diagramdata",
    "diagramlayout", "diagramquickstyle", "diagramcolors", "diagramdrawing",
    // Comments and the links a person clicks.
    "comments", "threadedcomment", "person", "hyperlink",
    // Pivot tables over the workbook's own cells; one over other data needs a connection.
    "pivottable", "pivotcachedefinition", "pivotcacherecords", "slicer", "slicercache",
    "timeline", "timelinecache",
    // Cell values with parts, such as checkboxes and pictures in cells.
    "rdrichvalue", "rdrichvaluestructure", "rdrichvaluetypes", "rdsupportingpropertybag",
    "rdsupportingpropertybagstructure", "rdarray", "richstyles", "richvaluerel",
    "featurepropertybag",
    // What the file says about itself.
    "core-properties", "extended-properties", "custom-properties", "thumbnail", "customxml",
    "customxmlprops", "classificationlabels", "workbookmetadata",
];

/// Elements that hold a formula, in sheets, names, charts, tables and rules.
const FORMULAS: [&str; 8] = [
    "f",
    "definedName",
    "formula",
    "formula1",
    "formula2",
    "oldFormula",
    "calculatedColumnFormula",
    "totalsRowFormula",
];

/// Functions that fetch or send something, run a program or work out text as a formula, in Excel
/// or in another program that opens the file.
const REACHING: [&str; 19] = [
    "webservice",
    "rtd",
    "dde",
    "call",
    "register",
    "register.id",
    "exec",
    "evaluate",
    "image",
    "py",
    "translate",
    "detectlanguage",
    "copilot",
    "stockhistory",
    "sql.request",
    "importdata",
    "importxml",
    "importhtml",
    "importrange",
];
/// What a file puts before the name of a newer function.
const FUNCTION_PREFIXES: [&str; 4] = ["_xlfn.", "_xlws.", "_xleta.", "_xludf."];

/// Whether nothing in the workbook reaches out of it. Takes a while for a large one.
pub fn is_inert(bytes: &[u8], visitor: bool) -> bool {
    read(bytes, visitor).is_some()
}

fn read(bytes: &[u8], visitor: bool) -> Option<()> {
    let mut archive = Archive::open(bytes.to_vec())?;
    if visitor {
        archive.restrict(VISITOR_BYTES);
    }
    for name in archive.names() {
        let part = archive.bytes(&name)?;
        let lower = name.to_ascii_lowercase();
        let start = part.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&part);
        let start = start.trim_ascii_start();
        if part.starts_with(b"\xff\xfe")
            || part.starts_with(b"\xfe\xff")
            || start.starts_with(b"<\0")
            || start.starts_with(b"\0<")
        {
            // XML in an encoding that is not read here.
            return None;
        }
        if !start.starts_with(b"<") {
            continue;
        }
        let xml = std::str::from_utf8(&part).ok()?;
        if lower.ends_with(".rels") {
            known_parts(xml)?;
        } else if !lower.ends_with(".vml") || is_well_formed(xml) {
            // The drawings of old comments are often not well formed; Excel reads no such sheet.
            formulas_stay_inside(xml)?;
        }
    }
    Some(())
}

fn known_parts(xml: &str) -> Option<()> {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) | Event::Empty(element)
                if element.local_name().as_ref() == "Relationship" =>
            {
                let kind = attribute(&element, "Type")?.to_ascii_lowercase();
                let kind = kind.rsplit('/').next()?;
                PARTS.contains(&kind).then_some(())?;
            }
            Event::Eof => return Some(()),
            _ => {}
        }
    }
}

fn is_well_formed(xml: &str) -> bool {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

fn formulas_stay_inside(xml: &str) -> Option<()> {
    let mut reader = Reader::from_str(xml);
    let mut formula: Option<String> = None;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) if FORMULAS.contains(&element.local_name().as_ref()) => {
                formula = Some(String::new());
            }
            Event::End(element) if FORMULAS.contains(&element.local_name().as_ref()) => {
                if let Some(formula) = formula.take() {
                    stays_inside(&formula).then_some(())?;
                }
            }
            // A calculated field of a pivot table has its formula in an attribute.
            Event::Start(element) | Event::Empty(element)
                if matches!(
                    element.local_name().as_ref(),
                    "cacheField" | "calculatedItem"
                ) =>
            {
                if let Some(formula) = attribute(&element, "formula") {
                    stays_inside(&formula).then_some(())?;
                }
            }
            Event::Text(text) => {
                if let Some(formula) = &mut formula {
                    formula.push_str(&text.xml10_content());
                }
            }
            Event::CData(text) => {
                if let Some(formula) = &mut formula {
                    formula.push_str(&text);
                }
            }
            Event::GeneralRef(entity) => {
                if let Some(formula) = &mut formula {
                    formula.push(reference(&entity)?);
                }
            }
            // Entities of its own could spell a formula in a way that is not read here.
            Event::DocType(_) => return None,
            Event::Eof => return Some(()),
            _ => {}
        }
    }
}

/// Whether a formula only works with the workbook's own cells: no function that reaches out, no
/// program (`cmd|'…'!A1`) and no other file (`'C:\[Book.xlsx]Sheet'!A1`).
fn stays_inside(formula: &str) -> bool {
    let mut characters = formula.chars().peekable();
    let mut word = String::new();
    // Inside the brackets of a table's columns, whose names may hold any character.
    let mut brackets = 0usize;
    loop {
        let next = characters.next();
        if brackets > 0 {
            match next {
                Some('\'') => drop(characters.next()),
                Some('[') => brackets += 1,
                Some(']') => brackets -= 1,
                Some(_) => {}
                None => return true,
            }
            continue;
        }
        if let Some(character) = next
            && (character.is_alphanumeric() || matches!(character, '_' | '.'))
        {
            word.extend(character.to_lowercase());
            continue;
        }
        if !word.is_empty() {
            let mut name = word.as_str();
            while let Some(rest) = FUNCTION_PREFIXES
                .iter()
                .find_map(|prefix| name.strip_prefix(prefix))
            {
                name = rest;
            }
            let is_called = name.len() < word.len()
                || next == Some('(')
                || (next.is_some_and(char::is_whitespace)
                    && characters.clone().find(|next| !next.is_whitespace()) == Some('('));
            if is_called && REACHING.contains(&name) {
                return false;
            }
            word.clear();
        }
        match next {
            None => return true,
            Some('|') => return false,
            Some('[') => brackets = 1,
            Some('"') => drop(characters.by_ref().find(|next| *next == '"')),
            // A sheet's name: none holds these, so with one it is the path of another file.
            Some('\'') => {
                let mut quoted = characters.by_ref().take_while(|next| *next != '\'');
                if quoted.any(|next| matches!(next, '[' | '/' | '\\')) {
                    return false;
                }
            }
            Some(_) => {}
        }
    }
}
