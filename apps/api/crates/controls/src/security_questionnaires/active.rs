//! Whether an Excel workbook only holds data. A file that comes back to people here, and that
//! Excel is told to calculate again, must not reach out by itself: no links to other workbooks or
//! programs, embedded objects, data connections, add-ins or functions that fetch or send anything.
//!
//! Parts are known by their relationships, as Excel finds them, and a kind of part that is not
//! known here is refused. Formulas are read in every part that is XML, whatever its name.

use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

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
    "timeline", "timelinecache", "namedsheetview", "wssortmap",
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

/// Attributes that hold one: a pivot table's own field, a form control's cells, a shape's text.
const FORMULA_ATTRIBUTES: [&str; 5] = ["formula", "fmlaLink", "fmlaRange", "fmlaTxbx", "textlink"];
/// How XML starts in encodings that are not read here: UTF-16, UTF-32, EBCDIC and UTF-7.
const OTHER_ENCODINGS: [&[u8]; 7] = [
    b"\xff\xfe",
    b"\xfe\xff",
    b"<\0",
    b"\0<",
    b"\0\0",
    b"\x4c\x6f\xa7\x94",
    b"+ADw",
];

/// Functions that fetch or send something, run a program or work out text as a formula, in Excel
/// or in another program that opens the file.
const REACHING: [&str; 24] = [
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
    "googletranslate",
    "googlefinance",
    "importdata",
    "importfeed",
    "importxml",
    "importhtml",
    "importtext",
    "importcsv",
    "importrange",
];
/// How deep formulas stand in each other: a rule's `f` in its `formula1`.
const FORMULA_DEPTH_MAX: usize = 2;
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
        if OTHER_ENCODINGS.iter().any(|mark| start.starts_with(mark)) {
            return None;
        }
        if !start.starts_with(b"<") {
            continue;
        }
        let xml = std::str::from_utf8(&part).ok()?;
        is_read_as_utf8(xml).then_some(())?;
        if lower.ends_with(".rels") {
            known_parts(xml)?;
        } else if !lower.ends_with(".vml") || is_well_formed(xml) {
            // The drawings of old comments are often not well formed; Excel reads no such sheet.
            formulas_stay_inside(&lower, xml)?;
        }
    }
    Some(())
}

/// Whether another program reads the same characters: a declared encoding can make a word of what
/// is none here.
fn is_read_as_utf8(xml: &str) -> bool {
    let xml = xml.trim_start_matches('\u{feff}').trim_ascii_start();
    let Some(declaration) = xml
        .strip_prefix("<?xml")
        .and_then(|xml| xml.split_once("?>"))
    else {
        return true;
    };
    declaration
        .0
        .split_once("encoding")
        .is_none_or(|(_, value)| {
            let value = value.trim_start().trim_start_matches('=').trim_start();
            value
                .get(1..)
                .and_then(|name| name.split(['"', '\'']).next())
                .is_some_and(|name| {
                    ["utf-8", "us-ascii"]
                        .iter()
                        .any(|known| name.eq_ignore_ascii_case(known))
                })
        })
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

fn formulas_stay_inside(name: &str, xml: &str) -> Option<()> {
    let mut reader = Reader::from_str(xml);
    // The formulas that are open. One may only stand in another that has no text of its own, as a
    // rule's does: otherwise it is unclear what is read as one.
    let mut open: Vec<String> = Vec::new();
    let mut is_outer = false;
    loop {
        let event = reader.read_event().ok()?;
        if let Event::Start(element) | Event::Empty(element) = &event {
            let is_limit = element.local_name().as_ref() == "cfvo";
            for held in element.attributes() {
                let held = held.ok()?;
                let name = held.key.local_name();
                let name: &str = name.as_ref();
                if FORMULA_ATTRIBUTES.contains(&name) || (is_limit && name == "val") {
                    let value = held.normalized_value(XmlVersion::Implicit1_0).ok()?;
                    stays_inside(&value).then_some(())?;
                }
            }
        }
        match event {
            Event::Start(element) if FORMULAS.contains(&element.local_name().as_ref()) => {
                (open.len() < FORMULA_DEPTH_MAX).then_some(())?;
                open.push(String::new());
                is_outer = false;
            }
            // Whose text would be part of the formula in one program and not in another.
            Event::Start(_) | Event::Empty(_) if !open.is_empty() => return None,
            Event::End(element) if FORMULAS.contains(&element.local_name().as_ref()) => {
                let formula = open.pop()?;
                if is_outer && !formula.trim().is_empty() {
                    return None;
                }
                stays_inside(&formula).then_some(())?;
                if let Some(outer) = open.last() {
                    outer.trim().is_empty().then_some(())?;
                    is_outer = true;
                } else {
                    is_outer = false;
                }
            }
            Event::Text(text) => {
                if let Some(formula) = open.last_mut() {
                    formula.push_str(&text.xml10_content());
                }
            }
            Event::CData(text) => {
                if let Some(formula) = open.last_mut() {
                    formula.push_str(&text);
                }
            }
            Event::GeneralRef(entity) => {
                if let Some(formula) = open.last_mut() {
                    formula.push(reference(&entity)?);
                }
            }
            // The page setup that Excel for Mac stores is a property list, which names its type.
            Event::DocType(kind) if is_page_setup(name, &kind) => {}
            // Entities of its own could spell a formula in a way that is not read here.
            Event::DocType(_) => return None,
            Event::Eof => return Some(()),
            _ => {}
        }
    }
}

/// Whether a document type is the one of the page setup Excel for Mac stores: Apple's for property
/// lists, with no entities of the file's own.
fn is_page_setup(name: &str, kind: &str) -> bool {
    name.starts_with("xl/printersettings/")
        && kind.trim_start().starts_with("plist PUBLIC \"-//Apple")
        && !kind.contains('[')
}

/// The function whose text is a formula of Google Sheets, in lower case.
const KEPT_FORMULA: &str = "dummyfunction";

/// The text in `("…")`, which may be joined from several (`"…"&"…"`), or `None` when there is
/// anything else in the brackets.
fn kept_text(call: &str) -> Option<String> {
    let mut rest = call.trim_start().strip_prefix('(')?;
    let mut text = String::new();
    loop {
        rest = rest.trim_start().strip_prefix('"')?;
        loop {
            let (part, after) = rest.split_once('"')?;
            text.push_str(part);
            // Two quotes are one in the text.
            let Some(more) = after.strip_prefix('"') else {
                rest = after.trim_start();
                break;
            };
            text.push('"');
            rest = more;
        }
        match rest.strip_prefix('&') {
            Some(next) => rest = next,
            None => return rest.starts_with(')').then_some(text),
        }
    }
}

/// How long a character written as Excel writes one is: `_x0053_` for S.
const ESCAPE_LEN: usize = 7;

/// The formula with every character that is written as `_x0053_` read as that character, or
/// `None` when one of them could end or start a text, a name or another part of the formula.
fn unescaped(formula: &str) -> Option<String> {
    let mut out = String::with_capacity(formula.len());
    let mut rest = formula;
    while let Some(at) = rest.find("_x") {
        let escaped = rest
            .get(at..at + ESCAPE_LEN)
            .and_then(|part| part.strip_prefix("_x")?.strip_suffix('_'))
            .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_hexdigit()));
        if let Some(digits) = escaped {
            let character = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
            if matches!(character, '"' | '\'' | '[' | ']' | '(' | ')' | '|') {
                return None;
            }
            out.push_str(&rest[..at]);
            out.push(character);
            rest = &rest[at + ESCAPE_LEN..];
        } else {
            let (before, after) = rest.split_at(at + 1);
            out.push_str(before);
            rest = after;
        }
    }
    out.push_str(rest);
    Some(out)
}

/// Whether a formula only works with the workbook's own cells: no function that reaches out, no
/// program (`cmd|'…'!A1`) and no other file (`'C:\[Book.xlsx]Sheet'!A1`).
///
/// Read as it stands and with its escaped characters, as it is not known which Excel does.
fn stays_inside(formula: &str) -> bool {
    is_inside(formula, false)
}

/// `is_kept` for a formula that Google Sheets kept as a text: one in another is none of its own,
/// and reading each twice would take ever longer the deeper they stand.
fn is_inside(formula: &str, is_kept: bool) -> bool {
    match unescaped(formula) {
        Some(read) if read != formula => {
            reads_inside(&read, is_kept) && reads_inside(formula, is_kept)
        }
        Some(_) => reads_inside(formula, is_kept),
        None => false,
    }
}

fn reads_inside(formula: &str, is_kept: bool) -> bool {
    // Google Sheets keeps a formula Excel cannot work out as a text, and runs it again when it
    // opens the file: `IFERROR(__xludf.DUMMYFUNCTION("IMPORTXML(""https…"")"),"")`.
    let lower = formula.to_ascii_lowercase();
    let kept = lower.match_indices(KEPT_FORMULA).all(|(at, name)| {
        !is_kept
            && kept_text(&formula[at + name.len()..]).is_some_and(|kept| is_inside(&kept, true))
    });
    if !kept {
        return false;
    }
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
