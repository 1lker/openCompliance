//! Reads the tables and the written questions of a customer's Word document, finds where each
//! answer goes, and writes the approved answers there.
//!
//! Each table reads like a sheet, named after the short line above it. Questions written as
//! paragraphs, each ending in a question mark, read as one more sheet with no name; their answers
//! go into the empty paragraph below, or into a new one. The document is never rebuilt: only the
//! answered cells and paragraphs change in its XML, and every other part is copied as it is. A
//! cell that holds more than text and one content control has no place for an answer. What was
//! written is read back and compared before the file is handed out.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use open_compliance_parsers::evidence_documents::file_type::{DOCX, content_matches};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use super::active::{Kind, is_inert};
use super::parse::{ParsedQuestion, Row, Spot};
use super::workbook::{
    AnswerPlace, Asked, CHOICES_BYTES_MAX, Filling, repack, shortened, storable, trial, usable,
};
use crate::framework_packs::publisher::archive::Archive;
use crate::framework_packs::publisher::xlsx::{COLUMNS_MAX, ROWS_MAX};
use crate::framework_packs::publisher::xml::{attribute, reference};

const MAIN_PART: &str = "word/document.xml";
/// Most a visitor's document may unpack to.
const VISITOR_BYTES: u64 = 8 * 1024 * 1024;
/// Most elements read from one document, and how deep they may stand in each other.
const NODES_MAX: usize = 1_000_000;
const DEPTH_MAX: usize = 128;
/// Most tables read from one document.
const TABLES_MAX: usize = 500;
/// The longest line above a table that names it.
const TABLE_NAME_MAX: usize = 100;
/// How a table with no line above it is named: this and its number, from 1.
const UNNAMED: char = '#';
/// The column written questions are in, and the one that stands for their answers.
const WRITTEN_QUESTION: u32 = 0;
const WRITTEN_ANSWER: u32 = 1;

/// Elements whose text is not text of the document, or appears in it a second time.
const HIDDEN: [&str; 7] = [
    "del",
    "moveFrom",
    "instrText",
    "drawing",
    "pict",
    "object",
    "AlternateContent",
];
/// What an answer may replace. A cell with anything else, such as a checkbox, a picture, a field,
/// a table or a tracked change, takes no answer.
const PLAIN: [&str; 12] = [
    "p",
    "r",
    "t",
    "br",
    "cr",
    "tab",
    "noBreakHyphen",
    "softHyphen",
    "proofErr",
    "lastRenderedPageBreak",
    "bookmarkStart",
    "bookmarkEnd",
];
/// Tracked changes to the end of a paragraph, which a run does not have.
const CHANGES: [&str; 5] = ["ins", "del", "moveFrom", "moveTo", "rPrChange"];
/// What a content control may say about itself and still take an answer. One that shows a value
/// kept elsewhere, a locked one, a date or a checkbox does not.
const CONTROL_PROPERTIES: [&str; 14] = [
    "rPr",
    "alias",
    "tag",
    "id",
    "placeholder",
    "showingPlcHdr",
    "temporary",
    "text",
    "richText",
    "dropDownList",
    "comboBox",
    "appearance",
    "color",
    "tabIndex",
];

/// Whether the file is a Word document rather than a workbook.
pub fn is_document(bytes: &[u8]) -> bool {
    zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .is_ok_and(|archive| archive.index_for_name(MAIN_PART).is_some())
}

/// Whether the file may be kept and given back: no macros, no active content and no links to
/// other files.
pub fn returnable(bytes: &[u8], visitor: bool) -> bool {
    content_matches(DOCX, bytes) && is_inert(bytes, visitor, Kind::Document)
}

/// Whether an answer in every place found leaves a file that reads back as it should.
pub fn can_fill(bytes: Vec<u8>, asked: &[Asked]) -> bool {
    fill(bytes, trial(asked)).is_some()
}

/// The number of a table that has no line above it, from the name it goes by.
pub fn table_number(name: &str) -> Option<u32> {
    name.strip_prefix(UNNAMED)?.parse().ok()
}

/// One element, as ranges of the XML it was read from.
#[derive(Debug, Default)]
struct Node {
    whole: Range<usize>,
    /// What stands between its tags.
    inner: Range<usize>,
    children: Vec<Node>,
}

impl Node {
    /// The start tag without its brackets: `w:tc` or `w:gridSpan w:val="2"`.
    fn tag<'x>(&self, xml: &'x str) -> &'x str {
        let end = if self.inner.start == self.whole.end {
            self.whole.end - 2
        } else {
            self.inner.start - 1
        };
        &xml[self.whole.start + 1..end]
    }

    /// Puts `written` in place of what stands from `start` to its end tag. An element such as
    /// `<w:p/>` has no end tag, so it is written again with one.
    fn refill(&self, xml: &str, start: usize, written: String) -> Edit {
        if self.inner.start == self.whole.end {
            let (tag, name) = (self.tag(xml).trim_end(), self.full_name(xml));
            return (self.whole.clone(), format!("<{tag}>{written}</{name}>"));
        }
        (start..self.inner.end, written)
    }

    /// The name with its prefix.
    fn full_name<'x>(&self, xml: &'x str) -> &'x str {
        let tag = self.tag(xml);
        tag.split(|character: char| character.is_ascii_whitespace())
            .next()
            .unwrap_or(tag)
    }

    fn name<'x>(&self, xml: &'x str) -> &'x str {
        let name = self.full_name(xml);
        name.rsplit_once(':').map_or(name, |(_, local)| local)
    }

    fn attribute(&self, xml: &str, name: &str) -> Option<String> {
        let tag = BytesStart::from_content(self.tag(xml), self.full_name(xml).len());
        attribute(&tag, name)
    }

    fn child(&self, xml: &str, name: &str) -> Option<&Node> {
        self.children.iter().find(|child| child.name(xml) == name)
    }

    /// The `w:val` of a property such as `tcPr/gridSpan`.
    fn property(&self, xml: &str, group: &str, name: &str) -> Option<u32> {
        self.child(xml, group)?
            .child(xml, name)?
            .attribute(xml, "val")?
            .parse()
            .ok()
    }

    fn is_properties(&self, xml: &str) -> bool {
        self.name(xml).ends_with("Pr")
    }

    /// Reads the text: paragraphs and breaks as line ends, a prompt as no text.
    fn text(&self, xml: &str, out: &mut String) {
        let name = self.name(xml);
        match name {
            "t" => unescape(&xml[self.inner.clone()], out),
            "br" | "cr" => out.push('\n'),
            "tab" => out.push('\t'),
            "noBreakHyphen" => out.push('-'),
            "sdt" if self.prompt(xml).is_some() => {}
            _ if self.is_properties(xml) || HIDDEN.contains(&name) => {}
            _ => {
                for child in &self.children {
                    child.text(xml, out);
                }
                if name == "p" {
                    out.push('\n');
                }
            }
        }
    }

    fn trimmed(&self, xml: &str) -> String {
        let mut text = String::new();
        self.text(xml, &mut text);
        text.trim().to_owned()
    }

    /// The mark of a content control that shows only its prompt.
    fn prompt(&self, xml: &str) -> Option<&Node> {
        self.child(xml, "sdtPr")?.child(xml, "showingPlcHdr")
    }

    /// Whether everything in it, one content control's own properties aside, is plain text. The
    /// controls found go into `controls`, each with whether it stands around paragraphs.
    fn is_plain<'n>(
        &'n self,
        xml: &str,
        in_paragraph: bool,
        controls: &mut Vec<(&'n Node, bool)>,
    ) -> bool {
        self.children.iter().all(|child| {
            let name = child.name(xml);
            if child.is_properties(xml) {
                return true;
            }
            if name == "sdt" {
                controls.push((child, !in_paragraph));
                return child
                    .child(xml, "sdtContent")
                    .is_some_and(|content| content.is_plain(xml, in_paragraph, controls));
            }
            // A page or column break is part of the layout.
            let is_break = name == "br"
                && child
                    .attribute(xml, "type")
                    .is_some_and(|kind| kind != "textWrapping");
            !is_break
                && PLAIN.contains(&name)
                && child.is_plain(xml, in_paragraph || name == "p", controls)
        })
    }

    /// The first of its descendants with `name`, properties of a prompt aside.
    fn first(&self, xml: &str, name: &str) -> Option<&Node> {
        self.children.iter().find_map(|child| {
            if child.name(xml) == name {
                Some(child)
            } else if child.is_properties(xml) || child.name(xml) == "sdt" {
                None
            } else {
                child.first(xml, name)
            }
        })
    }

    /// Whether an element with `name` stands anywhere in it.
    fn has(&self, xml: &str, name: &str) -> bool {
        self.children
            .iter()
            .any(|child| child.name(xml) == name || child.has(xml, name))
    }

    fn bookmarks(&self, xml: &str, out: &mut String) {
        for child in &self.children {
            if matches!(child.name(xml), "bookmarkStart" | "bookmarkEnd") {
                out.push_str(&xml[child.whole.clone()]);
            }
            child.bookmarks(xml, out);
        }
    }
}

/// Text without its entities.
fn unescape(xml: &str, out: &mut String) {
    let mut reader = Reader::from_str(xml);
    while let Ok(event) = reader.read_event() {
        match event {
            Event::Text(text) => out.push_str(&text.xml10_content()),
            Event::CData(text) => out.push_str(&text),
            Event::GeneralRef(entity) => out.extend(reference(&entity)),
            Event::Eof => break,
            _ => {}
        }
    }
}

/// The document as a tree, or `None` when it is not well formed, declares a document type or is
/// larger than any real one.
fn tree(xml: &str) -> Option<Node> {
    let mut reader = Reader::from_str(xml);
    let mut open = vec![Node::default()];
    let mut nodes = 0;
    loop {
        let start = usize::try_from(reader.buffer_position()).ok()?;
        let event = reader.read_event().ok()?;
        let end = usize::try_from(reader.buffer_position()).ok()?;
        match event {
            Event::Start(_) | Event::Empty(_) => {
                nodes += 1;
                if nodes > NODES_MAX || open.len() > DEPTH_MAX {
                    return None;
                }
                let node = Node {
                    whole: start..end,
                    inner: end..end,
                    children: Vec::new(),
                };
                if matches!(event, Event::Start(_)) {
                    open.push(node);
                } else {
                    open.last_mut()?.children.push(node);
                }
            }
            Event::End(_) => {
                let mut node = open.pop()?;
                node.children.shrink_to_fit();
                node.inner.end = start;
                node.whole.end = end;
                open.last_mut()?.children.push(node);
            }
            Event::DocType(_) => return None,
            Event::Eof => break,
            _ => {}
        }
    }
    let root = open.pop()?;
    open.is_empty().then_some(root)
}

/// The children with content controls and custom XML around them opened: `(control, child)`.
fn opened<'n>(xml: &str, node: &'n Node, out: &mut Vec<(Option<&'n Node>, &'n Node)>) {
    for child in &node.children {
        match child.name(xml) {
            "sdt" => {
                if let Some(content) = child.child(xml, "sdtContent") {
                    let from = out.len();
                    opened(xml, content, out);
                    for (control, _) in &mut out[from..] {
                        control.get_or_insert(child);
                    }
                }
            }
            "customXml" => opened(xml, child, out),
            _ => out.push((None, child)),
        }
    }
}

struct Cell<'n> {
    node: &'n Node,
    /// The content control that stands around the whole cell.
    control: Option<&'n Node>,
    column: u32,
    /// Joined with a cell beside, above or below it.
    is_merged: bool,
}

impl Cell<'_> {
    /// The text, where a prompt of the control around the cell is none.
    fn text(&self, xml: &str) -> String {
        shown(xml, self.node, self.control)
    }
}

/// What `node` says in the control `around` it.
fn shown(xml: &str, node: &Node, around: Option<&Node>) -> String {
    if around.is_some_and(|control| control.prompt(xml).is_some()) {
        String::new()
    } else {
        node.trimmed(xml)
    }
}

/// Where the answer to a written question goes.
#[derive(Clone, Copy)]
enum Below<'n> {
    /// Into the empty paragraph below it.
    Into(&'n Node),
    /// Into a new paragraph.
    New,
    /// What follows, such as tick boxes or a line to write on, is where the customer wants it.
    Unclear,
}

struct Table<'n> {
    name: String,
    rows: Vec<Vec<Cell<'n>>>,
}

struct Document<'n> {
    tables: Vec<Table<'n>>,
    /// The paragraphs outside tables that are questions, and the questions in table rows of one
    /// joined cell.
    questions: Vec<(&'n Node, Below<'n>)>,
}

impl<'n> Document<'n> {
    fn read(xml: &str, root: &'n Node) -> Option<Self> {
        let body = root.child(xml, "document")?.child(xml, "body")?;
        let mut blocks = Vec::new();
        opened(xml, body, &mut blocks);
        let mut document = Self {
            tables: Vec::new(),
            questions: Vec::new(),
        };
        let mut names = HashSet::new();
        let mut line = String::new();
        for (index, (_, block)) in blocks.iter().enumerate() {
            match block.name(xml) {
                "p" => {
                    let text = block.trimmed(xml);
                    if text.ends_with(['?', '？']) {
                        let next = blocks.get(index + 1);
                        document.questions.push((block, below(xml, next.copied())));
                    }
                    if !text.is_empty() {
                        line = text;
                    }
                }
                "tbl" => {
                    if document.tables.len() == TABLES_MAX {
                        return None;
                    }
                    let above = std::mem::take(&mut line);
                    let above = above.trim_end_matches([':', '：']).trim();
                    let is_name = !above.is_empty()
                        && !above.contains('\n')
                        && !above.ends_with(['.', '?', '!', '。', '？', '！'])
                        && above.chars().count() <= TABLE_NAME_MAX
                        && table_number(above).is_none()
                        && names.insert(above.to_owned());
                    let name = if is_name {
                        above.to_owned()
                    } else {
                        format!("{UNNAMED}{}", document.tables.len() + 1)
                    };
                    let rows = rows(xml, block);
                    if rows.iter().any(|cells| cells.len() > 1) {
                        for cells in &rows {
                            if let [cell] = cells.as_slice()
                                && cell.text(xml).ends_with(['?', '？'])
                            {
                                document.questions.push((cell.node, Below::Unclear));
                            }
                        }
                    }
                    document.tables.push(Table { name, rows });
                }
                _ => {}
            }
        }
        Some(document)
    }

    fn table(&self, name: &str) -> Option<&Table<'n>> {
        self.tables.iter().find(|table| table.name == name)
    }
}

/// What the block after a written question makes of the place for its answer.
fn below<'n>(xml: &str, next: Option<(Option<&'n Node>, &'n Node)>) -> Below<'n> {
    let Some((control, next)) = next else {
        return Below::New;
    };
    match next.name(xml) {
        "sectPr" => Below::New,
        "p" if control.is_none() => {
            let text = next.trimmed(xml);
            if text.is_empty() {
                return match slot(xml, next, None) {
                    Some(_) => Below::Into(next),
                    None if next.first(xml, "br").is_some() => Below::New,
                    None => Below::Unclear,
                };
            }
            let is_form = next.has(xml, "sdt")
                || next.has(xml, "fldChar")
                || text.ends_with([':', '：'])
                || text.contains(is_box)
                || LINES.iter().any(|line| text.contains(line));
            if is_form { Below::Unclear } else { Below::New }
        }
        _ => Below::Unclear,
    }
}

/// How a line to write on is drawn.
const LINES: [&str; 4] = ["___", "...", "……", "＿＿"];

/// Whether a character is a box to tick: empty, ticked or crossed, or one of a symbol font.
fn is_box(character: char) -> bool {
    matches!(
        character,
        '☐' | '☑' | '☒' | '□' | '■' | '▢' | '○' | '◯' | '\u{f000}'..='\u{f0ff}'
    )
}

fn rows<'n>(xml: &str, table: &'n Node) -> Vec<Vec<Cell<'n>>> {
    let mut found = Vec::new();
    opened(xml, table, &mut found);
    found
        .into_iter()
        .filter(|(_, row)| row.name(xml) == "tr")
        .take(ROWS_MAX as usize)
        .map(|(_, row)| {
            let mut cells = Vec::new();
            opened(xml, row, &mut cells);
            let mut column = row.property(xml, "trPr", "gridBefore").unwrap_or(0);
            cells
                .into_iter()
                .filter(|(_, cell)| cell.name(xml) == "tc")
                .map(|(control, node)| {
                    let at = column;
                    let span = node.property(xml, "tcPr", "gridSpan").unwrap_or(1).max(1);
                    column = column.saturating_add(span);
                    let is_merged = node.child(xml, "tcPr").is_some_and(|properties| {
                        ["vMerge", "hMerge"]
                            .iter()
                            .any(|name| properties.child(xml, name).is_some())
                    });
                    Cell {
                        node,
                        control,
                        column: at,
                        is_merged,
                    }
                })
                .take_while(|cell| cell.column < COLUMNS_MAX)
                .collect()
        })
        .collect()
}

/// How an answer is written into a cell or a paragraph.
struct Slot<'n> {
    node: &'n Node,
    /// The content control that takes the answer, and whether it stands around paragraphs.
    control: Option<(&'n Node, bool)>,
    /// The control around the cell, whose prompt goes away with the answer.
    around: Option<&'n Node>,
    choices: Option<Vec<String>>,
}

/// The place for an answer in `node`, a cell or a paragraph, or `None` when it holds more than an
/// answer may replace.
fn slot<'n>(xml: &str, node: &'n Node, around: Option<&'n Node>) -> Option<Slot<'n>> {
    let mut controls = Vec::new();
    if !node.is_plain(xml, node.name(xml) == "p", &mut controls)
        || controls.len() + usize::from(around.is_some()) > 1
    {
        return None;
    }
    let control = controls.first().copied();
    let mut choices = None;
    if let Some(properties) = control
        .map(|(control, _)| control)
        .or(around)
        .and_then(|control| control.child(xml, "sdtPr"))
    {
        for property in &properties.children {
            let name = property.name(xml);
            if !CONTROL_PROPERTIES.contains(&name) {
                return None;
            }
            if name == "dropDownList" {
                // The prompt, such as "Choose an item.", has no value, or alone has no text to show.
                let shown = |item: &Node| item.attribute(xml, "displayText");
                let any_shown = property.children.iter().any(|item| shown(item).is_some());
                let listed = property.children.iter().filter_map(|item| {
                    let value = item
                        .attribute(xml, "value")
                        .filter(|value| !value.is_empty())?;
                    shown(item).or_else(|| (!any_shown).then_some(value))
                });
                choices = Some(usable(listed)?);
            }
        }
    }
    if let Some((control, _)) = control {
        // Text beside the control is the customer's, such as "Answer:".
        let mut inside = String::new();
        control.text(xml, &mut inside);
        if node.trimmed(xml) != inside.trim() {
            return None;
        }
    }
    Some(Slot {
        node,
        control,
        around,
        choices,
    })
}

/// A piece of the XML and what stands there instead.
type Edit = (Range<usize>, String);

impl Slot<'_> {
    fn write(&self, xml: &str, prefix: &str, text: &str, edits: &mut Vec<Edit>) {
        for control in self
            .control
            .map(|(control, _)| control)
            .iter()
            .chain(&self.around)
        {
            if let Some(prompt) = control.prompt(xml) {
                edits.push((prompt.whole.clone(), String::new()));
            }
        }
        // A prompt is grey; the answer takes the control's own look, or the cell's.
        let look = match self.control {
            Some((control, _)) => control
                .child(xml, "sdtPr")
                .and_then(|properties| properties.child(xml, "rPr")),
            None if self
                .around
                .is_some_and(|control| control.prompt(xml).is_some()) =>
            {
                None
            }
            None => match self.node.first(xml, "r") {
                Some(run) => run.child(xml, "rPr"),
                // With no text yet, the end of the paragraph tells how it will look.
                None => {
                    let mark = if self.node.name(xml) == "p" {
                        Some(self.node)
                    } else {
                        self.node.first(xml, "p")
                    };
                    mark.and_then(|mark| mark.child(xml, "pPr")?.child(xml, "rPr"))
                        .filter(|look| {
                            !look
                                .children
                                .iter()
                                .any(|child| CHANGES.contains(&child.name(xml)))
                        })
                }
            },
        };
        let run = run(
            prefix,
            look.map_or("", |look| &xml[look.whole.clone()]),
            text,
        );
        let paragraph = |of: &Node| {
            let properties = of
                .first(xml, "p")
                .and_then(|paragraph| paragraph.child(xml, "pPr"))
                .map_or("", |properties| &xml[properties.whole.clone()]);
            format!("<{prefix}p>{properties}{}{run}</{prefix}p>", kept(xml, of))
        };
        match self.control {
            Some((control, is_block)) => {
                let Some(content) = control.child(xml, "sdtContent") else {
                    return;
                };
                let written = if is_block {
                    paragraph(content)
                } else {
                    kept(xml, content) + &run
                };
                edits.push(content.refill(xml, content.inner.start, written));
            }
            None if self.node.name(xml) == "p" => {
                let start = self
                    .node
                    .child(xml, "pPr")
                    .map_or(self.node.inner.start, |properties| properties.whole.end);
                edits.push(self.node.refill(xml, start, kept(xml, self.node) + &run));
            }
            None => {
                let start = self
                    .node
                    .child(xml, "tcPr")
                    .map_or(self.node.inner.start, |properties| properties.whole.end);
                edits.push(self.node.refill(xml, start, paragraph(self.node)));
            }
        }
    }
}

/// The bookmarks other places in the document may point to.
fn kept(xml: &str, node: &Node) -> String {
    let mut bookmarks = String::new();
    node.bookmarks(xml, &mut bookmarks);
    bookmarks
}

/// A run of text with `look`, the properties it takes over.
fn run(prefix: &str, look: &str, text: &str) -> String {
    let mut run = format!("<{prefix}r>{look}");
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            run.push_str(&format!("<{prefix}br/>"));
        }
        for (index, part) in line.split('\t').enumerate() {
            if index > 0 {
                run.push_str(&format!("<{prefix}tab/>"));
            }
            if !part.is_empty() {
                let part = quick_xml::escape::escape(part);
                run.push_str(&format!(
                    "<{prefix}t xml:space=\"preserve\">{part}</{prefix}t>"
                ));
            }
        }
    }
    run + &format!("</{prefix}r>")
}

/// A document's main part, read within bounds.
pub fn main_part(bytes: Vec<u8>, visitor: bool) -> Option<String> {
    let mut archive = Archive::open(bytes)?;
    if visitor {
        archive.restrict(VISITOR_BYTES);
    }
    archive.text(MAIN_PART)
}

/// Hands each table to `read` as a sheet, then the written questions as one with no name, each
/// with whether a plain list in it has a place for the answers beside it.
pub fn each_sheet<E>(
    xml: &str,
    mut read: impl FnMut(&str, &[(u32, Row)], bool) -> Result<(), E>,
) -> Option<Result<(), E>> {
    let root = tree(xml)?;
    let document = Document::read(xml, &root)?;
    for table in &document.tables {
        let rows: Vec<(u32, Row)> = (1..)
            .zip(&table.rows)
            // One cell across a wider table is a title, not a question.
            .filter(|(_, cells)| cells.len() > 1 || table.rows.iter().all(|row| row.len() == 1))
            .map(|(number, cells)| {
                let row = cells
                    .iter()
                    .map(|cell| (cell.column, cell.text(xml)))
                    .filter(|(_, text)| !text.is_empty())
                    .collect();
                (number, row)
            })
            .collect();
        // Of two empty cells beside a question neither is surely the one.
        let mut wide = table.rows.iter().filter(|cells| cells.len() > 1).peekable();
        let beside = wide.peek().is_some() && wide.all(|cells| cells.len() == 2);
        if let Err(failure) = read(&table.name, &rows, beside) {
            return Some(Err(failure));
        }
    }
    if !document.questions.is_empty() {
        let rows: Vec<(u32, Row)> = (1..=ROWS_MAX)
            .zip(&document.questions)
            .map(|(number, (question, _))| {
                (
                    number,
                    Row::from([(WRITTEN_QUESTION, question.trimmed(xml))]),
                )
            })
            .collect();
        if let Err(failure) = read("", &rows, true) {
            return Some(Err(failure));
        }
    }
    Some(Ok(()))
}

/// The cell at a row and column, when an answer may replace what it holds.
fn cell_slot<'n>(xml: &str, table: &Table<'n>, row: u32, column: u32) -> Option<Slot<'n>> {
    let cells = table.rows.get(usize::try_from(row).ok()?.checked_sub(1)?)?;
    let cell = cells.iter().find(|cell| cell.column == column)?;
    if cell.is_merged {
        return None;
    }
    slot(xml, cell.node, cell.control)
}

/// What the document asks for each question, in their order.
pub fn locate(bytes: Vec<u8>, visitor: bool, questions: &[ParsedQuestion]) -> Vec<Asked> {
    let mut asked = vec![Asked::default(); questions.len()];
    let Some(xml) = main_part(bytes, visitor) else {
        return asked;
    };
    let Some(root) = tree(&xml) else {
        return asked;
    };
    let Some(document) = Document::read(&xml, &root) else {
        return asked;
    };
    let mut kept = 0;
    for (asked, spot) in asked
        .iter_mut()
        .zip(questions)
        .filter_map(|(asked, question)| Some((asked, question.spot.as_ref()?)))
    {
        let Some(found) = ask(&xml, &document, spot) else {
            continue;
        };
        kept += found.choices.iter().map(String::len).sum::<usize>();
        if kept > CHOICES_BYTES_MAX {
            break;
        }
        *asked = found;
    }
    asked
}

fn ask(xml: &str, document: &Document<'_>, spot: &Spot) -> Option<Asked> {
    if spot.sheet.is_empty() {
        let (_, below) = written(document, spot.row)?;
        if spot.answer_column != WRITTEN_ANSWER || matches!(below, Below::Unclear) {
            return None;
        }
        return Some(Asked {
            place: Some(AnswerPlace::Below { question: spot.row }),
            choices: match below {
                Below::Into(next) => slot(xml, next, None)?.choices.unwrap_or_default(),
                _ => Vec::new(),
            },
        });
    }
    let table = document.table(&spot.sheet)?;
    let answer = cell_slot(xml, table, spot.row, spot.answer_column)?;
    let comment = spot.comment_column.filter(|column| {
        cell_slot(xml, table, spot.row, *column).is_some_and(|slot| {
            // A comment has no warning that it replaces something, so it takes only an empty cell.
            slot.choices.is_none() && shown(xml, slot.node, slot.around).is_empty()
        })
    });
    let held = shown(xml, answer.node, answer.around);
    Some(Asked {
        place: Some(AnswerPlace::TableCell {
            table: spot.sheet.clone(),
            row: spot.row,
            column: spot.answer_column,
            comment_column: comment,
            header: spot.answer_name.clone(),
            comment_header: comment.and(spot.comment_name.clone()),
            replaces: (!held.is_empty()).then(|| shortened(&held)),
        }),
        choices: answer.choices.unwrap_or_default(),
    })
}

fn written<'d, 'n>(document: &'d Document<'n>, number: u32) -> Option<&'d (&'n Node, Below<'n>)> {
    document
        .questions
        .get(usize::try_from(number).ok()?.checked_sub(1)?)
}

/// Every text of the document in order: each paragraph, and each cell of each table.
fn outline(xml: &str, root: &Node) -> Option<Vec<(usize, String)>> {
    let body = root.child(xml, "document")?.child(xml, "body")?;
    let mut blocks = Vec::new();
    opened(xml, body, &mut blocks);
    let mut found = Vec::new();
    for (_, block) in blocks {
        if block.name(xml) == "tbl" {
            for cell in rows(xml, block).iter().flatten() {
                found.push((cell.node.whole.start, cell.text(xml)));
            }
        } else {
            found.push((block.whole.start, block.trimmed(xml)));
        }
    }
    Some(found)
}

/// The document with the answers in it, or `None` when it cannot be filled in without changing
/// anything else.
pub fn fill(bytes: Vec<u8>, answers: Vec<Filling>) -> Option<Vec<u8>> {
    if !returnable(&bytes, false) {
        return None;
    }
    let xml = main_part(bytes.clone(), false)?;
    let root = tree(&xml)?;
    let document = Document::read(&xml, &root)?;
    let prefix = root.child(&xml, "document")?.full_name(&xml);
    let prefix = &prefix[..prefix.rfind(':').map_or(0, |at| at + 1)];

    let mut edits: Vec<Edit> = Vec::new();
    // What each changed text must read as afterwards, by where it stands, and the new paragraphs.
    let mut changed: HashMap<usize, String> = HashMap::new();
    let mut added: BTreeMap<usize, String> = BTreeMap::new();
    let mut put = |slot: Slot<'_>, text: &str, edits: &mut Vec<Edit>| {
        let text = storable(text);
        slot.write(&xml, prefix, &text, edits);
        let earlier = changed.insert(slot.node.whole.start, text.trim().to_owned());
        earlier.is_none().then_some(())
    };
    for filling in answers {
        let chosen = filling.choice.as_deref().unwrap_or(&filling.answer);
        match filling.place {
            AnswerPlace::TableCell {
                table,
                row,
                column,
                comment_column,
                ..
            } => {
                let table = document.table(&table)?;
                put(cell_slot(&xml, table, row, column)?, chosen, &mut edits)?;
                if let Some(comment) =
                    comment_column.filter(|_| filling.choice.is_some() && chosen != filling.answer)
                {
                    let comment = cell_slot(&xml, table, row, comment)?;
                    put(comment, &filling.answer, &mut edits)?;
                }
            }
            AnswerPlace::Below { question } => {
                let (question, below) = written(&document, question)?;
                match below {
                    Below::Unclear => return None,
                    Below::Into(next) => put(slot(&xml, next, None)?, chosen, &mut edits)?,
                    Below::New => {
                        let text = storable(chosen);
                        // The new paragraph runs in the question's direction.
                        let direction = |node: Option<&Node>, group: &str, name: &str| {
                            node.and_then(|node| node.child(&xml, group)?.child(&xml, name))
                                .map(|mark| &xml[mark.whole.clone()])
                                .map(|mark| format!("<{prefix}{group}>{mark}</{prefix}{group}>"))
                                .unwrap_or_default()
                        };
                        let paragraph = direction(Some(question), "pPr", "bidi");
                        let look = direction(question.first(&xml, "r"), "rPr", "rtl");
                        let run = run(prefix, &look, &text);
                        let end = question.whole.end;
                        let written = format!("<{prefix}p>{paragraph}{run}</{prefix}p>");
                        edits.push((end..end, written));
                        added
                            .insert(question.whole.start, text.trim().to_owned())
                            .is_none()
                            .then_some(())?;
                    }
                }
            }
            AnswerPlace::Cell { .. } => return None,
        }
    }

    edits.sort_by_key(|(range, _)| (range.start, range.end));
    let mut out = String::with_capacity(xml.len());
    let mut copied = 0;
    for (range, written) in &edits {
        // Two answers in one place would lose one of them.
        out.push_str(xml.get(copied..range.start)?);
        out.push_str(written);
        copied = range.end;
    }
    out.push_str(&xml[copied..]);

    // Nothing but the answers may have changed.
    let expected: Vec<String> = outline(&xml, &root)?
        .into_iter()
        .flat_map(|(at, text)| [Some(changed.remove(&at).unwrap_or(text)), added.remove(&at)])
        .flatten()
        .collect();
    // Two trees at a time would take twice the memory.
    drop(document);
    drop(root);
    let after = tree(&out)?;
    let after: Vec<String> = outline(&out, &after)?
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    if !changed.is_empty() || !added.is_empty() || after != expected {
        return None;
    }
    let filled = repack(&bytes, &HashMap::from([(MAIN_PART.to_owned(), out)]))?;
    returnable(&filled, false).then_some(filled)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::framework_packs::publisher::fixtures::{part, zip};
    use crate::security_questionnaires::parse::parse;

    const BODY: &str = r#"<w:p><w:r><w:t>Access:</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>Question</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Answer</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Is access </w:t></w:r><w:r><w:t>reviewed?</w:t></w:r></w:p></w:tc><w:tc><w:tcPr><w:tcW w:w="9"/></w:tcPr><w:p><w:pPr><w:jc w:val="left"/></w:pPr></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Is there a policy?</w:t></w:r></w:p></w:tc><w:tc><w:p><w:sdt><w:sdtPr><w:showingPlcHdr/><w:dropDownList><w:listItem w:displayText="Choose an item." w:value=""/><w:listItem w:displayText="Yes" w:value="Yes"/><w:listItem w:displayText="No" w:value="No"/></w:dropDownList></w:sdtPr><w:sdtContent><w:r><w:rPr><w:rStyle w:val="PlaceholderText"/></w:rPr><w:t>Choose an item.</w:t></w:r></w:sdtContent></w:sdt></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Tick one?</w:t></w:r></w:p></w:tc><w:tc><w:p><w:sdt><w:sdtPr><w14:checkbox/></w:sdtPr><w:sdtContent><w:r><w:t>☐</w:t></w:r></w:sdtContent></w:sdt></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Joined?</w:t></w:r></w:p></w:tc><w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p/></w:tc></w:tr></w:tbl><w:p><w:r><w:t>Do you test restores?</w:t></w:r></w:p><w:p><w:r><w:t>Thank you.</w:t></w:r></w:p><w:p><w:r><w:t>Where is data kept?</w:t></w:r></w:p><w:p/>"#;

    fn book(body: &str) -> Vec<u8> {
        let document = format!(
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:w14="u"><w:body>{body}</w:body></w:document>"#
        );
        zip(&[
            (
                "[Content_Types].xml",
                r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
            ),
            (MAIN_PART, &document),
        ])
    }

    /// Run by the export test, as the workbook's is.
    pub fn only_the_answer_places_change_and_a_tick_box_takes_no_answer() {
        let questions = parse(book(BODY)).unwrap();
        assert_eq!(questions[0].section.as_deref(), Some("Access"));
        let asked = locate(book(BODY), false, &questions);
        let cell = |row| AnswerPlace::TableCell {
            table: "Access".into(),
            row,
            column: 1,
            comment_column: None,
            header: Some("Answer".into()),
            comment_header: None,
            replaces: None,
        };
        let below = |question| AnswerPlace::Below { question };
        // A tick box and a cell joined with the one below take no answer.
        assert_eq!(
            asked
                .iter()
                .map(|asked| asked.place.clone())
                .collect::<Vec<_>>(),
            [
                Some(cell(2)),
                Some(cell(3)),
                None,
                None,
                Some(below(1)),
                Some(below(2)),
            ]
        );
        assert_eq!(asked[1].choices, ["Yes", "No"]);

        let filling = |place, choice: Option<&str>, answer: &str| Filling {
            place,
            choice: choice.map(str::to_owned),
            answer: answer.into(),
        };
        let filled = fill(
            book(BODY),
            vec![
                filling(cell(2), None, "Yes, <every> quarter\nby the owner"),
                filling(cell(3), Some("Yes"), "Yes"),
                filling(below(1), None, "Monthly"),
                filling(below(2), None, "In Dublin"),
            ],
        )
        .unwrap();
        let expected = BODY
            .replace(
                r#"<w:jc w:val="left"/></w:pPr></w:p>"#,
                r#"<w:jc w:val="left"/></w:pPr><w:r><w:t xml:space="preserve">Yes, &lt;every&gt; quarter</w:t><w:br/><w:t xml:space="preserve">by the owner</w:t></w:r></w:p>"#,
            )
            .replace("<w:showingPlcHdr/>", "")
            .replace(
                r#"<w:r><w:rPr><w:rStyle w:val="PlaceholderText"/></w:rPr><w:t>Choose an item.</w:t></w:r>"#,
                r#"<w:r><w:t xml:space="preserve">Yes</w:t></w:r>"#,
            )
            .replace(
                "restores?</w:t></w:r></w:p>",
                r#"restores?</w:t></w:r></w:p><w:p><w:r><w:t xml:space="preserve">Monthly</w:t></w:r></w:p>"#,
            )
            .replace(
                "kept?</w:t></w:r></w:p><w:p/>",
                r#"kept?</w:t></w:r></w:p><w:p><w:r><w:t xml:space="preserve">In Dublin</w:t></w:r></w:p>"#,
            );
        assert_eq!(part(&filled, MAIN_PART), part(&book(&expected), MAIN_PART));
        assert!(fill(book(BODY), vec![filling(cell(4), None, "x")]).is_none());

        let field = |instruction: &str| {
            let run = |held: &str| format!("<w:r>{held}</w:r>");
            let mark = |kind: &str| run(&format!(r#"<w:fldChar w:fldCharType="{kind}"/>"#));
            book(&format!(
                "<w:p>{}{instruction}{}</w:p>",
                mark("begin"),
                mark("end")
            ))
        };
        let text = |held: &str| format!("<w:r><w:instrText>{held}</w:instrText></w:r>");
        assert!(is_inert(&field(&text(" PAGE ")), true, Kind::Document));
        for reaching in [
            text(" DDEAUTO c:\\\\a.exe "),
            text("INCLUDE") + &text("TEXT a.docx"),
            r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#.to_owned(),
        ] {
            assert!(!is_inert(&field(&reaching), true, Kind::Document));
        }
        for reaching in [
            r#"<w:p><w:fldSimple w:instr="LINK Excel.Sheet a.xlsx"/></w:p>"#,
            "<w:mailMerge/>",
        ] {
            assert!(!is_inert(&book(reaching), true, Kind::Document));
        }
    }
}
