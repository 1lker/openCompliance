//! Reads the tables and the written questions of a customer's Word document, finds where each
//! answer goes, and writes the approved answers there.
//!
//! Each table reads like a sheet, named after the short line above it. Questions written as
//! paragraphs, each ending in a question mark, read as one more sheet with no name; their answers
//! go into the empty paragraph below, or into a new one, where nothing but the next question or a
//! heading follows. Below a title such as "For internal use only" nothing is filled up to the next
//! heading of its level. The document is never rebuilt: only the
//! answered cells and paragraphs change in its XML, and every other part is copied as it is. A
//! cell that holds more than text and one content control has no place for an answer. What was
//! written is read back and compared before the file is handed out.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use open_compliance_parsers::evidence_documents::file_type::{DOCX, content_matches};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use super::active::{Kind, is_inert};
use super::parse::{
    ParsedQuestion, Row, Spot, asks, heads_question, is_closing_line, names_answer,
};
use super::pdf_text;
use super::workbook::{
    AnswerPlace, Asked, CHOICES_BYTES_MAX, Filling, repack, shortened, storable, trial, usable,
};
use crate::framework_packs::publisher::archive::Archive;
use crate::framework_packs::publisher::xlsx::{COLUMNS_MAX, ROWS_MAX};
use crate::framework_packs::publisher::xml::{attribute, reference};
use crate::limits::TEXT_MAX;

const MAIN_PART: &str = "word/document.xml";
const STYLES_PART: &str = "word/styles.xml";
const SETTINGS_PART: &str = "word/settings.xml";
/// Most a visitor's document may unpack to.
const VISITOR_BYTES: u64 = 8 * 1024 * 1024;
/// Most elements read from one document, and how deep they may stand in each other.
const NODES_MAX: usize = 1_000_000;
const DEPTH_MAX: usize = 128;
/// Most tables read from one document.
const TABLES_MAX: usize = 500;
/// The longest line above a table that names it.
const TABLE_NAME_MAX: usize = 100;
/// The most words a sentence has that closes what stands below it; a longer one is an instruction.
const CLOSING_WORDS_MAX: usize = 8;
/// How many styles one may be based on in turn, as in Word.
const STYLE_CHAIN_MAX: usize = 11;
/// How a table with no line above it is named: this and its number, from 1.
const UNNAMED: char = '#';
/// The column written questions are in, and the one that stands for their answers.
pub(super) const WRITTEN_QUESTION: u32 = 0;
pub(super) const WRITTEN_ANSWER: u32 = 1;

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
/// Where a bookmark, a comment or a permission starts or ends between paragraphs.
const MARKERS: [&str; 7] = [
    "bookmarkStart",
    "bookmarkEnd",
    "commentRangeStart",
    "commentRangeEnd",
    "permStart",
    "permEnd",
    "proofErr",
];
/// What a hint may have in its look that an answer in its place must not take over.
const HINT_LOOK: [&str; 3] = ["vanish", "webHidden", "color"];
/// What Google Docs puts before the tag of the controls it keeps its own notes in.
const GOOGLE_TAG: &str = "goog_rdk_";
/// Tracked changes to the end of a paragraph, which a run does not have.
const CHANGES: [&str; 5] = ["ins", "del", "moveFrom", "moveTo", "rPrChange"];
/// What a content control may say about itself and still take an answer. One that shows a value
/// kept elsewhere, a date or a checkbox does not; a locked one is told by `lock_of`.
const CONTROL_PROPERTIES: [&str; 15] = [
    "lock",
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

    /// Whether a content control is one of Google Docs' own notes.
    fn is_note(&self, xml: &str) -> bool {
        self.child(xml, "sdtPr")
            .and_then(|properties| properties.child(xml, "tag")?.attribute(xml, "val"))
            .is_some_and(|tag| tag.starts_with(GOOGLE_TAG))
    }

    /// Whether a paragraph has a field in it.
    fn has_field(&self, xml: &str) -> bool {
        self.children.iter().any(|child| match child.name(xml) {
            "fldChar" | "fldSimple" => true,
            "sdt" if !child.is_note(xml) => true,
            _ => child.has_field(xml),
        })
    }

    /// How many more fields start in it than end.
    fn open_fields(&self, xml: &str) -> i32 {
        self.children
            .iter()
            .map(|child| {
                if child.name(xml) != "fldChar" {
                    return child.open_fields(xml);
                }
                match child.attribute(xml, "fldCharType").as_deref() {
                    Some("begin") => 1,
                    Some("end") => -1,
                    _ => 0,
                }
            })
            .sum()
    }

    /// Whether a paragraph is an item of a list.
    fn is_item(&self, xml: &str) -> bool {
        self.child(xml, "pPr")
            .is_some_and(|properties| properties.child(xml, "numPr").is_some())
    }

    /// Whether a cell has a list with text in it.
    fn has_items(&self, xml: &str) -> bool {
        self.children.iter().any(|child| {
            child.name(xml) == "p" && child.is_item(xml) && !child.trimmed(xml).is_empty()
        })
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

/// What the customer lets others change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    #[default]
    Free,
    /// Only what stands in a content control.
    Controls,
    Nothing,
}

/// What a content control leaves open of what it holds.
fn lock_of(xml: &str, control: &Node) -> Access {
    let Some(properties) = control.child(xml, "sdtPr") else {
        return Access::Free;
    };
    let lock = properties
        .child(xml, "lock")
        .and_then(|lock| lock.attribute(xml, "val"));
    if matches!(lock.as_deref(), Some("contentLocked" | "sdtContentLocked")) {
        Access::Nothing
    } else if properties.child(xml, "group").is_some() {
        Access::Controls
    } else {
        Access::Free
    }
}

/// A paragraph, a table, a row or a cell.
#[derive(Clone, Copy)]
struct Block<'n> {
    node: &'n Node,
    /// The content control that stands closest around it.
    control: Option<&'n Node>,
    access: Access,
}

impl<'n> Block<'n> {
    /// The text, where a prompt of the control around it is none.
    fn text(&self, xml: &str) -> String {
        shown(xml, self.node, self.control)
    }

    fn slot(&self, xml: &str) -> Option<Slot<'n>> {
        let slot = slot(xml, self.node, self.control)?;
        let has_control = slot.control.is_some() || slot.around.is_some();
        match self.access {
            Access::Free => Some(slot),
            Access::Controls => has_control.then_some(slot),
            Access::Nothing => None,
        }
    }
}

/// The children with content controls and custom XML around them opened.
fn opened<'n>(xml: &str, node: &'n Node, access: Access, out: &mut Vec<Block<'n>>) {
    for child in &node.children {
        match child.name(xml) {
            "sdt" => {
                if let Some(content) = child.child(xml, "sdtContent") {
                    let from = out.len();
                    opened(xml, content, access.max(lock_of(xml, child)), out);
                    for block in &mut out[from..] {
                        block.control.get_or_insert(child);
                    }
                }
            }
            "customXml" => opened(xml, child, access, out),
            _ => out.push(Block {
                node: child,
                control: None,
                access,
            }),
        }
    }
}

struct Cell<'n> {
    block: Block<'n>,
    column: u32,
    /// How many columns it stands over.
    span: u32,
    /// Joined with a cell beside, above or below it.
    is_merged: bool,
    /// One of several cells under one header.
    is_split: bool,
    /// Goes on with the cell above.
    is_continued: bool,
    /// No cell before it in its row leaves the row to the customer.
    is_open: bool,
}

impl Cell<'_> {
    fn text(&self, xml: &str) -> String {
        self.block.text(xml)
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
    Into(Block<'n>),
    /// Into a new paragraph.
    New,
    /// What follows, such as tick boxes or a line to write on, is where the customer wants it.
    Unclear,
}

struct Table<'n> {
    name: String,
    rows: Vec<Vec<Cell<'n>>>,
    /// The number of the first row, from 1, below a title that closes the rest to us.
    closed_from: Option<u32>,
    /// A card: "Question" and its text, "Answer" below. Its questions are read as written ones.
    is_card: bool,
}

struct Document<'n> {
    tables: Vec<Table<'n>>,
    /// The paragraphs outside tables that are questions, and the questions in cards and in table
    /// rows of one joined cell.
    questions: Vec<Written<'n>>,
}

/// A question outside the rows of a table with an answer column.
struct Written<'n> {
    block: Block<'n>,
    below: Below<'n>,
    /// The heading it stands under.
    heading: Option<String>,
    /// What an answered document says below it.
    answer: Option<String>,
}

impl<'n> Written<'n> {
    fn without_place(block: Block<'n>) -> Self {
        Self {
            block,
            below: Below::Unclear,
            heading: None,
            answer: None,
        }
    }
}

impl<'n> Document<'n> {
    /// Reads the tables and the questions, and in an answered document (`is_answered`) also what
    /// stands below each question.
    fn read(source: &Source, root: &'n Node, is_answered: bool) -> Option<Self> {
        let xml = source.main.as_str();
        let body = root.child(xml, "document")?.child(xml, "body")?;
        let mut blocks = Vec::new();
        opened(xml, body, source.access, &mut blocks);
        blocks.retain(|block| !MARKERS.contains(&block.node.name(xml)));
        let mut document = Self {
            tables: Vec::new(),
            questions: Vec::new(),
        };
        let mut names = HashSet::new();
        let mut line = String::new();
        // The open headings and their levels, the closest one last.
        let mut headings: Vec<(u32, String)> = Vec::new();
        let mut closing = Closing::default();
        // How many fields are open: a table of contents is one field over many paragraphs.
        let mut fields = 0_i32;
        let mut last_asked: Option<&Block<'n>> = None;
        for (index, block) in blocks.iter().enumerate() {
            match block.node.name(xml) {
                "p" => {
                    let before = fields;
                    fields += block.node.open_fields(xml);
                    let text = block.text(xml);
                    if text.is_empty() || before > 0 || fields > 0 {
                        continue;
                    }
                    let level = source.heading(block.node);
                    closing.pass(&text, level);
                    if let Some(level) = level {
                        headings.retain(|(above, _)| *above < level);
                    }
                    let is_next = if source.is_pdf_text {
                        block.node.attribute(xml, pdf_text::ASKED).is_some()
                    } else {
                        is_answered && last_asked.is_some_and(|last| follows(xml, last, block))
                    };
                    if asks(&text) || is_next {
                        last_asked = Some(block);
                        let answer = (is_answered && !closing.is_closed())
                            .then(|| answer_below(source, block, &blocks[index + 1..]))
                            .flatten();
                        let below = if closing.is_closed() {
                            Below::Unclear
                        } else {
                            below(source, *block, &blocks[index + 1..])
                        };
                        document.questions.push(Written {
                            block: *block,
                            below,
                            heading: headings.last().map(|(_, heading)| heading.clone()),
                            answer,
                        });
                    }
                    if let Some(level) = level {
                        headings.push((level, shortened(&text)));
                    }
                    line = text;
                }
                "tbl" => {
                    fields += block.node.open_fields(xml);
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
                        // One that closed nothing is about the document.
                        && (closing.is_closed() || !is_closing_line(above))
                        && names.insert(above.to_owned());
                    let name = if is_name {
                        above.to_owned()
                    } else {
                        format!("{UNNAMED}{}", document.tables.len() + 1)
                    };
                    let table = Table::read(xml, name, block, closing.is_closed());
                    closing.is_first &= !table.asks(xml);
                    if let Some(title) = table.last_title(xml) {
                        closing.pass(&title, None);
                    }
                    // A long text in one box is an instruction.
                    if let [row] = table.rows.as_slice()
                        && let [cell] = row.as_slice()
                        && cell.text(xml).chars().count() > TEXT_MAX
                    {
                        continue;
                    }
                    if table.is_card {
                        for (at, cells) in table.rows.iter().enumerate() {
                            if let [name, question] = cells.as_slice()
                                && heads_question(&name.text(xml))
                                && !question.text(xml).is_empty()
                            {
                                // The answer stands beside its name, above the next question.
                                let answer = table.rows[at + 1..]
                                    .iter()
                                    .filter_map(|cells| match cells.as_slice() {
                                        [name, held] => Some((name.text(xml), held)),
                                        _ => None,
                                    })
                                    .take_while(|(name, _)| !heads_question(name))
                                    .find(|(name, _)| names_answer(name))
                                    .map(|(_, held)| held.text(xml))
                                    .filter(|text| is_answered && !text.is_empty());
                                document.questions.push(Written {
                                    answer,
                                    ..Written::without_place(question.block)
                                });
                            }
                        }
                    }
                    if table.rows.iter().any(|cells| cells.len() > 1) {
                        for cells in &table.rows {
                            if let [cell] = cells.as_slice()
                                && asks(&cell.text(xml))
                            {
                                document.questions.push(Written::without_place(cell.block));
                            }
                        }
                    }
                    document.tables.push(table);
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

/// Which part of a document its titles leave to the customer.
struct Closing {
    /// The level of the title that closes what stands below it.
    level: Option<u32>,
    /// The level of the last heading.
    heading: u32,
    /// A line that is no heading has closed: the next heading belongs to the closed part, as do
    /// the ones of its level after it.
    is_fresh: bool,
    /// Nothing has been asked yet.
    is_first: bool,
}

impl Default for Closing {
    fn default() -> Self {
        Self {
            level: None,
            heading: u32::MAX,
            is_fresh: false,
            is_first: true,
        }
    }
}

impl Closing {
    fn is_closed(&self) -> bool {
        self.level.is_some()
    }

    /// Takes in the next line, a heading of `level` or a plain one.
    fn pass(&mut self, text: &str, level: Option<u32>) {
        if let Some(level) = level {
            self.heading = level;
            if self.is_fresh {
                let above = level.saturating_sub(1);
                self.level = self.level.map(|closed| closed.min(above));
            } else if self.level.is_some_and(|closed| level <= closed) {
                self.level = None;
            }
        }
        self.is_fresh &= level.is_none();
        // "Classification: internal use only" at the top is about the document, and "Part B:
        // internal use only" about what stands below it.
        let name = text.split_once([':', '：']).map(|(name, _)| name);
        let is_part = name.is_some_and(names_part);
        let is_label = self.is_first
            && level.is_none()
            && !is_part
            && name.is_some_and(|name| !closes(name, true));
        if self.level.is_none() && !is_label && closes(text, level.is_some()) {
            self.level = Some(level.unwrap_or(self.heading));
            // A line before the first question may be about the whole document.
            self.is_fresh = level.is_none() && (!self.is_first || is_part);
        }
        self.is_first &= !asks(text);
    }
}

impl<'n> Table<'n> {
    fn cell(&self, row: u32, column: u32) -> Option<&Cell<'n>> {
        let cells = self.rows.get(usize::try_from(row).ok()?.checked_sub(1)?)?;
        cells.iter().find(|cell| cell.column == column)
    }

    /// Whether it has a question, or a header over some: "Encryption at rest" is one too.
    fn asks(&self, xml: &str) -> bool {
        self.rows.iter().flatten().any(|cell| {
            let text = cell.text(xml);
            asks(&text) || heads_question(&text)
        })
    }

    /// The title in the last row with text, when it leaves what follows the table to the customer.
    fn last_title(&self, xml: &str) -> Option<String> {
        let last = self
            .rows
            .iter()
            .rev()
            .find(|cells| cells.iter().any(|cell| !cell.text(xml).is_empty()))?;
        title_of(xml, last, false).filter(|title| closes(title, true))
    }

    fn read(xml: &str, name: String, block: &Block<'n>, is_closed: bool) -> Self {
        let mut rows = rows(xml, block);
        let is_wide = rows.iter().any(|cells| cells.len() > 1);
        let mut closed_from = is_closed.then_some(1);
        // How many columns the text that starts in each one stands over.
        let mut spans: HashMap<u32, u32> = HashMap::new();
        // The columns whose last cell closes the rows it stands beside.
        let mut sides: HashSet<u32> = HashSet::new();
        let mut with_text = (1..)
            .zip(&rows)
            .filter(|(_, cells)| cells.iter().any(|cell| !cell.text(xml).is_empty()))
            .map(|(number, _)| number);
        // The first row with text may name the columns of the ones below it.
        let first = with_text.next();
        let header = first.filter(|_| with_text.next().is_some());
        for (number, cells) in (1..).zip(&mut rows) {
            if let [cell] = cells.as_slice() {
                if is_wide && closed_from.is_none() && closes(&cell.text(xml), true) {
                    closed_from = Some(number);
                }
                continue;
            }
            for cell in cells.iter_mut() {
                let above = spans.entry(cell.column).or_insert(1);
                cell.is_split = cell.span < *above;
                if cell.is_split || cell.span > *above {
                    let text = cell.text(xml);
                    // "Answer" below "Supplier" is a header of its own.
                    if cell.span > *above && !text.is_empty() || names_answer(&text) {
                        *above = cell.span;
                    }
                }
            }
            if closed_from.is_none()
                && title_of(xml, cells, header == Some(number))
                    .is_some_and(|title| closes(&title, true))
            {
                closed_from = Some(number);
            }
            // "For internal use only" at the side of its rows, in a cell joined over them.
            let mut is_ours = true;
            for cell in cells.iter_mut() {
                if cell.is_continued {
                    is_ours &= !sides.contains(&cell.column);
                } else if closes(&cell.text(xml), true) {
                    sides.insert(cell.column);
                    is_ours = false;
                } else {
                    sides.remove(&cell.column);
                }
                cell.is_open = is_ours;
            }
        }
        let is_card = is_card(xml, &rows);
        Self {
            name,
            rows,
            closed_from,
            is_card,
        }
    }
}

/// Whether a table asks its questions one below the other: "Question" beside the text of one, and
/// "Answer" at the head of the next row.
fn is_card(xml: &str, rows: &[Vec<Cell<'_>>]) -> bool {
    let mut pairs = rows.iter().filter(|cells| cells.len() > 1);
    let (Some([name, question]), Some([answer, _])) = (
        pairs.next().map(Vec::as_slice),
        pairs.next().map(Vec::as_slice),
    ) else {
        return false;
    };
    let question = question.text(xml);
    heads_question(&name.text(xml))
        && !question.is_empty()
        && !names_answer(&question)
        && names_answer(&answer.text(xml))
}

/// The fewest letters of a title; "B" or "2.1" only numbers it.
const TITLE_LETTERS_MIN: usize = 3;

/// Whether the words before a colon number a part of the document: "Section 2" or "Part B".
fn names_part(name: &str) -> bool {
    name.split_whitespace().last().is_some_and(|word| {
        word.chars().count() == 1 || word.chars().any(|character| character.is_numeric())
    })
}

/// The text of a row that has nothing but a title in it, and its number. In a row that may be a
/// header, an empty cell before it makes it the name of a column.
fn title_of(xml: &str, cells: &[Cell<'_>], is_header: bool) -> Option<String> {
    let mut title = None;
    for cell in cells {
        let text = cell.text(xml);
        let letters = text.chars().filter(|character| character.is_alphabetic());
        if letters.count() >= TITLE_LETTERS_MIN {
            if title.replace(text).is_some() {
                return None;
            }
        } else if is_header && title.is_none() && text.is_empty() {
            return None;
        }
    }
    title
}

/// Whether a line leaves what stands below it to the customer: a title of any length, or a short
/// sentence.
fn closes(line: &str, is_title: bool) -> bool {
    if asks(line) {
        return false;
    }
    if is_title {
        return is_closing_line(line);
    }
    line.split(['.', '!', '\n', '。', '！']).any(|sentence| {
        sentence.split_whitespace().count() <= CLOSING_WORDS_MAX && is_closing_line(sentence)
    })
}

/// Where the answer to a written question goes, from what stands after it. Only the next question,
/// a heading or the end make a place sure: options, an instruction or a label such as "Answer:",
/// also as a heading, belong to the question.
fn below<'n>(source: &Source, question: Block<'n>, rest: &[Block<'n>]) -> Below<'n> {
    let xml = source.main.as_str();
    // A field in the question's own line is the place, and one that ends a section has the next
    // section below it.
    let ends_section = question
        .node
        .child(xml, "pPr")
        .is_some_and(|properties| properties.child(xml, "sectPr").is_some());
    if ends_section || question.node.has_field(xml) || has_form(&question.text(xml)) {
        return Below::Unclear;
    }
    let mut empty = None;
    let mut field = None;
    let mut next = None;
    for block in rest {
        let is_paragraph = block.node.name(xml) == "p";
        if !is_paragraph || !block.text(xml).is_empty() {
            next = Some(block);
            break;
        }
        if block.control.is_some() {
            return Below::Unclear;
        }
        match block.slot(xml) {
            Some(slot) if slot.control.is_some() => {
                if field.replace(*block).is_some() {
                    return Below::Unclear;
                }
            }
            Some(_) => {
                empty.get_or_insert(*block);
            }
            // A page break is part of the layout.
            None if block.access == Access::Free && block.node.first(xml, "br").is_some() => {}
            None => return Below::Unclear,
        }
    }
    if let Some(field) = field {
        return Below::Into(field);
    }
    let is_sure = next.is_none_or(|next| match next.node.name(xml) {
        "sectPr" => true,
        "p" => {
            let text = next.text(xml);
            let own = source.heading(question.node).unwrap_or(u32::MAX);
            let is_heading = source.heading(next.node).is_some_and(|level| level <= own);
            (asks(&text) || is_heading && !next.node.has_field(xml))
                && !names_answer(&text)
                && !has_form(&text)
        }
        _ => false,
    });
    match empty {
        _ if !is_sure => Below::Unclear,
        Some(empty) => Below::Into(empty),
        // A control around the question holds nothing but the question.
        None if question.access == Access::Free
            && question.control.is_none_or(|control| control.is_note(xml)) =>
        {
            Below::New
        }
        None => Below::Unclear,
    }
}

/// What an answered document says below a question: the paragraphs up to the next question, a
/// heading, a table or a title that leaves the rest to the customer, without a label such as
/// "Answer:".
fn answer_below(source: &Source, question: &Block<'_>, rest: &[Block<'_>]) -> Option<String> {
    let xml = source.main.as_str();
    let mut lines: Vec<String> = Vec::new();
    for block in rest {
        let text = block.text(xml);
        if block.node.name(xml) != "p"
            || asks(&text)
            || source.heading(block.node).is_some()
            || is_closing_line(&text)
            || follows(xml, question, block)
        {
            break;
        }
        if !text.is_empty() {
            lines.push(text);
        }
    }
    if let Some(first) = lines.first_mut() {
        if names_answer(first) {
            first.clear();
        } else if let Some((name, said)) = first.split_once([':', '：'])
            && names_answer(name)
        {
            *first = said.trim().to_owned();
        }
    }
    let answer = lines.join("\n").trim().to_owned();
    (!answer.is_empty()).then_some(answer)
}

/// Whether a paragraph is the next item of the numbered list a question is in, so that "3. Describe
/// your backups" below the answer to question 2 is no part of that answer.
fn follows(xml: &str, question: &Block<'_>, next: &Block<'_>) -> bool {
    let item = |block: &Block<'_>| {
        let numbers = block.node.child(xml, "pPr")?.child(xml, "numPr")?;
        let value = |name| numbers.child(xml, name)?.attribute(xml, "val");
        Some((value("numId"), value("ilvl")))
    };
    if let Some(item_of) = item(question) {
        return item(next) == Some(item_of) && !next.text(xml).is_empty();
    }
    let (Some(number), Some(next)) = (
        leading_number(&question.text(xml)),
        leading_number(&next.text(xml)),
    ) else {
        return false;
    };
    let (Some((last, above)), Some((next_last, next_above))) =
        (number.split_last(), next.split_last())
    else {
        return false;
    };
    above == next_above && last.checked_add(1) == Some(*next_last)
}

/// The number a paragraph starts with: "2.3 Describe" gives 2 and 3. A number with nothing that
/// sets it apart, such as "24 hours", is none.
pub(super) fn leading_number(text: &str) -> Option<Vec<u32>> {
    let (number, _) = text.split_once(char::is_whitespace)?;
    let shown = number.trim_end_matches(['.', ')', ':']);
    let numbers: Vec<u32> = shown
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (shown.len() < number.len() || numbers.len() > 1).then_some(numbers)
}

/// How a line to write on is drawn.
const LINES: [&str; 3] = ["___", "....", "＿＿"];

/// Whether a text has a box to tick or a line to write on.
pub(super) fn has_form(text: &str) -> bool {
    let joined: String = text.split_whitespace().collect::<String>().to_lowercase();
    text.contains(is_box)
        || ["[]", "()", "[x]", "(x)"]
            .iter()
            .any(|mark| joined.contains(mark))
        || LINES.iter().any(|line| text.contains(line))
}

/// Whether a character is a box to tick: empty, ticked or crossed, or one of a symbol font.
fn is_box(character: char) -> bool {
    matches!(
        character,
        '☐' | '☑'
            | '☒'
            | '□'
            | '■'
            | '▢'
            | '○'
            | '◯'
            | '❏'
            | '❑'
            | '❐'
            | '❒'
            | '◻'
            | '◽'
            | '⬜'
            | '\u{f000}'..='\u{f0ff}'
    )
}

fn rows<'n>(xml: &str, table: &Block<'n>) -> Vec<Vec<Cell<'n>>> {
    let mut found = Vec::new();
    opened(xml, table.node, table.access, &mut found);
    found
        .into_iter()
        .filter(|row| row.node.name(xml) == "tr")
        .take(ROWS_MAX as usize)
        .map(|row| {
            let mut cells = Vec::new();
            opened(xml, row.node, row.access, &mut cells);
            let mut column = row.node.property(xml, "trPr", "gridBefore").unwrap_or(0);
            cells
                .into_iter()
                .filter(|cell| cell.node.name(xml) == "tc")
                .map(|block| {
                    let at = column;
                    let span = block
                        .node
                        .property(xml, "tcPr", "gridSpan")
                        .unwrap_or(1)
                        .max(1);
                    column = column.saturating_add(span);
                    let is_merged = block.node.child(xml, "tcPr").is_some_and(|properties| {
                        ["vMerge", "hMerge"]
                            .iter()
                            .any(|name| properties.child(xml, name).is_some())
                    });
                    Cell {
                        block,
                        column: at,
                        span,
                        is_merged,
                        is_split: false,
                        is_continued: block
                            .node
                            .child(xml, "tcPr")
                            .and_then(|properties| properties.child(xml, "vMerge"))
                            .is_some_and(|joined| {
                                joined.attribute(xml, "val").as_deref() != Some("restart")
                            }),
                        is_open: true,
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
    // Boxes to tick, lines to write on and lists of options are for the customer's own way to answer.
    if has_form(&node.trimmed(xml)) || node.has_items(xml) {
        return None;
    }
    let control = controls.first().copied();
    if control.is_some_and(|(control, _)| lock_of(xml, control) != Access::Free) {
        return None;
    }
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
        let look = match look {
            Some(look) if !self.node.trimmed(xml).is_empty() => own_look(xml, look),
            Some(look) => xml[look.whole.clone()].to_owned(),
            None => String::new(),
        };
        let run = run(prefix, &look, text);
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

/// The look of the text an answer replaces, without what makes a hint grey or hides it.
fn own_look(xml: &str, look: &Node) -> String {
    let mut out = String::new();
    let mut copied = look.whole.start;
    for child in &look.children {
        if HINT_LOOK.contains(&child.name(xml)) {
            out.push_str(&xml[copied..child.whole.start]);
            copied = child.whole.end;
        }
    }
    out + &xml[copied..look.whole.end]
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

/// What is read of a document.
pub struct Source {
    main: String,
    /// The levels of the styles that are headings, from 1, by their IDs.
    headings: HashMap<String, u32>,
    /// What the protection of the whole document leaves open.
    access: Access,
    /// It is made from the text of a PDF.
    is_pdf_text: bool,
}

impl Source {
    /// The document, read within bounds.
    pub fn read(bytes: Vec<u8>, visitor: bool) -> Option<Self> {
        let mut archive = Archive::open(bytes)?;
        if visitor {
            archive.restrict(VISITOR_BYTES);
        }
        let main = archive.text(MAIN_PART)?;
        Some(Self {
            main,
            headings: archive
                .text(STYLES_PART)
                .and_then(|xml| headings(&xml))
                .unwrap_or_default(),
            access: archive
                .text(SETTINGS_PART)
                .and_then(|xml| protection(&xml))
                .unwrap_or_default(),
            is_pdf_text: false,
        })
    }

    /// The text of a PDF, read like a document. No answer goes into it.
    pub fn of_pdf_text(markdown: &str) -> Self {
        Self {
            main: pdf_text::body(markdown),
            headings: HashMap::new(),
            access: Access::Nothing,
            is_pdf_text: true,
        }
    }

    /// The level of a heading, from 1, or `None` for any other paragraph.
    fn heading(&self, paragraph: &Node) -> Option<u32> {
        let xml = self.main.as_str();
        let level = outline_level(xml, paragraph).or_else(|| {
            let style = paragraph
                .child(xml, "pPr")?
                .child(xml, "pStyle")?
                .attribute(xml, "val")?;
            self.headings.get(&style).copied()
        });
        level.filter(|level| *level <= OUTLINE_LEVELS)
    }
}

/// How many outline levels headings have; the next one is that of plain text.
const OUTLINE_LEVELS: u32 = 9;

/// The outline level of a paragraph or a style, from 1, when it says one.
fn outline_level(xml: &str, node: &Node) -> Option<u32> {
    let level = node.property(xml, "pPr", "outlineLvl")?;
    Some(level.saturating_add(1))
}

/// The levels of the styles that are headings, or that are based on one and are plain text. The
/// names of Word's own ones are in English in every language.
fn headings(xml: &str) -> Option<HashMap<String, u32>> {
    let root = tree(xml)?;
    let mut levels = HashMap::new();
    let mut based_on = HashMap::new();
    for style in &root.child(xml, "styles")?.children {
        let Some(id) = style.attribute(xml, "styleId") else {
            continue;
        };
        let value = |name| style.child(xml, name)?.attribute(xml, "val");
        let level = outline_level(xml, style).or_else(|| {
            value("name")?
                .to_lowercase()
                .strip_prefix("heading ")?
                .parse()
                .ok()
        });
        if let Some(level) = level {
            levels.insert(id, level);
        } else if let Some(base) = value("basedOn") {
            based_on.insert(id, base);
        }
    }
    let inherited: Vec<(String, u32)> = based_on
        .keys()
        .filter_map(|id| {
            let mut base = id;
            for _ in 0..STYLE_CHAIN_MAX {
                base = based_on.get(base)?;
                if let Some(level) = levels.get(base) {
                    return Some((id.clone(), *level));
                }
            }
            None
        })
        .collect();
    levels.extend(inherited);
    Some(levels)
}

/// What a protected document lets others change.
fn protection(xml: &str) -> Option<Access> {
    let root = tree(xml)?;
    let protection = root
        .child(xml, "settings")?
        .child(xml, "documentProtection")?;
    let is_enforced = protection
        .attribute(xml, "enforcement")
        .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "on"));
    is_enforced
        .then(|| protection.attribute(xml, "edit"))
        .flatten()
        .map(|edit| match edit.as_str() {
            "forms" => Access::Controls,
            "readOnly" | "comments" => Access::Nothing,
            _ => Access::Free,
        })
}

/// A table as it is read: like a sheet.
pub struct Part<'a> {
    /// Its name; empty for the written questions.
    pub name: &'a str,
    pub rows: &'a [(u32, Row)],
    /// Whether a plain list in it has a place for the answers beside it.
    pub beside: bool,
    /// The first row that is not ours to fill.
    pub closed_from: Option<u32>,
    /// Whether it is the questions outside tables.
    pub is_text: bool,
}

/// Hands each table to `read` as a sheet, then the written questions as one with no name. In an
/// answered document those have the text below them as their answer, and the cells the customer
/// filled in are left out.
pub fn each_sheet<E>(
    source: &Source,
    is_answered: bool,
    mut read: impl FnMut(Part<'_>) -> Result<(), E>,
) -> Option<Result<(), E>> {
    let xml = source.main.as_str();
    let root = tree(xml)?;
    let document = Document::read(source, &root, is_answered)?;
    for table in document.tables.iter().filter(|table| !table.is_card) {
        let is_narrow = table.rows.iter().all(|row| row.len() == 1);
        let rows: Vec<(u32, Row)> = (1..)
            .zip(&table.rows)
            // One cell across a wider table is a title, not a question.
            .filter(|(_, cells)| cells.len() > 1 || is_narrow)
            .map(|(number, cells)| {
                let row = cells
                    .iter()
                    .filter(|cell| cell.is_open || !is_answered)
                    .map(|cell| (cell.column, cell.text(xml)))
                    .filter(|(_, text)| !text.is_empty())
                    .collect();
                (number, row)
            })
            .collect();
        // Of two empty cells beside a question neither is surely the one.
        let mut wide = table.rows.iter().filter(|cells| cells.len() > 1).peekable();
        let beside = wide.peek().is_some() && wide.all(|cells| cells.len() == 2);
        if let Err(failure) = read(Part {
            name: &table.name,
            rows: &rows,
            beside,
            closed_from: table.closed_from,
            is_text: false,
        }) {
            return Some(Err(failure));
        }
    }
    if !document.questions.is_empty() {
        let rows: Vec<(u32, Row)> = (1..=ROWS_MAX)
            .zip(&document.questions)
            .map(|(number, question)| {
                let mut row = Row::from([(WRITTEN_QUESTION, question.block.text(xml))]);
                if let Some(answer) = &question.answer {
                    row.insert(WRITTEN_ANSWER, answer.clone());
                }
                (number, row)
            })
            .collect();
        if let Err(failure) = read(Part {
            name: "",
            rows: &rows,
            beside: true,
            closed_from: None,
            is_text: true,
        }) {
            return Some(Err(failure));
        }
    }
    Some(Ok(()))
}

/// The cell at a row and column, when an answer may replace what it holds.
fn cell_slot<'n>(xml: &str, table: &Table<'n>, row: u32, column: u32) -> Option<Slot<'n>> {
    if table.closed_from.is_some_and(|from| row >= from) {
        return None;
    }
    let cell = table.cell(row, column)?;
    if cell.is_merged || cell.is_split || !cell.is_open {
        return None;
    }
    cell.block.slot(xml)
}

/// What the document asks for each question, in their order.
pub fn locate(bytes: Vec<u8>, visitor: bool, questions: &[ParsedQuestion]) -> Vec<Asked> {
    let mut asked = vec![Asked::default(); questions.len()];
    let Some(source) = Source::read(bytes, visitor) else {
        return asked;
    };
    let xml = source.main.as_str();
    let Some(root) = tree(xml) else {
        return asked;
    };
    let Some(document) = Document::read(&source, &root, false) else {
        return asked;
    };
    let mut kept = 0;
    for (asked, spot) in asked
        .iter_mut()
        .zip(questions)
        .filter_map(|(asked, question)| Some((asked, question.spot.as_ref()?)))
    {
        let Some(found) = ask(xml, &document, spot) else {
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
        let Written { below, heading, .. } = written(document, spot.row)?;
        if spot.answer_column != WRITTEN_ANSWER || matches!(below, Below::Unclear) {
            return None;
        }
        return Some(Asked {
            place: Some(AnswerPlace::Below {
                question: spot.row,
                heading: heading.clone(),
            }),
            choices: match below {
                Below::Into(next) => next.slot(xml)?.choices.unwrap_or_default(),
                _ => Vec::new(),
            },
        });
    }
    let table = document.table(&spot.sheet)?;
    // A question joined over several rows has as many cells beside it.
    if table
        .cell(spot.row, spot.question_column)
        .is_some_and(|cell| cell.is_merged)
    {
        return None;
    }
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

fn written<'d, 'n>(document: &'d Document<'n>, number: u32) -> Option<&'d Written<'n>> {
    document
        .questions
        .get(usize::try_from(number).ok()?.checked_sub(1)?)
}

/// Every text of the document in order: each paragraph, and each cell of each table.
fn outline(xml: &str, root: &Node) -> Option<Vec<(usize, String)>> {
    let body = root.child(xml, "document")?.child(xml, "body")?;
    let mut blocks = Vec::new();
    opened(xml, body, Access::Free, &mut blocks);
    let mut found = Vec::new();
    for block in blocks {
        if block.node.name(xml) == "tbl" {
            for cell in rows(xml, &block).iter().flatten() {
                found.push((cell.block.node.whole.start, cell.text(xml)));
            }
        } else {
            found.push((block.node.whole.start, block.node.trimmed(xml)));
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
    let source = Source::read(bytes.clone(), false)?;
    let xml = source.main.as_str();
    let root = tree(xml)?;
    let document = Document::read(&source, &root, false)?;
    let prefix = root.child(xml, "document")?.full_name(xml);
    let prefix = &prefix[..prefix.rfind(':').map_or(0, |at| at + 1)];

    let mut edits: Vec<Edit> = Vec::new();
    // What each changed text must read as afterwards, by where it stands, and the new paragraphs.
    let mut changed: HashMap<usize, String> = HashMap::new();
    let mut added: BTreeMap<usize, String> = BTreeMap::new();
    let mut put = |slot: Slot<'_>, text: &str, edits: &mut Vec<Edit>| {
        let text = storable(text);
        slot.write(xml, prefix, &text, edits);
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
                put(cell_slot(xml, table, row, column)?, chosen, &mut edits)?;
                if let Some(comment) =
                    comment_column.filter(|_| filling.choice.is_some() && chosen != filling.answer)
                {
                    let comment = cell_slot(xml, table, row, comment)?;
                    put(comment, &filling.answer, &mut edits)?;
                }
            }
            AnswerPlace::Below { question, .. } => {
                let Written {
                    block: question,
                    below,
                    ..
                } = written(&document, question)?;
                match below {
                    Below::Unclear => return None,
                    Below::Into(next) => put(next.slot(xml)?, chosen, &mut edits)?,
                    Below::New => {
                        let text = storable(chosen);
                        // The new paragraph runs in the question's direction.
                        let direction = |node: Option<&Node>, group: &str, name: &str| {
                            node.and_then(|node| node.child(xml, group)?.child(xml, name))
                                .map(|mark| &xml[mark.whole.clone()])
                                .map(|mark| format!("<{prefix}{group}>{mark}</{prefix}{group}>"))
                                .unwrap_or_default()
                        };
                        let paragraph = direction(Some(question.node), "pPr", "bidi");
                        let look = direction(question.node.first(xml, "r"), "rPr", "rtl");
                        let run = run(prefix, &look, &text);
                        let end = question.node.whole.end;
                        let written = format!("<{prefix}p>{paragraph}{run}</{prefix}p>");
                        edits.push((end..end, written));
                        added
                            .insert(question.node.whole.start, text.trim().to_owned())
                            .is_none()
                            .then_some(())?;
                    }
                }
            }
            AnswerPlace::Cell { .. } | AnswerPlace::Field { .. } => return None,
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
    let expected: Vec<String> = outline(xml, &root)?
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

    const BODY: &str = r#"<w:p><w:r><w:t>Access:</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>Question</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Answer</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Is access </w:t></w:r><w:r><w:t>reviewed?</w:t></w:r></w:p></w:tc><w:tc><w:tcPr><w:tcW w:w="9"/></w:tcPr><w:p><w:pPr><w:jc w:val="left"/></w:pPr></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Is there a policy?</w:t></w:r></w:p></w:tc><w:tc><w:p><w:sdt><w:sdtPr><w:showingPlcHdr/><w:dropDownList><w:listItem w:displayText="Choose an item." w:value=""/><w:listItem w:displayText="Yes" w:value="Yes"/><w:listItem w:displayText="No" w:value="No"/></w:dropDownList></w:sdtPr><w:sdtContent><w:r><w:rPr><w:rStyle w:val="PlaceholderText"/></w:rPr><w:t>Choose an item.</w:t></w:r></w:sdtContent></w:sdt></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Tick one?</w:t></w:r></w:p></w:tc><w:tc><w:p><w:sdt><w:sdtPr><w14:checkbox/></w:sdtPr><w:sdtContent><w:r><w:t>☐</w:t></w:r></w:sdtContent></w:sdt></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Joined?</w:t></w:r></w:p></w:tc><w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p/></w:tc></w:tr><w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>For internal use only</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Is the supplier approved?</w:t></w:r></w:p></w:tc><w:tc><w:p/></w:tc></w:tr></w:tbl><w:p><w:r><w:t>Do you test restores?</w:t></w:r></w:p><w:p><w:r><w:t>Which report do you hold?</w:t></w:r></w:p><w:p><w:r><w:t>SOC 2 or ISO 27001</w:t></w:r></w:p><w:p><w:r><w:t>Where is data kept?</w:t></w:r></w:p><w:p/>"#;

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
        let below = |question| AnswerPlace::Below {
            question,
            heading: None,
        };
        // A tick box, a cell joined with the one below, what the customer fills in and a question
        // with its options below take no answer.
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
                None,
                Some(below(1)),
                None,
                Some(below(3)),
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
                filling(below(3), None, "In Dublin"),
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
