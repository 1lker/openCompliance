//! Reads a Word document (.docx) into the Markdown a policy is written in: headings from the
//! heading and title styles (with their section numbers), bulleted and numbered lists, bold and
//! italic runs, tables as pipe tables, web and mail links, and pictures. A picture stands in a
//! paragraph of its own after the paragraph that holds it. Drawings, text boxes, deleted text and
//! field codes are left out, and so is a picture in a table or outside the file; that one is never
//! loaded.
//!
//! The file is untrusted. Only the parts the text needs are opened, none may unpack to more than
//! its bound, and a document type declaration is refused, so no entity a file declares is ever
//! expanded. The Markdown is refused as soon as it holds more characters than a
//! policy may (`CONTENT_MAX`), which the import would refuse anyway, so a small file cannot make
//! the reader build more text than that: a list number, a link address and a table row are
//! counted before they are written. Text enters the Markdown only as the import keeps it, with
//! its line endings made `\n` and the characters a policy may not hold left out, so every
//! character written is counted.

use std::{
    collections::{BTreeSet, HashMap},
    io::{Cursor, Read},
};

use quick_xml::{
    Reader, XmlVersion,
    events::{BytesRef, BytesStart, Event},
};

use super::super::pictures::{self, PICTURES_BYTES_MAX, PICTURES_MAX, Pictures, Shown};
use super::{CONTENT_MAX, allowed_content_char};
use crate::limits;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DocxError {
    /// Not a Word document this reader can read.
    Invalid,
    /// A part unpacks to more than its bound, or the text is longer than a
    /// policy may be.
    TooLarge,
}

/// `text` as the import keeps it: line endings made `\n` and the characters a policy may not hold
/// left out.
fn kept(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .filter(|character| allowed_content_char(*character))
        .collect()
}

/// Text being built that may hold at most `room` characters.
struct Bounded {
    text: String,
    count: usize,
    room: usize,
}

impl Bounded {
    fn new(room: usize) -> Self {
        Self {
            text: String::new(),
            count: 0,
            room,
        }
    }

    fn push(&mut self, text: &str) -> Result<(), DocxError> {
        self.count += text.chars().count();
        if self.count > self.room {
            return Err(DocxError::TooLarge);
        }
        self.text.push_str(text);
        Ok(())
    }
}

/// Most bytes one part of the document's text may unpack to.
const PART_BYTES_MAX: u64 = limits::BODY_LIMIT_2M as u64;
/// Most bytes one picture of the document may unpack to.
const PICTURE_PART_BYTES_MAX: u64 = 8 * 1024 * 1024;
/// The longest description a picture keeps, in characters.
const DESCRIPTION_MAX: usize = 200;
/// What a drawing that holds one picture says it holds, in the two editions of the format.
const PICTURE_KINDS: [&str; 2] = [
    "http://schemas.openxmlformats.org/drawingml/2006/picture",
    "http://purl.oclc.org/ooxml/drawingml/picture",
];
/// Outlines a picture is shown in that hide nothing of it but its corners.
const WHOLE_OUTLINES: [&str; 2] = ["rect", "roundRect"];
/// English Metric Units, the unit of a drawing's size, in one CSS pixel.
const EMU_PER_CSS_PIXEL: u32 = 9525;
/// The unit a drawing's crop is stated in: thousandths of a percent.
const CROP_UNIT: f32 = 100_000.0;
/// The unit a drawing is turned by, in one quarter turn: sixty-thousandths of a degree.
const ANGLE_PER_QUARTER_TURN: i32 = 90 * 60_000;
/// Elements whose content is not text of the policy: deleted text, field codes, text boxes,
/// embedded objects and earlier formatting kept by tracked changes.
const SKIPPED: [&str; 8] = [
    "del",
    "moveFrom",
    "instrText",
    "pict",
    "object",
    "AlternateContent",
    "pPrChange",
    "rPrChange",
];
/// Link schemes kept as links; any other link keeps only its text.
const LINK_SCHEMES: [&str; 3] = ["https://", "http://", "mailto:"];

struct Package<'a> {
    archive: zip::ZipArchive<Cursor<&'a [u8]>>,
}

impl<'a> Package<'a> {
    fn open(bytes: &'a [u8]) -> Result<Self, DocxError> {
        zip::ZipArchive::new(Cursor::new(bytes))
            .map(|archive| Self { archive })
            .map_err(|_| DocxError::Invalid)
    }

    /// The part's bytes, at most `most`, or `None` when the package has no part of that name.
    fn bytes(&mut self, name: &str, most: u64) -> Result<Option<Vec<u8>>, DocxError> {
        let Ok(entry) = self.archive.by_name(name) else {
            return Ok(None);
        };
        if entry.size() > most {
            return Err(DocxError::TooLarge);
        }
        let mut bytes = Vec::new();
        // The declared size can lie, so the read itself stops one byte past the bound.
        entry
            .take(most + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| DocxError::Invalid)?;
        if bytes.len() as u64 > most {
            return Err(DocxError::TooLarge);
        }
        Ok(Some(bytes))
    }

    /// The part's text, or `None` when the package has no readable part of that name.
    fn part(&mut self, name: &str) -> Result<Option<String>, DocxError> {
        let Some(bytes) = self.bytes(name, PART_BYTES_MAX)? else {
            return Ok(None);
        };
        let text = String::from_utf8(bytes).map_err(|_| DocxError::Invalid)?;
        Ok(Some(
            text.strip_prefix('\u{feff}')
                .map(str::to_owned)
                .unwrap_or(text),
        ))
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

/// Calls `each` with every event of `xml`, refusing a document type declaration.
fn read_xml(
    xml: &str,
    mut each: impl FnMut(Event<'_>) -> Result<(), DocxError>,
) -> Result<(), DocxError> {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event().map_err(|_| DocxError::Invalid)? {
            Event::Eof => return Ok(()),
            Event::DocType(_) => return Err(DocxError::Invalid),
            event => each(event)?,
        }
    }
}

struct Relationship {
    kind: String,
    target: String,
    external: bool,
}

fn relationships(xml: &str) -> Result<HashMap<String, Relationship>, DocxError> {
    let mut found = HashMap::new();
    read_xml(xml, |event| {
        if let Event::Start(element) | Event::Empty(element) = &event
            && element.local_name().as_ref() == "Relationship"
            && let (Some(id), Some(kind), Some(target)) = (
                attribute(element, "Id"),
                attribute(element, "Type"),
                attribute(element, "Target"),
            )
        {
            let external = attribute(element, "TargetMode").is_some_and(|mode| mode == "External");
            found.insert(
                id,
                Relationship {
                    kind,
                    target,
                    external,
                },
            );
        }
        Ok(())
    })?;
    Ok(found)
}

fn resolve(directory: &str, target: &str) -> String {
    if let Some(absolute) = target.strip_prefix('/') {
        absolute.to_owned()
    } else if directory.is_empty() {
        target.to_owned()
    } else {
        format!("{directory}/{target}")
    }
}

/// A list's number in the file. It is a decimal number, read as one, so a paragraph finds its
/// list without comparing long names.
type ListId = u32;

#[derive(Default)]
struct Style {
    name: String,
    based_on: Option<String>,
    outline: Option<u8>,
    num_id: Option<ListId>,
    level: Option<u8>,
}

/// What a paragraph style gives its paragraphs: a heading level and a list, each the style's own
/// or else that of the nearest style it is based on.
#[derive(Clone, Copy, Default)]
struct Inherited {
    heading: Option<u8>,
    numbering: Option<(ListId, u8)>,
}

impl Inherited {
    fn or(self, parent: Self) -> Self {
        Self {
            heading: self.heading.or(parent.heading),
            numbering: self.numbering.or(parent.numbering),
        }
    }
}

impl Style {
    fn own(&self) -> Inherited {
        let heading = if self.name == "title" {
            Some(1)
        } else if let Some(level) = self
            .name
            .strip_prefix("heading ")
            .and_then(|level| level.trim().parse::<u8>().ok())
        {
            Some(level)
        } else {
            self.outline
                .filter(|outline| *outline < 9)
                .map(|outline| outline + 1)
        };
        Inherited {
            heading,
            numbering: self.num_id.map(|num_id| (num_id, self.level.unwrap_or(0))),
        }
    }
}

#[derive(Default)]
struct Styles {
    names: HashMap<String, String>,
    inherited: HashMap<String, Inherited>,
}

impl Styles {
    fn read(xml: &str) -> Result<Self, DocxError> {
        let mut styles = HashMap::new();
        let mut current: Option<(String, Style)> = None;
        read_xml(xml, |event| {
            match &event {
                Event::Start(element) | Event::Empty(element) => {
                    let started = matches!(&event, Event::Start(_));
                    let local = element.local_name();
                    if local.as_ref() == "style" && started {
                        current = attribute(element, "styleId").map(|id| (id, Style::default()));
                    } else if let Some((_, style)) = current.as_mut() {
                        let value = || attribute(element, "val");
                        match local.as_ref() {
                            "name" => style.name = value().unwrap_or_default().to_lowercase(),
                            "basedOn" => style.based_on = value(),
                            "outlineLvl" => style.outline = value().and_then(|v| v.parse().ok()),
                            "numId" => style.num_id = value().and_then(|v| v.parse().ok()),
                            "ilvl" => style.level = value().and_then(|v| v.parse().ok()),
                            _ => {}
                        }
                    }
                }
                Event::End(element) if element.local_name().as_ref() == "style" => {
                    if let Some((id, style)) = current.take() {
                        styles.insert(id, style);
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
        let inherited = inherit(&styles);
        Ok(Self {
            names: styles
                .into_iter()
                .map(|(id, style)| (id, style.name))
                .collect(),
            inherited,
        })
    }

    fn heading(&self, id: &str) -> Option<u8> {
        self.inherited.get(id)?.heading
    }

    fn numbering(&self, id: &str) -> Option<(ListId, u8)> {
        self.inherited.get(id)?.numbering
    }

    fn name(&self, id: &str) -> Option<&str> {
        self.names.get(id).map(String::as_str)
    }
}

/// What every style inherits through `basedOn`, worked out once per style, so a paragraph costs
/// one lookup however long its style's chain is. A chain that comes back to a style it passed
/// gives each style of the loop the nearest value going round the loop from that style.
fn inherit(styles: &HashMap<String, Style>) -> HashMap<String, Inherited> {
    let mut done: HashMap<String, Inherited> = HashMap::with_capacity(styles.len());
    for start in styles.keys() {
        let mut path: Vec<&str> = Vec::new();
        let mut on_path: HashMap<&str, usize> = HashMap::new();
        let mut inherited = Inherited::default();
        let mut next = Some(start.as_str());
        while let Some(id) = next {
            if let Some(value) = done.get(id) {
                inherited = *value;
                break;
            }
            if let Some(&first) = on_path.get(id) {
                let looped = path.split_off(first);
                let mut values = vec![Inherited::default(); looped.len()];
                let mut value = Inherited::default();
                // Twice round the loop backwards: each style then has seen every other one.
                for step in (0..2 * looped.len()).rev() {
                    let index = step % looped.len();
                    value = styles[looped[index]].own().or(value);
                    if step < looped.len() {
                        values[index] = value;
                    }
                }
                inherited = values[0];
                for (id, value) in looped.into_iter().zip(values) {
                    done.insert(id.to_owned(), value);
                }
                break;
            }
            let Some(style) = styles.get(id) else {
                break;
            };
            on_path.insert(id, path.len());
            path.push(id);
            next = style.based_on.as_deref();
        }
        for id in path.into_iter().rev() {
            inherited = styles[id].own().or(inherited);
            done.insert(id.to_owned(), inherited);
        }
    }
    done
}

struct Level {
    format: String,
    text: String,
    start: u32,
}

#[derive(Default)]
struct Numbering {
    /// Levels of each abstract numbering definition.
    abstracts: HashMap<ListId, HashMap<u8, Level>>,
    /// The abstract definition each numbering instance uses.
    instances: HashMap<ListId, ListId>,
}

impl Numbering {
    fn read(xml: &str) -> Result<Self, DocxError> {
        let mut numbering = Self::default();
        let mut abstract_id: Option<ListId> = None;
        let mut level: Option<(u8, Level)> = None;
        let mut instance: Option<ListId> = None;
        read_xml(xml, |event| {
            match &event {
                Event::Start(element) | Event::Empty(element) => {
                    let started = matches!(&event, Event::Start(_));
                    let value = || attribute(element, "val");
                    match element.local_name().as_ref() {
                        "abstractNum" if started => {
                            abstract_id =
                                attribute(element, "abstractNumId").and_then(|v| v.parse().ok());
                        }
                        "lvl" if started && abstract_id.is_some() && instance.is_none() => {
                            level = attribute(element, "ilvl")
                                .and_then(|value| value.parse().ok())
                                .map(|ilvl| {
                                    (
                                        ilvl,
                                        Level {
                                            format: "decimal".to_owned(),
                                            text: String::new(),
                                            start: 1,
                                        },
                                    )
                                });
                        }
                        "numFmt" => {
                            if let (Some((_, level)), Some(format)) = (level.as_mut(), value()) {
                                level.format = format;
                            }
                        }
                        "lvlText" => {
                            if let (Some((_, level)), Some(text)) = (level.as_mut(), value()) {
                                level.text = kept(&text);
                            }
                        }
                        "start" => {
                            if let (Some((_, level)), Some(start)) =
                                (level.as_mut(), value().and_then(|v| v.parse().ok()))
                            {
                                level.start = start;
                            }
                        }
                        "num" if started => {
                            instance = attribute(element, "numId").and_then(|v| v.parse().ok());
                        }
                        "abstractNumId" => {
                            if let (Some(instance), Some(abstract_id)) =
                                (instance, value().and_then(|v| v.parse().ok()))
                            {
                                numbering.instances.insert(instance, abstract_id);
                            }
                        }
                        _ => {}
                    }
                }
                Event::End(element) => match element.local_name().as_ref() {
                    "lvl" => {
                        if let (Some(id), Some((ilvl, done))) = (abstract_id, level.take()) {
                            numbering
                                .abstracts
                                .entry(id)
                                .or_default()
                                .insert(ilvl, done);
                        }
                    }
                    "abstractNum" => abstract_id = None,
                    "num" => instance = None,
                    _ => {}
                },
                _ => {}
            }
            Ok(())
        })?;
        Ok(numbering)
    }

    fn levels(&self, num_id: ListId) -> Option<&HashMap<u8, Level>> {
        self.abstracts.get(self.instances.get(&num_id)?)
    }
}

fn letters(mut number: u32) -> String {
    let mut text = Vec::new();
    while number > 0 {
        let index = (number - 1) % 26;
        text.push(char::from(b'A' + u8::try_from(index).unwrap_or(0)));
        number = (number - 1) / 26;
    }
    text.iter().rev().collect()
}

fn roman(mut number: u32) -> String {
    const NUMERALS: [(u32, &str); 13] = [
        (1000, "M"),
        (900, "CM"),
        (500, "D"),
        (400, "CD"),
        (100, "C"),
        (90, "XC"),
        (50, "L"),
        (40, "XL"),
        (10, "X"),
        (9, "IX"),
        (5, "V"),
        (4, "IV"),
        (1, "I"),
    ];
    let mut text = String::new();
    for (value, numeral) in NUMERALS {
        while number >= value {
            text.push_str(numeral);
            number -= value;
        }
    }
    text
}

/// `value` as `format` writes it. A Roman numeral takes one letter per thousand, so one longer
/// than `room` is refused before it is written.
fn number(value: u32, format: &str, room: usize) -> Result<String, DocxError> {
    let thousands = usize::try_from(value / 1000).unwrap_or(usize::MAX);
    Ok(match format {
        "lowerRoman" | "upperRoman" if thousands > room => return Err(DocxError::TooLarge),
        "lowerLetter" => letters(value).to_lowercase(),
        "upperLetter" => letters(value),
        "lowerRoman" => roman(value).to_lowercase(),
        "upperRoman" => roman(value),
        _ => value.to_string(),
    })
}

#[derive(Clone, Default, PartialEq)]
struct Segment<'a> {
    text: String,
    bold: bool,
    italic: bool,
    link: Option<&'a str>,
}

#[derive(Default)]
struct Paragraph<'a> {
    style: Option<String>,
    outline: Option<u8>,
    num_id: Option<ListId>,
    level: Option<u8>,
    segments: Vec<Segment<'a>>,
    /// Its pictures: the digest and the Markdown image of each.
    pictures: Vec<(String, String)>,
}

/// A drawing being read: the picture it shows and how.
#[derive(Default)]
struct Drawing {
    /// The elements open in it, itself included.
    open: usize,
    /// It says that it holds one picture, not a chart, a shape or a group.
    is_picture: bool,
    is_hidden: bool,
    description: Option<String>,
    /// The relationship that names the picture's part.
    part: Option<String>,
    /// The outline it is shown in, when it states one the import cannot draw.
    is_cut_out: bool,
    /// It is turned by something other than quarter turns.
    is_askew: bool,
    shown: Shown,
}

impl Drawing {
    fn element(&mut self, element: &BytesStart) {
        let number =
            |name: &str| attribute(element, name).and_then(|value| value.parse::<i32>().ok());
        match element.local_name().as_ref() {
            "docPr" => {
                self.is_hidden = attribute(element, "hidden").is_some_and(|value| is_on(&value));
                self.description = ["descr", "title"]
                    .into_iter()
                    .filter_map(|name| attribute(element, name))
                    .find(|text| !text.trim().is_empty());
            }
            "extent" => {
                let side = |name| {
                    let units = u32::try_from(number(name)?).ok()?;
                    Some((units / EMU_PER_CSS_PIXEL).max(1))
                };
                self.shown.size = side("cx").zip(side("cy"));
            }
            "graphicData" => {
                self.is_picture = attribute(element, "uri")
                    .is_some_and(|uri| PICTURE_KINDS.contains(&uri.as_str()));
            }
            "blip" if self.part.is_none() => self.part = attribute(element, "embed"),
            "srcRect" => {
                self.shown.crop =
                    ["l", "t", "r", "b"].map(|side| number(side).unwrap_or(0) as f32 / CROP_UNIT);
            }
            "xfrm" => {
                let is_set = |name| attribute(element, name).is_some_and(|value| is_on(&value));
                self.shown.is_flipped_across = is_set("flipH");
                self.shown.is_flipped_down = is_set("flipV");
                let angle = number("rot").unwrap_or(0);
                self.is_askew = angle % ANGLE_PER_QUARTER_TURN != 0;
                self.shown.turns =
                    u8::try_from((angle / ANGLE_PER_QUARTER_TURN).rem_euclid(4)).unwrap_or(0);
            }
            "prstGeom" => {
                self.is_cut_out = !attribute(element, "prst")
                    .is_some_and(|outline| WHOLE_OUTLINES.contains(&outline.as_str()));
            }
            "custGeom" => self.is_cut_out = true,
            _ => {}
        }
    }
}

/// A picture's description as the text of a Markdown image: one line without the characters
/// Markdown reads, so that every reader of the text sees the same picture.
fn description(text: &str) -> String {
    let text: String = kept(text)
        .chars()
        .map(|character| {
            if "\\`*_[]<>|~&!".contains(character) {
                ' '
            } else {
                character
            }
        })
        .collect();
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
    words
        .chars()
        .take(DESCRIPTION_MAX)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

#[derive(Default)]
struct Table {
    rows: Vec<Vec<String>>,
    row: Vec<String>,
    cell: Vec<String>,
    /// Characters of this table's text counted against the output so far.
    charged: usize,
}

/// What a numbered paragraph becomes: a Markdown list item, or a paragraph that starts with its
/// number as Word shows it from its list's level text.
enum Marker {
    Bullet,
    Ordered(u32),
    Label(ListId),
}

/// Puts Markdown escapes before the characters that would otherwise start emphasis, code or
/// HTML; with `pipes`, also before the `|` that would end a table cell.
fn escape(text: &str, pipes: bool, brackets: bool) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        let special = matches!(character, '\\' | '*' | '_' | '`' | '<')
            || (pipes && character == '|')
            || (brackets && matches!(character, '[' | ']'));
        if special {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn destination(url: &str) -> String {
    url.replace(' ', "%20")
        .replace('(', "%28")
        .replace(')', "%29")
        .replace('<', "%3C")
        .replace('>', "%3E")
}

/// The paragraph's runs as Markdown inline text: emphasis markers hug the words they mark and
/// links keep their address. Refused once longer than `room`.
fn inline(segments: &[Segment<'_>], pipes: bool, room: usize) -> Result<String, DocxError> {
    let mut merged: Vec<Segment<'_>> = Vec::new();
    for segment in segments {
        match merged.last_mut() {
            Some(last)
                if last.bold == segment.bold
                    && last.italic == segment.italic
                    && last.link == segment.link =>
            {
                last.text.push_str(&segment.text);
            }
            _ => merged.push(segment.clone()),
        }
    }
    let mut text = Bounded::new(room);
    for segment in merged {
        let escaped = escape(&segment.text, pipes, segment.link.is_some());
        let core = escaped.trim();
        if core.is_empty() {
            text.push(&escaped)?;
            continue;
        }
        let lead = &escaped[..escaped.len() - escaped.trim_start().len()];
        let trail = &escaped[escaped.trim_end().len()..];
        let marker = match (segment.bold, segment.italic) {
            (true, true) => "***",
            (true, false) => "**",
            (false, true) => "*",
            (false, false) => "",
        };
        text.push(lead)?;
        if segment.link.is_some() {
            text.push("[")?;
        }
        for piece in [marker, core, marker] {
            text.push(piece)?;
        }
        if let Some(url) = segment.link {
            let address = destination(url);
            for piece in ["](", address.as_str(), ")"] {
                text.push(piece)?;
            }
        }
        text.push(trail)?;
    }
    Ok(text.text)
}

fn plain(segments: &[Segment<'_>]) -> String {
    let text: String = segments
        .iter()
        .map(|segment| segment.text.as_str())
        .collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A line that Markdown would read as a heading, a quote or a rule keeps its text instead.
fn line_start(line: &str) -> String {
    let rule = !line.is_empty() && line.chars().all(|c| matches!(c, '-' | '=' | '~' | ' '));
    if rule || line.starts_with('#') || line.starts_with('>') {
        format!("\\{line}")
    } else {
        line.to_owned()
    }
}

/// What stands between two blocks of the text.
const BLOCK_BREAK: &str = "\n\n";
/// What each level of a list is set in by.
const LIST_INDENT: &str = "    ";

/// A picture and its place in the text.
struct Placed {
    /// The bytes of text written before it.
    at: usize,
    digest: String,
    image: String,
    /// How far the text of the list item written last is set in.
    item_indent: usize,
}

struct Converter<'a, 'p> {
    package: &'a mut Package<'p>,
    /// The part each relationship of a picture names. One outside the file is not among them.
    picture_parts: &'a HashMap<String, String>,
    pictures: Pictures,
    /// The pictures tried so far, kept or not.
    pictures_tried: usize,
    pictures_left_out: usize,
    placed: Vec<Placed>,
    drawing: Option<Drawing>,
    styles: &'a Styles,
    numbering: &'a Numbering,
    hyperlinks: &'a HashMap<String, String>,
    out: String,
    /// Characters in `out` and in the tables still open.
    used: usize,
    /// The depth of the list item written last, while the text written last is a list item.
    list_depth: Option<usize>,
    /// How far the text of that item is set in.
    item_indent: usize,
    counters: HashMap<ListId, [u32; 9]>,
    paragraph: Option<Paragraph<'a>>,
    tables: Vec<Table>,
    skip: usize,
    paragraph_properties: usize,
    run_properties: bool,
    in_run: bool,
    in_text: bool,
    bold: bool,
    italic: bool,
    links: Vec<Option<&'a str>>,
}

fn on(element: &BytesStart) -> bool {
    attribute(element, "val").is_none_or(|value| is_on(&value))
}

fn is_on(value: &str) -> bool {
    !matches!(value, "0" | "false" | "off" | "none")
}

impl Converter<'_, '_> {
    fn event(&mut self, event: Event<'_>) -> Result<(), DocxError> {
        if self.skip > 0 {
            match event {
                Event::Start(_) => self.skip += 1,
                Event::End(_) => self.skip -= 1,
                _ => {}
            }
            return Ok(());
        }
        if let Some(drawing) = self.drawing.as_mut() {
            match &event {
                Event::Start(element) => {
                    drawing.open += 1;
                    drawing.element(element);
                }
                Event::Empty(element) => drawing.element(element),
                Event::End(_) => drawing.open -= 1,
                _ => {}
            }
            if drawing.open == 0 {
                self.finish_drawing();
            }
            return Ok(());
        }
        match &event {
            Event::Start(element) => {
                let local = element.local_name();
                let name = local.as_ref();
                if name == "drawing" {
                    self.drawing = Some(Drawing {
                        open: 1,
                        ..Drawing::default()
                    });
                    return Ok(());
                }
                if SKIPPED.contains(&name) {
                    self.skip = 1;
                    return Ok(());
                }
                match name {
                    "p" => self.paragraph = Some(Paragraph::default()),
                    "pPr" => self.paragraph_properties += 1,
                    "r" => {
                        self.in_run = true;
                        self.bold = false;
                        self.italic = false;
                    }
                    "rPr" if self.paragraph_properties == 0 => self.run_properties = true,
                    "t" if self.in_run && self.paragraph_properties == 0 => self.in_text = true,
                    "hyperlink" => {
                        let hyperlinks = self.hyperlinks;
                        let url = attribute(element, "id")
                            .and_then(|id| hyperlinks.get(&id))
                            .map(String::as_str);
                        self.links.push(url);
                    }
                    "tbl" => self.tables.push(Table::default()),
                    "tr" => {
                        if let Some(table) = self.tables.last_mut() {
                            table.row.clear();
                        }
                    }
                    "tc" => {
                        if let Some(table) = self.tables.last_mut() {
                            table.cell.clear();
                        }
                    }
                    _ => self.property(element),
                }
            }
            Event::Empty(element) => self.property(element),
            Event::Text(text) if self.in_text => self.push(&text.xml10_content()),
            Event::CData(text) if self.in_text => self.push(text),
            Event::GeneralRef(entity) if self.in_text => {
                let character = reference(entity).ok_or(DocxError::Invalid)?;
                self.push(character.encode_utf8(&mut [0; 4]));
            }
            Event::End(element) => match element.local_name().as_ref() {
                "pPr" => self.paragraph_properties = self.paragraph_properties.saturating_sub(1),
                "rPr" => self.run_properties = false,
                "r" => self.in_run = false,
                "t" => self.in_text = false,
                "hyperlink" => {
                    self.links.pop();
                }
                "p" => self.finish_paragraph()?,
                "tc" => {
                    if let Some(table) = self.tables.last_mut() {
                        let cell = std::mem::take(&mut table.cell).join(" ");
                        table.row.push(cell);
                    }
                }
                "tr" => {
                    if let Some(table) = self.tables.last_mut() {
                        let row = std::mem::take(&mut table.row);
                        table.rows.push(row);
                    }
                }
                "tbl" => {
                    if let Some(table) = self.tables.pop() {
                        self.finish_table(table)?;
                    }
                }
                _ => {}
            },
            _ => {}
        }
        Ok(())
    }

    fn property(&mut self, element: &BytesStart) {
        let local = element.local_name();
        let name = local.as_ref();
        if self.paragraph_properties > 0 {
            let Some(paragraph) = self.paragraph.as_mut() else {
                return;
            };
            match name {
                "pStyle" => paragraph.style = attribute(element, "val"),
                "numId" => {
                    paragraph.num_id = attribute(element, "val").and_then(|v| v.parse().ok());
                }
                "ilvl" => paragraph.level = attribute(element, "val").and_then(|v| v.parse().ok()),
                "outlineLvl" => {
                    paragraph.outline = attribute(element, "val").and_then(|v| v.parse().ok());
                }
                _ => {}
            }
        } else if self.run_properties {
            match name {
                "b" => self.bold = on(element),
                "i" => self.italic = on(element),
                "rStyle" => {
                    let id = attribute(element, "val").unwrap_or_default();
                    match self.styles.name(&id) {
                        Some("strong") => self.bold = true,
                        Some("emphasis") => self.italic = true,
                        _ => {}
                    }
                }
                _ => {}
            }
        } else if self.in_run {
            match name {
                "tab" => self.push(" "),
                "br" => {
                    let kind = attribute(element, "type");
                    if !matches!(kind.as_deref(), Some("page" | "column")) {
                        self.push("\n");
                    }
                }
                "cr" => self.push("\n"),
                "noBreakHyphen" => self.push("-"),
                _ => {}
            }
        }
    }

    fn push(&mut self, text: &str) {
        let Some(paragraph) = self.paragraph.as_mut() else {
            return;
        };
        let segment = Segment {
            text: kept(text),
            bold: self.bold,
            italic: self.italic,
            link: self.links.last().copied().flatten(),
        };
        if segment.text.is_empty() {
            return;
        }
        match paragraph.segments.last_mut() {
            Some(last)
                if last.bold == segment.bold
                    && last.italic == segment.italic
                    && last.link == segment.link =>
            {
                last.text.push_str(&segment.text);
            }
            _ => paragraph.segments.push(segment),
        }
    }

    /// Keeps the picture of the drawing just read, or counts it as left out. Any other drawing is
    /// left out without being counted.
    fn finish_drawing(&mut self) {
        let Some(drawing) = self.drawing.take().filter(|drawing| drawing.is_picture) else {
            return;
        };
        let image = self.picture(&drawing);
        match (image, self.paragraph.as_mut()) {
            (Some(image), Some(paragraph)) => paragraph.pictures.push(image),
            _ => self.pictures_left_out += 1,
        }
    }

    /// The digest and the Markdown image of the picture `drawing` shows, which is kept with the text.
    fn picture(&mut self, drawing: &Drawing) -> Option<(String, String)> {
        if !self.tables.is_empty() || drawing.is_hidden || drawing.is_cut_out || drawing.is_askew {
            return None;
        }
        let part = self.picture_parts.get(drawing.part.as_ref()?)?;
        if self.pictures_tried == PICTURES_MAX {
            return None;
        }
        self.pictures_tried += 1;
        let file = self
            .package
            .bytes(part, PICTURE_PART_BYTES_MAX)
            .ok()
            .flatten()?;
        let (reference, picture) = pictures::prepare(&file, &drawing.shown)?;
        if !self.pictures.contains(&reference.digest) {
            if self.pictures.size() + picture.bytes().len() > PICTURES_BYTES_MAX {
                return None;
            }
            self.pictures.insert(reference.digest.clone(), picture);
        }
        let description = description(drawing.description.as_deref().unwrap_or_default());
        let image = format!("![{description}]({})", reference.address());
        Some((reference.digest, image))
    }

    /// How many more characters the output may take.
    fn room(&self) -> usize {
        CONTENT_MAX.saturating_sub(self.used)
    }

    /// Counts `count` more characters as written, refusing past what a policy may hold.
    fn charge(&mut self, count: usize) -> Result<(), DocxError> {
        self.used += count;
        if self.used > CONTENT_MAX {
            return Err(DocxError::TooLarge);
        }
        Ok(())
    }

    /// Counts the paragraph in its list, if it has one, and says what it shows for it.
    fn marker(&mut self, paragraph: &Paragraph<'_>) -> Option<(u8, Marker)> {
        let (num_id, level) = match paragraph.num_id {
            Some(num_id) => (num_id, paragraph.level.unwrap_or(0)),
            None => {
                let (num_id, level) = paragraph
                    .style
                    .as_deref()
                    .and_then(|style| self.styles.numbering(style))?;
                (num_id, paragraph.level.unwrap_or(level))
            }
        };
        if num_id == 0 {
            return None;
        }
        let numbering = self.numbering;
        let levels = numbering.levels(num_id)?;
        let level = level.min(8);
        let current = levels.get(&level)?;
        let counters = self.counters.entry(num_id).or_insert([0; 9]);
        let index = usize::from(level);
        counters[index] = if counters[index] == 0 {
            current.start
        } else {
            counters[index].saturating_add(1)
        };
        for deeper in counters.iter_mut().skip(index + 1) {
            *deeper = 0;
        }
        let marker = match current.format.as_str() {
            "bullet" => Marker::Bullet,
            "none" => return None,
            format if format == "decimal" && current.text == format!("%{}.", level + 1) => {
                Marker::Ordered(counters[index])
            }
            _ => Marker::Label(num_id),
        };
        Some((level, marker))
    }

    /// The number a paragraph at `level` of list `num_id` shows, written from the level's text
    /// with `%1` to `%9` standing for the counts of the levels; refused once longer than `room`.
    fn label(&self, num_id: ListId, level: u8, room: usize) -> Result<String, DocxError> {
        let (Some(levels), Some(counters)) =
            (self.numbering.levels(num_id), self.counters.get(&num_id))
        else {
            return Ok(String::new());
        };
        let Some(current) = levels.get(&level) else {
            return Ok(String::new());
        };
        let mut label = Bounded::new(room);
        let mut characters = current.text.chars().peekable();
        while let Some(character) = characters.next() {
            let position = characters
                .peek()
                .and_then(|next| next.to_digit(10))
                .and_then(|digit| u8::try_from(digit).ok())
                .filter(|digit| character == '%' && (1..=9).contains(digit));
            let Some(position) = position.map(|digit| digit - 1) else {
                label.push(character.encode_utf8(&mut [0; 4]))?;
                continue;
            };
            characters.next();
            let held = levels.get(&position);
            let counter = counters[usize::from(position)];
            let value = if counter == 0 {
                held.map_or(1, |held| held.start)
            } else {
                counter
            };
            let format = held.map_or("decimal", |held| held.format.as_str());
            let room = label.room - label.count;
            label.push(&number(value, format, room)?)?;
        }
        Ok(label.text)
    }

    /// Writes the paragraph just read, then its pictures, each in a paragraph of its own.
    fn finish_paragraph(&mut self) -> Result<(), DocxError> {
        let Some(mut paragraph) = self.paragraph.take() else {
            return Ok(());
        };
        let pictures = std::mem::take(&mut paragraph.pictures);
        self.write_paragraph(paragraph)?;
        for (digest, image) in pictures {
            self.placed.push(Placed {
                at: self.out.len(),
                digest,
                image,
                item_indent: self.item_indent,
            });
        }
        Ok(())
    }

    /// The text with its pictures in their places. A picture whose name no longer fits beside the
    /// text is left out and counted: the text itself always stays.
    fn finish(mut self) -> Taken {
        let mut room = CONTENT_MAX.saturating_sub(self.out.chars().count());
        let mut markdown = String::with_capacity(self.out.len());
        let mut written = 0;
        let mut kept = BTreeSet::new();
        for placed in self.placed {
            let Placed { at, digest, .. } = placed;
            // Before a nested item a picture belongs to the item it follows, or that item would start a
            // list of its own. Anywhere else it stands between two lists, which reads the same.
            let rest = &self.out[at..];
            let is_before_nested_item = rest
                .strip_prefix('\n')
                .is_some_and(|next| next.starts_with(LIST_INDENT));
            let is_before_item = rest.starts_with('\n') && !rest.starts_with(BLOCK_BREAK);
            let indent = if is_before_nested_item {
                placed.item_indent
            } else {
                0
            };
            let after = if is_before_item && indent == 0 {
                "\n"
            } else {
                ""
            };
            let image = format!("{}{}{after}", " ".repeat(indent), placed.image);
            let count = image.chars().count() + BLOCK_BREAK.len();
            if count > room {
                self.pictures_left_out += 1;
                continue;
            }
            room -= count;
            markdown.push_str(&self.out[written..at]);
            written = at;
            // Before the first text the break comes after the picture.
            if at == 0 {
                markdown.push_str(&image);
                markdown.push_str(BLOCK_BREAK);
            } else {
                markdown.push_str(BLOCK_BREAK);
                markdown.push_str(&image);
            }
            kept.insert(digest);
        }
        markdown.push_str(&self.out[written..]);
        self.pictures.keep_only(&kept);
        Taken {
            markdown,
            pictures: self.pictures,
            pictures_left_out: self.pictures_left_out,
        }
    }

    fn write_paragraph(&mut self, paragraph: Paragraph<'_>) -> Result<(), DocxError> {
        let heading = paragraph
            .outline
            .filter(|outline| *outline < 9)
            .map(|outline| outline + 1)
            .or_else(|| {
                paragraph
                    .style
                    .as_deref()
                    .and_then(|style| self.styles.heading(style))
            });
        let marker = self.marker(&paragraph);
        let in_table = !self.tables.is_empty();
        let label = |converter: &Self, room: usize| -> Result<String, DocxError> {
            Ok(match &marker {
                Some((level, Marker::Label(num_id))) => {
                    format!(
                        "{} ",
                        escape(&converter.label(*num_id, *level, room)?, false, false)
                    )
                }
                Some((_, Marker::Ordered(number))) if heading.is_some() || in_table => {
                    format!("{number}. ")
                }
                _ => String::new(),
            })
        };
        if in_table {
            let text = inline(&paragraph.segments, true, self.room())?.replace('\n', " ");
            let text = text.trim();
            if text.is_empty() {
                return Ok(());
            }
            let cell = format!("{}{text}", label(self, self.room())?);
            let count = cell.chars().count();
            self.charge(count)?;
            if let Some(table) = self.tables.last_mut() {
                table.charged += count;
                table.cell.push(cell);
            }
            return Ok(());
        }
        if let Some(level) = heading {
            let text = escape(&plain(&paragraph.segments), false, false);
            if !text.is_empty() {
                let hashes = "#".repeat(usize::from(level.clamp(1, 6)));
                let label = label(self, self.room())?;
                self.block(&format!("{hashes} {label}{text}"))?;
            }
            return Ok(());
        }
        let text = inline(&paragraph.segments, false, self.room())?;
        if text.trim().is_empty() {
            return Ok(());
        }
        match &marker {
            Some((level, Marker::Bullet)) => self.list_item(*level, "-", &text),
            Some((level, Marker::Ordered(number))) => {
                self.list_item(*level, &format!("{number}."), &text)
            }
            _ => {
                let lines: Vec<String> = text
                    .split('\n')
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(line_start)
                    .collect();
                let mut joined = lines.join("\n");
                joined.insert_str(0, &label(self, self.room())?);
                self.block(&joined)
            }
        }
    }

    fn finish_table(&mut self, table: Table) -> Result<(), DocxError> {
        // The table's text is counted again as what it becomes.
        self.used = self.used.saturating_sub(table.charged);
        if let Some(outer) = self.tables.last_mut() {
            // A table inside a cell reads as the text of its cells.
            let text = table
                .rows
                .iter()
                .map(|row| row.join(" "))
                .collect::<Vec<_>>()
                .join(" ");
            if !text.trim().is_empty() {
                let count = text.chars().count();
                outer.charged += count;
                outer.cell.push(text);
                self.charge(count)?;
            }
            return Ok(());
        }
        let columns = table.rows.iter().map(Vec::len).max().unwrap_or(0);
        if columns == 0 {
            return Ok(());
        }
        let mut lines = Bounded::new(self.room());
        for (index, row) in table.rows.iter().enumerate() {
            if index > 0 {
                lines.push("\n")?;
            }
            lines.push("|")?;
            for column in 0..columns {
                lines.push(" ")?;
                lines.push(row.get(column).map_or("", String::as_str))?;
                lines.push(" |")?;
            }
            if index == 0 {
                lines.push("\n|")?;
                for _ in 0..columns {
                    lines.push(" --- |")?;
                }
            }
        }
        self.block(&lines.text)
    }

    fn block(&mut self, text: &str) -> Result<(), DocxError> {
        if !self.out.is_empty() {
            self.charge(2)?;
            self.out.push_str("\n\n");
        }
        self.charge(text.chars().count())?;
        self.out.push_str(text);
        self.list_depth = None;
        Ok(())
    }

    fn list_item(&mut self, level: u8, marker: &str, text: &str) -> Result<(), DocxError> {
        // A list never goes more than one level deeper than its item before, so an item never
        // reads as indented code.
        let depth = match self.list_depth {
            Some(last) => usize::from(level).min(last + 1),
            None => 0,
        };
        let text = text
            .split('\n')
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let separator = match self.list_depth {
            Some(_) => "\n",
            None if self.out.is_empty() => "",
            None => "\n\n",
        };
        let indent = LIST_INDENT.repeat(depth);
        for piece in [separator, indent.as_str(), marker, " ", text.as_str()] {
            self.charge(piece.chars().count())?;
            self.out.push_str(piece);
        }
        self.item_indent = indent.len() + marker.len() + 1;
        self.list_depth = Some(depth);
        Ok(())
    }
}

/// What the import takes from a document.
#[derive(Default)]
pub(super) struct Taken {
    /// Its text as Markdown.
    pub(super) markdown: String,
    /// The pictures the text names.
    pub(super) pictures: Pictures,
    /// How many of its pictures are not among them.
    pub(super) pictures_left_out: usize,
}

pub(super) fn read(bytes: &[u8]) -> Result<Taken, DocxError> {
    let mut package = Package::open(bytes)?;
    let main = match package.part("_rels/.rels")? {
        Some(xml) => relationships(&xml)?
            .into_values()
            .find(|relation| !relation.external && relation.kind.ends_with("/officeDocument"))
            .map(|relation| resolve("", &relation.target)),
        None => None,
    }
    .unwrap_or_else(|| "word/document.xml".to_owned());
    let document = package.part(&main)?.ok_or(DocxError::Invalid)?;
    let (directory, file) = main.rsplit_once('/').unwrap_or(("", main.as_str()));
    let links = match package.part(&resolve(directory, &format!("_rels/{file}.rels")))? {
        Some(xml) => relationships(&xml)?,
        None => HashMap::new(),
    };
    let part_of = |kind: &str| {
        links
            .values()
            .find(|relation| !relation.external && relation.kind.ends_with(kind))
            .map(|relation| resolve(directory, &relation.target))
    };
    let styles = match part_of("/styles") {
        Some(path) => match package.part(&path)? {
            Some(xml) => Styles::read(&xml)?,
            None => Styles::default(),
        },
        None => Styles::default(),
    };
    let numbering = match part_of("/numbering") {
        Some(path) => match package.part(&path)? {
            Some(xml) => Numbering::read(&xml)?,
            None => Numbering::default(),
        },
        None => Numbering::default(),
    };
    // Web and mail links only. An address longer than a whole policy can never be written, so
    // it is kept only as far as shows that.
    let hyperlinks: HashMap<String, String> = links
        .iter()
        .filter(|(_, relation)| {
            relation.external
                && relation.kind.ends_with("/hyperlink")
                && LINK_SCHEMES.iter().any(|scheme| {
                    relation
                        .target
                        .get(..scheme.len())
                        .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
                })
        })
        .map(|(id, relation)| {
            let url = kept(&relation.target)
                .chars()
                .take(CONTENT_MAX + 1)
                .collect();
            (id.clone(), url)
        })
        .collect();
    let picture_parts: HashMap<String, String> = links
        .iter()
        .filter(|(_, relation)| !relation.external && relation.kind.ends_with("/image"))
        .map(|(id, relation)| (id.clone(), resolve(directory, &relation.target)))
        .collect();
    let mut converter = Converter {
        package: &mut package,
        picture_parts: &picture_parts,
        pictures: Pictures::default(),
        pictures_tried: 0,
        pictures_left_out: 0,
        placed: Vec::new(),
        drawing: None,
        styles: &styles,
        numbering: &numbering,
        hyperlinks: &hyperlinks,
        out: String::new(),
        used: 0,
        list_depth: None,
        item_indent: 0,
        counters: HashMap::new(),
        paragraph: None,
        tables: Vec::new(),
        skip: 0,
        paragraph_properties: 0,
        run_properties: false,
        in_run: false,
        in_text: false,
        bold: false,
        italic: false,
        links: Vec::new(),
    };
    read_xml(&document, |event| converter.event(event))?;
    Ok(converter.finish())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn markdown(bytes: &[u8]) -> Result<String, DocxError> {
        read(bytes).map(|taken| taken.markdown)
    }

    const W: &str = "xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"";

    fn package(files: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, content) in files {
            writer.start_file(*name, options).unwrap();
            writer.write_all(content.as_bytes()).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn paragraph(properties: &str, runs: &str) -> String {
        format!("<w:p><w:pPr>{properties}</w:pPr>{runs}</w:p>")
    }

    fn run(properties: &str, text: &str) -> String {
        format!("<w:r><w:rPr>{properties}</w:rPr><w:t xml:space=\"preserve\">{text}</w:t></w:r>")
    }

    #[test]
    fn a_document_type_declaration_is_refused_so_no_entity_expands() {
        let bomb = package(&[(
            "word/document.xml",
            "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;&lol;\">]><w:document xmlns:w=\"w\"><w:body><w:p><w:r><w:t>&lol2;</w:t></w:r></w:p></w:body></w:document>",
        )]);
        assert_eq!(markdown(&bomb), Err(DocxError::Invalid));
        let undeclared = package(&[(
            "word/document.xml",
            "<w:document xmlns:w=\"w\"><w:body><w:p><w:r><w:t>&lol;</w:t></w:r></w:p></w:body></w:document>",
        )]);
        assert_eq!(markdown(&undeclared), Err(DocxError::Invalid));
    }

    #[test]
    fn a_part_that_unpacks_past_the_request_limit_is_refused() {
        let padding = " ".repeat(usize::try_from(PART_BYTES_MAX).unwrap() + 1);
        let bomb = package(&[(
            "word/document.xml",
            &format!("<w:document xmlns:w=\"w\">{padding}</w:document>"),
        )]);
        assert!(bomb.len() < 64 * 1024, "the archive itself is small");
        assert_eq!(markdown(&bomb), Err(DocxError::TooLarge));
    }

    /// A Word package with its own style and list definitions and one web link `rId3` to `url`.
    fn word_with(styles: &str, levels: &str, url: &str, body: &str) -> Vec<u8> {
        let relationships = format!(
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering\" Target=\"numbering.xml\"/><Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"{url}\" TargetMode=\"External\"/></Relationships>"
        );
        package(&[
            ("word/_rels/document.xml.rels", &relationships),
            (
                "word/styles.xml",
                &format!("<w:styles {W}>{styles}</w:styles>"),
            ),
            (
                "word/numbering.xml",
                &format!(
                    "<w:numbering {W}><w:abstractNum w:abstractNumId=\"7\">{levels}</w:abstractNum><w:num w:numId=\"1\"><w:abstractNumId w:val=\"7\"/></w:num></w:numbering>"
                ),
            ),
            (
                "word/document.xml",
                &format!("<w:document {W}><w:body>{body}</w:body></w:document>"),
            ),
        ])
    }

    /// The first level of a list: its first number, how it is written and its text.
    fn level(start: &str, format: &str, text: &str) -> String {
        format!(
            "<w:lvl w:ilvl=\"0\"><w:start w:val=\"{start}\"/><w:numFmt w:val=\"{format}\"/><w:lvlText w:val=\"{text}\"/></w:lvl>"
        )
    }

    fn listed(text: &str) -> String {
        paragraph(
            "<w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr>",
            &run("", text),
        )
    }

    #[test]
    fn a_list_number_longer_than_a_policy_is_refused_before_it_is_written() {
        // Four million letters M per paragraph, ten thousand times, from a few kilobytes.
        let roman = word_with(
            "",
            &level("4000000000", "upperRoman", "%1."),
            "https://example.test",
            &listed("Step").repeat(10_000),
        );
        assert!(roman.len() < 8 * 1024, "{} bytes", roman.len());
        assert_eq!(markdown(&roman), Err(DocxError::TooLarge));
        // A level text repeating its number reads the same way.
        let repeated = word_with(
            "",
            &level("1", "decimal", &"%1".repeat(20_000)),
            "https://example.test",
            &listed("Step"),
        );
        assert_eq!(markdown(&repeated), Err(DocxError::TooLarge));
    }

    #[test]
    fn a_long_link_address_written_again_and_again_is_refused() {
        let url = format!("https://example.test/{}", "a".repeat(1_000_000));
        let linked = paragraph(
            "",
            &format!(
                "<w:hyperlink r:id=\"rId3\">{}</w:hyperlink>",
                run("", "here")
            ),
        );
        let document = word_with("", "", &url, &linked.repeat(100));
        assert_eq!(markdown(&document), Err(DocxError::TooLarge));
        let short = word_with("", "", "https://example.test/a", &linked.repeat(2));
        assert_eq!(
            markdown(&short).expect("markdown"),
            "[here](https://example.test/a)\n\n[here](https://example.test/a)"
        );
    }

    #[test]
    fn a_table_padded_past_what_a_policy_holds_is_refused() {
        let wide = format!("<w:tr>{}</w:tr>", "<w:tc></w:tc>".repeat(5_000));
        let rows = "<w:tr></w:tr>".repeat(5_000);
        let document = word_with(
            "",
            "",
            "https://example.test",
            &format!("<w:tbl>{wide}{rows}</w:tbl>"),
        );
        assert_eq!(markdown(&document), Err(DocxError::TooLarge));
    }

    #[test]
    fn files_that_are_not_word_documents_are_refused() {
        assert_eq!(markdown(b"not a zip").err(), Some(DocxError::Invalid));
        let no_document = package(&[("word/other.xml", "<x/>")]);
        assert_eq!(markdown(&no_document).err(), Some(DocxError::Invalid));
        let not_xml = package(&[("word/document.xml", "<w:document></x:other>")]);
        assert_eq!(markdown(&not_xml).err(), Some(DocxError::Invalid));
    }
}
