//! Reads a Word document (.docx) into the Markdown a policy is written in: headings from the
//! heading and title styles (with their section numbers), bulleted and numbered lists, bold and
//! italic runs, tables as pipe tables, and web and mail links. Pictures, text boxes, deleted text
//! and field codes are left out.
//!
//! The file is untrusted. Only the parts the text needs are opened, none may unpack to more than
//! an import request may carry, and a document type declaration is refused, so no entity a file
//! declares is ever expanded.

use std::{
    collections::HashMap,
    io::{Cursor, Read},
};

use quick_xml::{
    Reader, XmlVersion,
    events::{BytesRef, BytesStart, Event},
};

use crate::limits;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DocxError {
    /// Not a Word document this reader can read.
    Invalid,
    /// A part unpacks to more than an import request may carry.
    TooLarge,
}

/// Most bytes one part of the document may unpack to: what the import request itself may carry.
const PART_BYTES_MAX: u64 = limits::BODY_LIMIT_2M as u64;
/// Elements whose content is not text of the policy: deleted text, field codes, pictures, text
/// boxes, embedded objects and earlier formatting kept by tracked changes.
const SKIPPED: [&str; 9] = [
    "del",
    "moveFrom",
    "instrText",
    "drawing",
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

    /// The part's text, or `None` when the package has no readable part of that name.
    fn part(&mut self, name: &str) -> Result<Option<String>, DocxError> {
        let Ok(entry) = self.archive.by_name(name) else {
            return Ok(None);
        };
        if entry.size() > PART_BYTES_MAX {
            return Err(DocxError::TooLarge);
        }
        let mut bytes = Vec::new();
        // The declared size can lie, so the read itself stops one byte past the bound.
        entry
            .take(PART_BYTES_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| DocxError::Invalid)?;
        if bytes.len() as u64 > PART_BYTES_MAX {
            return Err(DocxError::TooLarge);
        }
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

#[derive(Default)]
struct Style {
    name: String,
    based_on: Option<String>,
    outline: Option<u8>,
    num_id: Option<String>,
    level: Option<u8>,
}

#[derive(Default)]
struct Styles(HashMap<String, Style>);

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
                            "numId" => style.num_id = value(),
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
        Ok(Self(styles))
    }

    /// The style and the styles it is based on, nearest first, each once.
    fn chain<'s>(&'s self, id: &str) -> Vec<&'s Style> {
        let mut chain: Vec<&Style> = Vec::new();
        let mut next = self.0.get(id);
        while let Some(style) = next {
            if chain.iter().any(|seen| std::ptr::eq(*seen, style)) {
                break;
            }
            chain.push(style);
            next = style.based_on.as_deref().and_then(|id| self.0.get(id));
        }
        chain
    }

    fn heading(&self, id: &str) -> Option<u8> {
        self.chain(id).into_iter().find_map(|style| {
            if style.name == "title" {
                return Some(1);
            }
            if let Some(level) = style
                .name
                .strip_prefix("heading ")
                .and_then(|level| level.trim().parse::<u8>().ok())
            {
                return Some(level);
            }
            style
                .outline
                .filter(|outline| *outline < 9)
                .map(|outline| outline + 1)
        })
    }

    fn numbering(&self, id: &str) -> Option<(String, u8)> {
        self.chain(id).into_iter().find_map(|style| {
            style
                .num_id
                .clone()
                .map(|num_id| (num_id, style.level.unwrap_or(0)))
        })
    }

    fn name(&self, id: &str) -> Option<&str> {
        self.0.get(id).map(|style| style.name.as_str())
    }
}

struct Level {
    format: String,
    text: String,
    start: u32,
}

#[derive(Default)]
struct Numbering {
    /// Levels of each abstract numbering definition.
    abstracts: HashMap<String, HashMap<u8, Level>>,
    /// The abstract definition each numbering instance uses.
    instances: HashMap<String, String>,
}

impl Numbering {
    fn read(xml: &str) -> Result<Self, DocxError> {
        let mut numbering = Self::default();
        let mut abstract_id: Option<String> = None;
        let mut level: Option<(u8, Level)> = None;
        let mut instance: Option<String> = None;
        read_xml(xml, |event| {
            match &event {
                Event::Start(element) | Event::Empty(element) => {
                    let started = matches!(&event, Event::Start(_));
                    let value = || attribute(element, "val");
                    match element.local_name().as_ref() {
                        "abstractNum" if started => {
                            abstract_id = attribute(element, "abstractNumId");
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
                                level.text = text;
                            }
                        }
                        "start" => {
                            if let (Some((_, level)), Some(start)) =
                                (level.as_mut(), value().and_then(|v| v.parse().ok()))
                            {
                                level.start = start;
                            }
                        }
                        "num" if started => instance = attribute(element, "numId"),
                        "abstractNumId" => {
                            if let (Some(instance), Some(abstract_id)) =
                                (instance.as_ref(), value())
                            {
                                numbering.instances.insert(instance.clone(), abstract_id);
                            }
                        }
                        _ => {}
                    }
                }
                Event::End(element) => match element.local_name().as_ref() {
                    "lvl" => {
                        if let (Some(id), Some((ilvl, done))) = (abstract_id.as_ref(), level.take())
                        {
                            numbering
                                .abstracts
                                .entry(id.clone())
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

    fn levels(&self, num_id: &str) -> Option<&HashMap<u8, Level>> {
        self.abstracts.get(self.instances.get(num_id)?)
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

fn number(value: u32, format: &str) -> String {
    match format {
        "lowerLetter" => letters(value).to_lowercase(),
        "upperLetter" => letters(value),
        "lowerRoman" => roman(value).to_lowercase(),
        "upperRoman" => roman(value),
        _ => value.to_string(),
    }
}

#[derive(Clone, Default, PartialEq)]
struct Segment {
    text: String,
    bold: bool,
    italic: bool,
    link: Option<String>,
}

#[derive(Default)]
struct Paragraph {
    style: Option<String>,
    outline: Option<u8>,
    num_id: Option<String>,
    level: Option<u8>,
    segments: Vec<Segment>,
}

#[derive(Default)]
struct Table {
    rows: Vec<Vec<String>>,
    row: Vec<String>,
    cell: Vec<String>,
}

/// What a numbered paragraph becomes: a Markdown list item, or a paragraph that starts with its
/// number as Word shows it.
enum Marker {
    Bullet,
    Ordered(u32),
    Label(String),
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
/// links keep their address.
fn inline(segments: &[Segment], pipes: bool) -> String {
    let mut merged: Vec<Segment> = Vec::new();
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
    let mut text = String::new();
    for segment in merged {
        let escaped = escape(&segment.text, pipes, segment.link.is_some());
        let core = escaped.trim();
        if core.is_empty() {
            text.push_str(&escaped);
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
        let mut marked = format!("{marker}{core}{marker}");
        if let Some(url) = &segment.link {
            marked = format!("[{marked}]({})", destination(url));
        }
        text.push_str(lead);
        text.push_str(&marked);
        text.push_str(trail);
    }
    text
}

fn plain(segments: &[Segment]) -> String {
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

struct Converter<'a> {
    styles: &'a Styles,
    numbering: &'a Numbering,
    hyperlinks: &'a HashMap<String, String>,
    out: String,
    /// The depth of the list item written last, while the text written last is a list item.
    list_depth: Option<usize>,
    counters: HashMap<String, [u32; 9]>,
    paragraph: Option<Paragraph>,
    tables: Vec<Table>,
    skip: usize,
    paragraph_properties: usize,
    run_properties: bool,
    in_run: bool,
    in_text: bool,
    bold: bool,
    italic: bool,
    links: Vec<Option<String>>,
}

fn on(element: &BytesStart) -> bool {
    attribute(element, "val")
        .is_none_or(|value| !matches!(value.as_str(), "0" | "false" | "off" | "none"))
}

impl Converter<'_> {
    fn event(&mut self, event: Event<'_>) -> Result<(), DocxError> {
        if self.skip > 0 {
            match event {
                Event::Start(_) => self.skip += 1,
                Event::End(_) => self.skip -= 1,
                _ => {}
            }
            return Ok(());
        }
        match &event {
            Event::Start(element) => {
                let local = element.local_name();
                let name = local.as_ref();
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
                        let url = attribute(element, "id")
                            .and_then(|id| self.hyperlinks.get(&id).cloned())
                            .filter(|url| {
                                LINK_SCHEMES
                                    .iter()
                                    .any(|scheme| url.to_ascii_lowercase().starts_with(scheme))
                            });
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
                "p" => self.finish_paragraph(),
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
                        self.finish_table(table);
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
                "numId" => paragraph.num_id = attribute(element, "val"),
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
            text: text.to_owned(),
            bold: self.bold,
            italic: self.italic,
            link: self.links.last().cloned().flatten(),
        };
        match paragraph.segments.last_mut() {
            Some(last)
                if last.bold == segment.bold
                    && last.italic == segment.italic
                    && last.link == segment.link =>
            {
                last.text.push_str(text);
            }
            _ => paragraph.segments.push(segment),
        }
    }

    /// The paragraph's numbering marker, counting it in its list.
    fn marker(&mut self, paragraph: &Paragraph) -> Option<(u8, Marker)> {
        let style = paragraph.style.as_deref();
        let (num_id, level) = match paragraph.num_id.clone() {
            Some(num_id) => (num_id, paragraph.level.unwrap_or(0)),
            None => {
                let (num_id, level) = style.and_then(|style| self.styles.numbering(style))?;
                (num_id, paragraph.level.unwrap_or(level))
            }
        };
        if num_id == "0" {
            return None;
        }
        let numbering = self.numbering;
        let levels = numbering.levels(&num_id)?;
        let level = level.min(8);
        let current = levels.get(&level)?;
        let counters = self.counters.entry(num_id).or_insert([0; 9]);
        let index = usize::from(level);
        counters[index] = if counters[index] == 0 {
            current.start
        } else {
            counters[index] + 1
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
            _ => {
                let mut label = current.text.clone();
                for (position, counter) in counters.iter().enumerate() {
                    let placeholder = format!("%{}", position + 1);
                    if label.contains(&placeholder) {
                        let held = levels.get(&u8::try_from(position).unwrap_or(0));
                        let value = if *counter == 0 {
                            held.map_or(1, |held| held.start)
                        } else {
                            *counter
                        };
                        let format = held.map_or("decimal", |held| held.format.as_str());
                        label = label.replace(&placeholder, &number(value, format));
                    }
                }
                Marker::Label(label)
            }
        };
        Some((level, marker))
    }

    fn finish_paragraph(&mut self) {
        let Some(paragraph) = self.paragraph.take() else {
            return;
        };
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
        let label = match &marker {
            Some((_, Marker::Label(label))) => format!("{} ", escape(label, false, false)),
            Some((_, Marker::Ordered(number))) if heading.is_some() || !self.tables.is_empty() => {
                format!("{number}. ")
            }
            _ => String::new(),
        };
        if let Some(table) = self.tables.last_mut() {
            let text = inline(&paragraph.segments, true).replace('\n', " ");
            let text = text.trim();
            if !text.is_empty() {
                table.cell.push(format!("{label}{text}"));
            }
            return;
        }
        if let Some(level) = heading {
            let text = escape(&plain(&paragraph.segments), false, false);
            if !text.is_empty() {
                let hashes = "#".repeat(usize::from(level.clamp(1, 6)));
                self.block(&format!("{hashes} {label}{text}"));
            }
            return;
        }
        let text = inline(&paragraph.segments, false);
        if text.trim().is_empty() {
            return;
        }
        match marker {
            Some((level, Marker::Bullet)) => self.list_item(level, "-", &text),
            Some((level, Marker::Ordered(number))) => {
                self.list_item(level, &format!("{number}."), &text);
            }
            _ => {
                let lines: Vec<String> = text
                    .split('\n')
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(line_start)
                    .collect();
                let mut joined = lines.join("\n");
                joined.insert_str(0, &label);
                self.block(&joined);
            }
        }
    }

    fn finish_table(&mut self, table: Table) {
        if let Some(outer) = self.tables.last_mut() {
            // A table inside a cell reads as the text of its cells.
            let text = table
                .rows
                .iter()
                .map(|row| row.join(" "))
                .collect::<Vec<_>>()
                .join(" ");
            if !text.trim().is_empty() {
                outer.cell.push(text);
            }
            return;
        }
        let columns = table.rows.iter().map(Vec::len).max().unwrap_or(0);
        if columns == 0 {
            return;
        }
        let mut lines = Vec::with_capacity(table.rows.len() + 1);
        for (index, row) in table.rows.iter().enumerate() {
            let cells: Vec<&str> = (0..columns)
                .map(|column| row.get(column).map_or("", String::as_str))
                .collect();
            lines.push(format!("| {} |", cells.join(" | ")));
            if index == 0 {
                lines.push(format!("|{}|", vec![" --- "; columns].join("|")));
            }
        }
        self.block(&lines.join("\n"));
    }

    fn block(&mut self, text: &str) {
        if !self.out.is_empty() {
            self.out.push_str("\n\n");
        }
        self.out.push_str(text);
        self.list_depth = None;
    }

    fn list_item(&mut self, level: u8, marker: &str, text: &str) {
        // A list never goes more than one level deeper than its item before, so an item never
        // reads as indented code.
        let depth = match self.list_depth {
            Some(last) => usize::from(level).min(last + 1),
            None => 0,
        };
        if self.list_depth.is_some() {
            self.out.push('\n');
        } else if !self.out.is_empty() {
            self.out.push_str("\n\n");
        }
        let text = text
            .split('\n')
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        self.out.push_str(&"    ".repeat(depth));
        self.out.push_str(marker);
        self.out.push(' ');
        self.out.push_str(&text);
        self.list_depth = Some(depth);
    }
}

/// The document's text as Markdown.
pub(super) fn markdown(bytes: &[u8]) -> Result<String, DocxError> {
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
    let hyperlinks: HashMap<String, String> = links
        .iter()
        .filter(|(_, relation)| relation.external && relation.kind.ends_with("/hyperlink"))
        .map(|(id, relation)| (id.clone(), relation.target.clone()))
        .collect();
    let mut converter = Converter {
        styles: &styles,
        numbering: &numbering,
        hyperlinks: &hyperlinks,
        out: String::new(),
        list_depth: None,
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
    Ok(converter.out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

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

    fn word(body: &str) -> Vec<u8> {
        package(&[
            (
                "_rels/.rels",
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
            ),
            (
                "word/_rels/document.xml.rels",
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering\" Target=\"numbering.xml\"/><Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"https://example.test/handbook\" TargetMode=\"External\"/><Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"javascript:alert(1)\" TargetMode=\"External\"/></Relationships>",
            ),
            (
                "word/styles.xml",
                &format!(
                    "<w:styles {W}><w:style w:type=\"paragraph\" w:styleId=\"Title\"><w:name w:val=\"Title\"/></w:style><w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/></w:style><w:style w:type=\"paragraph\" w:styleId=\"Kop2\"><w:name w:val=\"Kop 2\"/><w:basedOn w:val=\"Base2\"/></w:style><w:style w:type=\"paragraph\" w:styleId=\"Base2\"><w:name w:val=\"Base 2\"/><w:pPr><w:outlineLvl w:val=\"1\"/></w:pPr></w:style><w:style w:type=\"paragraph\" w:styleId=\"ListBullet\"><w:name w:val=\"List Bullet\"/><w:pPr><w:numPr><w:numId w:val=\"1\"/></w:numPr></w:pPr></w:style><w:style w:type=\"character\" w:styleId=\"Strong\"><w:name w:val=\"Strong\"/></w:style></w:styles>"
                ),
            ),
            (
                "word/numbering.xml",
                &format!(
                    "<w:numbering {W}><w:abstractNum w:abstractNumId=\"10\"><w:lvl w:ilvl=\"0\"><w:numFmt w:val=\"bullet\"/><w:lvlText w:val=\"•\"/></w:lvl><w:lvl w:ilvl=\"1\"><w:numFmt w:val=\"bullet\"/><w:lvlText w:val=\"o\"/></w:lvl></w:abstractNum><w:abstractNum w:abstractNumId=\"20\"><w:lvl w:ilvl=\"0\"><w:start w:val=\"1\"/><w:numFmt w:val=\"decimal\"/><w:lvlText w:val=\"%1.\"/></w:lvl><w:lvl w:ilvl=\"1\"><w:start w:val=\"1\"/><w:numFmt w:val=\"decimal\"/><w:lvlText w:val=\"%1.%2\"/></w:lvl><w:lvl w:ilvl=\"2\"><w:start w:val=\"1\"/><w:numFmt w:val=\"lowerLetter\"/><w:lvlText w:val=\"%3)\"/></w:lvl></w:abstractNum><w:num w:numId=\"1\"><w:abstractNumId w:val=\"10\"/></w:num><w:num w:numId=\"2\"><w:abstractNumId w:val=\"20\"/></w:num></w:numbering>"
                ),
            ),
            (
                "word/document.xml",
                &format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:document {W}><w:body>{body}</w:body></w:document>"
                ),
            ),
        ])
    }

    fn paragraph(properties: &str, runs: &str) -> String {
        format!("<w:p><w:pPr>{properties}</w:pPr>{runs}</w:p>")
    }

    fn run(properties: &str, text: &str) -> String {
        format!("<w:r><w:rPr>{properties}</w:rPr><w:t xml:space=\"preserve\">{text}</w:t></w:r>")
    }

    #[test]
    fn headings_lists_emphasis_tables_and_links_become_markdown() {
        let body = [
            paragraph("<w:pStyle w:val=\"Title\"/>", &run("", "Bilgi Güvenliği Politikası")),
            paragraph("<w:pStyle w:val=\"Heading1\"/>", &run("<w:b/>", "Purpose")),
            paragraph(
                "",
                &[
                    run("", "Staff "),
                    run("<w:b/>", "must "),
                    run("<w:b w:val=\"0\"/>", "use "),
                    run("<w:i/>", "single sign-on"),
                    run("<w:rStyle w:val=\"Strong\"/>", " always"),
                    run("", " for systems_like *this* &amp; that &lt;tag&gt;."),
                ]
                .concat(),
            ),
            paragraph("<w:pStyle w:val=\"ListBullet\"/>", &run("", "First point")),
            paragraph("<w:numPr><w:ilvl w:val=\"1\"/><w:numId w:val=\"1\"/></w:numPr>", &run("", "Nested point")),
            paragraph("<w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"2\"/></w:numPr>", &run("", "Numbered one")),
            paragraph("<w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"2\"/></w:numPr>", &run("", "Numbered two")),
            paragraph("<w:pStyle w:val=\"Kop2\"/><w:numPr><w:ilvl w:val=\"1\"/><w:numId w:val=\"2\"/></w:numPr>", &run("", "Scope")),
            paragraph("<w:numPr><w:ilvl w:val=\"2\"/><w:numId w:val=\"2\"/></w:numPr>", &run("", "Lettered")),
            format!(
                "<w:tbl><w:tr><w:tc>{}</w:tc><w:tc>{}</w:tc></w:tr><w:tr><w:tc>{}</w:tc><w:tc>{}{}</w:tc></w:tr></w:tbl>",
                paragraph("", &run("", "Role")),
                paragraph("", &run("", "Duty")),
                paragraph("", &run("", "Owner")),
                paragraph("", &run("<w:b/>", "Approve | sign")),
                paragraph("", &run("", "yearly")),
            ),
            paragraph(
                "",
                &format!(
                    "{}<w:hyperlink r:id=\"rId3\">{}</w:hyperlink>{}<w:hyperlink r:id=\"rId4\">{}</w:hyperlink>",
                    run("", "See "),
                    run("", "the handbook"),
                    run("", " or "),
                    run("", "this"),
                ),
            ),
            paragraph("", "<w:r><w:t>Kept</w:t></w:r><w:del><w:r><w:delText>Deleted</w:delText></w:r></w:del><w:r><w:fldChar/><w:instrText>HYPERLINK x</w:instrText><w:tab/><w:t>text</w:t><w:br/><w:t># not a heading</w:t></w:r>"),
        ]
        .concat();
        let markdown = markdown(&word(&body)).expect("markdown");
        assert_eq!(
            markdown,
            [
                "# Bilgi Güvenliği Politikası",
                "",
                "# Purpose",
                "",
                "Staff **must** use *single sign-on* **always** for systems\\_like \\*this\\* & that \\<tag>.",
                "",
                "- First point",
                "    - Nested point",
                "1. Numbered one",
                "2. Numbered two",
                "",
                "## 2.1 Scope",
                "",
                "a) Lettered",
                "",
                "| Role | Duty |",
                "| --- | --- |",
                "| Owner | **Approve \\| sign** yearly |",
                "",
                "See [the handbook](https://example.test/handbook) or this",
                "",
                "Kept text",
                "\\# not a heading",
            ]
            .join("\n")
        );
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

    #[test]
    fn files_that_are_not_word_documents_are_refused() {
        assert_eq!(markdown(b"not a zip").err(), Some(DocxError::Invalid));
        let no_document = package(&[("word/other.xml", "<x/>")]);
        assert_eq!(markdown(&no_document).err(), Some(DocxError::Invalid));
        let not_xml = package(&[("word/document.xml", "<w:document></x:other>")]);
        assert_eq!(markdown(&not_xml).err(), Some(DocxError::Invalid));
    }
}
