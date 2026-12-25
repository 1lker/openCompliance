//! Reads the Markdown of a policy, or of another written document, into the blocks a file lays out: headings, paragraphs, list items,
//! tables, code and rules, each with its runs of plain, bold and italic text. A link keeps its text
//! and, when the address says more than the text, the address after it in brackets, so a printed
//! copy loses nothing. Raw HTML stays as the text it is.
//!
//! The text reads as the policy screens show it: a single line break stays a line break, and a
//! numbered section title on a line of its own (`1. Purpose`, `4.2 Access reviews`) is a heading.

use super::super::pictures::{Pictures, Reference};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Style {
    Regular,
    Bold,
    Italic,
    BoldItalic,
}

impl Style {
    fn of(bold: bool, italic: bool) -> Self {
        match (bold, italic) {
            (false, false) => Self::Regular,
            (true, false) => Self::Bold,
            (false, true) => Self::Italic,
            (true, true) => Self::BoldItalic,
        }
    }

    pub(super) fn index(self) -> usize {
        match self {
            Self::Regular => 0,
            Self::Bold => 1,
            Self::Italic => 2,
            Self::BoldItalic => 3,
        }
    }

    pub(super) fn bold(self) -> Self {
        match self {
            Self::Regular | Self::Bold => Self::Bold,
            Self::Italic | Self::BoldItalic => Self::BoldItalic,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Span {
    pub(crate) style: Style,
    pub(crate) text: String,
}

pub(crate) type Cell = Vec<Span>;

#[derive(Debug, PartialEq)]
pub(crate) enum Block {
    Heading {
        level: u8,
        spans: Vec<Span>,
    },
    /// A paragraph, or a list item's text with its bullet or number. `depth` counts the lists and
    /// quotes it sits in.
    Paragraph {
        depth: u16,
        marker: Option<String>,
        quote: bool,
        spans: Vec<Span>,
    },
    Code {
        depth: u16,
        text: String,
    },
    Table {
        depth: u16,
        header: Vec<Cell>,
        rows: Vec<Vec<Cell>>,
    },
    Rule,
    /// A picture kept with the text. Any other image is the text of its description.
    Picture {
        depth: u16,
        picture: Reference,
    },
}

#[derive(Default)]
struct TableBuilder {
    header: Vec<Cell>,
    rows: Vec<Vec<Cell>>,
    row: Vec<Cell>,
}

#[derive(Default)]
struct Builder<'p> {
    pictures: Option<&'p Pictures>,
    /// How many images the text being read is the description of, when the outermost is a picture
    /// kept with the text.
    in_picture: usize,
    blocks: Vec<Block>,
    spans: Vec<Span>,
    bold: u32,
    italic: u32,
    /// Each open link's address and where its text starts in `spans`.
    links: Vec<(String, usize)>,
    /// Whether a link leaves its text only.
    omits_addresses: bool,
    /// Each open list: the next number of a numbered list, or none for bullets.
    lists: Vec<Option<u64>>,
    /// The open item's bullet or number, until its first paragraph takes it.
    marker: Option<String>,
    quotes: u16,
    heading: Option<u8>,
    table: Option<TableBuilder>,
    code: Option<String>,
}

/// Most characters a numbered section title may have, as the policy screens count them.
const NUMBERED_TITLE_MAX: usize = 80;

fn blank(line: Option<&&str>) -> bool {
    line.is_none_or(|line| line.trim().is_empty())
}

/// A line that opens or closes a fenced code block: up to three spaces, then three or more
/// backticks or tildes.
fn fence(line: &str) -> Option<(char, usize)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    let rest = &line[indent..];
    let mark = rest
        .chars()
        .next()
        .filter(|mark| matches!(mark, '`' | '~'))?;
    let run = rest
        .chars()
        .take_while(|character| *character == mark)
        .count();
    (indent <= 3 && run >= 3).then_some((mark, run))
}

fn fenced_lines(lines: &[&str]) -> Vec<bool> {
    let mut open: Option<(char, usize)> = None;
    lines
        .iter()
        .map(|line| {
            let found = fence(line);
            match (open, found) {
                (Some((mark, run)), Some((closing, length)))
                    if closing == mark && length >= run =>
                {
                    open = None;
                }
                (Some(_), _) => {}
                (None, Some(found)) => open = Some(found),
                (None, None) => return false,
            }
            true
        })
        .collect()
}

/// The section number at the start of `line` (`1`, `2.3`, up to five parts of one or two
/// digits), whether a dot follows it, and the rest of the line after the blanks that end it.
fn section_number(line: &str) -> Option<(usize, bool, &str)> {
    let bytes = line.as_bytes();
    let mut at = 0;
    let mut parts = 0;
    loop {
        let digits = bytes[at..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(1..=2).contains(&digits) {
            return None;
        }
        at += digits;
        parts += 1;
        let more = parts < 5
            && bytes.get(at) == Some(&b'.')
            && bytes.get(at + 1).is_some_and(u8::is_ascii_digit);
        if !more {
            break;
        }
        at += 1;
    }
    let dot = bytes.get(at) == Some(&b'.');
    if dot {
        at += 1;
    }
    let rest = &line[at..];
    let after = rest.trim_start_matches([' ', '\t']);
    (after.len() < rest.len()).then_some((parts, dot, after))
}

/// A numbered line that stands alone between empty lines with a dot after its first number: one
/// item of a loosely written numbered list.
fn loose_item(lines: &[&str], at: usize) -> bool {
    let line = lines[at].trim_start();
    let dotted_first = line
        .find(|character: char| !character.is_ascii_digit())
        .is_some_and(|end| (1..=2).contains(&end) && line[end..].starts_with('.'));
    section_number(line).is_some()
        && dotted_first
        && blank(at.checked_sub(1).and_then(|before| lines.get(before)))
        && blank(lines.get(at + 1))
}

/// The heading level of a numbered section title: a line between empty lines that starts with a
/// section number with a dot in it, is short, does not end like a sentence and is not one item of
/// a loosely written numbered list.
fn numbered_title(lines: &[&str], index: usize) -> Option<usize> {
    let line = lines[index].trim();
    if !blank(index.checked_sub(1).and_then(|before| lines.get(before)))
        || !blank(lines.get(index + 1))
        || line.chars().count() > NUMBERED_TITLE_MAX
        || line.ends_with(['.', ';', ':', ','])
    {
        return None;
    }
    let (parts, dot, rest) = section_number(line)?;
    if rest.is_empty() || (parts == 1 && !dot) {
        return None;
    }
    let nearest = |forward: bool| {
        let mut at = index;
        loop {
            at = if forward { at + 1 } else { at.checked_sub(1)? };
            if !blank(lines.get(at)) {
                return Some(at);
            }
            if at >= lines.len() {
                return None;
            }
        }
    };
    let loose = |at: Option<usize>| at.is_some_and(|at| loose_item(lines, at));
    if loose(nearest(false)) || loose(nearest(true)) {
        return None;
    }
    Some(parts.min(6))
}

/// `markdown` with every numbered section title written as a heading of its depth.
pub(in crate::control_register::policies) fn with_numbered_titles(markdown: &str) -> String {
    let lines: Vec<&str> = markdown.split('\n').collect();
    let fenced = fenced_lines(&lines);
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| match numbered_title(&lines, index) {
            Some(level) if !fenced[index] => format!("{} {}", "#".repeat(level), line.trim()),
            _ => (*line).to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn blocks(markdown: &str) -> Vec<Block> {
    read(markdown, Builder::default())
}

/// The blocks of `markdown` with those of its pictures that `pictures` holds. Without
/// `link_addresses` each link is its text alone, as the policy screens show it: for readers outside
/// the workspace, who should not learn where an internal link leads.
pub(super) fn blocks_with(markdown: &str, pictures: &Pictures, link_addresses: bool) -> Vec<Block> {
    let builder = Builder {
        pictures: Some(pictures),
        omits_addresses: !link_addresses,
        ..Builder::default()
    };
    read(markdown, builder)
}

fn read(markdown: &str, mut builder: Builder<'_>) -> Vec<Block> {
    let markdown = with_numbered_titles(markdown);
    for event in Parser::new_ext(&markdown, Options::ENABLE_TABLES) {
        builder.event(event);
    }
    builder.flush();
    builder.blocks
}

impl Builder<'_> {
    fn depth(&self) -> u16 {
        u16::try_from(self.lists.len())
            .unwrap_or(u16::MAX)
            .saturating_add(self.quotes)
    }

    fn text(&mut self, text: &str) {
        if let Some(code) = self.code.as_mut() {
            code.push_str(text);
            return;
        }
        let style = Style::of(self.bold > 0, self.italic > 0);
        match self.spans.last_mut() {
            Some(last) if last.style == style => last.text.push_str(text),
            _ => self.spans.push(Span {
                style,
                text: text.to_owned(),
            }),
        }
    }

    /// Ends the paragraph being read, if any.
    fn flush(&mut self) {
        if self.table.is_some() || self.heading.is_some() {
            return;
        }
        if self.spans.is_empty() && self.marker.is_none() {
            return;
        }
        let spans = std::mem::take(&mut self.spans);
        self.blocks.push(Block::Paragraph {
            depth: self.depth(),
            marker: self.marker.take(),
            quote: self.quotes > 0,
            spans,
        });
    }

    /// The picture kept with the text that an image shows here. A heading and a table cell hold text
    /// only.
    fn picture(&self, address: &str) -> Option<Reference> {
        let pictures = self.pictures?;
        if self.table.is_some() || self.heading.is_some() {
            return None;
        }
        Reference::parse(address).filter(|picture| pictures.contains(&picture.digest))
    }

    fn event(&mut self, event: Event<'_>) {
        if self.in_picture > 0 {
            match event {
                Event::Start(Tag::Image { .. }) => self.in_picture += 1,
                Event::End(TagEnd::Image) => self.in_picture -= 1,
                _ => {}
            }
            return;
        }
        match event {
            Event::Start(tag) => self.start(tag),
            Event::End(tag) => self.end(tag),
            Event::Text(text)
            | Event::Code(text)
            | Event::Html(text)
            | Event::InlineHtml(text)
            | Event::InlineMath(text)
            | Event::DisplayMath(text) => self.text(&text),
            Event::FootnoteReference(label) => self.text(&format!("[^{label}]")),
            Event::SoftBreak | Event::HardBreak => self.text("\n"),
            Event::Rule => {
                self.flush();
                self.blocks.push(Block::Rule);
            }
            Event::TaskListMarker(done) => self.text(if done { "[x] " } else { "[ ] " }),
        }
    }

    fn start(&mut self, tag: Tag<'_>) {
        match tag {
            // The first paragraph of a loose list item carries the item's marker, so only text read before it ends a
            // paragraph here.
            Tag::Paragraph | Tag::HtmlBlock if !self.spans.is_empty() => self.flush(),
            Tag::Heading { level, .. } => {
                self.flush();
                self.heading = Some(heading_level(level));
            }
            Tag::BlockQuote(_) => {
                self.flush();
                self.quotes = self.quotes.saturating_add(1);
            }
            Tag::CodeBlock(_) => {
                self.flush();
                self.code = Some(String::new());
            }
            Tag::List(start) => {
                self.flush();
                self.lists.push(start);
            }
            Tag::Item => {
                self.flush();
                self.marker = Some(match self.lists.last_mut() {
                    Some(Some(number)) => {
                        let marker = format!("{number}.");
                        *number = number.saturating_add(1);
                        marker
                    }
                    _ => "\u{2022}".to_owned(),
                });
            }
            Tag::Table(_) => {
                self.flush();
                self.table = Some(TableBuilder::default());
            }
            Tag::TableHead | Tag::TableRow => {
                if let Some(table) = self.table.as_mut() {
                    table.row.clear();
                }
            }
            Tag::TableCell => self.spans.clear(),
            Tag::Emphasis => self.italic = self.italic.saturating_add(1),
            Tag::Strong => self.bold = self.bold.saturating_add(1),
            Tag::Link { dest_url, .. } => self.links.push((dest_url.to_string(), self.spans_len())),
            Tag::Image { dest_url, .. } => {
                let Some(picture) = self.picture(&dest_url) else {
                    self.links.push((String::new(), self.spans_len()));
                    return;
                };
                // The text before it is a paragraph; a list item that starts with it keeps its marker.
                self.flush();
                self.in_picture = 1;
                self.blocks.push(Block::Picture {
                    depth: self.depth(),
                    picture,
                });
            }
            _ => {}
        }
    }

    fn end(&mut self, tag: TagEnd) {
        match tag {
            TagEnd::Paragraph | TagEnd::HtmlBlock => self.flush(),
            TagEnd::Heading(_) => {
                let level = self.heading.take().unwrap_or(1);
                let spans = std::mem::take(&mut self.spans);
                self.blocks.push(Block::Heading { level, spans });
            }
            TagEnd::BlockQuote(_) => {
                self.flush();
                self.quotes = self.quotes.saturating_sub(1);
            }
            TagEnd::CodeBlock => {
                if let Some(code) = self.code.take() {
                    self.blocks.push(Block::Code {
                        depth: self.depth(),
                        text: code.trim_end_matches('\n').to_owned(),
                    });
                }
            }
            TagEnd::List(_) => {
                self.flush();
                self.lists.pop();
            }
            TagEnd::Item => self.flush(),
            TagEnd::TableCell => {
                let cell = std::mem::take(&mut self.spans);
                if let Some(table) = self.table.as_mut() {
                    table.row.push(cell);
                }
            }
            TagEnd::TableHead => {
                if let Some(table) = self.table.as_mut() {
                    table.header = std::mem::take(&mut table.row);
                }
            }
            TagEnd::TableRow => {
                if let Some(table) = self.table.as_mut() {
                    let row = std::mem::take(&mut table.row);
                    table.rows.push(row);
                }
            }
            TagEnd::Table => {
                if let Some(table) = self.table.take() {
                    self.blocks.push(Block::Table {
                        depth: self.depth(),
                        header: table.header,
                        rows: table.rows,
                    });
                }
            }
            TagEnd::Emphasis => self.italic = self.italic.saturating_sub(1),
            TagEnd::Strong => self.bold = self.bold.saturating_sub(1),
            TagEnd::Link | TagEnd::Image => {
                if let Some((address, start)) = self.links.pop() {
                    let text = self.text_since(start);
                    let shown = address.strip_prefix("mailto:").unwrap_or(&address);
                    if !self.omits_addresses
                        && !address.is_empty()
                        && !address.starts_with('#')
                        && text.trim() != shown
                    {
                        self.text(&format!(" ({address})"));
                    }
                }
            }
            _ => {}
        }
    }

    /// The length of the text read so far in the open paragraph, counted in bytes over all its runs.
    fn spans_len(&self) -> usize {
        self.spans.iter().map(|span| span.text.len()).sum()
    }

    fn text_since(&self, start: usize) -> String {
        let mut seen = 0;
        let mut text = String::new();
        for span in &self.spans {
            let end = seen + span.text.len();
            if end > start {
                let from = start.saturating_sub(seen);
                text.push_str(span.text.get(from..).unwrap_or_default());
            }
            seen = end;
        }
        text
    }
}

fn heading_level(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}
