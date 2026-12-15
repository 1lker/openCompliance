//! Reads a policy's Markdown into the blocks a PDF page lays out: headings, paragraphs, list items,
//! tables, code and rules, each with its runs of plain, bold and italic text. A link keeps its text
//! and, when the address says more than the text, the address after it in brackets, so a printed
//! copy loses nothing. Raw HTML stays as the text it is.

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Style {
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
pub(super) struct Span {
    pub(super) style: Style,
    pub(super) text: String,
}

pub(super) type Cell = Vec<Span>;

#[derive(Debug, PartialEq)]
pub(super) enum Block {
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
}

#[derive(Default)]
struct TableBuilder {
    header: Vec<Cell>,
    rows: Vec<Vec<Cell>>,
    row: Vec<Cell>,
}

#[derive(Default)]
struct Builder {
    blocks: Vec<Block>,
    spans: Vec<Span>,
    bold: u32,
    italic: u32,
    /// Each open link's address and where its text starts in `spans`.
    links: Vec<(String, usize)>,
    /// Each open list: the next number of a numbered list, or none for bullets.
    lists: Vec<Option<u64>>,
    /// The open item's bullet or number, until its first paragraph takes it.
    marker: Option<String>,
    quotes: u16,
    heading: Option<u8>,
    table: Option<TableBuilder>,
    code: Option<String>,
}

pub(super) fn blocks(markdown: &str) -> Vec<Block> {
    let mut builder = Builder::default();
    for event in Parser::new_ext(markdown, Options::ENABLE_TABLES) {
        builder.event(event);
    }
    builder.flush();
    builder.blocks
}

impl Builder {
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

    fn event(&mut self, event: Event<'_>) {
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
            Event::SoftBreak => self.text(" "),
            Event::HardBreak => self.text("\n"),
            Event::Rule => {
                self.flush();
                self.blocks.push(Block::Rule);
            }
            Event::TaskListMarker(done) => self.text(if done { "[x] " } else { "[ ] " }),
        }
    }

    fn start(&mut self, tag: Tag<'_>) {
        match tag {
            Tag::Paragraph | Tag::HtmlBlock => self.flush(),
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
            Tag::Image { .. } => self.links.push((String::new(), self.spans_len())),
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
                    if !address.is_empty() && !address.starts_with('#') && text.trim() != shown {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(spans: &[Span]) -> String {
        spans.iter().map(|span| span.text.as_str()).collect()
    }

    #[test]
    fn headings_paragraphs_and_emphasis_keep_their_styles() {
        let blocks = blocks("# Access control\n\nStaff **must** use *single sign-on* today.\n");
        assert_eq!(
            blocks[0],
            Block::Heading {
                level: 1,
                spans: vec![Span {
                    style: Style::Regular,
                    text: "Access control".to_owned()
                }]
            }
        );
        let Block::Paragraph { spans, marker, .. } = &blocks[1] else {
            panic!("expected a paragraph, got {:?}", blocks[1]);
        };
        assert!(marker.is_none());
        let styles: Vec<_> = spans.iter().map(|span| span.style).collect();
        assert_eq!(
            styles,
            [
                Style::Regular,
                Style::Bold,
                Style::Regular,
                Style::Italic,
                Style::Regular
            ]
        );
        assert_eq!(plain(spans), "Staff must use single sign-on today.");
    }

    #[test]
    fn list_items_carry_bullets_numbers_and_nesting() {
        let blocks = blocks("1. First\n2. Second\n   - Nested\n\n- Loose\n");
        let items: Vec<_> = blocks
            .iter()
            .map(|block| match block {
                Block::Paragraph {
                    depth,
                    marker,
                    spans,
                    ..
                } => (*depth, marker.clone(), plain(spans)),
                other => panic!("expected list items, got {other:?}"),
            })
            .collect();
        assert_eq!(
            items,
            [
                (1, Some("1.".to_owned()), "First".to_owned()),
                (1, Some("2.".to_owned()), "Second".to_owned()),
                (2, Some("\u{2022}".to_owned()), "Nested".to_owned()),
                (1, Some("\u{2022}".to_owned()), "Loose".to_owned()),
            ]
        );
    }

    #[test]
    fn tables_keep_header_and_rows_cell_by_cell() {
        let blocks =
            blocks("| Role | Duty |\n| --- | --- |\n| Owner | **Approve** |\n| Staff | Read |\n");
        let Block::Table { header, rows, .. } = &blocks[0] else {
            panic!("expected a table, got {:?}", blocks[0]);
        };
        let header: Vec<_> = header.iter().map(|cell| plain(cell)).collect();
        assert_eq!(header, ["Role", "Duty"]);
        let rows: Vec<Vec<_>> = rows
            .iter()
            .map(|row| row.iter().map(|cell| plain(cell)).collect())
            .collect();
        assert_eq!(rows, [["Owner", "Approve"], ["Staff", "Read"]]);
    }

    #[test]
    fn links_print_their_address_unless_the_text_is_the_address() {
        let blocks = blocks(
            "See [the handbook](https://example.test/handbook), <https://example.test/a> and [mail](mailto:security@example.test).\n",
        );
        let Block::Paragraph { spans, .. } = &blocks[0] else {
            panic!("expected a paragraph");
        };
        assert_eq!(
            plain(spans),
            "See the handbook (https://example.test/handbook), https://example.test/a and mail (mailto:security@example.test)."
        );
    }

    #[test]
    fn placeholders_and_html_stay_as_text() {
        let blocks = blocks("Owner: [Company name]<br>\n\n```\nkeep  spacing\n```\n\n---\n");
        let Block::Paragraph { spans, .. } = &blocks[0] else {
            panic!("expected a paragraph");
        };
        assert_eq!(plain(spans), "Owner: [Company name]<br>");
        assert_eq!(
            blocks[1],
            Block::Code {
                depth: 0,
                text: "keep  spacing".to_owned()
            }
        );
        assert_eq!(blocks[2], Block::Rule);
    }
}
