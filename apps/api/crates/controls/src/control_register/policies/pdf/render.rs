//! Lays policy documents out on A4 pages and writes them as one PDF, in the bundled faces of
//! [`super::faces`]. A character no face carries prints as U+FFFD and is reported with the file.

use std::{collections::BTreeMap, io::Write, sync::Arc};

use flate2::{Compression, write::ZlibEncoder};
use open_compliance_core::workspace_logo::PrintLogo;
use pdf_writer::{
    Content, Filter, Name, Pdf, Rect, Ref, Str, TextStr,
    types::{CidFontType, FontFlags, TextRenderingMode},
};
use unicode_segmentation::UnicodeSegmentation;

use super::super::pictures::{Picture, Pictures, Reference};
use super::{
    Rendered, direction,
    faces::{
        FACES, Fonts, Outlines, RenderError, SYNTHETIC_BOLD, Subsets, identity, missing_characters,
    },
    line_break,
    markdown::{self, Block, Cell, Span, Style},
};
use crate::document_files::words::{ENGLISH, words};

const FONT_KEYS: [&[u8]; FACES] = [
    b"F0", b"F1", b"F2", b"F3", b"F4", b"F5", b"F6", b"F7", b"F8", b"F9", b"F10",
];
const LOGO_KEY: &[u8] = b"L0";

// Page geometry in PDF points: A4 with 20 mm margins and the footer 10 mm above the bottom edge.
pub(crate) const PAGE_WIDTH: f32 = 595.28;
pub(crate) const PAGE_HEIGHT: f32 = 841.89;
pub(crate) const MARGIN: f32 = 56.69;
/// Points in one CSS pixel.
const POINTS_PER_CSS_PIXEL: f32 = 0.75;
const FOOTER_BASELINE: f32 = 28.35;
const TOP: f32 = PAGE_HEIGHT - MARGIN;
const BOTTOM: f32 = MARGIN;
const CONTENT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;

const TITLE_SIZE: f32 = 20.0;
const HEADING_SIZES: [f32; 6] = [16.0, 13.5, 12.0, 11.0, 10.5, 10.5];
const BODY_SIZE: f32 = 10.5;
const TABLE_SIZE: f32 = 9.5;
const CODE_SIZE: f32 = 9.5;
const FOOTER_SIZE: f32 = 8.5;
const LEADING: f32 = 1.4;
const INDENT: f32 = 18.0;
const MARKER_GAP: f32 = 5.0;
const CELL_PADDING: f32 = 4.0;
/// The most of the text width a column takes that is as wide as its longest word.
const WORD_COLUMN_MAX: f32 = 0.2;
/// Room beside the longest word of such a column, so that it does not look cut at the line.
const WORD_COLUMN_ROOM: f32 = 5.0;
const PARAGRAPH_GAP: f32 = 6.0;
const ITEM_GAP: f32 = 2.0;
const FACT_GAP: f32 = 12.0;
/// The space above and under a heading, as shares of its size.
const HEADING_GAP_ABOVE: f32 = 0.8;
const HEADING_GAP_BELOW: f32 = 0.3;
/// The longest paragraph, in lines, that moves to a new page with the heading over it and the table under it.
const TABLE_INTRODUCTION_LINES: usize = 6;

/// The box the workspace's logo fits in, and how far its top edge sits below the page's: it
/// stands in the top margin, above the first line, flush with the right edge of the text.
const LOGO_MAX_WIDTH: f32 = 120.0;
const LOGO_MAX_HEIGHT: f32 = 28.0;
const LOGO_TOP_INSET: f32 = 20.0;

const TEXT_GRAY: f32 = 0.0;
const MUTED_GRAY: f32 = 0.4;
const QUOTE_GRAY: f32 = 0.3;
const RULE_GRAY: f32 = 0.75;
const HEADER_FILL_GRAY: f32 = 0.93;

/// One policy as printed: its title, the facts of its revision, its Markdown text, and the line
/// each of its pages carries at the foot.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::control_register::policies) struct Document {
    pub(in crate::control_register::policies) title: String,
    pub(in crate::control_register::policies) facts: Vec<(&'static str, String)>,
    pub(in crate::control_register::policies) content: String,
    /// The pictures the text names. One that is not among them prints as its description.
    pub(in crate::control_register::policies) pictures: Pictures,
    pub(in crate::control_register::policies) footer: String,
    /// Whether the text's links print their addresses beside them.
    pub(in crate::control_register::policies) link_addresses: bool,
}

impl Document {
    /// Whether the bundled faces carry every character of the document.
    fn is_shown(&self) -> Result<bool, RenderError> {
        let facts = self.facts.iter().map(|(_, value)| value);
        for text in [&self.title, &self.content, &self.footer]
            .into_iter()
            .chain(facts)
        {
            if !missing_characters(text)?.is_empty() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub(crate) enum Op {
    Text {
        style: Style,
        size: f32,
        x: f32,
        y: f32,
        gray: f32,
        text: String,
    },
    Line {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
    },
    Fill {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    },
    /// The workspace's logo handed to [`write`], with its lower left corner at `x`, `y`.
    Logo {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    },
    /// A picture of the text, with its lower left corner at `x`, `y`.
    Picture {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        digest: String,
        picture: Arc<Picture>,
    },
}

/// Where `logo` stands on the first page of a document: in the top margin, at the right.
pub(crate) fn letterhead(logo: &PrintLogo) -> Op {
    let (pixels_wide, pixels_high) = (logo.width().max(1) as f32, logo.height().max(1) as f32);
    // Never printed above 144 pixels to the inch, so a small picture stays sharp.
    let scale = (LOGO_MAX_WIDTH / pixels_wide)
        .min(LOGO_MAX_HEIGHT / pixels_high)
        .min(0.5);
    let (width, height) = (pixels_wide * scale, pixels_high * scale);
    Op::Logo {
        x: PAGE_WIDTH - MARGIN - width,
        y: PAGE_HEIGHT - LOGO_TOP_INSET - height,
        width,
        height,
    }
}

#[derive(Clone)]
struct Piece {
    style: Style,
    text: String,
    width: f32,
}

#[derive(Default)]
struct Line {
    pieces: Vec<Piece>,
    width: f32,
    /// The paragraph runs from right to left.
    is_right_to_left: bool,
    /// Room to the left of the line: a right-to-left paragraph stands at the right edge.
    indent: f32,
}

impl Line {
    fn push(&mut self, piece: Piece) {
        self.width += piece.width;
        match self.pieces.last_mut() {
            Some(last) if last.style == piece.style => {
                last.text.push_str(&piece.text);
                last.width += piece.width;
            }
            _ => self.pieces.push(piece),
        }
    }

    /// The pieces from left to right as they are drawn, each of one style.
    fn drawn(&self, fonts: &Fonts, size: f32) -> Vec<Piece> {
        let text: String = self.pieces.iter().map(|piece| &*piece.text).collect();
        if !direction::is_mixed(&text) {
            return self.pieces.clone();
        }
        let mut drawn = Vec::new();
        for stretch in direction::stretches(&text, Some(self.is_right_to_left)) {
            let mut end = 0;
            let mut parts: Vec<Piece> = self
                .pieces
                .iter()
                .filter_map(|piece| {
                    let start = end;
                    end += piece.text.len();
                    let range = start.max(stretch.range.start)..end.min(stretch.range.end);
                    let part = text.get(range).filter(|part| !part.is_empty())?;
                    let text = direction::directed(part, stretch.is_right_to_left);
                    Some(Piece {
                        style: piece.style,
                        width: fonts.get(piece.style).width(&text, size),
                        text,
                    })
                })
                .collect();
            if stretch.is_right_to_left {
                parts.reverse();
            }
            drawn.extend(parts);
        }
        drawn
    }
}

enum Token<'t> {
    Word(&'t str),
    Space(&'t str),
    Break,
}

/// Splits text at spaces and line breaks, and where Chinese, Japanese and Thai, which are written
/// without spaces, may break. A no-break space stays inside its word.
fn tokens(text: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut start = 0;
    let mut in_space = false;
    for (index, character) in text.char_indices() {
        let breaks = character == '\n';
        let space = !breaks && character.is_whitespace() && character != '\u{00A0}';
        if (breaks || space != in_space) && index > start {
            let piece = &text[start..index];
            if in_space {
                tokens.push(Token::Space(piece));
            } else {
                tokens.extend(line_break::parts(piece).into_iter().map(Token::Word));
            }
            start = index;
        }
        if breaks {
            tokens.push(Token::Break);
            start = index + character.len_utf8();
            in_space = false;
        } else {
            in_space = space;
        }
    }
    if start < text.len() {
        let piece = &text[start..];
        if in_space {
            tokens.push(Token::Space(piece));
        } else {
            tokens.extend(line_break::parts(piece).into_iter().map(Token::Word));
        }
    }
    tokens
}

/// Fills lines no wider than `max` with the spans' words, breaking a word only when it is wider
/// than a whole line. Always returns at least one line.
fn wrap(fonts: &Fonts, spans: &[Span], size: f32, max: f32) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut line = Line::default();
    let mut pending: Vec<Piece> = Vec::new();
    for span in spans {
        let font = fonts.get(span.style);
        for token in tokens(&span.text) {
            match token {
                Token::Break => {
                    lines.push(std::mem::take(&mut line));
                    pending.clear();
                }
                Token::Space(text) => {
                    if !line.pieces.is_empty() {
                        pending.push(Piece {
                            style: span.style,
                            text: " ".repeat(text.chars().count()),
                            width: font.width(" ", size) * text.chars().count() as f32,
                        });
                    }
                }
                Token::Word(text) => {
                    let width = font.width(text, size);
                    let spaces: f32 = pending.iter().map(|piece| piece.width).sum();
                    if line.width + spaces + width <= max {
                        for piece in pending.drain(..) {
                            line.push(piece);
                        }
                    } else if width <= max {
                        if !line.pieces.is_empty() {
                            lines.push(std::mem::take(&mut line));
                        }
                        pending.clear();
                    } else {
                        for piece in pending.drain(..) {
                            line.push(piece);
                        }
                        for character in text.graphemes(true) {
                            let width = font.width(character, size);
                            if line.width + width > max && !line.pieces.is_empty() {
                                lines.push(std::mem::take(&mut line));
                            }
                            line.push(Piece {
                                style: span.style,
                                text: character.to_owned(),
                                width,
                            });
                        }
                        continue;
                    }
                    line.push(Piece {
                        style: span.style,
                        text: text.to_owned(),
                        width,
                    });
                }
            }
        }
    }
    lines.push(line);
    let text: String = spans.iter().map(|span| &*span.text).collect();
    if direction::is_right_to_left(&text) {
        for line in &mut lines {
            line.is_right_to_left = true;
            line.indent = (max - line.width).max(0.0);
        }
    }
    lines
}

/// Lines of `text` that start at the left edge in every script: a title, or the value of a fact.
fn wrap_left(fonts: &Fonts, style: Style, text: &str, size: f32, max: f32) -> Vec<Line> {
    let mut lines = wrap(fonts, &plain(style, text), size, max);
    for line in &mut lines {
        line.indent = 0.0;
    }
    lines
}

fn plain(style: Style, text: &str) -> Vec<Span> {
    vec![Span {
        style,
        text: text.to_owned(),
    }]
}

/// One line of plain text in a box, for a writer that places it itself.
pub(crate) struct BoxLine {
    pub(crate) width: f32,
    /// The paragraph runs from right to left, so it stands at the right edge.
    pub(crate) is_right_to_left: bool,
    /// Its parts from left to right, each with its distance from the line's start.
    pub(crate) parts: Vec<(f32, String)>,
}

/// The lines plain `text` takes in a box `max` wide. Each paragraph has its own direction.
pub(crate) fn box_lines(fonts: &Fonts, text: &str, size: f32, max: f32) -> Vec<BoxLine> {
    text.split('\n')
        .flat_map(|paragraph| wrap(fonts, &plain(Style::Regular, paragraph), size, max))
        .map(|line| {
            let mut x = 0.0;
            let parts = line
                .drawn(fonts, size)
                .into_iter()
                .map(|piece| {
                    let start = x;
                    x += piece.width;
                    (start, piece.text)
                })
                .collect();
            BoxLine {
                width: line.width,
                is_right_to_left: line.is_right_to_left,
                parts,
            }
        })
        .collect()
}

/// A table's column widths, and its header and rows as wrapped cells.
struct TableLayout {
    widths: Vec<f32>,
    header: Option<Vec<Vec<Line>>>,
    body: Vec<Vec<Vec<Line>>>,
}

impl TableLayout {
    /// Wraps the cells in columns of `widths`. The header is bold already.
    fn new(fonts: &Fonts, widths: Vec<f32>, header: &[Cell], rows: &[Vec<Cell>]) -> Self {
        let cells = |row: &[Cell]| -> Vec<Vec<Line>> {
            widths
                .iter()
                .enumerate()
                .map(|(column, width)| {
                    let spans = row.get(column).map(Vec::as_slice).unwrap_or_default();
                    wrap(
                        fonts,
                        spans,
                        TABLE_SIZE,
                        (width - 2.0 * CELL_PADDING).max(1.0),
                    )
                })
                .collect()
        };
        let header = (!header.is_empty()).then(|| cells(header));
        let body = rows.iter().map(|row| cells(row)).collect();
        Self {
            widths,
            header,
            body,
        }
    }
}

fn bold(spans: &[Span]) -> Vec<Span> {
    spans
        .iter()
        .map(|span| Span {
            style: span.style.bold(),
            text: span.text.clone(),
        })
        .collect()
}

/// The lines of a table row's tallest cell, at least one.
fn line_count(cells: &[Vec<Line>]) -> usize {
    cells.iter().map(Vec::len).max().unwrap_or(1).max(1)
}

fn row_height(cells: &[Vec<Line>]) -> f32 {
    line_count(cells) as f32 * line_height(TABLE_SIZE) + 2.0 * CELL_PADDING
}

fn line_height(size: f32) -> f32 {
    size * LEADING
}

/// The baseline of a line whose box starts at `top`.
fn baseline(top: f32, size: f32) -> f32 {
    top - size - (line_height(size) - size) / 2.0
}

struct Composer<'f> {
    fonts: &'f Fonts,
    pages: Vec<Vec<Op>>,
    y: f32,
    /// The lowest point text may reach.
    bottom: f32,
    pictures: Pictures,
}

impl<'f> Composer<'f> {
    fn new(fonts: &'f Fonts) -> Self {
        Self {
            fonts,
            pages: vec![Vec::new()],
            y: TOP,
            bottom: BOTTOM,
            pictures: Pictures::default(),
        }
    }

    fn page(&mut self) -> &mut Vec<Op> {
        if self.pages.is_empty() {
            self.pages.push(Vec::new());
        }
        let last = self.pages.len() - 1;
        &mut self.pages[last]
    }

    fn new_page(&mut self) {
        self.pages.push(Vec::new());
        self.y = TOP;
    }

    fn at_top(&self) -> bool {
        self.y >= TOP
    }

    /// Starts a new page unless `height` still fits above the bottom margin.
    fn ensure(&mut self, height: f32) {
        if self.y - height < self.bottom && !self.at_top() {
            self.new_page();
        }
    }

    fn gap(&mut self, height: f32) {
        if !self.at_top() {
            self.y -= height;
        }
    }

    fn text(&mut self, line: &Line, x: f32, top: f32, size: f32, gray: f32) {
        let y = baseline(top, size);
        let mut x = x + line.indent;
        let mut ops = Vec::new();
        for piece in line.drawn(self.fonts, size) {
            if !piece.text.trim().is_empty() {
                ops.push(Op::Text {
                    style: piece.style,
                    size,
                    x,
                    y,
                    gray,
                    text: piece.text,
                });
            }
            x += piece.width;
        }
        self.page().extend(ops);
    }

    fn rule(&mut self, x1: f32, x2: f32, y: f32) {
        self.page().push(Op::Line {
            x1,
            y1: y,
            x2,
            y2: y,
        });
    }

    /// Draws wrapped lines one by one, moving to a new page where the next line does not fit.
    fn lines(&mut self, lines: &[Line], x: f32, size: f32, gray: f32) {
        let height = line_height(size);
        for line in lines {
            self.ensure(height);
            let top = self.y;
            self.text(line, x, top, size, gray);
            self.y -= height;
        }
    }

    fn document(&mut self, document: &Document) {
        let title = wrap_left(
            self.fonts,
            Style::Bold,
            &document.title,
            TITLE_SIZE,
            CONTENT_WIDTH,
        );
        self.lines(&title, MARGIN, TITLE_SIZE, TEXT_GRAY);
        self.gap(FACT_GAP);
        self.facts(&document.facts);
        self.gap(FACT_GAP / 2.0);
        self.ensure(FACT_GAP);
        let y = self.y;
        self.rule(MARGIN, MARGIN + CONTENT_WIDTH, y);
        self.y -= FACT_GAP;
        self.pictures = document.pictures.clone();
        let blocks = markdown::blocks_with(
            &document.content,
            &document.pictures,
            document.link_addresses,
        );
        self.blocks(&blocks);
    }

    fn facts(&mut self, facts: &[(&'static str, String)]) {
        let label_width = facts
            .iter()
            .map(|(label, _)| self.fonts.get(Style::Regular).width(label, BODY_SIZE))
            .fold(0.0_f32, f32::max)
            .min(CONTENT_WIDTH / 3.0)
            + FACT_GAP;
        let height = line_height(BODY_SIZE);
        for (label, value) in facts {
            let labels = wrap(
                self.fonts,
                &plain(Style::Regular, label),
                BODY_SIZE,
                label_width - FACT_GAP,
            );
            let values = wrap_left(
                self.fonts,
                Style::Regular,
                value,
                BODY_SIZE,
                CONTENT_WIDTH - label_width,
            );
            for index in 0..labels.len().max(values.len()) {
                self.ensure(height);
                let top = self.y;
                if let Some(line) = labels.get(index) {
                    self.text(line, MARGIN, top, BODY_SIZE, MUTED_GRAY);
                }
                if let Some(line) = values.get(index) {
                    self.text(line, MARGIN + label_width, top, BODY_SIZE, TEXT_GRAY);
                }
                self.y -= height;
            }
        }
    }

    fn blocks(&mut self, blocks: &[Block]) {
        for (index, block) in blocks.iter().enumerate() {
            // The first of several headings in a row answers for the others.
            if index == 0 || !matches!(blocks[index - 1], Block::Heading { .. }) {
                self.keep_with_table(&blocks[index..]);
            }
            self.block(block);
        }
    }

    /// Moves headings to a new page with the table or picture they introduce, and the one short
    /// paragraph between them, when the page has no room for them and the table's first rows. What does not
    /// fit on one page stays where it is.
    fn keep_with_table(&mut self, blocks: &[Block]) {
        let page = TOP - self.bottom;
        let mut needed = 0.0;
        let mut rest = blocks;
        while let [Block::Heading { level, spans }, after @ ..] = rest {
            let (size, lines) = self.heading(*level, spans);
            needed += lines.len() as f32 * line_height(size)
                + size * (HEADING_GAP_ABOVE + HEADING_GAP_BELOW);
            if needed > page {
                return;
            }
            rest = after;
        }
        if rest.len() == blocks.len() {
            return;
        }
        if let [Block::Paragraph { depth, spans, .. }, after @ ..] = rest {
            let width = CONTENT_WIDTH - f32::from(*depth) * INDENT;
            let lines = wrap(self.fonts, spans, BODY_SIZE, width).len();
            if lines > TABLE_INTRODUCTION_LINES {
                return;
            }
            needed += lines as f32 * line_height(BODY_SIZE) + PARAGRAPH_GAP;
            rest = after;
        }
        if let [Block::Picture { depth, picture }, ..] = rest {
            needed += self.picture_size(*depth, picture).1;
            if needed <= page {
                self.ensure(needed);
            }
            return;
        }
        let [
            Block::Table {
                depth,
                header,
                rows,
            },
            ..,
        ] = rest
        else {
            return;
        };
        if let Some(table) = self.table_layout(f32::from(*depth) * INDENT, header, rows) {
            needed += self.first_rows_height(&table);
            if needed <= page {
                self.ensure(needed);
            }
        }
    }

    /// The width and height a picture takes: as the text shows it, but never wider than the text or
    /// taller than a page.
    fn picture_size(&self, depth: u16, picture: &Reference) -> (f32, f32) {
        let width = picture.width as f32 * POINTS_PER_CSS_PIXEL;
        let height = picture.height as f32 * POINTS_PER_CSS_PIXEL;
        let scale = ((CONTENT_WIDTH - f32::from(depth) * INDENT) / width)
            .min((TOP - self.bottom) / height)
            .clamp(0.0, 1.0);
        (width * scale, height * scale)
    }

    /// A heading's size and its wrapped lines.
    fn heading(&self, level: u8, spans: &[Span]) -> (f32, Vec<Line>) {
        let size = HEADING_SIZES[usize::from(level.saturating_sub(1)).min(5)];
        (size, wrap(self.fonts, &bold(spans), size, CONTENT_WIDTH))
    }

    fn block(&mut self, block: &Block) {
        match block {
            Block::Heading { level, spans } => {
                let (size, lines) = self.heading(*level, spans);
                self.gap(size * HEADING_GAP_ABOVE);
                // Keep a heading with the first lines under it.
                self.ensure(lines.len() as f32 * line_height(size) + 2.0 * line_height(BODY_SIZE));
                self.lines(&lines, MARGIN, size, TEXT_GRAY);
                self.y -= size * HEADING_GAP_BELOW;
            }
            Block::Paragraph {
                depth,
                marker,
                quote,
                spans,
            } => {
                let offset = f32::from(*depth) * INDENT;
                let x = MARGIN + offset;
                let gray = if *quote { QUOTE_GRAY } else { TEXT_GRAY };
                let lines = wrap(self.fonts, spans, BODY_SIZE, CONTENT_WIDTH - offset);
                let is_right_to_left = lines.first().is_some_and(|line| line.is_right_to_left);
                // A right-to-left list is indented from the right, where its markers stand.
                let x = if is_right_to_left { MARGIN } else { x };
                if let Some(marker) = marker {
                    self.ensure(line_height(BODY_SIZE));
                    let width = self.fonts.get(Style::Regular).width(marker, BODY_SIZE);
                    let marker = if is_right_to_left {
                        &direction::directed(marker, true)
                    } else {
                        marker
                    };
                    let marker_line = wrap(
                        self.fonts,
                        &plain(Style::Regular, marker),
                        BODY_SIZE,
                        INDENT,
                    );
                    let top = self.y;
                    if let Some(line) = marker_line.first() {
                        let marker_x = if is_right_to_left {
                            MARGIN + CONTENT_WIDTH - offset + MARKER_GAP
                        } else {
                            (x - MARKER_GAP - width).max(MARGIN)
                        };
                        self.text(line, marker_x, top, BODY_SIZE, gray);
                    }
                }
                self.lines(&lines, x, BODY_SIZE, gray);
                self.y -= if *depth > 0 { ITEM_GAP } else { PARAGRAPH_GAP };
            }
            Block::Code { depth, text } => {
                let offset = f32::from(*depth) * INDENT + INDENT / 2.0;
                for source in text.split('\n') {
                    let source = source.replace('\t', "    ");
                    let leading = source.len() - source.trim_start_matches(' ').len();
                    let indent =
                        self.fonts.get(Style::Regular).width(" ", CODE_SIZE) * leading as f32;
                    let lines = wrap(
                        self.fonts,
                        &plain(Style::Regular, source.trim_start_matches(' ')),
                        CODE_SIZE,
                        (CONTENT_WIDTH - offset - indent).max(INDENT),
                    );
                    self.lines(&lines, MARGIN + offset + indent, CODE_SIZE, QUOTE_GRAY);
                }
                self.y -= PARAGRAPH_GAP;
            }
            Block::Table {
                depth,
                header,
                rows,
            } => self.table(f32::from(*depth) * INDENT, header, rows),
            Block::Picture { depth, picture } => {
                let Some(file) = self.pictures.get(&picture.digest).cloned() else {
                    return;
                };
                let (width, height) = self.picture_size(*depth, picture);
                self.ensure(height);
                let y = self.y - height;
                self.page().push(Op::Picture {
                    x: MARGIN + f32::from(*depth) * INDENT,
                    y,
                    width,
                    height,
                    digest: picture.digest.clone(),
                    picture: file,
                });
                self.y = y - PARAGRAPH_GAP;
            }
            Block::Rule => {
                self.ensure(PARAGRAPH_GAP * 2.0);
                let y = self.y - PARAGRAPH_GAP;
                self.rule(MARGIN, MARGIN + CONTENT_WIDTH, y);
                self.y -= PARAGRAPH_GAP * 2.0;
            }
        }
    }

    /// A table's column widths and wrapped cells, or none for a table without columns.
    fn table_layout(
        &self,
        offset: f32,
        header: &[Cell],
        rows: &[Vec<Cell>],
    ) -> Option<TableLayout> {
        let columns = rows
            .iter()
            .map(Vec::len)
            .chain(std::iter::once(header.len()))
            .max()
            .unwrap_or(0);
        if columns == 0 {
            return None;
        }
        let available = CONTENT_WIDTH - offset;
        let header: Vec<Cell> = header.iter().map(|cell| bold(cell)).collect();
        let natural: Vec<f32> = (0..columns)
            .map(|column| {
                std::iter::once(&header)
                    .chain(rows.iter())
                    .filter_map(|row| row.get(column))
                    .map(|cell| {
                        cell.iter()
                            .map(|span| self.fonts.get(span.style).width(&span.text, TABLE_SIZE))
                            .sum::<f32>()
                    })
                    .fold(0.0_f32, f32::max)
                    + 2.0 * CELL_PADDING
            })
            .collect();
        let widths = column_widths(&natural, available);
        Some(TableLayout::new(self.fonts, widths, &header, rows))
    }

    /// The room a table needs to start on a page: its header with the first row under it, or with
    /// that row's first line when the row is taller than a page.
    fn first_rows_height(&self, table: &TableLayout) -> f32 {
        let head = table.header.as_deref().map_or(0.0, row_height);
        let first = table.body.first().map_or(0.0, |row| row_height(row));
        head + if head + first <= TOP - self.bottom {
            first
        } else {
            row_height(&[])
        }
    }

    fn table(&mut self, offset: f32, header: &[Cell], rows: &[Vec<Cell>]) {
        if let Some(table) = self.table_layout(offset, header, rows) {
            self.draw_table(MARGIN + offset, &table);
        }
    }

    fn draw_table(&mut self, x: f32, table: &TableLayout) {
        if let Some(head) = &table.header {
            self.ensure(self.first_rows_height(table));
            self.row(x, &table.widths, head, true, None);
        }
        for row in &table.body {
            self.row(x, &table.widths, row, false, table.header.as_deref());
        }
        self.y -= PARAGRAPH_GAP;
    }

    /// Draws one table row, splitting it line by line across pages when it is taller than the
    /// room left, and repeating the header on each page the table continues on.
    fn row(
        &mut self,
        x: f32,
        widths: &[f32],
        cells: &[Vec<Line>],
        header: bool,
        repeat: Option<&[Vec<Line>]>,
    ) {
        let height = line_height(TABLE_SIZE);
        let total = line_count(cells);
        let fresh = ((TOP - self.bottom - 2.0 * CELL_PADDING) / height).floor() as usize;
        let repeat = repeat.filter(|head| line_count(head) * 2 <= fresh);
        let fresh_under_header =
            ((TOP - self.bottom - repeat.map_or(0.0, row_height) - 2.0 * CELL_PADDING) / height)
                .floor()
                .max(0.0) as usize;
        let mut start = 0;
        let mut moved = false;
        while start < total {
            let room = ((self.y - self.bottom - 2.0 * CELL_PADDING) / height)
                .floor()
                .max(0.0) as usize;
            let left = total - start;
            // A row that fits on a page under the repeated header moves there whole, once; a longer one splits.
            let short_row_would_split =
                !moved && start == 0 && room < left && left <= fresh_under_header;
            if (room == 0 || short_row_would_split) && !self.at_top() {
                self.new_page();
                moved = true;
                if let Some(head) = repeat {
                    self.row(x, widths, head, true, None);
                }
                continue;
            }
            let take = left.min(room.max(1));
            let row_height = take as f32 * height + 2.0 * CELL_PADDING;
            let top = self.y;
            let width: f32 = widths.iter().sum();
            if header {
                self.page().push(Op::Fill {
                    x,
                    y: top - row_height,
                    width,
                    height: row_height,
                });
            }
            let mut cell_x = x;
            for (column, lines) in cells.iter().enumerate() {
                for (index, line) in lines.iter().skip(start).take(take).enumerate() {
                    let line_top = top - CELL_PADDING - index as f32 * height;
                    self.text(line, cell_x + CELL_PADDING, line_top, TABLE_SIZE, TEXT_GRAY);
                }
                cell_x += widths[column];
            }
            self.rule(x, x + width, top);
            self.rule(x, x + width, top - row_height);
            let mut edge = x;
            let mut edges = vec![edge];
            for column_width in widths {
                edge += column_width;
                edges.push(edge);
            }
            for edge in edges {
                self.page().push(Op::Line {
                    x1: edge,
                    y1: top,
                    x2: edge,
                    y2: top - row_height,
                });
            }
            self.y -= row_height;
            start += take;
        }
    }
}

/// Lays `blocks` out from `y` on the last of `pages`, between the page margins and never below
/// `bottom`, adding pages as they fill. Returns where the next line starts. For a document that
/// lays the rest of its pages out itself.
pub(crate) fn flow(
    fonts: &Fonts,
    pages: &mut Vec<Vec<Op>>,
    y: f32,
    bottom: f32,
    blocks: &[Block],
) -> f32 {
    let mut composer = Composer {
        fonts,
        pages: std::mem::take(pages),
        y,
        bottom,
        pictures: Pictures::default(),
    };
    composer.blocks(blocks);
    *pages = composer.pages;
    composer.y
}

/// A table of plain text whose columns are as wide as their longest word (`None`) or take a share
/// of the width left.
pub(crate) struct PlainTable(TableLayout);

impl PlainTable {
    pub(crate) fn new(
        fonts: &Fonts,
        columns: &[(&str, Option<f32>)],
        rows: &[Vec<String>],
    ) -> Self {
        let longest_word = |column: usize, header: &str| {
            let widest = |style: Style, text: &str| {
                text.split_whitespace()
                    .map(|word| fonts.get(style).width(word, TABLE_SIZE))
                    .fold(0.0_f32, f32::max)
            };
            rows.iter()
                .filter_map(|row| row.get(column))
                .map(|text| widest(Style::Regular, text))
                .fold(widest(Style::Bold, header), f32::max)
        };
        let words: Vec<Option<f32>> = columns
            .iter()
            .enumerate()
            .map(|(column, (header, share))| {
                share.is_none().then(|| {
                    (longest_word(column, header) + 2.0 * CELL_PADDING + WORD_COLUMN_ROOM)
                        .min(CONTENT_WIDTH * WORD_COLUMN_MAX)
                })
            })
            .collect();
        let left = CONTENT_WIDTH - words.iter().flatten().sum::<f32>();
        let shares: f32 = columns.iter().filter_map(|(_, share)| *share).sum();
        let widths = columns
            .iter()
            .zip(&words)
            .map(|((_, share), word)| word.unwrap_or(left * share.unwrap_or(0.0) / shares))
            .collect();
        let header: Vec<Cell> = columns
            .iter()
            .map(|(header, _)| plain(Style::Bold, header))
            .collect();
        let rows: Vec<Vec<Cell>> = rows
            .iter()
            .map(|row| row.iter().map(|text| plain(Style::Regular, text)).collect())
            .collect();
        Self(TableLayout::new(fonts, widths, &header, &rows))
    }

    /// The room the table needs to start on a page that ends at `bottom`.
    pub(crate) fn start_height(&self, fonts: &Fonts, bottom: f32) -> f32 {
        Composer {
            bottom,
            ..Composer::new(fonts)
        }
        .first_rows_height(&self.0)
    }

    /// Lays the table out as [`flow`] does its blocks.
    pub(crate) fn flow(&self, fonts: &Fonts, pages: &mut Vec<Vec<Op>>, y: f32, bottom: f32) -> f32 {
        let mut composer = Composer {
            fonts,
            pages: std::mem::take(pages),
            y,
            bottom,
            pictures: Pictures::default(),
        };
        composer.draw_table(MARGIN, &self.0);
        *pages = composer.pages;
        composer.y
    }
}

/// Gives each column its natural width when it is no wider than an equal share of what is left,
/// shares the rest among the wider columns by their natural widths, and spreads any width left
/// over evenly.
fn column_widths(natural: &[f32], available: f32) -> Vec<f32> {
    let mut widths = vec![0.0; natural.len()];
    let mut open: Vec<usize> = (0..natural.len()).collect();
    let mut left = available;
    while !open.is_empty() {
        let share = left / open.len() as f32;
        let (narrow, wide): (Vec<usize>, Vec<usize>) =
            open.iter().partition(|&&column| natural[column] <= share);
        if narrow.is_empty() {
            let total: f32 = wide.iter().map(|&column| natural[column]).sum();
            for &column in &wide {
                widths[column] = if total > 0.0 {
                    left * natural[column] / total
                } else {
                    left / wide.len() as f32
                };
            }
            return widths;
        }
        for &column in &narrow {
            widths[column] = natural[column];
            left -= natural[column];
        }
        open = wide;
    }
    let extra = left.max(0.0) / natural.len().max(1) as f32;
    for width in &mut widths {
        *width += extra;
    }
    widths
}

fn deflate(data: &[u8]) -> Result<Vec<u8>, RenderError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).map_err(|_| RenderError)?;
    encoder.finish().map_err(|_| RenderError)
}

fn footer(fonts: &Fonts, text: &str, page: usize, pages: usize) -> Vec<Op> {
    let number = format!("Page {page} of {pages}");
    let regular = fonts.get(Style::Regular);
    let number_width = regular.width(&number, FOOTER_SIZE);
    let room = CONTENT_WIDTH - number_width - FACT_GAP;
    let mut label = text.to_owned();
    if regular.width(&label, FOOTER_SIZE) > room {
        let ellipsis = "\u{2026}";
        while !label.is_empty()
            && regular.width(&label, FOOTER_SIZE) + regular.width(ellipsis, FOOTER_SIZE) > room
        {
            let cut = label.grapheme_indices(true).next_back();
            label.truncate(cut.map_or(0, |(index, _)| index));
        }
        label = format!("{}{ellipsis}", label.trim_end());
    }
    vec![
        Op::Text {
            style: Style::Regular,
            size: FOOTER_SIZE,
            x: MARGIN,
            y: FOOTER_BASELINE,
            gray: MUTED_GRAY,
            text: label,
        },
        Op::Text {
            style: Style::Regular,
            size: FOOTER_SIZE,
            x: MARGIN + CONTENT_WIDTH - number_width,
            y: FOOTER_BASELINE,
            gray: MUTED_GRAY,
            text: number,
        },
    ]
}

/// The documents as one PDF titled `title`, each from a new page with its own page numbers. With
/// the workspace's `logo` every document's first page carries it in the top margin; without one the
/// file is the same as it ever was. A document with characters no face carries says so among its
/// facts.
pub(in crate::control_register::policies) fn render(
    title: &str,
    documents: &[Document],
    logo: Option<&PrintLogo>,
) -> Result<Rendered, RenderError> {
    let file = render_once(title, documents, logo)?;
    if file.missing.is_empty() {
        return Ok(file);
    }
    let documents = documents
        .iter()
        .map(|document| {
            let mut document = document.clone();
            if !document.is_shown()? {
                document
                    .facts
                    .push(("Note", words(ENGLISH).missing_characters.clone()));
            }
            Ok(document)
        })
        .collect::<Result<Vec<_>, RenderError>>()?;
    render_once(title, &documents, logo)
}

fn render_once(
    title: &str,
    documents: &[Document],
    logo: Option<&PrintLogo>,
) -> Result<Rendered, RenderError> {
    let fonts = Fonts::load()?;
    let mut pages = Vec::new();
    for document in documents {
        let mut composer = Composer::new(fonts);
        composer.document(document);
        let count = composer.pages.len();
        for (index, mut page) in composer.pages.into_iter().enumerate() {
            if let (0, Some(logo)) = (index, logo) {
                page.push(letterhead(logo));
            }
            page.extend(footer(fonts, &document.footer, index + 1, count));
            pages.push(page);
        }
    }
    write(fonts, title, &pages, logo)
}

/// Writes the pages as a PDF. `logo` is the picture every [`Op::Logo`] places; it is embedded
/// once, as the server's own pixels, and only when a page places it.
pub(crate) fn write(
    fonts: &Fonts,
    title: &str,
    pages: &[Vec<Op>],
    logo: Option<&PrintLogo>,
) -> Result<Rendered, RenderError> {
    let mut subsets = Subsets::default();
    let mut placed_logo = false;
    // Each picture is embedded once, however often the pages show it.
    let mut placed: BTreeMap<&str, &Picture> = BTreeMap::new();
    let mut contents = Vec::with_capacity(pages.len());
    for page in pages {
        let mut content = Content::new();
        for op in page {
            match op {
                Op::Text {
                    style,
                    size,
                    x,
                    y,
                    gray,
                    text,
                } => {
                    content.begin_text();
                    content.set_fill_gray(*gray);
                    content.set_text_matrix([1.0, 0.0, 0.0, 1.0, *x, *y]);
                    for run in subsets.encode(fonts.get(*style), text) {
                        content.set_font(Name(FONT_KEYS[run.face]), *size);
                        if run.rise != 0.0 {
                            content.set_rise(run.rise * size);
                        }
                        if run.is_bold_drawn {
                            content.set_stroke_gray(*gray);
                            content.set_line_width(*size * SYNTHETIC_BOLD);
                            content.set_text_rendering_mode(TextRenderingMode::FillStroke);
                        }
                        match run.parts.as_slice() {
                            [(0.0, codes)] => {
                                content.show(Str(codes));
                            }
                            parts => {
                                let mut operator = content.show_positioned();
                                let mut items = operator.items();
                                for (left, codes) in parts {
                                    if *left != 0.0 {
                                        items.adjust(*left);
                                    }
                                    items.show(Str(codes));
                                }
                            }
                        }
                        if run.rise != 0.0 {
                            content.set_rise(0.0);
                        }
                        if run.is_bold_drawn {
                            content.set_text_rendering_mode(TextRenderingMode::Fill);
                        }
                    }
                    content.end_text();
                }
                Op::Line { x1, y1, x2, y2 } => {
                    content.set_stroke_gray(RULE_GRAY);
                    content.set_line_width(0.5);
                    content.move_to(*x1, *y1);
                    content.line_to(*x2, *y2);
                    content.stroke();
                }
                Op::Fill {
                    x,
                    y,
                    width,
                    height,
                } => {
                    content.set_fill_gray(HEADER_FILL_GRAY);
                    content.rect(*x, *y, *width, *height);
                    content.fill_nonzero();
                }
                Op::Logo {
                    x,
                    y,
                    width,
                    height,
                } => {
                    if logo.is_some() {
                        placed_logo = true;
                        content.save_state();
                        content.transform([*width, 0.0, 0.0, *height, *x, *y]);
                        content.x_object(Name(LOGO_KEY));
                        content.restore_state();
                    }
                }
                Op::Picture {
                    x,
                    y,
                    width,
                    height,
                    digest,
                    picture,
                } => {
                    placed.insert(digest, picture);
                    content.save_state();
                    content.transform([*width, 0.0, 0.0, *height, *x, *y]);
                    content.x_object(Name(digest.as_bytes()));
                    content.restore_state();
                }
            }
        }
        contents.push(deflate(&content.finish())?);
    }

    let mut next = Ref::new(1);
    let catalog = next.bump();
    let tree = next.bump();
    let info = next.bump();
    let page_refs: Vec<(Ref, Ref)> = pages.iter().map(|_| (next.bump(), next.bump())).collect();
    let font_refs: Vec<Option<[Ref; 5]>> = (0..FACES)
        .map(|face| {
            subsets.uses(face).then(|| {
                [
                    next.bump(),
                    next.bump(),
                    next.bump(),
                    next.bump(),
                    next.bump(),
                ]
            })
        })
        .collect();

    let logo_refs = logo
        .filter(|_| placed_logo)
        .map(|logo| (logo, next.bump(), next.bump()));
    let placed: BTreeMap<&str, (&Picture, Ref)> = placed
        .into_iter()
        .map(|(digest, picture)| (digest, (picture, next.bump())))
        .collect();

    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(tree);
    pdf.pages(tree)
        .kids(page_refs.iter().map(|(page, _)| *page))
        .count(i32::try_from(page_refs.len()).unwrap_or(i32::MAX));
    pdf.document_info(info).title(TextStr(title));
    for (((page_ref, content_ref), content), ops) in page_refs.iter().zip(&contents).zip(pages) {
        {
            let mut page = pdf.page(*page_ref);
            page.media_box(Rect::new(0.0, 0.0, PAGE_WIDTH, PAGE_HEIGHT))
                .parent(tree)
                .contents(*content_ref);
            let mut resources = page.resources();
            let mut font_dict = resources.fonts();
            for (face, refs) in font_refs.iter().enumerate() {
                if let Some(refs) = refs {
                    font_dict.pair(Name(FONT_KEYS[face]), refs[0]);
                }
            }
            drop(font_dict);
            let shown: BTreeMap<&str, Ref> = ops
                .iter()
                .filter_map(|op| match op {
                    Op::Picture { digest, .. } => placed
                        .get(digest.as_str())
                        .map(|(_, at)| (digest.as_str(), *at)),
                    _ => None,
                })
                .collect();
            if logo_refs.is_some() || !shown.is_empty() {
                let mut objects = resources.x_objects();
                if let Some((_, picture, _)) = logo_refs {
                    objects.pair(Name(LOGO_KEY), picture);
                }
                for (digest, picture) in shown {
                    objects.pair(Name(digest.as_bytes()), picture);
                }
            }
        }
        pdf.stream(*content_ref, content)
            .filter(Filter::FlateDecode);
    }

    for (face, refs) in font_refs.iter().enumerate() {
        let Some([type0, cid, descriptor, cmap_ref, file]) = *refs else {
            continue;
        };
        let embedded = subsets.embed(face)?;
        let base = Name(embedded.base_font.as_bytes());
        let is_cff = matches!(embedded.outlines, Outlines::Cff);

        pdf.type0_font(type0)
            .base_font(Name(embedded.type0_name().as_bytes()))
            .encoding_predefined(Name(b"Identity-H"))
            .descendant_font(cid)
            .to_unicode(cmap_ref);
        {
            let mut cid_font = pdf.cid_font(cid);
            cid_font
                .subtype(if is_cff {
                    CidFontType::Type0
                } else {
                    CidFontType::Type2
                })
                .base_font(base)
                .system_info(identity())
                .font_descriptor(descriptor)
                .default_width(0.0);
            if !is_cff {
                cid_font.cid_to_gid_map_predefined(Name(b"Identity"));
            }
            cid_font
                .widths()
                .consecutive(0, embedded.widths.iter().copied());
        }
        let [left, bottom, right, top] = embedded.bbox;
        {
            let mut font_descriptor = pdf.font_descriptor(descriptor);
            font_descriptor
                .name(base)
                .flags(FontFlags::from_bits_truncate(embedded.flags))
                .bbox(Rect::new(left, bottom, right, top))
                .italic_angle(embedded.italic_angle)
                .ascent(embedded.ascent)
                .descent(embedded.descent)
                .cap_height(embedded.cap_height)
                .stem_v(embedded.stem_v);
            if is_cff {
                font_descriptor.font_file3(file);
            } else {
                font_descriptor.font_file2(file);
            }
        }
        pdf.cmap(cmap_ref, &embedded.to_unicode);

        let compressed = deflate(&embedded.font_file)?;
        let mut stream = pdf.stream(file, &compressed);
        stream.filter(Filter::FlateDecode);
        if is_cff {
            stream.pair(Name(b"Subtype"), Name(b"CIDFontType0C"));
        } else {
            stream.pair(
                Name(b"Length1"),
                i32::try_from(embedded.font_file.len()).unwrap_or(i32::MAX),
            );
        }
    }
    for (picture, at) in placed.values() {
        // A JPEG file stands in a PDF as it is; a PNG is written as its pixels.
        let pixels = picture.decode().ok_or(RenderError)?;
        let (width, height) = (
            i32::try_from(pixels.width()).map_err(|_| RenderError)?,
            i32::try_from(pixels.height()).map_err(|_| RenderError)?,
        );
        let written;
        let (data, filter) = if picture.is_jpeg() {
            (picture.bytes(), Filter::DctDecode)
        } else {
            written = deflate(&pixels)?;
            (written.as_slice(), Filter::FlateDecode)
        };
        let mut image = pdf.image_xobject(*at, data);
        image.filter(filter);
        image.width(width).height(height).bits_per_component(8);
        image.color_space().device_rgb();
    }

    if let Some((logo, picture, opacity)) = logo_refs {
        let (width, height) = (
            i32::try_from(logo.width()).map_err(|_| RenderError)?,
            i32::try_from(logo.height()).map_err(|_| RenderError)?,
        );
        let mut colour = Vec::with_capacity(logo.rgba().len() / 4 * 3);
        let mut alpha = Vec::with_capacity(logo.rgba().len() / 4);
        for pixel in logo.rgba().chunks_exact(4) {
            colour.extend_from_slice(&pixel[..3]);
            alpha.push(pixel[3]);
        }
        let see_through = alpha.iter().any(|&value| value != u8::MAX);
        let colour = deflate(&colour)?;
        let mut image = pdf.image_xobject(picture, &colour);
        image.filter(Filter::FlateDecode);
        image.width(width).height(height).bits_per_component(8);
        image.color_space().device_rgb();
        if see_through {
            image.s_mask(opacity);
        }
        drop(image);
        if see_through {
            let alpha = deflate(&alpha)?;
            let mut mask = pdf.image_xobject(opacity, &alpha);
            mask.filter(Filter::FlateDecode);
            mask.width(width).height(height).bits_per_component(8);
            mask.color_space().device_gray();
        }
    }
    Ok(Rendered {
        bytes: pdf.finish(),
        missing: subsets.into_missing(),
    })
}
