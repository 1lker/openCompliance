//! Lays policy documents out on A4 pages and writes them as one PDF. Each face of the bundled
//! Roboto (OFL, see `fonts/NOTICE.txt`) that a file uses is embedded as a subset with a ToUnicode
//! map, so every character the faces carry prints offline and can be searched and copied. The
//! common arrows and check marks the faces lack print as plain text; any other character they do
//! not carry prints as U+FFFD.

use std::{borrow::Cow, collections::BTreeMap, io::Write};

use flate2::{Compression, write::ZlibEncoder};
use pdf_writer::{
    Content, Filter, Name, Pdf, Rect, Ref, Str, TextStr,
    types::{CidFontType, FontFlags, SystemInfo, UnicodeCmap},
};
use sha2::{Digest, Sha256};
use subsetter::GlyphRemapper;
use ttf_parser::{Face, GlyphId};

use super::markdown::{self, Block, Cell, Span, Style};

const FONT_FILES: [&[u8]; 4] = [
    include_bytes!("fonts/Roboto-Regular.ttf"),
    include_bytes!("fonts/Roboto-Bold.ttf"),
    include_bytes!("fonts/Roboto-Italic.ttf"),
    include_bytes!("fonts/Roboto-BoldItalic.ttf"),
];
const FONT_NAMES: [&str; 4] = [
    "Roboto-Regular",
    "Roboto-Bold",
    "Roboto-Italic",
    "Roboto-BoldItalic",
];
const FONT_KEYS: [&[u8]; 4] = [b"F0", b"F1", b"F2", b"F3"];
const REPLACEMENT: char = '\u{FFFD}';

// Page geometry in PDF points: A4 with 20 mm margins and the footer 10 mm above the bottom edge.
pub(crate) const PAGE_WIDTH: f32 = 595.28;
pub(crate) const PAGE_HEIGHT: f32 = 841.89;
const MARGIN: f32 = 56.69;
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
const PARAGRAPH_GAP: f32 = 6.0;
const ITEM_GAP: f32 = 2.0;
const FACT_GAP: f32 = 12.0;

const TEXT_GRAY: f32 = 0.0;
const MUTED_GRAY: f32 = 0.4;
const QUOTE_GRAY: f32 = 0.3;
const RULE_GRAY: f32 = 0.75;
const HEADER_FILL_GRAY: f32 = 0.93;

/// One policy as printed: its title, the facts of its revision, its Markdown text, and the line
/// each of its pages carries at the foot.
pub(in crate::control_register::policies) struct Document {
    pub(in crate::control_register::policies) title: String,
    pub(in crate::control_register::policies) facts: Vec<(&'static str, String)>,
    pub(in crate::control_register::policies) content: String,
    pub(in crate::control_register::policies) footer: String,
}

/// The bundled faces could not be read or cut down; the file is not written.
#[derive(Debug)]
pub struct RenderError;

/// What a PDF needs to embed one bundled face as a subset (ISO 32000-1, 9.6.4 and 9.7): a Type 0
/// font with Identity-H codes over a CIDFontType2 font of these widths and this descriptor, and a
/// ToUnicode map so that its text can be searched and copied.
pub struct EmbeddedFont {
    /// The subset's name, its tag first: `ABCDEF+Roboto-Regular`.
    pub base_font: String,
    /// The width of each code from 0, in thousandths of the font size.
    pub widths: Vec<f32>,
    /// The descriptor's flags (ISO 32000-1, 9.8.2).
    pub flags: u32,
    /// The descriptor's box as left, bottom, right and top, in thousandths of the font size, as
    /// are its ascent, descent and cap height.
    pub bbox: [f32; 4],
    pub italic_angle: f32,
    pub ascent: f32,
    pub descent: f32,
    pub cap_height: f32,
    pub stem_v: f32,
    /// The subset face as a TrueType file, not compressed.
    pub font_file: Vec<u8>,
    /// The ToUnicode CMap.
    pub to_unicode: Vec<u8>,
}

/// One line of text in the bundled regular face, for a PDF another writer adds it to.
pub struct EmbeddedLine {
    /// The text as the two-byte codes of `font`.
    pub codes: Vec<u8>,
    /// How wide the line is at a font size of 1.
    pub width: f32,
    pub font: EmbeddedFont,
}

/// `text` in the bundled regular face, embedded as a subset of only the glyphs it uses. Every
/// character the face carries prints as itself, as in a policy PDF.
pub fn embedded_line(text: &str) -> Result<EmbeddedLine, RenderError> {
    let face = Style::Regular.index();
    let font = Font::load(FONT_FILES[face])?;
    let mut remapper = GlyphRemapper::new();
    let mut to_unicode = BTreeMap::new();
    let codes = encode(&font, &mut remapper, &mut to_unicode, text);
    Ok(EmbeddedLine {
        codes,
        width: font.width(text, 1.0),
        font: embed(&font, face, &remapper, &to_unicode)?,
    })
}

/// The plain text that prints for a character the faces lack: the arrows and check marks a
/// policy uses in its lists and tables.
fn stand_in(character: char) -> Option<&'static str> {
    Some(match character {
        '\u{2192}' => "->",
        '\u{2190}' => "<-",
        '\u{2713}' | '\u{2714}' | '\u{2611}' | '\u{2612}' => "[x]",
        '\u{2610}' => "[ ]",
        '\u{2717}' | '\u{2718}' => "x",
        _ => return None,
    })
}

pub(crate) struct Font<'a> {
    face: Face<'a>,
    scale: f32,
    replacement: u16,
}

impl<'a> Font<'a> {
    fn load(data: &'a [u8]) -> Result<Self, RenderError> {
        let face = Face::parse(data, 0).map_err(|_| RenderError)?;
        let scale = 1.0 / f32::from(face.units_per_em().max(1));
        let replacement = face.glyph_index(REPLACEMENT).map_or(0, |glyph| glyph.0);
        Ok(Self {
            face,
            scale,
            replacement,
        })
    }

    /// `text` as the face prints it: a character the face lacks is written as its stand-in when
    /// it has one.
    fn printable<'t>(&self, text: &'t str) -> Cow<'t, str> {
        let replaced = |character: char| {
            stand_in(character).filter(|_| self.face.glyph_index(character).is_none())
        };
        if !text.chars().any(|character| replaced(character).is_some()) {
            return Cow::Borrowed(text);
        }
        let mut printable = String::with_capacity(text.len());
        for character in text.chars() {
            match replaced(character) {
                Some(stand_in) => printable.push_str(stand_in),
                None => printable.push(character),
            }
        }
        Cow::Owned(printable)
    }

    fn glyph(&self, character: char) -> u16 {
        self.face
            .glyph_index(character)
            .map_or(self.replacement, |glyph| glyph.0)
    }

    fn advance(&self, glyph: u16) -> f32 {
        f32::from(self.face.glyph_hor_advance(GlyphId(glyph)).unwrap_or(0)) * self.scale
    }

    pub(crate) fn width(&self, text: &str, size: f32) -> f32 {
        self.printable(text)
            .chars()
            .filter(|character| !character.is_control())
            .map(|character| self.advance(self.glyph(character)))
            .sum::<f32>()
            * size
    }
}

pub(crate) struct Fonts<'a>([Font<'a>; 4]);

impl Fonts<'static> {
    pub(crate) fn load() -> Result<Self, RenderError> {
        Ok(Self([
            Font::load(FONT_FILES[0])?,
            Font::load(FONT_FILES[1])?,
            Font::load(FONT_FILES[2])?,
            Font::load(FONT_FILES[3])?,
        ]))
    }
}

impl Fonts<'_> {
    pub(crate) fn get(&self, style: Style) -> &Font<'_> {
        &self.0[style.index()]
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
}

enum Token<'t> {
    Word(&'t str),
    Space(&'t str),
    Break,
}

/// Splits text at spaces and line breaks. A no-break space stays inside its word.
fn tokens(text: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut start = 0;
    let mut in_space = false;
    for (index, character) in text.char_indices() {
        let breaks = character == '\n';
        let space = !breaks && character.is_whitespace() && character != '\u{00A0}';
        if (breaks || space != in_space) && index > start {
            let piece = &text[start..index];
            tokens.push(if in_space {
                Token::Space(piece)
            } else {
                Token::Word(piece)
            });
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
        tokens.push(if in_space {
            Token::Space(piece)
        } else {
            Token::Word(piece)
        });
    }
    tokens
}

/// Fills lines no wider than `max` with the spans' words, breaking a word only when it is wider
/// than a whole line. Always returns at least one line.
fn wrap(fonts: &Fonts<'_>, spans: &[Span], size: f32, max: f32) -> Vec<Line> {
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
                        for character in text.chars() {
                            let mut buffer = [0; 4];
                            let character = character.encode_utf8(&mut buffer);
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
    lines
}

fn plain(style: Style, text: &str) -> Vec<Span> {
    vec![Span {
        style,
        text: text.to_owned(),
    }]
}

fn line_height(size: f32) -> f32 {
    size * LEADING
}

/// The baseline of a line whose box starts at `top`.
fn baseline(top: f32, size: f32) -> f32 {
    top - size - (line_height(size) - size) / 2.0
}

struct Composer<'f> {
    fonts: &'f Fonts<'f>,
    pages: Vec<Vec<Op>>,
    y: f32,
}

impl<'f> Composer<'f> {
    fn new(fonts: &'f Fonts<'f>) -> Self {
        Self {
            fonts,
            pages: vec![Vec::new()],
            y: TOP,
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
        if self.y - height < BOTTOM && !self.at_top() {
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
        let mut x = x;
        let mut ops = Vec::new();
        for piece in &line.pieces {
            if !piece.text.trim().is_empty() {
                ops.push(Op::Text {
                    style: piece.style,
                    size,
                    x,
                    y,
                    gray,
                    text: piece.text.clone(),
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
        let title = wrap(
            self.fonts,
            &plain(Style::Bold, &document.title),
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
        let blocks = markdown::blocks(&document.content);
        for block in &blocks {
            self.block(block);
        }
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
            let values = wrap(
                self.fonts,
                &plain(Style::Regular, value),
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

    fn block(&mut self, block: &Block) {
        match block {
            Block::Heading { level, spans } => {
                let size = HEADING_SIZES[usize::from(level.saturating_sub(1)).min(5)];
                let spans: Vec<Span> = spans
                    .iter()
                    .map(|span| Span {
                        style: span.style.bold(),
                        text: span.text.clone(),
                    })
                    .collect();
                let lines = wrap(self.fonts, &spans, size, CONTENT_WIDTH);
                self.gap(size * 0.8);
                // Keep a heading with the first lines under it.
                self.ensure(lines.len() as f32 * line_height(size) + 2.0 * line_height(BODY_SIZE));
                self.lines(&lines, MARGIN, size, TEXT_GRAY);
                self.y -= size * 0.3;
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
                if let Some(marker) = marker {
                    self.ensure(line_height(BODY_SIZE));
                    let width = self.fonts.get(Style::Regular).width(marker, BODY_SIZE);
                    let marker_line = wrap(
                        self.fonts,
                        &plain(Style::Regular, marker),
                        BODY_SIZE,
                        INDENT,
                    );
                    let top = self.y;
                    if let Some(line) = marker_line.first() {
                        self.text(
                            line,
                            (x - MARKER_GAP - width).max(MARGIN),
                            top,
                            BODY_SIZE,
                            gray,
                        );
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
            Block::Rule => {
                self.ensure(PARAGRAPH_GAP * 2.0);
                let y = self.y - PARAGRAPH_GAP;
                self.rule(MARGIN, MARGIN + CONTENT_WIDTH, y);
                self.y -= PARAGRAPH_GAP * 2.0;
            }
        }
    }

    fn table(&mut self, offset: f32, header: &[Cell], rows: &[Vec<Cell>]) {
        let columns = rows
            .iter()
            .map(Vec::len)
            .chain(std::iter::once(header.len()))
            .max()
            .unwrap_or(0);
        if columns == 0 {
            return;
        }
        let available = CONTENT_WIDTH - offset;
        let header: Vec<Cell> = header
            .iter()
            .map(|cell| {
                cell.iter()
                    .map(|span| Span {
                        style: span.style.bold(),
                        text: span.text.clone(),
                    })
                    .collect()
            })
            .collect();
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
        let cells = |row: &[Cell]| -> Vec<Vec<Line>> {
            (0..columns)
                .map(|column| {
                    let spans = row.get(column).map(Vec::as_slice).unwrap_or_default();
                    wrap(
                        self.fonts,
                        spans,
                        TABLE_SIZE,
                        (widths[column] - 2.0 * CELL_PADDING).max(1.0),
                    )
                })
                .collect()
        };
        let header_cells = if header.is_empty() {
            None
        } else {
            Some(cells(&header))
        };
        let body: Vec<Vec<Vec<Line>>> = rows.iter().map(|row| cells(row.as_slice())).collect();
        let x = MARGIN + offset;
        if let Some(head) = &header_cells {
            self.row(x, &widths, head, true, None);
        }
        for row in &body {
            self.row(x, &widths, row, false, header_cells.as_deref());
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
        let total = cells.iter().map(Vec::len).max().unwrap_or(1).max(1);
        let fresh = ((TOP - BOTTOM - 2.0 * CELL_PADDING) / height).floor() as usize;
        let mut start = 0;
        let mut moved = false;
        while start < total {
            let room = ((self.y - BOTTOM - 2.0 * CELL_PADDING) / height)
                .floor()
                .max(0.0) as usize;
            let left = total - start;
            // A row that fits on a page of its own moves there whole, once; a longer one splits.
            let short_row_would_split = !moved && start == 0 && room < left && left <= fresh;
            if (room == 0 || short_row_would_split) && !self.at_top() {
                self.new_page();
                moved = true;
                if let Some(head) = repeat {
                    let head_lines = head.iter().map(Vec::len).max().unwrap_or(1);
                    if head_lines * 2 <= fresh {
                        self.row(x, widths, head, true, None);
                    }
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

/// `text` as the codes `remapper` gives the glyphs that print it, noting in `to_unicode` the
/// character each code prints.
fn encode(
    font: &Font<'_>,
    remapper: &mut GlyphRemapper,
    to_unicode: &mut BTreeMap<u16, char>,
    text: &str,
) -> Vec<u8> {
    let mut codes = Vec::with_capacity(text.len() * 2);
    let printable = font.printable(text);
    for character in printable
        .chars()
        .filter(|character| !character.is_control())
    {
        let glyph = font.glyph(character);
        let code = remapper.remap(glyph);
        codes.extend_from_slice(&code.to_be_bytes());
        let shown = if glyph == font.replacement && character != REPLACEMENT {
            REPLACEMENT
        } else {
            character
        };
        to_unicode.entry(code).or_insert(shown);
    }
    codes
}

fn identity() -> SystemInfo<'static> {
    SystemInfo {
        registry: Str(b"Adobe"),
        ordering: Str(b"Identity"),
        supplement: 0,
    }
}

/// The subset of face `face` that holds the glyphs `remapper` gave codes to.
fn embed(
    font: &Font<'_>,
    face: usize,
    remapper: &GlyphRemapper,
    to_unicode: &BTreeMap<u16, char>,
) -> Result<EmbeddedFont, RenderError> {
    let font_file = subsetter::subset(FONT_FILES[face], 0, remapper).map_err(|_| RenderError)?;
    let units = |value: i16| f32::from(value) * 1000.0 * font.scale;
    let data = &font.face;
    let bbox = data.global_bounding_box();
    let mut flags = FontFlags::NON_SYMBOLIC;
    if data.is_italic() {
        flags |= FontFlags::ITALIC;
    }
    let mut cmap = UnicodeCmap::new(Name(b"Custom"), identity());
    for (code, character) in to_unicode {
        cmap.pair(*code, *character);
    }
    Ok(EmbeddedFont {
        base_font: format!(
            "{}+{}",
            subset_tag(FONT_NAMES[face], remapper),
            FONT_NAMES[face]
        ),
        widths: remapper
            .remapped_gids()
            .map(|glyph| font.advance(glyph) * 1000.0)
            .collect(),
        flags: flags.bits(),
        bbox: [
            units(bbox.x_min),
            units(bbox.y_min),
            units(bbox.x_max),
            units(bbox.y_max),
        ],
        italic_angle: data.italic_angle(),
        ascent: units(data.ascender()),
        descent: units(data.descender()),
        cap_height: units(data.capital_height().unwrap_or(data.ascender())),
        stem_v: 10.0 + 0.244 * (f32::from(data.weight().to_number()) - 50.0),
        font_file,
        to_unicode: cmap.finish().into_vec(),
    })
}

fn deflate(data: &[u8]) -> Result<Vec<u8>, RenderError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).map_err(|_| RenderError)?;
    encoder.finish().map_err(|_| RenderError)
}

/// The six capital letters PDF puts before the name of a subset font, taken from the glyphs it
/// holds so the same text always gives the same file.
fn subset_tag(name: &str, remapper: &GlyphRemapper) -> String {
    let mut hash = Sha256::new();
    hash.update(name.as_bytes());
    for glyph in remapper.remapped_gids() {
        hash.update(glyph.to_be_bytes());
    }
    hash.finalize()
        .iter()
        .take(6)
        .map(|byte| char::from(b'A' + byte % 26))
        .collect()
}

fn footer(fonts: &Fonts<'_>, text: &str, page: usize, pages: usize) -> Vec<Op> {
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
            label.pop();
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

/// Lays out every document, each from a new page with its own page numbers, and writes one PDF
/// titled `title`.
pub(in crate::control_register::policies) fn render(
    title: &str,
    documents: &[Document],
) -> Result<Vec<u8>, RenderError> {
    let fonts = Fonts::load()?;
    let mut pages = Vec::new();
    for document in documents {
        let mut composer = Composer::new(&fonts);
        composer.document(document);
        let count = composer.pages.len();
        for (index, mut page) in composer.pages.into_iter().enumerate() {
            page.extend(footer(&fonts, &document.footer, index + 1, count));
            pages.push(page);
        }
    }
    write(&fonts, title, &pages)
}

pub(crate) fn write(
    fonts: &Fonts<'_>,
    title: &str,
    pages: &[Vec<Op>],
) -> Result<Vec<u8>, RenderError> {
    let mut remappers: [GlyphRemapper; 4] = std::array::from_fn(|_| GlyphRemapper::new());
    let mut to_unicode: [BTreeMap<u16, char>; 4] = Default::default();
    let mut used = [false; 4];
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
                    let face = style.index();
                    used[face] = true;
                    let codes = encode(
                        fonts.get(*style),
                        &mut remappers[face],
                        &mut to_unicode[face],
                        text,
                    );
                    content.begin_text();
                    content.set_fill_gray(*gray);
                    content.set_font(Name(FONT_KEYS[face]), *size);
                    content.set_text_matrix([1.0, 0.0, 0.0, 1.0, *x, *y]);
                    content.show(Str(&codes));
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
            }
        }
        contents.push(deflate(&content.finish())?);
    }

    let mut next = Ref::new(1);
    let catalog = next.bump();
    let tree = next.bump();
    let info = next.bump();
    let page_refs: Vec<(Ref, Ref)> = pages.iter().map(|_| (next.bump(), next.bump())).collect();
    let font_refs: Vec<Option<[Ref; 5]>> = used
        .iter()
        .map(|&used| {
            used.then(|| {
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

    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(tree);
    pdf.pages(tree)
        .kids(page_refs.iter().map(|(page, _)| *page))
        .count(i32::try_from(page_refs.len()).unwrap_or(i32::MAX));
    pdf.document_info(info).title(TextStr(title));
    for ((page_ref, content_ref), content) in page_refs.iter().zip(&contents) {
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
        }
        pdf.stream(*content_ref, content)
            .filter(Filter::FlateDecode);
    }

    for (face, refs) in font_refs.iter().enumerate() {
        let Some([type0, cid, descriptor, cmap_ref, file]) = *refs else {
            continue;
        };
        let embedded = embed(&fonts.0[face], face, &remappers[face], &to_unicode[face])?;
        let base = Name(embedded.base_font.as_bytes());

        pdf.type0_font(type0)
            .base_font(base)
            .encoding_predefined(Name(b"Identity-H"))
            .descendant_font(cid)
            .to_unicode(cmap_ref);
        {
            let mut cid_font = pdf.cid_font(cid);
            cid_font
                .subtype(CidFontType::Type2)
                .base_font(base)
                .system_info(identity())
                .font_descriptor(descriptor)
                .default_width(0.0)
                .cid_to_gid_map_predefined(Name(b"Identity"));
            cid_font
                .widths()
                .consecutive(0, embedded.widths.iter().copied());
        }
        let [left, bottom, right, top] = embedded.bbox;
        pdf.font_descriptor(descriptor)
            .name(base)
            .flags(FontFlags::from_bits_truncate(embedded.flags))
            .bbox(Rect::new(left, bottom, right, top))
            .italic_angle(embedded.italic_angle)
            .ascent(embedded.ascent)
            .descent(embedded.descent)
            .cap_height(embedded.cap_height)
            .stem_v(embedded.stem_v)
            .font_file2(file);
        pdf.cmap(cmap_ref, &embedded.to_unicode);

        let compressed = deflate(&embedded.font_file)?;
        pdf.stream(file, &compressed)
            .filter(Filter::FlateDecode)
            .pair(
                Name(b"Length1"),
                i32::try_from(embedded.font_file.len()).unwrap_or(i32::MAX),
            );
    }
    Ok(pdf.finish())
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, io::Read};

    use flate2::read::ZlibDecoder;

    use super::*;

    enum Token {
        Text(Vec<u8>),
        Name(String),
        Word(String),
    }

    /// Splits PDF content or a CMap into strings, names and other words.
    fn lex(data: &[u8]) -> Vec<Token> {
        let mut tokens = Vec::new();
        let mut index = 0;
        let delimiter = |byte: u8| b"()<>[]{}/%".contains(&byte) || byte.is_ascii_whitespace();
        while index < data.len() {
            let byte = data[index];
            if byte.is_ascii_whitespace() {
                index += 1;
            } else if byte == b'(' {
                let mut depth = 1;
                let mut text = Vec::new();
                index += 1;
                while index < data.len() && depth > 0 {
                    let byte = data[index];
                    match byte {
                        b'\\' => {
                            index += 1;
                            let escaped = data[index];
                            match escaped {
                                b'n' => text.push(b'\n'),
                                b'r' => text.push(b'\r'),
                                b't' => text.push(b'\t'),
                                b'b' => text.push(8),
                                b'f' => text.push(12),
                                b'0'..=b'7' => {
                                    let mut value = 0u32;
                                    let mut digits = 0;
                                    while digits < 3
                                        && index < data.len()
                                        && (b'0'..=b'7').contains(&data[index])
                                    {
                                        value = value * 8 + u32::from(data[index] - b'0');
                                        index += 1;
                                        digits += 1;
                                    }
                                    index -= 1;
                                    text.push(u8::try_from(value & 0xff).unwrap());
                                }
                                other => text.push(other),
                            }
                        }
                        b'(' => {
                            depth += 1;
                            text.push(byte);
                        }
                        b')' => {
                            depth -= 1;
                            if depth > 0 {
                                text.push(byte);
                            }
                        }
                        _ => text.push(byte),
                    }
                    index += 1;
                }
                tokens.push(Token::Text(text));
            } else if byte == b'<' && data.get(index + 1) != Some(&b'<') {
                let end = index + data[index..].iter().position(|&byte| byte == b'>').unwrap();
                let digits: Vec<u8> = data[index + 1..end]
                    .iter()
                    .copied()
                    .filter(|byte| !byte.is_ascii_whitespace())
                    .collect();
                let text = digits
                    .chunks(2)
                    .map(|pair| {
                        let pair = std::str::from_utf8(pair).unwrap();
                        u8::from_str_radix(&format!("{pair:0<2}"), 16).unwrap()
                    })
                    .collect();
                tokens.push(Token::Text(text));
                index = end + 1;
            } else if byte == b'/' {
                let start = index + 1;
                index = start;
                while index < data.len() && !delimiter(data[index]) {
                    index += 1;
                }
                tokens.push(Token::Name(
                    String::from_utf8_lossy(&data[start..index]).into_owned(),
                ));
            } else if delimiter(byte) {
                let width = if data.get(index + 1) == Some(&byte) && (byte == b'<' || byte == b'>')
                {
                    2
                } else {
                    1
                };
                tokens.push(Token::Word(
                    String::from_utf8_lossy(&data[index..index + width]).into_owned(),
                ));
                index += width;
            } else {
                let start = index;
                while index < data.len() && !delimiter(data[index]) {
                    index += 1;
                }
                tokens.push(Token::Word(
                    String::from_utf8_lossy(&data[start..index]).into_owned(),
                ));
            }
        }
        tokens
    }

    fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        haystack
            .get(from..)?
            .windows(needle.len())
            .position(|window| window == needle)
            .map(|position| position + from)
    }

    /// The dictionary and the (decompressed) stream of object `number`.
    fn object(pdf: &[u8], number: u32) -> (Vec<u8>, Option<Vec<u8>>) {
        let start = find(pdf, format!("\n{number} 0 obj").as_bytes(), 0).expect("object") + 1;
        let end = find(pdf, b"endobj", start).expect("endobj");
        let body = &pdf[start..end];
        let Some(stream) = find(body, b"stream\n", 0) else {
            return (body.to_vec(), None);
        };
        let dict = body[..stream].to_vec();
        let data_end = find(body, b"\nendstream", stream).expect("endstream");
        let data = &body[stream + b"stream\n".len()..data_end];
        let data = if find(&dict, b"/FlateDecode", 0).is_some() {
            let mut decoded = Vec::new();
            ZlibDecoder::new(data).read_to_end(&mut decoded).unwrap();
            decoded
        } else {
            data.to_vec()
        };
        (dict, Some(data))
    }

    /// The reference after `/key` in a dictionary.
    fn reference(dict: &[u8], key: &str) -> Option<u32> {
        let tokens = lex(dict);
        tokens
            .iter()
            .enumerate()
            .find_map(|(index, token)| match token {
                Token::Name(name) if name == key => match tokens.get(index + 1) {
                    Some(Token::Word(number)) => number.parse().ok(),
                    _ => None,
                },
                _ => None,
            })
    }

    fn unicode_map(cmap: &[u8]) -> HashMap<u16, String> {
        let tokens = lex(cmap);
        let mut map = HashMap::new();
        let mut index = 0;
        while index < tokens.len() {
            if matches!(&tokens[index], Token::Word(word) if word == "beginbfchar") {
                index += 1;
                while let (Some(Token::Text(code)), Some(Token::Text(unicode))) =
                    (tokens.get(index), tokens.get(index + 1))
                {
                    let code = u16::from_be_bytes([code[0], code[1]]);
                    let units: Vec<u16> = unicode
                        .chunks(2)
                        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                        .collect();
                    map.insert(code, String::from_utf16(&units).unwrap());
                    index += 2;
                }
            }
            index += 1;
        }
        map
    }

    /// Reads the text of every page back through the fonts' ToUnicode maps, the way a PDF
    /// reader copies it: one string per page, pieces joined by spaces.
    fn extract(pdf: &[u8]) -> Vec<String> {
        let (catalog, _) = object(pdf, 1);
        let tree = reference(&catalog, "Pages").expect("page tree");
        let (tree, _) = object(pdf, tree);
        let tokens = lex(&tree);
        let start = tokens
            .iter()
            .position(|token| matches!(token, Token::Name(name) if name == "Kids"))
            .expect("kids");
        let pages: Vec<u32> = tokens[start + 2..]
            .chunks(3)
            .take_while(|chunk| matches!(chunk.first(), Some(Token::Word(word)) if word != "]"))
            .map(|chunk| match &chunk[0] {
                Token::Word(number) => number.parse().unwrap(),
                _ => panic!("page reference"),
            })
            .collect();
        let mut cmaps: HashMap<String, HashMap<u16, String>> = HashMap::new();
        pages
            .iter()
            .map(|&page| {
                let (page, _) = object(pdf, page);
                for key in ["F0", "F1", "F2", "F3"] {
                    if let Some(font) = reference(&page, key) {
                        let (font, _) = object(pdf, font);
                        let cmap = reference(&font, "ToUnicode").expect("ToUnicode");
                        let (_, data) = object(pdf, cmap);
                        cmaps.insert(key.to_owned(), unicode_map(&data.expect("cmap stream")));
                    }
                }
                let contents = reference(&page, "Contents").expect("contents");
                let (_, data) = object(pdf, contents);
                let mut font = String::new();
                let mut last_name = String::new();
                let mut last_text = Vec::new();
                let mut pieces = Vec::new();
                for token in lex(&data.expect("content stream")) {
                    match token {
                        Token::Name(name) => last_name = name,
                        Token::Text(text) => last_text = text,
                        Token::Word(word) if word == "Tf" => font = last_name.clone(),
                        Token::Word(word) if word == "Tj" => {
                            let map = &cmaps[&font];
                            let text: String = last_text
                                .chunks(2)
                                .map(|pair| map[&u16::from_be_bytes([pair[0], pair[1]])].clone())
                                .collect();
                            pieces.push(text);
                        }
                        Token::Word(_) => {}
                    }
                }
                pieces.join(" ")
            })
            .collect()
    }

    fn document(title: &str, content: &str) -> Document {
        Document {
            title: title.to_owned(),
            facts: vec![
                ("Revision", "3".to_owned()),
                ("Owner", "Ayşe Yılmaz".to_owned()),
                ("Effective from", "16 December 2026".to_owned()),
            ],
            content: content.to_owned(),
            footer: format!("{title}, revision 3"),
        }
    }

    #[test]
    fn text_in_turkish_german_french_russian_and_vietnamese_reads_back_from_the_pdf() {
        let content = "## Kapsam\n\nÇalışanlar **şifrelerini** paylaşmaz; İstanbul ofisi ığdır.\n\n\
            - Größe und Maße prüfen\n- Élève à côté, garçon «déjà» vu\n\n\
            Политика доступа: сотрудники меняют пароли.\n\n\
            Chính sách bảo mật: nhân viên đổi mật khẩu.\n";
        let pdf = render(
            "Bilgi Güvenliği Politikası",
            &[document("Bilgi Güvenliği Politikası", content)],
        )
        .expect("pdf");
        assert!(pdf.starts_with(b"%PDF-"));
        assert!(find(&pdf, b"%%EOF", pdf.len().saturating_sub(16)).is_some());
        assert!(
            find(&pdf, b"/FontFile2", 0).is_some(),
            "the font is embedded"
        );
        assert!(find(&pdf, b"+Roboto-Regular", 0).is_some(), "as a subset");
        let pages = extract(&pdf);
        assert_eq!(pages.len(), 1);
        for expected in [
            "Bilgi Güvenliği Politikası",
            "Ayşe Yılmaz",
            "Kapsam",
            "Çalışanlar",
            "şifrelerini",
            "İstanbul",
            "ığdır.",
            "Größe",
            "Maße",
            "Élève",
            "côté,",
            "garçon",
            "«déjà»",
            "Политика",
            "доступа:",
            "сотрудники",
            "пароли.",
            "Chính",
            "sách",
            "bảo",
            "mật:",
            "nhân",
            "viên",
            "đổi",
            "khẩu.",
            "Page 1 of 1",
        ] {
            assert!(
                pages[0].contains(expected),
                "{expected} missing from {:?}",
                pages[0]
            );
        }
    }

    #[test]
    fn characters_the_fonts_lack_print_as_plain_text_or_the_replacement_mark() {
        let content = "Owner 漢字 here.\n\nDone \u{2713} \u{2192} next \u{2610} open \u{2611} closed \u{2717} no.";
        let pdf = render("Policy", &[document("Policy", content)]).expect("pdf");
        let text = &extract(&pdf)[0];
        assert!(text.contains("Owner \u{FFFD}\u{FFFD} here."), "{text:?}");
        assert!(
            text.contains("Done [x] -> next [ ] open [x] closed x no."),
            "{text:?}"
        );
    }

    #[test]
    fn long_policies_flow_onto_numbered_pages_and_each_policy_starts_a_page() {
        let mut long = String::new();
        for index in 0..120 {
            long.push_str(&format!(
                "Paragraph {index} says what staff do when they leave.\n\n"
            ));
        }
        long.push_str("| Role | Duty |\n| --- | --- |\n");
        for index in 0..60 {
            long.push_str(&format!(
                "| Role {index} | {} |\n",
                "Reviews access every quarter and records it. ".repeat(3)
            ));
        }
        let pdf = render(
            "Policies in force",
            &[
                document("Access control", &long),
                document("Backup", "Copies are kept for a year."),
            ],
        )
        .expect("pdf");
        let pages = extract(&pdf);
        assert!(pages.len() >= 4, "{} pages", pages.len());
        let access_pages = pages.len() - 1;
        assert!(pages[0].contains("Access control"));
        assert!(pages[0].contains(&format!("Page 1 of {access_pages}")));
        assert!(pages[access_pages - 1].contains("Role 59"));
        assert!(
            pages[access_pages - 1].contains(&format!("Page {access_pages} of {access_pages}"))
        );
        // A table that continues on a page repeats its header there.
        let continued = pages
            .iter()
            .filter(|page| page.contains("Role Duty"))
            .count();
        assert!(continued >= 2, "header on {continued} pages");
        let backup = pages.last().unwrap();
        assert!(backup.starts_with("Backup"), "{backup:?}");
        assert!(backup.contains("Page 1 of 1"));
    }

    #[test]
    fn the_same_policy_gives_the_same_file() {
        let first = render("Policy", &[document("Policy", "Same *text*.")]).expect("pdf");
        let second = render("Policy", &[document("Policy", "Same *text*.")]).expect("pdf");
        assert_eq!(first, second);
    }

    #[test]
    fn wrapped_lines_stay_inside_their_width_and_split_only_overlong_words() {
        let fonts = Fonts::load().expect("fonts");
        let source =
            "Short words wrap here; averyveryveryveryveryveryverylongwordwithoutspaces ends.";
        let spans = plain(Style::Regular, source);
        let lines = wrap(&fonts, &spans, BODY_SIZE, 120.0);
        assert!(lines.len() > 2);
        for line in &lines {
            assert!(line.width <= 120.0 + 0.01, "{} wide", line.width);
        }
        let text: Vec<String> = lines
            .iter()
            .map(|line| {
                line.pieces
                    .iter()
                    .map(|piece| piece.text.as_str())
                    .collect()
            })
            .collect();
        assert_eq!(text.concat().replace(' ', ""), source.replace(' ', ""));
        for word in ["Short", "words", "wrap", "here;", "ends."] {
            assert!(
                text.iter()
                    .any(|line| line.split(' ').any(|piece| piece == word)),
                "{word} was split: {text:?}"
            );
        }
    }

    #[test]
    fn columns_fill_the_width_and_narrow_columns_keep_their_width() {
        let widths = column_widths(&[40.0, 900.0, 60.0], 400.0);
        assert!((widths.iter().sum::<f32>() - 400.0).abs() < 0.01);
        assert!((widths[0] - 40.0).abs() < 0.01);
        assert!((widths[2] - 60.0).abs() < 0.01);
        let widths = column_widths(&[40.0, 60.0], 400.0);
        assert!((widths.iter().sum::<f32>() - 400.0).abs() < 0.01);
        assert!(widths[1] > widths[0]);
    }
}
