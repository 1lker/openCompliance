//! A PDF file of A4 pages, laid out here and written by the policy PDF writer in its bundled
//! faces (`control_register::policies::pdf`): each face a file uses is embedded as a subset with a
//! ToUnicode map, so every character the faces carry prints offline and can be searched and
//! copied. Text is wrapped by the faces' own glyph advances; every page ends with its page number,
//! and the first page carries the workspace's logo in its top margin when there is one.

use std::io;

use super::{Block, Column, ColumnWidth, Document, markdown_blocks, printable, words::words};
use crate::control_register::policies::pdf::{
    Fonts, MARGIN, Op, PAGE_HEIGHT, PAGE_WIDTH, PlainTable, Rendered, Style as Face, direction,
    flow, letterhead, line_break, markdown, write,
};
use open_compliance_core::workspace_logo::PrintLogo;
use unicode_segmentation::UnicodeSegmentation;

/// The lowest baseline body text may take; the page number sits below it.
const BOTTOM: f32 = MARGIN + 18.0;
const TEXT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;
const GREY: f32 = 0.4;
/// How far a heading inside Markdown text is lowered, so it stays below the section's own heading.
const HEADING_LEVELS_ABOVE: u8 = 2;

#[derive(Clone, Copy)]
struct Style {
    face: Face,
    size: f32,
    leading: f32,
    /// Space before the block, in points.
    before: f32,
    grey: bool,
    /// A right-to-left paragraph stands at the right edge, not under its label or heading.
    keeps_to_its_edge: bool,
}

const TITLE: Style = Style {
    face: Face::Bold,
    size: 18.0,
    leading: 24.0,
    before: 0.0,
    grey: false,
    keeps_to_its_edge: false,
};
const HEADING: Style = Style {
    face: Face::Bold,
    size: 13.0,
    leading: 18.0,
    before: 16.0,
    grey: false,
    keeps_to_its_edge: false,
};
const SUBHEADING: Style = Style {
    face: Face::Bold,
    size: 11.0,
    leading: 15.0,
    before: 14.0,
    grey: false,
    keeps_to_its_edge: false,
};
const LABEL: Style = Style {
    face: Face::Bold,
    size: 9.0,
    leading: 13.0,
    before: 6.0,
    grey: true,
    keeps_to_its_edge: false,
};
const BODY: Style = Style {
    face: Face::Regular,
    size: 10.0,
    leading: 14.0,
    before: 0.0,
    grey: false,
    keeps_to_its_edge: false,
};
const PARAGRAPH: Style = Style {
    before: 6.0,
    keeps_to_its_edge: true,
    ..BODY
};
const NOTE: Style = Style {
    face: Face::Regular,
    size: 8.5,
    leading: 12.0,
    before: 6.0,
    grey: true,
    keeps_to_its_edge: false,
};

struct Layout<'f> {
    fonts: &'f Fonts,
    pages: Vec<Vec<Op>>,
    /// The top of the next line on the current page.
    cursor: f32,
}

impl<'f> Layout<'f> {
    fn new(fonts: &'f Fonts) -> Self {
        Self {
            fonts,
            pages: vec![Vec::new()],
            cursor: PAGE_HEIGHT - MARGIN,
        }
    }

    fn new_page(&mut self) {
        self.pages.push(Vec::new());
        self.cursor = PAGE_HEIGHT - MARGIN;
    }

    fn is_page_empty(&self) -> bool {
        self.cursor >= PAGE_HEIGHT - MARGIN
    }

    /// Starts a new page unless `height` points still fit above the bottom margin.
    fn keep(&mut self, height: f32) {
        if !self.is_page_empty() && self.cursor - height < BOTTOM {
            self.new_page();
        }
    }

    fn space(&mut self, points: f32) {
        if !self.is_page_empty() {
            self.cursor -= points;
        }
    }

    fn line(&mut self, style: Style, x: f32, text: String) {
        self.keep(style.leading);
        self.cursor -= style.leading;
        let baseline = self.cursor + (style.leading - style.size) / 2.0 + style.size * 0.2;
        if let Some(page) = self.pages.last_mut().filter(|_| !text.is_empty()) {
            page.push(placed(style, x, baseline, text));
        }
    }

    /// Lays Markdown text out as the policy files do.
    fn markdown(&mut self, text: &str) {
        let mut blocks = markdown_blocks(text);
        for block in &mut blocks {
            if let markdown::Block::Heading { level, .. } = block {
                *level = level.saturating_add(HEADING_LEVELS_ABOVE);
            }
        }
        self.space(PARAGRAPH.before);
        self.cursor = flow(self.fonts, &mut self.pages, self.cursor, BOTTOM, &blocks);
    }

    /// `table` as laid out for these pages: what it holds is plain text.
    fn plain_table(&self, columns: &[Column], rows: &[Vec<String>]) -> PlainTable {
        let headers: Vec<String> = columns.iter().map(|column| clean(&column.header)).collect();
        let columns: Vec<(&str, Option<f32>)> = columns
            .iter()
            .zip(&headers)
            .map(|(column, header)| {
                let share = match column.width {
                    ColumnWidth::Word => None,
                    ColumnWidth::Share(share) => Some(f32::from(share)),
                };
                (header.as_str(), share)
            })
            .collect();
        let rows: Vec<Vec<String>> = rows
            .iter()
            .map(|row| row.iter().map(|cell| clean(cell)).collect())
            .collect();
        PlainTable::new(self.fonts, &columns, &rows)
    }

    /// The height that stays on the page with a heading before `next`: the first rows of a table
    /// that fits under it, or a label with its first line.
    fn kept_with_heading(&self, next: Option<&Block>) -> f32 {
        if let Some(Block::Table { columns, rows }) = next {
            let start = self
                .plain_table(columns, rows.get(..1).unwrap_or_default())
                .start_height(self.fonts, BOTTOM);
            if start + HEADING.leading < PAGE_HEIGHT - MARGIN - BOTTOM {
                return PARAGRAPH.before + start;
            }
        }
        LABEL.leading + BODY.leading
    }

    /// Writes `text` wrapped to the text width. `keep_with` is the height that must fit on the same
    /// page after the block's first line, so a heading never ends a page alone.
    fn block(&mut self, style: Style, text: &str, keep_with: f32) {
        self.space(style.before);
        self.keep(style.leading + keep_with);
        let fonts = self.fonts;
        for paragraph in clean(text).split('\n') {
            let is_right_to_left = direction::is_right_to_left(paragraph);
            for line in wrap(fonts, style, paragraph) {
                let line = if direction::is_mixed(&line) {
                    direction::directed(&line, is_right_to_left)
                } else {
                    line
                };
                let room = TEXT_WIDTH - fonts.get(style.face).width(&line, style.size);
                let indent = if is_right_to_left && style.keeps_to_its_edge {
                    room.max(0.0)
                } else {
                    0.0
                };
                self.line(style, MARGIN + indent, line);
            }
        }
    }
}

/// The PDF file of `document` and the characters it could not show, under the workspace's `logo`
/// when it has one. A file that could not show some says so under its title.
pub fn render(document: &Document, logo: Option<&PrintLogo>) -> io::Result<Rendered> {
    let file = render_once(document, logo, None)?;
    if file.missing.is_empty() {
        Ok(file)
    } else {
        render_once(
            document,
            logo,
            Some(&words(document.language).missing_characters),
        )
    }
}

fn render_once(
    document: &Document,
    logo: Option<&PrintLogo>,
    note: Option<&str>,
) -> io::Result<Rendered> {
    let unavailable = || io::Error::other("the bundled fonts could not be read or cut down");
    let fonts = Fonts::load().map_err(|_| unavailable())?;
    let mut layout = Layout::new(fonts);
    layout.block(TITLE, &document.title, BODY.leading);
    if let Some(note) = note {
        layout.block(NOTE, note, 0.0);
    }
    for (index, block) in document.blocks.iter().enumerate() {
        match block {
            Block::Heading(text) => {
                let kept = layout.kept_with_heading(document.blocks.get(index + 1));
                layout.block(HEADING, text, kept);
            }
            Block::Subheading(text) => {
                let kept = layout.kept_with_heading(document.blocks.get(index + 1));
                layout.block(SUBHEADING, text, kept);
            }
            Block::Field { label, value } => {
                layout.block(LABEL, label, BODY.leading);
                layout.block(BODY, value, 0.0);
            }
            Block::Paragraph(text) => layout.block(PARAGRAPH, text, 0.0),
            Block::Markdown(text) => layout.markdown(text),
            Block::Table { columns, rows } => {
                let table = layout.plain_table(columns, rows);
                layout.space(PARAGRAPH.before);
                layout.cursor = table.flow(fonts, &mut layout.pages, layout.cursor, BOTTOM);
            }
            Block::Note(text) => layout.block(NOTE, text, 0.0),
        }
    }
    let count = layout.pages.len();
    let pages: Vec<Vec<Op>> = layout
        .pages
        .into_iter()
        .enumerate()
        .map(|(index, ops)| {
            let page = words(document.language).page(index + 1, count);
            let footer = match &document.footer {
                Some(footer) => format!("{footer} · {page}"),
                None => page,
            };
            ops.into_iter()
                .chain([placed(NOTE, MARGIN, MARGIN - NOTE.size, footer)])
                .chain(logo.filter(|_| index == 0).map(letterhead))
                .collect()
        })
        .collect();
    let title: String = document.title.chars().filter(|c| printable(*c)).collect();
    write(fonts, &title, &pages, logo).map_err(|_| unavailable())
}

/// A line of text that starts at `x` on `baseline`.
fn placed(style: Style, x: f32, baseline: f32, text: String) -> Op {
    Op::Text {
        style: style.face,
        size: style.size,
        x,
        y: baseline,
        gray: if style.grey { GREY } else { 0.0 },
        text,
    }
}

/// `text` with line breaks as `\n`, tabs and lone carriage returns as spaces, and no other control
/// characters.
fn clean(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .filter(|c| printable(*c))
        .map(|c| if matches!(c, '\t' | '\r') { ' ' } else { c })
        .collect()
}

/// Splits a paragraph into lines no wider than the text width, at spaces and where a script written
/// without spaces may break, and inside a word only when the word alone is wider than a line.
fn wrap(fonts: &Fonts, style: Style, paragraph: &str) -> Vec<String> {
    let font = fonts.get(style.face);
    let width = |text: &str| font.width(text, style.size);
    let space = width(" ");
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut filled = 0.0;
    for word in paragraph.split(' ') {
        let mut is_after_space = !line.is_empty();
        let gap = if is_after_space { space } else { 0.0 };
        // Only a word that does not fit is taken apart: finding where Thai may break is slow. An
        // empty word is one more space.
        let parts = if word.is_empty() || filled + gap + width(word) <= TEXT_WIDTH {
            vec![word]
        } else {
            line_break::parts(word)
        };
        for part in parts {
            let gap = if is_after_space { space } else { 0.0 };
            let part_width = width(part);
            if !line.is_empty() && filled + gap + part_width > TEXT_WIDTH {
                lines.push(std::mem::take(&mut line));
                filled = 0.0;
            } else if is_after_space {
                line.push(' ');
                filled += space;
            }
            is_after_space = false;
            if part_width <= TEXT_WIDTH {
                line.push_str(part);
                filled += part_width;
                continue;
            }
            for character in part.graphemes(true) {
                let advance = width(character);
                if !line.is_empty() && filled + advance > TEXT_WIDTH {
                    lines.push(std::mem::take(&mut line));
                    filled = 0.0;
                }
                line.push_str(character);
                filled += advance;
            }
        }
    }
    lines.push(line);
    lines
}
