//! A PDF 1.7 file of A4 pages in the standard Helvetica fonts. Text is wrapped by the fonts' own
//! glyph widths; every page ends with its page number.

use std::fmt::Write as _;

use super::{Block, Document, printable};

const PAGE_WIDTH: f32 = 595.0;
const PAGE_HEIGHT: f32 = 842.0;
const MARGIN: f32 = 56.0;
/// The lowest baseline body text may take; the page number sits below it.
const BOTTOM: f32 = MARGIN + 18.0;
const TEXT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;

#[derive(Clone, Copy, PartialEq)]
enum Font {
    Regular,
    Bold,
}

#[derive(Clone, Copy)]
struct Style {
    font: Font,
    size: f32,
    leading: f32,
    /// Space before the block, in points.
    before: f32,
    grey: bool,
}

const TITLE: Style = Style {
    font: Font::Bold,
    size: 18.0,
    leading: 24.0,
    before: 0.0,
    grey: false,
};
const HEADING: Style = Style {
    font: Font::Bold,
    size: 13.0,
    leading: 18.0,
    before: 16.0,
    grey: false,
};
const SUBHEADING: Style = Style {
    font: Font::Bold,
    size: 11.0,
    leading: 15.0,
    before: 14.0,
    grey: false,
};
const LABEL: Style = Style {
    font: Font::Bold,
    size: 9.0,
    leading: 13.0,
    before: 6.0,
    grey: true,
};
const BODY: Style = Style {
    font: Font::Regular,
    size: 10.0,
    leading: 14.0,
    before: 0.0,
    grey: false,
};
const PARAGRAPH: Style = Style {
    before: 6.0,
    ..BODY
};
const NOTE: Style = Style {
    font: Font::Regular,
    size: 8.5,
    leading: 12.0,
    before: 6.0,
    grey: true,
};

struct Line {
    style: Style,
    baseline: f32,
    text: Vec<u8>,
}

struct Layout {
    pages: Vec<Vec<Line>>,
    /// The top of the next line on the current page.
    cursor: f32,
}

impl Layout {
    fn new() -> Self {
        Self {
            pages: vec![Vec::new()],
            cursor: PAGE_HEIGHT - MARGIN,
        }
    }

    fn new_page(&mut self) {
        self.pages.push(Vec::new());
        self.cursor = PAGE_HEIGHT - MARGIN;
    }

    fn is_page_empty(&self) -> bool {
        self.pages.last().is_none_or(Vec::is_empty)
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

    fn line(&mut self, style: Style, text: Vec<u8>) {
        self.keep(style.leading);
        self.cursor -= style.leading;
        let baseline = self.cursor + (style.leading - style.size) / 2.0 + style.size * 0.2;
        if let Some(page) = self.pages.last_mut() {
            page.push(Line {
                style,
                baseline,
                text,
            });
        }
    }

    /// Writes `text` wrapped to the text width. `keep_with` is the height that must fit on the same
    /// page after the block's first line, so a heading never ends a page alone.
    fn block(&mut self, style: Style, text: &str, keep_with: f32) {
        self.space(style.before);
        self.keep(style.leading + keep_with);
        for line in wrap(&encode(text), style) {
            self.line(style, line);
        }
    }
}

/// The PDF file of `document`.
pub fn render(document: &Document) -> Vec<u8> {
    let mut layout = Layout::new();
    layout.block(TITLE, &document.title, BODY.leading);
    for block in &document.blocks {
        match block {
            Block::Heading(text) => layout.block(HEADING, text, LABEL.leading + BODY.leading),
            Block::Subheading(text) => layout.block(SUBHEADING, text, LABEL.leading + BODY.leading),
            Block::Field { label, value } => {
                layout.block(LABEL, label, BODY.leading);
                layout.block(BODY, value, 0.0);
            }
            Block::Paragraph(text) => layout.block(PARAGRAPH, text, 0.0),
            Block::Note(text) => layout.block(NOTE, text, 0.0),
        }
    }
    write_file(&document.title, &layout.pages)
}

fn write_file(title: &str, pages: &[Vec<Line>]) -> Vec<u8> {
    // Objects: 1 catalog, 2 page tree, 3 and 4 fonts, 5 document information, then a page and its
    // content stream for each page.
    let count = pages.len();
    let page_object = |index: usize| 6 + 2 * index;
    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(5 + 2 * count);
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let kids = (0..count)
        .map(|index| format!("{} 0 R", page_object(index)))
        .collect::<Vec<_>>()
        .join(" ");
    objects.push(format!("<< /Type /Pages /Kids [{kids}] /Count {count} >>").into_bytes());
    for font in ["Helvetica", "Helvetica-Bold"] {
        objects.push(
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{font} /Encoding /WinAnsiEncoding >>"
            )
            .into_bytes(),
        );
    }
    objects.push(
        format!(
            "<< /Title {} /Producer (Open Compliance) >>",
            utf16_text(title)
        )
        .into_bytes(),
    );
    for (index, lines) in pages.iter().enumerate() {
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                page_object(index) + 1
            )
            .into_bytes(),
        );
        let content = page_content(lines, index + 1, count);
        let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        stream.extend_from_slice(&content);
        stream.extend_from_slice(b"\nendstream");
        objects.push(stream);
    }

    let mut file = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, object) in objects.iter().enumerate() {
        offsets.push(file.len());
        file.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        file.extend_from_slice(object);
        file.extend_from_slice(b"\nendobj\n");
    }
    let xref = file.len();
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for offset in offsets {
        let _ = writeln!(table, "{offset:010} 00000 n ");
    }
    let _ = write!(
        table,
        "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    );
    file.extend_from_slice(table.as_bytes());
    file
}

fn page_content(lines: &[Line], number: usize, count: usize) -> Vec<u8> {
    let mut content = b"BT\n".to_vec();
    let mut grey = false;
    let mut place = |style: Style, x: f32, y: f32, text: &[u8]| {
        if style.grey != grey {
            grey = style.grey;
            content.extend_from_slice(if grey { &b"0.4 g\n"[..] } else { &b"0 g\n"[..] });
        }
        let font = if style.font == Font::Bold { 2 } else { 1 };
        content.extend_from_slice(
            format!("/F{font} {} Tf 1 0 0 1 {x:.2} {y:.2} Tm (", style.size).as_bytes(),
        );
        content.extend_from_slice(&escape(text));
        content.extend_from_slice(b") Tj\n");
    };
    for line in lines {
        place(line.style, MARGIN, line.baseline, &line.text);
    }
    let footer = format!("Page {number} of {count}");
    place(NOTE, MARGIN, MARGIN - NOTE.size, footer.as_bytes());
    content.extend_from_slice(b"ET");
    content
}

/// A PDF literal string body: parentheses and backslashes escaped, and every byte outside
/// printable ASCII as an octal escape, so the file stays ASCII apart from its marker line.
fn escape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for &byte in text {
        match byte {
            b'(' | b')' | b'\\' => out.extend_from_slice(&[b'\\', byte]),
            0x20..=0x7e => out.push(byte),
            _ => out.extend_from_slice(format!("\\{byte:03o}").as_bytes()),
        }
    }
    out
}

/// A PDF text string in UTF-16BE with its byte order mark, for the document information.
fn utf16_text(text: &str) -> String {
    let mut out = String::from("<FEFF");
    for unit in text
        .chars()
        .filter(|c| printable(*c))
        .collect::<String>()
        .encode_utf16()
    {
        let _ = write!(out, "{unit:04X}");
    }
    out.push('>');
    out
}

/// `text` in the fonts' Windows ANSI encoding, line breaks kept as `\n`.
fn encode(text: &str) -> Vec<u8> {
    text.replace("\r\n", "\n")
        .chars()
        .filter(|c| printable(*c))
        .map(|c| match c {
            '\n' => b'\n',
            '\t' | '\r' => b' ',
            ' '..='~' => c as u8,
            '\u{a0}'..='\u{ff}' => c as u32 as u8,
            other => windows_ansi(other).unwrap_or(b'?'),
        })
        .collect()
}

/// Characters of Windows ANSI outside Latin-1, then letters written as their base letter.
fn windows_ansi(c: char) -> Option<u8> {
    let byte = match c {
        '€' => 0x80,
        '‚' => 0x82,
        'ƒ' => 0x83,
        '„' => 0x84,
        '…' => 0x85,
        '†' => 0x86,
        '‡' => 0x87,
        'ˆ' => 0x88,
        '‰' => 0x89,
        'Š' => 0x8a,
        '‹' => 0x8b,
        'Œ' => 0x8c,
        'Ž' => 0x8e,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        '˜' => 0x98,
        '™' => 0x99,
        'š' => 0x9a,
        '›' => 0x9b,
        'œ' => 0x9c,
        'ž' => 0x9e,
        'Ÿ' => 0x9f,
        '\u{2010}' | '\u{2011}' | '\u{2212}' => b'-',
        '\u{2002}'..='\u{200a}' | '\u{202f}' => b' ',
        _ => return base_letter(c),
    };
    Some(byte)
}

/// The base letter of a Latin letter with a mark that Windows ANSI lacks.
fn base_letter(c: char) -> Option<u8> {
    const LETTERS: [(&str, u8); 36] = [
        ("ĀĂĄǍ", b'A'),
        ("āăąǎ", b'a'),
        ("ĆĈĊČ", b'C'),
        ("ćĉċč", b'c'),
        ("ĎĐ", b'D'),
        ("ďđ", b'd'),
        ("ĒĔĖĘĚ", b'E'),
        ("ēĕėęě", b'e'),
        ("ĜĞĠĢ", b'G'),
        ("ĝğġģ", b'g'),
        ("ĤĦ", b'H'),
        ("ĥħ", b'h'),
        ("ĨĪĬĮİ", b'I'),
        ("ĩīĭįı", b'i'),
        ("Ĵ", b'J'),
        ("ĵ", b'j'),
        ("Ķ", b'K'),
        ("ķ", b'k'),
        ("ĹĻĽĿŁ", b'L'),
        ("ĺļľŀł", b'l'),
        ("ŃŅŇ", b'N'),
        ("ńņň", b'n'),
        ("ŌŎŐ", b'O'),
        ("ōŏő", b'o'),
        ("ŔŖŘ", b'R'),
        ("ŕŗř", b'r'),
        ("ŚŜŞȘ", b'S'),
        ("śŝşș", b's'),
        ("ŢŤŦȚ", b'T'),
        ("ţťŧț", b't'),
        ("ŨŪŬŮŰŲ", b'U'),
        ("ũūŭůűų", b'u'),
        ("Ŵ", b'W'),
        ("ŵ", b'w'),
        ("ŹŻ", b'Z'),
        ("źż", b'z'),
    ];
    LETTERS
        .iter()
        .find(|(letters, _)| letters.contains(c))
        .map(|(_, base)| *base)
}

/// Splits encoded text into lines no wider than the text width, at spaces where it can and inside
/// a word only when the word alone is wider than a line.
fn wrap(text: &[u8], style: Style) -> Vec<Vec<u8>> {
    let limit = TEXT_WIDTH * 1000.0 / style.size;
    let mut lines = Vec::new();
    for paragraph in text.split(|byte| *byte == b'\n') {
        let mut line: Vec<u8> = Vec::new();
        let mut width = 0.0;
        for word in paragraph.split(|byte| *byte == b' ') {
            let word_width = measure(word, style.font);
            let space = if line.is_empty() {
                0.0
            } else {
                glyph_width(b' ', style.font)
            };
            if !line.is_empty() && width + space + word_width > limit {
                lines.push(std::mem::take(&mut line));
                width = 0.0;
            }
            if !line.is_empty() {
                line.push(b' ');
                width += space;
            }
            for &byte in word {
                let glyph = glyph_width(byte, style.font);
                if !line.is_empty() && width + glyph > limit {
                    lines.push(std::mem::take(&mut line));
                    width = 0.0;
                }
                line.push(byte);
                width += glyph;
            }
        }
        lines.push(line);
    }
    lines
}

fn measure(text: &[u8], font: Font) -> f32 {
    text.iter().map(|byte| glyph_width(*byte, font)).sum()
}

/// Helvetica glyph widths, in thousandths of the font size, for printable ASCII.
const REGULAR: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

/// Helvetica-Bold glyph widths, in thousandths of the font size, for printable ASCII.
const BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

/// A glyph's width. Outside ASCII the widest glyph of its kind is taken, so a line never runs
/// past the margin.
fn glyph_width(byte: u8, font: Font) -> f32 {
    let width = match byte {
        0x20..=0x7e => {
            let table = if font == Font::Bold { &BOLD } else { &REGULAR };
            table[usize::from(byte - 0x20)]
        }
        0x85 | 0x89 | 0x8c | 0x97 | 0x99 | 0xc6 => 1000,
        0x9c | 0xe6 => 944,
        0xbc..=0xbe => 834,
        0xc0..=0xde => 778,
        _ => 611,
    };
    f32::from(width)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(file: &[u8]) -> String {
        String::from_utf8_lossy(file).into_owned()
    }

    #[test]
    fn writes_a_pdf_whose_cross_reference_table_points_at_each_object() {
        let document = Document {
            title: "Context issues (4.1)".to_owned(),
            blocks: vec![
                Block::Heading("Records".to_owned()),
                Block::Field {
                    label: "Owner".to_owned(),
                    value: "Priya (Shah)\\".to_owned(),
                },
            ],
        };
        let file = render(&document);
        let text = text_of(&file);
        assert!(file.starts_with(b"%PDF-1.7\n"));
        assert!(file.ends_with(b"%%EOF\n"));
        assert!(text.contains("(Priya \\(Shah\\)\\\\) Tj"));
        assert!(text.contains("(Page 1 of 1) Tj"));
        let start: usize = text
            .rsplit("startxref\n")
            .next()
            .and_then(|tail| tail.lines().next())
            .and_then(|offset| offset.parse().ok())
            .unwrap();
        let table = std::str::from_utf8(&file[start..]).unwrap();
        assert!(table.starts_with("xref\n0 8\n"));
        let entries: Vec<usize> = table
            .lines()
            .skip(3)
            .take(7)
            .map(|line| line[..10].parse().unwrap())
            .collect();
        for (index, offset) in entries.into_iter().enumerate() {
            let object = format!("{} 0 obj\n", index + 1);
            assert!(file[offset..].starts_with(object.as_bytes()), "{object}");
        }
    }

    #[test]
    fn long_text_wraps_inside_the_margins_and_flows_onto_new_pages() {
        let word = "Availability ";
        let document = Document {
            title: "Continuity dependencies".to_owned(),
            blocks: (0..40)
                .map(|_| Block::Paragraph(word.repeat(60)))
                .chain([Block::Paragraph("W".repeat(200))])
                .collect(),
        };
        let file = render(&document);
        let text = text_of(&file);
        let pages = text.matches("/Type /Page ").count();
        assert!(pages > 3, "{pages} pages");
        assert!(text.contains(&format!("(Page {pages} of {pages}) Tj")));
        let limit = TEXT_WIDTH * 1000.0 / BODY.size;
        for line in wrap(&encode(&word.repeat(60)), BODY)
            .iter()
            .chain(&wrap(&encode(&"W".repeat(200)), BODY))
        {
            assert!(measure(line, Font::Regular) <= limit);
        }
    }

    #[test]
    fn writes_western_text_in_its_encoding_and_folds_other_letters() {
        assert_eq!(
            encode("Güvenlik ağı – “İş”"),
            b"G\xfcvenlik agi \x96 \x93Is\x94".to_vec()
        );
        assert_eq!(encode("Łódź €5\u{1}\n日本"), b"L\xf3dz \x805\n??".to_vec());
        assert_eq!(escape(b"a(b)\\\xfc"), b"a\\(b\\)\\\\\\374".to_vec());
        assert_eq!(utf16_text("İş"), "<FEFF0130015F>");
    }
}
