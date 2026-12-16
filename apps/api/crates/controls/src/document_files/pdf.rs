//! A PDF 1.7 file of A4 pages set in the bundled Roboto faces (OFL, see `fonts/NOTICE.txt`). Each
//! face a file uses is embedded as a subset of the glyphs it shows, with a ToUnicode map, so every
//! character the faces carry prints offline and can be searched and copied. Text is wrapped by the
//! faces' own glyph advances; every page ends with its page number.

use std::{
    collections::BTreeMap,
    io::{self, Write as _},
};

use flate2::{Compression, write::ZlibEncoder};
use pdf_writer::{
    Content, Filter, Name, Pdf, Rect, Ref, Str, TextStr,
    types::{CidFontType, FontFlags, SystemInfo, UnicodeCmap},
};
use sha2::{Digest, Sha256};
use subsetter::GlyphRemapper;
use ttf_parser::{Face, GlyphId};

use super::{Block, Document, printable};

const FONT_FILES: [&[u8]; 2] = [
    include_bytes!("fonts/Roboto-Regular.ttf"),
    include_bytes!("fonts/Roboto-Bold.ttf"),
];
const FONT_NAMES: [&str; 2] = ["Roboto-Regular", "Roboto-Bold"];
const FONT_KEYS: [&[u8]; 2] = [b"F1", b"F2"];
const REPLACEMENT: char = '\u{FFFD}';

const PAGE_WIDTH: f32 = 595.0;
const PAGE_HEIGHT: f32 = 842.0;
const MARGIN: f32 = 56.0;
/// The lowest baseline body text may take; the page number sits below it.
const BOTTOM: f32 = MARGIN + 18.0;
const TEXT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;
const GREY: f32 = 0.4;

#[derive(Clone, Copy, PartialEq)]
enum Font {
    Regular,
    Bold,
}

impl Font {
    fn index(self) -> usize {
        match self {
            Font::Regular => 0,
            Font::Bold => 1,
        }
    }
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

/// The plain text that prints for a character the faces lack: the common arrows and check marks.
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

/// One bundled face, read for its glyphs and their advances.
struct Typeface {
    face: Face<'static>,
    /// One font unit in ems.
    scale: f32,
    /// The glyph drawn for a character the face lacks.
    replacement: u16,
}

impl Typeface {
    fn load(data: &'static [u8]) -> io::Result<Self> {
        let face = Face::parse(data, 0)
            .map_err(|_| io::Error::other("the bundled font could not be read"))?;
        let scale = 1.0 / f32::from(face.units_per_em().max(1));
        let replacement = face.glyph_index(REPLACEMENT).map_or(0, |glyph| glyph.0);
        Ok(Self {
            face,
            scale,
            replacement,
        })
    }

    /// `text` as the face prints it: a character the face lacks is written as its stand-in when it
    /// has one.
    fn printable(&self, text: &str) -> String {
        let mut printable = String::with_capacity(text.len());
        for character in text.chars() {
            match stand_in(character).filter(|_| self.face.glyph_index(character).is_none()) {
                Some(stand_in) => printable.push_str(stand_in),
                None => printable.push(character),
            }
        }
        printable
    }

    fn glyph(&self, character: char) -> u16 {
        self.face
            .glyph_index(character)
            .map_or(self.replacement, |glyph| glyph.0)
    }

    /// A glyph's advance in ems.
    fn advance(&self, glyph: u16) -> f32 {
        f32::from(self.face.glyph_hor_advance(GlyphId(glyph)).unwrap_or(0)) * self.scale
    }

    fn width(&self, text: &str, size: f32) -> f32 {
        text.chars()
            .map(|character| self.advance(self.glyph(character)) * size)
            .sum()
    }
}

struct Typefaces([Typeface; 2]);

impl Typefaces {
    fn load() -> io::Result<Self> {
        Ok(Self([
            Typeface::load(FONT_FILES[0])?,
            Typeface::load(FONT_FILES[1])?,
        ]))
    }

    fn get(&self, font: Font) -> &Typeface {
        &self.0[font.index()]
    }
}

struct Line {
    style: Style,
    baseline: f32,
    text: String,
}

struct Layout<'f> {
    faces: &'f Typefaces,
    pages: Vec<Vec<Line>>,
    /// The top of the next line on the current page.
    cursor: f32,
}

impl<'f> Layout<'f> {
    fn new(faces: &'f Typefaces) -> Self {
        Self {
            faces,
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

    fn line(&mut self, style: Style, text: String) {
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
        let faces = self.faces;
        let face = faces.get(style.font);
        for line in wrap(face, &face.printable(&clean(text)), style.size) {
            self.line(style, line);
        }
    }
}

/// The PDF file of `document`.
pub fn render(document: &Document) -> io::Result<Vec<u8>> {
    let faces = Typefaces::load()?;
    let mut layout = Layout::new(&faces);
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
    write_file(&faces, &document.title, &layout.pages)
}

fn write_file(faces: &Typefaces, title: &str, pages: &[Vec<Line>]) -> io::Result<Vec<u8>> {
    let mut remappers: [GlyphRemapper; 2] = std::array::from_fn(|_| GlyphRemapper::new());
    let mut to_unicode: [BTreeMap<u16, char>; 2] = Default::default();
    let mut used = [false; 2];
    let count = pages.len();
    let mut contents = Vec::with_capacity(count);
    for (index, lines) in pages.iter().enumerate() {
        let footer = format!("Page {} of {count}", index + 1);
        let placed = lines
            .iter()
            .map(|line| (line.style, line.baseline, line.text.as_str()))
            .chain([(NOTE, MARGIN - NOTE.size, footer.as_str())]);
        let mut content = Content::new();
        content.begin_text();
        let mut grey = false;
        for (style, baseline, text) in placed {
            if text.is_empty() {
                continue;
            }
            let face = style.font.index();
            let typeface = faces.get(style.font);
            used[face] = true;
            let mut codes = Vec::with_capacity(2 * text.len());
            for character in text.chars() {
                let glyph = typeface.glyph(character);
                let code = remappers[face].remap(glyph);
                codes.extend_from_slice(&code.to_be_bytes());
                let shown = if glyph == typeface.replacement {
                    REPLACEMENT
                } else {
                    character
                };
                to_unicode[face].entry(code).or_insert(shown);
            }
            if style.grey != grey {
                grey = style.grey;
                content.set_fill_gray(if grey { GREY } else { 0.0 });
            }
            content.set_font(Name(FONT_KEYS[face]), style.size);
            content.set_text_matrix([1.0, 0.0, 0.0, 1.0, MARGIN, baseline]);
            content.show(Str(&codes));
        }
        content.end_text();
        contents.push(deflate(&content.finish())?);
    }

    let mut next = Ref::new(1);
    let catalog = next.bump();
    let tree = next.bump();
    let info = next.bump();
    let page_refs: Vec<(Ref, Ref)> = (0..count).map(|_| (next.bump(), next.bump())).collect();
    let font_refs: [Option<[Ref; 5]>; 2] =
        used.map(|used| used.then(|| std::array::from_fn(|_| next.bump())));

    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(tree);
    pdf.pages(tree)
        .kids(page_refs.iter().map(|(page, _)| *page))
        .count(i32::try_from(count).unwrap_or(i32::MAX));
    let title: String = title.chars().filter(|c| printable(*c)).collect();
    pdf.document_info(info)
        .title(TextStr(&title))
        .producer(TextStr("Open Compliance"));
    for ((page_ref, content_ref), content) in page_refs.iter().zip(&contents) {
        {
            let mut page = pdf.page(*page_ref);
            page.media_box(Rect::new(0.0, 0.0, PAGE_WIDTH, PAGE_HEIGHT))
                .parent(tree)
                .contents(*content_ref);
            let mut resources = page.resources();
            let mut fonts = resources.fonts();
            for (face, refs) in font_refs.iter().enumerate() {
                if let Some(refs) = refs {
                    fonts.pair(Name(FONT_KEYS[face]), refs[0]);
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
        let typeface = &faces.0[face];
        let remapper = &remappers[face];
        let subset = subsetter::subset(FONT_FILES[face], 0, remapper)
            .map_err(|_| io::Error::other("the bundled font could not be cut to its glyphs"))?;
        let base = format!(
            "{}+{}",
            subset_tag(FONT_NAMES[face], remapper),
            FONT_NAMES[face]
        );
        let units = |value: i16| f32::from(value) * 1000.0 * typeface.scale;
        let system = || SystemInfo {
            registry: Str(b"Adobe"),
            ordering: Str(b"Identity"),
            supplement: 0,
        };

        pdf.type0_font(type0)
            .base_font(Name(base.as_bytes()))
            .encoding_predefined(Name(b"Identity-H"))
            .descendant_font(cid)
            .to_unicode(cmap_ref);
        {
            let mut cid_font = pdf.cid_font(cid);
            cid_font
                .subtype(CidFontType::Type2)
                .base_font(Name(base.as_bytes()))
                .system_info(system())
                .font_descriptor(descriptor)
                .default_width(0.0)
                .cid_to_gid_map_predefined(Name(b"Identity"));
            let widths: Vec<f32> = remapper
                .remapped_gids()
                .map(|glyph| typeface.advance(glyph) * 1000.0)
                .collect();
            cid_font.widths().consecutive(0, widths);
        }
        let metrics = &typeface.face;
        let bbox = metrics.global_bounding_box();
        pdf.font_descriptor(descriptor)
            .name(Name(base.as_bytes()))
            .flags(FontFlags::NON_SYMBOLIC)
            .bbox(Rect::new(
                units(bbox.x_min),
                units(bbox.y_min),
                units(bbox.x_max),
                units(bbox.y_max),
            ))
            .italic_angle(metrics.italic_angle())
            .ascent(units(metrics.ascender()))
            .descent(units(metrics.descender()))
            .cap_height(units(
                metrics.capital_height().unwrap_or(metrics.ascender()),
            ))
            .stem_v(10.0 + 0.244 * (f32::from(metrics.weight().to_number()) - 50.0))
            .font_file2(file);

        let mut cmap = UnicodeCmap::new(Name(b"Custom"), system());
        for (code, character) in &to_unicode[face] {
            cmap.pair(*code, *character);
        }
        pdf.cmap(cmap_ref, &cmap.finish());

        let compressed = deflate(&subset)?;
        pdf.stream(file, &compressed)
            .filter(Filter::FlateDecode)
            .pair(
                Name(b"Length1"),
                i32::try_from(subset.len()).unwrap_or(i32::MAX),
            );
    }
    Ok(pdf.finish())
}

fn deflate(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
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

/// `text` with line breaks as `\n`, tabs and lone carriage returns as spaces, and no other control
/// characters.
fn clean(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .filter(|c| printable(*c))
        .map(|c| if matches!(c, '\t' | '\r') { ' ' } else { c })
        .collect()
}

/// Splits text into lines no wider than the text width, at spaces where it can and inside a word
/// only when the word alone is wider than a line.
fn wrap(face: &Typeface, text: &str, size: f32) -> Vec<String> {
    let space = face.width(" ", size);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        let mut width = 0.0;
        for word in paragraph.split(' ') {
            let gap = if line.is_empty() { 0.0 } else { space };
            if !line.is_empty() && width + gap + face.width(word, size) > TEXT_WIDTH {
                lines.push(std::mem::take(&mut line));
                width = 0.0;
            }
            if !line.is_empty() {
                line.push(' ');
                width += space;
            }
            for character in word.chars() {
                let advance = face.advance(face.glyph(character)) * size;
                if !line.is_empty() && width + advance > TEXT_WIDTH {
                    lines.push(std::mem::take(&mut line));
                    width = 0.0;
                }
                line.push(character);
                width += advance;
            }
        }
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, io::Read};

    use flate2::read::ZlibDecoder;

    use super::*;

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    /// The offset of every object, read from the cross-reference table, and the trailer.
    fn cross_reference(file: &[u8]) -> (Vec<usize>, String) {
        let text = String::from_utf8_lossy(file);
        let start: usize = text
            .rsplit("startxref")
            .next()
            .and_then(|tail| tail.split_whitespace().next())
            .and_then(|offset| offset.parse().ok())
            .expect("startxref");
        let table = String::from_utf8_lossy(&file[start..]);
        let mut lines = table.lines();
        assert_eq!(lines.next(), Some("xref"));
        let count: usize = lines
            .next()
            .and_then(|range| range.split(' ').nth(1))
            .and_then(|count| count.parse().ok())
            .expect("xref range");
        let offsets: Vec<usize> = lines
            .by_ref()
            .take(count)
            .map(|entry| entry[..10].parse().expect("offset"))
            .collect();
        let trailer = table[table.find("trailer").expect("trailer")..].to_owned();
        (offsets, trailer)
    }

    /// The dictionary of object `number` and its stream, decompressed, if it has one.
    fn object(file: &[u8], offsets: &[usize], number: u32) -> (String, Option<Vec<u8>>) {
        let body = &file[offsets[number as usize]..];
        assert!(body.starts_with(format!("{number} 0 obj").as_bytes()));
        let end = find(body, b"endobj").expect("endobj");
        let Some(stream) = find(body, b"stream").filter(|stream| *stream < end) else {
            return (String::from_utf8_lossy(&body[..end]).into_owned(), None);
        };
        let dict = String::from_utf8_lossy(&body[..stream]).into_owned();
        let length: usize = dict
            .split("/Length ")
            .nth(1)
            .and_then(|tail| tail.split_whitespace().next())
            .and_then(|length| length.parse().ok())
            .expect("stream length");
        let start = stream + b"stream".len() + usize::from(body[stream + 6] == b'\r') + 1;
        let data = &body[start..start + length];
        let data = if dict.contains("/FlateDecode") {
            let mut decoded = Vec::new();
            ZlibDecoder::new(data)
                .read_to_end(&mut decoded)
                .expect("deflated stream");
            decoded
        } else {
            data.to_vec()
        };
        (dict, Some(data))
    }

    /// The object `/key` refers to in a dictionary.
    fn reference(dict: &str, key: &str) -> Option<u32> {
        dict.split(&format!("/{key} "))
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }

    /// A literal string from just after its opening parenthesis: its bytes and the offset after
    /// its closing parenthesis.
    fn literal(data: &[u8], mut at: usize) -> (Vec<u8>, usize) {
        let mut bytes = Vec::new();
        let mut depth = 1;
        loop {
            let byte = data[at];
            at += 1;
            match byte {
                b'\\' => {
                    let digits = data[at..]
                        .iter()
                        .take(3)
                        .take_while(|digit| (b'0'..=b'7').contains(*digit))
                        .count();
                    if digits > 0 {
                        let octal = std::str::from_utf8(&data[at..at + digits]).unwrap();
                        let value = u16::from_str_radix(octal, 8).unwrap();
                        bytes.push(u8::try_from(value & 0xff).unwrap());
                        at += digits;
                    } else {
                        bytes.push(match data[at] {
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b't' => b'\t',
                            b'b' => 8,
                            b'f' => 12,
                            other => other,
                        });
                        at += 1;
                    }
                }
                b'(' => {
                    depth += 1;
                    bytes.push(byte);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return (bytes, at);
                    }
                    bytes.push(byte);
                }
                _ => bytes.push(byte),
            }
        }
    }

    /// Every string a content stream shows, with the name of the font it is shown in.
    fn shown(content: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut shown = Vec::new();
        let (mut font, mut name, mut string) = (String::new(), String::new(), Vec::new());
        let mut at = 0;
        while at < content.len() {
            match content[at] {
                b'/' => {
                    let end = content[at..]
                        .iter()
                        .position(u8::is_ascii_whitespace)
                        .map_or(content.len(), |length| at + length);
                    name = String::from_utf8_lossy(&content[at + 1..end]).into_owned();
                    at = end;
                }
                b'(' => (string, at) = literal(content, at + 1),
                b'<' => {
                    let end = at + find(&content[at..], b">").expect("hex string end");
                    let digits: Vec<u8> = content[at + 1..end]
                        .iter()
                        .copied()
                        .filter(|digit| !digit.is_ascii_whitespace())
                        .collect();
                    string = digits
                        .chunks(2)
                        .map(|pair| {
                            u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
                        })
                        .collect();
                    at = end + 1;
                }
                _ if content[at..].starts_with(b"Tf") => {
                    font = name.clone();
                    at += 2;
                }
                _ if content[at..].starts_with(b"Tj") => {
                    shown.push((font.clone(), std::mem::take(&mut string)));
                    at += 2;
                }
                _ => at += 1,
            }
        }
        shown
    }

    /// A ToUnicode map: each code and the text it stands for.
    fn unicode_map(cmap: &[u8]) -> HashMap<u16, String> {
        let cmap = std::str::from_utf8(cmap).expect("ASCII CMap");
        assert!(!cmap.contains("beginbfrange"));
        let mut map = HashMap::new();
        for section in cmap.split("beginbfchar").skip(1) {
            let section = &section[..section.find("endbfchar").expect("endbfchar")];
            let values: Vec<Vec<u16>> = section
                .split('<')
                .skip(1)
                .map(|value| {
                    let digits = &value[..value.find('>').expect("hex end")];
                    (0..digits.len())
                        .step_by(4)
                        .map(|start| u16::from_str_radix(&digits[start..start + 4], 16).unwrap())
                        .collect()
                })
                .collect();
            for pair in values.chunks(2) {
                map.insert(pair[0][0], String::from_utf16(&pair[1]).expect("UTF-16"));
            }
        }
        map
    }

    /// The text of every page as a reader copies it: each shown string read through its font's
    /// ToUnicode map, one line each.
    fn extract(file: &[u8]) -> Vec<String> {
        let (offsets, trailer) = cross_reference(file);
        let read = |number| object(file, &offsets, number);
        let (catalog, _) = read(reference(&trailer, "Root").expect("root"));
        let (tree, _) = read(reference(&catalog, "Pages").expect("page tree"));
        let kids = &tree[tree.find("/Kids").expect("kids")..];
        let kids = &kids[kids.find('[').unwrap() + 1..kids.find(']').unwrap()];
        let pages: Vec<u32> = kids
            .split_whitespace()
            .step_by(3)
            .map(|number| number.parse().unwrap())
            .collect();
        pages
            .into_iter()
            .map(|page| {
                let (page, _) = read(page);
                let mut maps = HashMap::new();
                for key in ["F1", "F2"] {
                    if let Some(font) = reference(&page, key) {
                        let (font, _) = read(font);
                        let (_, cmap) = read(reference(&font, "ToUnicode").expect("ToUnicode"));
                        maps.insert(key.to_owned(), unicode_map(&cmap.expect("cmap stream")));
                    }
                }
                let (_, content) = read(reference(&page, "Contents").expect("contents"));
                shown(&content.expect("content stream"))
                    .into_iter()
                    .map(|(font, codes)| {
                        codes
                            .chunks(2)
                            .map(|pair| {
                                maps[&font][&u16::from_be_bytes([pair[0], pair[1]])].clone()
                            })
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .collect()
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
        let file = render(&document).expect("pdf");
        assert!(file.starts_with(b"%PDF-1.7"));
        assert!(file.trim_ascii_end().ends_with(b"%%EOF"));
        let (offsets, _) = cross_reference(&file);
        assert!(offsets.len() > 1);
        for (number, offset) in offsets.iter().enumerate().skip(1) {
            let object = format!("{number} 0 obj");
            assert!(file[*offset..].starts_with(object.as_bytes()), "{object}");
        }
        assert_eq!(
            extract(&file),
            ["Context issues (4.1)\nRecords\nOwner\nPriya (Shah)\\\nPage 1 of 1"]
        );
    }

    #[test]
    fn turkish_and_the_other_scripts_the_faces_carry_read_back_from_an_embedded_font() {
        let turkish = "ğüşıöç ĞÜŞİÖÇ";
        let others = "Größe élève Łódź Политика Πολιτική bảo mật đổi";
        let document = Document {
            title: format!("Bağlam {turkish}"),
            blocks: vec![
                Block::Heading(turkish.to_owned()),
                Block::Field {
                    label: "Sahibi".to_owned(),
                    value: turkish.to_owned(),
                },
                Block::Paragraph(others.to_owned()),
            ],
        };
        let file = render(&document).expect("pdf");
        let (offsets, _) = cross_reference(&file);
        let text = String::from_utf8_lossy(&file);
        let fonts: Vec<u32> = text
            .match_indices("/FontFile2 ")
            .map(|(at, _)| reference(&text[at..], "FontFile2").unwrap())
            .collect();
        assert_eq!(fonts.len(), 2, "one embedded font for each face");
        let whole = FONT_FILES
            .iter()
            .map(|data| {
                Face::parse(data, 0)
                    .expect("bundled font")
                    .number_of_glyphs()
            })
            .min()
            .unwrap();
        for font in fonts {
            let (dict, data) = object(&file, &offsets, font);
            assert!(dict.contains("/Length1 "), "{dict}");
            let data = data.expect("font stream");
            let face = Face::parse(&data, 0).expect("an embedded TrueType font");
            assert!(face.tables().glyf.is_some());
            assert!(
                face.number_of_glyphs() < whole,
                "a subset of the glyphs shown"
            );
        }
        assert_eq!(
            extract(&file),
            [format!(
                "Bağlam {turkish}\n{turkish}\nSahibi\n{turkish}\n{others}\nPage 1 of 1"
            )]
        );
    }

    #[test]
    fn characters_the_faces_lack_print_as_plain_text_or_the_replacement_mark() {
        let document = Document {
            title: "Scope".to_owned(),
            blocks: vec![Block::Paragraph(
                "Owner 漢字 here.\nDone \u{2713} \u{2192} next \u{2610} open \u{2717} no."
                    .to_owned(),
            )],
        };
        assert_eq!(
            extract(&render(&document).expect("pdf")),
            ["Scope\nOwner \u{FFFD}\u{FFFD} here.\nDone [x] -> next [ ] open x no.\nPage 1 of 1"]
        );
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
        let pages = extract(&render(&document).expect("pdf"));
        let count = pages.len();
        assert!(count > 3, "{count} pages");
        for (index, page) in pages.iter().enumerate() {
            let number = format!("Page {} of {count}", index + 1);
            assert!(page.ends_with(&number), "{number}");
        }
        let faces = Typefaces::load().expect("fonts");
        let face = faces.get(Font::Regular);
        let words = wrap(face, &word.repeat(60), BODY.size);
        let letters = wrap(face, &"W".repeat(200), BODY.size);
        assert!(words.len() > 1 && letters.len() > 1);
        for line in words.iter().chain(&letters) {
            assert!(face.width(line, BODY.size) <= TEXT_WIDTH + 0.01, "{line}");
        }
    }
}
