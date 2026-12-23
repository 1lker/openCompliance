//! The bundled faces of the PDF files: Roboto, and Noto Sans CJK for the Chinese, Japanese and
//! Korean characters Roboto lacks (both OFL, see `fonts/NOTICE.txt`). Each face a file uses is
//! embedded as a subset with a ToUnicode map, so its text prints offline and can be searched and
//! copied. The common arrows and check marks Roboto lacks print as plain text. A character no face
//! carries prints as U+FFFD and is reported, so that a person is told before they take the file.

use std::collections::BTreeMap;

use pdf_writer::{
    Name, Str,
    types::{FontFlags, SystemInfo, UnicodeCmap},
};
use sha2::{Digest, Sha256};
use subsetter::GlyphRemapper;
use ttf_parser::{Face, GlyphId, RawFace, Tag};
use unicode_normalization::char::compose;

use super::markdown::Style;

/// The faces a file can embed: the four of Roboto, in the order of [`Style::index`], then the one
/// for Chinese, Japanese and Korean.
pub(crate) const FACES: usize = 5;
const EAST_ASIAN: usize = 4;

const FONT_FILES: [&[u8]; FACES] = [
    include_bytes!("fonts/Roboto-Regular.ttf"),
    include_bytes!("fonts/Roboto-Bold.ttf"),
    include_bytes!("fonts/Roboto-Italic.ttf"),
    include_bytes!("fonts/Roboto-BoldItalic.ttf"),
    include_bytes!("fonts/NotoSansCJKjp-Regular.otf"),
];
const FONT_NAMES: [&str; FACES] = [
    "Roboto-Regular",
    "Roboto-Bold",
    "Roboto-Italic",
    "Roboto-BoldItalic",
    "NotoSansCJKjp-Regular",
];
const REPLACEMENT: char = '\u{FFFD}';

/// How wide the outline is that makes Chinese, Japanese and Korean text bold, as a share of the
/// font size: only the regular face is bundled, because a second one would add 8.5 MB.
pub(crate) const SYNTHETIC_BOLD: f32 = 0.03;

/// The bundled faces could not be read or cut down; the file is not written.
#[derive(Debug)]
pub struct RenderError;

/// The kind of outlines an embedded face holds, which decides how a PDF embeds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outlines {
    /// A TrueType file: a CIDFontType2 font with a `FontFile2`.
    TrueType,
    /// A bare CFF font program: a CIDFontType0 font with a `FontFile3` of subtype `CIDFontType0C`.
    Cff,
}

/// What a PDF needs to embed one bundled face as a subset (ISO 32000-1, 9.6.4 and 9.7): a Type 0
/// font with Identity-H codes over a CID font of these widths and this descriptor, and a ToUnicode
/// map so that its text can be searched and copied.
pub struct EmbeddedFont {
    /// The subset's name, its tag first: `ABCDEF+Roboto-Regular`.
    pub base_font: String,
    pub outlines: Outlines,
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
    /// The subset's font program, not compressed.
    pub font_file: Vec<u8>,
    /// The ToUnicode CMap.
    pub to_unicode: Vec<u8>,
}

impl EmbeddedFont {
    /// The name of the Type 0 font: a CFF font's carries the encoding too (ISO 32000-1, 9.7.6.2).
    pub fn type0_name(&self) -> String {
        match self.outlines {
            Outlines::TrueType => self.base_font.clone(),
            Outlines::Cff => format!("{}-Identity-H", self.base_font),
        }
    }
}

/// One line of text in the bundled regular faces, for a PDF another writer adds it to.
pub struct EmbeddedLine {
    /// The line in reading order: an index into `fonts`, and text as two-byte codes of that font.
    pub runs: Vec<(usize, Vec<u8>)>,
    /// How wide the line is at a font size of 1.
    pub width: f32,
    pub fonts: Vec<EmbeddedFont>,
}

/// `text` in the bundled regular faces, embedded as subsets of only the glyphs it uses. Every
/// character the faces carry prints as itself, as in a policy PDF.
pub fn embedded_line(text: &str) -> Result<EmbeddedLine, RenderError> {
    let fonts = Fonts::load()?;
    let font = fonts.get(Style::Regular);
    let mut subsets = Subsets::default();
    let runs = subsets.encode(font, text);
    let used: Vec<usize> = (0..FACES).filter(|&face| subsets.uses(face)).collect();
    Ok(EmbeddedLine {
        runs: runs
            .into_iter()
            .filter_map(|run| {
                let font = used.iter().position(|&face| face == run.face)?;
                Some((font, run.codes))
            })
            .collect(),
        width: font.width(text, 1.0),
        fonts: used
            .iter()
            .map(|&face| subsets.embed(face))
            .collect::<Result<_, _>>()?,
    })
}

/// The characters of `text` no bundled face carries, each once, in the order they appear: they
/// would print as U+FFFD.
pub fn missing_characters(text: &str) -> Result<Vec<char>, RenderError> {
    let fonts = Fonts::load()?;
    let mut subsets = Subsets::default();
    subsets.encode(fonts.get(Style::Regular), text);
    Ok(subsets.into_missing())
}

/// The plain text that prints for a character Roboto lacks: the arrows and check marks a policy
/// uses in its lists and tables.
fn stand_in(character: char) -> Option<&'static str> {
    Some(match character {
        '\u{2192}' => "->",
        '\u{2190}' => "<-",
        '\u{2713}' | '\u{2714}' | '\u{2611}' | '\u{2612}' | '\u{2705}' => "[x]",
        '\u{2610}' => "[ ]",
        '\u{2717}' | '\u{2718}' | '\u{274C}' | '\u{2716}' => "x",
        _ => return None,
    })
}

/// Whether `character` shows nothing itself: a joiner, a direction mark, or a selector of another
/// form of the character before it, which then prints in its usual form.
fn is_invisible(character: char) -> bool {
    matches!(character,
        '\u{AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
        | '\u{E0100}'..='\u{E01EF}')
}

/// Whether `character` may be one part of a kana or Hangul syllable that a file name or a text
/// from a Mac holds in parts, which only the whole syllable's glyph draws well.
fn is_syllable_part(character: char) -> bool {
    matches!(character, '\u{3099}' | '\u{309A}' | '\u{1161}'..='\u{1175}' | '\u{11A8}'..='\u{11C2}')
}

struct Program {
    face: Face<'static>,
    scale: f32,
}

impl Program {
    fn load(face: usize) -> Result<Self, RenderError> {
        let face = Face::parse(FONT_FILES[face], 0).map_err(|_| RenderError)?;
        let scale = 1.0 / f32::from(face.units_per_em().max(1));
        Ok(Self { face, scale })
    }

    fn glyph(&self, character: char) -> Option<u16> {
        self.face.glyph_index(character).map(|glyph| glyph.0)
    }

    fn advance(&self, glyph: u16) -> f32 {
        f32::from(self.face.glyph_hor_advance(GlyphId(glyph)).unwrap_or(0)) * self.scale
    }
}

/// How one character prints.
struct Drawn {
    face: usize,
    glyph: u16,
    character: char,
    advance: f32,
    is_missing: bool,
}

/// One style of text: a Roboto face, and the face for what it lacks.
pub(crate) struct Font {
    style: usize,
    own: Program,
    east_asian: Program,
}

impl Font {
    fn load(style: usize) -> Result<Self, RenderError> {
        Ok(Self {
            style,
            own: Program::load(style)?,
            east_asian: Program::load(EAST_ASIAN)?,
        })
    }

    fn draw(&self, character: char, out: &mut impl FnMut(Drawn)) {
        if is_invisible(character) && self.own.glyph(character).is_none() {
            return;
        }
        let mut drawn = |face, program: &Program, glyph, character, is_missing| {
            out(Drawn {
                face,
                glyph,
                character,
                advance: program.advance(glyph),
                is_missing,
            });
        };
        if let Some(glyph) = self.own.glyph(character) {
            drawn(self.style, &self.own, glyph, character, false);
        } else if let Some(text) = stand_in(character) {
            for character in text.chars() {
                let glyph = self.own.glyph(character).unwrap_or(0);
                drawn(self.style, &self.own, glyph, character, false);
            }
        } else if let Some(glyph) = self.east_asian.glyph(character) {
            drawn(EAST_ASIAN, &self.east_asian, glyph, character, false);
        } else {
            let glyph = self.own.glyph(REPLACEMENT).unwrap_or(0);
            drawn(self.style, &self.own, glyph, character, true);
        }
    }

    /// Calls `out` with each glyph `text` prints as, in order.
    fn draw_all(&self, text: &str, mut out: impl FnMut(Drawn)) {
        let mut held: Option<char> = None;
        for character in text.chars().filter(|character| !character.is_control()) {
            if let Some(before) = held {
                if is_syllable_part(character)
                    && let Some(whole) = compose(before, character)
                {
                    held = Some(whole);
                    continue;
                }
                self.draw(before, &mut out);
            }
            held = Some(character);
        }
        if let Some(last) = held {
            self.draw(last, &mut out);
        }
    }

    pub(crate) fn width(&self, text: &str, size: f32) -> f32 {
        let mut width = 0.0;
        self.draw_all(text, |drawn| width += drawn.advance);
        width * size
    }
}

pub(crate) struct Fonts([Font; EAST_ASIAN]);

impl Fonts {
    pub(crate) fn load() -> Result<Self, RenderError> {
        Ok(Self([
            Font::load(0)?,
            Font::load(1)?,
            Font::load(2)?,
            Font::load(3)?,
        ]))
    }

    pub(crate) fn get(&self, style: Style) -> &Font {
        &self.0[style.index()]
    }
}

/// Text of one face, as its two-byte codes in the file.
pub(crate) struct Run {
    pub(crate) face: usize,
    pub(crate) codes: Vec<u8>,
    /// The text is bold and its face is not, so its outline is drawn too.
    pub(crate) is_bold_drawn: bool,
}

#[derive(Default)]
struct Subset {
    remapper: GlyphRemapper,
    /// The character each code prints.
    to_unicode: BTreeMap<u16, char>,
}

/// What one file uses of each face, collected as its text is written.
#[derive(Default)]
pub(crate) struct Subsets {
    faces: [Subset; FACES],
    missing: Vec<char>,
}

impl Subsets {
    /// `text` as runs of codes of the faces that print it.
    pub(crate) fn encode(&mut self, font: &Font, text: &str) -> Vec<Run> {
        let mut runs: Vec<Run> = Vec::new();
        let is_bold = font.own.face.is_bold();
        font.draw_all(text, |drawn| {
            let subset = &mut self.faces[drawn.face];
            let code = subset.remapper.remap(drawn.glyph);
            let shown = if drawn.is_missing {
                REPLACEMENT
            } else {
                drawn.character
            };
            subset.to_unicode.entry(code).or_insert(shown);
            if drawn.is_missing && !self.missing.contains(&drawn.character) {
                self.missing.push(drawn.character);
            }
            match runs.last_mut() {
                Some(run) if run.face == drawn.face => {
                    run.codes.extend_from_slice(&code.to_be_bytes());
                }
                _ => runs.push(Run {
                    face: drawn.face,
                    codes: code.to_be_bytes().to_vec(),
                    is_bold_drawn: is_bold && drawn.face == EAST_ASIAN,
                }),
            }
        });
        runs
    }

    pub(crate) fn uses(&self, face: usize) -> bool {
        !self.faces[face].to_unicode.is_empty()
    }

    pub(crate) fn into_missing(self) -> Vec<char> {
        self.missing
    }

    /// The subset of `face` that holds the glyphs the text gave codes to.
    pub(crate) fn embed(&self, face: usize) -> Result<EmbeddedFont, RenderError> {
        let Subset {
            remapper,
            to_unicode,
        } = &self.faces[face];
        let program = Program::load(face)?;
        let font_file =
            subsetter::subset(FONT_FILES[face], 0, remapper).map_err(|_| RenderError)?;
        let (outlines, font_file) = match cff_table(&font_file) {
            Some(cff) => (Outlines::Cff, cff),
            None => (Outlines::TrueType, font_file),
        };
        let units = |value: i16| f32::from(value) * 1000.0 * program.scale;
        let data = &program.face;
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
            outlines,
            widths: remapper
                .remapped_gids()
                .map(|glyph| program.advance(glyph) * 1000.0)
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
}

/// The CFF font program inside an OpenType file, or `None` for a TrueType one.
fn cff_table(font_file: &[u8]) -> Option<Vec<u8>> {
    let tables = RawFace::parse(font_file, 0).ok()?;
    tables.table(Tag::from_bytes(b"CFF ")).map(<[u8]>::to_vec)
}

pub(crate) fn identity() -> SystemInfo<'static> {
    SystemInfo {
        registry: Str(b"Adobe"),
        ordering: Str(b"Identity"),
        supplement: 0,
    }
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
