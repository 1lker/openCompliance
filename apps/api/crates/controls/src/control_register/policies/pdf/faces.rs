//! The bundled faces of the PDF files: Roboto, and a Noto Sans face for each other script (all OFL,
//! see `fonts/NOTICE.txt`). Each face a file uses is embedded as a subset with a ToUnicode map, so
//! its text prints offline and can be searched and copied. Scripts whose letters join, stack or
//! carry marks are laid out by `harfrust`, the HarfBuzz project's own port to Rust. The common
//! arrows and check marks Roboto lacks print as plain text. A character no face carries prints as
//! U+FFFD and is reported, so that a person is told before they take the file.

use std::{collections::BTreeMap, sync::OnceLock};

use harfrust::{
    Buffer, ClusterLevel, Direction, Font as FontData, GlyphId, Script, ShapeOptions, ShapePlan,
    ShaperFont, Tag, font::attribute, shape,
};
use pdf_writer::{
    Name, Str,
    types::{FontFlags, SystemInfo, UnicodeCmap},
};
use read_fonts::{FontRef, types::F48Dot16};
use sha2::{Digest, Sha256};
use subsetter::GlyphRemapper;
use unicode_normalization::{UnicodeNormalization, char::compose, char::is_combining_mark};

use super::{direction, markdown::Style};

/// The faces a file can embed: the four of Roboto, in the order of [`Style::index`], then the one
/// for Chinese, Japanese and Korean, then those whose text is laid out by its own rules.
pub(crate) const FACES: usize = 11;
const EAST_ASIAN: usize = 4;
const FIRST_SHAPED: usize = 5;

const FONT_FILES: [&[u8]; FACES] = [
    include_bytes!("fonts/Roboto-Regular.ttf"),
    include_bytes!("fonts/Roboto-Bold.ttf"),
    include_bytes!("fonts/Roboto-Italic.ttf"),
    include_bytes!("fonts/Roboto-BoldItalic.ttf"),
    include_bytes!("fonts/NotoSansCJKjp-Regular.otf"),
    include_bytes!("fonts/NotoSansArabic-Regular.ttf"),
    include_bytes!("fonts/NotoSansHebrew-Regular.ttf"),
    include_bytes!("fonts/NotoSansThai-Regular.ttf"),
    include_bytes!("fonts/NotoSansDevanagari-Regular.ttf"),
    include_bytes!("fonts/NotoSansArmenian-Regular.ttf"),
    include_bytes!("fonts/NotoSansGeorgian-Regular.ttf"),
];
const FONT_NAMES: [&str; FACES] = [
    "Roboto-Regular",
    "Roboto-Bold",
    "Roboto-Italic",
    "Roboto-BoldItalic",
    "NotoSansCJKjp-Regular",
    "NotoSansArabic-Regular",
    "NotoSansHebrew-Regular",
    "NotoSansThai-Regular",
    "NotoSansDevanagari-Regular",
    "NotoSansArmenian-Regular",
    "NotoSansGeorgian-Regular",
];
const REPLACEMENT: char = '\u{FFFD}';

/// How wide the outline is that makes text bold in a face other than Roboto, as a share of the
/// font size: only their regular faces are bundled, because the bold one for Chinese, Japanese and
/// Korean alone would add 8.5 MB.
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
    /// The line from left to right; the `face` of a run is an index into `fonts`.
    pub runs: Vec<Run>,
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
                let face = used.iter().position(|&face| face == run.face)?;
                Some(Run { face, ..run })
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

/// What a record says in the place of a stored value it cannot show, which nobody can still change.
const CANNOT_SHOW: &str = "Written in characters this file cannot show";

/// What a file says when it prints a mark in the place of characters it cannot show.
pub(crate) const CHARACTERS_NOTE: &str =
    "This file cannot show some characters and prints a mark in the place of each.";

/// `text` when a file can show all of it, and otherwise a sentence that says it cannot. For a
/// value that is already stored, such as the name an earlier signer typed.
pub fn shown(text: &str) -> Result<String, RenderError> {
    Ok(if missing_characters(text)?.is_empty() {
        text
    } else {
        CANNOT_SHOW
    }
    .to_owned())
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

/// Whether `character` only tells in which direction the text around it runs.
fn is_direction_mark(character: char) -> bool {
    matches!(character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// The script of each face from [`FIRST_SHAPED`] on.
const SHAPED_SCRIPTS: [Script; FACES - FIRST_SHAPED] = [
    Script::ARABIC,
    Script::HEBREW,
    Script::THAI,
    Script::DEVANAGARI,
    Script::ARMENIAN,
    Script::GEORGIAN,
];

struct Program {
    data: FontData,
    scale: f32,
    /// How the face lays its script out from left to right, and from right to left. Working it out
    /// takes far longer than laying out a line with it.
    plans: [OnceLock<ShapePlan>; 2],
}

impl Program {
    fn load(face: usize) -> Result<Self, RenderError> {
        let data = FontData::new(FONT_FILES[face], 0).ok_or(RenderError)?;
        let scale = 1.0 / f32::from(data.units_per_em());
        Ok(Self {
            data,
            scale,
            plans: Default::default(),
        })
    }

    fn glyph(&self, character: char) -> Option<u16> {
        self.data
            .charmap()
            .map_unicode(character)
            .and_then(|glyph| u16::try_from(glyph.to_u32()).ok())
    }

    /// The glyph's own advance, which the file states for it.
    fn advance(&self, glyph: u16) -> f32 {
        self.data.glyph_metrics().h_advance(GlyphId::from(glyph)) * self.scale
    }
}

/// One glyph in its place, in shares of the font size.
struct Drawn {
    face: usize,
    glyph: u16,
    /// The text it stands for: more than one character for joined letters, and none for a glyph
    /// whose text another one carries.
    text: String,
    /// How far it is drawn from where the line has come to, to the right and up.
    shift: [f32; 2],
    /// How far the line moves on.
    advance: f32,
    /// The character no face carries, in whose place this glyph is drawn.
    missing: Option<char>,
}

/// One style of text: a Roboto face, and the faces for what it lacks.
pub(crate) struct Font {
    style: usize,
    own: Program,
    /// The faces from [`EAST_ASIAN`] on.
    others: Vec<Program>,
}

impl Font {
    fn load(style: usize) -> Result<Self, RenderError> {
        Ok(Self {
            style,
            own: Program::load(style)?,
            others: (EAST_ASIAN..FACES)
                .map(Program::load)
                .collect::<Result<_, _>>()?,
        })
    }

    fn program(&self, face: usize) -> &Program {
        if face < EAST_ASIAN {
            &self.own
        } else {
            &self.others[face - EAST_ASIAN]
        }
    }

    /// Draws a character of a script that is written one glyph after the other.
    fn draw(&self, character: char, out: &mut impl FnMut(Drawn)) {
        if is_direction_mark(character)
            || (is_invisible(character) && self.own.glyph(character).is_none())
        {
            return;
        }
        let mut drawn = |face, glyph, character: char, missing| {
            out(Drawn {
                face,
                glyph,
                text: character.into(),
                shift: [0.0; 2],
                advance: self.program(face).advance(glyph),
                missing,
            });
        };
        if let Some(glyph) = self.own.glyph(character) {
            drawn(self.style, glyph, character, None);
        } else if let Some(text) = stand_in(character) {
            for character in text.chars() {
                let glyph = self.own.glyph(character).unwrap_or(0);
                drawn(self.style, glyph, character, None);
            }
        } else if let Some(glyph) = self.program(EAST_ASIAN).glyph(character) {
            drawn(EAST_ASIAN, glyph, character, None);
        } else {
            let glyph = self.own.glyph(REPLACEMENT).unwrap_or(0);
            drawn(self.style, glyph, REPLACEMENT, Some(character));
        }
    }

    /// Draws text of the scripts [`Font::draw`] knows, the parts of a kana or Hangul syllable as
    /// the whole one.
    fn draw_plain(&self, text: &str, out: &mut impl FnMut(Drawn)) {
        let mut held: Option<char> = None;
        for character in text.chars() {
            if let Some(before) = held {
                if is_syllable_part(character)
                    && let Some(whole) = compose(before, character)
                {
                    held = Some(whole);
                    continue;
                }
                self.draw(before, out);
            }
            held = Some(character);
        }
        if let Some(last) = held {
            self.draw(last, out);
        }
    }

    /// Lays out text of one face by the script's own rules: letters that join, stack or carry
    /// marks. The glyphs come from left to right, also for Arabic and Hebrew.
    fn draw_shaped(
        &self,
        face: usize,
        text: &str,
        is_right_to_left: bool,
        out: &mut impl FnMut(Drawn),
    ) {
        let program = self.program(face);
        let mut buffer = Buffer::new();
        buffer.push_str(text);
        buffer.set_cluster_level(ClusterLevel::Characters);
        let direction = if is_right_to_left {
            Direction::RightToLeft
        } else {
            Direction::LeftToRight
        };
        let script = SHAPED_SCRIPTS[face - FIRST_SHAPED];
        buffer.set_direction(direction);
        buffer.set_script(Some(script));
        let plan = program.plans[usize::from(is_right_to_left)]
            .get_or_init(|| ShapePlan::new(&program.data, direction, Some(script), None, &[]));
        let options = ShapeOptions::new().plan(Some(plan));
        if shape(&ShaperFont::new(&program.data), &mut buffer, options).is_err()
            || !buffer.allocation_successful()
        {
            // The plan does not match the buffer, or the text needs more work than the layout
            // allows, which leaves it half laid out: print marks and report its characters.
            self.draw_plain(text, out);
            return;
        }
        // The glyphs that stand for the text from each place in it.
        let mut clusters: BTreeMap<usize, Vec<u16>> = BTreeMap::new();
        for info in buffer.glyph_infos() {
            clusters
                .entry(info.cluster as usize)
                .or_default()
                .push(info.glyph_id as u16);
        }
        let mut told = None;
        for (info, position) in buffer.glyph_infos().iter().zip(buffer.glyph_positions()) {
            let start = info.cluster as usize;
            let glyph = info.glyph_id as u16;
            let end = clusters
                .range(start + 1..)
                .next()
                .map_or(text.len(), |(&next, _)| next);
            let part = &text[start..end];
            if part.chars().all(is_invisible) {
                continue;
            }
            let glyphs = &clusters[&start];
            let own = |glyph: u16| part.nfkd().find(|&c| program.glyph(c) == Some(glyph));
            let shown = if glyphs.len() == 1 {
                part.to_owned()
            } else if glyphs.iter().all(|&glyph| own(glyph).is_some()) {
                own(glyph).map(String::from).unwrap_or_default()
            } else if told != Some(start) {
                part.to_owned()
            } else {
                String::new()
            };
            told = Some(start);
            out(Drawn {
                face,
                glyph,
                text: shown,
                shift: [position.x_offset, position.y_offset].map(|v| v as f32 * program.scale),
                advance: position.x_advance as f32 * program.scale,
                missing: None,
            });
        }
    }

    /// The face that lays `character` out by its script's rules, unless it is written one glyph
    /// after the other. A mark or a joiner stays with the letters before it, in `current`.
    fn shaped_face(&self, character: char, current: Option<usize>) -> Option<usize> {
        if is_direction_mark(character) {
            return None;
        }
        let carries = |face: usize| self.program(face).glyph(character).is_some();
        if let Some(face) = current
            && (is_invisible(character) || (is_combining_mark(character) && carries(face)))
        {
            return current;
        }
        if self.own.glyph(character).is_some()
            || stand_in(character).is_some()
            || carries(EAST_ASIAN)
        {
            return None;
        }
        (FIRST_SHAPED..FACES).find(|&face| carries(face))
    }

    /// Calls `out` with each glyph `text` prints as, from left to right.
    fn draw_all(&self, text: &str, mut out: impl FnMut(Drawn)) {
        let text: String = text.chars().filter(|c| !c.is_control()).collect();
        for stretch in direction::stretches(&text, None) {
            let mut parts: Vec<(Option<usize>, String)> = Vec::new();
            for character in text[stretch.range].chars() {
                let current = parts.last().and_then(|(face, _)| *face);
                let face = self.shaped_face(character, current);
                match parts.last_mut() {
                    Some((last, part)) if *last == face => part.push(character),
                    _ => parts.push((face, character.into())),
                }
            }
            if stretch.is_right_to_left {
                parts.reverse();
            }
            for (face, part) in parts {
                match face {
                    Some(face) => {
                        self.draw_shaped(face, &part, stretch.is_right_to_left, &mut out);
                    }
                    None if stretch.is_right_to_left => {
                        self.draw_plain(&direction::reversed(&part), &mut out);
                    }
                    None => self.draw_plain(&part, &mut out),
                }
            }
        }
    }

    pub(crate) fn width(&self, text: &str, size: f32) -> f32 {
        let mut width = 0.0;
        self.draw_all(text, |drawn| width += drawn.advance);
        width * size
    }
}

pub(crate) struct Fonts([Font; EAST_ASIAN]);

/// The faces as read, which every file and every check of a text shares.
static FONTS: OnceLock<Fonts> = OnceLock::new();

impl Fonts {
    pub(crate) fn load() -> Result<&'static Self, RenderError> {
        if let Some(fonts) = FONTS.get() {
            return Ok(fonts);
        }
        let fonts = Self([
            Font::load(0)?,
            Font::load(1)?,
            Font::load(2)?,
            Font::load(3)?,
        ]);
        Ok(FONTS.get_or_init(|| fonts))
    }

    pub(crate) fn get(&self, style: Style) -> &Font {
        &self.0[style.index()]
    }
}

/// Text of one face at one height, from left to right.
pub struct Run {
    pub face: usize,
    /// How far above the line it is drawn, as a share of the font size.
    pub rise: f32,
    /// Text as two-byte codes of the face, each part after a move to the left in thousandths of
    /// the font size, as the PDF operator `TJ` takes them.
    pub parts: Vec<(f32, Vec<u8>)>,
    /// The text is bold and its face is not, so its outline is drawn too.
    pub(crate) is_bold_drawn: bool,
}

/// A move smaller than this, as a share of the font size, is only a rounding difference.
const NO_MOVE: f32 = 0.0001;

#[derive(Default)]
struct Subset {
    remapper: GlyphRemapper,
    /// The text each code prints.
    to_unicode: BTreeMap<u16, String>,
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
        let is_bold = font.own.data.default_attributes().weight >= attribute::Weight::BOLD;
        // How far the next glyph is from where the file's own advances have come to.
        let mut ahead = 0.0;
        font.draw_all(text, |drawn| {
            let subset = &mut self.faces[drawn.face];
            let code = subset.remapper.remap(drawn.glyph);
            let shown = subset.to_unicode.entry(code).or_default();
            if shown.is_empty() {
                *shown = drawn.text;
            }
            if let Some(character) = drawn.missing
                && !self.missing.contains(&character)
            {
                self.missing.push(character);
            }
            let [right, rise] = drawn.shift;
            let start = ahead + right;
            ahead = drawn.advance - right - font.program(drawn.face).advance(drawn.glyph);
            let codes = code.to_be_bytes();
            let part = |start: f32| (-start * 1000.0, codes.to_vec());
            match runs.last_mut() {
                Some(run) if run.face == drawn.face && (run.rise - rise).abs() < NO_MOVE => {
                    match run.parts.last_mut() {
                        Some((_, last)) if start.abs() < NO_MOVE => last.extend_from_slice(&codes),
                        _ => run.parts.push(part(start)),
                    }
                }
                _ => runs.push(Run {
                    face: drawn.face,
                    rise,
                    parts: vec![part(if start.abs() < NO_MOVE { 0.0 } else { start })],
                    is_bold_drawn: is_bold && drawn.face >= EAST_ASIAN,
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
        let units = |value: F48Dot16| value.to_f32() * 1000.0 * program.scale;
        let metrics = program.data.metrics();
        let line = metrics.h_line().ok_or(RenderError)?;
        let attributes = program.data.default_attributes();
        let italic_angle = program.data.style_metrics().italic_angle;
        let mut flags = FontFlags::NON_SYMBOLIC;
        if attributes.style != attribute::Style::Normal {
            flags |= FontFlags::ITALIC;
        }
        let mut cmap = UnicodeCmap::new(Name(b"Custom"), identity());
        for (code, text) in to_unicode {
            if !text.is_empty() {
                cmap.pair_with_multiple(*code, text.chars());
            }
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
                units(metrics.bounds.x_min),
                units(metrics.bounds.y_min),
                units(metrics.bounds.x_max),
                units(metrics.bounds.y_max),
            ],
            italic_angle: italic_angle.unwrap_or_default().to_f32(),
            ascent: units(line.ascender),
            descent: units(line.descender),
            cap_height: units(metrics.cap_height.unwrap_or(line.ascender)),
            stem_v: 10.0 + 0.244 * (attributes.weight.value() - 50.0),
            font_file,
            to_unicode: cmap.finish().into_vec(),
        })
    }
}

/// The CFF font program inside an OpenType file, or `None` for a TrueType one.
fn cff_table(font_file: &[u8]) -> Option<Vec<u8>> {
    let cff = FontRef::new(font_file)
        .ok()?
        .table_data(Tag::new(b"CFF "))?;
    Some(cff.as_bytes().to_vec())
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
