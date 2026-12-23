//! How a filled field looks: its background and border as the form has them, and the answer in the
//! faces the policy PDFs embed, so that every letter shows in every viewer. The text wraps and
//! shrinks to the field; past the smallest size its start is drawn, and a viewer that opens the
//! field shows the rest.

use lopdf::{Dictionary, Document, IncrementalDocument, Object, ObjectId, Stream, dictionary};

use crate::{
    control_register::policies::pdf::{
        BoxLine, FACES, Fonts, RenderError, Style as Face, Subsets, box_lines,
    },
    pdf_load::add_font_objects,
    pdf_process::Unstampable,
};

/// The size of the text where the form leaves it to the viewer, in points: in a field of one line
/// at most, and in one of several.
const LINE_SIZE_MAX: f32 = 12.0;
const TEXT_SIZE: f32 = 10.0;
/// The smallest size an answer shrinks to, and by how much it shrinks at a time.
const SIZE_MIN: f32 = 6.0;
const SIZE_STEP: f32 = 0.5;
/// How much of a field's height one line of text takes, and how far its lines are apart.
const LINE_SHARE: f32 = 0.75;
const LEADING: f32 = 1.2;
/// The height of the letters' body above and below the baseline, as shares of the size.
const ASCENT: f32 = 0.93;
const DESCENT: f32 = 0.24;
/// The least room between a field's edge and its text, in points.
const PADDING_MIN: f32 = 2.0;
/// The largest page a PDF may have, in points, which also bounds a field.
const SIDE_MAX: f32 = 14_400.0;
/// The narrowest a letter is on average, as a share of the size, to tell how much text could show.
const LETTER_WIDTH_MIN: f32 = 0.2;

/// How the form sets a field's text.
#[derive(Clone, Debug)]
pub(super) struct Style {
    /// `None` where the viewer chooses.
    size: Option<f32>,
    /// The operator that sets the text's colour.
    color: String,
    /// 0 is left, 1 centred and 2 right.
    alignment: i64,
    is_multi_line: bool,
}

impl Style {
    /// Reads a default appearance such as `/Helv 0 Tf 0 0 0.5 rg`.
    pub(super) fn read(appearance: &[u8], alignment: i64, is_multi_line: bool) -> Self {
        let text = String::from_utf8_lossy(appearance);
        let tokens: Vec<&str> = text.split_whitespace().collect();
        let numbers = |operator: &str, count: usize| -> Option<Vec<f32>> {
            let at = tokens.iter().rposition(|token| *token == operator)?;
            tokens
                .get(at.checked_sub(count)?..at)?
                .iter()
                .map(|token| {
                    token
                        .parse::<f32>()
                        .ok()
                        .filter(|number| number.is_finite())
                })
                .collect()
        };
        let color = [("k", 4), ("rg", 3), ("g", 1)]
            .iter()
            .find_map(|(operator, count)| Some(color(&numbers(operator, *count)?, operator)))
            .unwrap_or_else(|| "0 g".to_owned());
        Self {
            size: numbers("Tf", 1)
                .map(|size| size[0])
                .filter(|size| (1.0..=SIDE_MAX).contains(size)),
            color,
            alignment,
            is_multi_line,
        }
    }
}

fn color(parts: &[f32], operator: &str) -> String {
    let mut written: Vec<String> = parts
        .iter()
        .map(|part| format!("{:.3}", part.clamp(0.0, 1.0)))
        .collect();
    written.push(operator.to_owned());
    written.join(" ")
}

fn number(document: &Document, value: &Object) -> Option<f32> {
    let number = document.dereference(value).ok()?.1.as_float().ok()?;
    number.is_finite().then_some(number)
}

/// Where a widget stands on its page, or `None` when it takes no room there.
pub(super) fn area(document: &Document, widget: &Dictionary) -> Option<[f32; 4]> {
    let corners = widget.get_deref(b"Rect", document).ok()?.as_array().ok()?;
    let corners: Vec<f32> = corners
        .iter()
        .map(|corner| number(document, corner))
        .collect::<Option<_>>()?;
    let [x0, y0, x1, y1] = corners[..] else {
        return None;
    };
    let area = [x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1)];
    let is_side = |length: f32| (1.0..=SIDE_MAX).contains(&length);
    (is_side(area[2] - area[0]) && is_side(area[3] - area[1])).then_some(area)
}

/// The colour in a widget's `key` (`MK`, ISO 32000-1, table 189), written with the operator for
/// its number of parts.
fn mark_color(
    document: &Document,
    marks: &Dictionary,
    key: &[u8],
    operators: [&str; 3],
) -> Option<String> {
    let parts: Vec<f32> = marks
        .get_deref(key, document)
        .ok()?
        .as_array()
        .ok()?
        .iter()
        .map(|part| number(document, part))
        .collect::<Option<_>>()?;
    let operator = match parts.len() {
        1 => operators[0],
        3 => operators[1],
        4 => operators[2],
        _ => return None,
    };
    Some(color(&parts, operator))
}

/// Draws the answers of one file. They share one copy of each face.
pub(super) struct Painter {
    fonts: &'static Fonts,
    subsets: Subsets,
    /// The resources every drawing names, written once all text is known.
    resources: Option<ObjectId>,
}

impl Painter {
    pub(super) fn new() -> Result<Self, RenderError> {
        Ok(Self {
            fonts: Fonts::load()?,
            subsets: Subsets::default(),
            resources: None,
        })
    }

    /// Gives `widget`, which the update already holds, a look that shows `text`.
    pub(super) fn paint(
        &mut self,
        update: &mut IncrementalDocument,
        widget: ObjectId,
        [left, bottom, right, top]: [f32; 4],
        style: &Style,
        text: &str,
    ) -> Result<(), Unstampable> {
        let (wide, high) = (right - left, top - bottom);
        let resources = *self
            .resources
            .get_or_insert_with(|| update.new_document.add_object(Dictionary::new()));
        let previous = update.get_prev_documents();
        let of = |key: &[u8]| {
            previous
                .get_dictionary(widget)
                .ok()?
                .get_deref(key, previous)
                .ok()?
                .as_dict()
                .ok()
        };
        let marks = of(b"MK");
        let border = marks.and_then(|marks| mark_color(previous, marks, b"BC", ["G", "RG", "K"]));
        let fill = marks.and_then(|marks| mark_color(previous, marks, b"BG", ["g", "rg", "k"]));
        let line = of(b"BS")
            .and_then(|line| number(previous, line.get(b"W").ok()?))
            .unwrap_or(1.0)
            .clamp(0.0, wide.min(high) / 2.0);
        let line = if border.is_some() { line } else { 0.0 };
        let turn = marks
            .and_then(|marks| number(previous, marks.get(b"R").ok()?))
            .map_or(0, |turn| (turn as i64).rem_euclid(360));
        // The field is drawn upright and turned as a whole.
        let (width, height, matrix) = match turn {
            90 => (high, wide, [0.0, 1.0, -1.0, 0.0, wide, 0.0]),
            180 => (wide, high, [-1.0, 0.0, 0.0, -1.0, wide, high]),
            270 => (high, wide, [0.0, -1.0, 1.0, 0.0, 0.0, high]),
            _ => (wide, high, [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]),
        };
        let mut drawn = String::new();
        if let Some(fill) = fill {
            drawn += &format!("q {fill} 0 0 {width:.2} {height:.2} re f Q\n");
        }
        if let Some(border) = border.filter(|_| line > 0.0) {
            drawn += &format!(
                "q {border} {line:.2} w {:.2} {:.2} {:.2} {:.2} re S Q\n",
                line / 2.0,
                line / 2.0,
                width - line,
                height - line
            );
        }
        drawn += &format!(
            "/Tx BMC q {line:.2} {line:.2} {:.2} {:.2} re W n BT {}\n",
            width - 2.0 * line,
            height - 2.0 * line,
            style.color
        );
        self.write(
            &mut drawn,
            style,
            text,
            [width, height],
            (2.0 * line).max(PADDING_MIN),
        );
        drawn += "ET Q EMC";
        let look = Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Form",
                "BBox" => vec![0.into(), 0.into(), width.into(), height.into()],
                "Matrix" => Vec::from(matrix.map(Object::from)),
                "Resources" => resources,
            },
            drawn.into_bytes(),
        );
        let look = update.new_document.try_add_object(look)?;
        update
            .new_document
            .get_dictionary_mut(widget)?
            .set("AP", dictionary! { "N" => look });
        Ok(())
    }

    /// Adds the operators that show `text` in a box of `width` and `height`.
    fn write(
        &mut self,
        drawn: &mut String,
        style: &Style,
        text: &str,
        [width, height]: [f32; 2],
        padding: f32,
    ) {
        let (room, rise) = (width - 2.0 * padding, height - 2.0 * padding);
        if room <= 0.0 {
            return;
        }
        // Only text that could show is laid out: an answer may be far longer than its field.
        let rows = if style.is_multi_line {
            height / SIZE_MIN + 1.0
        } else {
            1.0
        };
        let letters = (width / (LETTER_WIDTH_MIN * SIZE_MIN) + 1.0) * rows;
        let text: String = text.chars().take(letters as usize).collect();
        let largest = style.size.unwrap_or(if style.is_multi_line {
            TEXT_SIZE
        } else {
            (height * LINE_SHARE).clamp(SIZE_MIN, LINE_SIZE_MAX)
        });
        let wrap = if style.is_multi_line { room } else { f32::MAX };
        let lines_at = |size: f32| box_lines(self.fonts, &text, size, wrap);
        let fits = |lines: &[BoxLine], size: f32| {
            if style.is_multi_line {
                lines.len() as f32 * LEADING * size <= rise
            } else {
                lines.iter().all(|line| line.width <= room)
            }
        };
        // The largest size that fits, or else the smallest.
        let steps = ((largest - SIZE_MIN) / SIZE_STEP).max(0.0).ceil() as u32;
        let size_at = |step: u32| (largest - step as f32 * SIZE_STEP).max(SIZE_MIN.min(largest));
        let (mut low, mut high) = (0, steps);
        while low < high {
            let middle = (low + high) / 2;
            if fits(&lines_at(size_at(middle)), size_at(middle)) {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        let size = size_at(low);
        let lines = lines_at(size);
        let mut y = if style.is_multi_line {
            height - padding - ASCENT * size
        } else {
            (height - (ASCENT + DESCENT) * size) / 2.0 + DESCENT * size
        };
        for line in lines {
            if y + ASCENT * size < 0.0 {
                break;
            }
            let left = (room - line.width).max(0.0);
            let start = padding
                + match style.alignment {
                    1 => left / 2.0,
                    2 => left,
                    _ if line.is_right_to_left => left,
                    _ => 0.0,
                };
            for (x, part) in line.parts {
                *drawn += &format!("1 0 0 1 {:.2} {y:.2} Tm\n", start + x);
                for run in self.subsets.encode(self.fonts.get(Face::Regular), &part) {
                    *drawn += &format!("/F{} {size:.2} Tf {:.3} Ts [", run.face, run.rise * size);
                    for (left, codes) in run.parts {
                        *drawn += &format!("{left:.1} <");
                        for code in codes {
                            *drawn += &format!("{code:02X}");
                        }
                        *drawn += ">";
                    }
                    *drawn += "] TJ\n";
                }
            }
            y -= LEADING * size;
        }
    }

    /// Embeds the faces the answers used.
    pub(super) fn finish(self, document: &mut Document) -> Result<(), Unstampable> {
        let Some(resources) = self.resources else {
            return Ok(());
        };
        let mut fonts = Dictionary::new();
        for face in (0..FACES).filter(|face| self.subsets.uses(*face)) {
            let font = self
                .subsets
                .embed(face)
                .map_err(|_| Unstampable::Unreadable)?;
            fonts.set(format!("F{face}"), add_font_objects(document, &font)?);
        }
        document.get_dictionary_mut(resources)?.set("Font", fonts);
        Ok(())
    }
}
