//! The order text is drawn in where it holds Arabic or Hebrew, which are written from right to
//! left (Unicode Standard Annex 9). Text without such characters is never touched.

use std::ops::Range;

use unicode_bidi::{BidiInfo, Direction, Level, get_base_direction};
use unicode_bidi_mirroring::get_mirrored;

const LEFT_TO_RIGHT_MARK: char = '\u{200E}';
const RIGHT_TO_LEFT_MARK: char = '\u{200F}';
const LEFT_TO_RIGHT_ISOLATE: char = '\u{2066}';
const RIGHT_TO_LEFT_ISOLATE: char = '\u{2067}';
const FIRST_STRONG_ISOLATE: char = '\u{2068}';
const POP_ISOLATE: char = '\u{2069}';

/// Whether `text` holds a character, or a mark, of writing from right to left.
pub(crate) fn is_mixed(text: &str) -> bool {
    text.chars().any(|character| {
        matches!(character,
            '\u{0590}'..='\u{08FF}' | RIGHT_TO_LEFT_MARK | '\u{FB1D}'..='\u{FDFF}' | '\u{FE70}'..='\u{FEFC}'
            | '\u{10800}'..='\u{10FFF}' | '\u{1E800}'..='\u{1EFFF}')
    })
}

/// Whether a paragraph of `text` runs from right to left: its first letter does.
pub(crate) fn is_right_to_left(text: &str) -> bool {
    is_mixed(text) && matches!(get_base_direction(text), Direction::Rtl)
}

/// `text` marked so that it keeps to itself inside a sentence: without it, a number after an
/// Arabic name would be drawn before the name. Characters in `text` that would reorder the sentence
/// around it are left out.
pub fn isolated(text: &str) -> String {
    if is_mixed(text) {
        let text = text.replace(
            |c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'),
            "",
        );
        format!("{FIRST_STRONG_ISOLATE}{text}{POP_ISOLATE}")
    } else {
        text.to_owned()
    }
}

/// `text` marked to be drawn in the direction of the paragraph it is a line or a part of.
pub(crate) fn directed(text: &str, is_right_to_left: bool) -> String {
    // The mark keeps a space at the end on its side of the text.
    let (start, mark) = if is_right_to_left {
        (RIGHT_TO_LEFT_ISOLATE, RIGHT_TO_LEFT_MARK)
    } else {
        (LEFT_TO_RIGHT_ISOLATE, LEFT_TO_RIGHT_MARK)
    };
    format!("{start}{text}{mark}{POP_ISOLATE}")
}

/// One stretch of text that is drawn in one direction.
pub(crate) struct Stretch {
    pub(crate) range: Range<usize>,
    pub(crate) is_right_to_left: bool,
}

/// The stretches of `text` from left to right as they are drawn. The paragraph runs in the
/// direction given, or else in that of its first letter.
pub(crate) fn stretches(text: &str, is_right_to_left: Option<bool>) -> Vec<Stretch> {
    if !is_mixed(text) {
        return vec![Stretch {
            range: 0..text.len(),
            is_right_to_left: false,
        }];
    }
    let base = is_right_to_left.map(|is| if is { Level::rtl() } else { Level::ltr() });
    let order = BidiInfo::new(text, base);
    order
        .paragraphs
        .iter()
        .flat_map(|paragraph| {
            let (levels, runs) = order.visual_runs(paragraph, paragraph.range.clone());
            runs.into_iter().map(move |range| Stretch {
                is_right_to_left: levels[range.start].is_rtl(),
                range,
            })
        })
        .collect()
}

/// Punctuation and spaces of a right-to-left stretch in the order they are drawn, brackets turned
/// around.
pub(crate) fn reversed(text: &str) -> String {
    text.chars()
        .rev()
        .map(|character| get_mirrored(character).unwrap_or(character))
        .collect()
}
