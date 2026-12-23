//! Where a line may break in a script written without spaces. In Chinese and Japanese a line may end
//! after any character, except that closing marks and small kana never start a line and opening
//! marks never end one (JIS X 4051). Thai breaks between words, which a language model finds.
//! Korean breaks at its spaces, like every other language here.

use icu_segmenter::LineSegmenter;

/// Marks and small kana that stay with the character before them.
const NEVER_STARTS: &str = "、。，．・：；？！゛゜ヽヾゝゞ々〻ー〜～…‥’”）〕］｝〉》」』】〙〗｠»\
                            ぁぃぅぇぉっゃゅょゎゕゖァィゥェォッャュョヮヵヶ\
                            ｡｣､･ｧｨｩｪｫｬｭｮｯｰﾞﾟ%％℃°′″)]},.:;!?";
/// Marks that stay with the character after them.
const NEVER_ENDS: &str = "‘“（〔［｛〈《「『【〘〖｟«｢([{￥＄￡¥$£€№";

/// Whether `character` belongs to a script written without spaces.
fn is_unspaced(character: char) -> bool {
    matches!(character,
        '\u{2E80}'..='\u{312F}' | '\u{3190}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}'
        | '\u{F900}'..='\u{FAFF}' | '\u{FE30}'..='\u{FE4F}' | '\u{FF00}'..='\u{FF9F}'
        | '\u{FFE0}'..='\u{FFEF}' | '\u{20000}'..='\u{3FFFF}')
}

/// Whether `character` only changes the one before it: a voicing mark or a variation selector.
fn is_attached(character: char) -> bool {
    matches!(character, '\u{3099}' | '\u{309A}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn is_thai(character: char) -> bool {
    matches!(character, '\u{0E00}'..='\u{0E7F}')
}

/// `word`, which holds no space, as the parts a line may break between. A word of another script
/// is one part.
pub(crate) fn parts(word: &str) -> Vec<&str> {
    if word.chars().any(is_thai) {
        let ends: Vec<usize> = LineSegmenter::new_lstm(Default::default())
            .segment_str(word)
            .collect();
        return ends
            .windows(2)
            .filter_map(|ends| word.get(ends[0]..ends[1]))
            .filter(|part| !part.is_empty())
            .collect();
    }
    let mut parts = Vec::new();
    let mut start = 0;
    for ((_, before), (index, after)) in word.char_indices().zip(word.char_indices().skip(1)) {
        if (is_unspaced(before) || is_unspaced(after))
            && !NEVER_ENDS.contains(before)
            && !NEVER_STARTS.contains(after)
            && !is_attached(after)
        {
            parts.push(&word[start..index]);
            start = index;
        }
    }
    if start < word.len() {
        parts.push(&word[start..]);
    }
    parts
}
