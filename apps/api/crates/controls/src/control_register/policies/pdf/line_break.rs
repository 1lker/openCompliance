//! Where a line of Chinese or Japanese may break. Both are written without spaces: a line may end
//! after any character, except that closing marks and small kana never start a line and opening
//! marks never end one (JIS X 4051). Korean breaks at its spaces, like every other language here.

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

/// `word`, which holds no space, as the parts a line may break between. A word of another script
/// is one part.
pub(crate) fn parts(word: &str) -> impl Iterator<Item = &str> {
    let mut rest = word;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let end = rest
            .char_indices()
            .zip(rest.char_indices().skip(1))
            .find(|((_, before), (_, after))| {
                (is_unspaced(*before) || is_unspaced(*after))
                    && !NEVER_ENDS.contains(*before)
                    && !NEVER_STARTS.contains(*after)
                    && !is_attached(*after)
            })
            .map_or(rest.len(), |(_, (index, _))| index);
        let (part, after) = rest.split_at(end);
        rest = after;
        Some(part)
    })
}
