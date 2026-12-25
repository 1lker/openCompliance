pub mod docx;
pub mod pictures;

/// Longest policy body, in Unicode characters.
pub const CONTENT_MAX: usize = 16_000;

pub fn allowed_content_char(ch: char) -> bool {
    !ch.is_control() || matches!(ch, '\n' | '\t')
}
