//! Shared identifier and text validation rules used by CLI commands and HTTP handlers.

use crate::{
    errors::{AppError, ErrorCode, invalid, invalid_code},
    limits::{EMAIL_MAX, ID_MAX},
};

/// Validates a workspace ID, member ID, or request ID: 1 to [`ID_MAX`] ASCII lowercase letters,
/// digits, hyphens, or underscores. Used by both CLI commands and HTTP routes.
pub fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= ID_MAX
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Parses a strictly positive base-10 integer ID in canonical decimal form (no sign, whitespace,
/// or leading zeros).
pub fn parse_positive_id(value: &str) -> Option<i64> {
    value
        .parse()
        .ok()
        .filter(|id: &i64| *id > 0 && id.to_string() == value)
}

/// Parses a positive integer ID or returns `400 invalid_request`.
pub fn positive_id(value: &str) -> Result<i64, AppError> {
    parse_positive_id(value).ok_or_else(invalid)
}

/// Trims required text and rejects empty strings, NUL bytes, or values longer than `maximum`
/// Unicode scalar values.
pub fn text(value: &str, maximum: usize) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty() || value.contains('\0') || value.chars().count() > maximum {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

/// Validates optional text: `None` or whitespace-only becomes `Ok(None)`; otherwise delegates to
/// [`text`].
pub fn optional_text(value: Option<&str>, maximum: usize) -> Result<Option<String>, AppError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(trimmed) => text(trimmed, maximum).map(Some),
    }
}

/// Trims required multiline text and rejects empty strings, values longer than `maximum` Unicode
/// scalar values, or control characters other than `\n`, `\r`, and `\t`, returning `400 <code>`.
pub fn multiline_text(value: &str, maximum: usize, code: ErrorCode) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > maximum
        || value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(invalid_code(code));
    }
    Ok(value.to_owned())
}

/// Trims required single-line text, rejecting empty strings, any control character, or values
/// longer than `maximum` Unicode scalar values.
pub fn single_line_text(value: &str, maximum: usize) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.chars().any(char::is_control) && value.chars().count() <= maximum)
        .then(|| value.to_owned())
}

/// A person's display name: [`single_line_text`] that also holds no character that reorders,
/// hides or breaks the text around it where the name is shown (bidirectional controls, zero-width
/// characters, the line and paragraph separators), so a name cannot pass for another's.
pub fn person_name(value: &str, maximum: usize) -> Option<String> {
    let name = single_line_text(value, maximum)?;
    (!name.chars().any(|character| {
        matches!(
            character,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
    }))
    .then_some(name)
}

/// Trims a contact email address and accepts one `local@domain` value up to [`EMAIL_MAX`] Unicode
/// scalar values with no whitespace or control characters.
pub fn valid_email(value: &str) -> Option<String> {
    let value = value.trim();
    let (local, domain) = value.split_once('@')?;
    (!local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && value.chars().count() <= EMAIL_MAX
        && value.chars().all(|c| !c.is_whitespace() && !c.is_control()))
    .then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;

    #[test]
    fn valid_id_enforces_length_and_charset() {
        assert!(valid_id("a"));
        assert!(valid_id("member_01-abc"));
        assert!(valid_id(&"a".repeat(ID_MAX)));
        assert!(!valid_id(""));
        assert!(!valid_id(&"a".repeat(ID_MAX + 1)));
        assert!(!valid_id("Upper"));
        assert!(!valid_id("has space"));
        assert!(!valid_id("a.b"));
    }

    #[test]
    fn positive_id_accepts_canonical_positive_integers_only() {
        assert_eq!(positive_id("1").unwrap(), 1);
        assert_eq!(positive_id("42").unwrap(), 42);
        for bad in ["", "0", "-1", "+1", "01", "1a", "99999999999999999999"] {
            let err = positive_id(bad).unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(err.code(), ErrorCode::InvalidRequest, "{bad}");
        }
    }

    #[test]
    fn text_and_optional_text_trim_and_reject_empty_nul_and_overflow() {
        assert_eq!(text("  hello  ", 5).unwrap(), "hello");
        assert!(text("   ", 5).is_err());
        assert!(text("a\0b", 5).is_err());
        assert!(text("abcdef", 5).is_err());

        assert_eq!(optional_text(None, 5).unwrap(), None);
        assert_eq!(optional_text(Some("   "), 5).unwrap(), None);
        assert_eq!(
            optional_text(Some(" ok "), 5).unwrap().as_deref(),
            Some("ok")
        );
        assert!(optional_text(Some("a\0b"), 5).is_err());
        assert!(optional_text(Some("abcdef"), 5).is_err());
    }

    #[test]
    fn multiline_and_single_line_text_enforce_control_character_rules() {
        assert_eq!(
            multiline_text("  line 1\n\tline 2  ", 32, ErrorCode::InvalidReason).unwrap(),
            "line 1\n\tline 2"
        );
        let err = multiline_text("bad\u{0007}bell", 32, ErrorCode::InvalidReason).unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        assert_eq!(err.code(), ErrorCode::InvalidReason);

        assert_eq!(single_line_text("  Priya  ", 10).as_deref(), Some("Priya"));
        assert_eq!(single_line_text("Priya\nShah", 20), None);
        assert_eq!(single_line_text("   ", 10), None);

        assert_eq!(
            valid_email("  priya@example.invalid  ").as_deref(),
            Some("priya@example.invalid")
        );
        assert_eq!(valid_email("not-an-email"), None);
        assert_eq!(valid_email("a@b@example.invalid"), None);
        assert_eq!(valid_email("bad\nemail@example.invalid"), None);
        assert_eq!(valid_email("bad email@example.invalid"), None);
        let max_local = "a".repeat(EMAIL_MAX - "@b.test".len());
        assert!(valid_email(&format!("{max_local}@b.test")).is_some());
        assert_eq!(valid_email(&format!("{max_local}a@b.test")), None);
    }
}
