//! Shared identifier and text validation rules used by CLI commands and HTTP handlers.

use serde::{Deserialize, Deserializer};

use crate::{
    errors::{AppError, ErrorCode, invalid, invalid_code},
    limits::{APPROVAL_LINK_BYTES, EMAIL_MAX, ID_MAX, PAGE_SIZE},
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

/// Where a list page starts: the record it follows and the records it skips. A list is read from a
/// cursor or by page number, so naming both returns `400 invalid_request`.
pub fn page_start(
    before: Option<&str>,
    page: Option<&str>,
) -> Result<(Option<i64>, i64), AppError> {
    let before = before.map(positive_id).transpose()?;
    let page = page.map(positive_id).transpose()?;
    if before.is_some() && page.is_some() {
        return Err(invalid());
    }
    let offset = (page.unwrap_or(1) - 1)
        .checked_mul(PAGE_SIZE as i64)
        .ok_or_else(invalid)?;
    Ok((before, offset))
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

/// The `https` address of the comment or ticket where a change was approved after its merge, as
/// written. `None` when it was left empty. A browser opens it; the server never does.
pub fn approval_link(value: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let valid = value.len() <= APPROVAL_LINK_BYTES
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        && url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some_and(|host| !host.is_empty())
                && url.username().is_empty()
                && url.password().is_none()
        });
    if !valid {
        return Err(invalid_code(ErrorCode::InvalidRetrospectiveApprovalLink));
    }
    Ok(Some(value.to_owned()))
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

/// Whether a character reorders, hides or breaks the text around it without showing itself:
/// bidirectional controls, zero-width characters, the line and paragraph separators.
pub const fn hides_or_reorders(character: char) -> bool {
    matches!(
        character,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// A person's display name: [`single_line_text`] that also holds no character that
/// [hides or reorders](hides_or_reorders) the text around it, so a name cannot pass for another's.
pub fn person_name(value: &str, maximum: usize) -> Option<String> {
    let name = single_line_text(value, maximum)?;
    (!name.chars().any(hides_or_reorders)).then_some(name)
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

/// Characters no plain mailbox needs, which would list a second address or change the `mailto:`
/// link and the message header an address is written into.
const NOT_IN_A_MAILBOX: [char; 14] = [
    ',', ';', ':', '<', '>', '(', ')', '[', ']', '\\', '"', '?', '%', '#',
];

/// An address people outside the workspace write to or are written at: [`valid_email`], one plain
/// mailbox at a whole domain name, such as `security@example.com`.
pub fn valid_mailbox(value: &str) -> Option<String> {
    let address = valid_email(value)?;
    let (_, domain) = address.split_once('@')?;
    (!address.contains(NOT_IN_A_MAILBOX)
        && domain.contains('.')
        && domain.split('.').all(|label| !label.is_empty()))
    .then_some(address)
}

/// Distinguishes an omitted JSON field (`None`) from an explicit `null` (`Some(None)`) or value
/// (`Some(Some(T))`) so optional fields can be cleared explicitly without `COALESCE` traps.
pub fn stated<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}
