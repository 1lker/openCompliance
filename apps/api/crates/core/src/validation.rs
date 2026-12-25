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

/// Whether a character only changes how text is shown, or is not shown at all.
pub const fn is_unseen(character: char) -> bool {
    matches!(
        character,
        // Joiners, direction marks and other format characters.
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        // Khmer vowels without a shape, and controls of shorthand and music.
        | '\u{17b4}' | '\u{17b5}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        // Variation selectors, and tag characters, which spell out text that nobody sees.
        | '\u{fe00}'..='\u{fe0f}' | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Whether a character is a letter that shows as a blank: the Hangul fillers.
pub const fn is_blank(character: char) -> bool {
    matches!(character, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
}

const ZERO_WIDTH_NON_JOINER: char = '\u{200c}';
const ZERO_WIDTH_JOINER: char = '\u{200d}';

/// Whether a character belongs to a script whose letters change shape beside a joiner: Arabic to
/// Sinhala, Tibetan and Myanmar, Khmer and Mongolian, and the later blocks of these scripts.
const fn is_joined_script(character: char) -> bool {
    matches!(
        character,
        '\u{600}'..='\u{dff}' | '\u{f00}'..='\u{109f}' | '\u{1780}'..='\u{18af}'
        | '\u{a840}'..='\u{a8ff}' | '\u{a980}'..='\u{a9ff}' | '\u{aa60}'..='\u{aa7f}'
        | '\u{fb50}'..='\u{fdff}' | '\u{fe70}'..='\u{fefc}' | '\u{11000}'..='\u{11fff}'
        | '\u{1e900}'..='\u{1e95f}'
    )
}

/// Whether a character is the vowel killer of an Indic script. A joiner after it shows the half
/// form of the letter before, at the end of a word too.
const fn is_virama(character: char) -> bool {
    matches!(
        character,
        '\u{94d}'
            | '\u{9cd}'
            | '\u{a4d}'
            | '\u{acd}'
            | '\u{b4d}'
            | '\u{bcd}'
            | '\u{c4d}'
            | '\u{ccd}'
            | '\u{d4d}'
            | '\u{dca}'
    )
}

/// Whether a character is an ideograph, which a variation selector gives another form.
const fn is_ideograph(character: char) -> bool {
    matches!(
        character,
        '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}'
        | '\u{20000}'..='\u{3ffff}'
    )
}

/// Whether a character is a symbol or an emoji, or a part of one.
const fn is_symbol(character: char) -> bool {
    matches!(
        character,
        '\u{a9}' | '\u{ae}' | '\u{203c}' | '\u{2049}' | '\u{2100}'..='\u{214f}'
        | '\u{2190}'..='\u{2bff}' | '\u{3030}' | '\u{303d}' | '\u{3297}' | '\u{3299}'
        | '\u{1f000}'..='\u{1faff}'
    )
}

/// Whether a reader sees what an [unseen](is_unseen) character does between its neighbours: a
/// joiner that shapes two letters of a Persian or Sinhala name or makes one emoji of two, or a
/// selector that picks the form of the character before it. `before` is what was kept so far, so a
/// second one in a row never counts, and `after` is the next character as written.
fn is_effective(before: &str, character: char, after: Option<char>) -> bool {
    let mut kept = before.chars().rev();
    let Some(last) = kept.next() else {
        return false;
    };
    match character {
        ZERO_WIDTH_NON_JOINER => is_joined_script(last) && after.is_some_and(is_joined_script),
        ZERO_WIDTH_JOINER => {
            // An emoji keeps its selector: a heart, its selector, a joiner and fire are one picture.
            let picture = if last == '\u{fe0f}' {
                kept.next()
            } else {
                Some(last)
            };
            is_virama(last)
                || is_joined_script(last) && after.is_some_and(is_joined_script)
                || picture.is_some_and(is_symbol) && after.is_some_and(is_symbol)
        }
        // A digit takes a selector only as a key: 1, the selector and the key around both.
        '\u{fe0f}' if last.is_ascii_digit() || matches!(last, '#' | '*') => {
            after == Some('\u{20e3}')
        }
        '\u{180b}'..='\u{180f}' => matches!(last, '\u{1820}'..='\u{18aa}'),
        '\u{fe00}'..='\u{fe0f}' => is_symbol(last) || is_ideograph(last) || is_joined_script(last),
        '\u{e0100}'..='\u{e01ef}' => is_ideograph(last),
        _ => false,
    }
}

/// The text without what is never shown, keeping what a reader [sees the effect](is_effective) of,
/// and with a space for a letter that shows as one. What a language model is sent and what it
/// answers go through this, so a person who reads either reads all of it.
pub fn seen(text: &str) -> String {
    let mut seen = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if is_blank(character) {
            seen.push(' ');
        } else if !is_unseen(character)
            || is_effective(&seen, character, characters.peek().copied())
        {
            seen.push(character);
        }
    }
    seen
}

/// [`seen`] for a name or another label: a blank letter and the line and paragraph separators,
/// which would break it, are left out too.
pub fn seen_label(text: &str) -> String {
    let shown: String = text
        .chars()
        .filter(|character| !is_blank(*character) && !matches!(character, '\u{2028}' | '\u{2029}'))
        .collect();
    seen(&shown)
}

/// Whether a label holds a character that reorders, hides or breaks the text around it without
/// showing itself.
pub fn hides_or_reorders(text: &str) -> bool {
    seen_label(text) != text
}

/// A person's display name: [`single_line_text`] that also holds no character that
/// [hides or reorders](hides_or_reorders) the text around it, so a name cannot pass for another's.
pub fn person_name(value: &str, maximum: usize) -> Option<String> {
    single_line_text(value, maximum).filter(|name| !hides_or_reorders(name))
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
/// mailbox at a whole domain name, such as `security@example.com`. It holds only characters that are
/// shown, and a domain in letters of another script comes back in its ASCII form (`xn--…`).
pub fn valid_mailbox(value: &str) -> Option<String> {
    let address = valid_email(value)?;
    if address.contains(NOT_IN_A_MAILBOX) || address.chars().any(|c| is_unseen(c) || is_blank(c)) {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    let domain = ascii_domain(domain)?;
    (domain.contains('.') && domain.split('.').all(|label| !label.is_empty()))
        .then(|| format!("{local}@{domain}"))
        .filter(|address| address.chars().count() <= EMAIL_MAX)
}

/// A domain name in ASCII: as written, or in its `xn--…` form when it has letters of another script.
fn ascii_domain(domain: &str) -> Option<String> {
    if domain.is_ascii() {
        return Some(domain.to_owned());
    }
    match url::Host::parse(domain).ok()? {
        url::Host::Domain(ascii) => Some(ascii),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => None,
    }
}

/// Every way a stored address can spell `email`. Addresses kept before [`valid_mailbox`] wrote a
/// domain in ASCII have it in its own letters. Upper and lower case stay as given: the query puts
/// both sides through its own `lower()`, which treats letters such as İ differently than Rust.
pub fn mailbox_spellings(email: &str) -> Vec<String> {
    let email = email.trim();
    let mut spellings = Vec::new();
    if let Some((local, domain)) = email.rsplit_once('@')
        && let Some(ascii) = ascii_domain(domain)
    {
        let (own, _) = idna::domain_to_unicode(&ascii);
        spellings.push(format!("{local}@{ascii}"));
        spellings.push(format!("{local}@{own}"));
    }
    spellings.push(email.to_owned());
    spellings.sort();
    spellings.dedup();
    spellings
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
