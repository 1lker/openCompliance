//! New passwords that are refused because they are easy to guess.
//!
//! A new password is refused when it is one of the passwords most often found in breaches, one
//! short piece typed over and over, or little more than the member's own email, the workspace's
//! name or the product's. The list is a file in this directory (`COMMON-PASSWORDS-NOTICE.txt`
//! says where it comes from), so nothing is asked of another server. A password a member already
//! has is never looked at here: only a new one is.

use std::{collections::HashSet, sync::LazyLock};

use open_compliance_core::{AppError, ErrorCode, errors};
use sqlx::PgConnection;
use unicode_normalization::UnicodeNormalization;

/// The common passwords long enough to pass the length rule, one per line, in lower case.
const COMMON_PASSWORDS: &str = include_str!("common_passwords.txt");
/// The product's own name, which a password may not be made of.
const PRODUCT_NAME: &str = "Open Compliance";
/// The longest piece that, typed over and over, makes a password of nothing else.
const REPEATED_PIECE_MAX_CHARS: usize = 4;
/// A listed password's beginning shorter than this is not looked for on its own: it is too short
/// to say that a password is common.
const BEGINNING_MIN_CHARS: usize = 6;
/// The longest ending of digits and signs that is set aside: a date written with its signs
/// ("2026-12-25") has ten characters.
const ENDING_MAX_CHARS: usize = 10;
/// The base digits are counted in.
const DECIMAL: u32 = 10;
/// A name shorter than this is not looked for: a few letters turn up in any password by chance.
const NAME_MIN_CHARS: usize = 4;

static COMMON: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| COMMON_PASSWORDS.lines().collect());

/// One form for text that differs only in letter case or in how it was typed.
fn folded(text: &str) -> String {
    text.nfkc().flat_map(char::to_lowercase).collect()
}

/// The letters and digits of a text, in one form.
fn letters_and_digits(text: &str) -> String {
    folded(text)
        .chars()
        .filter(|character| character.is_alphanumeric())
        .collect()
}

/// What is left of a text without the digits and signs at its end.
fn without_ending(text: &str) -> &str {
    text.trim_end_matches(|character: char| !character.is_alphabetic())
}

/// Whether the digits and signs at the end of a password are few enough to be a year, a date or
/// a few marks, or plain however long they are. Any other longer ending is as hard to guess as a
/// password of its own.
fn has_short_ending(password: &str) -> bool {
    let ending = &password[without_ending(password).len()..];
    ending.chars().count() <= ENDING_MAX_CHARS || is_plain_ending(ending)
}

/// Whether an ending is one digit or sign typed over and over, or digits counted up or down
/// ("000000000", "123456789", "9876543210"). However long, it adds nothing that is hard to guess.
fn is_plain_ending(ending: &str) -> bool {
    let characters: Vec<char> = ending.chars().collect();
    let steps = |step: u32| {
        characters.windows(2).all(|pair| {
            match (pair[0].to_digit(DECIMAL), pair[1].to_digit(DECIMAL)) {
                (Some(left), Some(right)) => (left + step) % DECIMAL == right,
                _ => false,
            }
        })
    };
    characters.windows(2).all(|pair| pair[0] == pair[1]) || steps(1) || steps(DECIMAL - 1)
}

/// The listed passwords without the digits and signs at their ends: what people put a year or
/// an exclamation mark after.
static COMMON_BEGINNINGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    COMMON_PASSWORDS
        .lines()
        .map(without_ending)
        .filter(|beginning| beginning.chars().count() >= BEGINNING_MIN_CHARS)
        .collect()
});

/// Whether the password is on the list, as it is or with other digits and signs at its end. A
/// long phrase that only ends in a digit is not: what stands before the digit is on no list. Nor
/// is a listed beginning with a long ending of its own.
fn is_common(password: &str) -> bool {
    let password = folded(password);
    COMMON.contains(password.as_str())
        || (has_short_ending(&password) && COMMON_BEGINNINGS.contains(without_ending(&password)))
}

fn is_one_piece_repeated(password: &str) -> bool {
    let characters: Vec<char> = folded(password).chars().collect();
    (1..=REPEATED_PIECE_MAX_CHARS).any(|piece| {
        characters.len() > piece
            && characters
                .iter()
                .zip(characters.iter().skip(piece))
                .all(|(left, right)| left == right)
    })
}

/// Whether nothing but digits is left of the password once the names are taken out of it.
fn is_made_of(password: &str, names: &[&str]) -> bool {
    let mut names: Vec<String> = names
        .iter()
        .map(|name| letters_and_digits(name))
        .filter(|name| name.chars().count() >= NAME_MIN_CHARS)
        .collect();
    // The longest first, so an email goes before the name in front of its @.
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    let mut rest = letters_and_digits(password);
    let before = rest.len();
    for name in &names {
        rest = rest.replace(name.as_str(), "");
    }
    rest.len() < before && !rest.chars().any(char::is_alphabetic)
}

/// Whether a new password is easy to guess for somebody who knows these names.
fn is_guessable(password: &str, names: &[&str]) -> bool {
    is_common(password) || is_one_piece_repeated(password) || is_made_of(password, names)
}

/// Refuses a new password that is easy to guess. Asked before the password is hashed, so a
/// refusal costs no password work.
pub(super) async fn refuse_guessable(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    password: &str,
) -> Result<(), AppError> {
    let refused = || errors::unprocessable(ErrorCode::PasswordGuessable);
    if is_guessable(password, &[PRODUCT_NAME]) {
        return Err(refused());
    }
    let names: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT p.contact_email, w.display_name, w.product_name
         FROM workspaces w
         LEFT JOIN workspace_member_profiles p ON p.workspace_id = w.id AND p.member_id = $2
         WHERE w.id = $1",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((email, workspace_name, product_name)) = names else {
        return Ok(());
    };
    let email = email.unwrap_or_default();
    let mailbox = email.split('@').next().unwrap_or_default();
    let names = [
        PRODUCT_NAME,
        email.as_str(),
        mailbox,
        workspace_name.as_deref().unwrap_or_default(),
        product_name.as_deref().unwrap_or_default(),
    ];
    if is_made_of(password, &names) {
        return Err(refused());
    }
    Ok(())
}
