//! Email address checks that several connectors share.

use open_compliance_core::limits::EMAIL_MAX;

/// An email address in an operator's list (an exclusion, for example), as far as the list needs:
/// one `@` with text before it, a dot after it, no spaces, at most [`EMAIL_MAX`] bytes.
pub fn valid_listed_email(name: &str) -> bool {
    let name = name.trim();
    name.len() <= EMAIL_MAX
        && !name.contains(char::is_whitespace)
        && name
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
}

/// The email address of the provider account an API token belongs to, trimmed: printable ASCII
/// with no `/` or `:`, text before the `@`, a dot after it, at most [`EMAIL_MAX`] bytes.
pub fn account_email(value: &str) -> Option<String> {
    let email = value.trim();
    (email.len() <= EMAIL_MAX
        && email.bytes().all(|byte| byte.is_ascii_graphic())
        && !email.contains(['/', ':'])
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.')))
    .then(|| email.to_owned())
}
