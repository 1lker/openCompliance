//! Reading the server's settings: environment values, the secret files they name, and the
//! due-soon window the work views share.

use std::{env, fs, io};

use crate::secret_wipe::WipedString;

pub fn setting(key: &str) -> Option<String> {
    env::var(key).ok().filter(|value| !value.is_empty())
}

/// Reads one setting; empty values count as unset.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

pub fn invalid(key: &str) -> io::Error {
    io::Error::other(format!("{key} is invalid"))
}

pub fn invalid_setting(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{key} {problem}"))
}

/// Reads a secret from the file a setting names into a [`WipedString`] whose buffer is wiped on
/// drop; trailing line breaks are stripped in place without allocating an unwiped copy, and an
/// empty file is invalid.
pub fn secret_file_wiped(lookup: Lookup<'_>, key: &str) -> io::Result<WipedString> {
    let path = lookup(key).ok_or_else(|| invalid(key))?;
    let mut value = WipedString::new(fs::read_to_string(path).map_err(|_| invalid(key))?);
    let trimmed_len = value.as_str().trim_end_matches(['\r', '\n']).len();
    if trimmed_len < value.len() {
        value.truncate_and_wipe_tail(trimmed_len);
    }
    if value.is_empty() {
        return Err(invalid(key));
    }
    Ok(value)
}

/// Reads a secret from the file a setting names; trailing line breaks are dropped in place and an
/// empty file is invalid.
pub fn secret_file(lookup: Lookup<'_>, key: &str) -> io::Result<String> {
    secret_file_wiped(lookup, key).map(WipedString::into_inner_unwiped)
}

/// Days ahead of today that count as due soon. When the deployment does not set it, dated work
/// that is not overdue is upcoming.
#[derive(Clone, Copy)]
pub struct DueSoonWindow(pub u16);

impl DueSoonWindow {
    pub const fn days(self) -> u16 {
        self.0
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn of(days: u16) -> Self {
        Self(days)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_file_wiped_trims_line_breaks_rejects_empty_and_redacts_debug() {
        let dir = tempfile::tempdir().unwrap();
        let valid = dir.path().join("secret");
        fs::write(&valid, "master-secret-sentinel\r\n").unwrap();
        let empty = dir.path().join("empty");
        fs::write(&empty, "\r\n").unwrap();

        let valid_path = valid.to_str().unwrap().to_owned();
        let empty_path = empty.to_str().unwrap().to_owned();

        let wiped = secret_file_wiped(&|_| Some(valid_path.clone()), "TEST_SECRET_FILE").unwrap();
        assert_eq!(wiped.as_str(), "master-secret-sentinel");
        assert!(!format!("{wiped:?}").contains("master-secret-sentinel"));

        assert!(secret_file_wiped(&|_| Some(empty_path.clone()), "TEST_SECRET_FILE").is_err());
        assert!(secret_file_wiped(&|_| None, "TEST_SECRET_FILE").is_err());
    }
}
