//! Reading the server's settings: environment values, the secret files they name, and the
//! due-soon window the work views share.

use std::{env, fs, io};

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

/// Reads a secret from the file a setting names; trailing line breaks are dropped and an empty
/// file is invalid.
pub fn secret_file(lookup: Lookup<'_>, key: &str) -> io::Result<String> {
    let path = lookup(key).ok_or_else(|| invalid(key))?;
    let value = fs::read_to_string(path).map_err(|_| invalid(key))?;
    let value = value.trim_end_matches(['\r', '\n']).to_owned();
    (!value.is_empty())
        .then_some(value)
        .ok_or_else(|| invalid(key))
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
