//! The words every generated file shares, in each language of the app. A kind of document keeps the
//! words of its own beside its code and names its language in [`super::Document`].

use std::{collections::HashMap, sync::LazyLock};

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::account_mail::{self, fill};
use serde::Deserialize;

use crate::{control_register::policies::pdf::isolated, people::PersonRef};

/// The language of a document that has no translations.
pub const ENGLISH: &str = "en";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Words {
    page: String,
    day: String,
    former_member: String,
    name_not_set: String,
    /// Says that a PDF prints a mark for each character it cannot show.
    pub(crate) missing_characters: String,
}

static WORDS: LazyLock<HashMap<String, Words>> =
    LazyLock::new(|| serde_json::from_str(include_str!("words.json")).expect("document words"));

/// The language a document asked for in `language` is written in: that one, or English when there
/// are no words for it.
#[must_use]
pub fn language(language: &str) -> &'static str {
    WORDS
        .get_key_value(language)
        .map_or(ENGLISH, |(known, _)| known.as_str())
}

/// The words for `language`, English when there are none.
#[must_use]
pub fn words(language: &str) -> &'static Words {
    WORDS.get(language).unwrap_or(&WORDS[ENGLISH])
}

impl Words {
    /// The line that numbers a page.
    pub(crate) fn page(&self, page: usize, pages: usize) -> String {
        fill(
            &self.page,
            &[("page", &page.to_string()), ("pages", &pages.to_string())],
        )
    }

    /// A person's display name, with a note when they left the workspace.
    #[must_use]
    pub fn person(&self, person: &PersonRef) -> String {
        let name = if person.display_name.trim().is_empty() {
            &self.name_not_set
        } else {
            &person.display_name
        };
        if person.active == Some(false) {
            fill(&self.former_member, &[("name", &isolated(name))])
        } else {
            name.clone()
        }
    }
}

/// A date as a document in `language` prints it.
#[must_use]
pub fn day_in(language: &str, date: NaiveDate) -> String {
    if language == ENGLISH {
        super::day(date)
    } else {
        account_mail::words(language).day(&words(language).day, date)
    }
}

/// A moment as a document in `language` prints it, in UTC.
#[must_use]
pub fn instant_in(language: &str, at: DateTime<Utc>) -> String {
    if language == ENGLISH {
        super::instant(at)
    } else {
        account_mail::words(language).moment(at)
    }
}
