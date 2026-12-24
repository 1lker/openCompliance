//! The optional second text of a policy revision: the same policy in another language. Both texts
//! are approved together and one of them prevails. A revision without a second text has no language
//! of its own, and nothing about it changes.
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::normalize;
use crate::{AppError, control_register::invalid};

/// Languages a policy text can be in, with the name printed in files, which are in English.
const LANGUAGES: [(&str, &str); 9] = [
    ("en", "English"),
    ("tr", "Turkish"),
    ("de", "German"),
    ("fr", "French"),
    ("es", "Spanish"),
    ("it", "Italian"),
    ("pt-BR", "Brazilian Portuguese"),
    ("nl", "Dutch"),
    ("ja", "Japanese"),
];

/// The English name of a policy language, or the code itself.
pub fn language_name(code: &str) -> &str {
    LANGUAGES
        .iter()
        .find(|(known, _)| *known == code)
        .map_or(code, |(_, name)| name)
}

/// SQL: the second text of the revision or pinned version `$row` as a [`SecondText`] object, NULL
/// for a policy with one text.
#[macro_export]
macro_rules! second_text_sql {
    ($row:literal) => {
        concat!(
            "CASE WHEN ",
            $row,
            ".second_language IS NULL THEN NULL ELSE jsonb_build_object(
                'firstLanguage',",
            $row,
            ".text_language,'language',",
            $row,
            ".second_language,'title',",
            $row,
            ".second_title,'content',",
            $row,
            ".second_content,'prevailingLanguage',",
            $row,
            ".prevailing_language) END"
        )
    };
}
pub use crate::second_text_sql;

/// A policy revision's text in a second language, with the language of the first one.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PolicySecondText)]
pub struct SecondText {
    /// The language of the revision's `title` and `content`.
    pub first_language: String,
    /// The language of this text.
    pub language: String,
    #[schema(max_length = 160)]
    pub title: String,
    /// Plain text, up to 16,000 Unicode characters.
    #[schema(max_length = 16000)]
    pub content: String,
    /// The language whose text counts when the two differ.
    pub prevailing_language: String,
}

/// The languages of a policy with two texts, without the texts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLanguages {
    first: String,
    second: String,
    prevailing: String,
    /// The title in the second language.
    second_title: String,
}

impl From<&SecondText> for PolicyLanguages {
    fn from(text: &SecondText) -> Self {
        Self {
            first: text.first_language.clone(),
            second: text.language.clone(),
            prevailing: text.prevailing_language.clone(),
            second_title: text.title.clone(),
        }
    }
}

impl SecondText {
    /// The text as it is stored, when its languages are known, different and one of them prevails.
    pub(super) fn normalized(self) -> Result<Self, AppError> {
        let known = |code: &str| LANGUAGES.iter().any(|(language, _)| *language == code);
        if !known(&self.first_language)
            || !known(&self.language)
            || self.first_language == self.language
            || !self.has(&self.prevailing_language)
        {
            return Err(invalid());
        }
        let (title, content) = normalize(&self.title, &self.content)?;
        Ok(Self {
            title,
            content,
            ..self
        })
    }

    fn has(&self, language: &str) -> bool {
        language == self.first_language || language == self.language
    }
}

/// The language an acknowledgement is recorded with: the one the reader names of a policy with two
/// texts, and none for a policy with one. A policy with two texts is never acknowledged without
/// saying which one was read.
pub fn acknowledged_language<'a>(
    second: Option<&SecondText>,
    read: Option<&'a str>,
) -> Result<Option<&'a str>, AppError> {
    match (second, read) {
        (None, None) => Ok(None),
        (Some(second), Some(read)) if second.has(read) => Ok(Some(read)),
        _ => Err(invalid()),
    }
}

/// The title and text in `language`; the first text of a policy with one, and the prevailing text
/// when no language is named.
pub fn in_language(
    title: String,
    content: String,
    second: Option<SecondText>,
    language: Option<&str>,
) -> Result<(String, String), AppError> {
    let Some(second) = second else {
        return if language.is_none() {
            Ok((title, content))
        } else {
            Err(invalid())
        };
    };
    let language = language.unwrap_or(&second.prevailing_language);
    if !second.has(language) {
        return Err(invalid());
    }
    Ok(if language == second.language {
        (second.title, second.content)
    } else {
        (title, content)
    })
}

/// The title and text of a file that holds the whole policy: with two texts, the prevailing one
/// first and a line that says so.
pub fn whole(title: &str, content: &str, second: Option<&SecondText>) -> (String, String) {
    let Some(second) = second else {
        return (title.to_owned(), content.to_owned());
    };
    let first = (second.first_language.as_str(), title, content);
    let other = (
        second.language.as_str(),
        second.title.as_str(),
        second.content.as_str(),
    );
    let (prevailing, following) = if second.prevailing_language == second.language {
        (other, first)
    } else {
        (first, other)
    };
    (
        prevailing.1.to_owned(),
        format!(
            "This policy is in {} and {}. The {} text prevails.\n\n{}\n\n# {}: {}\n\n{}",
            language_name(prevailing.0),
            language_name(following.0),
            language_name(prevailing.0),
            prevailing.2.trim_end(),
            language_name(following.0),
            following.1,
            following.2,
        ),
    )
}

/// Which of the two texts may no longer match the other after a change: the one left alone when
/// the other was changed, until it is changed too or the author says that both still match. With
/// `texts_match` false nobody compared the two, so a changed pair always keeps a mark.
pub(super) fn outdated_after(
    before: (&str, &str, Option<&SecondText>, Option<&str>),
    after: (&str, &str, Option<&SecondText>),
    texts_match: Option<bool>,
) -> Option<String> {
    let (title, content, second, outdated) = before;
    let (next_title, next_content, next_second) = after;
    let (second, next) = (second?, next_second?);
    if texts_match == Some(true) {
        return None;
    }
    let first_changed = (title, content) != (next_title, next_content);
    let second_changed = (&second.title, &second.content) != (&next.title, &next.content);
    // The mark belongs to a text, not to a language: it stays with its text when the language is named anew.
    let first_was = outdated == Some(second.first_language.as_str());
    let second_was = outdated == Some(second.language.as_str());
    let (first_now, second_now) = match (first_changed, second_changed) {
        (true, true) => (false, false),
        (false, false) => (first_was, second_was),
        (true, false) => (false, !first_was),
        (false, true) => (!second_was, false),
    };
    let not_compared = texts_match == Some(false) && !first_now && !second_now;
    let (first_now, second_now) = match (first_was || second_was, first_changed && second_changed) {
        (true, _) if not_compared => (first_was, second_was),
        // Both were changed and neither was marked: the text that does not prevail is the one to check.
        (false, true) if not_compared => {
            let first_prevails = next.prevailing_language == next.first_language;
            (!first_prevails, first_prevails)
        }
        _ => (first_now, second_now),
    };
    if first_now {
        Some(next.first_language.clone())
    } else {
        second_now.then(|| next.language.clone())
    }
}
