//! The words of the emails about an account: an invitation, a sign-in link, a password reset, a
//! changed email address and a company's registration, in every language of the app.

use std::{collections::HashMap, sync::LazyLock};

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::Deserialize;

use crate::outbound_mail::UNTRANSLATED;

/// The product, which also stands for a workspace without a name.
pub const PRODUCT: &str = "Open Compliance";

/// The SQL for the language of an email to the member `m`: the member's own choice, or their
/// workspace's default while they follow their browser.
#[macro_export]
macro_rules! mail_language_sql {
    () => {
        "(SELECT COALESCE(NULLIF(chosen.interface_language, 'auto'), home.default_language)
            FROM workspace_members chosen JOIN workspaces home ON home.id = chosen.workspace_id
           WHERE chosen.workspace_id = m.workspace_id AND chosen.member_id = m.member_id)"
    };
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountMail {
    moment: String,
    months: [String; 12],
    /// Stands for a sender whose name is not recorded.
    pub someone: String,
    place: String,
    greeting: String,
    greeting_named: String,
    pub invitation_subject: String,
    pub invitation_body: String,
    pub sign_in_subject: String,
    pub sign_in_body: String,
    pub reset_subject: String,
    pub reset_body: String,
    pub email_changed_subject: String,
    /// To the address the account had, and to the one it has now. Neither names the other.
    pub email_changed_old_body: String,
    pub email_changed_new_body: String,
    pub confirm_subject: String,
    pub confirm_body: String,
    pub registered_subject: String,
    pub registered_body: String,
    pub workspace_subject: String,
    pub workspace_body: String,
    pub page: PageWords,
}

/// The words of the same emails as pages ([`crate::email_page::Page`]), and those every page shares.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageWords {
    weekdays: [String; 7],
    weekday: String,
    pub sent_with: String,
    /// Stands inside a sentence for a sender whose name is not recorded.
    pub someone: String,
    pub invitation_heading: String,
    pub invitation_heading_outside: String,
    pub invitation_text: String,
    pub invitation_text_outside: String,
    pub invitation_button: String,
    pub invitation_note: String,
    pub invitation_why: String,
    pub sign_in_heading: String,
    pub sign_in_text: String,
    pub sign_in_button: String,
    pub sign_in_note: String,
    pub sign_in_why: String,
    pub reset_heading: String,
    pub reset_text: String,
    pub reset_button: String,
    pub reset_note: String,
    pub reset_why: String,
    pub email_changed_heading: String,
    pub email_changed_why: String,
    pub confirm_text: String,
    pub confirm_button: String,
    pub confirm_note: String,
    pub confirm_why: String,
    pub workspace_heading: String,
    pub workspace_text: String,
    pub workspace_note: String,
}

static WORDS: LazyLock<HashMap<String, AccountMail>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("account-mail.json")).expect("account email catalogue")
});

/// The language an email to someone who asked for `language` is written in: that one, or English
/// when there are no words for it.
pub fn language(language: &str) -> &'static str {
    WORDS
        .get_key_value(language)
        .map_or(UNTRANSLATED, |(known, _)| known.as_str())
}

/// The words for `language`, English when there are none.
pub fn words(language: &str) -> &'static AccountMail {
    WORDS.get(language).unwrap_or(&WORDS[UNTRANSLATED])
}

impl AccountMail {
    /// The workspace as an email names it, or the product when the workspace has no name.
    pub fn place(&self, workspace: Option<&str>) -> String {
        workspace.map_or_else(
            || PRODUCT.to_owned(),
            |workspace| fill(&self.place, &[("workspace", workspace)]),
        )
    }

    /// A day and a time with the month's name, as the language writes them.
    pub fn moment(&self, at: DateTime<Utc>) -> String {
        fill(
            &self.moment,
            &[
                ("day", &at.day().to_string()),
                ("month", &self.months[at.month0() as usize]),
                ("year", &at.year().to_string()),
                ("time", &at.format("%H:%M").to_string()),
            ],
        )
    }

    /// `Thursday, 24 December`, as the language writes it.
    pub fn weekday(&self, date: NaiveDate) -> String {
        fill(
            &self.page.weekday,
            &[
                (
                    "weekday",
                    &self.page.weekdays[date.weekday().num_days_from_monday() as usize],
                ),
                ("day", &date.day().to_string()),
                ("month", &self.months[date.month0() as usize]),
            ],
        )
    }

    /// `date` in the places of `template`, with the month's name.
    pub fn day(&self, template: &str, date: NaiveDate) -> String {
        fill(
            template,
            &[
                ("day", &date.day().to_string()),
                ("month", &self.months[date.month0() as usize]),
                ("year", &date.year().to_string()),
            ],
        )
    }

    /// The first line of an email to `name`, with the empty line after it.
    pub fn greeting(&self, name: Option<&str>) -> String {
        let greeting = name.map_or_else(
            || self.greeting.clone(),
            |name| fill(&self.greeting_named, &[("name", name)]),
        );
        format!("{greeting}\n\n")
    }
}

/// Fills the `{{name}}` places of an email's text. Only the template is substituted: a value that
/// contains a place is literal.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut parts = template.split("{{");
    let mut text = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (key, rest) = part.split_once("}}").expect("checked mail placeholder");
        let (_, value) = values
            .iter()
            .find(|(name, _)| *name == key)
            .expect("checked mail placeholder");
        text.push_str(value);
        text.push_str(rest);
    }
    text
}
