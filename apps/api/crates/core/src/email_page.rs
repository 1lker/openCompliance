//! What an email shows in a mail program that reads HTML: a drawing, a heading, a button and, for some,
//! a card with rows. A crate that sends an email fills a [`Page`] beside its plain text; the mailer in
//! `views` lays it out. Nothing here is markup: every text is shown as it is.

use serde::{Deserialize, Serialize};

use crate::workspace_logo::PrintLogo;

/// One email: the plain text every mail program can show, and the same as a page.
pub struct Email {
    pub subject: String,
    pub text: String,
    pub page: Page,
    /// The workspace's logo, above the page in place of the product's name.
    pub logo: Option<PrintLogo>,
}

/// The drawing above an email's heading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Drawing {
    #[default]
    Envelope,
    Key,
    Folder,
    Alert,
    Clipboard,
}

/// The small picture before a row of an email's card.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RowIcon {
    People,
    Upload,
    Document,
    Branch,
    Person,
    Storage,
    Chat,
    Mention,
    Check,
    Calendar,
    Vendor,
    Connector,
    Risk,
    Audit,
    /// Also stands for a picture a later version stored and this one does not know.
    #[default]
    #[serde(other)]
    Task,
}

/// Words that open an address the server wrote.
#[derive(Clone, Debug)]
pub struct Link {
    pub label: String,
    pub url: String,
}

impl Link {
    pub fn new(label: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            url: url.into(),
        }
    }
}

/// One row of a card.
#[derive(Debug, Default)]
pub struct Row {
    pub icon: RowIcon,
    pub title: String,
    pub detail: Option<String>,
    /// Whether the detail reports something late or failed.
    pub alarm: bool,
    /// Where the title leads.
    pub url: Option<String>,
    /// An action of the row's own, for an email without one button for all of it.
    pub action: Option<Link>,
}

/// Rows under a small heading of their own.
#[derive(Debug, Default)]
pub struct Group {
    pub title: Option<String>,
    pub rows: Vec<Row>,
    /// Says how many rows are left out.
    pub more: Option<String>,
}

/// What an email shows, from top to bottom. A part that is empty takes no room.
#[derive(Debug, Default)]
pub struct Page {
    pub drawing: Drawing,
    pub heading: String,
    /// A quiet line under the heading, such as the day.
    pub when: Option<String>,
    pub paragraphs: Vec<String>,
    /// Whether the paragraphs are a longer text, which reads from the left and not centred.
    pub prose: bool,
    pub button: Option<Link>,
    /// A quiet line under the button, such as how long the link works.
    pub note: Option<String>,
    pub groups: Vec<Group>,
    /// Why the reader got the email.
    pub why: Option<String>,
    /// How to change or stop such emails.
    pub choices: Vec<Link>,
    /// The workspace or public page the email comes from.
    pub from: Option<String>,
}
