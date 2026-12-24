//! One email to one address, for a feature crate that sits below the notification
//! settings.
//!
//! The server's mail settings live with notifications in `views`; a crate below it, such as the
//! Trust Center in `audit`, reads an `Extension<Mailer>` that the server adds only when email is
//! configured. Without it the feature behaves as it does on a server with no email. Route tests add
//! a recording mailer and never reach a mail server.

use std::{future::Future, pin::Pin, sync::Arc};

use crate::workspace_logo::PrintLogo;

/// Why an email was not handed to the mail server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailFailure {
    /// The address cannot be written as one mailbox.
    InvalidAddress,
    /// The mail server refused the message, timed out or could not be reached.
    NotSent,
}

pub type MailFuture<'a> = Pin<Box<dyn Future<Output = Result<(), MailFailure>> + Send + 'a>>;

/// Sends one email, written as plain text in `language` (a code such as `pt-BR`). With the workspace's `logo` the same text also goes
/// out as an HTML part under the logo, which travels inside the message; without one the email is
/// plain text only.
pub trait OutboundMail: Send + Sync {
    fn send<'a>(
        &'a self,
        to: &'a str,
        language: &'a str,
        subject: String,
        body: String,
        logo: Option<PrintLogo>,
    ) -> MailFuture<'a>;
}

/// The language of an email whose text has no translations.
pub const UNTRANSLATED: &str = "en";

/// The server's mailer, present as an extension only when email is configured.
pub type Mailer = Arc<dyn OutboundMail>;
