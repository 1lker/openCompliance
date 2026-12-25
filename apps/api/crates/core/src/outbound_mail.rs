//! One email to one address, for a feature crate that sits below the notification
//! settings.
//!
//! The server's mail settings live with notifications in `views`; a crate below it, such as the
//! Trust Center in `audit`, reads an `Extension<Mailer>` that the server adds only when email is
//! configured. Without it the feature behaves as it does on a server with no email. Route tests add
//! a recording mailer and never reach a mail server.

use std::{future::Future, pin::Pin, sync::Arc};

use crate::email_page::Email;

/// Why an email was not handed to the mail server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailFailure {
    /// The address cannot be written as one mailbox.
    InvalidAddress,
    /// The mail server refused the message, timed out or could not be reached.
    NotSent,
}

pub type MailFuture<'a> = Pin<Box<dyn Future<Output = Result<(), MailFailure>> + Send + 'a>>;

/// Sends one email, written in `language` (a code such as `pt-BR`), as plain text and as a page. The
/// page's pictures travel inside the message.
pub trait OutboundMail: Send + Sync {
    fn send<'a>(&'a self, to: &'a str, language: &'a str, email: Email) -> MailFuture<'a>;
}

/// The language of an email whose text has no translations.
pub const UNTRANSLATED: &str = "en";

/// The server's mailer, present as an extension only when email is configured.
pub type Mailer = Arc<dyn OutboundMail>;
