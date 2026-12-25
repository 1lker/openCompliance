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
    /// The mail server refused the message or its address for good; another attempt would not help.
    Refused,
    /// The mail server refused the message for now, timed out or could not be reached.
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

/// Minutes to wait after each attempt that failed to send an email to someone without an account, such
/// as a policy to acknowledge or a Trust Center update; there is one attempt more than waits. The
/// email is all they get, and a relay can be down for a weekend, so together the waits pass four days:
/// RFC 5321, section 4.5.4.1, puts the time to give up at four to five days at least.
pub const OUTSIDE_RETRY_WAITS_MINUTES: [i32; 6] = [1, 15, 60, 6 * 60, 24 * 60, 3 * 24 * 60];

/// How long after the first attempt the last one is made, when each waits as
/// [`OUTSIDE_RETRY_WAITS_MINUTES`] says.
pub const OUTSIDE_RETRY_TOTAL_MINUTES: i32 = {
    let [first, second, third, fourth, fifth, sixth] = OUTSIDE_RETRY_WAITS_MINUTES;
    first + second + third + fourth + fifth + sixth
};

/// The server's mailer, present as an extension only when email is configured.
pub type Mailer = Arc<dyn OutboundMail>;
