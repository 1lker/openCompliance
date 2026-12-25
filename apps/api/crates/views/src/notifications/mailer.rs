//! The server's mailer for feature crates below `views` ([`open_compliance_core::outbound_mail`]):
//! it sends through the notification SMTP settings and exists only when they are configured.

use std::sync::Arc;

use open_compliance_core::{
    email_page::Email,
    outbound_mail::{MailFailure, MailFuture, Mailer, OutboundMail},
};

use super::{
    config::Config,
    transport::{self, Failure},
};

struct SmtpMailer(Arc<Config>);

impl OutboundMail for SmtpMailer {
    fn send<'a>(&'a self, to: &'a str, language: &'a str, email: Email) -> MailFuture<'a> {
        Box::pin(async move {
            let smtp = self.0.smtp.as_ref().ok_or(MailFailure::NotSent)?;
            match transport::send_email(smtp, to, language, email, None)
                .await
                .result
            {
                Ok(()) => Ok(()),
                Err(Failure::NoContactAddress) => Err(MailFailure::InvalidAddress),
                Err(failure) => {
                    tracing::warn!(failure = failure.as_str(), "an email was not sent");
                    Err(match failure {
                        Failure::Refused => MailFailure::Refused,
                        _ => MailFailure::NotSent,
                    })
                }
            }
        })
    }
}

/// The mailer for `config`, or `None` when the server has no SMTP settings.
pub fn mailer(config: &Arc<Config>) -> Option<Mailer> {
    config
        .smtp
        .is_some()
        .then(|| Arc::new(SmtpMailer(Arc::clone(config))) as Mailer)
}
