use lettre::{
    AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
    },
};
use reqwest::header::CONTENT_TYPE;

use super::{
    config::{Smtp, SmtpSecurity, Webhook},
    message::{SIGNATURE_HEADER, TIMESTAMP_HEADER, sign},
};
use crate::oidc_provider::REQUEST_TIMEOUT;

/// Why a message was not delivered. Stored in the delivery log; never the server's own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Unreachable,
    Rejected,
    Timeout,
    NoContactAddress,
    MemberInactive,
    NotConfigured,
    BeforeSetup,
}

impl Failure {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Rejected => "rejected",
            Self::Timeout => "timeout",
            Self::NoContactAddress => "no_contact_address",
            Self::MemberInactive => "member_inactive",
            Self::NotConfigured => "not_configured",
            Self::BeforeSetup => "before_setup",
        }
    }

    /// Failures that a later attempt cannot change are recorded as suppressed at once.
    pub(crate) const fn retryable(self) -> bool {
        matches!(self, Self::Unreachable | Self::Rejected | Self::Timeout)
    }
}

fn smtp_failure(error: &lettre::transport::smtp::Error) -> Failure {
    if error.is_timeout() {
        Failure::Timeout
    } else if error.is_permanent() || error.is_transient() || error.is_response() {
        Failure::Rejected
    } else {
        Failure::Unreachable
    }
}

/// Bounds a whole attempt, from connecting to the last reply, by the outbound request timeout:
/// a relay or endpoint that accepts the connection and then stays silent counts as a timeout.
async fn within_timeout(send: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    tokio::time::timeout(REQUEST_TIMEOUT, send)
        .await
        .unwrap_or(Err(Failure::Timeout))
}

pub(crate) async fn send_email(
    smtp: &Smtp,
    to: &str,
    subject: String,
    body: String,
) -> Result<(), Failure> {
    let from: Mailbox = smtp.from.parse().map_err(|_| Failure::NotConfigured)?;
    let to: Mailbox = to.parse().map_err(|_| Failure::NoContactAddress)?;
    let email = lettre::Message::builder()
        .from(from)
        .to(to)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body)
        .map_err(|_| Failure::Rejected)?;
    let tls = match smtp.security {
        SmtpSecurity::None => Tls::None,
        SmtpSecurity::Tls | SmtpSecurity::StartTls => {
            let parameters =
                TlsParameters::new(smtp.host.clone()).map_err(|_| Failure::NotConfigured)?;
            if smtp.security == SmtpSecurity::Tls {
                Tls::Wrapper(parameters)
            } else {
                Tls::Required(parameters)
            }
        }
    };
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host)
        .port(smtp.port)
        .tls(tls)
        .timeout(Some(REQUEST_TIMEOUT));
    if let Some((username, password)) = &smtp.credentials {
        builder = builder.credentials(Credentials::new(username.clone(), password.clone()));
    }
    let transport = builder.build();
    within_timeout(async {
        transport
            .send(email)
            .await
            .map(|_| ())
            .map_err(|error| smtp_failure(&error))
    })
    .await
}

pub(crate) async fn send_webhook(
    webhook: &Webhook,
    timestamp: i64,
    body: Vec<u8>,
) -> Result<(), Failure> {
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| Failure::NotConfigured)?;
    let signature = sign(&webhook.secret, timestamp, &body);
    within_timeout(async {
        let response = client
            .post(webhook.url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(TIMESTAMP_HEADER, timestamp.to_string())
            .header(SIGNATURE_HEADER, signature)
            .body(body)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    Failure::Timeout
                } else {
                    Failure::Unreachable
                }
            })?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(Failure::Rejected)
        }
    })
    .await
}
