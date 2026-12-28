use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    message::{
        Attachment, Mailbox, MultiPart, SinglePart,
        header::{ContentType, HeaderName, HeaderValue},
    },
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
        response::Category,
    },
};
use open_compliance_core::email_page::Email;
use reqwest::header::CONTENT_TYPE;

use super::{
    config::{Smtp, SmtpSecurity, Webhook},
    destinations::DestinationTestHooks,
    email_html,
    message::{
        DELIVERY_HEADER, EVENT_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER, sanitize_email_header,
        sign,
    },
};
use crate::net_guard::{self, DestinationKind, HttpGuardPolicy, NetGuardError};
use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

/// Maximum remote HTTP response body bytes drained and discarded per attempt (4 KiB, Plan §6.2).
const MAX_DISCARD_RESPONSE_BYTES: usize = 4 * 1024;
/// The sender's name when the configured sender is an address alone.
const DEFAULT_SENDER_NAME: &str = "Open Compliance";
/// Minimum interval between Slack Incoming Webhook requests to the same destination (`1 req/sec`,
/// `https://docs.slack.dev/messaging/incoming-webhooks`).
const SLACK_MIN_INTERVAL: Duration = Duration::from_secs(1);

static SLACK_LAST_SEND: OnceLock<Mutex<HashMap<i64, Instant>>> = OnceLock::new();

/// Why a message was not delivered. Stored in the delivery log; never the server's own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Unreachable,
    /// Answered with a refusal that a later attempt may not meet.
    Rejected,
    /// The mail server refuses this message or its address for good. The log says rejected.
    Refused,
    Timeout,
    NoContactAddress,
    MemberInactive,
    NoAccess,
    NotConfigured,
    BeforeSetup,
    BlockedDestination,
    #[allow(dead_code)]
    OptedOut,
    /// Nobody in the Slack workspace has the member's contact address.
    SlackPersonNotFound,
    /// Slack's answer or the address does not name one person for certain.
    SlackPersonUnclear,
    /// Slack refuses the token, or it lacks a permission.
    SlackAccessRefused,
}

impl Failure {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Rejected | Self::Refused => "rejected",
            Self::Timeout => "timeout",
            Self::NoContactAddress => "no_contact_address",
            Self::MemberInactive => "member_inactive",
            Self::NoAccess => "no_access",
            Self::NotConfigured => "not_configured",
            Self::BeforeSetup => "before_setup",
            Self::BlockedDestination => "blocked_destination",
            Self::OptedOut => "opted_out",
            Self::SlackPersonNotFound => "slack_person_not_found",
            Self::SlackPersonUnclear => "slack_person_unclear",
            Self::SlackAccessRefused => "slack_access_refused",
        }
    }

    /// Failures that a later attempt cannot change are recorded as suppressed at once.
    pub(crate) const fn retryable(self) -> bool {
        self.passes() || matches!(self, Self::Refused | Self::SlackAccessRefused)
    }

    /// Failures that end by themselves or once the relay is repaired, so that the same message can
    /// still arrive days later.
    pub(crate) const fn passes(self) -> bool {
        matches!(self, Self::Unreachable | Self::Rejected | Self::Timeout)
    }
}

/// Result of one delivery attempt, carrying the optional numeric HTTP status code without ever
/// capturing remote response bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AttemptOutcome {
    pub(crate) result: Result<(), Failure>,
    pub(crate) http_status: Option<i16>,
}

impl AttemptOutcome {
    pub(crate) const fn ok(http_status: Option<i16>) -> Self {
        Self {
            result: Ok(()),
            http_status,
        }
    }

    pub(crate) const fn err(failure: Failure, http_status: Option<i16>) -> Self {
        Self {
            result: Err(failure),
            http_status,
        }
    }
}

fn smtp_failure(error: &lettre::transport::smtp::Error) -> Failure {
    // A refused sign-in (53x, RFC 4954, section 6) is about the relay's settings, not the message.
    let is_sign_in = error
        .status()
        .is_some_and(|code| code.category == Category::Unspecified3);
    if error.is_timeout() {
        Failure::Timeout
    } else if error.is_permanent() && !is_sign_in {
        Failure::Refused
    } else if error.is_permanent() || error.is_transient() || error.is_response() {
        Failure::Rejected
    } else {
        Failure::Unreachable
    }
}

fn map_send_guard_error(error: NetGuardError) -> Failure {
    match error {
        NetGuardError::DnsLookupFailed | NetGuardError::NoResolvedAddresses => Failure::Unreachable,
        NetGuardError::ClientBuildFailed => Failure::NotConfigured,
        NetGuardError::InvalidUrl
        | NetGuardError::EmbeddedCredentials
        | NetGuardError::DisallowedScheme
        | NetGuardError::DisallowedFragment
        | NetGuardError::MissingPort
        | NetGuardError::MissingHost
        | NetGuardError::InvalidHost
        | NetGuardError::DisallowedHost
        | NetGuardError::DisallowedDestinationHost(_)
        | NetGuardError::RetiredTeamsWebhook
        | NetGuardError::NonPublicIp
        | NetGuardError::ResolvedToNonPublicIp
        | NetGuardError::PlaintextSmtpDisallowed
        | NetGuardError::DisallowedSmtpPort(_) => Failure::BlockedDestination,
    }
}

/// Bounds a whole attempt, from connecting to the last reply, by the outbound request timeout:
/// a relay or endpoint that accepts the connection and then stays silent counts as a timeout.
async fn within_timeout(send: impl Future<Output = AttemptOutcome>) -> AttemptOutcome {
    tokio::time::timeout(REQUEST_TIMEOUT, send)
        .await
        .unwrap_or_else(|_| AttemptOutcome::err(Failure::Timeout, None))
}

fn parse_single_mailbox(raw: &str) -> Option<Mailbox> {
    if raw
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return None;
    }
    raw.parse().ok()
}

/// The address to dial and the name TLS verifies, for a relay saved in the app.
async fn pinned_ui_smtp(smtp: &Smtp) -> Result<(String, String), Failure> {
    let security = match smtp.security {
        SmtpSecurity::Tls => net_guard::SmtpSecurity::Tls,
        SmtpSecurity::StartTls => net_guard::SmtpSecurity::Starttls,
        SmtpSecurity::None => net_guard::SmtpSecurity::Plaintext,
    };
    let target = net_guard::resolve_and_validate_ui_smtp(&smtp.host, smtp.port, security)
        .await
        .map_err(map_send_guard_error)?;
    // One address is dialled; an IPv4 one first, since many containers have no IPv6 route.
    let addrs = target.pinned_addrs();
    let address = addrs
        .iter()
        .find(|addr| addr.is_ipv4())
        .or_else(|| addrs.first())
        .ok_or(Failure::Unreachable)?
        .ip();
    Ok((address.to_string(), target.tls_server_name().to_owned()))
}

pub(crate) async fn send_email(
    smtp: &Smtp,
    to: &str,
    language: &str,
    email: Email,
    one_click_unsubscribe: Option<&str>,
) -> AttemptOutcome {
    let Some(mut from) = parse_single_mailbox(&smtp.from) else {
        return AttemptOutcome::err(Failure::NotConfigured, None);
    };
    // Without a name, mail clients show the part before the @ as the sender.
    from.name
        .get_or_insert_with(|| DEFAULT_SENDER_NAME.to_owned());
    let Some(to) = parse_single_mailbox(to) else {
        return AttemptOutcome::err(Failure::NoContactAddress, None);
    };
    let subject = sanitize_email_header(&email.subject);
    // The pictures travel inside the message, so a mail client fetches nothing to show them.
    let page = email_html::render(&email.page, language, email.logo.as_ref());
    let mut related = MultiPart::related().singlepart(SinglePart::html(page.html));
    for (id, png) in page.pictures {
        related = related.singlepart(
            Attachment::new_inline_with_name(id.clone(), format!("{id}.png"))
                .body(png, ContentType::parse("image/png").expect("a media type")),
        );
    }
    let mut builder = lettre::Message::builder()
        .from(from)
        .to(to)
        .subject(subject);
    // RFC 2369 and RFC 8058: mail clients offer their own one-click unsubscribe button.
    if let Some(url) = one_click_unsubscribe.filter(|url| !url.contains(['<', '>', '\r', '\n'])) {
        builder = builder
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("List-Unsubscribe"),
                format!("<{url}>"),
            ))
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("List-Unsubscribe-Post"),
                "List-Unsubscribe=One-Click".to_owned(),
            ));
    }
    let message = builder.multipart(
        MultiPart::alternative()
            .singlepart(SinglePart::plain(email.text))
            .multipart(related),
    );
    let Ok(message) = message else {
        return AttemptOutcome::err(Failure::Refused, None);
    };
    // A relay saved in the app is resolved again for every message and must answer on a public
    // address; the message goes to an address that was checked, and TLS still verifies the name.
    let (dial, tls_name) = if smtp.from_app {
        match pinned_ui_smtp(smtp).await {
            Ok(pinned) => pinned,
            Err(failure) => return AttemptOutcome::err(failure, None),
        }
    } else {
        (smtp.host.clone(), smtp.host.clone())
    };
    let tls = match smtp.security {
        SmtpSecurity::None => Tls::None,
        SmtpSecurity::Tls | SmtpSecurity::StartTls => {
            let Ok(parameters) = TlsParameters::new(tls_name) else {
                return AttemptOutcome::err(Failure::NotConfigured, None);
            };
            if smtp.security == SmtpSecurity::Tls {
                Tls::Wrapper(parameters)
            } else {
                Tls::Required(parameters)
            }
        }
    };
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&dial)
        .port(smtp.port)
        .tls(tls)
        .timeout(Some(REQUEST_TIMEOUT));
    if let Some((username, password)) = &smtp.credentials {
        builder = builder.credentials(Credentials::new(username.clone(), password.clone()));
    }
    let transport = builder.build();
    within_timeout(async {
        match transport.send(message).await {
            Ok(_) => AttemptOutcome::ok(None),
            Err(error) => AttemptOutcome::err(smtp_failure(&error), None),
        }
    })
    .await
}

async fn discard_bounded_body(mut response: reqwest::Response) {
    let mut drained = 0usize;
    while drained < MAX_DISCARD_RESPONSE_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => drained = drained.saturating_add(chunk.len()),
            Ok(None) | Err(_) => break,
        }
    }
}

async fn execute_http_post(request: reqwest::RequestBuilder) -> AttemptOutcome {
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            let failure = if error.is_timeout() {
                Failure::Timeout
            } else {
                Failure::Unreachable
            };
            return AttemptOutcome::err(failure, None);
        }
    };
    let status = response.status();
    let http_status = i16::try_from(status.as_u16())
        .ok()
        .filter(|&code| (100..=599).contains(&code));
    discard_bounded_body(response).await;
    if status.is_success() {
        AttemptOutcome::ok(http_status)
    } else {
        AttemptOutcome::err(Failure::Rejected, http_status)
    }
}

/// Sends a message to the server-level `OPEN_COMPLIANCE_WEBHOOK_URL` with DNS pinning, no proxy,
/// no redirects, bounded response discard, and HMAC-SHA256 signing headers. Loopback HTTP remains
/// allowed for server-level env webhooks so local self-hosted receivers and tests keep working.
pub(crate) async fn send_webhook(
    webhook: &Webhook,
    delivery_id: i64,
    event: &str,
    timestamp: i64,
    body: Vec<u8>,
) -> AttemptOutcome {
    let target = match net_guard::resolve_and_validate_http_url(
        webhook.url.as_str(),
        HttpGuardPolicy {
            allow_loopback: true,
        },
    )
    .await
    {
        Ok(target) => target,
        Err(error) => return AttemptOutcome::err(map_send_guard_error(error), None),
    };
    let Ok(client) = target.build_client() else {
        return AttemptOutcome::err(Failure::NotConfigured, None);
    };
    let signature = sign(&webhook.secret, timestamp, &body);
    let request = client
        .post(target.into_url())
        .header(CONTENT_TYPE, "application/json")
        .header(TIMESTAMP_HEADER, timestamp.to_string())
        .header(SIGNATURE_HEADER, signature)
        .header(DELIVERY_HEADER, delivery_id.to_string())
        .header(EVENT_HEADER, event)
        .body(body);
    within_timeout(execute_http_post(request)).await
}

fn schedule_slack_slot(
    last_by_dest: &mut HashMap<i64, Instant>,
    destination_id: i64,
    now: Instant,
    min_interval: Duration,
) -> Duration {
    last_by_dest.retain(|_, last| now.saturating_duration_since(*last) < min_interval);
    let next_allowed = last_by_dest
        .get(&destination_id)
        .map_or(now, |last| *last + min_interval);
    let scheduled = next_allowed.max(now);
    last_by_dest.insert(destination_id, scheduled);
    scheduled.saturating_duration_since(now)
}

async fn pace_slack_destination(destination_id: i64) {
    let delay = {
        let mut last_by_dest = SLACK_LAST_SEND
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        schedule_slack_slot(
            &mut last_by_dest,
            destination_id,
            Instant::now(),
            SLACK_MIN_INTERVAL,
        )
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

pub(crate) struct DestinationSend<'a> {
    pub(crate) kind: DestinationKind,
    pub(crate) destination_id: i64,
    pub(crate) url: &'a str,
    pub(crate) signing_secret: Option<&'a [u8]>,
    pub(crate) delivery_id: i64,
    pub(crate) event: &'a str,
    pub(crate) timestamp: i64,
    pub(crate) body: Vec<u8>,
}

fn build_destination_post(
    client: &reqwest::Client,
    url: url::Url,
    send: DestinationSend<'_>,
) -> Result<reqwest::RequestBuilder, Failure> {
    let mut request = client.post(url).header(CONTENT_TYPE, "application/json");
    if send.kind == DestinationKind::Webhook {
        let secret = send.signing_secret.ok_or(Failure::NotConfigured)?;
        let signature = sign(secret, send.timestamp, &send.body);
        request = request
            .header(TIMESTAMP_HEADER, send.timestamp.to_string())
            .header(SIGNATURE_HEADER, signature)
            .header(DELIVERY_HEADER, send.delivery_id.to_string())
            .header(EVENT_HEADER, send.event);
    }
    Ok(request.body(send.body))
}

/// Sends a message to a workspace-configured Slack, Microsoft Teams Workflows, or signed custom
/// webhook destination, enforcing `net_guard` (HTTPS-only, host allowlist, public-IP DNS pinning,
/// no proxy, no redirects) at send time.
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) async fn send_destination(
    send: DestinationSend<'_>,
    _test_hooks: Option<&DestinationTestHooks>,
) -> AttemptOutcome {
    let target = match net_guard::resolve_and_validate_destination_url(send.kind, send.url).await {
        Ok(target) => target,
        Err(error) => return AttemptOutcome::err(map_send_guard_error(error), None),
    };
    if send.kind == DestinationKind::Slack {
        pace_slack_destination(send.destination_id).await;
    }
    let Ok(client) = target.build_client() else {
        return AttemptOutcome::err(Failure::NotConfigured, None);
    };
    let request = match build_destination_post(&client, target.into_url(), send) {
        Ok(request) => request,
        Err(failure) => return AttemptOutcome::err(failure, None),
    };
    within_timeout(execute_http_post(request)).await
}

/// Sends a message to a workspace-configured destination, supporting optional test hooks for
/// deterministic DNS and in-process HTTP capture while still running the full production
/// `net_guard` validation.
#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn send_destination(
    send: DestinationSend<'_>,
    test_hooks: Option<&DestinationTestHooks>,
) -> AttemptOutcome {
    let Some(hooks) = test_hooks else {
        let target =
            match net_guard::resolve_and_validate_destination_url(send.kind, send.url).await {
                Ok(target) => target,
                Err(error) => return AttemptOutcome::err(map_send_guard_error(error), None),
            };
        if send.kind == DestinationKind::Slack {
            pace_slack_destination(send.destination_id).await;
        }
        let Ok(client) = target.build_client() else {
            return AttemptOutcome::err(Failure::NotConfigured, None);
        };
        let request = match build_destination_post(&client, target.into_url(), send) {
            Ok(request) => request,
            Err(failure) => return AttemptOutcome::err(failure, None),
        };
        return within_timeout(execute_http_post(request)).await;
    };

    let lookup = hooks.dns_lookup.clone();
    let target = match net_guard::resolve_and_validate_destination_url_with_lookup(
        send.kind,
        send.url,
        move |host, port| lookup(host, port),
    )
    .await
    {
        Ok(target) => target,
        Err(error) => return AttemptOutcome::err(map_send_guard_error(error), None),
    };
    let (client, post_url) = match &hooks.forward_to {
        Some(local_url) => {
            let Ok(client) = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(REQUEST_TIMEOUT)
                .build()
            else {
                return AttemptOutcome::err(Failure::NotConfigured, None);
            };
            (client, local_url.clone())
        }
        None => {
            let Ok(client) = target.build_client() else {
                return AttemptOutcome::err(Failure::NotConfigured, None);
            };
            (client, target.into_url())
        }
    };
    let request = match build_destination_post(&client, post_url, send) {
        Ok(request) => request,
        Err(failure) => return AttemptOutcome::err(failure, None),
    };
    within_timeout(execute_http_post(request)).await
}
