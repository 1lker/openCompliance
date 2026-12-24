//! Structured logging (`text` or `json`) with request-ID span propagation and secret redaction.
//!
//! Configured via `OPEN_COMPLIANCE_LOG_FORMAT=text|json` (default `text`). Both formats write one
//! event per line to `stderr`, attach `request_id` from the active `http_request` span when
//! present, and redact sensitive field names and secret-looking values before emitting output.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, Write},
};

use chrono::{SecondsFormat, Utc};
use open_compliance_core::config::{Lookup, setting};
use serde_json::{Map, Number, Value};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
use tracing_subscriber::{
    Layer,
    filter::LevelFilter,
    fmt::MakeWriter,
    layer::{Context, SubscriberExt},
    registry::{LookupSpan, Registry},
    util::SubscriberInitExt,
};

/// Environment variable selecting the log output format (`text` or `json`).
pub const LOG_FORMAT_SETTING: &str = "OPEN_COMPLIANCE_LOG_FORMAT";

const REDACTED: &str = "[REDACTED]";
const REDACTED_PRIVATE_KEY: &str = "[REDACTED_PRIVATE_KEY]";
const REDACTED_TOKEN: &str = "[REDACTED_TOKEN]";
const REDACTED_SECRET: &str = "[REDACTED_SECRET]";
const REDACTED_JWT: &str = "[REDACTED_JWT]";
const REDACTED_HEX_SECRET: &str = "[REDACTED_HEX_SECRET]";

/// Field in which sqlx writes the whole text of a slow statement.
const STATEMENT_FIELD: &str = "db.statement";

/// Characters of a slow statement kept in the log. The largest statements exceed 100,000, and a few
/// of those would push everything else out of a log with a size limit.
const STATEMENT_LOG_MAX: usize = 1_000;

/// Output format for server logs written to `stderr`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl LogFormat {
    /// Reads `OPEN_COMPLIANCE_LOG_FORMAT` from the environment (`text` by default).
    pub fn configure() -> io::Result<Self> {
        Self::configure_with(&setting)
    }

    pub fn configure_with(lookup: Lookup<'_>) -> io::Result<Self> {
        match lookup(LOG_FORMAT_SETTING).as_deref() {
            None | Some("text") => Ok(Self::Text),
            Some("json") => Ok(Self::Json),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "OPEN_COMPLIANCE_LOG_FORMAT must be text or json",
            )),
        }
    }
}

/// Initializes the global `tracing` subscriber writing to `stderr` in `format`.
pub fn init(format: LogFormat) {
    subscriber(format, io::stderr, LevelFilter::INFO).init();
}

/// Builds a redacting `tracing` subscriber writing to `writer` at `max_level`.
pub fn subscriber<W>(
    format: LogFormat,
    writer: W,
    max_level: LevelFilter,
) -> impl Subscriber + Send + Sync
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    Registry::default()
        .with(max_level)
        .with(RedactingLogLayer::new(format, writer))
}

struct RedactingLogLayer<W> {
    format: LogFormat,
    writer: W,
}

impl<W> RedactingLogLayer<W> {
    fn new(format: LogFormat, writer: W) -> Self {
        Self { format, writer }
    }
}

#[derive(Default)]
struct SpanCorrelation {
    request_id: Option<String>,
}

#[derive(Default)]
struct SpanVisitor {
    request_id: Option<String>,
}

impl Visit for SpanVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "request_id" {
            self.request_id = Some(redact_str(value, false));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "request_id" {
            let formatted = format!("{value:?}");
            let trimmed = formatted
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or(&formatted);
            self.request_id = Some(redact_str(trimmed, false));
        }
    }
}

#[derive(Default)]
struct EventVisitor {
    message: Option<String>,
    request_id: Option<String>,
    fields: BTreeMap<String, Value>,
}

impl EventVisitor {
    fn record_string_field(&mut self, name: &str, value: &str) {
        if name == "message" {
            self.message = Some(redact_str(value, false));
            return;
        }
        let mut redacted = redact_field_value(name, value);
        if name == STATEMENT_FIELD
            && let Some((end, _)) = redacted.char_indices().nth(STATEMENT_LOG_MAX)
        {
            redacted.truncate(end);
            redacted.push('…');
        }
        if name == "request_id" {
            self.request_id = Some(redacted);
            return;
        }
        self.fields.insert(name.to_owned(), Value::String(redacted));
    }
}

impl Visit for EventVisitor {
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), Value::Bool(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), Value::Number(value.into()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), Value::Number(value.into()));
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.fields
            .insert(field.name().to_owned(), Value::String(value.to_string()));
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.fields
            .insert(field.name().to_owned(), Value::String(value.to_string()));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        let json_value =
            Number::from_f64(value).map_or_else(|| Value::String(value.to_string()), Value::Number);
        self.fields.insert(field.name().to_owned(), json_value);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_string_field(field.name(), value);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_string_field(field.name(), &value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_string_field(field.name(), &format!("{value:?}"));
    }
}

impl<S, W> Layer<S> for RedactingLogLayer<W>
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    W: for<'writer> MakeWriter<'writer> + 'static,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut visitor = SpanVisitor::default();
        attrs.record(&mut visitor);
        if let Some(request_id) = visitor.request_id
            && let Some(span) = ctx.span(id)
        {
            span.extensions_mut().replace(SpanCorrelation {
                request_id: Some(request_id),
            });
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let mut visitor = SpanVisitor::default();
        values.record(&mut visitor);
        if let Some(request_id) = visitor.request_id
            && let Some(span) = ctx.span(id)
        {
            span.extensions_mut().replace(SpanCorrelation {
                request_id: Some(request_id),
            });
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut visitor = EventVisitor::default();
        event.record(&mut visitor);

        let request_id = visitor.request_id.or_else(|| {
            ctx.event_scope(event).and_then(|scope| {
                for span in scope {
                    let extensions = span.extensions();
                    if let Some(correlation) = extensions.get::<SpanCorrelation>()
                        && let Some(id) = &correlation.request_id
                    {
                        return Some(id.clone());
                    }
                }
                None
            })
        });

        let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let level = event.metadata().level().as_str();
        let target = event.metadata().target();
        let message = visitor.message.unwrap_or_default();

        let line = match self.format {
            LogFormat::Json => format_json(
                &timestamp,
                level,
                target,
                &message,
                request_id,
                visitor.fields,
            ),
            LogFormat::Text => format_text(
                &timestamp,
                level,
                target,
                &message,
                request_id.as_deref(),
                &visitor.fields,
            ),
        };

        let mut writer = self.writer.make_writer_for(event.metadata());
        let _ = writeln!(writer, "{line}");
    }
}

fn format_json(
    timestamp: &str,
    level: &str,
    target: &str,
    message: &str,
    request_id: Option<String>,
    fields: BTreeMap<String, Value>,
) -> String {
    let mut object = Map::new();
    object.insert("timestamp".to_owned(), Value::String(timestamp.to_owned()));
    object.insert("level".to_owned(), Value::String(level.to_owned()));
    object.insert("target".to_owned(), Value::String(target.to_owned()));
    object.insert("message".to_owned(), Value::String(message.to_owned()));
    if let Some(id) = request_id {
        object.insert("request_id".to_owned(), Value::String(id));
    }
    for (key, value) in fields {
        let key = match key.as_str() {
            "timestamp" | "level" | "target" | "message" | "request_id" => {
                format!("field_{key}")
            }
            _ => key,
        };
        object.insert(key, value);
    }
    serde_json::to_string(&Value::Object(object)).unwrap_or_else(|_| {
        format!(
            "{{\"timestamp\":\"{timestamp}\",\"level\":\"{level}\",\"target\":\"{target}\",\"message\":\"[log serialization failed]\"}}"
        )
    })
}

fn format_text(
    timestamp: &str,
    level: &str,
    target: &str,
    message: &str,
    request_id: Option<&str>,
    fields: &BTreeMap<String, Value>,
) -> String {
    let mut out = String::with_capacity(128);
    out.push_str(timestamp);
    out.push(' ');
    out.push_str(level);
    out.push(' ');
    out.push_str(target);
    if let Some(id) = request_id {
        out.push_str(" [request_id=");
        out.push_str(&sanitize_text_token(id));
        out.push(']');
    }
    if !message.is_empty() {
        out.push(' ');
        out.push_str(&sanitize_text_line(message));
    }
    for (key, value) in fields {
        out.push(' ');
        out.push_str(key);
        out.push('=');
        match value {
            Value::String(text) => {
                let clean = sanitize_text_line(text);
                if clean.is_empty() || clean.bytes().any(|b| b.is_ascii_whitespace() || b == b'"') {
                    out.push_str(&serde_json::to_string(&clean).unwrap_or_else(|_| "\"\"".into()));
                } else {
                    out.push_str(&clean);
                }
            }
            other => out.push_str(&other.to_string()),
        }
    }
    out
}

fn sanitize_text_line(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

fn sanitize_text_token(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_control() || ch.is_whitespace() {
                '_'
            } else {
                ch
            }
        })
        .collect()
}

/// Redacts a string field value based on its field name and secret-looking content patterns.
pub(crate) fn redact_field_value(field_name: &str, value: &str) -> String {
    if is_sensitive_field_name(field_name) {
        return REDACTED.to_owned();
    }
    redact_str(value, allows_bare_hex_field(field_name))
}

fn is_sensitive_field_name(field_name: &str) -> bool {
    let lower = field_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "token" | "code" | "session" | "body" | "payload" | "key"
    ) {
        return true;
    }
    const SENSITIVE_SUBSTRINGS: [&str; 31] = [
        "secret",
        "password",
        "passwd",
        "passphrase",
        "private_key",
        "private-key",
        "pem",
        "authorization",
        "bearer",
        "cookie",
        "access_code",
        "access-code",
        "api_key",
        "api-key",
        "api_token",
        "api-token",
        "metrics_token",
        "metrics-token",
        "bearer_token",
        "bearer-token",
        "credential",
        "evidence_body",
        "document_body",
        "raw_body",
        "evidence_content",
        "document_content",
        "session_token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
    ];
    SENSITIVE_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
}

fn allows_bare_hex_field(field_name: &str) -> bool {
    matches!(
        field_name.to_ascii_lowercase().as_str(),
        "workspace" | "workspace_id" | "digest" | "sha256" | "checksum"
    )
}

/// Scrubs secret-looking values (PEM private keys, tokens, cookies, credentials, JWTs, bare
/// 64-hex access codes/session tokens) from arbitrary log text.
pub(crate) fn redact_str(input: &str, allow_bare_hex: bool) -> String {
    let after_pem = redact_pem_blocks(input);
    let after_urls = redact_url_credentials(&after_pem);
    redact_tokens_and_kv(&after_urls, allow_bare_hex)
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let candidate = &rest[begin..];
        let header_end = candidate[11..].find("-----").map(|end| 11 + end + 5);
        let is_private_key = header_end.is_some_and(|end| candidate[..end].contains("PRIVATE KEY"));
        if !is_private_key {
            let split = begin + "-----BEGIN ".len();
            out.push_str(&rest[..split]);
            rest = &rest[split..];
            continue;
        }
        out.push_str(&rest[..begin]);
        out.push_str(REDACTED_PRIVATE_KEY);
        if let Some(end_marker) = candidate.find("-----END ")
            && let Some(end_close) = candidate[end_marker + 9..].find("-----")
        {
            let after_end = end_marker + 9 + end_close + 5;
            rest = &candidate[after_end..];
        } else {
            // Truncated private key block: scrub the remainder of the string.
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_sep) = rest.find("://") {
        let after_scheme = scheme_sep + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let authority_end = tail
            .bytes()
            .position(|b| matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'') || b.is_ascii_whitespace())
            .unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        if let Some(at) = authority.rfind('@')
            && let Some(colon) = authority[..at].find(':')
        {
            out.push_str(&authority[..=colon]);
            out.push_str(REDACTED);
            out.push_str(&authority[at..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[authority_end..];
    }
    out.push_str(rest);
    out
}

fn redact_tokens_and_kv(input: &str, allow_bare_hex: bool) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        let at_boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        if at_boundary {
            if let Some((advance, replacement)) = try_match_header_kv(input, i) {
                out.push_str(&replacement);
                i += advance;
                continue;
            }
            if let Some((advance, replacement)) = try_match_auth_scheme(input, i) {
                out.push_str(&replacement);
                i += advance;
                continue;
            }
            if let Some((advance, replacement)) = try_match_cookie_kv(input, i) {
                out.push_str(&replacement);
                i += advance;
                continue;
            }
            if let Some((advance, replacement)) = try_match_prefixed_token(input, i) {
                out.push_str(&replacement);
                i += advance;
                continue;
            }
            if let Some(advance) = try_match_jwt(input, i) {
                out.push_str(REDACTED_JWT);
                i += advance;
                continue;
            }
            if !allow_bare_hex
                && !preceded_by_sha256_prefix(input, i)
                && let Some(advance) = try_match_bare_64_hex(bytes, i)
            {
                out.push_str(REDACTED_HEX_SECRET);
                i += advance;
                continue;
            }
        }

        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_value_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'&' | b';' | b',' | b'"' | b'\'' | b')' | b']' | b'}' | b'<' | b'>'
        )
}

fn preceded_by_sha256_prefix(input: &str, index: usize) -> bool {
    const PREFIX: &str = "sha256:";
    if index < PREFIX.len() || !input.is_char_boundary(index - PREFIX.len()) {
        return false;
    }
    input[index - PREFIX.len()..index].eq_ignore_ascii_case(PREFIX)
}

fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack.len() >= needle.len()
        && haystack.is_char_boundary(needle.len())
        && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn is_escaped_double_quote(bytes: &[u8], index: usize) -> bool {
    index + 1 < bytes.len() && bytes[index] == b'\\' && bytes[index + 1] == b'"'
}

fn try_match_header_kv(input: &str, start: usize) -> Option<(usize, String)> {
    const KEYS: [&str; 17] = [
        "authorization",
        "set-cookie",
        "cookie",
        "client_secret",
        "access_code",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "metrics_token",
        "api_key",
        "private_key",
        "webhook_secret",
        "password",
        "passwd",
        "passphrase",
        "secret",
    ];
    let rest = &input[start..];
    let key = KEYS
        .iter()
        .copied()
        .find(|candidate| starts_with_ignore_ascii_case(rest, candidate))?;
    let input_bytes = input.as_bytes();
    let bytes = rest.as_bytes();
    let mut pos = key.len();
    if pos >= bytes.len() {
        return None;
    }

    let mut key_start = start;
    while key_start > 0
        && (is_word_byte(input_bytes[key_start - 1]) || input_bytes[key_start - 1] == b'-')
    {
        key_start -= 1;
    }

    let mut key_quoted = false;
    if is_escaped_double_quote(bytes, pos)
        && key_start >= 2
        && is_escaped_double_quote(input_bytes, key_start - 2)
    {
        pos += 2;
        key_quoted = true;
    } else if matches!(bytes[pos], b'"' | b'\'')
        && key_start > 0
        && input_bytes[key_start - 1] == bytes[pos]
    {
        pos += 1;
        key_quoted = true;
    }
    if key_quoted {
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos >= bytes.len() {
            return None;
        }
    }

    let sep = bytes[pos];
    if sep != b':' && (key_quoted || sep != b'=') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos] == b' ' {
        pos += 1;
    }

    let escaped_quote = is_escaped_double_quote(bytes, pos);
    let quote = if escaped_quote {
        pos += 2;
        None
    } else if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
        let q = bytes[pos];
        pos += 1;
        Some(q)
    } else {
        None
    };
    let val_start = pos;
    if rest[val_start..].starts_with("[REDACTED") {
        return None;
    }

    // For Authorization/Cookie/Set-Cookie headers separated by `:`, consume the whole header value
    // up to newline, quote, or closing brace so `Authorization: Bearer <tok>` and multi-cookie
    // values are completely redacted.
    let is_http_header = sep == b':' && matches!(key, "authorization" | "cookie" | "set-cookie");
    let mut val_end = val_start;
    if escaped_quote {
        const ESCAPED_BACKSLASH: &[u8] = b"\\\\\\\\";
        const ESCAPED_INNER_QUOTE: &[u8] = b"\\\\\\\"";
        const DEBUG_BACKSLASH: &[u8] = b"\\\\";
        while val_end < bytes.len() && !matches!(bytes[val_end], b'\r' | b'\n' | b'"') {
            if bytes[val_end..].starts_with(ESCAPED_BACKSLASH)
                || bytes[val_end..].starts_with(ESCAPED_INNER_QUOTE)
            {
                val_end += 4;
                continue;
            }
            if bytes[val_end..].starts_with(DEBUG_BACKSLASH) {
                val_end += 2;
                continue;
            }
            if is_escaped_double_quote(bytes, val_end) {
                break;
            }
            val_end += 1;
        }
    } else if let Some(q) = quote {
        while val_end < bytes.len()
            && bytes[val_end] != q
            && !matches!(bytes[val_end], b'\r' | b'\n')
        {
            if bytes[val_end] == b'\\'
                && val_end + 1 < bytes.len()
                && matches!(bytes[val_end + 1], b'\\' | b'"' | b'\'')
            {
                val_end += 2;
                continue;
            }
            val_end += 1;
        }
    } else if is_http_header {
        while val_end < bytes.len()
            && !matches!(bytes[val_end], b'\r' | b'\n' | b'"' | b'\'' | b'}' | b']')
        {
            val_end += 1;
        }
        while val_end > val_start && bytes[val_end - 1] == b' ' {
            val_end -= 1;
        }
    } else {
        while val_end < bytes.len() && !is_value_delimiter(bytes[val_end]) {
            val_end += 1;
        }
    }
    if val_end == val_start {
        return None;
    }
    let prefix = &rest[..val_start];
    let mut replacement = String::with_capacity(prefix.len() + REDACTED.len() + 2);
    replacement.push_str(prefix);
    replacement.push_str(REDACTED);
    let mut advance = val_end;
    if escaped_quote && is_escaped_double_quote(bytes, val_end) {
        replacement.push_str("\\\"");
        advance += 2;
    } else if let Some(q) = quote
        && val_end < bytes.len()
        && bytes[val_end] == q
    {
        replacement.push(q as char);
        advance += 1;
    }
    Some((advance, replacement))
}

fn try_match_auth_scheme(input: &str, start: usize) -> Option<(usize, String)> {
    let rest = &input[start..];
    let scheme = if starts_with_ignore_ascii_case(rest, "bearer ") {
        &rest[..7]
    } else if starts_with_ignore_ascii_case(rest, "basic ") {
        &rest[..6]
    } else {
        return None;
    };
    let bytes = rest.as_bytes();
    let mut pos = scheme.len();
    while pos < bytes.len() && bytes[pos] == b' ' {
        pos += 1;
    }
    if rest[pos..].starts_with("[REDACTED") {
        return None;
    }
    let val_start = pos;
    while pos < bytes.len() && !is_value_delimiter(bytes[pos]) {
        pos += 1;
    }
    if pos - val_start < 4 {
        return None;
    }
    Some((pos, format!("{}{REDACTED}", &rest[..val_start])))
}

fn try_match_cookie_kv(input: &str, start: usize) -> Option<(usize, String)> {
    const COOKIE_PREFIXES: [&str; 5] = [
        "__host-oc_session=",
        "oc_loopback_session=",
        "__host-oc_oidc_flow=",
        "oc_loopback_oidc_flow=",
        "oc_session=",
    ];
    let rest = &input[start..];
    let name_len = COOKIE_PREFIXES
        .iter()
        .find(|prefix| starts_with_ignore_ascii_case(rest, prefix))?
        .len();
    if rest[name_len..].starts_with("[REDACTED") {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut pos = name_len;
    while pos < bytes.len() && !is_value_delimiter(bytes[pos]) {
        pos += 1;
    }
    if pos == name_len {
        return None;
    }
    Some((pos, format!("{}{REDACTED}", &rest[..name_len])))
}

fn try_match_prefixed_token(input: &str, start: usize) -> Option<(usize, String)> {
    let rest = &input[start..];
    let bytes = rest.as_bytes();

    if rest.starts_with("oct_") {
        let mut pos = 4;
        while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        if pos >= 20 {
            return Some((pos, REDACTED_TOKEN.to_owned()));
        }
    }

    const SECRET_PREFIXES: [(&str, usize); 16] = [
        ("github_pat_", 10),
        ("ghp_", 10),
        ("gho_", 10),
        ("ghu_", 10),
        ("ghs_", 10),
        ("ghr_", 10),
        ("xoxb-", 10),
        ("xoxp-", 10),
        ("xoxa-", 10),
        ("xoxr-", 10),
        ("xoxs-", 10),
        ("xapp-", 10),
        ("ya29.", 12),
        ("AIza", 16),
        ("sk_live_", 10),
        ("sk_test_", 10),
    ];
    for (prefix, min_tail) in SECRET_PREFIXES {
        if rest.starts_with(prefix) {
            let mut pos = prefix.len();
            while pos < bytes.len() && is_token_char(bytes[pos]) {
                pos += 1;
            }
            if pos >= prefix.len() + min_tail {
                return Some((pos, REDACTED_SECRET.to_owned()));
            }
        }
    }

    if (rest.starts_with("AKIA") || rest.starts_with("ASIA")) && bytes.len() >= 20 {
        let key_ok = bytes[4..20]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        let ends_here = bytes.len() == 20 || !bytes[20].is_ascii_alphanumeric();
        if key_ok && ends_here {
            return Some((20, REDACTED_SECRET.to_owned()));
        }
    }

    None
}

fn try_match_jwt(input: &str, start: usize) -> Option<usize> {
    let rest = &input[start..];
    if !rest.starts_with("eyJ") {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut pos = 3;
    while pos < bytes.len() && is_b64url_char(bytes[pos]) {
        pos += 1;
    }
    if pos < 8 || pos >= bytes.len() || bytes[pos] != b'.' {
        return None;
    }
    pos += 1;
    if !rest[pos..].starts_with("eyJ") {
        return None;
    }
    let payload_start = pos;
    pos += 3;
    while pos < bytes.len() && is_b64url_char(bytes[pos]) {
        pos += 1;
    }
    if pos - payload_start < 8 || pos >= bytes.len() || bytes[pos] != b'.' {
        return None;
    }
    pos += 1;
    let sig_start = pos;
    while pos < bytes.len() && is_b64url_char(bytes[pos]) {
        pos += 1;
    }
    if pos - sig_start < 8 {
        return None;
    }
    Some(pos)
}

fn try_match_bare_64_hex(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.len().saturating_sub(start) < 64 {
        return None;
    }
    if !bytes[start..start + 64]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    let ends_here = start + 64 == bytes.len() || !bytes[start + 64].is_ascii_alphanumeric();
    ends_here.then_some(64)
}

#[cfg(test)]
mod tests;
