//! Shared HTTP attachment response builder for downloadable files and exports.
//!
//! Every file download or export goes through [`response`] (or [`response_with_headers`]) so it
//! consistently sends a sanitized RFC 6266 `Content-Disposition: attachment`,
//! `X-Content-Type-Options: nosniff`, and the strict `sandbox; default-src 'none'`
//! `Content-Security-Policy` that prevents downloaded bytes from rendering or running in the
//! application origin.

use axum::{
    body::Body,
    http::{HeaderName, HeaderValue, header},
    response::Response,
};

/// Strict Content-Security-Policy applied to downloadable attachments and exports.
pub(crate) const ATTACHMENT_CSP: &str = "sandbox; default-src 'none'";

/// Builds an attachment HTTP response with `Content-Type`, sanitized RFC 6266
/// `Content-Disposition`, `X-Content-Type-Options: nosniff`, and
/// `Content-Security-Policy: sandbox; default-src 'none'`.
pub fn response(content_type: &str, file_name: &str, body: impl Into<Body>) -> Response {
    let content_type = HeaderValue::from_str(content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    let disposition = HeaderValue::from_str(&content_disposition(file_name))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"));
    let mut response = Response::new(body.into());
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ATTACHMENT_CSP),
    );
    response
}

/// Builds an attachment HTTP response via [`response`] and adds caller-specific headers (such as
/// integrity digests or notices).
pub fn response_with_headers<I>(
    content_type: &str,
    file_name: &str,
    body: impl Into<Body>,
    extra_headers: I,
) -> Response
where
    I: IntoIterator<Item = (HeaderName, HeaderValue)>,
{
    let mut response = response(content_type, file_name, body);
    let headers = response.headers_mut();
    for (name, value) in extra_headers {
        headers.insert(name, value);
    }
    response
}

fn is_unsafe_name_char(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// True when `file_name` uses a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
/// `COM1`–`COM9`, `LPT1`–`LPT9`) in any ASCII case, bare or before a dot extension (with optional
/// trailing spaces before the dot).
pub fn is_windows_reserved_name(file_name: &str) -> bool {
    let stem = file_name.split('.').next().unwrap_or(file_name).trim_end();
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
    {
        return true;
    }
    let bytes = stem.as_bytes();
    bytes.len() == 4
        && (bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT"))
        && matches!(bytes[3], b'1'..=b'9')
}

fn sanitize_attachment_name(file_name: &str) -> String {
    let base = file_name
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|character| !is_unsafe_name_char(*character))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .all(|character| character == '.' || character.is_whitespace())
        || is_windows_reserved_name(trimmed)
    {
        "download".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Builds an RFC 6266 `Content-Disposition: attachment` value with path separators, control
/// characters, dot-only names, and Windows reserved device names stripped before ASCII fallback
/// and RFC 5987 encoding.
fn content_disposition(file_name: &str) -> String {
    let safe = sanitize_attachment_name(file_name);
    let fallback: String = safe
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || "-_. ".contains(character) {
                character
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for byte in safe.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_disposition_strips_path_separators_and_dot_segments() {
        for raw in ["../outside.pdf", "..\\outside.pdf", "a/b\\c/outside.pdf"] {
            let value = content_disposition(raw);
            assert_eq!(
                value, "attachment; filename=\"outside.pdf\"; filename*=UTF-8''outside.pdf",
                "{raw}"
            );
        }
        for degenerate in ["", " ", "/", "\\", ".", "..", "...", "../..", "dir/.."] {
            let value = content_disposition(degenerate);
            assert_eq!(
                value, "attachment; filename=\"download\"; filename*=UTF-8''download",
                "{degenerate:?}"
            );
        }
        for reserved in ["CON", "con.pdf", "../nul.txt", "COM1.pdf", "lpt9.csv"] {
            let value = content_disposition(reserved);
            assert_eq!(
                value, "attachment; filename=\"download\"; filename*=UTF-8''download",
                "{reserved:?}"
            );
        }
        for kept in [
            "Contract.pdf",
            "AUX-report.pdf",
            "com10.txt",
            "COM0.pdf",
            "LPT10.pdf",
            "console.pdf",
            "null.pdf",
            "prn-2026.csv",
            "report.con",
        ] {
            let value = content_disposition(kept);
            let expected = format!("attachment; filename=\"{kept}\"; filename*=UTF-8''{kept}");
            assert_eq!(value, expected, "{kept:?}");
        }
    }

    #[test]
    fn response_sets_attachment_nosniff_and_sandbox_csp() {
        let resp = response("application/json", "report.json", b"{}".to_vec());
        let headers = resp.headers();
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            "attachment; filename=\"report.json\"; filename*=UTF-8''report.json"
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::CONTENT_SECURITY_POLICY], ATTACHMENT_CSP);
    }
}
