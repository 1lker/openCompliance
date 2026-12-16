//! Shared RFC 9110 HTTP header helpers used across connectors.

use std::time::Duration;

use axum::http::{HeaderMap, header};
use chrono::{
    DateTime, Datelike, NaiveDateTime, Utc,
    format::{Parsed, StrftimeItems},
};

/// Parses an RFC 9110 `Retry-After` header value: delay-seconds or an HTTP-date (IMF-fixdate,
/// RFC 850, or ANSI C `asctime()`). A date already in the past returns `Some(Duration::ZERO)`.
pub fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = http_date(value, now)?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
}

/// Reads and parses the `Retry-After` header from `headers`, returning `None` when absent or
/// unreadable.
pub fn retry_after_header(headers: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    let value = headers.get(header::RETRY_AFTER)?.to_str().ok()?;
    retry_after(value, now)
}

/// Parses an RFC 9110 HTTP-date (IMF-fixdate, ANSI C `asctime()`, or obsolete RFC 850 two-digit
/// year).
pub fn http_date(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT") {
        return Some(at.and_utc());
    }
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a %b %e %H:%M:%S %Y") {
        return Some(at.and_utc());
    }
    // RFC 850 names a two-digit year: resolve it into `[now.year() - 49, now.year() + 50]`
    // before validating the weekday and calendar date (RFC 9110 §5.6.7).
    let items = StrftimeItems::new("%A, %d-%b-%y %H:%M:%S GMT");
    let mut parsed = Parsed::new();
    chrono::format::parse(&mut parsed, value, items).ok()?;
    let yy = parsed.year_mod_100?;
    let mut year = now
        .year()
        .checked_sub(now.year().rem_euclid(100))?
        .checked_add(yy)?;
    if year > now.year().saturating_add(50) {
        year = year.checked_sub(100)?;
    } else if year < now.year().saturating_sub(49) {
        year = year.checked_add(100)?;
    }
    parsed.year = Some(year);
    parsed.year_div_100 = None;
    parsed.year_mod_100 = None;
    let date = parsed.to_naive_date().ok()?;
    let time = parsed.to_naive_time().ok()?;
    Some(date.and_time(time).and_utc())
}

/// Splits `input` on ASCII `delimiter`, ignoring delimiters inside RFC 9110 quoted strings.
fn split_unquoted(input: &str, delimiter: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
        } else if byte == b'"' {
            in_quotes = true;
        } else if byte == delimiter {
            parts.push(&input[start..index]);
            start = index + 1;
        }
    }
    parts.push(&input[start..]);
    parts
}

/// Parses an RFC 9110 §12.4.2 quality value (`0`..=`1` with up to 3 decimal digits) into a
/// milli-weight in `0..=1000`.
fn parse_qvalue(raw: &str) -> Option<u16> {
    let bytes = raw.as_bytes();
    match bytes {
        [b'0'] => Some(0),
        [b'1'] => Some(1000),
        [b'0', b'.', frac @ ..] if frac.len() <= 3 && frac.iter().all(u8::is_ascii_digit) => {
            let mut weight = 0u16;
            let mut scale = 100u16;
            for &digit in frac {
                weight += u16::from(digit - b'0') * scale;
                scale /= 10;
            }
            Some(weight)
        }
        [b'1', b'.', frac @ ..] if frac.len() <= 3 && frac.iter().all(|&b| b == b'0') => Some(1000),
        _ => None,
    }
}

/// Parses one comma-delimited entry of an HTTP `Accept` header into `(media_type, weight)`.
/// Returns `None` for empty entries or entries with a malformed `q` parameter.
fn parse_media_range(raw: &str) -> Option<(&str, u16)> {
    let segments = split_unquoted(raw, b';');
    let media_type = segments.first()?.trim();
    if media_type.is_empty() {
        return None;
    }
    let mut weight = 1000u16;
    let mut saw_q = false;
    for parameter in &segments[1..] {
        let parameter = parameter.trim();
        if parameter.is_empty() {
            continue;
        }
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("q") {
            if saw_q {
                return None;
            }
            weight = parse_qvalue(value.trim())?;
            saw_q = true;
        }
    }
    Some((media_type, weight))
}

fn record_max(slot: &mut Option<u16>, weight: u16) {
    *slot = Some(slot.map_or(weight, |current| current.max(weight)));
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct MediaRangeMatch {
    exact: Option<u16>,
    type_wildcard: Option<u16>,
    any_wildcard: Option<u16>,
}

impl MediaRangeMatch {
    fn record(&mut self, media_type: &str, weight: u16, target_type: &str, target_subtype: &str) {
        let Some((range_type, range_subtype)) = media_type.split_once('/') else {
            return;
        };
        if range_type.eq_ignore_ascii_case(target_type)
            && range_subtype.eq_ignore_ascii_case(target_subtype)
        {
            record_max(&mut self.exact, weight);
        } else if range_type.eq_ignore_ascii_case(target_type) && range_subtype == "*" {
            record_max(&mut self.type_wildcard, weight);
        } else if range_type == "*" && range_subtype == "*" {
            record_max(&mut self.any_wildcard, weight);
        }
    }

    /// Resolves RFC 9110 §12.5.1 specificity precedence (`type/subtype` > `type/*` > `*/*`),
    /// so a more specific range overrides wildcards even when its quality value is `0`.
    fn weight(self) -> Option<u16> {
        self.exact.or(self.type_wildcard).or(self.any_wildcard)
    }
}

fn accept_match(headers: &HeaderMap, target_type: &str, target_subtype: &str) -> MediaRangeMatch {
    let mut matched = MediaRangeMatch::default();
    for value in headers.get_all(header::ACCEPT) {
        let Ok(accept) = value.to_str() else {
            continue;
        };
        for item in split_unquoted(accept, b',') {
            let Some((media_type, weight)) = parse_media_range(item) else {
                continue;
            };
            matched.record(media_type, weight, target_type, target_subtype);
        }
    }
    matched
}

/// Whether the request's `Accept` headers ask for a browser HTML page (`text/html`) rather than a
/// JSON API response (`application/json`).
///
/// Resolves both `text/html` and `application/json` under RFC 9110 §12.5.1 media-range specificity
/// precedence (`type/subtype` > `type/*` > `*/*`, with more specific ranges overriding wildcards
/// including `q=0`), while requiring an explicit `text/html` range so bare wildcards such as `*/*`
/// or `text/*` alone keep JSON.
pub fn accepts_html_page(headers: &HeaderMap) -> bool {
    let html = accept_match(headers, "text", "html");
    let json = accept_match(headers, "application", "json");
    html.exact.is_some()
        && html
            .weight()
            .is_some_and(|weight| weight > 0 && weight >= json.weight().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn utc(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn now() -> DateTime<Utc> {
        utc("2026-12-06T03:00:00Z")
    }

    #[test]
    fn retry_after_header_rejects_non_utf8_and_uses_first_header_value() {
        let now = now();

        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            header::RETRY_AFTER,
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert_eq!(retry_after_header(&non_utf8, now), None);

        let mut multi_valid = HeaderMap::new();
        multi_valid.append(header::RETRY_AFTER, HeaderValue::from_static("42"));
        multi_valid.append(header::RETRY_AFTER, HeaderValue::from_static("99"));
        assert_eq!(
            retry_after_header(&multi_valid, now),
            Some(Duration::from_secs(42))
        );

        let mut multi_non_utf8_first = HeaderMap::new();
        multi_non_utf8_first.append(
            header::RETRY_AFTER,
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        multi_non_utf8_first.append(header::RETRY_AFTER, HeaderValue::from_static("99"));
        assert_eq!(retry_after_header(&multi_non_utf8_first, now), None);

        let mut multi_garbage_first = HeaderMap::new();
        multi_garbage_first.append(header::RETRY_AFTER, HeaderValue::from_static("not-a-date"));
        multi_garbage_first.append(header::RETRY_AFTER, HeaderValue::from_static("99"));
        assert_eq!(retry_after_header(&multi_garbage_first, now), None);
    }

    fn accept_headers(accepts: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in accepts {
            headers.append(header::ACCEPT, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn accepts_html_page_rejects_zero_weight_non_html_and_json_preferred_accept_headers() {
        for accepts in [
            &[][..],
            &["application/json"],
            &["*/*"],
            &["text/*"],
            &["*/*, application/json;q=0"],
            &["application/xhtml+xml"],
            &["text/html;q=0"],
            &["text/html;q=0.0"],
            &["text/html;q=0.000"],
            &["text/html; Q=0"],
            &["text/html;q=0, */*"],
            &["text/html;q=0, text/*"],
            &["application/json, text/html;q=0"],
            &["application/json, text/html;q=0.1"],
            &["application/json", "text/html;q=0"],
            &["application/json", "text/html;q=0.1"],
            &["*/*, text/html;q=0.1"],
            &["application/*, text/html;q=0.5"],
            &["text/html;q=0.5, */*;q=0.8"],
            &["*/*", "text/html;q=0.1"],
            &["APPLICATION/*;Q=0.8, text/html;q=0.5"],
            &["application/*;q=0, application/json;q=0.8, text/html;q=0.5"],
            &["*/*;q=0, application/*;q=0.8, text/html;q=0.5"],
            &["text/html;q=0.5, text/*;q=0.9, application/json;q=0.7"],
            &["text/html-sandboxed"],
            &["application/vnd.text/html"],
            &["text/plain; note=\"a, text/html\""],
            &["text/html;q=invalid"],
            &["text/html;q=1.5"],
            &["text/html;q=0.0001"],
            &["text/html;q=0.5;q=0.8"],
        ] {
            assert!(
                !accepts_html_page(&accept_headers(accepts)),
                "expected accepts_html_page=false for {accepts:?}"
            );
        }
    }
}
