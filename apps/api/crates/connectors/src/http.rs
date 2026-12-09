//! Shared RFC 9110 HTTP response header helpers used across connector clients.

use std::time::Duration;

use axum::http::{HeaderMap, header};
use chrono::{DateTime, Datelike, NaiveDateTime, Utc};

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
    // RFC 850 names a two-digit year: one that would be more than 50 years in the future is
    // the most recent past year with the same last two digits.
    let at = NaiveDateTime::parse_from_str(value, "%A, %d-%b-%y %H:%M:%S GMT").ok()?;
    let mut year = now.year() - now.year().rem_euclid(100) + at.year().rem_euclid(100);
    if year > now.year() + 50 {
        year -= 100;
    }
    at.with_year(year).map(|at| at.and_utc())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-06T03:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn retry_after_parses_seconds_and_every_rfc9110_http_date_form() {
        let now = now();
        let five_minutes = Duration::from_secs(300);
        assert_eq!(retry_after("300", now), Some(five_minutes));
        assert_eq!(retry_after(" 5 ", now), Some(Duration::from_secs(5)));
        assert_eq!(retry_after("0", now), Some(Duration::ZERO));
        assert_eq!(
            retry_after("Sun, 06 Dec 2026 03:05:00 GMT", now),
            Some(five_minutes)
        );
        assert_eq!(
            retry_after("Sunday, 06-Dec-26 03:05:00 GMT", now),
            Some(five_minutes)
        );
        assert_eq!(
            retry_after("Sun Dec  6 03:05:00 2026", now),
            Some(five_minutes)
        );
        assert_eq!(
            retry_after("Sun, 06 Dec 2026 02:00:00 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(
            retry_after("Thursday, 01-Jan-99 00:00:00 GMT", now),
            Some(Duration::ZERO)
        );
        for unreadable in ["", "   ", "-5", "not-a-date", "99999999999999999999999"] {
            assert_eq!(retry_after(unreadable, now), None, "{unreadable}");
        }
    }

    #[test]
    fn retry_after_header_extracts_from_header_map() {
        let now = now();
        let mut headers = HeaderMap::new();
        assert_eq!(retry_after_header(&headers, now), None);
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("42"));
        assert_eq!(
            retry_after_header(&headers, now),
            Some(Duration::from_secs(42))
        );
    }
}
