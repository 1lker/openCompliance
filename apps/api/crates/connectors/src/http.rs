//! Shared RFC 9110 HTTP response header helpers used across connector clients.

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
            retry_after("Friday, 01-Jan-99 00:00:00 GMT", now),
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

    #[test]
    fn http_date_resolves_rfc850_two_digit_years_before_weekday_and_leap_day_checks() {
        let now = now();
        let jan_2070 = utc("2070-01-01T00:00:00Z");
        assert_eq!(
            http_date("Wednesday, 01-Jan-70 00:00:00 GMT", now),
            Some(jan_2070)
        );
        assert_eq!(
            retry_after("Wednesday, 01-Jan-70 00:00:00 GMT", now),
            Some((jan_2070 - now).to_std().unwrap())
        );
        assert_eq!(http_date("Thursday, 01-Jan-70 00:00:00 GMT", now), None);
        assert_eq!(retry_after("Thursday, 01-Jan-70 00:00:00 GMT", now), None);

        assert_eq!(
            http_date("Saturday, 29-Feb-76 00:00:00 GMT", now),
            Some(utc("2076-02-29T00:00:00Z"))
        );
        assert_eq!(http_date("Sunday, 29-Feb-76 00:00:00 GMT", now), None);

        let y2050 = utc("2050-06-01T00:00:00Z");
        assert_eq!(http_date("Tuesday, 29-Feb-00 00:00:00 GMT", y2050), None);

        let y2090 = utc("2090-06-01T00:00:00Z");
        assert_eq!(
            http_date("Thursday, 01-Jan-05 00:00:00 GMT", y2090),
            Some(utc("2105-01-01T00:00:00Z"))
        );
        assert_eq!(http_date("Saturday, 01-Jan-05 00:00:00 GMT", y2090), None);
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
}
