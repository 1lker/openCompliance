//! Live AWS SigV4 reads and permission probes for CloudWatch server log forwarding and alert
//! wiring (`aws-cloudwatch-server-log-forwarding-and-alerts`):
//! - `logs:DescribeMetricFilters` (AWS JSON 1.1, `Logs_20140328.DescribeMetricFilters`)
//! - `logs:DescribeSubscriptionFilters` (AWS JSON 1.1, `Logs_20140328.DescribeSubscriptionFilters`)
//! - `cloudwatch:DescribeAlarms` (AWS Query XML, `Action=DescribeAlarms&Version=2010-08-01`)
//!
//! Uses only AWS documented pagination bounds and standard retry mode (3 attempts total with full
//! jitter exponential backoff); HTTP 429 / throttling beyond the retry budget returns
//! [`CallError::Throttled`] so callers fail closed as `insufficient_evidence`.

use serde_json::{Value, json};
use url::Url;

use super::{
    PROBE_NAME, Session,
    sigv4::{self, AwsHttpError, JsonPost},
};
use crate::aws_connector::source::{
    AlarmMetricRef, CallError, CloudWatchMetricAlarm, LogMetricFilter, LogSubscriptionFilter,
    MetricTransformation, Page,
};

/// Largest page size CloudWatch Logs `DescribeMetricFilters` and `DescribeSubscriptionFilters`
/// document for `limit` (1 to 50; documented throttle limits: 5 TPS each per account per Region).
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeMetricFilters.html
/// - https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeSubscriptionFilters.html
/// - https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html
const LOGS_FILTERS_PAGE: u32 = 50;

/// Largest page size CloudWatch `DescribeAlarms` documents for `MaxRecords` (1 to 100; default 50;
/// documented throttle limit: 9 TPS per account per Region).
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAlarms.html
/// - https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_limits.html
const CLOUDWATCH_ALARMS_PAGE: u32 = 100;

/// CloudWatch Query API version for `DescribeAlarms`.
///
/// Source: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/Welcome.html
const CLOUDWATCH_API_VERSION: &str = "2010-08-01";

/// Documented not-found error code returned by `logs:DescribeMetricFilters` and
/// `logs:DescribeSubscriptionFilters` when the probed log group does not exist but the caller
/// holds the permission.
const LOG_GROUP_NOT_FOUND: &[&str] = &["ResourceNotFoundException"];

fn monitoring_url(region: &str) -> Result<Url, CallError> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://monitoring.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn json_non_empty_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn json_optional_token(value: Option<&Value>) -> Result<Option<String>, CallError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.clone())),
        Some(Value::String(_)) => Ok(None),
        _ => Err(CallError::Unavailable),
    }
}

fn json_optional_pattern(value: Option<&Value>) -> Result<Option<String>, CallError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(CallError::Unavailable),
    }
}

fn parse_json_dimension_names(value: Option<&Value>) -> Result<Vec<String>, CallError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let map = value.as_object().ok_or(CallError::Unavailable)?;
    let mut names = Vec::with_capacity(map.len());
    for (key, val) in map {
        let trimmed = key.trim();
        if trimmed.is_empty() || !val.is_string() {
            return Err(CallError::Unavailable);
        }
        names.push(trimmed.to_owned());
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn parse_metric_filters_page(
    body: &Value,
    fallback_log_group: &str,
) -> Result<Page<LogMetricFilter>, CallError> {
    let list = body
        .get("metricFilters")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let filter_name =
            json_non_empty_str(entry.get("filterName")).ok_or(CallError::Unavailable)?;
        let log_group_name = match entry.get("logGroupName") {
            None | Some(Value::Null) if !fallback_log_group.trim().is_empty() => {
                fallback_log_group.trim().to_owned()
            }
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_owned(),
            _ => return Err(CallError::Unavailable),
        };
        let filter_pattern = json_optional_pattern(entry.get("filterPattern"))?;
        let metric_transformations = match entry.get("metricTransformations") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(transforms)) => {
                let mut parsed = Vec::with_capacity(transforms.len());
                for transform in transforms {
                    let metric_name = json_non_empty_str(transform.get("metricName"))
                        .ok_or(CallError::Unavailable)?;
                    let metric_namespace = json_non_empty_str(transform.get("metricNamespace"))
                        .ok_or(CallError::Unavailable)?;
                    let dimension_names =
                        parse_json_dimension_names(transform.get("dimensions"))?;
                    parsed.push(MetricTransformation {
                        metric_name,
                        metric_namespace,
                        dimension_names,
                    });
                }
                parsed
            }
            _ => return Err(CallError::Unavailable),
        };
        items.push(LogMetricFilter {
            filter_name,
            log_group_name,
            filter_pattern,
            metric_transformations,
        });
    }
    Ok(Page {
        items,
        next: json_optional_token(body.get("nextToken"))?,
    })
}

fn parse_subscription_filters_page(
    body: &Value,
    fallback_log_group: &str,
) -> Result<Page<LogSubscriptionFilter>, CallError> {
    let list = body
        .get("subscriptionFilters")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let filter_name =
            json_non_empty_str(entry.get("filterName")).ok_or(CallError::Unavailable)?;
        let log_group_name = match entry.get("logGroupName") {
            None | Some(Value::Null) if !fallback_log_group.trim().is_empty() => {
                fallback_log_group.trim().to_owned()
            }
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_owned(),
            _ => return Err(CallError::Unavailable),
        };
        let destination_arn =
            json_non_empty_str(entry.get("destinationArn")).ok_or(CallError::Unavailable)?;
        items.push(LogSubscriptionFilter {
            filter_name,
            log_group_name,
            destination_arn,
        });
    }
    Ok(Page {
        items,
        next: json_optional_token(body.get("nextToken"))?,
    })
}

fn build_describe_alarms_form(
    max_records: u32,
    alarm_name_prefix: Option<&str>,
    next_token: Option<&str>,
) -> String {
    let mut parts = vec![
        "Action=DescribeAlarms".to_owned(),
        format!("Version={CLOUDWATCH_API_VERSION}"),
        "AlarmTypes.member.1=MetricAlarm".to_owned(),
        format!("MaxRecords={max_records}"),
    ];
    if let Some(prefix) = alarm_name_prefix {
        parts.push(format!(
            "AlarmNamePrefix={}",
            sigv4::aws_uri_encode(prefix, true)
        ));
    }
    if let Some(token) = next_token {
        parts.push(format!("NextToken={}", sigv4::aws_uri_encode(token, true)));
    }
    parts.join("&")
}

/// Single-pass XML entity decoder supporting the five standard named entities and decimal/hex
/// numeric character references without double-unescaping.
fn xml_unescape(text: &str) -> Result<String, ()> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            return Err(());
        };
        let entity = &after_amp[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                let Some(rest) = other.strip_prefix('#') else {
                    return Err(());
                };
                let code =
                    if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
                        u32::from_str_radix(hex, 16).map_err(|_| ())?
                    } else {
                        rest.parse::<u32>().map_err(|_| ())?
                    };
                let ch = char::from_u32(code).ok_or(())?;
                out.push(ch);
            }
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn local_xml_name(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

/// Finds the closing `>` of a tag starting at `start` (pointing just past `<`), ignoring `>`
/// inside quoted attribute values.
fn find_tag_end(xml: &str, start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (offset, byte) in xml[start..].bytes().enumerate() {
        match quote {
            Some(q) if byte == q => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => return Some(start + offset),
            None => {}
        }
    }
    None
}

/// Extracts all direct child elements of `xml` whose local tag name equals `target_tag`, using a
/// tag stack so nested elements sharing the same name (such as `<member>` inside `<AlarmActions>`
/// or `<Metrics>` inside `<MetricAlarms><member>`) never prematurely close an outer element.
///
/// Each matched child returns `Some(inner)` for `<tag>inner</tag>` or `None` for `<tag/>`.
/// Returns `Err(())` if any tag is unclosed, malformed, or mismatched.
fn xml_direct_children<'a>(xml: &'a str, target_tag: &str) -> Result<Vec<Option<&'a str>>, ()> {
    let mut results = Vec::new();
    let mut stack: Vec<&'a str> = Vec::new();
    let mut capture_start: Option<usize> = None;
    let mut cursor = 0_usize;

    while cursor < xml.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let open_start = cursor + rel_lt;
        let tail = &xml[open_start..];

        if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(())?;
            cursor = open_start + 4 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            let rel_end = rest.find("]]>").ok_or(())?;
            cursor = open_start + 9 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<?") {
            let rel_end = rest.find("?>").ok_or(())?;
            cursor = open_start + 2 + rel_end + 2;
            continue;
        }
        if tail.starts_with("<!") {
            let end = find_tag_end(xml, open_start + 2).ok_or(())?;
            cursor = end + 1;
            continue;
        }

        let open_end = find_tag_end(xml, open_start + 1).ok_or(())?;
        let raw_tag = xml[open_start + 1..open_end].trim();
        if raw_tag.is_empty() {
            return Err(());
        }

        if let Some(close_rest) = raw_tag.strip_prefix('/') {
            let close_token = close_rest.split_whitespace().next().unwrap_or("");
            if close_token.is_empty() {
                return Err(());
            }
            let close_name = local_xml_name(close_token);
            if stack.pop() != Some(close_name) {
                return Err(());
            }
            if stack.is_empty()
                && let Some(content_start) = capture_start.take()
            {
                results.push(Some(&xml[content_start..open_start]));
            }
        } else if let Some(self_closing_rest) = raw_tag.strip_suffix('/') {
            let name_token = self_closing_rest.split_whitespace().next().unwrap_or("");
            if name_token.is_empty() {
                return Err(());
            }
            let local_name = local_xml_name(name_token);
            if stack.is_empty() && local_name == target_tag {
                results.push(None);
            }
        } else {
            let name_token = raw_tag.split_whitespace().next().unwrap_or("");
            if name_token.is_empty() {
                return Err(());
            }
            let local_name = local_xml_name(name_token);
            if stack.is_empty() && local_name == target_tag {
                capture_start = Some(open_end + 1);
            }
            stack.push(local_name);
        }

        cursor = open_end + 1;
    }

    if !stack.is_empty() {
        return Err(());
    }
    Ok(results)
}

/// Decodes text inside a leaf XML element, supporting comments and CDATA sections while rejecting
/// unexpected nested child tags.
fn xml_leaf_text(inner: &str) -> Result<String, ()> {
    let mut out = String::with_capacity(inner.len());
    let mut cursor = 0_usize;
    while cursor < inner.len() {
        let Some(rel_lt) = inner[cursor..].find('<') else {
            out.push_str(&xml_unescape(&inner[cursor..])?);
            break;
        };
        let pos = cursor + rel_lt;
        if pos > cursor {
            out.push_str(&xml_unescape(&inner[cursor..pos])?);
        }
        let tail = &inner[pos..];
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            let rel_end = rest.find("]]>").ok_or(())?;
            out.push_str(&rest[..rel_end]);
            cursor = pos + 9 + rel_end + 3;
        } else if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(())?;
            cursor = pos + 4 + rel_end + 3;
        } else {
            return Err(());
        }
    }
    Ok(out)
}

fn xml_direct_text(xml: &str, tag: &str) -> Result<Option<String>, ()> {
    let children = xml_direct_children(xml, tag)?;
    let Some(first) = children.first() else {
        return Ok(None);
    };
    let Some(inner) = first else {
        return Ok(None);
    };
    let decoded = xml_leaf_text(inner)?;
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

fn xml_direct_raw_token(xml: &str, tag: &str) -> Result<Option<String>, ()> {
    let children = xml_direct_children(xml, tag)?;
    let Some(first) = children.first() else {
        return Ok(None);
    };
    let Some(inner) = first else {
        return Ok(None);
    };
    let decoded = xml_leaf_text(inner)?;
    if decoded.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(decoded))
    }
}

fn parse_xml_dimension_names(parent_xml: &str) -> Result<Vec<String>, CallError> {
    let mut names = Vec::new();
    for dims_xml in xml_direct_children(parent_xml, "Dimensions")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml_direct_children(dims_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(member_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            let name = xml_direct_text(member_xml, "Name")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            names.push(name);
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn parse_alarm_member(alarm_xml: &str) -> Result<CloudWatchMetricAlarm, CallError> {
    let alarm_name = xml_direct_text(alarm_xml, "AlarmName")
        .map_err(|()| CallError::Unavailable)?
        .ok_or(CallError::Unavailable)?;

    let actions_enabled = match xml_direct_text(alarm_xml, "ActionsEnabled")
        .map_err(|()| CallError::Unavailable)?
        .as_deref()
    {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => return Err(CallError::Unavailable),
    };

    let mut alarm_actions = Vec::new();
    for actions_xml in xml_direct_children(alarm_xml, "AlarmActions")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_xml in xml_direct_children(actions_xml, "member")
            .map_err(|()| CallError::Unavailable)?
            .into_iter()
            .flatten()
        {
            let decoded = xml_leaf_text(member_xml).map_err(|()| CallError::Unavailable)?;
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                alarm_actions.push(trimmed.to_owned());
            }
        }
    }

    let mut metrics = Vec::new();
    let top_metric_name =
        xml_direct_text(alarm_xml, "MetricName").map_err(|()| CallError::Unavailable)?;
    let top_namespace =
        xml_direct_text(alarm_xml, "Namespace").map_err(|()| CallError::Unavailable)?;
    let top_dimensions = parse_xml_dimension_names(alarm_xml)?;
    if let (Some(metric_name), Some(namespace)) = (top_metric_name, top_namespace) {
        metrics.push(AlarmMetricRef {
            metric_name,
            namespace,
            dimension_names: top_dimensions,
        });
    }

    for metrics_xml in xml_direct_children(alarm_xml, "Metrics")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_xml in xml_direct_children(metrics_xml, "member")
            .map_err(|()| CallError::Unavailable)?
            .into_iter()
            .flatten()
        {
            for stat_xml in xml_direct_children(member_xml, "MetricStat")
                .map_err(|()| CallError::Unavailable)?
                .into_iter()
                .flatten()
            {
                for metric_xml in xml_direct_children(stat_xml, "Metric")
                    .map_err(|()| CallError::Unavailable)?
                    .into_iter()
                    .flatten()
                {
                    let metric_name = xml_direct_text(metric_xml, "MetricName")
                        .map_err(|()| CallError::Unavailable)?;
                    let namespace = xml_direct_text(metric_xml, "Namespace")
                        .map_err(|()| CallError::Unavailable)?;
                    let dimension_names = parse_xml_dimension_names(metric_xml)?;
                    if let (Some(metric_name), Some(namespace)) = (metric_name, namespace) {
                        let entry = AlarmMetricRef {
                            metric_name,
                            namespace,
                            dimension_names,
                        };
                        if !metrics.contains(&entry) {
                            metrics.push(entry);
                        }
                    }
                }
            }
        }
    }

    Ok(CloudWatchMetricAlarm {
        alarm_name,
        actions_enabled,
        alarm_actions,
        metrics,
    })
}

fn parse_describe_alarms_xml(xml: &str) -> Result<Page<CloudWatchMetricAlarm>, CallError> {
    let responses =
        xml_direct_children(xml, "DescribeAlarmsResponse").map_err(|()| CallError::Unavailable)?;
    if responses.len() != 1 {
        return Err(CallError::Unavailable);
    }
    let Some(response_inner) = responses[0] else {
        return Err(CallError::Unavailable);
    };

    let results = xml_direct_children(response_inner, "DescribeAlarmsResult")
        .map_err(|()| CallError::Unavailable)?;
    if results.len() != 1 {
        return Err(CallError::Unavailable);
    }
    let Some(result_inner) = results[0] else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };

    let next =
        xml_direct_raw_token(result_inner, "NextToken").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::new();
    for alarms_xml in xml_direct_children(result_inner, "MetricAlarms")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml_direct_children(alarms_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(alarm_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            items.push(parse_alarm_member(alarm_xml)?);
        }
    }

    Ok(Page { items, next })
}

/// Lists one page of CloudWatch Logs metric filters for a log group (`logs:DescribeMetricFilters`).
pub(super) async fn log_metric_filters(
    session: &Session,
    region: &str,
    log_group: &str,
    token: Option<String>,
) -> Result<Page<LogMetricFilter>, CallError> {
    let url = sigv4::logs_url(region)?;
    let mut payload = json!({
        "logGroupName": log_group,
        "limit": LOGS_FILTERS_PAGE,
    });
    if let Some(next) = token {
        payload["nextToken"] = Value::String(next);
    }
    let request = JsonPost {
        url: &url,
        region,
        service: "logs",
        content_type: "application/x-amz-json-1.1",
        amz_target: Some("Logs_20140328.DescribeMetricFilters"),
    };
    let body = sigv4::post_json_with_retry(session, &request, &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_metric_filters_page(&body, log_group)
}

/// Lists one page of CloudWatch Logs subscription filters for a log group
/// (`logs:DescribeSubscriptionFilters`).
pub(super) async fn log_subscription_filters(
    session: &Session,
    region: &str,
    log_group: &str,
    token: Option<String>,
) -> Result<Page<LogSubscriptionFilter>, CallError> {
    let url = sigv4::logs_url(region)?;
    let mut payload = json!({
        "logGroupName": log_group,
        "limit": LOGS_FILTERS_PAGE,
    });
    if let Some(next) = token {
        payload["nextToken"] = Value::String(next);
    }
    let request = JsonPost {
        url: &url,
        region,
        service: "logs",
        content_type: "application/x-amz-json-1.1",
        amz_target: Some("Logs_20140328.DescribeSubscriptionFilters"),
    };
    let body = sigv4::post_json_with_retry(session, &request, &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_subscription_filters_page(&body, log_group)
}

/// Lists one page of CloudWatch metric alarms in a Region (`cloudwatch:DescribeAlarms`).
pub(super) async fn cloudwatch_metric_alarms(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<CloudWatchMetricAlarm>, CallError> {
    let url = monitoring_url(region)?;
    let form_body = build_describe_alarms_form(CLOUDWATCH_ALARMS_PAGE, None, token.as_deref());
    let xml = sigv4::post_form_with_retry(session, &url, region, "monitoring", &form_body)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_alarms_xml(&xml)
}

fn log_metric_filters_probe_payload() -> Value {
    json!({
        "logGroupName": PROBE_NAME,
        "limit": 1,
    })
}

fn classify_log_group_probe_result(answer: Result<Value, AwsHttpError>) -> Result<(), CallError> {
    match answer {
        Ok(_) => Ok(()),
        Err(err) => sigv4::http_granted_or_not_found(&err, LOG_GROUP_NOT_FOUND),
    }
}

/// Permission probe for `logs:DescribeMetricFilters` against the synthetic probe log group name
/// (`limit = 1`), treating only `200 OK` or documented `ResourceNotFoundException` as granted.
pub(super) async fn probe_log_metric_filters(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    let url = sigv4::logs_url(region)?;
    let payload = log_metric_filters_probe_payload();
    let request = JsonPost {
        url: &url,
        region,
        service: "logs",
        content_type: "application/x-amz-json-1.1",
        amz_target: Some("Logs_20140328.DescribeMetricFilters"),
    };
    let answer = sigv4::post_json_with_retry(session, &request, &payload).await;
    classify_log_group_probe_result(answer)
}

/// Permission probe for `logs:DescribeSubscriptionFilters` against the synthetic probe log group
/// name (`limit = 1`), treating only `200 OK` or documented `ResourceNotFoundException` as granted.
pub(super) async fn probe_log_subscription_filters(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    let url = sigv4::logs_url(region)?;
    let payload = json!({
        "logGroupName": PROBE_NAME,
        "limit": 1,
    });
    let request = JsonPost {
        url: &url,
        region,
        service: "logs",
        content_type: "application/x-amz-json-1.1",
        amz_target: Some("Logs_20140328.DescribeSubscriptionFilters"),
    };
    let answer = sigv4::post_json_with_retry(session, &request, &payload).await;
    classify_log_group_probe_result(answer)
}

/// Permission probe for `cloudwatch:DescribeAlarms` using a bounded `AlarmNamePrefix` query
/// (`MaxRecords = 1`).
pub(super) async fn probe_cloudwatch_metric_alarms(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    let url = monitoring_url(region)?;
    let form_body = build_describe_alarms_form(1, Some(PROBE_NAME), None);
    let xml = sigv4::post_form_with_retry(session, &url, region, "monitoring", &form_body)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_alarms_xml(&xml).map(drop)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn metric_filters_json_parses_transformations_and_next_token() {
        let body = json!({
            "metricFilters": [
                {
                    "filterName": "UnauthorizedApiCalls",
                    "filterPattern": "{ $.errorCode = \"*UnauthorizedOperation\" }",
                    "logGroupName": "/aws/ec2/server-events",
                    "metricTransformations": [
                        {
                            "metricName": "UnauthorizedApiCallCount",
                            "metricNamespace": "Security/Servers",
                            "metricValue": "1"
                        }
                    ]
                }
            ],
            "nextToken": "page-2-token"
        });
        let page = parse_metric_filters_page(&body, "/aws/ec2/server-events").unwrap();
        assert_eq!(page.next.as_deref(), Some("page-2-token"));
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].filter_name, "UnauthorizedApiCalls");
        assert_eq!(page.items[0].log_group_name, "/aws/ec2/server-events");
        assert_eq!(
            page.items[0].filter_pattern.as_deref(),
            Some("{ $.errorCode = \"*UnauthorizedOperation\" }")
        );
        assert_eq!(
            page.items[0].metric_transformations,
            vec![MetricTransformation {
                metric_name: "UnauthorizedApiCallCount".to_owned(),
                metric_namespace: "Security/Servers".to_owned(),
                dimension_names: Vec::new(),
            }]
        );
    }

    #[test]
    fn metric_filters_json_parses_sorted_dimensions_and_rejects_malformed_shapes() {
        let body = json!({
            "metricFilters": [
                {
                    "filterName": "DimFilter",
                    "logGroupName": "/aws/ec2/server-events",
                    "metricTransformations": [
                        {
                            "metricName": "AuthFailureCount",
                            "metricNamespace": "Security/Servers",
                            "dimensions": {
                                "Role": "$.role",
                                "Env": "$.env",
                                " Role ": "$.dup"
                            }
                        },
                        {
                            "metricName": "NullDims",
                            "metricNamespace": "Security/Servers",
                            "dimensions": null
                        },
                        {
                            "metricName": "EmptyDims",
                            "metricNamespace": "Security/Servers",
                            "dimensions": {}
                        }
                    ]
                }
            ]
        });
        let page = parse_metric_filters_page(&body, "/aws/ec2/server-events").unwrap();
        assert_eq!(
            page.items[0].metric_transformations,
            vec![
                MetricTransformation {
                    metric_name: "AuthFailureCount".to_owned(),
                    metric_namespace: "Security/Servers".to_owned(),
                    dimension_names: vec!["Env".to_owned(), "Role".to_owned()],
                },
                MetricTransformation {
                    metric_name: "NullDims".to_owned(),
                    metric_namespace: "Security/Servers".to_owned(),
                    dimension_names: Vec::new(),
                },
                MetricTransformation {
                    metric_name: "EmptyDims".to_owned(),
                    metric_namespace: "Security/Servers".to_owned(),
                    dimension_names: Vec::new(),
                },
            ]
        );

        // Non-object dimensions, empty/blank dimension key, or non-string value fail closed.
        for bad_dims in [
            json!(["Env"]),
            json!("Env"),
            json!(42),
            json!({ "": "$.env" }),
            json!({ "   ": "$.env" }),
            json!({ "Env": 123 }),
            json!({ "Env": null }),
            json!({ "Env": ["$.env"] }),
        ] {
            let malformed = json!({
                "metricFilters": [{
                    "filterName": "BadDims",
                    "metricTransformations": [{
                        "metricName": "Count",
                        "metricNamespace": "Security/Servers",
                        "dimensions": bad_dims
                    }]
                }]
            });
            assert_eq!(
                parse_metric_filters_page(&malformed, "/aws/ec2/server-events"),
                Err(CallError::Unavailable),
                "malformed dimensions {malformed} must fail closed"
            );
        }
    }

    #[test]
    fn metric_filters_json_rejects_malformed_payloads() {
        assert_eq!(
            parse_metric_filters_page(&json!({}), "/aws/ec2/server-events"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_metric_filters_page(
                &json!({ "metricFilters": [{ "filterName": "", "metricTransformations": [] }] }),
                "/aws/ec2/server-events"
            ),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_metric_filters_page(
                &json!({
                    "metricFilters": [{
                        "filterName": "BadTransform",
                        "metricTransformations": [{ "metricName": "OnlyName" }]
                    }]
                }),
                "/aws/ec2/server-events"
            ),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn subscription_filters_json_parses_destinations_and_empty_pattern() {
        let body = json!({
            "subscriptionFilters": [
                {
                    "filterName": "siem-export",
                    "logGroupName": "/aws/ec2/server-events",
                    "filterPattern": "",
                    "destinationArn": "arn:aws:firehose:us-east-1:111122223333:deliverystream/siem"
                }
            ]
        });
        let page = parse_subscription_filters_page(&body, "/aws/ec2/server-events").unwrap();
        assert_eq!(page.next, None);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].filter_name, "siem-export");
        assert_eq!(
            page.items[0].destination_arn,
            "arn:aws:firehose:us-east-1:111122223333:deliverystream/siem"
        );
    }

    #[test]
    fn subscription_filters_json_rejects_missing_destination_or_array() {
        assert_eq!(
            parse_subscription_filters_page(&json!({}), "/aws/ec2/server-events"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_subscription_filters_page(
                &json!({ "subscriptionFilters": [{ "filterName": "no-dest" }] }),
                "/aws/ec2/server-events"
            ),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn describe_alarms_xml_parses_nested_members_multi_metrics_and_next_token() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<DescribeAlarmsResponse xmlns="http://monitoring.amazonaws.com/doc/2010-08-01/">
  <DescribeAlarmsResult>
    <MetricAlarms>
      <member>
        <AlarmName>ServerAuthFailures</AlarmName>
        <ActionsEnabled>true</ActionsEnabled>
        <OKActions>
          <member>arn:aws:sns:us-east-1:111122223333:ok-topic</member>
        </OKActions>
        <AlarmActions>
          <member>arn:aws:sns:us-east-1:111122223333:soc-alerts</member>
          <member>arn:aws:sns:us-east-1:111122223333:pager-alerts</member>
        </AlarmActions>
        <Dimensions>
          <member>
            <Name>Role</Name>
            <Value>Web&amp;App</Value>
          </member>
        </Dimensions>
        <MetricName>AuthFailureCount</MetricName>
        <Namespace>Security/ServerLogs</Namespace>
      </member>
      <member>
        <AlarmName>MultiMetricAlarm</AlarmName>
        <ActionsEnabled>true</ActionsEnabled>
        <AlarmActions>
          <member>arn:aws:sns:us-east-1:111122223333:soc-alerts</member>
        </AlarmActions>
        <Metrics>
          <member>
            <Id>e1</Id>
            <Expression>m1 + m2</Expression>
          </member>
          <member>
            <Id>m1</Id>
            <MetricStat>
              <Metric>
                <Namespace>Security/ServerLogs</Namespace>
                <MetricName>SudoAbuseCount</MetricName>
                <Dimensions>
                  <member>
                    <Name>Env</Name>
                    <Value>Prod</Value>
                  </member>
                </Dimensions>
              </Metric>
              <Period>300</Period>
              <Stat>Sum</Stat>
            </MetricStat>
          </member>
          <member>
            <Id>m2</Id>
            <MetricStat>
              <Metric>
                <Namespace>Security/ServerLogs</Namespace>
                <MetricName>RootLoginCount</MetricName>
              </Metric>
              <Period>300</Period>
              <Stat>Sum</Stat>
            </MetricStat>
          </member>
        </Metrics>
      </member>
      <member>
        <AlarmName>DisabledAlarm</AlarmName>
        <ActionsEnabled>false</ActionsEnabled>
        <AlarmActions/>
        <MetricName>AuditStopped</MetricName>
        <Namespace>Security/ServerLogs</Namespace>
      </member>
      <member>
        <AlarmName>OmittedActionsFlag</AlarmName>
        <AlarmActions>
          <member>arn:aws:sns:us-east-1:111122223333:soc-alerts</member>
        </AlarmActions>
        <MetricName>AgentRestart</MetricName>
        <Namespace>Security/ServerLogs</Namespace>
      </member>
    </MetricAlarms>
    <NextToken>next+token/123==</NextToken>
  </DescribeAlarmsResult>
  <ResponseMetadata>
    <RequestId>00000000-0000-0000-0000-000000000000</RequestId>
  </ResponseMetadata>
</DescribeAlarmsResponse>"#;

        let page = parse_describe_alarms_xml(xml).unwrap();
        assert_eq!(page.next.as_deref(), Some("next+token/123=="));
        assert_eq!(page.items.len(), 4);

        assert_eq!(page.items[0].alarm_name, "ServerAuthFailures");
        assert_eq!(page.items[0].actions_enabled, Some(true));
        assert_eq!(
            page.items[0].alarm_actions,
            vec![
                "arn:aws:sns:us-east-1:111122223333:soc-alerts".to_owned(),
                "arn:aws:sns:us-east-1:111122223333:pager-alerts".to_owned(),
            ]
        );
        assert_eq!(
            page.items[0].metrics,
            vec![AlarmMetricRef {
                metric_name: "AuthFailureCount".to_owned(),
                namespace: "Security/ServerLogs".to_owned(),
                dimension_names: vec!["Role".to_owned()],
            }]
        );

        assert_eq!(page.items[1].alarm_name, "MultiMetricAlarm");
        assert_eq!(page.items[1].actions_enabled, Some(true));
        assert_eq!(
            page.items[1].metrics,
            vec![
                AlarmMetricRef {
                    metric_name: "SudoAbuseCount".to_owned(),
                    namespace: "Security/ServerLogs".to_owned(),
                    dimension_names: vec!["Env".to_owned()],
                },
                AlarmMetricRef {
                    metric_name: "RootLoginCount".to_owned(),
                    namespace: "Security/ServerLogs".to_owned(),
                    dimension_names: Vec::new(),
                },
            ]
        );

        assert_eq!(page.items[2].alarm_name, "DisabledAlarm");
        assert_eq!(page.items[2].actions_enabled, Some(false));
        assert!(page.items[2].alarm_actions.is_empty());

        assert_eq!(page.items[3].alarm_name, "OmittedActionsFlag");
        assert_eq!(page.items[3].actions_enabled, None);
        assert_eq!(page.items[3].alarm_actions.len(), 1);
    }

    #[test]
    fn describe_alarms_xml_handles_empty_list_and_rejects_malformed_xml() {
        let empty = r#"<DescribeAlarmsResponse xmlns="http://monitoring.amazonaws.com/doc/2010-08-01/"><DescribeAlarmsResult><MetricAlarms/></DescribeAlarmsResult></DescribeAlarmsResponse>"#;
        let page = parse_describe_alarms_xml(empty).unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.next, None);

        // Wrong root element.
        assert_eq!(
            parse_describe_alarms_xml("<html><body>502</body></html>"),
            Err(CallError::Unavailable)
        );
        // Truncated XML.
        assert_eq!(
            parse_describe_alarms_xml(
                "<DescribeAlarmsResponse><DescribeAlarmsResult><MetricAlarms><member><AlarmName>X"
            ),
            Err(CallError::Unavailable)
        );
        // Invalid boolean in ActionsEnabled.
        let bad_bool = "<DescribeAlarmsResponse><DescribeAlarmsResult><MetricAlarms><member><AlarmName>X</AlarmName><ActionsEnabled>maybe</ActionsEnabled></member></MetricAlarms></DescribeAlarmsResult></DescribeAlarmsResponse>";
        assert_eq!(
            parse_describe_alarms_xml(bad_bool),
            Err(CallError::Unavailable)
        );
        // Missing AlarmName.
        let missing_name = "<DescribeAlarmsResponse><DescribeAlarmsResult><MetricAlarms><member><ActionsEnabled>true</ActionsEnabled></member></MetricAlarms></DescribeAlarmsResult></DescribeAlarmsResponse>";
        assert_eq!(
            parse_describe_alarms_xml(missing_name),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn describe_alarms_xml_parses_dimensions_and_rejects_missing_or_blank_dimension_name() {
        let xml = r#"<DescribeAlarmsResponse xmlns="http://monitoring.amazonaws.com/doc/2010-08-01/">
  <DescribeAlarmsResult>
    <MetricAlarms>
      <member>
        <AlarmName>TopLevelMultiDim</AlarmName>
        <ActionsEnabled>true</ActionsEnabled>
        <MetricName>AuthFailures</MetricName>
        <Namespace>Security/Servers</Namespace>
        <Dimensions>
          <member><Name>Role</Name><Value>Web</Value></member>
          <member><Name>Env</Name><Value>Prod</Value></member>
          <member><Name>Role</Name><Value>Api</Value></member>
        </Dimensions>
      </member>
      <member>
        <AlarmName>SelfClosingDims</AlarmName>
        <ActionsEnabled>true</ActionsEnabled>
        <MetricName>RootLogins</MetricName>
        <Namespace>Security/Servers</Namespace>
        <Dimensions/>
      </member>
      <member>
        <AlarmName>MetricStatMultiDim</AlarmName>
        <ActionsEnabled>true</ActionsEnabled>
        <Metrics>
          <member>
            <Id>m1</Id>
            <MetricStat>
              <Metric>
                <Namespace>Security/Servers</Namespace>
                <MetricName>SudoAbuse</MetricName>
                <Dimensions>
                  <member><Name>Tier</Name><Value>App</Value></member>
                  <member><Name>Env</Name><Value>Prod</Value></member>
                </Dimensions>
              </Metric>
            </MetricStat>
          </member>
        </Metrics>
      </member>
    </MetricAlarms>
  </DescribeAlarmsResult>
</DescribeAlarmsResponse>"#;

        let page = parse_describe_alarms_xml(xml).unwrap();
        assert_eq!(
            page.items[0].metrics,
            vec![AlarmMetricRef {
                metric_name: "AuthFailures".to_owned(),
                namespace: "Security/Servers".to_owned(),
                dimension_names: vec!["Env".to_owned(), "Role".to_owned()],
            }]
        );
        assert_eq!(
            page.items[1].metrics,
            vec![AlarmMetricRef {
                metric_name: "RootLogins".to_owned(),
                namespace: "Security/Servers".to_owned(),
                dimension_names: Vec::new(),
            }]
        );
        assert_eq!(
            page.items[2].metrics,
            vec![AlarmMetricRef {
                metric_name: "SudoAbuse".to_owned(),
                namespace: "Security/Servers".to_owned(),
                dimension_names: vec!["Env".to_owned(), "Tier".to_owned()],
            }]
        );

        // Missing, blank, self-closing <Name>, or empty <member/> must fail closed on both
        // top-level MetricAlarm and Metrics/member/MetricStat/Metric.
        for bad_dims_block in [
            "<Dimensions><member><Value>Prod</Value></member></Dimensions>",
            "<Dimensions><member><Name>   </Name><Value>Prod</Value></member></Dimensions>",
            "<Dimensions><member><Name/><Value>Prod</Value></member></Dimensions>",
            "<Dimensions><member/></Dimensions>",
        ] {
            let top_bad = format!(
                "<DescribeAlarmsResponse><DescribeAlarmsResult><MetricAlarms><member>\
                 <AlarmName>BadTop</AlarmName><MetricName>M</MetricName><Namespace>NS</Namespace>\
                 {bad_dims_block}</member></MetricAlarms></DescribeAlarmsResult></DescribeAlarmsResponse>"
            );
            assert_eq!(
                parse_describe_alarms_xml(&top_bad),
                Err(CallError::Unavailable),
                "top-level {bad_dims_block} must fail closed"
            );

            let nested_bad = format!(
                "<DescribeAlarmsResponse><DescribeAlarmsResult><MetricAlarms><member>\
                 <AlarmName>BadNested</AlarmName><Metrics><member><MetricStat><Metric>\
                 <MetricName>M</MetricName><Namespace>NS</Namespace>{bad_dims_block}\
                 </Metric></MetricStat></member></Metrics></member></MetricAlarms>\
                 </DescribeAlarmsResult></DescribeAlarmsResponse>"
            );
            assert_eq!(
                parse_describe_alarms_xml(&nested_bad),
                Err(CallError::Unavailable),
                "nested {bad_dims_block} must fail closed"
            );
        }
    }

    #[test]
    fn probe_log_metric_filters_sends_log_group_name_and_accepts_not_found() {
        let payload = log_metric_filters_probe_payload();
        assert_eq!(payload.get("logGroupName"), Some(&json!(PROBE_NAME)));
        assert_eq!(payload.get("limit"), Some(&json!(1)));
        assert!(
            payload.get("filterNamePrefix").is_none(),
            "DescribeMetricFilters probe must scope by logGroupName rather than unscoped filterNamePrefix"
        );

        assert_eq!(classify_log_group_probe_result(Ok(json!({}))), Ok(()));
        assert_eq!(
            classify_log_group_probe_result(Err(AwsHttpError {
                status: 400,
                code: Some("ResourceNotFoundException".to_owned()),
            })),
            Ok(())
        );
        assert_eq!(
            classify_log_group_probe_result(Err(AwsHttpError {
                status: 400,
                code: Some("AccessDeniedException".to_owned()),
            })),
            Err(CallError::Denied)
        );
        assert_eq!(
            classify_log_group_probe_result(Err(AwsHttpError {
                status: 400,
                code: Some("ExpiredTokenException".to_owned()),
            })),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            classify_log_group_probe_result(Err(AwsHttpError {
                status: 400,
                code: Some("UnknownServiceError".to_owned()),
            })),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn describe_alarms_form_encoding_and_retry_and_probe_classification() {
        let form = build_describe_alarms_form(100, None, Some("a+b/c=="));
        assert_eq!(
            form,
            "Action=DescribeAlarms&Version=2010-08-01&AlarmTypes.member.1=MetricAlarm&MaxRecords=100&NextToken=a%2Bb%2Fc%3D%3D"
        );
        let probe_form = build_describe_alarms_form(1, Some(PROBE_NAME), None);
        assert_eq!(
            probe_form,
            "Action=DescribeAlarms&Version=2010-08-01&AlarmTypes.member.1=MetricAlarm&MaxRecords=1&AlarmNamePrefix=open-compliance-permission-probe"
        );

        // Retryable: 429, ThrottlingException, 500, transport error.
        assert!(sigv4::is_retryable_http_error(&AwsHttpError {
            status: 429,
            code: None,
        }));
        assert!(sigv4::is_retryable_http_error(&AwsHttpError {
            status: 400,
            code: Some("ThrottlingException".to_owned()),
        }));
        assert!(sigv4::is_retryable_http_error(&AwsHttpError {
            status: 503,
            code: Some("ServiceUnavailable".to_owned()),
        }));
        // Non-retryable: AccessDenied, ExpiredToken, ResourceNotFoundException.
        assert!(!sigv4::is_retryable_http_error(&AwsHttpError {
            status: 403,
            code: Some("AccessDeniedException".to_owned()),
        }));
        assert!(!sigv4::is_retryable_http_error(&AwsHttpError {
            status: 400,
            code: Some("ExpiredTokenException".to_owned()),
        }));
        assert!(!sigv4::is_retryable_http_error(&AwsHttpError {
            status: 400,
            code: Some("ResourceNotFoundException".to_owned()),
        }));

        // Probe classification: ResourceNotFoundException grants; ExpiredToken/AccessDenied/unknown never grant.
        assert_eq!(
            sigv4::http_granted_or_not_found(
                &AwsHttpError {
                    status: 400,
                    code: Some("ResourceNotFoundException".to_owned()),
                },
                LOG_GROUP_NOT_FOUND
            ),
            Ok(())
        );
        assert_eq!(
            sigv4::http_granted_or_not_found(
                &AwsHttpError {
                    status: 400,
                    code: Some("AccessDeniedException".to_owned()),
                },
                LOG_GROUP_NOT_FOUND
            ),
            Err(CallError::Denied)
        );
        assert_eq!(
            sigv4::http_granted_or_not_found(
                &AwsHttpError {
                    status: 400,
                    code: Some("ExpiredTokenException".to_owned()),
                },
                LOG_GROUP_NOT_FOUND
            ),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            sigv4::http_granted_or_not_found(
                &AwsHttpError {
                    status: 400,
                    code: Some("UnknownServiceError".to_owned()),
                },
                LOG_GROUP_NOT_FOUND
            ),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn xml_unescape_does_not_double_decode() {
        assert_eq!(xml_unescape("&amp;lt;tag&amp;gt;").unwrap(), "&lt;tag&gt;");
        assert_eq!(xml_unescape("a&#x2F;b&#38;c").unwrap(), "a/b&c");
        assert!(xml_unescape("dangling&amp").is_err());
    }
}
