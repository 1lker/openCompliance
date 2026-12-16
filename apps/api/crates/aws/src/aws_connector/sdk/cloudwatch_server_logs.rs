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
    xml,
};
use crate::aws_connector::source::{
    AlarmMetricRef, CallError, CloudWatchCompositeAlarm, CloudWatchMetricAlarm, LogMetricFilter,
    LogSubscriptionFilter, MetricTransformation, Page,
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
                    let dimension_names = parse_json_dimension_names(transform.get("dimensions"))?;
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
    alarm_type: &str,
    max_records: u32,
    alarm_name_prefix: Option<&str>,
    next_token: Option<&str>,
) -> String {
    let mut parts = vec![
        "Action=DescribeAlarms".to_owned(),
        format!("Version={CLOUDWATCH_API_VERSION}"),
        format!("AlarmTypes.member.1={alarm_type}"),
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

fn parse_xml_dimension_names(parent_xml: &str) -> Result<Vec<String>, CallError> {
    let mut names = Vec::new();
    for dims_xml in xml::direct_children(parent_xml, "Dimensions")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(dims_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(member_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            let name = xml::direct_text(member_xml, "Name")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            names.push(name);
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn parse_alarm_actions(alarm_xml: &str) -> Result<Vec<String>, CallError> {
    let mut alarm_actions = Vec::new();
    for actions_xml in xml::direct_children(alarm_xml, "AlarmActions")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_xml in xml::direct_children(actions_xml, "member")
            .map_err(|()| CallError::Unavailable)?
            .into_iter()
            .flatten()
        {
            let decoded = xml::leaf_text(member_xml).map_err(|()| CallError::Unavailable)?;
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                alarm_actions.push(trimmed.to_owned());
            }
        }
    }
    Ok(alarm_actions)
}

fn parse_alarm_member(alarm_xml: &str) -> Result<CloudWatchMetricAlarm, CallError> {
    let alarm_name = xml::direct_text(alarm_xml, "AlarmName")
        .map_err(|()| CallError::Unavailable)?
        .ok_or(CallError::Unavailable)?;

    let actions_enabled =
        match xml::direct_text(alarm_xml, "ActionsEnabled").map_err(|()| CallError::Unavailable)? {
            None => None,
            Some(raw) => Some(xml::parse_bool_strict(&raw).map_err(|()| CallError::Unavailable)?),
        };

    let alarm_actions = parse_alarm_actions(alarm_xml)?;

    let mut metrics = Vec::new();
    let top_metric_name =
        xml::direct_text(alarm_xml, "MetricName").map_err(|()| CallError::Unavailable)?;
    let top_namespace =
        xml::direct_text(alarm_xml, "Namespace").map_err(|()| CallError::Unavailable)?;
    let top_dimensions = parse_xml_dimension_names(alarm_xml)?;
    if let (Some(metric_name), Some(namespace)) = (top_metric_name, top_namespace) {
        metrics.push(AlarmMetricRef {
            metric_name,
            namespace,
            dimension_names: top_dimensions,
        });
    }

    for metrics_xml in xml::direct_children(alarm_xml, "Metrics")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_xml in xml::direct_children(metrics_xml, "member")
            .map_err(|()| CallError::Unavailable)?
            .into_iter()
            .flatten()
        {
            for stat_xml in xml::direct_children(member_xml, "MetricStat")
                .map_err(|()| CallError::Unavailable)?
                .into_iter()
                .flatten()
            {
                for metric_xml in xml::direct_children(stat_xml, "Metric")
                    .map_err(|()| CallError::Unavailable)?
                    .into_iter()
                    .flatten()
                {
                    let metric_name = xml::direct_text(metric_xml, "MetricName")
                        .map_err(|()| CallError::Unavailable)?;
                    let namespace = xml::direct_text(metric_xml, "Namespace")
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

fn parse_describe_alarms_xml(xml_body: &str) -> Result<Page<CloudWatchMetricAlarm>, CallError> {
    let Some(response_inner) = xml::single_direct_child(xml_body, "DescribeAlarmsResponse")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };

    let Some(result_inner) = xml::single_direct_child(response_inner, "DescribeAlarmsResult")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };

    let next =
        xml::direct_raw_token(result_inner, "NextToken").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::new();
    for alarms_xml in xml::direct_children(result_inner, "MetricAlarms")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(alarms_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(alarm_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            items.push(parse_alarm_member(alarm_xml)?);
        }
    }

    Ok(Page { items, next })
}

fn parse_composite_alarm_member(alarm_xml: &str) -> Result<CloudWatchCompositeAlarm, CallError> {
    let alarm_name = xml::direct_text(alarm_xml, "AlarmName")
        .map_err(|()| CallError::Unavailable)?
        .ok_or(CallError::Unavailable)?;
    let actions_enabled =
        match xml::direct_text(alarm_xml, "ActionsEnabled").map_err(|()| CallError::Unavailable)? {
            None => None,
            Some(raw) => Some(xml::parse_bool_strict(&raw).map_err(|()| CallError::Unavailable)?),
        };
    let alarm_actions = parse_alarm_actions(alarm_xml)?;
    let alarm_rule =
        xml::direct_text(alarm_xml, "AlarmRule").map_err(|()| CallError::Unavailable)?;
    Ok(CloudWatchCompositeAlarm {
        alarm_name,
        actions_enabled,
        alarm_actions,
        alarm_rule,
    })
}

fn parse_describe_composite_alarms_xml(
    xml_body: &str,
) -> Result<Page<CloudWatchCompositeAlarm>, CallError> {
    let Some(response_inner) = xml::single_direct_child(xml_body, "DescribeAlarmsResponse")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let Some(result_inner) = xml::single_direct_child(response_inner, "DescribeAlarmsResult")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };

    let next =
        xml::direct_raw_token(result_inner, "NextToken").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::new();
    for alarms_xml in xml::direct_children(result_inner, "CompositeAlarms")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(alarms_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(alarm_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            items.push(parse_composite_alarm_member(alarm_xml)?);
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

/// Lists one page of CloudWatch metric alarms in a Region (`cloudwatch:DescribeAlarms`,
/// `AlarmTypes=MetricAlarm`).
pub(super) async fn cloudwatch_metric_alarms(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<CloudWatchMetricAlarm>, CallError> {
    let url = monitoring_url(region)?;
    let form_body = build_describe_alarms_form(
        "MetricAlarm",
        CLOUDWATCH_ALARMS_PAGE,
        None,
        token.as_deref(),
    );
    let xml = sigv4::post_form_with_retry(session, &url, region, "monitoring", &form_body)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_alarms_xml(&xml)
}

/// Lists one page of CloudWatch composite alarms in a Region (`cloudwatch:DescribeAlarms`,
/// `AlarmTypes=CompositeAlarm`).
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAlarms.html
/// - https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_CompositeAlarm.html
pub(super) async fn cloudwatch_composite_alarms(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<CloudWatchCompositeAlarm>, CallError> {
    let url = monitoring_url(region)?;
    let form_body = build_describe_alarms_form(
        "CompositeAlarm",
        CLOUDWATCH_ALARMS_PAGE,
        None,
        token.as_deref(),
    );
    let xml = sigv4::post_form_with_retry(session, &url, region, "monitoring", &form_body)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_composite_alarms_xml(&xml)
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
    let form_body = build_describe_alarms_form("MetricAlarm", 1, Some(PROBE_NAME), None);
    let xml = sigv4::post_form_with_retry(session, &url, region, "monitoring", &form_body)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_alarms_xml(&xml).map(drop)
}

#[cfg(test)]
mod tests {}
