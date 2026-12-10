//! Regression tests for Cloud Logging sink filter `--` line comments and quoted field-path
//! segments (IAN-461).

use chrono::{Duration, TimeZone, Utc};
use serde_json::{Value, json};

use super::{
    CLOUD_LOGGING_APP_CONTROL_EVENTS, EssentialEightSettings, FilterOp, FilterToken,
    SinkAppControlStatus, evaluate_sink_app_control, parse_log_filter, tokenize_log_filter,
};
use crate::{
    connector_contract::{CheckResult, CoverageState, Outcome},
    google_cloud::{
        Parameters,
        collect::{self, AncestorPolicies, Project},
        rules,
        source::{Fetch, LOGGING, Request, SourceError},
    },
};

const PROJECT: &str = "northwind-prod-421";

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn project() -> Project {
    Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: None,
        ancestors: None,
    }
}

struct FakeLoggingSource {
    sinks: Value,
    entries: Value,
}

impl FakeLoggingSource {
    fn with_sinks(sinks: Value) -> Self {
        let recent_2h = (now() - Duration::hours(2)).to_rfc3339();
        let entries = json!({
            "entries": [
                {
                    "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                    "timestamp": recent_2h,
                    "jsonPayload": {
                        "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                        "EventID": 8002
                    }
                },
                {
                    "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                    "timestamp": recent_2h,
                    "jsonPayload": {
                        "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                        "EventID": 3077
                    }
                }
            ]
        });
        Self {
            sinks: json!({ "sinks": sinks }),
            entries,
        }
    }
}

impl Fetch for FakeLoggingSource {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        let sinks_url = format!("{LOGGING}/projects/{PROJECT}/sinks");
        let entries_url = format!("{LOGGING}/entries:list");
        match request {
            Request::Get { url, .. } if url == sinks_url => Ok(self.sinks.clone()),
            Request::Read { url, .. } if url == entries_url => Ok(self.entries.clone()),
            _ => Err(SourceError::NotFound),
        }
    }
}

async fn run_logging_check(sinks: Value) -> CheckResult {
    let source = FakeLoggingSource::with_sinks(sinks);
    let settings = EssentialEightSettings::defaults().with_app_control_log_window_hours(24);
    let snapshot = collect::snapshot(
        &source,
        project(),
        &mut AncestorPolicies::default(),
        settings.app_control_log_window_hours(),
        now(),
    )
    .await;
    rules::results_with_settings(&snapshot, &Parameters::default(), &settings, now(), now())
        .into_iter()
        .find(|result| result.collection().rule.id == CLOUD_LOGGING_APP_CONTROL_EVENTS.id)
        .expect("missing CLOUD_LOGGING_APP_CONTROL_EVENTS result")
}

fn default_sink_with_exclusion(filter: &str) -> Value {
    json!({
        "name": "_Default",
        "disabled": false,
        "filter": "",
        "exclusions": [{
            "name": "test-exclusion",
            "disabled": false,
            "filter": filter
        }]
    })
}

fn custom_sink_with_inclusion(name: &str, filter: &str) -> Value {
    json!({
        "name": name,
        "disabled": false,
        "filter": filter
    })
}

fn disabled_default_and(sink: Value) -> Value {
    json!([
        { "name": "_Default", "disabled": true, "filter": "" },
        sink
    ])
}

fn assert_passed(result: &CheckResult, context: &str) {
    assert_eq!(
        result.outcome(),
        Outcome::Passed,
        "{context}: expected Passed, got {:?} (observations: {:?})",
        result.outcome(),
        result.observations()
    );
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete,
        "{context}: expected Complete coverage"
    );
}

fn assert_failed(result: &CheckResult, context: &str) {
    assert_eq!(
        result.outcome(),
        Outcome::Failed,
        "{context}: expected Failed, got {:?} (observations: {:?})",
        result.outcome(),
        result.observations()
    );
}

fn assert_insufficient_naming(result: &CheckResult, sink_name: &str, context: &str) {
    assert_eq!(
        result.outcome(),
        Outcome::InsufficientEvidence,
        "{context}: expected InsufficientEvidence, got {:?} (observations: {:?})",
        result.outcome(),
        result.observations()
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(sink_name)),
        "{context}: InsufficientEvidence must name sink '{sink_name}', got: {:?}",
        result.observations()
    );
}

#[tokio::test]
async fn commented_out_exclusion_clause_has_no_effect() {
    // Proving case from IAN-461: a commented-out `resource.type = "k8s_cluster"` line above an
    // active `logName:*` exclusion must be ignored so `logName:*` drops all probes -> Failed.
    for (label, exclusion) in [
        (
            "spaced -- comment above logName:*",
            "-- resource.type = \"k8s_cluster\"\nlogName:*",
        ),
        (
            "unspaced -- comment above logName:*",
            "--resource.type=\"k8s_cluster\"\nlogName:*",
        ),
        (
            "triple-dash --- comment above logName:*",
            "--- resource.type = \"k8s_cluster\"\nlogName:*",
        ),
    ] {
        let sink = default_sink_with_exclusion(exclusion);
        assert_eq!(
            evaluate_sink_app_control(&sink, PROJECT),
            SinkAppControlStatus::DoesNotRoute,
            "{label}: commented-out exclusion clause must have no effect"
        );
        let result = run_logging_check(json!([sink])).await;
        assert_failed(&result, label);
    }

    // Mirror on inclusion: commented-out `resource.type = "k8s_cluster"` above active
    // `logName:"fapolicyd"` must be ignored so the sink routes -> Passed.
    let inclusion_sink = custom_sink_with_inclusion(
        "commented-inclusion-siem",
        "-- resource.type = \"k8s_cluster\"\nlogName:\"fapolicyd\"",
    );
    assert_eq!(
        evaluate_sink_app_control(&inclusion_sink, PROJECT),
        SinkAppControlStatus::Routes
    );
    let result = run_logging_check(disabled_default_and(inclusion_sink)).await;
    assert_passed(
        &result,
        "commented-out inclusion clause above active logName",
    );
}

#[tokio::test]
async fn inline_and_multiline_comments_preserve_active_clauses() {
    let passing_exclusions: [(&str, &str); 5] = [
        (
            "trailing inline comment with newline",
            "resource.type = \"k8s_cluster\" -- ignore k8s\n",
        ),
        (
            "trailing inline comment at EOF without newline",
            "resource.type = \"k8s_cluster\" -- ignore k8s",
        ),
        (
            "trailing inline comment with unmatched quote and tilde",
            "resource.type = \"k8s_cluster\" -- don't drop \"unclosed ~!",
        ),
        (
            "comment immediately adjacent to unquoted word",
            "resource.type=k8s_cluster--note",
        ),
        (
            "commented-out logName:* after active k8s exclusion",
            "resource.type = \"k8s_cluster\"\n-- logName:*",
        ),
    ];

    for (label, exclusion) in passing_exclusions {
        let sink = default_sink_with_exclusion(exclusion);
        assert_eq!(
            evaluate_sink_app_control(&sink, PROJECT),
            SinkAppControlStatus::Routes,
            "{label}: exclusion should only drop k8s_cluster"
        );
        let result = run_logging_check(json!([sink])).await;
        assert_passed(&result, label);
    }

    let dropping_exclusions: [(&str, &str); 5] = [
        (
            "CRLF line ending terminates -- comment",
            "-- resource.type = \"k8s_cluster\"\r\nlogName:*",
        ),
        (
            "bare CR line ending terminates -- comment",
            "-- resource.type = \"k8s_cluster\"\rlogName:*",
        ),
        (
            "comment immediately adjacent to unquoted wildcard",
            "logName:*--drop",
        ),
        (
            "trailing -- comment line at EOF after active exclusion",
            "logName:*\n-- eof comment",
        ),
        (
            "multiple consecutive comment lines with mixed endings",
            "-- first comment\n-- second comment\r\n-- third comment\rlogName:*",
        ),
    ];

    for (label, exclusion) in dropping_exclusions {
        let sink = default_sink_with_exclusion(exclusion);
        assert_eq!(
            evaluate_sink_app_control(&sink, PROJECT),
            SinkAppControlStatus::DoesNotRoute,
            "{label}: active logName:* exclusion must drop all probes"
        );
        let result = run_logging_check(json!([sink])).await;
        assert_failed(&result, label);
    }

    // Comments inside parenthesized value groups are skipped cleanly.
    let grouped_sink = custom_sink_with_inclusion(
        "grouped-comment-siem",
        "logName:(\n  -- old log\n  \"fapolicyd\" -- active\n)",
    );
    assert_eq!(
        evaluate_sink_app_control(&grouped_sink, PROJECT),
        SinkAppControlStatus::Routes
    );
    let result = run_logging_check(disabled_default_and(grouped_sink)).await;
    assert_passed(&result, "comment inside parenthesized value group");
}

#[tokio::test]
async fn double_dash_inside_quotes_and_single_minus_semantics_preserved() {
    // `--` inside double quotes is literal string data, never a comment.
    assert_eq!(
        tokenize_log_filter(r#"logName = "projects/northwind-prod-421/logs/my--app""#),
        Some(vec![
            FilterToken::Word("logName".to_owned()),
            FilterToken::Op(FilterOp::Eq),
            FilterToken::Quoted("projects/northwind-prod-421/logs/my--app".to_owned()),
        ])
    );
    assert_eq!(
        tokenize_log_filter(r#"logName : "\"--still-quoted\"""#),
        Some(vec![
            FilterToken::Word("logName".to_owned()),
            FilterToken::Op(FilterOp::Has),
            FilterToken::Quoted("\"--still-quoted\"".to_owned()),
        ])
    );
    assert_eq!(
        tokenize_log_filter(r#"logName : "foo\\"--trailing comment"#),
        Some(vec![
            FilterToken::Word("logName".to_owned()),
            FilterToken::Op(FilterOp::Has),
            FilterToken::Quoted("foo\\".to_owned()),
        ])
    );
    assert_eq!(
        tokenize_log_filter(r#"logName = "unclosed -- not a comment"#),
        None
    );

    for (label, exclusion) in [
        (
            "quoted logName containing --",
            r#"logName = "projects/northwind-prod-421/logs/my--app""#,
        ),
        (
            "escaped quote followed by -- inside quotes",
            r#"logName : "\"--still-quoted\"""#,
        ),
        (
            "escaped backslash closing quote then -- comment",
            r#"logName : "foo\\"--trailing comment"#,
        ),
    ] {
        let sink = default_sink_with_exclusion(exclusion);
        assert_eq!(
            evaluate_sink_app_control(&sink, PROJECT),
            SinkAppControlStatus::Routes,
            "{label}: quoted -- must parse as string literal"
        );
        let result = run_logging_check(json!([sink])).await;
        assert_passed(&result, label);
    }

    // Single `-` unary negation still negates the following predicate.
    let single_minus_inc =
        custom_sink_with_inclusion("single-minus-inc", "-resource.type = \"k8s_cluster\"");
    assert_eq!(
        evaluate_sink_app_control(&single_minus_inc, PROJECT),
        SinkAppControlStatus::Routes
    );
    assert_passed(
        &run_logging_check(disabled_default_and(single_minus_inc)).await,
        "single - unary negation inclusion",
    );

    let single_minus_exc = default_sink_with_exclusion("-resource.type = \"k8s_cluster\"");
    assert_eq!(
        evaluate_sink_app_control(&single_minus_exc, PROJECT),
        SinkAppControlStatus::DoesNotRoute
    );
    assert_failed(
        &run_logging_check(json!([single_minus_exc])).await,
        "single - unary negation exclusion",
    );

    // Single `-` unary negation also negates a parenthesized group.
    let negated_group_inc =
        custom_sink_with_inclusion("negated-group-inc", "-(resource.type=\"k8s_cluster\")");
    assert_eq!(
        evaluate_sink_app_control(&negated_group_inc, PROJECT),
        SinkAppControlStatus::Routes
    );
    assert_passed(
        &run_logging_check(disabled_default_and(negated_group_inc)).await,
        "single - negated group inclusion",
    );

    let negated_group_exc = default_sink_with_exclusion("-(resource.type=\"k8s_cluster\")");
    assert_eq!(
        evaluate_sink_app_control(&negated_group_exc, PROJECT),
        SinkAppControlStatus::DoesNotRoute
    );
    assert_failed(
        &run_logging_check(json!([negated_group_exc])).await,
        "single - negated group exclusion",
    );

    // Whitespace-separated `- -` remains double negation, distinct from `--` comments.
    let double_neg_exc = default_sink_with_exclusion("- -resource.type = \"k8s_cluster\"");
    assert_eq!(
        evaluate_sink_app_control(&double_neg_exc, PROJECT),
        SinkAppControlStatus::Routes
    );
    assert_passed(
        &run_logging_check(json!([double_neg_exc])).await,
        "whitespace-separated - - double negation exclusion",
    );

    // Single `-` inside unquoted identifiers/values remains part of the word.
    assert_eq!(
        tokenize_log_filter("labels.zone = us-central1-a"),
        Some(vec![
            FilterToken::Word("labels.zone".to_owned()),
            FilterToken::Op(FilterOp::Eq),
            FilterToken::Word("us-central1-a".to_owned()),
        ])
    );
    let hyphenated_word_sink = custom_sink_with_inclusion(
        "hyphenated-project-siem",
        "logName = projects/northwind-prod-421/logs/fapolicyd",
    );
    assert_eq!(
        evaluate_sink_app_control(&hyphenated_word_sink, PROJECT),
        SinkAppControlStatus::Routes
    );
    assert_passed(
        &run_logging_check(disabled_default_and(hyphenated_word_sink)).await,
        "single - inside unquoted project id",
    );
}

#[tokio::test]
async fn comment_only_filters_fail_closed() {
    for (label, filter) in [
        ("comment only without newline", "-- nothing active"),
        ("comment only with LF", "-- nothing active\n"),
        ("comment only with CRLF and CR", "-- line 1\r\n-- line 2\r"),
    ] {
        assert_eq!(
            tokenize_log_filter(filter),
            Some(Vec::new()),
            "{label}: comment-only filter must tokenize to empty"
        );
        assert!(
            parse_log_filter(filter).is_none(),
            "{label}: comment-only filter must fail closed as unparseable"
        );

        let inc_sink = custom_sink_with_inclusion("comment-only-siem", filter);
        assert_eq!(
            evaluate_sink_app_control(&inc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: comment-only inclusion must stay Undecidable"
        );
        let inc_result = run_logging_check(disabled_default_and(inc_sink)).await;
        assert_insufficient_naming(&inc_result, "comment-only-siem", label);

        let exc_sink = default_sink_with_exclusion(filter);
        assert_eq!(
            evaluate_sink_app_control(&exc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: comment-only exclusion must stay Undecidable"
        );
        let exc_result = run_logging_check(json!([exc_sink])).await;
        assert_insufficient_naming(&exc_result, "_Default", label);
    }
}

#[tokio::test]
async fn quoted_labels_resource_type_stays_insufficient_evidence() {
    // Proving case from IAN-461: `labels."resource.type"` must NEVER be matched against the
    // log entry's own `resource.type` modeled field.
    for (label, filter) in [
        (
            "labels.\"resource.type\" = k8s_cluster",
            "labels.\"resource.type\" = \"k8s_cluster\"",
        ),
        (
            "labels.\"resource.type\" = gce_instance",
            "labels.\"resource.type\" = \"gce_instance\"",
        ),
    ] {
        let inc_sink = custom_sink_with_inclusion("quoted-label-siem", filter);
        assert_eq!(
            evaluate_sink_app_control(&inc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: inclusion must stay Undecidable"
        );
        let inc_result = run_logging_check(disabled_default_and(inc_sink)).await;
        assert_insufficient_naming(&inc_result, "quoted-label-siem", label);

        let exc_sink = default_sink_with_exclusion(filter);
        assert_eq!(
            evaluate_sink_app_control(&exc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: exclusion on _Default must stay Undecidable"
        );
        let exc_result = run_logging_check(json!([exc_sink])).await;
        assert_insufficient_naming(&exc_result, "_Default", label);
    }
}

#[tokio::test]
async fn all_quoted_key_segment_forms_stay_apart_from_modeled_fields() {
    let quoted_key_cases: [(&str, &str, &str); 17] = [
        (
            "whole quoted field \"resource.type\"",
            "quoted-whole-res",
            "\"resource.type\" = \"k8s_cluster\"",
        ),
        (
            "quoted trailing segment resource.\"type\"",
            "quoted-trailing-res",
            "resource.\"type\" = \"k8s_cluster\"",
        ),
        (
            "quoted leading segment \"resource\".type",
            "quoted-leading-res",
            "\"resource\".type = \"k8s_cluster\"",
        ),
        (
            "both segments quoted \"resource\".\"type\"",
            "quoted-both-res",
            "\"resource\".\"type\" = \"k8s_cluster\"",
        ),
        (
            "quoted key existence labels.\"resource.type\":*",
            "quoted-exists-res",
            "labels.\"resource.type\":*",
        ),
        (
            "quoted key parenthesized value group",
            "quoted-group-res",
            "labels.\"resource.type\" = (\"k8s_cluster\" OR \"gce_instance\")",
        ),
        (
            "quoted labels.\"logName\"",
            "quoted-label-logname",
            "labels.\"logName\" = \"other\"",
        ),
        (
            "quoted labels.\"severity\"",
            "quoted-label-severity",
            "labels.\"severity\" >= ERROR",
        ),
        (
            "quoted labels.\"protoPayload\"",
            "quoted-label-proto",
            "labels.\"protoPayload\" = \"x\"",
        ),
        (
            "quoted middle segment labels.\"a.b\".c",
            "quoted-middle-seg",
            "labels.\"a.b\".c = \"x\"",
        ),
        (
            "quoted resource_id label",
            "quoted-resource-id",
            "labels.\"compute.googleapis.com/resource_id\" = \"123\"",
        ),
        (
            "quoted protoPayload.\"@type\"",
            "quoted-proto-type",
            "protoPayload.\"@type\" = \"type.googleapis.com/google.cloud.audit.AuditLog\"",
        ),
        (
            "quoted jsonPayload.\"Channel\"",
            "quoted-json-channel",
            "jsonPayload.\"Channel\" = \"Microsoft-Windows-CodeIntegrity/Operational\"",
        ),
        (
            "consecutive quoted segments labels.\"a.b\".\"c.d\"",
            "quoted-consecutive-labels",
            "labels.\"a.b\".\"c.d\" = \"x\"",
        ),
        (
            "consecutive quoted segments \"resource.type\".\"sub\"",
            "quoted-consecutive-res",
            "\"resource.type\".\"sub\" = \"x\"",
        ),
        (
            "negated quoted key NOT labels.\"resource.type\"",
            "quoted-negated-res",
            "NOT labels.\"resource.type\" = \"k8s_cluster\"",
        ),
        (
            "function call over quoted key has(labels.\"resource.type\")",
            "quoted-has-fn",
            "has(labels.\"resource.type\")",
        ),
    ];

    for (label, sink_name, filter) in quoted_key_cases {
        let inc_sink = custom_sink_with_inclusion(sink_name, filter);
        assert_eq!(
            evaluate_sink_app_control(&inc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: inclusion must stay Undecidable"
        );
        let inc_result = run_logging_check(disabled_default_and(inc_sink)).await;
        assert_insufficient_naming(&inc_result, sink_name, label);

        let exc_sink = default_sink_with_exclusion(filter);
        assert_eq!(
            evaluate_sink_app_control(&exc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: exclusion on _Default must stay Undecidable"
        );
        let exc_result = run_logging_check(json!([exc_sink])).await;
        assert_insufficient_naming(&exc_result, "_Default", label);
    }

    // Implicit AND between a standalone quoted search token and an unquoted modeled field
    // comparison (no dot joining them) must stay separate predicates.
    let implicit_and_inc = custom_sink_with_inclusion(
        "implicit-and-quoted-search",
        "\"audit\" resource.type = \"k8s_cluster\"",
    );
    assert_eq!(
        evaluate_sink_app_control(&implicit_and_inc, PROJECT),
        SinkAppControlStatus::DoesNotRoute
    );
    assert_failed(
        &run_logging_check(disabled_default_and(implicit_and_inc)).await,
        "implicit AND after standalone quoted search token",
    );

    let implicit_and_exc = default_sink_with_exclusion("\"audit\" resource.type = \"k8s_cluster\"");
    assert_eq!(
        evaluate_sink_app_control(&implicit_and_exc, PROJECT),
        SinkAppControlStatus::Routes
    );
    assert_passed(
        &run_logging_check(json!([implicit_and_exc])).await,
        "implicit AND exclusion after standalone quoted search token",
    );
}

#[tokio::test]
async fn malformed_rhs_and_unquoted_wildcard_paths_with_quoted_keys_fail_closed() {
    let unparseable_cases: [(&str, &str); 6] = [
        (
            "unclosed value group after quoted key",
            "labels.\"resource.type\" = (",
        ),
        ("missing RHS after quoted key", "labels.\"resource.type\" ="),
        (
            "illegal unquoted * after quoted key",
            "labels.\"resource.type\" = *",
        ),
        (
            "illegal unquoted * inside value group after quoted key",
            "labels.\"resource.type\" = (\"k8s_cluster\" OR *)",
        ),
        (
            "unquoted wildcard segment before quoted key",
            "labels.*.\"resource.type\" = \"k8s_cluster\"",
        ),
        (
            "unquoted wildcard segment after quoted key",
            "labels.\"resource.type\".*:*",
        ),
    ];

    for (label, filter) in unparseable_cases {
        assert!(
            parse_log_filter(filter).is_none(),
            "{label}: must fail closed as None (Unparseable)"
        );

        let inc_sink = custom_sink_with_inclusion("malformed-quoted-siem", filter);
        assert_eq!(
            evaluate_sink_app_control(&inc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: malformed inclusion must stay Undecidable"
        );
        let inc_result = run_logging_check(disabled_default_and(inc_sink)).await;
        assert_insufficient_naming(&inc_result, "malformed-quoted-siem", label);

        let exc_sink = default_sink_with_exclusion(filter);
        assert_eq!(
            evaluate_sink_app_control(&exc_sink, PROJECT),
            SinkAppControlStatus::Undecidable,
            "{label}: malformed exclusion must stay Undecidable"
        );
        let exc_result = run_logging_check(json!([exc_sink])).await;
        assert_insufficient_naming(&exc_result, "_Default", label);
    }
}

#[tokio::test]
async fn comments_and_quoted_keys_combined() {
    // Commented-out quoted key above active `logName:*` drops all probes -> Failed.
    let commented_quoted_exc =
        default_sink_with_exclusion("-- labels.\"resource.type\" = \"k8s_cluster\"\nlogName:*");
    assert_eq!(
        evaluate_sink_app_control(&commented_quoted_exc, PROJECT),
        SinkAppControlStatus::DoesNotRoute
    );
    assert_failed(
        &run_logging_check(json!([commented_quoted_exc])).await,
        "commented-out quoted key above active logName:* exclusion",
    );

    // Commented-out `resource.type = "gce_instance"` above active quoted key stays Undecidable.
    let active_quoted_with_comments = default_sink_with_exclusion(
        "-- resource.type = \"gce_instance\"\nlabels.\"resource.type\" = \"k8s_cluster\" -- keep undecided",
    );
    assert_eq!(
        evaluate_sink_app_control(&active_quoted_with_comments, PROJECT),
        SinkAppControlStatus::Undecidable
    );
    assert_insufficient_naming(
        &run_logging_check(json!([active_quoted_with_comments])).await,
        "_Default",
        "active quoted key surrounded by -- comments",
    );
}
