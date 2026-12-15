//! Operational metrics snapshot collection and Prometheus text exposition renderer.
//!
//! Exports only bounded, allowlisted labels (fixed connector provider names, queue kinds,
//! notification channels, and pool states) so workspace identifiers, user input, secrets,
//! tokens, and evidence text can never enter metric labels or output.

mod queries;

use std::fmt::Write as _;

use open_compliance_core::evidence_store::StoreStats;

use crate::AppState;

pub use queries::{ALL_PROVIDERS, ConnectorSnapshot};

/// Prometheus text exposition format 0.0.4 media type.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Count of currently due, unclaimed background work items.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DueWorkQueue {
    pub connector_schedules: u64,
    pub notification_deliveries: u64,
    pub collection_alerts: u64,
}

/// Permanent notification delivery failures by channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotificationFailures {
    pub email: u64,
    pub webhook: u64,
    pub slack: u64,
    pub teams: u64,
}

/// PostgreSQL connection pool state sampled at scrape time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DbPoolSnapshot {
    pub total: u32,
    pub idle: usize,
    pub active: usize,
    pub max: u32,
}

/// Private evidence directory configuration and size measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceStoreSnapshot {
    pub configured: bool,
    /// `None` when a configured evidence store could not be read; omitted from output
    /// rather than reporting a misleading zero.
    pub stats: Option<StoreStats>,
}

/// Complete point-in-time operational metrics snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub connectors: Vec<ConnectorSnapshot>,
    pub due_work: DueWorkQueue,
    pub notification_failures: NotificationFailures,
    pub db_pool: DbPoolSnapshot,
    pub evidence_store: EvidenceStoreSnapshot,
}

/// Samples pool, database, and evidence-store metrics for a scrape.
pub async fn collect(state: &AppState) -> Result<Snapshot, sqlx::Error> {
    // Sample pool counters before acquiring the connection used by this scrape so idle/active
    // reflects application workload rather than the scrape itself.
    let total = state.pool.size();
    let idle = state.pool.num_idle();
    let db_pool = DbPoolSnapshot {
        total,
        idle,
        active: (total as usize).saturating_sub(idle),
        max: state.pool.options().get_max_connections(),
    };

    let (connectors, notif_counts) = {
        let mut connection = state.pool.acquire().await?;
        let connectors = queries::connector_snapshots(&mut connection).await?;
        let notif_counts = queries::notification_and_alert_counts(&mut connection).await?;
        (connectors, notif_counts)
    };

    let due_connector_schedules: u64 = connectors
        .iter()
        .map(|connector| connector.due_schedules)
        .sum();
    let due_work = DueWorkQueue {
        connector_schedules: due_connector_schedules,
        notification_deliveries: u64::try_from(notif_counts.due_notifications).unwrap_or(0),
        collection_alerts: u64::try_from(notif_counts.undelivered_alerts).unwrap_or(0),
    };
    let notification_failures = NotificationFailures {
        email: u64::try_from(notif_counts.failed_email).unwrap_or(0),
        webhook: u64::try_from(notif_counts.failed_webhook).unwrap_or(0),
        slack: u64::try_from(notif_counts.failed_slack).unwrap_or(0),
        teams: u64::try_from(notif_counts.failed_teams).unwrap_or(0),
    };

    let evidence_store = match &state.evidence_store {
        Some(store) => match store.stats().await {
            Ok(stats) => EvidenceStoreSnapshot {
                configured: true,
                stats: Some(stats),
            },
            Err(_) => {
                tracing::warn!("Could not measure evidence store size for metrics");
                EvidenceStoreSnapshot {
                    configured: true,
                    stats: None,
                }
            }
        },
        None => EvidenceStoreSnapshot {
            configured: false,
            stats: Some(StoreStats {
                bytes: 0,
                objects: 0,
            }),
        },
    };

    Ok(Snapshot {
        connectors,
        due_work,
        notification_failures,
        db_pool,
        evidence_store,
    })
}

/// Renders `snapshot` in Prometheus text exposition format 0.0.4.
pub fn render(snapshot: &Snapshot) -> String {
    let mut out = String::with_capacity(4096);

    write_header(
        &mut out,
        "open_compliance_scheduler_lag_seconds",
        "gauge",
        "Maximum seconds behind schedule for enabled, connected collections per connector.",
    );
    for connector in &snapshot.connectors {
        write_labeled_float(
            &mut out,
            "open_compliance_scheduler_lag_seconds",
            "connector",
            connector.provider.as_str(),
            connector.scheduler_lag_seconds,
        );
    }

    write_header(
        &mut out,
        "open_compliance_connector_last_complete_collection_timestamp_seconds",
        "gauge",
        "Unix timestamp in seconds of the most recent complete collection per connector (0 if none).",
    );
    for connector in &snapshot.connectors {
        write_labeled_float(
            &mut out,
            "open_compliance_connector_last_complete_collection_timestamp_seconds",
            "connector",
            connector.provider.as_str(),
            connector.last_complete_collection_timestamp_seconds,
        );
    }

    write_header(
        &mut out,
        "open_compliance_connector_failed_runs_total",
        "counter",
        "Total recorded failed or incomplete collection runs per connector.",
    );
    for connector in &snapshot.connectors {
        write_labeled_u64(
            &mut out,
            "open_compliance_connector_failed_runs_total",
            "connector",
            connector.provider.as_str(),
            connector.failed_runs_total,
        );
    }

    write_header(
        &mut out,
        "open_compliance_due_work_queue",
        "gauge",
        "Number of currently due, unclaimed background work items by queue kind.",
    );
    for (kind, count) in [
        ("connector_schedules", snapshot.due_work.connector_schedules),
        (
            "notification_deliveries",
            snapshot.due_work.notification_deliveries,
        ),
        ("collection_alerts", snapshot.due_work.collection_alerts),
    ] {
        write_labeled_u64(
            &mut out,
            "open_compliance_due_work_queue",
            "kind",
            kind,
            count,
        );
    }

    write_header(
        &mut out,
        "open_compliance_notification_failures_total",
        "counter",
        "Total notification deliveries that reached permanent failure status by channel.",
    );
    for (channel, count) in [
        ("email", snapshot.notification_failures.email),
        ("webhook", snapshot.notification_failures.webhook),
        ("slack", snapshot.notification_failures.slack),
        ("teams", snapshot.notification_failures.teams),
    ] {
        write_labeled_u64(
            &mut out,
            "open_compliance_notification_failures_total",
            "channel",
            channel,
            count,
        );
    }

    write_header(
        &mut out,
        "open_compliance_db_pool_connections",
        "gauge",
        "Current PostgreSQL connection pool size by connection state.",
    );
    for (state, count) in [
        ("total", u64::from(snapshot.db_pool.total)),
        ("idle", snapshot.db_pool.idle as u64),
        ("active", snapshot.db_pool.active as u64),
    ] {
        write_labeled_u64(
            &mut out,
            "open_compliance_db_pool_connections",
            "state",
            state,
            count,
        );
    }

    write_header(
        &mut out,
        "open_compliance_db_pool_max_connections",
        "gauge",
        "Configured maximum connections in the PostgreSQL connection pool.",
    );
    let _ = writeln!(
        out,
        "open_compliance_db_pool_max_connections {}",
        snapshot.db_pool.max
    );

    write_header(
        &mut out,
        "open_compliance_evidence_store_configured",
        "gauge",
        "Whether the private evidence store directory is configured (1) or not (0).",
    );
    let _ = writeln!(
        out,
        "open_compliance_evidence_store_configured {}",
        u8::from(snapshot.evidence_store.configured)
    );

    if let Some(stats) = snapshot.evidence_store.stats {
        write_header(
            &mut out,
            "open_compliance_evidence_store_bytes",
            "gauge",
            "Total size in bytes of stored objects in the private evidence store.",
        );
        let _ = writeln!(out, "open_compliance_evidence_store_bytes {}", stats.bytes);

        write_header(
            &mut out,
            "open_compliance_evidence_store_objects",
            "gauge",
            "Total number of stored objects in the private evidence store.",
        );
        let _ = writeln!(
            out,
            "open_compliance_evidence_store_objects {}",
            stats.objects
        );
    }

    out
}

fn write_header(out: &mut String, name: &str, metric_type: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {}", escape_help(help));
    let _ = writeln!(out, "# TYPE {name} {metric_type}");
}

fn write_labeled_u64(out: &mut String, name: &str, label: &str, value: &str, sample: u64) {
    let _ = writeln!(
        out,
        "{name}{{{label}=\"{}\"}} {sample}",
        escape_label_value(value)
    );
}

fn write_labeled_float(out: &mut String, name: &str, label: &str, value: &str, sample: f64) {
    let _ = writeln!(
        out,
        "{name}{{{label}=\"{}\"}} {}",
        escape_label_value(value),
        format_non_negative_float(sample)
    );
}

/// Escapes a Prometheus HELP docstring (`\` and newline).
fn escape_help(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => {}
            other => escaped.push(other),
        }
    }
    escaped
}

/// Escapes a Prometheus label value (`\`, `"`, and newline) per the text exposition spec.
pub(crate) fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => {}
            other => escaped.push(other),
        }
    }
    escaped
}

/// Formats a non-negative finite floating-point metric value without `NaN`, `Inf`, or `-0`.
fn format_non_negative_float(value: f64) -> String {
    if !value.is_finite() || value <= 0.0 {
        return "0".to_owned();
    }
    if value.fract() == 0.0 {
        format!("{value:.0}")
    } else {
        let formatted = format!("{value:.3}");
        formatted
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connector_contract::Provider;

    fn sample_snapshot() -> Snapshot {
        let connectors = ALL_PROVIDERS
            .into_iter()
            .map(|provider| match provider {
                Provider::Github => ConnectorSnapshot {
                    provider,
                    scheduler_lag_seconds: 125.5,
                    last_complete_collection_timestamp_seconds: 1_765_000_000.0,
                    failed_runs_total: 3,
                    due_schedules: 1,
                },
                _ => ConnectorSnapshot {
                    provider,
                    scheduler_lag_seconds: 0.0,
                    last_complete_collection_timestamp_seconds: 0.0,
                    failed_runs_total: 0,
                    due_schedules: 0,
                },
            })
            .collect();
        Snapshot {
            connectors,
            due_work: DueWorkQueue {
                connector_schedules: 1,
                notification_deliveries: 4,
                collection_alerts: 2,
            },
            notification_failures: NotificationFailures {
                email: 5,
                webhook: 1,
                slack: 2,
                teams: 3,
            },
            db_pool: DbPoolSnapshot {
                total: 3,
                idle: 2,
                active: 1,
                max: 5,
            },
            evidence_store: EvidenceStoreSnapshot {
                configured: true,
                stats: Some(StoreStats {
                    bytes: 4096,
                    objects: 2,
                }),
            },
        }
    }

    #[test]
    fn renders_all_metric_families_in_valid_prometheus_text_format() {
        let rendered = render(&sample_snapshot());
        assert!(rendered.ends_with('\n'));
        for expected in [
            "# TYPE open_compliance_scheduler_lag_seconds gauge",
            "open_compliance_scheduler_lag_seconds{connector=\"github\"} 125.5",
            "open_compliance_scheduler_lag_seconds{connector=\"rippling\"} 0",
            "open_compliance_scheduler_lag_seconds{connector=\"onepassword\"} 0",
            "open_compliance_scheduler_lag_seconds{connector=\"snyk\"} 0",
            "open_compliance_scheduler_lag_seconds{connector=\"sophos_central\"} 0",
            "open_compliance_scheduler_lag_seconds{connector=\"snowflake\"} 0",
            "open_compliance_scheduler_lag_seconds{connector=\"tenable_vm\"} 0",
            "open_compliance_scheduler_lag_seconds{connector=\"qualys_vmdr\"} 0",
            "open_compliance_scheduler_lag_seconds{connector=\"fleet\"} 0",
            "# TYPE open_compliance_connector_last_complete_collection_timestamp_seconds gauge",
            "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"github\"} 1765000000",
            "# TYPE open_compliance_connector_failed_runs_total counter",
            "open_compliance_connector_failed_runs_total{connector=\"github\"} 3",
            "# TYPE open_compliance_due_work_queue gauge",
            "open_compliance_due_work_queue{kind=\"connector_schedules\"} 1",
            "open_compliance_due_work_queue{kind=\"notification_deliveries\"} 4",
            "open_compliance_due_work_queue{kind=\"collection_alerts\"} 2",
            "# TYPE open_compliance_notification_failures_total counter",
            "open_compliance_notification_failures_total{channel=\"email\"} 5",
            "open_compliance_notification_failures_total{channel=\"webhook\"} 1",
            "open_compliance_notification_failures_total{channel=\"slack\"} 2",
            "open_compliance_notification_failures_total{channel=\"teams\"} 3",
            "# TYPE open_compliance_db_pool_connections gauge",
            "open_compliance_db_pool_connections{state=\"total\"} 3",
            "open_compliance_db_pool_connections{state=\"idle\"} 2",
            "open_compliance_db_pool_connections{state=\"active\"} 1",
            "open_compliance_db_pool_max_connections 5",
            "open_compliance_evidence_store_configured 1",
            "open_compliance_evidence_store_bytes 4096",
            "open_compliance_evidence_store_objects 2",
        ] {
            assert!(
                rendered.contains(expected),
                "missing expected metric line {expected:?} in:\n{rendered}"
            );
        }
    }

    #[test]
    fn escapes_prometheus_label_values_and_clamps_invalid_floats() {
        assert_eq!(escape_label_value("a\\b\"c\nd\re"), r#"a\\b\"c\nde"#);
        assert_eq!(format_non_negative_float(f64::NAN), "0");
        assert_eq!(format_non_negative_float(f64::INFINITY), "0");
        assert_eq!(format_non_negative_float(-42.5), "0");
        assert_eq!(format_non_negative_float(-0.0), "0");
        assert_eq!(format_non_negative_float(12.0), "12");
        assert_eq!(format_non_negative_float(12.25), "12.25");
    }

    #[test]
    fn omits_evidence_store_size_gauges_when_configured_store_is_unreadable() {
        let mut snapshot = sample_snapshot();
        snapshot.evidence_store = EvidenceStoreSnapshot {
            configured: true,
            stats: None,
        };
        let rendered = render(&snapshot);
        assert!(rendered.contains("open_compliance_evidence_store_configured 1"));
        assert!(!rendered.contains("open_compliance_evidence_store_bytes"));
        assert!(!rendered.contains("open_compliance_evidence_store_objects"));
    }

    #[test]
    fn renders_zero_initialized_notification_failure_series_for_all_channels() {
        let mut snapshot = sample_snapshot();
        snapshot.notification_failures = NotificationFailures::default();
        let rendered = render(&snapshot);
        for expected in [
            "open_compliance_notification_failures_total{channel=\"email\"} 0",
            "open_compliance_notification_failures_total{channel=\"webhook\"} 0",
            "open_compliance_notification_failures_total{channel=\"slack\"} 0",
            "open_compliance_notification_failures_total{channel=\"teams\"} 0",
        ] {
            assert!(
                rendered.contains(expected),
                "missing expected zero-initialized metric line {expected:?} in:\n{rendered}"
            );
        }
    }

    #[test]
    fn every_emitted_label_uses_only_allowlisted_keys_and_values() {
        let rendered = render(&sample_snapshot());
        let allowed_connectors: Vec<&str> =
            ALL_PROVIDERS.into_iter().map(Provider::as_str).collect();
        let mut seen_channels = Vec::new();
        for line in rendered.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(start) = line.find('{') {
                let end = line.find('}').expect("matching closing brace");
                let label_pair = &line[start + 1..end];
                let (key, raw_value) = label_pair.split_once('=').expect("label key=value");
                let value = raw_value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .expect("quoted label value");
                match key {
                    "connector" => assert!(
                        allowed_connectors.contains(&value),
                        "unexpected connector label {value:?}"
                    ),
                    "kind" => assert!(
                        matches!(
                            value,
                            "connector_schedules" | "notification_deliveries" | "collection_alerts"
                        ),
                        "unexpected kind label {value:?}"
                    ),
                    "channel" => {
                        assert!(
                            matches!(value, "email" | "webhook" | "slack" | "teams"),
                            "unexpected channel label {value:?}"
                        );
                        seen_channels.push(value);
                    }
                    "state" => assert!(
                        matches!(value, "total" | "idle" | "active"),
                        "unexpected state label {value:?}"
                    ),
                    other => panic!("unexpected label key {other:?} on line: {line}"),
                }
            }
        }
        assert_eq!(seen_channels, ["email", "webhook", "slack", "teams"]);
    }
}
