//! Collection continuity of an engagement's automated checks over its period. For each GitHub
//! repository the intervals of the period are complete, incomplete, not collected, or not
//! collected while the connector was not connected. Every interval that is not complete is a gap,
//! and every gap is listed: the view has no filter.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{AccessMode, AuditTarget, actor, engagement_in_scope, event};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ContinuityState {
    /// A collection window without a failure covers the interval.
    Complete,
    /// Only windows that recorded a failure cover the interval.
    Incomplete,
    /// No collection window covers the interval.
    NotCollected,
    /// No collection window covers the interval and the connector was not connected.
    NotConnected,
}

#[derive(Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContinuityInterval {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    state: ContinuityState,
    /// The failure an incomplete window recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckContinuity {
    /// The connector that collects the check's evidence.
    source: &'static str,
    repository_id: String,
    /// The repository's name as GitHub last reported it.
    #[schema(required = true)]
    repository: Option<String>,
    /// The whole period in order, merged where the state does not change.
    intervals: Vec<ContinuityInterval>,
    /// Intervals that are not complete.
    gaps: usize,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EngagementContinuity {
    access: Member,
    /// Start of the period.
    from: DateTime<Utc>,
    /// End of the period, or the database's current time while the period is under way.
    until: DateTime<Utc>,
    checks: Vec<CheckContinuity>,
}

/// A collection window recorded for one repository.
pub(super) struct Window {
    pub(super) from: DateTime<Utc>,
    pub(super) until: DateTime<Utc>,
    pub(super) complete: bool,
    pub(super) reason: Option<String>,
}

/// Connector health from a point in time on.
pub(super) struct Health {
    pub(super) at: DateTime<Utc>,
    pub(super) connected: bool,
}

/// A window opening (+1) or closing (-1) at a boundary: whether it is complete, and its failure.
type Step<'a> = (bool, Option<&'a str>, i32);

/// The period cut at every window and health boundary, each piece judged and equal neighbours
/// merged. `connected` is the connector's state before the first health change.
pub(super) fn timeline(
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    windows: &[Window],
    health: &[Health],
    mut connected: bool,
) -> Vec<ContinuityInterval> {
    let mut changes: BTreeMap<DateTime<Utc>, Vec<Step>> = BTreeMap::new();
    for window in windows
        .iter()
        .filter(|window| window.from < until && window.until > from)
    {
        let reason = window.reason.as_deref();
        changes
            .entry(window.from.max(from))
            .or_default()
            .push((window.complete, reason, 1));
        changes
            .entry(window.until.min(until))
            .or_default()
            .push((window.complete, reason, -1));
    }
    let mut health = health.iter().peekable();
    let mut points: Vec<DateTime<Utc>> = changes.keys().copied().collect();
    points.extend(
        health
            .clone()
            .map(|change| change.at)
            .filter(|at| *at > from && *at < until),
    );
    points.extend([from, until]);
    points.sort_unstable();
    points.dedup();

    let mut complete = 0;
    let mut incomplete: BTreeMap<Option<&str>, i32> = BTreeMap::new();
    let mut intervals: Vec<ContinuityInterval> = Vec::new();
    for pair in points.windows(2) {
        let (start, end) = (pair[0], pair[1]);
        for (is_complete, reason, step) in changes.get(&start).into_iter().flatten() {
            if *is_complete {
                complete += step;
            } else {
                let count = incomplete.entry(*reason).or_default();
                *count += step;
                if *count == 0 {
                    incomplete.remove(reason);
                }
            }
        }
        while let Some(change) = health.next_if(|change| change.at <= start) {
            connected = change.connected;
        }
        let (state, reason) = if complete > 0 {
            (ContinuityState::Complete, None)
        } else if let Some(reason) = incomplete.keys().next() {
            (ContinuityState::Incomplete, reason.map(str::to_owned))
        } else if connected {
            (ContinuityState::NotCollected, None)
        } else {
            (ContinuityState::NotConnected, None)
        };
        match intervals.last_mut() {
            Some(last) if last.state == state && last.reason == reason => last.until = end,
            _ => intervals.push(ContinuityInterval {
                from: start,
                until: end,
                state,
                reason,
            }),
        }
    }
    intervals
}

/// Health states in which the connector reaches its source.
const CONNECTED_STATES: &str = "('configured', 'verified', 'degraded')";

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/continuity", operation_id = "getAuditEngagementContinuity",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Collection continuity of each GitHub repository over the engagement period", body = EngagementContinuity),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 500, description = "Continuity could not be read", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EngagementContinuity>, ApiFailure> {
    let (mut tx, member) = actor(&state, &headers, AccessMode::Read).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let now = sqlx::query_scalar::<_, DateTime<Utc>>("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?;
    let from = engagement.period_from.and_time(NaiveTime::MIN).and_utc();
    let until = engagement
        .period_until
        .and_time(NaiveTime::MIN)
        .and_utc()
        .min(now);
    let mut checks = Vec::new();
    if from < until {
        let workspace = &member.workspace_id;
        let repositories = sqlx::query_as::<_, (String, String, Option<String>)>(
            "SELECT DISTINCT ON (r.installation_id, r.repository_id) r.installation_id::text, r.repository_id::text, known.full_name
             FROM (
                 SELECT installation_id, repository_id FROM github_repositories
                 WHERE workspace_id = $1 AND decision = 'selected'
                 UNION
                 SELECT installation_id, repository_id FROM github_collection_runs
                 WHERE workspace_id = $1 AND window_from < $3 AND window_until > $2
                 UNION
                 SELECT installation_id, repository_id FROM github_scheduled_check_runs
                 WHERE workspace_id = $1 AND window_from < $3 AND due_at > $2
             ) r
             LEFT JOIN github_repositories known
               ON (known.workspace_id, known.installation_id, known.repository_id) = ($1, r.installation_id, r.repository_id)
             ORDER BY r.installation_id, r.repository_id",
        )
        .bind(workspace)
        .bind(from)
        .bind(until)
        .fetch_all(&mut *tx)
        .await
        .map_err(access::unavailable)?;
        let health = sqlx::query_as::<_, (DateTime<Utc>, bool)>(&format!(
            "SELECT recorded_at, state IN {CONNECTED_STATES} FROM connector_health_events
             WHERE workspace_id = $1 AND provider = 'github' AND recorded_at < $2
               AND recorded_at >= COALESCE((
                   SELECT max(recorded_at) FROM connector_health_events
                   WHERE workspace_id = $1 AND provider = 'github' AND recorded_at <= $3
               ), '-infinity')
             ORDER BY recorded_at, id"
        ))
        .bind(workspace)
        .bind(until)
        .bind(from)
        .fetch_all(&mut *tx)
        .await
        .map_err(access::unavailable)?
        .into_iter()
        .map(|(at, connected)| Health { at, connected })
        .collect::<Vec<_>>();
        for (installation, repository_id, repository) in repositories {
            let windows = sqlx::query_as::<_, (DateTime<Utc>, DateTime<Utc>, bool, Option<String>)>(
                "SELECT window_from, window_until, failure IS NULL, failure #>> '{}' FROM github_collection_runs
                 WHERE workspace_id = $1 AND installation_id = $2::numeric AND repository_id = $3::numeric
                   AND window_from < $5 AND window_until > $4
                 UNION ALL
                 SELECT window_from, due_at, complete, reason FROM github_scheduled_check_runs
                 WHERE workspace_id = $1 AND installation_id = $2::numeric AND repository_id = $3::numeric
                   AND window_from < $5 AND due_at > $4 AND window_from < due_at",
            )
            .bind(workspace)
            .bind(&installation)
            .bind(&repository_id)
            .bind(from)
            .bind(until)
            .fetch_all(&mut *tx)
            .await
            .map_err(access::unavailable)?
            .into_iter()
            .map(|(from, until, complete, reason)| Window {
                from,
                until,
                complete,
                reason,
            })
            .collect::<Vec<_>>();
            let intervals = timeline(from, until, &windows, &health, true);
            let gaps = intervals
                .iter()
                .filter(|interval| interval.state != ContinuityState::Complete)
                .count();
            checks.push(CheckContinuity {
                source: "github",
                repository_id,
                repository,
                intervals,
                gaps,
            });
        }
    }
    event(
        &mut tx,
        &member,
        "audit_engagement_read",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(EngagementContinuity {
        access: member,
        from,
        until,
        checks,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(day: u32, month: u32) -> DateTime<Utc> {
        chrono::NaiveDate::from_ymd_opt(2026, month, day)
            .unwrap()
            .and_time(NaiveTime::MIN)
            .and_utc()
    }

    fn window(from: DateTime<Utc>, until: DateTime<Utc>, failure: Option<&str>) -> Window {
        Window {
            from,
            until,
            complete: failure.is_none(),
            reason: failure.map(str::to_owned),
        }
    }

    fn states(
        intervals: &[ContinuityInterval],
    ) -> Vec<(DateTime<Utc>, DateTime<Utc>, ContinuityState)> {
        intervals
            .iter()
            .map(|interval| (interval.from, interval.until, interval.state))
            .collect()
    }

    #[test]
    fn an_outage_without_collection_is_a_gap_with_its_dates() {
        let windows = [
            window(day(1, 1), day(1, 3), None),
            window(day(22, 3), day(1, 7), None),
        ];
        let health = [
            Health {
                at: day(1, 3),
                connected: false,
            },
            Health {
                at: day(22, 3),
                connected: true,
            },
        ];
        assert_eq!(
            states(&timeline(day(1, 1), day(1, 7), &windows, &health, true)),
            [
                (day(1, 1), day(1, 3), ContinuityState::Complete),
                (day(1, 3), day(22, 3), ContinuityState::NotConnected),
                (day(22, 3), day(1, 7), ContinuityState::Complete),
            ]
        );
        assert_eq!(
            states(&timeline(day(1, 1), day(1, 7), &windows, &[], true)),
            [
                (day(1, 1), day(1, 3), ContinuityState::Complete),
                (day(1, 3), day(22, 3), ContinuityState::NotCollected),
                (day(22, 3), day(1, 7), ContinuityState::Complete),
            ]
        );
    }

    #[test]
    fn a_complete_window_outranks_a_failed_one_and_a_backfill_closes_an_outage() {
        let windows = [
            window(day(1, 1), day(1, 2), Some("rate_limit")),
            window(day(15, 1), day(1, 2), None),
            window(day(1, 3), day(22, 3), None),
        ];
        let health = [
            Health {
                at: day(1, 3),
                connected: false,
            },
            Health {
                at: day(22, 3),
                connected: true,
            },
        ];
        let intervals = timeline(day(1, 1), day(1, 4), &windows, &health, true);
        assert_eq!(
            states(&intervals),
            [
                (day(1, 1), day(15, 1), ContinuityState::Incomplete),
                (day(15, 1), day(1, 2), ContinuityState::Complete),
                (day(1, 2), day(1, 3), ContinuityState::NotCollected),
                (day(1, 3), day(22, 3), ContinuityState::Complete),
                (day(22, 3), day(1, 4), ContinuityState::NotCollected),
            ]
        );
        assert_eq!(intervals[0].reason.as_deref(), Some("rate_limit"));
    }
}
