//! Collection continuity of an engagement's automated checks over its period. It covers GitHub:
//! for each repository in scope at any time in the period, the intervals of the period are
//! complete, incomplete, not collected, or not collected while the connector was not connected.
//! Every interval that is not complete is a gap, and every gap is listed: the view has no filter.
//! It also names the other connected connectors, whose collection it does not check.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{AuditTarget, engagement_in_scope, event};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    connector_contract::{CoverageReason, Provider},
    errors,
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
    /// Why an incomplete window could not collect everything.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<CoverageReason>,
}

impl ContinuityInterval {
    pub(super) fn from(&self) -> DateTime<Utc> {
        self.from
    }

    pub(super) fn until(&self) -> DateTime<Utc> {
        self.until
    }

    pub(super) fn state(&self) -> ContinuityState {
        self.state
    }

    pub(super) fn reason(&self) -> Option<CoverageReason> {
        self.reason
    }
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
pub struct EngagementContinuity {
    access: Member,
    /// Start of the period.
    from: DateTime<Utc>,
    /// End of the period, or the database's current time while the period is under way.
    until: DateTime<Utc>,
    /// Whether GitHub, the connector this view checks, is connected now.
    github_connected: bool,
    /// Other connectors connected now. This view does not check their collection.
    unchecked_connectors: Vec<Provider>,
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

/// The coverage reason of a failure code a collection run or scheduled run recorded.
fn coverage_reason(code: &str) -> CoverageReason {
    match code.strip_prefix("source_").unwrap_or(code) {
        "rate_limit" | "rate_limited" => CoverageReason::RateLimit,
        "scope_denied" | "scope_unavailable" | "scope_changed" => CoverageReason::MissingPermission,
        "page_limit" | "window_limit" | "invalid_response" | "coverage_incomplete" => {
            CoverageReason::PaginationGap
        }
        _ => CoverageReason::SourceUnavailable,
    }
}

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
            (ContinuityState::Incomplete, reason.map(coverage_reason))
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
        (status = 200, description = "Collection continuity of each GitHub repository in scope during the engagement period, and the other connected connectors it does not check", body = EngagementContinuity),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 500, description = "Continuity could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EngagementContinuity>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let now = sqlx::query_scalar::<_, DateTime<Utc>>("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let from = engagement.period_from.and_time(NaiveTime::MIN).and_utc();
    let until = engagement
        .period_until
        .and_time(NaiveTime::MIN)
        .and_utc()
        .min(now);
    let workspace = &member.workspace_id;
    let mut github_connected = false;
    let mut unchecked_connectors = Vec::new();
    for (provider, connected) in sqlx::query_as::<_, (String, bool)>(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT ON (provider) provider, state IN {CONNECTED_STATES} FROM connector_health_events
         WHERE workspace_id = $1 ORDER BY provider, recorded_at DESC, id DESC"
    )))
    .bind(workspace)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    {
        match Provider::parse(&provider) {
            Some(Provider::Github) => github_connected = connected,
            Some(other) if connected => unchecked_connectors.push(other),
            _ => {}
        }
    }
    let mut checks = Vec::new();
    if from < until {
        // In scope at some time in the period: selected before it ended and still selected, or
        // selected before it ended and not taken out of scope again before it started, or selected
        // at upgrade before upgrades recorded a selection event (so collected before selection
        // existed), collected before the period ended and taken out of scope after it started, or
        // collected during it. One entry per repository, whatever installation reached it, named
        // as most recently observed.
        let repositories = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT DISTINCT ON (r.repository_id) r.repository_id::text,
                    (SELECT known.full_name FROM github_repositories known
                     WHERE (known.workspace_id, known.repository_id) = ($1, r.repository_id)
                     ORDER BY known.observed_at DESC NULLS LAST, known.installation_id DESC
                     LIMIT 1)
             FROM (
                 SELECT installation_id, repository_id FROM github_repositories
                 WHERE workspace_id = $1 AND decision = 'selected' AND decided_at < $3
                 UNION
                 SELECT repository.installation_id, repository.repository_id FROM github_repositories repository
                 JOIN access_events selected
                   ON (selected.workspace_id, selected.github_repository_id) = (repository.workspace_id, repository.repository_id)
                 WHERE repository.workspace_id = $1 AND selected.kind = 'github_repository_selected'
                   AND selected.occurred_at < $3
                   AND NOT EXISTS (
                       SELECT 1 FROM access_events later
                       WHERE (later.workspace_id, later.github_repository_id) = (selected.workspace_id, selected.github_repository_id)
                         AND later.kind IN ('github_repository_selected', 'github_repository_out_of_scope')
                         AND (later.occurred_at, later.id) > (selected.occurred_at, selected.id)
                         AND later.occurred_at <= $2
                   )
                 UNION
                 SELECT repository.installation_id, repository.repository_id FROM github_repositories repository
                 WHERE repository.workspace_id = $1 AND repository.decision = 'out_of_scope'
                   AND repository.decided_at > $2
                   AND NOT EXISTS (
                       SELECT 1 FROM access_events selected
                       WHERE (selected.workspace_id, selected.github_repository_id) = (repository.workspace_id, repository.repository_id)
                         AND selected.kind = 'github_repository_selected'
                   )
                   AND (EXISTS (SELECT 1 FROM github_collection_runs run
                                WHERE (run.workspace_id, run.repository_id) = (repository.workspace_id, repository.repository_id)
                                  AND run.window_from < $3)
                        OR EXISTS (SELECT 1 FROM github_scheduled_check_runs run
                                   WHERE (run.workspace_id, run.repository_id) = (repository.workspace_id, repository.repository_id)
                                     AND run.window_from < $3))
                 UNION
                 SELECT installation_id, repository_id FROM github_collection_runs
                 WHERE workspace_id = $1 AND window_from < $3 AND window_until > $2
                 UNION
                 SELECT installation_id, repository_id FROM github_scheduled_check_runs
                 WHERE workspace_id = $1 AND window_from < $3 AND due_at > $2
             ) r
             ORDER BY r.repository_id",
        )
        .bind(workspace)
        .bind(from)
        .bind(until)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        // Before its first health event GitHub was never set up: not connected.
        let health = sqlx::query_as::<_, (DateTime<Utc>, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT recorded_at, state IN {CONNECTED_STATES} FROM connector_health_events
             WHERE workspace_id = $1 AND provider = 'github' AND recorded_at < $2
               AND recorded_at >= COALESCE((
                   SELECT max(recorded_at) FROM connector_health_events
                   WHERE workspace_id = $1 AND provider = 'github' AND recorded_at <= $3
               ), '-infinity')
             ORDER BY recorded_at, id"
        )))
        .bind(workspace)
        .bind(until)
        .bind(from)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|(at, connected)| Health { at, connected })
        .collect::<Vec<_>>();
        // The windows of every listed repository, from every installation that reached it: a
        // reinstall keeps its history.
        let listed = repositories
            .iter()
            .map(|(repository_id, _)| repository_id.as_str())
            .collect::<Vec<_>>();
        let mut windows = BTreeMap::<String, Vec<Window>>::new();
        for (repository_id, from, until, complete, reason) in sqlx::query_as::<
            _,
            (String, DateTime<Utc>, DateTime<Utc>, bool, Option<String>),
        >(
            "SELECT repository_id::text, window_from, window_until, failure IS NULL, failure #>> '{}'
             FROM github_collection_runs
             WHERE workspace_id = $1 AND repository_id = ANY($2::text[]::numeric[])
               AND window_from < $4 AND window_until > $3
             UNION ALL
             SELECT repository_id::text, window_from, due_at, complete, reason FROM github_scheduled_check_runs
             WHERE workspace_id = $1 AND repository_id = ANY($2::text[]::numeric[])
               AND window_from < $4 AND due_at > $3 AND window_from < due_at",
        )
        .bind(workspace)
        .bind(&listed)
        .bind(from)
        .bind(until)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        {
            windows.entry(repository_id).or_default().push(Window {
                from,
                until,
                complete,
                reason,
            });
        }
        for (repository_id, repository) in repositories {
            let windows = windows.remove(&repository_id).unwrap_or_default();
            let intervals = timeline(from, until, &windows, &health, false);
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
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EngagementContinuity {
        access: member,
        from,
        until,
        github_connected,
        unchecked_connectors,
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
        assert_eq!(intervals[0].reason, Some(CoverageReason::RateLimit));
    }
}
