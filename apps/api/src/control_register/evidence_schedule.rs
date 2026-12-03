//! How a control is evidenced and how often: cadence, calendar interval, grace window and the
//! person asked for each period's evidence. The rules for freshness and periods live here so
//! readiness, the period list and the recurring-request job share one definition.

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{TODAY_UTC, invalid};
use crate::{
    ApiFailure,
    access::{self, Role},
    api_error, valid_id,
};

pub(crate) mod job;
pub(crate) mod periods;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceCadence {
    /// A check runs continuously and its receipts are the evidence.
    ContinuousAutomated,
    /// Someone provides evidence once per calendar interval.
    PeriodicManual,
    /// Evidence is recorded when the event happens.
    EventDriven,
    /// Design evidence recorded once; it stays current until the control revision changes.
    OneTimeDesign,
}

impl EvidenceCadence {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ContinuousAutomated => "continuous_automated",
            Self::PeriodicManual => "periodic_manual",
            Self::EventDriven => "event_driven",
            Self::OneTimeDesign => "one_time_design",
        }
    }
}

/// Calendar-aligned collection intervals: months, quarters, half years and years.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceInterval {
    Monthly,
    Quarterly,
    HalfYearly,
    Yearly,
}

impl EvidenceInterval {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Monthly => "monthly",
            Self::Quarterly => "quarterly",
            Self::HalfYearly => "half_yearly",
            Self::Yearly => "yearly",
        }
    }

    /// Days in the shortest period of this interval (February, a quarter starting in January,
    /// the first half of a common year, a common year).
    const fn shortest_period_days(self) -> i32 {
        match self {
            Self::Monthly => 28,
            Self::Quarterly => 90,
            Self::HalfYearly => 181,
            Self::Yearly => 365,
        }
    }
}

/// The evidence schedule fields of a control definition. All are absent on controls that
/// declare no schedule; such controls keep counting any evidence on their current revision.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceSchedule {
    evidence_cadence: Option<EvidenceCadence>,
    /// Required for periodic manual evidence, absent otherwise.
    evidence_interval: Option<EvidenceInterval>,
    /// Days after a period starts during which the previous period's evidence still keeps the
    /// control due soon rather than stale. Absent means no grace window.
    evidence_grace_days: Option<i32>,
    /// Operator asked for each period's evidence; the control owner when absent.
    evidence_assignee_member_id: Option<String>,
}

impl EvidenceSchedule {
    pub(super) fn validate(&self) -> Result<(), ApiFailure> {
        let periodic = self.evidence_cadence == Some(EvidenceCadence::PeriodicManual);
        if periodic != self.evidence_interval.is_some() {
            return Err(invalid());
        }
        if let Some(days) = self.evidence_grace_days {
            let Some(interval) = self.evidence_interval else {
                return Err(invalid());
            };
            if days < 0 {
                return Err(invalid());
            }
            if days >= interval.shortest_period_days() {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "evidence_grace_too_long",
                ));
            }
        }
        match &self.evidence_assignee_member_id {
            Some(member) if !periodic || !valid_id(member) => Err(invalid()),
            _ => Ok(()),
        }
    }

    /// A named assignee must be an operator of the workspace when the schedule is saved.
    pub(super) async fn require_assignee(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<(), ApiFailure> {
        match &self.evidence_assignee_member_id {
            Some(member) => {
                access::require_workspace_role(connection, workspace, member, Role::Operator).await
            }
            None => Ok(()),
        }
    }

    pub(super) fn cadence(&self) -> Option<&'static str> {
        self.evidence_cadence.map(EvidenceCadence::as_str)
    }

    pub(super) fn interval(&self) -> Option<&'static str> {
        self.evidence_interval.map(EvidenceInterval::as_str)
    }

    pub(super) fn grace_days(&self) -> Option<i32> {
        self.evidence_grace_days
    }

    pub(super) fn assignee(&self) -> Option<&str> {
        self.evidence_assignee_member_id.as_deref()
    }
}

/// How recent a control's evidence is, computed on the server against its clock.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FreshnessState {
    /// Evidence covers the current period (or, without a periodic schedule, exists and is valid).
    Current,
    /// The current period has no evidence yet, the previous period has, and the grace window is open.
    DueSoon,
    /// Evidence exists but none counts for the current period.
    Stale,
    /// No evidence on the current control revision.
    NeverProvided,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Freshness {
    pub(crate) state: FreshnessState,
    /// Due date while due soon; otherwise the date of the latest evidence. Null when never provided.
    #[schema(required = true)]
    pub(crate) date: Option<chrono::NaiveDate>,
}

/// SQL: a control's evidence records (manual records and linked check results) with the dates
/// they cover, the date the activity happened and whether the record is still valid on `day`.
/// `revision` limits them to one control revision; `None` reads every revision. A record counts
/// for a period when it is valid and `covers` overlaps the period: freshness and the period
/// list both apply that rule to these rows.
fn dated_evidence(workspace: &str, control: &str, revision: Option<&str>, day: &str) -> String {
    let on_revision = |table: &str| {
        revision.map_or_else(String::new, |revision| {
            format!(" AND {table}.control_revision={revision}")
        })
    };
    let (manual_revision, link_revision) = (on_revision("manual"), on_revision("link"));
    format!(
        "SELECT daterange(COALESCE(manual.covers_from,manual.evidence_on),
                          COALESCE(manual.covers_to,manual.evidence_on),'[]') AS covers,
                manual.evidence_on AS dated_on,
                manual.valid_until IS NULL OR manual.valid_until>={day} AS valid
         FROM control_manual_evidence manual
         WHERE (manual.workspace_id,manual.control_id)=({workspace},{control}){manual_revision}
         UNION ALL
         SELECT daterange((link.checked_at AT TIME ZONE 'UTC')::date,(link.checked_at AT TIME ZONE 'UTC')::date,'[]'),
                (link.checked_at AT TIME ZONE 'UTC')::date, TRUE
         FROM control_evidence_links link
         WHERE (link.workspace_id,link.control_id)=({workspace},{control}){link_revision}"
    )
}

/// SQL: a `LEFT JOIN LATERAL` yielding `freshness` (a [`FreshnessState`] value) and
/// `freshness_on` for the control revision named by the given column expressions, whose
/// definition document is `definition`. The current and previous periods are the latest two of
/// the control's schedule periods, so freshness and the period list share one cut. This is the
/// one rule for whether a control counts as evidenced: readiness, its counts and Needs
/// attention all read it.
pub(crate) fn freshness_join(
    workspace: &str,
    control: &str,
    revision: &str,
    definition: &str,
) -> String {
    let dated = dated_evidence(workspace, control, Some(revision), "schedule.day");
    format!(
        "LEFT JOIN LATERAL (
            SELECT CASE
                       WHEN evidence.latest IS NULL THEN 'never_provided'
                       WHEN NOT schedule.periodic THEN
                           CASE WHEN evidence.any_valid THEN 'current' ELSE 'stale' END
                       WHEN evidence.covers_current THEN 'current'
                       WHEN schedule.day < lower(period.current_period)+schedule.grace_days
                            AND evidence.covers_previous THEN 'due_soon'
                       ELSE 'stale'
                   END AS freshness,
                   CASE
                       WHEN evidence.latest IS NULL THEN NULL
                       WHEN schedule.periodic AND NOT COALESCE(evidence.covers_current,FALSE)
                            AND schedule.day < lower(period.current_period)+schedule.grace_days
                            AND evidence.covers_previous THEN lower(period.current_period)+schedule.grace_days
                       ELSE evidence.latest
                   END AS freshness_on
            FROM (
                SELECT COALESCE({definition}->>'evidenceCadence'='periodic_manual',FALSE) AS periodic,
                       COALESCE(({definition}->>'evidenceGraceDays')::integer,0) AS grace_days,
                       {TODAY_UTC} AS day
            ) schedule
            CROSS JOIN LATERAL (
                SELECT (array_agg(listed ORDER BY lower(listed) DESC))[1] AS current_period,
                       (array_agg(listed ORDER BY lower(listed) DESC))[2] AS previous_period
                FROM control_evidence_schedule_periods({workspace},{control},schedule.day) listed
                WHERE schedule.periodic
            ) period
            CROSS JOIN LATERAL (
                SELECT max(dated.dated_on) AS latest,
                       bool_or(dated.valid) AS any_valid,
                       bool_or(dated.valid AND dated.covers && period.current_period) AS covers_current,
                       bool_or(dated.valid AND dated.covers && period.previous_period) AS covers_previous
                FROM ({dated}) dated
            ) evidence
        ) freshness ON TRUE"
    )
}
