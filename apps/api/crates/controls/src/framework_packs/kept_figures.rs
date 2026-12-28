//! The framework figure of an audit that is over, kept as it was.
//!
//! An audit is judged on one moment ([`DECIDED_BEFORE`]). Nothing recorded later changes its figure, but
//! deleting what it rests on would take the figure away. So the figure is stored once that moment has
//! passed ([`keep_due`], every few minutes) and before evidence is deleted ([`keep_before_deletion`]),
//! and every surface shows the stored one from then on.
//!
//! Only a figure today's rules can still work out is stored: where the framework was not active then, or
//! something the figure rests on is already gone, the row says so and there is no figure.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{Connection, FromRow, PgConnection, PgPool, types::Json as DbJson};

use super::{
    Origin, PackPath,
    readiness::{self, EvidenceProgress, PackTarget, ReadinessFigure},
    recorded_pack,
};
use crate::{
    AppError,
    access::{Member, Role},
    config::DueSoonWindow,
    errors::database_unavailable,
};

/// SQL: the moment the engagement `e` is judged before: the end of its period once that is over, or
/// when it was closed if that came first. Null while it is open and its period runs.
pub(crate) const DECIDED_BEFORE: &str = "least(
    CASE WHEN e.period_until <= (statement_timestamp() AT TIME ZONE 'UTC')::date
         THEN e.period_until::timestamp AT TIME ZONE 'UTC' END,
    COALESCE(e.completed_at, e.revoked_at))";

/// How long after that moment [`keep_due`] stores the figure, so that a record another transaction was
/// still writing then is in it. A deletion does not wait for it.
const SETTLED_AFTER: &str = "interval '1 minute'";

/// The member id of the reads this module makes for itself. No member has it.
const SYSTEM_READER: &str = "system-kept-figures";

/// A stored figure, with the counts of its parts.
#[derive(FromRow)]
pub(crate) struct KeptFigure {
    pub(crate) figure: DbJson<ReadinessFigure>,
    pub(crate) parts: DbJson<EvidenceProgress>,
    pub(crate) kept_at: DateTime<Utc>,
}

/// The figure stored for the engagement when it was judged before `before` against pack `pack`.
pub(crate) async fn kept(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
    pack: i64,
    before: DateTime<Utc>,
) -> Result<Option<KeptFigure>, AppError> {
    sqlx::query_as(
        "SELECT figure, parts, kept_at FROM audit_engagement_figures
         WHERE workspace_id = $1 AND engagement_id = $2 AND pack_id = $3 AND decided_before = $4
           AND figure IS NOT NULL",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(pack)
    .bind(before)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

/// An audit engagement's framework figure.
pub struct AuditFigure {
    /// The UTC day it is judged on ([`readiness::FrameworkReadiness::judged_on`]).
    pub judged_on: NaiveDate,
    /// Whether something it rests on was deleted before it was stored: then there is no figure.
    pub results_deleted: bool,
    /// Whether the framework was active on that day: before, there is no figure.
    pub was_active: bool,
    pub figure: ReadinessFigure,
}

/// The figure of the engagement's framework: today's for an active framework while `before` is
/// `None`, else the stored one of that moment, also when the framework was switched off since, or the
/// one worked out now while none is stored.
#[allow(clippy::too_many_arguments)]
pub async fn of_audit(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    origin: Origin,
    framework: &str,
    edition: &str,
    window: Option<DueSoonWindow>,
    before: Option<DateTime<Utc>>,
) -> Result<Option<AuditFigure>, AppError> {
    let path = PackPath {
        origin,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
    };
    let Some(pack) = recorded_pack(connection, member, &path, false).await? else {
        return Ok(None);
    };
    if let Some(before) = before
        && let Some(kept) = kept(
            connection,
            &member.workspace_id,
            engagement,
            pack.id,
            before,
        )
        .await?
    {
        return Ok(Some(AuditFigure {
            judged_on: readiness::last_day(before),
            results_deleted: false,
            was_active: true,
            figure: kept.figure.0,
        }));
    }
    if before.is_none() && !pack.active {
        return Ok(None);
    }
    let report = readiness::compute(connection, member, pack.id, &path, window, before)
        .await?
        .report;
    Ok(Some(AuditFigure {
        judged_on: report.judged_on(),
        results_deleted: report.results_deleted(),
        was_active: report.was_active(),
        figure: report.figure().clone(),
    }))
}

/// An audit that is over and whose figure of that moment was not looked at yet.
#[derive(FromRow)]
struct Due {
    workspace_id: String,
    engagement_id: String,
    decided_before: DateTime<Utc>,
    pack_id: i64,
    #[sqlx(flatten)]
    path: DuePack,
}

#[derive(FromRow)]
struct DuePack {
    origin: Origin,
    framework: String,
    edition: String,
}

/// The audits that are over and have no figure stored for that moment; with `settled` only those over
/// for [`SETTLED_AFTER`].
async fn due(
    connection: &mut PgConnection,
    workspace: Option<&str>,
    settled: bool,
) -> Result<Vec<Due>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT e.workspace_id, e.id AS engagement_id, moment.at AS decided_before,
                p.id AS pack_id, p.origin, p.framework, p.edition
         FROM audit_engagements e
         JOIN framework_packs p ON (p.workspace_id, p.id) = (e.workspace_id, e.framework_pack_id)
         CROSS JOIN LATERAL (SELECT {DECIDED_BEFORE} AS at) moment
         WHERE ($1::text IS NULL OR e.workspace_id = $1)
           AND moment.at <= statement_timestamp()
           AND (NOT $2 OR moment.at < statement_timestamp() - {SETTLED_AFTER})
           AND NOT EXISTS (
               SELECT 1 FROM audit_engagement_figures stored
               WHERE (stored.workspace_id, stored.engagement_id) = (e.workspace_id, e.id)
                 AND (stored.pack_id, stored.decided_before) = (p.id, moment.at))
         ORDER BY e.workspace_id, e.id"
    )))
    .bind(workspace)
    .bind(settled)
    .fetch_all(connection)
    .await
}

/// Works out the figure of `audit` and stores it, or that there is none.
async fn keep(
    connection: &mut PgConnection,
    audit: &Due,
    window: Option<DueSoonWindow>,
) -> Result<(), AppError> {
    let reader = Member::new(&audit.workspace_id, SYSTEM_READER, Role::Operator, &[]);
    let path = PackPath {
        origin: audit.path.origin,
        framework: audit.path.framework.clone(),
        edition: audit.path.edition.clone(),
    };
    let target = [PackTarget {
        id: audit.pack_id,
        path: &path,
    }];
    let report = readiness::compute_many(
        connection,
        &reader,
        &target,
        window,
        Some(audit.decided_before),
    )
    .await?
    .remove(&audit.pack_id)
    .map(|judged| judged.report)
    .filter(|report| report.was_active() && !report.results_deleted());
    sqlx::query(
        "INSERT INTO audit_engagement_figures
             (workspace_id, engagement_id, pack_id, decided_before, figure, parts)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, engagement_id) DO UPDATE
         SET pack_id = EXCLUDED.pack_id, decided_before = EXCLUDED.decided_before,
             figure = EXCLUDED.figure, parts = EXCLUDED.parts, kept_at = EXCLUDED.kept_at
         WHERE (audit_engagement_figures.pack_id, audit_engagement_figures.decided_before)
               IS DISTINCT FROM (EXCLUDED.pack_id, EXCLUDED.decided_before)",
    )
    .bind(&audit.workspace_id)
    .bind(&audit.engagement_id)
    .bind(audit.pack_id)
    .bind(audit.decided_before)
    .bind(report.as_ref().map(|report| DbJson(report.figure())))
    .bind(
        report
            .as_ref()
            .map(|report| DbJson(report.evidence_progress())),
    )
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

fn not_kept(audit: &Due, error: &AppError) {
    tracing::warn!(
        workspace = %audit.workspace_id,
        engagement = %audit.engagement_id,
        code = error.code().as_str(),
        "The figure of an audit that is over could not be stored; it is tried again"
    );
}

/// Stores the figure of every audit that is over and has none stored for that moment, in one
/// workspace when it is given. Each is read from one snapshot, so a deletion under way is wholly in it or
/// not at all.
pub async fn keep_due(
    pool: &PgPool,
    workspace: Option<&str>,
    window: Option<DueSoonWindow>,
) -> Result<(), sqlx::Error> {
    let audits = due(&mut *pool.acquire().await?, workspace, true).await?;
    for audit in audits {
        let mut tx = pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;
        match keep(&mut tx, &audit, window).await {
            Ok(()) => tx.commit().await?,
            Err(error) => {
                not_kept(&audit, &error);
                tx.rollback().await?;
            }
        }
    }
    Ok(())
}

/// [`keep_due`] in the transaction of a retention run or an erasure, which holds the evidence lifecycle
/// locks and is about to delete. Also an audit that ended a moment ago is stored now, since waiting would
/// lose it. Returns whether every figure is stored: if not, what a figure rests on must not be deleted,
/// except by an erasure a person has a right to.
pub async fn keep_before_deletion(
    connection: &mut PgConnection,
    workspace: &str,
    window: Option<DueSoonWindow>,
) -> Result<bool, AppError> {
    let mut kept_all = true;
    for audit in over(connection, workspace).await? {
        let mut step = connection.begin().await.map_err(database_unavailable)?;
        match keep(&mut step, &audit, window).await {
            Ok(()) => step.commit().await.map_err(database_unavailable)?,
            Err(error) => {
                not_kept(&audit, &error);
                kept_all = false;
                step.rollback().await.map_err(database_unavailable)?;
            }
        }
    }
    Ok(kept_all)
}

/// The id of an audit that is over and whose figure cannot be stored: storing it is tried here and taken
/// back. An audit that only waits for the next pass is none.
pub async fn cannot_be_kept(
    connection: &mut PgConnection,
    workspace: &str,
    window: Option<DueSoonWindow>,
) -> Result<Option<String>, AppError> {
    for audit in over(connection, workspace).await? {
        let mut step = connection.begin().await.map_err(database_unavailable)?;
        let tried = keep(&mut step, &audit, window).await;
        step.rollback().await.map_err(database_unavailable)?;
        if tried.is_err() {
            return Ok(Some(audit.engagement_id));
        }
    }
    Ok(None)
}

/// Whether an audit's period ended while the deletion ran, after its figures were stored: midnight
/// passed. (Closing an audit waits for the deletion.) What was deleted counted until then.
pub async fn ended_during_deletion(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, AppError> {
    Ok(!over(connection, workspace).await?.is_empty())
}

async fn over(connection: &mut PgConnection, workspace: &str) -> Result<Vec<Due>, AppError> {
    due(connection, Some(workspace), false)
        .await
        .map_err(database_unavailable)
}
