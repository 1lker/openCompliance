//! Reads and writes of HIPAA security risk assessments. Every write locks the assessment row
//! first, so answers, completion and new versions of one assessment happen one after another.

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgConnection};

use super::{
    AnswerHipaaSafeguard, Assessment, AssessmentSummary, CreateHipaaSraAssessment,
    LinkHipaaThreatRisk, RateHipaaThreat, SafeguardAnswer, StartHipaaSraVersion, ThreatRating,
    VersionSummary, catalogue,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    errors::{conflict, database_input, database_unavailable, invalid, invalid_code, not_found},
    limits,
    people::{PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};
use open_compliance_core::csv_export::CsvSeparator;

const ASSESSMENT_CREATED: &str = "hipaa_sra_assessment_created";
const VERSION_COMPLETED: &str = "hipaa_sra_version_completed";
const VERSION_STARTED: &str = "hipaa_sra_version_started";
const RISK_LINKED: &str = "hipaa_sra_risk_linked";
const EXPORTED: &str = "hipaa_sra_exported";

/// A version `v`'s summary. `$2` binds the catalogue's safeguard references and `$3` its threat
/// keys, so only what the catalogue still lists is counted; `ratings` comes from `ratings_join!`.
macro_rules! version_fields {
    () => {
        concat!(
            "v.version, CASE WHEN v.completed_at IS NULL THEN 'open' ELSE 'completed' END AS state,
             v.opened_at, ",
            person_sql!("v.workspace_id", "v.opened_by_member_id"),
            " AS opened_by, v.completed_at, ",
            person_sql!("v.workspace_id", "v.completed_by_member_id"),
            " AS completed_by,
             (SELECT count(*) FROM hipaa_sra_safeguard_answers answer
              WHERE (answer.workspace_id, answer.assessment_id, answer.version)
                  = (v.workspace_id, v.assessment_id, v.version)
                AND answer.safeguard_id = ANY($2)) AS safeguards_answered,
             cardinality($2::text[])::bigint AS safeguards_total,
             cardinality($3::text[])::bigint AS threats_total,
             ratings.rated AS threats_rated, ratings.applicable AS threats_applicable,
             ratings.high AS high_risks, ratings.linked AS linked_risks"
        )
    };
}

/// A threat is high as the risk register bands a risk: high when its likelihood or its impact
/// score bands high (`risk_score_level`, the register's own score-to-band function).
macro_rules! ratings_join {
    () => {
        "CROSS JOIN LATERAL (
             SELECT count(*) AS rated,
                    count(*) FILTER (WHERE rating.applicable) AS applicable,
                    count(*) FILTER (
                        WHERE rating.applicable
                          AND (risk_score_level(rating.likelihood) = 'high'
                               OR risk_score_level(rating.impact) = 'high')
                    ) AS high,
                    count(*) FILTER (WHERE rating.risk_id IS NOT NULL) AS linked
             FROM hipaa_sra_threat_ratings rating
             WHERE (rating.workspace_id, rating.assessment_id, rating.version)
                 = (v.workspace_id, v.assessment_id, v.version)
               AND rating.threat_key = ANY($3)
         ) ratings"
    };
}

const LIST: &str = concat!(
    "SELECT a.id::text AS id, a.title, a.created_at, ",
    person_sql!("a.workspace_id", "a.created_by_member_id"),
    " AS created_by, ",
    version_fields!(),
    " FROM hipaa_sra_assessments a
     JOIN LATERAL (
         SELECT * FROM hipaa_sra_versions newest
         WHERE (newest.workspace_id, newest.assessment_id) = (a.workspace_id, a.id)
         ORDER BY newest.version DESC LIMIT 1
     ) v ON TRUE ",
    ratings_join!(),
    " WHERE a.workspace_id = $1
     ORDER BY a.id DESC"
);

const HEAD: &str = concat!(
    "SELECT a.id::text AS id, a.title, a.created_at, ",
    person_sql!("a.workspace_id", "a.created_by_member_id"),
    " AS created_by
     FROM hipaa_sra_assessments a
     WHERE a.workspace_id = $1 AND a.id = $2"
);

const VERSIONS: &str = concat!(
    "SELECT ",
    version_fields!(),
    " FROM hipaa_sra_versions v ",
    ratings_join!(),
    " WHERE v.workspace_id = $1 AND v.assessment_id = $4
     ORDER BY v.version DESC"
);

/// `$5` narrows the answers to one safeguard.
const ANSWERS: &str = concat!(
    "SELECT answer.safeguard_id, answer.status, answer.note, answer.answered_at, ",
    person_sql!("answer.workspace_id", "answer.answered_by_member_id"),
    " AS answered_by
     FROM hipaa_sra_safeguard_answers answer
     WHERE answer.workspace_id = $1 AND answer.assessment_id = $2 AND answer.version = $3
       AND answer.safeguard_id = ANY($4) AND ($5::text IS NULL OR answer.safeguard_id = $5)
     ORDER BY array_position($4, answer.safeguard_id)"
);

/// `$5` narrows the ratings to one threat.
const RATINGS: &str = concat!(
    "SELECT rating.threat_key, rating.applicable, rating.likelihood, rating.impact, rating.note,
            rating.risk_id::text AS risk_id, rating.rated_at, ",
    person_sql!("rating.workspace_id", "rating.rated_by_member_id"),
    " AS rated_by
     FROM hipaa_sra_threat_ratings rating
     WHERE rating.workspace_id = $1 AND rating.assessment_id = $2 AND rating.version = $3
       AND rating.threat_key = ANY($4) AND ($5::text IS NULL OR rating.threat_key = $5)
     ORDER BY array_position($4, rating.threat_key)"
);

#[derive(FromRow)]
struct Head {
    id: String,
    title: String,
    created_at: DateTime<Utc>,
    #[sqlx(json)]
    created_by: PersonRef,
}

pub(super) async fn list(
    db: &mut PgConnection,
    member: &Member,
) -> Result<Vec<AssessmentSummary>, AppError> {
    let catalogue = catalogue::shipped()?;
    sqlx::query_as(LIST)
        .bind(&member.workspace_id)
        .bind(catalogue.safeguard_ids())
        .bind(catalogue.threat_keys())
        .fetch_all(db)
        .await
        .map_err(database_unavailable)
}

/// The assessment at `version`, or at its newest version; another workspace's reads as missing.
pub(super) async fn read(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    version: Option<i32>,
) -> Result<Assessment, AppError> {
    let catalogue = catalogue::shipped()?;
    let head = sqlx::query_as::<_, Head>(HEAD)
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(&mut *db)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
    let versions = sqlx::query_as::<_, VersionSummary>(VERSIONS)
        .bind(&member.workspace_id)
        .bind(catalogue.safeguard_ids())
        .bind(catalogue.threat_keys())
        .bind(id)
        .fetch_all(&mut *db)
        .await
        .map_err(database_unavailable)?;
    let selected = match version {
        None => versions.first(),
        Some(number) => versions.iter().find(|summary| summary.version == number),
    }
    .cloned()
    .ok_or_else(not_found)?;
    let safeguards = answers(db, member, id, selected.version, None).await?;
    let threats = ratings(db, member, id, selected.version, None).await?;
    Ok(Assessment {
        id: head.id,
        title: head.title,
        created_at: head.created_at,
        created_by: head.created_by,
        versions,
        version: selected,
        safeguards,
        threats,
    })
}

async fn answers(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    version: i32,
    safeguard: Option<&str>,
) -> Result<Vec<SafeguardAnswer>, AppError> {
    sqlx::query_as(ANSWERS)
        .bind(&member.workspace_id)
        .bind(id)
        .bind(version)
        .bind(catalogue::shipped()?.safeguard_ids())
        .bind(safeguard)
        .fetch_all(db)
        .await
        .map_err(database_unavailable)
}

async fn ratings(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    version: i32,
    threat: Option<&str>,
) -> Result<Vec<ThreatRating>, AppError> {
    sqlx::query_as(RATINGS)
        .bind(&member.workspace_id)
        .bind(id)
        .bind(version)
        .bind(catalogue::shipped()?.threat_keys())
        .bind(threat)
        .fetch_all(db)
        .await
        .map_err(database_unavailable)
}

/// Creates the assessment with version 1 open, or replays the request that created it.
pub(super) async fn create(
    db: &mut PgConnection,
    member: &Member,
    input: &CreateHipaaSraAssessment,
) -> Result<(bool, Assessment), AppError> {
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    let created: Option<i64> = sqlx::query_scalar(
        "INSERT INTO hipaa_sra_assessments (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&title)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_input)?;
    let id = if let Some(id) = created {
        sqlx::query(
            "INSERT INTO hipaa_sra_versions (workspace_id, assessment_id, version, opened_by_member_id)
             VALUES ($1, $2, 1, $3)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&member.member_id)
        .execute(&mut *db)
        .await
        .map_err(database_input)?;
        record(db, member, ASSESSMENT_CREATED, id).await?;
        id
    } else {
        let (id, original): (i64, String) = sqlx::query_as(
            "SELECT id, title FROM hipaa_sra_assessments
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_one(&mut *db)
        .await
        .map_err(database_unavailable)?;
        if original != title {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        id
    };
    Ok((created.is_some(), read(db, member, id, None).await?))
}

/// Locks the assessment against every other write and reads its newest version and whether it
/// is completed. Another workspace's assessment reads as missing.
async fn lock_newest(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(i32, bool), AppError> {
    let locked: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM hipaa_sra_assessments WHERE workspace_id = $1 AND id = $2
         FOR NO KEY UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_unavailable)?;
    if locked.is_none() {
        return Err(not_found());
    }
    sqlx::query_as(
        "SELECT version, completed_at IS NOT NULL FROM hipaa_sra_versions
         WHERE workspace_id = $1 AND assessment_id = $2
         ORDER BY version DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(db)
    .await
    .map_err(database_unavailable)
}

/// The newest version, locked for a change; a completed one refuses every change.
async fn open_version(db: &mut PgConnection, member: &Member, id: i64) -> Result<i32, AppError> {
    match lock_newest(db, member, id).await? {
        (_, true) => Err(conflict(ErrorCode::AssessmentVersionCompleted)),
        (version, false) => Ok(version),
    }
}

/// Trims a note that may be empty: at most 2,000 characters, no control characters but line
/// breaks and tabs.
fn note(value: &str) -> Result<String, AppError> {
    let value = value.trim();
    if value.chars().count() > limits::TEXT_MAX
        || value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

fn on_scale(score: Option<i16>) -> bool {
    score.is_none_or(|score| (1..=catalogue::SCALE_MAX).contains(&score))
}

/// Refuses a write over an answer or rating the member has not read. The caller holds the lock of the
/// assessment's newest version, so `saved` cannot change before the write.
fn require_version_read(
    expected: Option<Option<DateTime<Utc>>>,
    saved: Option<DateTime<Utc>>,
) -> Result<(), AppError> {
    let expected = expected.ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    if expected == saved {
        Ok(())
    } else {
        Err(conflict(ErrorCode::RevisionChanged))
    }
}

pub(super) async fn answer(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    safeguard: &str,
    input: &AnswerHipaaSafeguard,
) -> Result<SafeguardAnswer, AppError> {
    let note = note(&input.note)?;
    if catalogue::shipped()?.safeguard(safeguard).is_none() {
        return Err(not_found());
    }
    let version = open_version(db, member, id).await?;
    let saved = answers(db, member, id, version, Some(safeguard))
        .await?
        .pop();
    require_version_read(
        input.expected_updated_at,
        saved.map(|answer| answer.answered_at),
    )?;
    sqlx::query(
        "INSERT INTO hipaa_sra_safeguard_answers
             (workspace_id, assessment_id, version, safeguard_id, status, note, answered_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, assessment_id, version, safeguard_id) DO UPDATE
         SET status = EXCLUDED.status, note = EXCLUDED.note, answered_at = statement_timestamp(),
             answered_by_member_id = EXCLUDED.answered_by_member_id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(version)
    .bind(safeguard)
    .bind(input.status)
    .bind(note)
    .bind(&member.member_id)
    .execute(&mut *db)
    .await
    .map_err(database_input)?;
    answers(db, member, id, version, Some(safeguard))
        .await?
        .pop()
        .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))
}

pub(super) async fn rate(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    threat: &str,
    input: &RateHipaaThreat,
) -> Result<ThreatRating, AppError> {
    let scored = input.likelihood.is_some() && input.impact.is_some();
    if !on_scale(input.likelihood) || !on_scale(input.impact) || (input.applicable && !scored) {
        return Err(invalid());
    }
    let note = note(&input.note)?;
    if catalogue::shipped()?.threat(threat).is_none() {
        return Err(not_found());
    }
    let version = open_version(db, member, id).await?;
    let saved = ratings(db, member, id, version, Some(threat)).await?.pop();
    require_version_read(
        input.expected_updated_at,
        saved.map(|rating| rating.rated_at),
    )?;
    sqlx::query(
        "INSERT INTO hipaa_sra_threat_ratings
             (workspace_id, assessment_id, version, threat_key, applicable, likelihood, impact, note,
              rated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (workspace_id, assessment_id, version, threat_key) DO UPDATE
         SET applicable = EXCLUDED.applicable, likelihood = EXCLUDED.likelihood,
             impact = EXCLUDED.impact, note = EXCLUDED.note, rated_at = statement_timestamp(),
             rated_by_member_id = EXCLUDED.rated_by_member_id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(version)
    .bind(threat)
    .bind(input.applicable)
    .bind(input.likelihood)
    .bind(input.impact)
    .bind(note)
    .bind(&member.member_id)
    .execute(&mut *db)
    .await
    .map_err(database_input)?;
    rating(db, member, id, version, threat).await
}

async fn rating(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    version: i32,
    threat: &str,
) -> Result<ThreatRating, AppError> {
    ratings(db, member, id, version, Some(threat))
        .await?
        .pop()
        .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))
}

/// Links an applicable threat to a risk of the same workspace's register, which it only reads. A threat that
/// already has another risk keeps it, so the second of two people who add it at once cannot replace the first's.
pub(super) async fn link(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    threat: &str,
    input: &LinkHipaaThreatRisk,
) -> Result<ThreatRating, AppError> {
    let risk = positive_id(&input.risk_id)?;
    if catalogue::shipped()?.threat(threat).is_none() {
        return Err(not_found());
    }
    let version = open_version(db, member, id).await?;
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM program_risks WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(&member.workspace_id)
    .bind(risk)
    .fetch_one(&mut *db)
    .await
    .map_err(database_unavailable)?;
    if !known {
        return Err(not_found());
    }
    let linked: Option<String> = sqlx::query_scalar(
        "UPDATE hipaa_sra_threat_ratings SET risk_id = $5
         WHERE workspace_id = $1 AND assessment_id = $2 AND version = $3 AND threat_key = $4
           AND applicable AND (risk_id IS NULL OR risk_id = $5)
         RETURNING threat_key",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(version)
    .bind(threat)
    .bind(risk)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_input)?;
    if linked.is_none() {
        let applicable = ratings(db, member, id, version, Some(threat))
            .await?
            .pop()
            .is_some_and(|rating| rating.applicable);
        return Err(conflict(if applicable {
            ErrorCode::ThreatAlreadyLinked
        } else {
            ErrorCode::ThreatNotApplicable
        }));
    }
    record(db, member, RISK_LINKED, id).await?;
    rating(db, member, id, version, threat).await
}

/// Completes the newest version, whatever it still leaves unanswered.
pub(super) async fn complete(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Assessment, AppError> {
    let version = open_version(db, member, id).await?;
    sqlx::query(
        "UPDATE hipaa_sra_versions
         SET completed_at = statement_timestamp(), completed_by_member_id = $4
         WHERE workspace_id = $1 AND assessment_id = $2 AND version = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(version)
    .bind(&member.member_id)
    .execute(&mut *db)
    .await
    .map_err(database_input)?;
    record(db, member, VERSION_COMPLETED, id).await?;
    read(db, member, id, None).await
}

/// Opens the version after a completed one with a copy of its answers and ratings, or replays
/// the request that opened it.
pub(super) async fn start_version(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    input: &StartHipaaSraVersion,
) -> Result<(bool, Assessment), AppError> {
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let (newest, completed) = lock_newest(db, member, id).await?;
    let replay: Option<(i64, i32)> = sqlx::query_as(
        "SELECT assessment_id, version FROM hipaa_sra_versions
         WHERE workspace_id = $1 AND opened_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_unavailable)?;
    match replay {
        Some((assessment, version)) if assessment == id => {
            return Ok((false, read(db, member, id, Some(version)).await?));
        }
        Some(_) => return Err(conflict(ErrorCode::RequestIdReused)),
        None => {}
    }
    if !completed {
        return Err(conflict(ErrorCode::AssessmentVersionOpen));
    }
    let next = newest
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    sqlx::query(
        "INSERT INTO hipaa_sra_versions
             (workspace_id, assessment_id, version, opened_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(next)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *db)
    .await
    .map_err(database_input)?;
    sqlx::query(
        "INSERT INTO hipaa_sra_safeguard_answers
             (workspace_id, assessment_id, version, safeguard_id, status, note, answered_at,
              answered_by_member_id)
         SELECT workspace_id, assessment_id, $3, safeguard_id, status, note, answered_at,
                answered_by_member_id
         FROM hipaa_sra_safeguard_answers
         WHERE workspace_id = $1 AND assessment_id = $2 AND version = $4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(next)
    .bind(newest)
    .execute(&mut *db)
    .await
    .map_err(database_unavailable)?;
    sqlx::query(
        "INSERT INTO hipaa_sra_threat_ratings
             (workspace_id, assessment_id, version, threat_key, applicable, likelihood, impact, note,
              risk_id, rated_at, rated_by_member_id)
         SELECT workspace_id, assessment_id, $3, threat_key, applicable, likelihood, impact, note,
                risk_id, rated_at, rated_by_member_id
         FROM hipaa_sra_threat_ratings
         WHERE workspace_id = $1 AND assessment_id = $2 AND version = $4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(next)
    .bind(newest)
    .execute(&mut *db)
    .await
    .map_err(database_unavailable)?;
    record(db, member, VERSION_STARTED, id).await?;
    Ok((true, read(db, member, id, None).await?))
}

/// The CSV of one version and its file name; the download is recorded.
pub(super) async fn export(
    db: &mut PgConnection,
    member: &Member,
    id: i64,
    version: i32,
    separator: CsvSeparator,
) -> Result<(String, Vec<u8>), AppError> {
    let assessment = read(db, member, id, Some(version)).await?;
    let bytes = super::export::render(catalogue::shipped()?, &assessment, separator);
    record(db, member, EXPORTED, id).await?;
    Ok((
        format!("hipaa-security-risk-assessment-{id}-v{version}.csv"),
        bytes,
    ))
}

async fn record(
    db: &mut PgConnection,
    member: &Member,
    kind: &str,
    assessment: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(assessment.to_string())
    .execute(db)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}
