//! The public EPSS scores, kept once for the whole installation: how likely each CVE is to be
//! exploited in the next 30 days, compared with the CVE IDs each recorded vulnerability names.
//!
//! The server ships with a copy of the scores and, where [`super::exploited::SETTING`] allows it,
//! reads the whole of the newest file once a day from the publisher's repository. Nothing about
//! the installation goes with that request: no CVE is asked about, the comparison happens in the
//! database. A score never changes a recorded severity or due date.

use std::{collections::HashSet, io::Read};

use chrono::{DateTime, Datelike, Days, NaiveDate, Utc};
use flate2::read::GzDecoder;
use open_compliance_connectors::http_support::{build_hardened_client, read_bounded_body};
use open_compliance_core::installation_identity;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool};
use utoipa::ToSchema;

use super::exploited::{
    OLD_AFTER_DAYS, Origin, READ_AGAIN_SECONDS, READ_TIMEOUT, RETRY_SECONDS,
    SMALLEST_SHARE_PERCENT, TICK, is_cve_id,
};
use crate::{AppError, errors};

/// The publisher's repository, which holds one file a day under the year.
const SOURCE: &str = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main";

/// The scores that come with this release, written by `scripts/update-vulnerability-lists.mjs`.
const SHIPPED: &[u8] = include_bytes!("../../data/exploit-likelihoods.csv.gz");

/// The most of the packed file that is read: about five times its size at the end of 2026.
const MAX_PACKED_BYTES: usize = 16 * 1024 * 1024;

/// The most that the file may unpack to: about five times its size at the end of 2026.
const MAX_UNPACKED_BYTES: u64 = 64 * 1024 * 1024;

/// How many days back a file is looked for. The file of a day appears in its afternoon (UTC).
const DAYS_BACK: u64 = 3;

/// SQL expression: the highest score of the CVEs that `v` names; null when none has one.
pub(super) const PROBABILITY_SQL: &str = "(SELECT max(scored.probability) FROM exploit_likelihoods scored WHERE scored.cve_id = ANY (v.cve_ids))";

/// SQL JSONB of the CVE of `v` with the highest score; null when none has one.
pub(super) const LIKELIHOOD_SQL: &str = "(SELECT jsonb_build_object('cveId', scored.cve_id, 'probability', scored.probability, 'scoredAt', list.scored_at, 'scoredCves', count(*) OVER ()) FROM exploit_likelihoods scored CROSS JOIN exploit_likelihood_list list WHERE scored.cve_id = ANY (v.cve_ids) ORDER BY scored.probability DESC, scored.cve_id LIMIT 1)";

/// The EPSS score of a CVE.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExploitLikelihood {
    pub cve_id: String,
    /// The estimated chance, from 0 to 1, that it is exploited in the 30 days after `scoredAt`.
    pub probability: f64,
    pub scored_at: DateTime<Utc>,
    /// How many of the vulnerability's CVEs have a score. The others are not known to be less likely.
    pub scored_cves: u32,
}

/// Which EPSS scores the register is compared with.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LikelihoodList {
    /// When they were computed; null when this server has none, and nothing was compared.
    #[schema(required = true)]
    pub scored_at: Option<DateTime<Utc>>,
    /// They are over two weeks old, so newer CVEs have none and others may have changed.
    pub is_old: bool,
}

pub(super) async fn read_list(connection: &mut PgConnection) -> Result<LikelihoodList, AppError> {
    sqlx::query_as(
        "SELECT scored_at,
                coalesce(scored_at < statement_timestamp() - make_interval(days => $1), true) AS is_old
         FROM exploit_likelihood_list",
    )
    .bind(OLD_AFTER_DAYS)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The scores of one day.
pub struct Scores {
    scored_at: DateTime<Utc>,
    cve_ids: Vec<String>,
    probabilities: Vec<f64>,
}

impl Scores {
    /// Reads a packed file as it is published: a line with the date, the column names, then a CVE
    /// and its score a line, with or without its percentile. One that is cut short, names a CVE
    /// twice or holds anything else is refused whole.
    pub fn parse(packed: &[u8]) -> Option<Self> {
        let mut text = String::new();
        let read = GzDecoder::new(packed)
            .take(MAX_UNPACKED_BYTES)
            .read_to_string(&mut text)
            .ok()?;
        if read as u64 == MAX_UNPACKED_BYTES {
            return None;
        }
        let mut lines = text.lines();
        let scored_at = scored_at(lines.next()?)?;
        if scored_at > Utc::now() + chrono::Duration::days(1)
            || !lines.next()?.starts_with("cve,epss")
        {
            return None;
        }
        let mut cve_ids = Vec::new();
        let mut probabilities = Vec::new();
        for line in lines {
            let mut cells = line.split(',');
            let cve_id = cells.next().filter(|value| is_cve_id(value))?;
            let probability: f64 = cells.next()?.parse().ok()?;
            if !(0.0..=1.0).contains(&probability) {
                return None;
            }
            cve_ids.push(cve_id.to_owned());
            probabilities.push(probability);
        }
        let distinct: HashSet<&str> = cve_ids.iter().map(String::as_str).collect();
        (!cve_ids.is_empty() && distinct.len() == cve_ids.len()).then_some(Self {
            scored_at,
            cve_ids,
            probabilities,
        })
    }
}

/// The date in the first line, `#model_version:v2026.06.15,score_date:2026-12-25T12:00:20Z`.
fn scored_at(line: &str) -> Option<DateTime<Utc>> {
    let (_, date) = line.strip_prefix('#')?.split_once("score_date:")?;
    date.trim().parse().ok()
}

/// Puts `scores` in the place of the stored ones, unless those are as new. False when a file read
/// online is refused because it is far smaller than the stored one.
pub async fn store(
    connection: &mut PgConnection,
    scores: &Scores,
    origin: Origin,
) -> Result<bool, sqlx::Error> {
    // The lock on the one row lets one file be stored at a time.
    let scored_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT scored_at FROM exploit_likelihood_list FOR UPDATE")
            .fetch_one(&mut *connection)
            .await?;
    if scored_at.is_some_and(|stored| stored >= scores.scored_at) {
        return Ok(true);
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM exploit_likelihoods")
        .fetch_one(&mut *connection)
        .await?;
    let stored = usize::try_from(stored).unwrap_or_default();
    let offered = scores.cve_ids.len();
    if origin == Origin::Online && offered * 100 < stored * SMALLEST_SHARE_PERCENT {
        tracing::warn!(
            stored,
            offered,
            "Refused EPSS scores that are far fewer than the stored ones"
        );
        return Ok(false);
    }
    sqlx::query("UPDATE exploit_likelihood_list SET scored_at = $1")
        .bind(scores.scored_at)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "DELETE FROM exploit_likelihoods stored
         WHERE NOT EXISTS (SELECT 1 FROM unnest($1::text[]) offered (cve_id)
                           WHERE offered.cve_id = stored.cve_id)",
    )
    .bind(&scores.cve_ids)
    .execute(&mut *connection)
    .await?;
    // Most scores stay the same from day to day, and those rows are left alone.
    sqlx::query(
        "INSERT INTO exploit_likelihoods (cve_id, probability)
         SELECT cve_id, probability
         FROM unnest($1::text[], $2::double precision[]) offered (cve_id, probability)
         ON CONFLICT (cve_id) DO UPDATE SET probability = EXCLUDED.probability
         WHERE exploit_likelihoods.probability <> EXCLUDED.probability",
    )
    .bind(&scores.cve_ids)
    .bind(&scores.probabilities)
    .execute(&mut *connection)
    .await?;
    Ok(true)
}

/// The scores this release ships with; none when their file is damaged.
pub fn shipped() -> Option<Scores> {
    Scores::parse(SHIPPED)
}

/// Stores the scores this release ships with when they are newer, then, where `reads_online`,
/// looks for newer ones once a day.
pub async fn run(pool: PgPool, reads_online: bool) {
    if let Err(error) = store_shipped(&pool).await {
        tracing::warn!(%error, "The shipped EPSS scores were not stored");
    }
    if !reads_online {
        return;
    }
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(error) = read_when_due(&pool).await {
            tracing::warn!(%error, "The EPSS scores were not stored");
        }
    }
}

async fn store_shipped(pool: &PgPool) -> Result<(), sqlx::Error> {
    // Unpacking takes a moment of a processor, which the requests keep.
    let Some(scores) = tokio::task::spawn_blocking(shipped).await.ok().flatten() else {
        tracing::error!("The shipped EPSS scores are not readable");
        return Ok(());
    };
    let mut tx = pool.begin().await?;
    store(&mut tx, &scores, Origin::Release).await?;
    tx.commit().await
}

async fn read_when_due(pool: &PgPool) -> Result<(), sqlx::Error> {
    // A restored or drill copy contacts nobody.
    let mut tx = pool.begin().await?;
    if installation_identity::is_paused_held(&mut tx).await? {
        return Ok(());
    }
    let due: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "UPDATE exploit_likelihood_list
         SET next_check_at = statement_timestamp() + make_interval(secs => $1)
         WHERE next_check_at <= statement_timestamp()
         RETURNING scored_at",
    )
    .bind(RETRY_SECONDS)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(stored) = due else {
        return Ok(());
    };
    let Some(scores) = fetch_newer(stored.map(|at| at.date_naive())).await else {
        tracing::info!("Found no newer EPSS scores");
        return Ok(());
    };
    let mut tx = pool.begin().await?;
    if !store(&mut tx, &scores, Origin::Online).await? {
        return Ok(());
    }
    sqlx::query(
        "UPDATE exploit_likelihood_list
         SET next_check_at = statement_timestamp() + make_interval(secs => $1)",
    )
    .bind(READ_AGAIN_SECONDS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// The newest file of the last days that is newer than `stored`.
async fn fetch_newer(stored: Option<NaiveDate>) -> Option<Scores> {
    let client = build_hardened_client(true, READ_TIMEOUT).ok()?;
    let today = Utc::now().date_naive();
    for back in 0..=DAYS_BACK {
        let day = today.checked_sub_days(Days::new(back))?;
        if stored.is_some_and(|stored| stored >= day) {
            return None;
        }
        let response = client.get(source_url(day)).send().await.ok()?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            continue;
        }
        if !response.status().is_success() {
            return None;
        }
        let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
        let body = read_bounded_body(response, deadline, MAX_PACKED_BYTES)
            .await
            .ok()?;
        return tokio::task::spawn_blocking(move || Scores::parse(&body))
            .await
            .ok()?;
    }
    None
}

fn source_url(day: NaiveDate) -> String {
    format!("{SOURCE}/{}/epss_scores-{day}.csv.gz", day.year())
}
