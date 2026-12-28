//! Finds what was given as evidence since the pre-check was turned on, and writes one note for
//! each. It runs apart from every request, so an upload neither waits for it nor fails with it.

use std::time::Duration;

use chrono::{DateTime, Days, NaiveDate, Utc};
use futures_util::{StreamExt, stream::FuturesUnordered};
use open_compliance_core::{evidence_store::EvidenceStore, installation_identity};
use sqlx::{FromRow, types::Json};

use super::{
    ASKS, CHECKS_PER_DAY, IS_DUE, ITEM_OF_ASK, LEASE_MINUTES, RETRY_MINUTES, TRIES_MAX, judge, text,
};
use crate::{
    AppError, AppState,
    ai_drafting::{self, PrecheckModel},
    errors::database_unavailable,
};

/// How often the server looks for new evidence.
const POLL: Duration = Duration::from_secs(15);
/// The longest one model call may take. With the file's own time limit it fits the lease.
const MODEL_TIMEOUT: Duration = Duration::from_secs(120);
/// Workspaces whose files are read at the same time.
const WORKSPACES_AT_ONCE: usize = 4;

#[derive(FromRow)]
struct Claimed {
    workspace_id: String,
    id: i64,
    started_at: DateTime<Utc>,
    asked_at: DateTime<Utc>,
    is_restricted: bool,
    content_digest: String,
    content_type: String,
    file_name: String,
    document_title: String,
    control_title: String,
    control_objective: String,
    item_name: Option<String>,
    item_description: Option<String>,
    prompt: Option<String>,
    covers_from: Option<NaiveDate>,
    covers_to: Option<NaiveDate>,
}

/// How a check ended.
enum Ended {
    Done(Option<String>, Vec<judge::Finding>),
    NotSent,
    /// Without a result, and the model that was asked, if one was.
    Failed(Option<String>),
    /// The pre-check was turned off, the file deleted or the installation paused, while it was read.
    Withdrawn,
}

/// Looks for new files every [`POLL`] and whenever a check ends. Several workspaces are served at
/// once and each has one file under way, so a slow model holds up its own workspace only.
pub async fn run(state: AppState) {
    let Some(store) = state.evidence_store.clone() else {
        return;
    };
    let mut tick = tokio::time::interval(POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut under_way = FuturesUnordered::new();
    let mut busy: Vec<String> = Vec::new();
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            Some(served) = under_way.next() => busy.retain(|workspace| *workspace != served),
        }
        while busy.len() < WORKSPACES_AT_ONCE {
            match claim(&state, &busy).await {
                Ok(Some(claimed)) => {
                    busy.push(claimed.workspace_id.clone());
                    under_way.push(async {
                        if let Err(error) = check_and_finish(&state, &store, &claimed).await {
                            could_not_run(&error);
                        }
                        claimed.workspace_id
                    });
                }
                Ok(None) => break,
                Err(error) => {
                    could_not_run(&error);
                    break;
                }
            }
        }
    }
}

fn could_not_run(error: &AppError) {
    tracing::warn!(code = ?error.code(), "Evidence pre-checks could not run");
}

/// Checks the next file that waits. False when none does.
pub async fn check_next(state: &AppState, store: &EvidenceStore) -> Result<bool, AppError> {
    let Some(claimed) = claim(state, &[]).await? else {
        return Ok(false);
    };
    check_and_finish(state, store, &claimed).await?;
    Ok(true)
}

async fn check_and_finish(
    state: &AppState,
    store: &EvidenceStore,
    claimed: &Claimed,
) -> Result<(), AppError> {
    let ended = check(state, store, claimed).await?;
    finish(state, claimed, ended).await
}

/// Takes one file, oldest first, from the workspace whose files took the fewest turns in the last
/// day, the `busy` ones left out. Turns without a model, such as pictures, count here too, but not
/// against the day's limit.
/// The version stays locked against deletion until its row is there to be deleted with it.
async fn claim(state: &AppState, busy: &[String]) -> Result<Option<Claimed>, AppError> {
    // A server that stopped during the last try leaves its row running. This ends before a version is
    // locked, because a deletion locks the version first and its note second.
    sqlx::query(
        "UPDATE evidence_prechecks SET state = 'failed', finished_at = now()
         WHERE state = 'running' AND tries >= $1
           AND started_at < now() - make_interval(mins => $2)",
    )
    .bind(TRIES_MAX)
    .bind(LEASE_MINUTES)
    .execute(&state.pool)
    .await
    .map_err(database_unavailable)?;
    let mut tx = state.pool.begin().await.map_err(database_unavailable)?;
    // A restored or drill copy holds the evidence and the settings of the original, and sends nothing.
    if installation_identity::is_paused_held(&mut tx)
        .await
        .map_err(database_unavailable)?
    {
        return Ok(None);
    }
    // One claim at a time, so that servers that share a database stay within the day's limit.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('evidence_prechecks', 0))")
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    let claimed = sqlx::query_as::<_, Claimed>(sqlx::AssertSqlSafe(format!(
        "WITH next AS (
             SELECT ask.*, settings.version AS settings_version, note.id AS note_id,
                    note.started_at AS note_started_at, v.content_digest, v.content_type, v.file_name, d.title AS document_title,
                    d.classification = 'restricted' AS is_restricted
             FROM ai_drafting_settings settings
             JOIN ({ASKS}) ask ON ask.workspace_id = settings.workspace_id
             JOIN evidence_document_versions v
               ON (v.workspace_id, v.document_id, v.version) = (ask.workspace_id, ask.document_id, ask.document_version)
             JOIN evidence_documents d ON (d.workspace_id, d.id) = (ask.workspace_id, ask.document_id)
             LEFT JOIN evidence_prechecks note
               ON note.workspace_id = ask.workspace_id
              AND (note.pin_id = ask.pin_id
                   OR (note.control_id, note.evidence_request_id, note.attempt) = (ask.control_id, ask.evidence_request_id, ask.attempt))
             LEFT JOIN (
                 SELECT workspace_id, sum(tries) AS turns, sum(tries) FILTER (WHERE
                   -- One that outlived its lease may have reached the model before its server stopped.
                   state = 'running' OR model IS NOT NULL
                   OR finished_at >= started_at + make_interval(mins => $4)) AS checks
                 FROM evidence_prechecks WHERE started_at > now() - interval '24 hours'
                 GROUP BY workspace_id
             ) today ON today.workspace_id = settings.workspace_id
             WHERE {IS_DUE}
               AND settings.workspace_id <> ALL($5)
               AND v.tombstoned_at IS NULL
               AND COALESCE(today.checks, 0) < $1
               AND NOT EXISTS (SELECT 1 FROM workspace_lifecycle life
                               WHERE life.workspace_id = ask.workspace_id AND life.suspended_at IS NOT NULL)
               AND (note.id IS NULL
                    OR (note.state = 'failed' AND note.settings_version < settings.version)
                    OR (note.tries < $2 AND (
                        (note.state = 'failed' AND note.finished_at < now() - make_interval(mins => $3))
                        OR (note.state = 'running' AND note.started_at < now() - make_interval(mins => $4)))))
             ORDER BY COALESCE(today.turns, 0), ask.asked_at, ask.document_id
             LIMIT 1
             FOR SHARE OF v
         ), renewed AS (
             UPDATE evidence_prechecks note
             SET state = 'running', tries = note.tries + 1, started_at = clock_timestamp(), finished_at = NULL, model = NULL,
                 settings_version = next.settings_version
             FROM next
             WHERE (note.workspace_id, note.id, note.started_at) = (next.workspace_id, next.note_id, next.note_started_at)
             RETURNING note.id, note.started_at
         ), added AS (
             INSERT INTO evidence_prechecks
                 (workspace_id, document_id, document_version, control_id, pin_id, evidence_request_id, attempt, settings_version, state)
             SELECT workspace_id, document_id, document_version, control_id, pin_id, evidence_request_id, attempt, settings_version, 'running'
             FROM next WHERE note_id IS NULL
             ON CONFLICT DO NOTHING
             RETURNING id, started_at
         )
         SELECT ask.workspace_id, taken.id, taken.started_at, ask.asked_at, ask.is_restricted, ask.content_digest,
                ask.content_type, ask.file_name, ask.document_title,
                COALESCE(latest.definition->>'title', control.title) AS control_title,
                COALESCE(latest.definition->>'objective', control.objective) AS control_objective,
                item.definition->>'name' AS item_name, item.definition->>'description' AS item_description,
                request.prompt, ask.covers_from, ask.covers_to
         FROM next ask
         JOIN (SELECT * FROM renewed UNION ALL SELECT * FROM added) taken ON TRUE
         JOIN program_controls control ON (control.workspace_id, control.id) = (ask.workspace_id, ask.control_id)
         LEFT JOIN LATERAL (
             SELECT r.definition FROM program_control_revisions r
             WHERE (r.workspace_id, r.control_id) = (ask.workspace_id, ask.control_id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE
         {ITEM_OF_ASK}
         LEFT JOIN control_evidence_requests request
           ON (request.workspace_id, request.control_id, request.id) = (ask.workspace_id, ask.control_id, ask.evidence_request_id)"
    )))
    .bind(CHECKS_PER_DAY)
    .bind(TRIES_MAX)
    .bind(RETRY_MINUTES)
    .bind(LEASE_MINUTES)
    .bind(busy)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(claimed)
}

async fn check(
    state: &AppState,
    store: &EvidenceStore,
    claimed: &Claimed,
) -> Result<Ended, AppError> {
    if claimed.is_restricted {
        return Ok(Ended::NotSent);
    }
    let mut db = state.pool.acquire().await.map_err(database_unavailable)?;
    let model = ai_drafting::precheck_model(&mut db, state, &claimed.workspace_id).await?;
    drop(db);
    match model {
        PrecheckModel::Off => return Ok(Ended::Withdrawn),
        PrecheckModel::Unusable => return Ok(Ended::Failed(None)),
        PrecheckModel::Ready(_) => {}
    }
    let Ok(bytes) = store.read(&claimed.content_digest).await else {
        return Ok(Ended::Failed(None));
    };
    let text = match text::read(&claimed.content_type, bytes).await {
        Ok(text) => text,
        Err(reason) => {
            return Ok(judge::without_text(reason)
                .map_or(Ended::Failed(None), |findings| Ended::Done(None, findings)));
        }
    };
    if let Some(findings) = judge::steered(&claimed.document_title, &claimed.file_name, &text) {
        return Ok(Ended::Done(None, findings));
    }
    let asked = judge::Asked {
        control_title: claimed.control_title.clone(),
        control_objective: claimed.control_objective.clone(),
        item_name: claimed.item_name.clone(),
        item_description: claimed.item_description.clone(),
        prompt: claimed.prompt.clone(),
        covers: claimed.covers_from.zip(claimed.covers_to),
    };
    // Read just before sending: the file may be gone or restricted by now, or the check off or turned
    // on again for another address. The settings stay as they are until the model is chosen.
    let mut tx = state.pool.begin().await.map_err(database_unavailable)?;
    if installation_identity::is_paused_held(&mut tx)
        .await
        .map_err(database_unavailable)?
    {
        return Ok(Ended::Withdrawn);
    }
    let may_send = sqlx::query_scalar::<_, bool>(
        "SELECT d.classification <> 'restricted' FROM evidence_prechecks note
         JOIN evidence_documents d ON (d.workspace_id, d.id) = (note.workspace_id, note.document_id)
         JOIN ai_drafting_settings settings ON settings.workspace_id = note.workspace_id
         WHERE (note.workspace_id, note.id, note.started_at) = ($1, $2, $3)
           AND settings.evidence_prechecks_on_at <= $4 FOR SHARE OF settings",
    )
    .bind(&claimed.workspace_id)
    .bind(claimed.id)
    .bind(claimed.started_at)
    .bind(claimed.asked_at)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let model = ai_drafting::precheck_model(&mut tx, state, &claimed.workspace_id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    match may_send {
        None => return Ok(Ended::Withdrawn),
        Some(false) => return Ok(Ended::NotSent),
        Some(true) => {}
    }
    let model = match model {
        PrecheckModel::Off => return Ok(Ended::Withdrawn),
        PrecheckModel::Unusable => return Ok(Ended::Failed(None)),
        PrecheckModel::Ready(model) => model,
    };
    let input = judge::input(&asked, &claimed.document_title, &claimed.file_name, &text);
    let reply =
        tokio::time::timeout(MODEL_TIMEOUT, model.complete(judge::INSTRUCTIONS, &input)).await;
    // A file dated today where it was made can be dated tomorrow in UTC.
    let today = Utc::now().date_naive();
    let latest = today.checked_add_days(Days::new(1)).unwrap_or(today);
    let findings = reply.ok().and_then(Result::ok).and_then(|reply| {
        let names = [claimed.document_title.as_str(), claimed.file_name.as_str()];
        judge::findings(&reply, &asked, names, &text, latest)
    });
    Ok(match findings {
        Some(findings) => Ended::Done(Some(model.name().to_owned()), findings),
        None => Ended::Failed(Some(model.name().to_owned())),
    })
}

/// Stores the result on the row this check took. A row deleted with its file, or taken over by a
/// later try, is left alone.
async fn finish(state: &AppState, claimed: &Claimed, ended: Ended) -> Result<(), AppError> {
    let (name, model, findings) = match ended {
        Ended::Done(model, findings) => ("done", model, Some(Json(findings))),
        Ended::NotSent => ("not_sent", None, None),
        Ended::Failed(model) => ("failed", model, None),
        Ended::Withdrawn => {
            sqlx::query(
                "DELETE FROM evidence_prechecks WHERE (workspace_id, id, started_at) = ($1, $2, $3)",
            )
            .bind(&claimed.workspace_id)
            .bind(claimed.id)
            .bind(claimed.started_at)
            .execute(&state.pool)
            .await
            .map_err(database_unavailable)?;
            return Ok(());
        }
    };
    sqlx::query(
        "UPDATE evidence_prechecks SET state = $4, finished_at = now(), model = $5, findings = $6
         WHERE (workspace_id, id, started_at) = ($1, $2, $3) AND state = 'running'",
    )
    .bind(&claimed.workspace_id)
    .bind(claimed.id)
    .bind(claimed.started_at)
    .bind(name)
    .bind(model)
    .bind(findings)
    .execute(&state.pool)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}
