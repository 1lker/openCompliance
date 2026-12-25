use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction, types::Json};
use utoipa::ToSchema;

pub use crate::connector_contract::exception_coverage::revision_digest;
use crate::{
    ErrorCode,
    access::{self, Member, Role},
    capabilities::Capability,
    checks::{self, reviewer_guard::ReviewerCheckAccess},
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    people::{self, NamesPeople, PersonRef, person_sql},
};

// Preserve the full history in each response and allow existing follow-ups to
// be resolved even after the check reaches this limit.
const HISTORY_LIMIT: i64 = 200;

#[derive(Debug)]
pub enum Error {
    Storage(sqlx::Error),
    InputWrite(sqlx::Error),
    NotFound,
    Tombstoned,
    Conflict(ErrorCode),
    InvalidObservation,
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "review_recorded_disposition", rename_all = "snake_case")]
#[schema(as = RecordedDisposition)]
pub enum Disposition {
    Accepted,
    FollowUpRequested,
    ExceptionNoted,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewDisposition {
    PendingReview,
    Accepted,
    FollowUpRequested,
    ExceptionNoted,
}

impl From<Disposition> for ReviewDisposition {
    fn from(value: Disposition) -> Self {
        match value {
            Disposition::Accepted => Self::Accepted,
            Disposition::FollowUpRequested => Self::FollowUpRequested,
            Disposition::ExceptionNoted => Self::ExceptionNoted,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum Action {
    Disposition {
        disposition: Disposition,
        rationale: String,
    },
    Request {
        observation_id: Option<String>,
        prompt: String,
    },
    Respond {
        follow_up_id: i64,
        note: String,
        source_reference: Option<String>,
    },
    Resolve {
        follow_up_id: i64,
        resolution_note: Option<String>,
    },
}

#[derive(Clone, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DispositionRevision {
    id: String,
    revision_number: i32,
    disposition: Disposition,
    rationale: String,
    reviewer_member_id: String,
    #[sqlx(json)]
    reviewer: PersonRef,
    evidence_revision_digest: String,
    recorded_at: DateTime<Utc>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FollowUpStatus {
    Open,
    Responded,
    Resolved,
    Superseded,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FollowUpResponse {
    id: String,
    author_member_id: String,
    author: PersonRef,
    note: String,
    source_reference: Option<String>,
    recorded_at: DateTime<Utc>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewFollowUp {
    id: String,
    #[sqlx(json)]
    status: FollowUpStatus,
    observation_id: Option<String>,
    prompt: String,
    requested_by_member_id: String,
    #[sqlx(json)]
    requested_by: PersonRef,
    requested_at: DateTime<Utc>,
    evidence_revision_digest: String,
    #[sqlx(json)]
    responses: Vec<FollowUpResponse>,
    resolved_by_member_id: Option<String>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    resolved_by: Option<PersonRef>,
    resolved_at: Option<DateTime<Utc>>,
    resolution_note: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FollowUpTurnState {
    WaitingOnOperator,
    WaitingOnReviewer,
    Resolved,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EngagementCheckFollowUp {
    id: String,
    prompt: String,
    turn_state: FollowUpTurnState,
    author_member_id: String,
    author: PersonRef,
    recorded_at: DateTime<Utc>,
    response_count: i64,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EngagementCheckDisposition {
    disposition: Disposition,
    rationale: String,
    reviewer_member_id: String,
    reviewer: PersonRef,
    recorded_at: DateTime<Utc>,
}

#[derive(Clone, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EngagementCheckReview {
    engagement_id: String,
    engagement_title: String,
    evidence_revision_digest: String,
    matches_current_revision: bool,
    #[sqlx(json(nullable))]
    #[serde(skip_serializing_if = "Option::is_none")]
    disposition: Option<EngagementCheckDisposition>,
    #[sqlx(json)]
    follow_ups: Vec<EngagementCheckFollowUp>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckReview {
    workspace_id: String,
    member_id: String,
    role: Role,
    check_id: String,
    evidence_revision_digest: String,
    disposition: ReviewDisposition,
    current_disposition: Option<DispositionRevision>,
    disposition_history: Vec<DispositionRevision>,
    follow_ups: Vec<ReviewFollowUp>,
    /// Dispositions and follow-ups recorded against this check inside released, non-revoked
    /// audit engagements (operators only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    engagement_reviews: Vec<EngagementCheckReview>,
}

impl NamesPeople for CheckReview {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut named: Vec<&mut PersonRef> = self
            .current_disposition
            .iter_mut()
            .map(|revision| &mut revision.reviewer)
            .collect();
        named.extend(
            self.disposition_history
                .iter_mut()
                .map(|revision| &mut revision.reviewer),
        );
        for follow_up in &mut self.follow_ups {
            named.push(&mut follow_up.requested_by);
            named.extend(follow_up.resolved_by.iter_mut());
            named.extend(
                follow_up
                    .responses
                    .iter_mut()
                    .map(|response| &mut response.author),
            );
        }
        for engagement_review in &mut self.engagement_reviews {
            if let Some(disposition) = &mut engagement_review.disposition {
                named.push(&mut disposition.reviewer);
            }
            for follow_up in &mut engagement_review.follow_ups {
                named.push(&mut follow_up.author);
            }
        }
        named
    }
}

pub(crate) async fn read(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    check_id: &str,
    digest: &str,
) -> Result<CheckReview, Error> {
    let disposition_history = sqlx::query_as::<_, DispositionRevision>(concat!(
        "SELECT revision_number::text AS id, revision_number, disposition, rationale,
                reviewer_member_id, ",
        person_sql!(
            "review_dispositions.workspace_id",
            "review_dispositions.reviewer_member_id"
        ),
        " AS reviewer, evidence_revision_digest, recorded_at
         FROM review_dispositions
         WHERE workspace_id = $1 AND check_id = $2
         ORDER BY revision_number DESC"
    ))
    .bind(&member.workspace_id)
    .bind(check_id)
    .fetch_all(&mut **tx)
    .await?;
    let current_disposition = disposition_history.first().cloned();
    let disposition = current_disposition
        .as_ref()
        .filter(|revision| revision.evidence_revision_digest == digest)
        .map_or(ReviewDisposition::PendingReview, |revision| {
            revision.disposition.into()
        });
    let follow_ups = sqlx::query_as(concat!(
        "SELECT fu.id::text AS id, fu.observation_id, fu.prompt, fu.requested_by_member_id, ",
        person_sql!("fu.workspace_id", "fu.requested_by_member_id"),
        " AS requested_by,
                fu.requested_at, fu.evidence_revision_digest, fu.resolved_by_member_id, ",
        person_sql!("fu.workspace_id", "fu.resolved_by_member_id"),
        " AS resolved_by,
                fu.resolved_at, fu.resolution_note, COALESCE(notes.responses, '[]'::jsonb) AS responses,
                to_jsonb(CASE WHEN fu.resolved_at IS NOT NULL THEN 'resolved'
                              WHEN fu.evidence_revision_digest <> $3 THEN 'superseded'
                              WHEN notes.responses IS NOT NULL THEN 'responded'
                              ELSE 'open' END) AS status
         FROM review_follow_ups fu
         CROSS JOIN LATERAL (
             SELECT jsonb_agg(jsonb_build_object(
                 'id', id::text, 'authorMemberId', author_member_id, 'author', ",
        person_sql!(
            "review_follow_up_responses.workspace_id",
            "review_follow_up_responses.author_member_id"
        ),
        ", 'note', note,
                 'sourceReference', source_reference, 'recordedAt', recorded_at
             ) ORDER BY recorded_at, id) AS responses
             FROM review_follow_up_responses
             WHERE (workspace_id, check_id, follow_up_id) = (fu.workspace_id, fu.check_id, fu.id)
         ) notes
         WHERE fu.workspace_id = $1 AND fu.check_id = $2
         ORDER BY fu.requested_at DESC, fu.id DESC"
    ))
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(digest)
    .fetch_all(&mut **tx)
    .await?;
    let engagement_reviews = if crate::route_guard::MANAGE_PROGRAM.admits(member) {
        sqlx::query_as::<_, EngagementCheckReview>(concat!(
            "SELECT e.id AS engagement_id, e.title AS engagement_title,
                    c.evidence_revision_digest,
                    (c.evidence_revision_digest = $3) AS matches_current_revision,
                    disp.value AS disposition,
                    COALESCE(fus.items, '[]'::jsonb) AS follow_ups
             FROM audit_engagement_checks c
             JOIN audit_engagements e
               ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
             LEFT JOIN LATERAL (
                 SELECT jsonb_build_object(
                     'disposition', f.disposition::text,
                     'rationale', COALESCE(f.message, ''),
                     'reviewerMemberId', f.author_member_id,
                     'reviewer', ",
            person_sql!("f.workspace_id", "f.author_member_id"),
            ",
                     'recordedAt', f.recorded_at
                 ) AS value, f.recorded_at
                 FROM audit_engagement_feedback f
                 WHERE f.workspace_id = c.workspace_id
                   AND f.engagement_id = c.engagement_id
                   AND f.check_id = c.check_id
                   AND f.evidence_revision_digest = c.evidence_revision_digest
                   AND f.kind = 'disposition'
                 ORDER BY f.id DESC
                 LIMIT 1
             ) disp ON true
             LEFT JOIN LATERAL (
                 SELECT jsonb_agg(jsonb_build_object(
                     'id', f.id::text,
                     'prompt', COALESCE(f.message, ''),
                     'turnState', CASE
                         WHEN EXISTS (
                             SELECT 1 FROM audit_engagement_feedback r
                             WHERE (r.workspace_id, r.engagement_id, r.follow_up_id)
                                 = (f.workspace_id, f.engagement_id, f.id)
                               AND r.kind = 'resolution'
                         ) THEN 'resolved'
                         WHEN EXISTS (
                             SELECT 1 FROM audit_engagement_feedback r
                             WHERE (r.workspace_id, r.engagement_id, r.follow_up_id)
                                 = (f.workspace_id, f.engagement_id, f.id)
                               AND r.kind = 'response'
                         ) THEN 'waiting_on_reviewer'
                         ELSE 'waiting_on_operator'
                     END,
                     'authorMemberId', f.author_member_id,
                     'author', ",
            person_sql!("f.workspace_id", "f.author_member_id"),
            ",
                     'recordedAt', f.recorded_at,
                     'responseCount', (
                         SELECT count(*) FROM audit_engagement_feedback r
                         WHERE (r.workspace_id, r.engagement_id, r.follow_up_id)
                             = (f.workspace_id, f.engagement_id, f.id)
                           AND r.kind = 'response'
                     )
                 ) ORDER BY f.id DESC) AS items,
                 max(f.recorded_at) AS latest_at
                 FROM audit_engagement_feedback f
                 WHERE f.workspace_id = c.workspace_id
                   AND f.engagement_id = c.engagement_id
                   AND f.check_id = c.check_id
                   AND f.evidence_revision_digest = c.evidence_revision_digest
                   AND f.kind = 'follow_up'
             ) fus ON true
             WHERE c.workspace_id = $1
               AND c.check_id = $2
               AND c.withdrawn_at IS NULL
               AND e.released_at IS NOT NULL
               AND e.revoked_at IS NULL
               AND (disp.value IS NOT NULL OR fus.items IS NOT NULL)
             ORDER BY (c.evidence_revision_digest = $3) DESC,
                      GREATEST(COALESCE(disp.recorded_at, '-infinity'::timestamptz), COALESCE(fus.latest_at, '-infinity'::timestamptz)) DESC,
                      e.id ASC"
        ))
        .bind(&member.workspace_id)
        .bind(check_id)
        .bind(digest)
        .fetch_all(&mut **tx)
        .await?
    } else {
        Vec::new()
    };
    let mut review = CheckReview {
        workspace_id: member.workspace_id.clone(),
        member_id: member.member_id.clone(),
        role: member.role,
        check_id: check_id.to_owned(),
        evidence_revision_digest: digest.to_owned(),
        disposition,
        current_disposition,
        disposition_history,
        follow_ups,
        engagement_reviews,
    };
    people::as_seen_by(member.role, [&mut review]);
    Ok(review)
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub evidence_revision_digest: String,
    #[sqlx(json)]
    pub evidence: Value,
    pub capture_digest: Option<String>,
}

#[derive(FromRow)]
struct StoredReceipt {
    check_id: String,
    evidence_revision_digest: String,
    #[sqlx(json)]
    evidence: Value,
    capture_digest: Option<String>,
    tombstoned_at: Option<DateTime<Utc>>,
}

pub async fn save_receipt(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    check_id: &str,
    digest: &str,
    evidence: &Value,
    capture_digest: Option<&str>,
) -> Result<(), Error> {
    let inserted = sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence, capture_digest)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, check_id, evidence_revision_digest) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(digest)
    .bind(Json(evidence))
    .bind(capture_digest)
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() == 0 {
        let existing = receipt(tx, member, check_id, digest).await?;
        if existing.evidence != *evidence || existing.capture_digest.as_deref() != capture_digest {
            return Err(
                sqlx::Error::Protocol("stored review evidence receipt conflicts".into()).into(),
            );
        }
    }
    Ok(())
}

pub async fn receipt(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    check_id: &str,
    digest: &str,
) -> Result<Receipt, Error> {
    receipts(tx, member, &[(check_id, digest)])
        .await?
        .pop()
        .ok_or(Error::NotFound)
}

/// How many bytes the evidence of several `(check, digest)` pairs has as the database writes it, to
/// refuse too much of it before [`receipts`] loads any.
pub async fn receipt_text_bytes(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    wanted: &[(&str, &str)],
) -> Result<i64, sqlx::Error> {
    let (checks, digests): (Vec<&str>, Vec<&str>) = wanted.iter().copied().unzip();
    sqlx::query_scalar(
        "SELECT COALESCE(sum(octet_length(evidence::text)), 0)
         FROM review_evidence_receipts
         WHERE workspace_id = $1
           AND (check_id, evidence_revision_digest) IN (SELECT * FROM unnest($2::text[], $3::text[]))",
    )
    .bind(&member.workspace_id)
    .bind(&checks)
    .bind(&digests)
    .fetch_one(&mut **tx)
    .await
}

/// The stored receipts of several `(check, digest)` pairs in one read, each verified against its
/// digest; an error when one is missing, deleted or altered.
pub async fn receipts(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    wanted: &[(&str, &str)],
) -> Result<Vec<Receipt>, Error> {
    let (checks, digests): (Vec<&str>, Vec<&str>) = wanted.iter().copied().unzip();
    let stored: Vec<StoredReceipt> = sqlx::query_as(
        "SELECT check_id, evidence_revision_digest, evidence, capture_digest, tombstoned_at
         FROM review_evidence_receipts
         WHERE workspace_id = $1
           AND (check_id, evidence_revision_digest) IN (SELECT * FROM unnest($2::text[], $3::text[]))
         ORDER BY check_id, evidence_revision_digest",
    )
    .bind(&member.workspace_id)
    .bind(&checks)
    .bind(&digests)
    .fetch_all(&mut **tx)
    .await?;
    if stored.len() != wanted.len() {
        return Err(Error::NotFound);
    }
    stored
        .into_iter()
        .map(|stored| verified(member, stored))
        .collect()
}

fn verified(member: &Member, stored: StoredReceipt) -> Result<Receipt, Error> {
    if stored.tombstoned_at.is_some() {
        return Err(Error::Tombstoned);
    }
    let receipt = Receipt {
        evidence_revision_digest: stored.evidence_revision_digest,
        evidence: stored.evidence,
        capture_digest: stored.capture_digest,
    };
    let actual = revision_digest(
        &member.workspace_id,
        &receipt.evidence,
        receipt.capture_digest.as_deref(),
    )?;
    if actual != receipt.evidence_revision_digest
        || receipt.evidence.get("id").and_then(Value::as_str) != Some(stored.check_id.as_str())
    {
        return Err(
            sqlx::Error::Protocol("stored review evidence receipt is invalid".into()).into(),
        );
    }
    Ok(receipt)
}

fn action_digest(digest: &str, action: &Action) -> Result<[u8; 32], Error> {
    let encoded = serde_json::to_vec(&(digest, action))
        .map_err(|_| sqlx::Error::Protocol("could not encode review action".into()))?;
    Ok(Sha256::digest(encoded).into())
}

pub(crate) async fn recorded_request(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    check_id: &str,
    digest: &str,
    request_id: &str,
    action: &Action,
) -> Result<bool, Error> {
    let prior = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT action_digest FROM review_mutation_requests
         WHERE workspace_id = $1 AND check_id = $2 AND member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(prior) = prior else {
        return Ok(false);
    };
    if prior.as_slice() == action_digest(digest, action)? {
        Ok(true)
    } else {
        Err(Error::Conflict(ErrorCode::IdempotencyConflict))
    }
}

/// The caller authorizes the actor, pins the evidence digest, and holds the
/// check row write lock to serialize commands and their audit records.
pub(crate) async fn apply(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    check_id: &str,
    digest: &str,
    request_id: &str,
    action: Action,
) -> Result<(), Error> {
    if recorded_request(tx, member, check_id, digest, request_id, &action).await? {
        return Ok(());
    }

    let action_digest = action_digest(digest, &action)?;
    let workspace = &member.workspace_id;
    let actor = &member.member_id;
    let adds_history = !matches!(action, Action::Resolve { .. });
    if adds_history {
        let full = sqlx::query_scalar::<_, bool>(
            "SELECT count(*) >= $3 FROM review_mutation_requests
             WHERE workspace_id = $1 AND check_id = $2 AND adds_history",
        )
        .bind(workspace)
        .bind(check_id)
        .bind(HISTORY_LIMIT)
        .fetch_one(&mut **tx)
        .await?;
        if full {
            return Err(Error::Conflict(ErrorCode::ReviewHistoryLimit));
        }
    }

    let (kind, outbox) = match action {
        Action::Disposition {
            disposition,
            rationale,
        } => {
            sqlx::query(
                "INSERT INTO review_dispositions
                  (workspace_id, check_id, revision_number, disposition, rationale, reviewer_member_id,
                   evidence_revision_digest)
                 SELECT $1, $2, COALESCE(max(revision_number), 0) + 1, $3, $4, $5, $6
                 FROM review_dispositions WHERE workspace_id = $1 AND check_id = $2",
            )
            .bind(workspace)
            .bind(check_id)
            .bind(disposition)
            .bind(rationale)
            .bind(actor)
            .bind(digest)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputWrite)?;
            ("review_disposition_recorded", None)
        }
        Action::Request {
            observation_id,
            prompt,
        } => {
            if let Some(id) = &observation_id {
                let exists = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (
                         SELECT 1 FROM observations WHERE workspace_id = $1 AND check_id = $2 AND id = $3
                     )",
                )
                .bind(workspace)
                .bind(check_id)
                .bind(id)
                .fetch_one(&mut **tx)
                .await?;
                if !exists {
                    return Err(Error::InvalidObservation);
                }
            }
            // Retain the link on the historical revision if an observation is replaced.
            let follow_up_id: i64 = sqlx::query_scalar(
                "INSERT INTO review_follow_ups
                  (workspace_id, check_id, observation_id, prompt, requested_by_member_id, evidence_revision_digest)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 RETURNING id",
            )
            .bind(workspace)
            .bind(check_id)
            .bind(observation_id)
            .bind(prompt)
            .bind(actor)
            .bind(digest)
            .fetch_one(&mut **tx)
            .await
            .map_err(Error::InputWrite)?;
            (
                "review_follow_up_opened",
                Some(FollowUpOutbox::Opened { follow_up_id }),
            )
        }
        Action::Respond {
            follow_up_id,
            note,
            source_reference,
        } => {
            let requested_by_member_id =
                lock_open_follow_up(tx, workspace, check_id, digest, follow_up_id).await?;
            let response_id: i64 = sqlx::query_scalar(
                "INSERT INTO review_follow_up_responses
                  (workspace_id, check_id, follow_up_id, author_member_id, note, source_reference)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 RETURNING id",
            )
            .bind(workspace)
            .bind(check_id)
            .bind(follow_up_id)
            .bind(actor)
            .bind(note)
            .bind(source_reference)
            .fetch_one(&mut **tx)
            .await
            .map_err(Error::InputWrite)?;
            (
                "review_follow_up_responded",
                Some(FollowUpOutbox::Responded {
                    follow_up_id,
                    response_id,
                    requested_by_member_id,
                }),
            )
        }
        Action::Resolve {
            follow_up_id,
            resolution_note,
        } => {
            lock_open_follow_up(tx, workspace, check_id, digest, follow_up_id).await?;
            sqlx::query(
                "UPDATE review_follow_ups
                 SET resolved_by_member_id = $5, resolved_at = statement_timestamp(), resolution_note = $6
                 WHERE workspace_id = $1 AND check_id = $2 AND id = $3 AND evidence_revision_digest = $4",
            )
            .bind(workspace)
            .bind(check_id)
            .bind(follow_up_id)
            .bind(digest)
            .bind(actor)
            .bind(resolution_note)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputWrite)?;
            (
                "review_follow_up_resolved",
                Some(FollowUpOutbox::Resolved { follow_up_id }),
            )
        }
    };
    sqlx::query(
        "INSERT INTO review_mutation_requests
          (workspace_id, check_id, member_id, request_id, evidence_revision_digest, action_digest, adds_history)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(actor)
    .bind(request_id)
    .bind(digest)
    .bind(action_digest.as_slice())
    .bind(adds_history)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputWrite)?;
    access::event(tx, workspace, actor, kind, Some(check_id)).await?;
    if let Some(outbox) = outbox
        && workspace != access::DEMO_WORKSPACE
    {
        emit_follow_up_notification(tx, workspace, actor, check_id, digest, outbox).await?;
    }
    Ok(())
}

enum FollowUpOutbox {
    Opened {
        follow_up_id: i64,
    },
    Responded {
        follow_up_id: i64,
        response_id: i64,
        requested_by_member_id: String,
    },
    Resolved {
        follow_up_id: i64,
    },
}

fn check_follow_up_link(check_id: &str, follow_up_id: i64) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("check", check_id)
        .append_pair("followUp", &follow_up_id.to_string())
        .finish();
    format!("/evidence?{query}")
}

async fn check_title(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check_id: &str,
    digest: &str,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(
             (SELECT NULLIF(btrim(receipt.evidence->>'title'), '')
              FROM review_evidence_receipts receipt
              WHERE (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
                  = ($1, $2, $3)),
             (SELECT NULLIF(btrim(chk.title), '')
              FROM checks chk
              WHERE (chk.workspace_id, chk.id) = ($1, $2)),
             $2
         )",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(digest)
    .fetch_one(&mut **tx)
    .await
}

async fn check_reply_recipient_scope(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check_id: &str,
    digest: &str,
    requested_by_member_id: &str,
) -> Result<Option<RecipientScope>, sqlx::Error> {
    let member_row: Option<Member> = sqlx::query_as(
        "SELECT * FROM effective_workspace_members
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(requested_by_member_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(reviewer) = member_row else {
        return Ok(None);
    };
    if !reviewer.is_reviewer() {
        return Ok(None);
    }

    let ReviewerCheckAccess::Allowed {
        has_review_grant,
        selections,
    } = checks::reviewer_guard::evaluate_reviewer_check_access(
        tx,
        workspace,
        requested_by_member_id,
        check_id,
    )
    .await?
    else {
        return Ok(None);
    };
    if !checks::in_scope(tx, &reviewer, check_id).await? {
        return Ok(None);
    }

    let mut engagements: Vec<String> = selections
        .iter()
        .filter(|row| {
            row.evidence_revision_digest == digest
                && row.is_open_and_active
                && !row.withdrawn
                && !row.restricted
        })
        .map(|row| row.engagement_id.clone())
        .collect();
    engagements.sort();
    engagements.dedup();

    if engagements.len() == 1 {
        return Ok(engagements
            .into_iter()
            .next()
            .map(RecipientScope::engagement_reviewers));
    }
    if engagements.len() > 1 {
        let reviewers: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT r.member_id
             FROM audit_engagement_reviewers r
             JOIN workspace_members m
               ON (m.workspace_id, m.member_id) = (r.workspace_id, r.member_id)
             WHERE r.workspace_id = $1
               AND r.engagement_id = ANY($2)
               AND r.removed_at IS NULL
               AND m.role = 'reviewer'
             ORDER BY r.member_id ASC",
        )
        .bind(workspace)
        .bind(&engagements)
        .fetch_all(&mut **tx)
        .await?;
        return Ok((!reviewers.is_empty()).then_some(RecipientScope::members(reviewers)));
    }

    let revision_blocked = selections.iter().any(|row| {
        row.evidence_revision_digest == digest
            && (row.withdrawn
                || row.restricted
                || (!row.is_open_and_active && !row.is_future_scheduled))
    });
    if !has_review_grant || revision_blocked {
        return Ok(None);
    }
    Ok(Some(RecipientScope::members([requested_by_member_id])))
}

async fn emit_follow_up_notification(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    actor: &str,
    check_id: &str,
    digest: &str,
    outbox: FollowUpOutbox,
) -> Result<(), sqlx::Error> {
    let mut payload = Map::new();
    payload.insert("checkId".to_owned(), json!(check_id));
    payload.insert("evidenceRevisionDigest".to_owned(), json!(digest));

    let (event_kind, dedupe_key, follow_up_id, recipient_scope, turn_state) = match outbox {
        FollowUpOutbox::Opened { follow_up_id } => (
            NotificationEventKind::AuditorFollowUp,
            format!("check_follow_up:{follow_up_id}:opened"),
            follow_up_id,
            RecipientScope::capability(Capability::ProgramManagement),
            FollowUpTurnState::WaitingOnOperator,
        ),
        FollowUpOutbox::Responded {
            follow_up_id,
            response_id,
            requested_by_member_id,
        } => {
            let Some(scope) = check_reply_recipient_scope(
                tx,
                workspace,
                check_id,
                digest,
                &requested_by_member_id,
            )
            .await?
            else {
                return Ok(());
            };
            payload.insert("responseId".to_owned(), json!(response_id.to_string()));
            (
                NotificationEventKind::AuditorReply,
                format!("check_follow_up:{follow_up_id}:response:{response_id}"),
                follow_up_id,
                scope,
                FollowUpTurnState::WaitingOnReviewer,
            )
        }
        FollowUpOutbox::Resolved { follow_up_id } => (
            NotificationEventKind::AuditorResolved,
            format!("check_follow_up:{follow_up_id}:resolved"),
            follow_up_id,
            RecipientScope::capability(Capability::ProgramManagement),
            FollowUpTurnState::Resolved,
        ),
    };

    let title = check_title(tx, workspace, check_id, digest).await?;

    let follow_up_id_text = follow_up_id.to_string();
    payload.insert("followUpId".to_owned(), json!(follow_up_id_text));
    payload.insert("turnState".to_owned(), json!(turn_state));

    let target = NotificationTarget::new(
        "check_review_follow_up",
        follow_up_id_text,
        title,
        check_follow_up_link(check_id, follow_up_id),
    );
    let event =
        NewNotificationEvent::new(workspace, event_kind, dedupe_key, target, recipient_scope)
            .with_actor(actor)
            .with_payload(payload);
    notification_events::emit(tx, event).await?;
    Ok(())
}

async fn lock_open_follow_up(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check_id: &str,
    digest: &str,
    id: i64,
) -> Result<String, Error> {
    let (resolved, requested_by_member_id) = sqlx::query_as::<_, (bool, String)>(
        "SELECT resolved_at IS NOT NULL, requested_by_member_id FROM review_follow_ups
         WHERE workspace_id = $1 AND check_id = $2 AND id = $3 AND evidence_revision_digest = $4
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(id)
    .bind(digest)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if resolved {
        return Err(Error::Conflict(ErrorCode::FollowUpResolved));
    }
    Ok(requested_by_member_id)
}
