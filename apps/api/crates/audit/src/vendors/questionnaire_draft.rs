//! Server-persisted draft answers for a vendor's review questionnaire, scoped to one workspace,
//! vendor, and member so in-progress answers survive leaving the page, opening Record review,
//! pressing Back, reloading, and signing out and back in without sharing across members. Recording
//! a review clears the submitting member's own draft atomically.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    DataShared, Tier, VendorStatus,
    questions::{self, AnswerType, QuestionSet, ReviewQuestion},
    reviews::{self, DocumentVersionRef, ExaminedDocument},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid, not_found},
    evidence_documents::{NamesDocuments, names_as_seen_by},
    limits::TEXT_MAX,
    people::{self, NamesPeople, PersonRef, person_json},
    validation::{positive_id, text},
};

/// One saved answer in a vendor review questionnaire draft: a string for scalar questions or a
/// list of option IDs for multi-choice questions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(untagged)]
pub(crate) enum QuestionnaireDraftAnswer {
    Scalar(String),
    Multi(Vec<String>),
}

/// Request body for saving or replacing a vendor's in-progress review questionnaire draft.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveVendorQuestionnaireDraft {
    workspace_id: String,
    member_id: String,
    #[serde(default)]
    answers: BTreeMap<String, QuestionnaireDraftAnswer>,
    #[serde(default)]
    excluded_rule_ids: Vec<String>,
    #[serde(default)]
    questionnaire: Option<DocumentVersionRef>,
}

/// The saved in-progress questionnaire draft for one vendor.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorQuestionnaireDraft {
    #[sqlx(json)]
    answers: BTreeMap<String, QuestionnaireDraftAnswer>,
    #[sqlx(json)]
    excluded_rule_ids: Vec<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    questionnaire: Option<ExaminedDocument>,
    updated_at: DateTime<Utc>,
    #[sqlx(json)]
    updated_by: PersonRef,
}

impl NamesDocuments for VendorQuestionnaireDraft {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        self.questionnaire
            .iter_mut()
            .flat_map(ExaminedDocument::names)
            .collect()
    }
}

impl NamesPeople for VendorQuestionnaireDraft {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.updated_by]
    }
}

/// Response wrapping a vendor's saved questionnaire draft, or null when none is saved.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorQuestionnaireDraftResponse {
    access: Member,
    vendor_id: String,
    #[schema(required = true)]
    draft: Option<VendorQuestionnaireDraft>,
}

fn bind_session(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// The option of a multiple-choice question that says none of the others applies.
const NONE_OPTION: &str = "none";

fn normalize_answer(
    question: &ReviewQuestion,
    raw: QuestionnaireDraftAnswer,
) -> Result<Option<QuestionnaireDraftAnswer>, AppError> {
    match (question.answer_type(), raw) {
        (AnswerType::YesNo, QuestionnaireDraftAnswer::Scalar(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if !matches!(trimmed, "yes" | "no") {
                return Err(invalid());
            }
            Ok(Some(QuestionnaireDraftAnswer::Scalar(trimmed.to_owned())))
        }
        (AnswerType::YesNoNa, QuestionnaireDraftAnswer::Scalar(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if !matches!(trimmed, "yes" | "no" | "na") {
                return Err(invalid());
            }
            Ok(Some(QuestionnaireDraftAnswer::Scalar(trimmed.to_owned())))
        }
        (AnswerType::SingleChoice, QuestionnaireDraftAnswer::Scalar(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if !question.has_option(trimmed) {
                return Err(invalid());
            }
            Ok(Some(QuestionnaireDraftAnswer::Scalar(trimmed.to_owned())))
        }
        (AnswerType::MultiChoice, QuestionnaireDraftAnswer::Multi(values)) => {
            let mut normalized = Vec::new();
            let mut seen = BTreeSet::new();
            for item in values {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if !question.has_option(trimmed) {
                    return Err(invalid());
                }
                if seen.insert(trimmed.to_owned()) {
                    normalized.push(trimmed.to_owned());
                }
            }
            if normalized.is_empty() {
                return Ok(None);
            }
            // "None" says that no other option applies, so it never stands beside one.
            if normalized.len() > 1 && seen.contains(NONE_OPTION) {
                return Err(invalid());
            }
            Ok(Some(QuestionnaireDraftAnswer::Multi(normalized)))
        }
        (AnswerType::Date, QuestionnaireDraftAnswer::Scalar(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let parsed = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| invalid())?;
            if !(1..=9999).contains(&parsed.year()) {
                return Err(invalid());
            }
            Ok(Some(QuestionnaireDraftAnswer::Scalar(parsed.to_string())))
        }
        (
            AnswerType::ShortText | AnswerType::DocumentOrUrl,
            QuestionnaireDraftAnswer::Scalar(value),
        ) => {
            if value.trim().is_empty() {
                return Ok(None);
            }
            let cleaned = text(&value, TEXT_MAX)?;
            Ok(Some(QuestionnaireDraftAnswer::Scalar(cleaned)))
        }
        _ => Err(invalid()),
    }
}

#[derive(FromRow)]
struct DraftVendorScope {
    status: VendorStatus,
    data_shared: Option<DataShared>,
    tier: Option<Tier>,
    #[sqlx(json(nullable))]
    tier_answers: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutOfScope {
    /// Reject unknown, invalid, or out-of-scope entries with `400 invalid_request` (request bodies
    /// on `PUT /review-questions/draft`).
    Reject,
    /// Drop unknown, invalid, or out-of-scope entries (when pruning stored drafts for a known
    /// tier, reading `GET /review-questions/draft`, and snapshotting stored drafts on
    /// `POST /reviews`).
    Drop,
}

/// Normalizes stored questionnaire draft answers against this vendor's active questionnaire,
/// dropping unknown, invalid, or out-of-scope entries so `POST /reviews` records the same
/// in-scope answers that `GET /review-questions/draft` shows.
pub(super) fn normalize_stored_answers_for_vendor(
    set: &QuestionSet,
    tier: Tier,
    data_shared: DataShared,
    tier_answers: Option<&BTreeMap<String, String>>,
    answers: BTreeMap<String, QuestionnaireDraftAnswer>,
) -> Result<BTreeMap<String, QuestionnaireDraftAnswer>, AppError> {
    let (normalized_answers, _) = normalize_draft_for_vendor(
        set,
        Some((tier, data_shared)),
        tier_answers,
        answers,
        Vec::new(),
        OutOfScope::Drop,
    )?;
    Ok(normalized_answers)
}

fn normalize_draft_for_vendor(
    set: &QuestionSet,
    // The tier with the data shared it rests on, or nothing before the vendor has a tier.
    tier: Option<(Tier, DataShared)>,
    tier_answers: Option<&BTreeMap<String, String>>,
    answers: BTreeMap<String, QuestionnaireDraftAnswer>,
    excluded_rule_ids: Vec<String>,
    out_of_scope: OutOfScope,
) -> Result<(BTreeMap<String, QuestionnaireDraftAnswer>, Vec<String>), AppError> {
    let Some((tier, data_shared)) = tier else {
        return match out_of_scope {
            OutOfScope::Reject => Err(conflict(ErrorCode::TierRequired)),
            OutOfScope::Drop => Ok((BTreeMap::new(), Vec::new())),
        };
    };

    let mut normalized_answers = BTreeMap::new();
    for (question_id, value) in answers {
        let trimmed_id = question_id.trim();
        let Some(question) = set.question(trimmed_id) else {
            if out_of_scope == OutOfScope::Reject {
                return Err(invalid());
            }
            continue;
        };
        match normalize_answer(question, value) {
            Ok(Some(cleaned)) => {
                normalized_answers.insert(trimmed_id.to_owned(), cleaned);
            }
            Ok(None) => {}
            Err(error) => {
                if out_of_scope == OutOfScope::Reject {
                    return Err(error);
                }
            }
        }
    }

    let scalar_answers: BTreeMap<String, String> = normalized_answers
        .iter()
        .filter_map(|(id, value)| match value {
            QuestionnaireDraftAnswer::Scalar(v) => Some((id.clone(), v.clone())),
            QuestionnaireDraftAnswer::Multi(_) => None,
        })
        .collect();
    let (_, applicable_questions) =
        set.for_vendor(tier, data_shared, tier_answers, &scalar_answers);
    let applicable_ids: BTreeSet<String> = applicable_questions
        .into_iter()
        .map(|question| question.id().to_owned())
        .collect();

    match out_of_scope {
        OutOfScope::Reject => {
            for id in normalized_answers.keys() {
                if !applicable_ids.contains(id) {
                    return Err(invalid());
                }
            }
        }
        OutOfScope::Drop => {
            normalized_answers.retain(|id, _| applicable_ids.contains(id));
        }
    }

    let mut excluded_set = BTreeSet::new();
    for rule_id in excluded_rule_ids {
        let trimmed = rule_id.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !applicable_ids.contains(trimmed) {
            if out_of_scope == OutOfScope::Reject {
                return Err(invalid());
            }
            continue;
        }
        excluded_set.insert(trimmed.to_owned());
    }
    let normalized_excluded: Vec<String> = excluded_set.into_iter().collect();

    Ok((normalized_answers, normalized_excluded))
}

#[derive(FromRow)]
struct StoredDraftRow {
    member_id: String,
    #[sqlx(json)]
    answers: BTreeMap<String, QuestionnaireDraftAnswer>,
    #[sqlx(json)]
    excluded_rule_ids: Vec<String>,
    questionnaire_document_id: Option<i64>,
}

/// Drops now out-of-scope answers and excluded rules from every saved questionnaire draft of a
/// vendor when its `data_shared`, `tier`, or `tier_answers` changes and it has a known tier,
/// within the caller's transaction (which already holds `FOR UPDATE` on the `vendors` row).
pub(super) async fn prune_stored_drafts_for_vendor(
    connection: &mut PgConnection,
    workspace_id: &str,
    vendor_id: i64,
    tier: Tier,
    data_shared: DataShared,
    tier_answers: Option<&BTreeMap<String, String>>,
) -> Result<(), AppError> {
    let rows = sqlx::query_as::<_, StoredDraftRow>(
        "SELECT member_id, answers, excluded_rule_ids, questionnaire_document_id
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id) = ($1, $2)
         ORDER BY member_id
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(vendor_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    if rows.is_empty() {
        return Ok(());
    }

    let set = questions::shipped()?;
    for row in rows {
        let (answers, excluded_rule_ids) = normalize_draft_for_vendor(
            set,
            Some((tier, data_shared)),
            tier_answers,
            row.answers.clone(),
            row.excluded_rule_ids.clone(),
            OutOfScope::Drop,
        )?;
        if answers == row.answers && excluded_rule_ids == row.excluded_rule_ids {
            continue;
        }
        if answers.is_empty()
            && excluded_rule_ids.is_empty()
            && row.questionnaire_document_id.is_none()
        {
            sqlx::query(
                "DELETE FROM vendor_review_questionnaire_drafts
                 WHERE (workspace_id, vendor_id, member_id) = ($1, $2, $3)",
            )
            .bind(workspace_id)
            .bind(vendor_id)
            .bind(&row.member_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
        } else {
            sqlx::query(
                "UPDATE vendor_review_questionnaire_drafts
                 SET answers = $4, excluded_rule_ids = $5
                 WHERE (workspace_id, vendor_id, member_id) = ($1, $2, $3)",
            )
            .bind(workspace_id)
            .bind(vendor_id)
            .bind(&row.member_id)
            .bind(sqlx::types::Json(&answers))
            .bind(sqlx::types::Json(&excluded_rule_ids))
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
        }
    }
    Ok(())
}

async fn load_draft(
    connection: &mut PgConnection,
    workspace_id: &str,
    vendor_id: i64,
    member_id: &str,
) -> Result<Option<VendorQuestionnaireDraft>, AppError> {
    let sql = format!(
        "SELECT draft.answers, draft.excluded_rule_ids,
                (SELECT jsonb_strip_nulls(jsonb_build_object(
                    'documentId', d.id::text,
                    'version', dv.version,
                    'title', d.title,
                    'fileName', dv.file_name,
                    'uploadedThrough', (SELECT token.name FROM api_tokens token
                                        WHERE (token.workspace_id, token.id) = (dv.workspace_id, dv.api_token_id))
                ))
                FROM evidence_documents d
                JOIN evidence_document_versions dv ON (dv.workspace_id, dv.document_id) = (d.workspace_id, d.id)
                WHERE (d.workspace_id, d.id, dv.version) = (draft.workspace_id, draft.questionnaire_document_id, draft.questionnaire_version)
                  AND dv.tombstoned_at IS NULL) AS questionnaire,
                draft.updated_at,
                {updated_by} AS updated_by
         FROM vendor_review_questionnaire_drafts draft
         WHERE (draft.workspace_id, draft.vendor_id, draft.member_id) = ($1, $2, $3)",
        updated_by = person_json("draft.workspace_id", "draft.member_id"),
    );
    sqlx::query_as::<_, VendorQuestionnaireDraft>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace_id)
        .bind(vendor_id)
        .bind(member_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/vendors/{id}/review-questions/draft",
    operation_id = "getVendorReviewQuestionnaireDraft",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "The saved in-progress review questionnaire draft for this vendor, or null when none is saved", body = VendorQuestionnaireDraftResponse),
        (status = 400, description = "Invalid vendor ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read vendor review questionnaire drafts", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace", body = ApiError),
        (status = 500, description = "Draft could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<VendorQuestionnaireDraftResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let scope = sqlx::query_as::<_, DraftVendorScope>(
        "SELECT status, data_shared, tier, tier_answers
         FROM vendor_current
         WHERE (workspace_id, vendor_id) = ($1, $2)",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let mut draft = load_draft(&mut tx, &member.workspace_id, vendor_id, &member.member_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if let Some(mut saved) = draft.take() {
        let (answers, excluded_rule_ids) = normalize_draft_for_vendor(
            questions::shipped()?,
            scope.tier.zip(scope.data_shared),
            scope.tier_answers.as_ref(),
            saved.answers,
            saved.excluded_rule_ids,
            OutOfScope::Drop,
        )?;
        if !answers.is_empty() || !excluded_rule_ids.is_empty() || saved.questionnaire.is_some() {
            saved.answers = answers;
            saved.excluded_rule_ids = excluded_rule_ids;
            people::as_seen_by(member.role, [&mut saved]);
            names_as_seen_by(&member, [&mut saved]);
            draft = Some(saved);
        }
    }
    Ok(Json(VendorQuestionnaireDraftResponse {
        access: member,
        vendor_id: vendor_id.to_string(),
        draft,
    }))
}

#[utoipa::path(
    put,
    path = "/api/vendors/{id}/review-questions/draft",
    operation_id = "saveVendorReviewQuestionnaireDraft",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = SaveVendorQuestionnaireDraft,
    responses(
        (status = 200, description = "In-progress questionnaire draft saved (or cleared when empty)", body = VendorQuestionnaireDraftResponse),
        (status = 400, description = "Invalid vendor ID, question ID, answer value, or document version", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor or document version unavailable in this workspace", body = ApiError),
        (status = 409, description = "The vendor has no tier yet, has ended, or the document version is tombstoned", body = ApiError),
        (status = 500, description = "Draft could not be saved", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SaveVendorQuestionnaireDraft>, JsonRejection>,
) -> Result<Json<VendorQuestionnaireDraftResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let set = questions::shipped()?;
    if let Some(doc) = input.questionnaire.as_ref() {
        doc.ids()?;
    }

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM vendors WHERE (workspace_id, id) = ($1, $2) FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }

    let scope = sqlx::query_as::<_, DraftVendorScope>(
        "SELECT status, data_shared, tier, tier_answers
         FROM vendor_current
         WHERE (workspace_id, vendor_id) = ($1, $2)",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if scope.status == VendorStatus::Ended {
        return Err(conflict(ErrorCode::VendorEnded));
    }
    let tier = scope
        .tier
        .zip(scope.data_shared)
        .ok_or_else(|| conflict(ErrorCode::TierRequired))?;
    let (answers, excluded_rule_ids) = normalize_draft_for_vendor(
        set,
        Some(tier),
        scope.tier_answers.as_ref(),
        input.answers,
        input.excluded_rule_ids,
        OutOfScope::Reject,
    )?;

    let locked_docs =
        reviews::lock_versions_ordered(&mut tx, &member, &[input.questionnaire.as_ref()], &[])
            .await?;
    let (doc_id, doc_version) =
        locked_docs[0].map_or((None, None), |(doc, ver)| (Some(doc), Some(ver)));

    if answers.is_empty() && excluded_rule_ids.is_empty() && doc_id.is_none() {
        sqlx::query(
            "DELETE FROM vendor_review_questionnaire_drafts
             WHERE (workspace_id, vendor_id, member_id) = ($1, $2, $3)",
        )
        .bind(&member.workspace_id)
        .bind(vendor_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    } else {
        sqlx::query(
            "INSERT INTO vendor_review_questionnaire_drafts (
                 workspace_id, vendor_id, member_id, answers, excluded_rule_ids,
                 questionnaire_document_id, questionnaire_version, updated_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, statement_timestamp())
             ON CONFLICT (workspace_id, vendor_id, member_id) DO UPDATE SET
                 answers = EXCLUDED.answers,
                 excluded_rule_ids = EXCLUDED.excluded_rule_ids,
                 questionnaire_document_id = EXCLUDED.questionnaire_document_id,
                 questionnaire_version = EXCLUDED.questionnaire_version,
                 updated_at = statement_timestamp()",
        )
        .bind(&member.workspace_id)
        .bind(vendor_id)
        .bind(&member.member_id)
        .bind(sqlx::types::Json(&answers))
        .bind(sqlx::types::Json(&excluded_rule_ids))
        .bind(doc_id)
        .bind(doc_version)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    let mut draft = load_draft(&mut tx, &member.workspace_id, vendor_id, &member.member_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if let Some(saved) = draft.as_mut() {
        people::as_seen_by(member.role, [&mut *saved]);
        names_as_seen_by(&member, [saved]);
    }
    Ok(Json(VendorQuestionnaireDraftResponse {
        access: member,
        vendor_id: vendor_id.to_string(),
        draft,
    }))
}

#[utoipa::path(
    delete,
    path = "/api/vendors/{id}/review-questions/draft",
    operation_id = "deleteVendorReviewQuestionnaireDraft",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "In-progress questionnaire draft cleared", body = VendorQuestionnaireDraftResponse),
        (status = 400, description = "Invalid vendor ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace", body = ApiError),
        (status = 409, description = "The vendor has ended", body = ApiError),
        (status = 500, description = "Draft could not be cleared", body = ApiError)
    )
)]
pub async fn clear(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<VendorQuestionnaireDraftResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM vendors WHERE (workspace_id, id) = ($1, $2) FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }
    let status = sqlx::query_scalar::<_, VendorStatus>(
        "SELECT status FROM vendor_current WHERE (workspace_id, vendor_id) = ($1, $2)",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if status == VendorStatus::Ended {
        return Err(conflict(ErrorCode::VendorEnded));
    }
    sqlx::query(
        "DELETE FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VendorQuestionnaireDraftResponse {
        access: member,
        vendor_id: vendor_id.to_string(),
        draft: None,
    }))
}
