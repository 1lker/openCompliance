//! A signed-off review as evidence for a control: one restricted CSV document per review, pinned to
//! each control it is evidence for.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    AccessDecision, AccessReview, AccessReviewDeparture, AccessReviewDetail, AccessReviewSource,
    EarlierAccessDecision, bound_to_session, read_detail,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        document_pins::insert_pin,
        retirement::require_not_retired,
        revisions::{current_revision, require_control, require_own_control},
    },
    errors,
    evidence_documents::{
        self as documents, Classification, NewDocumentFields, OwnerCheck, Received, Staged,
        settings::DocumentLimits,
    },
    evidence_store::sha256,
    people::PersonRef,
    validation,
};
use open_compliance_core::{
    attachment::CSV_BOM,
    csv_export::{CRLF, CsvSeparator, write_row},
};

/// The file every signed-off review is stored as.
const FILE_NAME: &str = "access-review.csv";
/// What a review of a control in the starter library is called, to suggest a first control.
const CONTROL_TITLE: &str = "%access review%";

/// A control, by ID and current title.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewControl {
    pub id: String,
    pub title: String,
}

/// The document a signed-off review is stored as, and the controls it is evidence for.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewEvidence {
    pub document_id: String,
    pub controls: Vec<AccessReviewControl>,
}

/// Adds a signed-off review as evidence for a control.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddAccessReviewEvidence {
    pub workspace_id: String,
    pub member_id: String,
    pub control_id: String,
}

/// The review's document that still has its content.
async fn stored(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<Option<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT evidence.document_id FROM access_review_evidence evidence
         JOIN evidence_document_versions version
           ON (version.workspace_id, version.document_id, version.version)
            = (evidence.workspace_id, evidence.document_id, evidence.document_version)
         WHERE evidence.workspace_id = $1 AND evidence.review_id = $2
           AND version.tombstoned_at IS NULL",
    )
    .bind(workspace)
    .bind(review)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The evidence a review was added as, if any, with the controls it counts for today: a pin to an
/// earlier revision of a control is no evidence for the current one.
pub(super) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<Option<AccessReviewEvidence>, AppError> {
    let Some(document) = stored(&mut *connection, workspace, review).await? else {
        return Ok(None);
    };
    let controls: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT current.id::text, current.definition->>'title' FROM ({}) current
         WHERE EXISTS (SELECT 1 FROM control_document_pins pin
                       WHERE pin.workspace_id = $1 AND pin.document_id = $2 AND pin.removed_at IS NULL
                         AND (pin.control_id, pin.control_revision) = (current.id, current.revision))
         ORDER BY current.id",
        crate::control_register::current_control_definitions_including_retired()
    )))
    .bind(workspace)
    .bind(document)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(Some(AccessReviewEvidence {
        document_id: document.to_string(),
        controls: controls
            .into_iter()
            .map(|(id, title)| AccessReviewControl { id, title })
            .collect(),
    }))
}

/// The control to offer first: the one that the last review of the same schedule, or else any last
/// review, was added to, or else the only control named after access reviews.
pub(super) async fn suggested(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<Option<AccessReviewControl>, AppError> {
    let controls: Vec<(String, String, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH used AS (
             SELECT pin.control_id,
                    max(pin.id) AS last,
                    bool_or(earlier.schedule_id = this.schedule_id) AS repeats
             FROM access_reviews this
             JOIN access_reviews earlier ON earlier.workspace_id = this.workspace_id AND earlier.id <> this.id
             JOIN access_review_evidence evidence
               ON (evidence.workspace_id, evidence.review_id) = (earlier.workspace_id, earlier.id)
             JOIN control_document_pins pin
               ON (pin.workspace_id, pin.document_id) = (evidence.workspace_id, evidence.document_id)
              AND pin.removed_at IS NULL
             WHERE this.workspace_id = $1 AND this.id = $2
             GROUP BY pin.control_id
         )
         SELECT current.id::text, current.definition->>'title', used.control_id IS NOT NULL
         FROM ({}) current
         JOIN program_controls control ON control.workspace_id = $1 AND control.id = current.id
         LEFT JOIN used ON used.control_id = current.id
         WHERE control.retired_at IS NULL
           AND (used.control_id IS NOT NULL OR current.definition->>'title' ILIKE $3)
         ORDER BY used.repeats DESC NULLS LAST, used.last DESC NULLS LAST, current.id
         LIMIT 2",
        crate::control_register::current_control_definitions_including_retired()
    )))
    .bind(workspace)
    .bind(review)
    .bind(CONTROL_TITLE)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(match controls.as_slice() {
        [(id, title, true), ..] | [(id, title, false)] => Some(AccessReviewControl {
            id: id.clone(),
            title: title.clone(),
        }),
        _ => None,
    })
}

/// How the review names a member who has no display name, as its page does.
const NAME_NOT_SET: &str = "Name not set";

/// A person's name. The cell stays empty only when no person is on record.
fn name(person: &PersonRef) -> &str {
    match person.display_name.trim() {
        "" => NAME_NOT_SET,
        name => name,
    }
}

fn person(person: Option<&PersonRef>) -> String {
    person.map_or_else(String::new, |person| name(person).to_owned())
}

/// Where the reviewed accounts came from. A list a person supplied never reads like one a
/// connector read.
fn source_word(source: AccessReviewSource) -> &'static str {
    match source {
        AccessReviewSource::WorkspaceMembers => "workspace members",
        AccessReviewSource::PastedList => "pasted list",
        AccessReviewSource::Connected => "connected systems",
        AccessReviewSource::Csv => "uploaded CSV file",
    }
}

fn text(value: Option<&str>) -> String {
    value.unwrap_or_default().to_owned()
}

fn instant(value: Option<DateTime<Utc>>) -> String {
    value.map_or_else(String::new, |value| value.to_rfc3339())
}

fn day(value: Option<NaiveDate>) -> String {
    value.map_or_else(String::new, |value| value.to_string())
}

fn yes_or_no(value: bool) -> String {
    if value { "yes" } else { "no" }.to_owned()
}

fn decision_word(decision: AccessDecision) -> &'static str {
    match decision {
        AccessDecision::Keep => "keep",
        AccessDecision::Change => "change",
        AccessDecision::Revoke => "revoke",
    }
}

/// A replaced decision in one cell: the decision, who took it, when, and the reason they gave.
fn earlier_decision(earlier: &EarlierAccessDecision) -> String {
    let reason = earlier
        .reason
        .as_ref()
        .map_or_else(String::new, |reason| format!(": {reason}"));
    let left = match earlier.departure.as_ref().map(left) {
        Some(left) if !left.is_empty() => format!(" ({left})"),
        _ => String::new(),
    };
    format!(
        "{} by {} at {}{left}{reason}",
        decision_word(earlier.decision),
        name(&earlier.decided_by),
        earlier.decided_at.to_rfc3339()
    )
}

/// That the account's person had left when it was decided. Control owners and auditors read the file,
/// and on screen they would see neither the day nor what only the HR system said.
fn left(departure: &AccessReviewDeparture) -> &'static str {
    if departure.hr_only { "" } else { "left" }
}

/// The signed-off review as CSV: one line for each account, each naming the review it belongs to.
fn render(detail: &AccessReviewDetail) -> Result<Vec<u8>, AppError> {
    let AccessReviewDetail {
        review, accounts, ..
    } = detail;
    let former_managers = detail
        .former_managers
        .iter()
        .map(|former| {
            let day = former.ended_at.date_naive();
            format!("{} ({day})", name(&former.person))
        })
        .collect::<Vec<_>>()
        .join("; ");
    let unavailable = || AppError::internal(ErrorCode::ExportUnavailable);
    let mut out = CSV_BOM.as_bytes().to_vec();
    write_row(
        &mut out,
        [
            "system",
            "account",
            "name",
            "email",
            "role",
            "groups",
            "mfa",
            "last_activity",
            "decision",
            "reason",
            "reviewer",
            "decided_by",
            "decided_at",
            "person_when_decided",
            "removed_on",
            "removal_reference",
            "removal_recorded_by",
            "changed_on",
            "change_reference",
            "change_recorded_by",
            "service_account_responsible",
            "review",
            "accounts_as_of",
            "due_on",
            "signed_off_by",
            "signed_off_at",
            "signer_took_part",
            "decided_by_signer",
            "uninvolved_managers_who_lost_the_role_during_the_review",
            "earlier_decisions",
            "account_list_source",
            "account_list_source_note",
        ],
        CsvSeparator::Comma,
        CRLF,
    )
    .map_err(|_| unavailable())?;
    for account in accounts {
        let reviewer = review
            .system_reviewers
            .iter()
            .find(|system| account.provider.as_deref() == Some(system.provider.as_str()))
            .map_or(&review.reviewer, |system| &system.reviewer);
        write_row(
            &mut out,
            [
                text(account.provider.as_deref()),
                account.account.clone(),
                text(account.display_name.as_deref()),
                text(account.email.as_deref()),
                text(account.role.as_deref()),
                text(
                    account
                        .groups
                        .as_ref()
                        .map(|groups| groups.join(", "))
                        .as_deref(),
                ),
                match account.mfa {
                    Some(true) => "enabled",
                    Some(false) => "disabled",
                    None => "unknown",
                }
                .to_owned(),
                instant(account.last_activity),
                account.decision.map_or("", decision_word).to_owned(),
                text(account.reason.as_deref()),
                person(Some(reviewer)),
                person(account.decided_by.as_ref()),
                instant(account.decided_at),
                account.departure.as_ref().map_or("", left).to_owned(),
                day(account.removed_on),
                text(account.removal_reference.as_deref()),
                person(account.removal_recorded_by.as_ref()),
                day(account.changed_on),
                text(account.change_reference.as_deref()),
                person(account.change_recorded_by.as_ref()),
                person(
                    account
                        .service_account
                        .as_ref()
                        .map(|service| &service.responsible),
                ),
                review.system_name.clone(),
                instant(Some(account.fetched_at.unwrap_or(review.as_of))),
                day(Some(review.due_on)),
                person(review.signed_off_by.as_ref()),
                instant(review.signed_off_at),
                yes_or_no(review.signer_took_part),
                yes_or_no(
                    account.decided_by.as_ref().map(|decided| &decided.id)
                        == review.signed_off_by.as_ref().map(|signer| &signer.id),
                ),
                former_managers.clone(),
                account
                    .earlier_decisions
                    .iter()
                    .map(earlier_decision)
                    .collect::<Vec<_>>()
                    .join("; "),
                source_word(review.source).to_owned(),
                text(review.source_note.as_deref()),
            ],
            CsvSeparator::Comma,
            CRLF,
        )
        .map_err(|_| unavailable())?;
    }
    Ok(out)
}

/// Names the review by ID, not by its system: the title is also shown to those who may not read the
/// review, such as the owner of a control it is evidence for.
fn title(review: i64, signed_off_on: NaiveDate) -> String {
    format!(
        "Access review {review} · {}",
        signed_off_on.format("%d %b %Y")
    )
}

#[utoipa::path(
    post, path = "/api/access-reviews/{id}/evidence", operation_id = "addAccessReviewEvidence",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = AddAccessReviewEvidence,
    responses(
        (status = 200, description = "The signed-off review is a restricted document pinned to the control; adding it to the same control again changes nothing", body = AccessReviewDetail),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required or session does not match", body = ApiError),
        (status = 404, description = "Access review or control unavailable in this scope", body = ApiError),
        (status = 409, description = "Not signed off yet (access_review_not_ready), or the control is retired (control_retired)", body = ApiError),
        (status = 413, description = "The review exceeds the document size limit", body = ApiError),
        (status = 415, description = "CSV documents are disabled", body = ApiError),
        (status = 500, description = "Evidence could not be stored", body = ApiError),
        (status = 503, description = "Private storage unavailable", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AddAccessReviewEvidence>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let id = validation::positive_id(&id)?;
    let control = validation::positive_id(&input.control_id)?;
    // One at a time for each review, so that it never gets two documents.
    sqlx::query("SELECT FROM access_reviews WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&member.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    let Some(signed_off_at) = detail.review.signed_off_at else {
        return Err(errors::conflict(ErrorCode::AccessReviewNotReady));
    };
    require_control(&mut tx, &member, control, true).await?;
    require_own_control(&mut tx, &member, control).await?;
    require_not_retired(&mut tx, &member, control).await?;

    let store = documents::storage(&state)?;
    let bytes = render(&detail)?;
    let digest = sha256(&bytes);
    let mut wrote = false;
    let result = async {
        let document = match stored(&mut tx, &member.workspace_id, id).await? {
            Some(document) => document,
            None => {
                let limits = documents::configured(limits);
                store_document(
                    &state,
                    &mut tx,
                    &member,
                    &limits,
                    id,
                    &detail.review,
                    bytes,
                    &mut wrote,
                )
                .await?
            }
        };
        let revision = current_revision(&mut tx, &member, control).await?;
        let (pinned, removed): (bool, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE removed_at IS NULL) > 0,
                    count(*) FILTER (WHERE removed_at IS NOT NULL)
             FROM control_document_pins
             WHERE workspace_id = $1 AND control_id = $2 AND document_id = $3
               AND control_revision = $4",
        )
        .bind(&member.workspace_id)
        .bind(control)
        .bind(document)
        .bind(revision)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if !pinned {
            // A pin taken off the control keeps its request ID, so each one after it gets its own.
            let again = if removed == 0 {
                String::new()
            } else {
                format!(":{removed}")
            };
            let key =
                sha256(format!("access-review:{document}:{control}:{revision}{again}").as_bytes());
            insert_pin(
                &mut tx,
                &member,
                (control, revision),
                (document, 1),
                signed_off_at.date_naive(),
                &key,
                None,
            )
            .await?;
        }
        read_detail(&mut tx, &member, id).await
    }
    .await;
    let committed = match result {
        Ok(detail) => tx
            .commit()
            .await
            .map(|()| detail)
            .map_err(errors::database_unavailable),
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    };
    if committed.is_err() && wrote {
        documents::discard_unreferenced_object(&state.pool, store, &digest).await;
    }
    committed.map(Json)
}

/// Stores the review as a restricted document of `member` and records it as the review's evidence.
#[allow(clippy::too_many_arguments)]
async fn store_document(
    state: &AppState,
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    member: &Member,
    limits: &DocumentLimits,
    id: i64,
    review: &AccessReview,
    bytes: Vec<u8>,
    wrote: &mut bool,
) -> Result<i64, AppError> {
    let file =
        documents::verify_import_file(limits, FILE_NAME, &bytes).map_err(|error| match error {
            documents::ImportFileError::TooLarge => {
                AppError::payload_too_large(ErrorCode::DocumentTooLarge)
            }
            documents::ImportFileError::UnsupportedType => AppError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                ErrorCode::DocumentTypeNotAllowed,
            ),
            _ => errors::invalid(),
        })?;
    // The document that retention emptied, if any, keeps its own request and its own row, so that who
    // may read it never widens.
    let emptied: Option<i64> = sqlx::query_scalar(
        "SELECT max(document_id) FROM access_review_evidence WHERE workspace_id = $1 AND review_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let request = sha256(format!("access-review:{id}:{}", emptied.unwrap_or_default()).as_bytes());
    let title = title(id, review.signed_off_at.unwrap_or_default().date_naive());
    let staged = documents::stage_document(
        state,
        tx,
        member,
        NewDocumentFields {
            title: &title,
            classification: Classification::Restricted,
            owner_member_id: &member.member_id,
            request_id: &request,
            evidence_request: None,
            api_token_id: None,
        },
        Received {
            digest: file.digest,
            content_type: file.content_type,
            file_name: file.file_name,
            bytes: bytes.into(),
        },
        OwnerCheck::FromRecord,
        wrote,
    )
    .await?;
    let (Staged::Created(upload) | Staged::Replayed(upload)) = staged;
    let document = validation::positive_id(&upload.document.id)?;
    sqlx::query(
        "INSERT INTO access_review_evidence (workspace_id, review_id, document_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(document)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(document)
}
