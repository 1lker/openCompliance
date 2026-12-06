//! Evidence upload through an API token. A token with the upload scope names the controls and the
//! evidence requests it may upload files to; it uploads to no other. A file goes through the same
//! checks as any upload (`evidence_documents::receive`: name, type, size, content and hash, from
//! the deployment's document limits) and is stored as a document with its first version, under
//! the token's creator and naming the token. Uploaded to a control, the version is pinned to the
//! control's current revision. Uploaded to an evidence request, it is submitted for that request
//! and waits for a reviewer like any submission. Activity records both steps under the creator,
//! with the token's name.

use axum::{
    Extension, Json,
    body::Body,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use open_compliance_core::api_tokens::{
    self, ApiToken, TokenControl, TokenEvidenceRequest, TokenRefusal,
};

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error,
    control_register::{
        PAGE_SIZE, document_pins, evidence_requests,
        revisions::{current_revision, require_control},
        text,
    },
    custom_rules::IDEMPOTENCY_KEY_HEADER,
    evidence_documents::{
        self, Classification, NewDocumentFields, OwnerCheck, Staged, TITLE_LIMIT, Upload,
        settings::DocumentLimits,
    },
    valid_id,
};

/// SQL: the title of the control `control` (a `program_controls` row) in its current revision.
fn current_control_title(control: &str) -> String {
    format!(
        "COALESCE((SELECT revision.definition->>'title' FROM program_control_revisions revision
                   WHERE (revision.workspace_id, revision.control_id) = ({control}.workspace_id, {control}.id)
                   ORDER BY revision.revision DESC LIMIT 1), {control}.title)"
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChoiceQuery {
    after: Option<String>,
}

/// The controls a new token's upload scope may name, a page at a time.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ApiTokenControlChoices)]
pub struct ControlChoices {
    access: Member,
    /// By ID.
    controls: Vec<TokenControl>,
    #[schema(required = true)]
    next_after: Option<String>,
}

/// The evidence requests a new token's upload scope may name, a page at a time.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ApiTokenEvidenceRequestChoices)]
pub struct EvidenceRequestChoices {
    access: Member,
    /// By ID: the requests that wait for a submission, that is open or returned.
    evidence_requests: Vec<TokenEvidenceRequest>,
    #[schema(required = true)]
    next_after: Option<String>,
}

/// A record ID, or `None` for anything else.
fn record_id(value: &str) -> Option<i64> {
    value
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == value)
}

/// The cursor of a choice list: the ID the preceding page ended with.
fn choice_cursor(
    query: Result<Query<ChoiceQuery>, QueryRejection>,
) -> Result<Option<i64>, ApiFailure> {
    let Query(query) = query.map_err(|_| access::invalid())?;
    query
        .after
        .as_deref()
        .map(|after| record_id(after).ok_or_else(access::invalid))
        .transpose()
}

/// One page of `PAGE_SIZE` choices and the cursor of the next, from a read of one more.
fn page<T>(mut choices: Vec<T>, id: impl Fn(&T) -> &str) -> (Vec<T>, Option<String>) {
    if choices.len() > PAGE_SIZE {
        choices.truncate(PAGE_SIZE);
        let next = choices.last().map(|choice| id(choice).to_owned());
        (choices, next)
    } else {
        (choices, None)
    }
}

#[utoipa::path(
    get, path = "/api/api-tokens/upload-targets/controls", operation_id = "listApiTokenControlChoices",
    params(("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 of the workspace's controls by ID, with their current titles, for a token's upload scope", body = ControlChoices),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 404, description = "API tokens are unavailable in this mode", body = ApiError),
        (status = 500, description = "The controls could not be read", body = ApiError)
    )
)]
pub async fn control_choices(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ChoiceQuery>, QueryRejection>,
) -> Result<Json<ControlChoices>, ApiFailure> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let after = choice_cursor(query)?;
    let controls = sqlx::query_as::<_, TokenControl>(&format!(
        "SELECT control.id::text AS id, {title} AS title FROM program_controls control
         WHERE control.workspace_id = $1 AND ($2::bigint IS NULL OR control.id > $2)
         ORDER BY control.id LIMIT $3",
        title = current_control_title("control"),
    ))
    .bind(&actor.workspace_id)
    .bind(after)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    let (controls, next_after) = page(controls, |control| &control.id);
    Ok(Json(ControlChoices {
        access: actor,
        controls,
        next_after,
    }))
}

#[utoipa::path(
    get, path = "/api/api-tokens/upload-targets/evidence-requests", operation_id = "listApiTokenEvidenceRequestChoices",
    params(("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 of the workspace's evidence requests that wait for a submission, by ID, for a token's upload scope", body = EvidenceRequestChoices),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 404, description = "API tokens are unavailable in this mode", body = ApiError),
        (status = 500, description = "The evidence requests could not be read", body = ApiError)
    )
)]
pub async fn evidence_request_choices(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ChoiceQuery>, QueryRejection>,
) -> Result<Json<EvidenceRequestChoices>, ApiFailure> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let after = choice_cursor(query)?;
    let requests = sqlx::query_as::<_, TokenEvidenceRequest>(&format!(
        "SELECT request.id::text AS id, control.id::text AS control_id,
                {title} AS control_title, request.prompt
         FROM control_evidence_requests request
         JOIN program_controls control
           ON (control.workspace_id, control.id) = (request.workspace_id, request.control_id)
         WHERE request.workspace_id = $1 AND ($2::bigint IS NULL OR request.id > $2)
           AND {awaiting}
         ORDER BY request.id LIMIT $3",
        title = current_control_title("control"),
        awaiting = evidence_requests::REQUEST_AWAITING_SUBMISSION,
    ))
    .bind(&actor.workspace_id)
    .bind(after)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    let (evidence_requests, next_after) = page(requests, |request| &request.id);
    Ok(Json(EvidenceRequestChoices {
        access: actor,
        evidence_requests,
        next_after,
    }))
}

/// What an upload names besides its file.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceFile {
    title: String,
    classification: Classification,
    file_name: String,
    sha256: String,
    /// The day the evidenced activity happened, or the as-of date.
    evidence_on: NaiveDate,
    /// The period the file covers, for an evidence request that does not ask for one itself.
    covers_from: Option<NaiveDate>,
    covers_to: Option<NaiveDate>,
}

/// A file a token uploaded, and where it went.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UploadedEvidence {
    document_id: String,
    version: i32,
    /// SHA-256 the server computed over the stored bytes, prefixed with sha256:.
    digest: String,
    size_bytes: i64,
    content_type: String,
    file_name: String,
    uploaded_at: DateTime<Utc>,
    /// The control the file is evidence for.
    control_id: String,
    /// For an upload to an evidence request, the request the file was submitted for; it waits
    /// for a reviewer. Null for an upload to a control, which pins the file to the control.
    #[schema(required = true)]
    evidence_request_id: Option<String>,
}

impl UploadedEvidence {
    fn new(upload: Upload, control_id: i64, evidence_request_id: Option<i64>) -> Self {
        let version = upload.version;
        Self {
            document_id: upload.document.id,
            version: version.version,
            digest: version.digest,
            size_bytes: version.size_bytes,
            content_type: version.content_type,
            file_name: version.file_name,
            uploaded_at: version.uploaded_at,
            control_id: control_id.to_string(),
            evidence_request_id: evidence_request_id.map(|id| id.to_string()),
        }
    }
}

/// The member a token acts as: its creator, who answers for what it does. The document,
/// pin and submission writes it reuses read only its workspace and member ID.
fn token_actor(token: &ApiToken) -> Member {
    Member::new(
        &token.workspace_id,
        &token.created_by_member_id,
        Role::Operator,
        &[],
    )
}

/// The request's one idempotency key.
fn idempotency_key(headers: &HeaderMap) -> Result<String, ApiFailure> {
    let mut keys = headers.get_all(IDEMPOTENCY_KEY_HEADER).iter();
    keys.next()
        .filter(|_| keys.next().is_none())
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .map(str::to_owned)
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "idempotency_key_required"))
}

fn key_reused() -> ApiFailure {
    api_error(StatusCode::CONFLICT, "idempotency_key_reused")
}

/// Where an upload goes: a control, or an evidence request of a control.
#[derive(Clone, Copy)]
enum Target {
    Control(i64),
    EvidenceRequest(i64),
}

/// The control the token's scope names for `target`, or `None` when its scope does not name it
/// (also when it does not exist or belongs to another workspace).
async fn scoped_control(
    connection: &mut PgConnection,
    token: &ApiToken,
    target: Option<Target>,
) -> Result<Option<i64>, ApiFailure> {
    let (statement, id) = match target {
        None => return Ok(None),
        Some(Target::Control(id)) => (
            "SELECT control_id FROM api_token_controls
             WHERE workspace_id = $1 AND token_id = $2 AND control_id = $3",
            id,
        ),
        Some(Target::EvidenceRequest(id)) => (
            "SELECT control_id FROM api_token_evidence_requests
             WHERE workspace_id = $1 AND token_id = $2 AND evidence_request_id = $3",
            id,
        ),
    };
    sqlx::query_scalar::<_, i64>(statement)
        .bind(&token.workspace_id)
        .bind(token.id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)
}

/// The token's transaction and the control its scope names for the target. A target outside the
/// scope is refused as a scope the token does not hold, and recorded, whether or not it exists.
async fn admitted(
    state: &AppState,
    headers: &HeaderMap,
    target: Option<Target>,
) -> Result<(Transaction<'static, Postgres>, ApiToken, i64), TokenRefusal> {
    let (mut tx, token) = api_tokens::guard(state, headers).await?;
    match scoped_control(&mut tx, &token, target).await? {
        Some(control) => Ok((tx, token, control)),
        None => Err(api_tokens::refuse_out_of_scope(tx, &token).await),
    }
}

fn target_from(
    path: Result<Path<String>, PathRejection>,
    kind: fn(i64) -> Target,
) -> Option<Target> {
    path.ok().and_then(|Path(id)| record_id(&id)).map(kind)
}

#[utoipa::path(
    post, path = "/api/v1/controls/{controlId}/files", operation_id = "uploadControlEvidenceFile",
    params(
        ("controlId" = String, Path, description = "A control the token's upload scope names"),
        ("Idempotency-Key" = String, Header, description = "Lowercase letters, digits, hyphens and underscores, at most 64. The same key sent again with the same upload returns what it stored and stores nothing"),
        ("title" = String, Query, description = "Document title, up to 160 characters"),
        ("classification" = Classification, Query, description = "Document classification"),
        ("fileName" = String, Query, description = "Original file name"),
        ("sha256" = String, Query, description = "SHA-256 of the file computed by the client, prefixed with sha256:"),
        ("evidenceOn" = NaiveDate, Query, description = "The date the file is evidence for")
    ),
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the deployment's document allow-list, and the file name extension and leading bytes must match it; the size limit is the deployment's document limit.", content_type = "application/octet-stream"),
    responses(
        (status = 201, description = "Stored as a document under the token's creator, labelled as uploaded through the token, and pinned to the control's current revision. Recorded in Activity with the token's name", body = UploadedEvidence),
        (status = 200, description = "The idempotency key was sent before with the same upload: what it stored", body = UploadedEvidence),
        (status = 400, description = "Missing, repeated or invalid idempotency key, invalid metadata or file name, an empty file, or the declared hash does not match the bytes", body = ApiError),
        (status = 401, description = "Missing, invalid, expired or revoked token", body = ApiError),
        (status = 403, description = "scope_not_granted, recorded in Activity: the token's upload scope does not name this control, or it does not exist", body = ApiError),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 409, description = "The idempotency key was sent before with a different upload", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or leading bytes do not match it", body = ApiError),
        (status = 429, description = "Rate limited", body = ApiError),
        (status = 500, description = "The file could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn upload_to_control(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    query: Result<Query<EvidenceFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<UploadedEvidence>), TokenRefusal> {
    upload(
        &state,
        limits,
        target_from(path, Target::Control),
        &headers,
        query,
        body,
    )
    .await
}

#[utoipa::path(
    post, path = "/api/v1/evidence-requests/{evidenceRequestId}/files", operation_id = "uploadEvidenceRequestFile",
    params(
        ("evidenceRequestId" = String, Path, description = "An evidence request the token's upload scope names"),
        ("Idempotency-Key" = String, Header, description = "Lowercase letters, digits, hyphens and underscores, at most 64. The same key sent again with the same upload returns what it stored and stores nothing"),
        ("title" = String, Query, description = "Document and submission title, up to 160 characters"),
        ("classification" = Classification, Query, description = "Document classification"),
        ("fileName" = String, Query, description = "Original file name"),
        ("sha256" = String, Query, description = "SHA-256 of the file computed by the client, prefixed with sha256:"),
        ("evidenceOn" = NaiveDate, Query, description = "The day the evidenced activity happened, or the as-of date; within the period the request asks for"),
        ("coversFrom" = Option<NaiveDate>, Query, description = "With coversTo, the period the file covers, for a request that asks for no period"),
        ("coversTo" = Option<NaiveDate>, Query, description = "With coversFrom, the last day of the period the file covers")
    ),
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the deployment's document allow-list, and the file name extension and leading bytes must match it; the size limit is the deployment's document limit.", content_type = "application/octet-stream"),
    responses(
        (status = 201, description = "Stored as a document under the token's creator, labelled as uploaded through the token, and submitted for the request, where it waits for a reviewer. The operator who asked for the evidence owns the document. Recorded in Activity with the token's name", body = UploadedEvidence),
        (status = 200, description = "The idempotency key was sent before with the same upload: what it stored", body = UploadedEvidence),
        (status = 400, description = "Missing, repeated or invalid idempotency key, invalid metadata, period or file name, an empty file, the declared hash does not match the bytes, or an evidence date outside the period the request asks for (evidence_date_outside_period)", body = ApiError),
        (status = 401, description = "Missing, invalid, expired or revoked token", body = ApiError),
        (status = 403, description = "scope_not_granted, recorded in Activity: the token's upload scope does not name this evidence request, or it does not exist", body = ApiError),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 409, description = "The idempotency key was sent before with a different upload, or the request does not wait for a submission (evidence_request_already_submitted)", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or leading bytes do not match it", body = ApiError),
        (status = 422, description = "The evidence date or the declared period ends after the upload (evidence_date_after_upload)", body = ApiError),
        (status = 429, description = "Rate limited", body = ApiError),
        (status = 500, description = "The file could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn upload_to_evidence_request(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    query: Result<Query<EvidenceFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<UploadedEvidence>), TokenRefusal> {
    upload(
        &state,
        limits,
        target_from(path, Target::EvidenceRequest),
        &headers,
        query,
        body,
    )
    .await
}

/// An upload's checked metadata.
struct ValidFile {
    title: String,
    classification: Classification,
    file_name: String,
    sha256: String,
    evidence_on: NaiveDate,
    covers: Option<(NaiveDate, NaiveDate)>,
}

impl EvidenceFile {
    fn validate(self, target: Target) -> Result<ValidFile, ApiFailure> {
        let title = text(&self.title, TITLE_LIMIT)?;
        let covers = match (self.covers_from, self.covers_to) {
            (None, None) => None,
            // A pin carries one evidence date; only a submission names a period.
            (Some(from), Some(to)) if matches!(target, Target::EvidenceRequest(_)) => {
                Some((from, to))
            }
            _ => return Err(access::invalid()),
        };
        let in_range = |day: NaiveDate| (1..=9999).contains(&chrono::Datelike::year(&day));
        if !in_range(self.evidence_on)
            || covers.is_some_and(|(from, to)| !in_range(from) || !in_range(to))
        {
            return Err(access::invalid());
        }
        Ok(ValidFile {
            title,
            classification: self.classification,
            file_name: self.file_name,
            sha256: self.sha256,
            evidence_on: self.evidence_on,
            covers,
        })
    }
}

async fn upload(
    state: &AppState,
    limits: Option<Extension<DocumentLimits>>,
    target: Option<Target>,
    headers: &HeaderMap,
    query: Result<Query<EvidenceFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<UploadedEvidence>), TokenRefusal> {
    // The body streams with no pooled connection held: the token and its scope are checked before
    // it is read and again, in the transaction that stores it, after it arrived.
    let (tx, _, _) = admitted(state, headers, target).await?;
    tx.commit().await.map_err(access::unavailable)?;
    let Some(target) = target else {
        return Err(access::unavailable(sqlx::Error::RowNotFound).into());
    };
    let key = idempotency_key(headers)?;
    let Query(input) = query.map_err(|_| access::invalid())?;
    let input = input.validate(target)?;
    evidence_documents::storage(state)?;
    let limits = evidence_documents::configured(limits);
    let received = evidence_documents::receive(
        &limits,
        headers,
        &input.file_name,
        Some(&input.sha256),
        body,
    )
    .await?;
    let (mut tx, token, control_id) = admitted(state, headers, Some(target)).await?;
    let actor = token_actor(&token);
    require_control(&mut tx, &actor, control_id, true).await?;
    let request_key = format!("api-token-{}-{key}", token.id);
    let evidence_request = match target {
        Target::Control(_) => None,
        Target::EvidenceRequest(id) => Some(id),
    };
    // The owner: the operator who asked for the evidence, as for an assignee's upload; for a
    // control, the token's creator.
    let owner = match evidence_request {
        Some(id) => sqlx::query_scalar::<_, String>(
            "SELECT requested_by_member_id FROM control_evidence_requests
             WHERE workspace_id = $1 AND control_id = $2 AND id = $3",
        )
        .bind(&token.workspace_id)
        .bind(control_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?,
        None => token.created_by_member_id.clone(),
    };
    let request_digest = Sha256::digest(
        serde_json::to_vec(&(
            evidence_request,
            control_id,
            &input.title,
            input.classification,
            &input.file_name,
            &received.digest,
            input.evidence_on,
            input.covers,
        ))
        .map_err(|_| access::invalid())?,
    );
    let digest = received.digest.clone();
    let staged = evidence_documents::stage_document(
        state,
        &mut tx,
        &actor,
        NewDocumentFields {
            title: &input.title,
            classification: input.classification,
            owner_member_id: &owner,
            request_id: &request_key,
            evidence_request: evidence_request.map(|id| (control_id, id)),
            api_token_id: Some(token.id),
        },
        received,
        OwnerCheck::FromRecord,
    )
    .await
    .map_err(|failure| {
        if failure.0 == StatusCode::CONFLICT {
            key_reused()
        } else {
            failure
        }
    })?;
    let (status, upload) = match staged {
        Staged::Replayed(upload) => {
            let same = match evidence_request {
                Some(request_id) => evidence_requests::token_submission_by_key(
                    &mut tx,
                    &actor,
                    control_id,
                    &request_key,
                )
                .await?
                .is_some_and(|(saved, saved_digest)| {
                    saved == request_id && saved_digest.as_slice() == request_digest.as_slice()
                }),
                None => pinned_by_key(&mut tx, &actor, &request_key)
                    .await?
                    .is_some_and(|(control, evidence_on)| {
                        control == control_id && evidence_on == input.evidence_on
                    }),
            };
            if !same {
                return Err(key_reused().into());
            }
            (StatusCode::OK, upload)
        }
        Staged::Created(upload) => {
            let attached = attach(
                &mut tx,
                &actor,
                (control_id, evidence_request),
                &upload,
                &input,
                (&request_key, request_digest.as_slice()),
                token.id,
            )
            .await;
            if let Err(failure) = attached {
                drop(tx);
                discard(state, &digest).await;
                return Err(failure.into());
            }
            (StatusCode::CREATED, upload)
        }
    };
    if let Err(failure) = tx.commit().await.map_err(access::unavailable) {
        if status == StatusCode::CREATED {
            discard(state, &digest).await;
        }
        return Err(failure.into());
    }
    Ok((
        status,
        Json(UploadedEvidence::new(upload, control_id, evidence_request)),
    ))
}

/// Pins the stored version to the control, or submits it for the evidence request, naming the
/// token in Activity.
async fn attach(
    tx: &mut Transaction<'static, Postgres>,
    actor: &Member,
    (control_id, evidence_request): (i64, Option<i64>),
    upload: &Upload,
    input: &ValidFile,
    (request_key, request_digest): (&str, &[u8]),
    token: i64,
) -> Result<(), ApiFailure> {
    let document = upload
        .document
        .id
        .parse::<i64>()
        .map_err(|_| access::invalid())?;
    let version = upload.version.version;
    match evidence_request {
        None => {
            let revision = current_revision(tx, actor, control_id).await?;
            document_pins::insert_pin(
                tx,
                actor,
                (control_id, revision),
                (document, version),
                input.evidence_on,
                request_key,
                Some(token),
            )
            .await?;
        }
        Some(request_id) => {
            let content_digest = upload
                .version
                .digest
                .trim_start_matches("sha256:")
                .to_owned();
            evidence_requests::submit_token_upload(
                tx,
                actor,
                (control_id, request_id),
                evidence_requests::TokenSubmission {
                    title: &input.title,
                    evidence_on: input.evidence_on,
                    covers: input.covers,
                    document: (document, version, &content_digest),
                    request_key,
                    request_digest,
                },
                token,
            )
            .await?;
        }
    }
    Ok(())
}

/// The control and evidence date of the pin an earlier upload of the token's creator made under
/// this key.
async fn pinned_by_key(
    connection: &mut PgConnection,
    actor: &Member,
    request_key: &str,
) -> Result<Option<(i64, NaiveDate)>, ApiFailure> {
    sqlx::query_as(
        "SELECT control_id, evidence_on FROM control_document_pins
         WHERE workspace_id = $1 AND pinned_by_member_id = $2 AND request_id = $3",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_key)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

/// Removes the stored object of an upload whose transaction did not commit, unless another
/// record names it.
async fn discard(state: &AppState, digest: &str) {
    if let Ok(store) = evidence_documents::storage(state) {
        evidence_documents::discard_unreferenced(&state.pool, store, digest).await;
    }
}
