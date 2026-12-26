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
use open_compliance_core::invalid_field::{
    InField, InvalidFieldError, invalid_field, missing_field, refused_query,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use open_compliance_core::api_tokens::{self, ApiToken, TokenControl, TokenEvidenceRequest};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        PAGE_SIZE, TITLE_MAX, document_pins,
        evidence_requests::{self, PreparedTokenSubmission},
        retirement::require_not_retired,
        revisions::{current_revision, require_control},
    },
    errors::{conflict, database_unavailable, invalid},
    evidence_documents::{
        self, Classification, NewDocumentFields, OwnerCheck, Staged, TITLE_LIMIT, Upload,
        settings::DocumentLimits,
    },
    route_guard,
    validation::{parse_positive_id, positive_id, text},
};

/// SQL: the title of the control `control` (a `program_controls` row) in its current revision.
fn current_control_title(control: &str) -> String {
    format!(
        "COALESCE((SELECT revision.definition->>'title' FROM program_control_revisions revision
                   WHERE (revision.workspace_id, revision.control_id) = ({control}.workspace_id, {control}.id)
                   ORDER BY revision.revision DESC LIMIT 1), {control}.title)"
    )
}

/// SQL: the owner of the control `control` (a `program_controls` row) in its current revision.
fn current_control_owner(control: &str) -> String {
    format!(
        "COALESCE((SELECT revision.definition->>'ownerMemberId' FROM program_control_revisions revision
                   WHERE (revision.workspace_id, revision.control_id) = ({control}.workspace_id, {control}.id)
                   ORDER BY revision.revision DESC LIMIT 1), {control}.owner_member_id)"
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChoiceQuery {
    after: Option<String>,
    q: Option<String>,
}

/// A choice list's read: the cursor of the page and the text the choices must hold.
struct ChoiceRead {
    after: Option<i64>,
    search: Option<String>,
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

/// The cursor of a choice list (the ID the preceding page ended with) and its search text, which is
/// bounded as the registers bound theirs.
fn choice_read(query: Result<Query<ChoiceQuery>, QueryRejection>) -> Result<ChoiceRead, AppError> {
    let Query(query) = query.map_err(|_| invalid())?;
    let after = query.after.as_deref().map(positive_id).transpose()?;
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.contains('\0') || value.chars().count() > TITLE_MAX) {
        return Err(invalid());
    }
    Ok(ChoiceRead {
        after,
        search: search.map(str::to_owned),
    })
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
    params(
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page"),
        ("q" = Option<String>, Query, description = "Text the control's current title contains, ignoring case; at most 160 characters")
    ),
    responses(
        (status = 200, description = "Up to 30 of the workspace's controls by ID, with their current titles, for a token's upload scope", body = ControlChoices),
        (status = 400, description = "Invalid page cursor or search text", body = ApiError),
        (status = 404, description = "API tokens are unavailable in this mode", body = ApiError),
        (status = 500, description = "The controls could not be read", body = ApiError)
    )
)]
pub async fn control_choices(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ChoiceQuery>, QueryRejection>,
) -> Result<Json<ControlChoices>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let ChoiceRead { after, search } = choice_read(query)?;
    let controls = if let Some(own) = actor.contribution_scope() {
        sqlx::query_as::<_, TokenControl>(sqlx::AssertSqlSafe(format!(
            "SELECT control.id::text AS id, {title} AS title FROM program_controls control
             WHERE control.workspace_id = $1 AND ($2::bigint IS NULL OR control.id > $2)
               AND ($5::text IS NULL OR strpos(lower({title}), lower($5)) > 0)
               AND {owner} = $4
             ORDER BY control.id LIMIT $3",
            title = current_control_title("control"),
            owner = current_control_owner("control"),
        )))
        .bind(&actor.workspace_id)
        .bind(after)
        .bind((PAGE_SIZE + 1) as i64)
        .bind(own)
        .bind(search.as_deref())
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?
    } else {
        sqlx::query_as::<_, TokenControl>(sqlx::AssertSqlSafe(format!(
            "SELECT control.id::text AS id, {title} AS title FROM program_controls control
             WHERE control.workspace_id = $1 AND ($2::bigint IS NULL OR control.id > $2)
               AND ($4::text IS NULL OR strpos(lower({title}), lower($4)) > 0)
             ORDER BY control.id LIMIT $3",
            title = current_control_title("control"),
        )))
        .bind(&actor.workspace_id)
        .bind(after)
        .bind((PAGE_SIZE + 1) as i64)
        .bind(search.as_deref())
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?
    };
    tx.commit().await.map_err(database_unavailable)?;
    let (controls, next_after) = page(controls, |control| &control.id);
    Ok(Json(ControlChoices {
        access: actor,
        controls,
        next_after,
    }))
}

#[utoipa::path(
    get, path = "/api/api-tokens/upload-targets/evidence-requests", operation_id = "listApiTokenEvidenceRequestChoices",
    params(
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page"),
        ("q" = Option<String>, Query, description = "Text the request's prompt or its control's current title contains, ignoring case; at most 160 characters")
    ),
    responses(
        (status = 200, description = "Up to 30 of the workspace's evidence requests that wait for a submission, by ID, for a token's upload scope", body = EvidenceRequestChoices),
        (status = 400, description = "Invalid page cursor or search text", body = ApiError),
        (status = 404, description = "API tokens are unavailable in this mode", body = ApiError),
        (status = 500, description = "The evidence requests could not be read", body = ApiError)
    )
)]
pub async fn evidence_request_choices(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ChoiceQuery>, QueryRejection>,
) -> Result<Json<EvidenceRequestChoices>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let ChoiceRead { after, search } = choice_read(query)?;
    let requests = sqlx::query_as::<_, TokenEvidenceRequest>(sqlx::AssertSqlSafe(format!(
        "SELECT request.id::text AS id, control.id::text AS control_id,
                {title} AS control_title, request.prompt
         FROM control_evidence_requests request
         JOIN program_controls control
           ON (control.workspace_id, control.id) = (request.workspace_id, request.control_id)
         WHERE request.workspace_id = $1 AND ($2::bigint IS NULL OR request.id > $2)
           AND request.assignee_member_id = $4
           AND {awaiting}
           AND ($5::text IS NULL OR strpos(lower(request.prompt), lower($5)) > 0
                OR strpos(lower({title}), lower($5)) > 0)
         ORDER BY request.id LIMIT $3",
        title = current_control_title("control"),
        awaiting = evidence_requests::REQUEST_AWAITING_SUBMISSION,
    )))
    .bind(&actor.workspace_id)
    .bind(after)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(&actor.member_id)
    .bind(search.as_deref())
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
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

fn key_reused() -> AppError {
    conflict(ErrorCode::IdempotencyKeyReused)
}

/// Which upload route was called.
#[derive(Clone, Copy)]
enum TargetKind {
    Control,
    EvidenceRequest,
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
) -> Result<Option<i64>, AppError> {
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
        .bind(token.principal_id())
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)
}

/// Whether the token's creator can currently upload evidence to `target` in the browser.
async fn creator_may_upload_to_target(
    connection: &mut PgConnection,
    creator: &Member,
    target: Target,
    control_id: i64,
) -> Result<bool, AppError> {
    match target {
        Target::Control(id) => {
            if !route_guard::OWN_CONTROLS.admits(creator) {
                return Ok(false);
            }
            let Some(own) = creator.contribution_scope() else {
                return Ok(true);
            };
            let owner = sqlx::query_scalar::<_, Option<String>>(sqlx::AssertSqlSafe(format!(
                "SELECT {owner} FROM program_controls control
                 WHERE control.workspace_id = $1 AND control.id = $2",
                owner = current_control_owner("control"),
            )))
            .bind(&creator.workspace_id)
            .bind(id)
            .fetch_optional(connection)
            .await
            .map_err(database_unavailable)?
            .flatten();
            Ok(owner.as_deref() == Some(own))
        }
        Target::EvidenceRequest(request_id) => {
            if !route_guard::ASSIGNED_WORK.admits(creator) {
                return Ok(false);
            }
            let assignee = sqlx::query_scalar::<_, String>(
                "SELECT assignee_member_id FROM control_evidence_requests
                 WHERE workspace_id = $1 AND control_id = $2 AND id = $3",
            )
            .bind(&creator.workspace_id)
            .bind(control_id)
            .bind(request_id)
            .fetch_optional(connection)
            .await
            .map_err(database_unavailable)?;
            Ok(assignee.as_deref() == Some(creator.member_id.as_str()))
        }
    }
}

/// The token's transaction and the control its scope names for the target. A creator who lost the
/// right to upload to this target kind or target gets the same refusal as an unknown token, so
/// nothing leaks. Otherwise, a target outside the scope is refused as a scope the token does not
/// hold, and recorded, whether or not it exists.
async fn admitted(
    state: &AppState,
    headers: &HeaderMap,
    kind: TargetKind,
    target: Option<Target>,
    lock_control: bool,
) -> Result<(Transaction<'static, Postgres>, ApiToken, i64), AppError> {
    let (mut tx, token) = api_tokens::guard(state, headers).await?;
    let kind_allowed = match kind {
        TargetKind::Control => route_guard::OWN_CONTROLS.admits(&token.creator),
        TargetKind::EvidenceRequest => route_guard::ASSIGNED_WORK.admits(&token.creator),
    };
    if !kind_allowed {
        return Err(api_tokens::invalid_token());
    }
    let Some(control) = scoped_control(&mut tx, &token, target).await? else {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    };
    let Some(target) = target else {
        return Err(api_tokens::invalid_token());
    };
    if lock_control {
        require_control(&mut tx, &token.creator, control, true).await?;
    }
    if token.service_account_id.is_none()
        && !creator_may_upload_to_target(&mut tx, &token.creator, target, control).await?
    {
        return Err(api_tokens::invalid_token());
    }
    Ok((tx, token, control))
}

fn target_from(
    path: Result<Path<String>, PathRejection>,
    kind: fn(i64) -> Target,
) -> Option<Target> {
    path.ok()
        .and_then(|Path(id)| parse_positive_id(&id))
        .map(kind)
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
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the deployment's document allow-list, and the file name extension and contents must match it; the size limit is the deployment's document limit.", content_type = "application/octet-stream"),
    responses(
        (status = 201, description = "Stored as a document under the token's creator, labelled as uploaded through the token, and pinned to the control's current revision. Recorded in Activity with the token's name", body = UploadedEvidence),
        (status = 200, description = "The idempotency key was sent before with the same upload: what it stored", body = UploadedEvidence),
        (status = 400, description = "Missing, repeated or invalid idempotency key, invalid metadata (which `field` and `problem` name) or file name, an empty file, or the declared hash does not match the bytes", body = InvalidFieldError),
        (status = 403, description = "scope_not_granted, recorded in Activity: the token's upload scope does not name this control, or it does not exist", body = ApiError),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 409, description = "The idempotency key was sent before with a different upload", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "The file could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn upload_to_control(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    query: Result<Query<EvidenceFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<UploadedEvidence>), AppError> {
    upload(
        &state,
        limits,
        TargetKind::Control,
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
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the deployment's document allow-list, and the file name extension and contents must match it; the size limit is the deployment's document limit.", content_type = "application/octet-stream"),
    responses(
        (status = 201, description = "Stored as a document under the token's creator, labelled as uploaded through the token, and submitted for the request, where it waits for a reviewer. The operator who asked for the evidence owns the document. Recorded in Activity with the token's name", body = UploadedEvidence),
        (status = 200, description = "The idempotency key was sent before with the same upload: what it stored", body = UploadedEvidence),
        (status = 400, description = "Missing, repeated or invalid idempotency key, invalid metadata (which `field` and `problem` name), period or file name, an empty file, the declared hash does not match the bytes, or an evidence date outside the period the request asks for (evidence_date_outside_period)", body = InvalidFieldError),
        (status = 403, description = "scope_not_granted, recorded in Activity: the token's upload scope does not name this evidence request, or it does not exist", body = ApiError),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 409, description = "The idempotency key was sent before with a different upload, or the request does not wait for a submission (evidence_request_already_submitted, or evidence_request_covered when passing evidence for its period came first)", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The evidence date or the declared period ends after the upload (evidence_date_after_upload), or the malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "The file could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn upload_to_evidence_request(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    query: Result<Query<EvidenceFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<UploadedEvidence>), AppError> {
    upload(
        &state,
        limits,
        TargetKind::EvidenceRequest,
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
    fn validate(self, target: Target) -> Result<ValidFile, AppError> {
        let title = text(&self.title, TITLE_LIMIT).in_field("title")?;
        let covers = match (self.covers_from, self.covers_to) {
            (None, None) => None,
            // A pin carries one evidence date; only a submission names a period.
            (Some(from), Some(to)) if matches!(target, Target::EvidenceRequest(_)) => {
                Some((from, to))
            }
            (None, Some(_)) if matches!(target, Target::EvidenceRequest(_)) => {
                return Err(missing_field("coversFrom"));
            }
            (Some(_), None) if matches!(target, Target::EvidenceRequest(_)) => {
                return Err(missing_field("coversTo"));
            }
            (Some(_), _) => return Err(invalid_field("coversFrom")),
            (None, Some(_)) => return Err(invalid_field("coversTo")),
        };
        let in_range = |day: NaiveDate| (1..=9999).contains(&chrono::Datelike::year(&day));
        if !in_range(self.evidence_on) {
            return Err(invalid_field("evidenceOn"));
        }
        if let Some((from, to)) = covers {
            for (day, field) in [(from, "coversFrom"), (to, "coversTo")] {
                if !in_range(day) {
                    return Err(invalid_field(field));
                }
            }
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
    kind: TargetKind,
    target: Option<Target>,
    headers: &HeaderMap,
    query: Result<Query<EvidenceFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<UploadedEvidence>), AppError> {
    // The body streams with no pooled connection held: the token, its scope and its creator's
    // upload right are checked before it is read and again, in the transaction that stores it,
    // after it arrived.
    let (tx, token, _) = admitted(state, headers, kind, target, false).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let Some(target) = target else {
        return Err(database_unavailable(sqlx::Error::RowNotFound));
    };
    let key = open_compliance_core::api_tokens::idempotency_key(headers)?;
    let Query(input) = query.map_err(refused_query)?;
    let input = input.validate(target)?;
    evidence_documents::storage(state)?;
    let limits = evidence_documents::configured(limits);
    let received = evidence_documents::receive(
        state,
        &token.creator,
        &limits,
        headers,
        &input.file_name,
        Some(&input.sha256),
        body,
    )
    .await?;
    let (mut tx, token, control_id) = admitted(state, headers, kind, Some(target), true).await?;
    let actor = token.creator.clone();
    // Strictly disjoint from member-supplied valid_id values (which never hold a colon).
    let request_key = format!("api-token:{}:{key}", token.principal_id());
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
        .map_err(database_unavailable)?,
        None => token.actor_id.clone(),
    };
    let request_digest = Sha256::digest(
        serde_json::to_vec(&(
            evidence_request,
            control_id,
            &input.title,
            input.classification,
            &received.file_name,
            &received.digest,
            input.evidence_on,
            input.covers,
        ))
        .map_err(|_| invalid())?,
    );
    let fields = NewDocumentFields {
        title: &input.title,
        classification: input.classification,
        owner_member_id: &owner,
        request_id: &request_key,
        evidence_request: evidence_request.map(|id| (control_id, id)),
        api_token_id: Some(token.principal_id()),
    };
    // Check for an idempotent replay before validating evidence-request submission eligibility
    // (a replayed submission still answers 200 after the request stopped awaiting).
    if let Some(existing) = evidence_documents::existing_upload(
        &mut tx,
        &actor,
        &request_key,
        Some(token.principal_id()),
    )
    .await?
    {
        if !evidence_documents::same_document_upload(&existing, &fields, &received)
            || !same_target_replay(
                &mut tx,
                &actor,
                (control_id, evidence_request),
                &input,
                (&request_key, request_digest.as_slice()),
                token.principal_id(),
            )
            .await?
        {
            return Err(key_reused());
        }
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(UploadedEvidence::new(
                existing,
                control_id,
                evidence_request,
            )),
        ));
    }
    // Validate control is not retired and evidence-request eligibility, period dates and
    // upload-date rules BEFORE writing bytes to private storage or staging document rows.
    require_not_retired(&mut tx, &actor, control_id).await?;
    let prepared = match evidence_request {
        Some(request_id) => Some(
            evidence_requests::prepare_token_upload(
                &mut tx,
                &actor,
                (control_id, request_id),
                input.evidence_on,
                input.covers,
            )
            .await?,
        ),
        None => None,
    };
    let digest = received.digest.clone();
    let mut wrote_object = false;
    let staged = evidence_documents::stage_document(
        state,
        &mut tx,
        &actor,
        fields,
        received,
        OwnerCheck::FromRecord,
        &mut wrote_object,
    )
    .await
    .map_err(map_stage_error);
    let staged = match staged {
        Ok(staged) => staged,
        Err(failure) => {
            let _ = tx.rollback().await;
            if wrote_object {
                discard(state, &digest).await;
            }
            return Err(failure);
        }
    };
    let (status, upload) = match staged {
        Staged::Replayed(upload) => {
            let same = same_target_replay(
                &mut tx,
                &actor,
                (control_id, evidence_request),
                &input,
                (&request_key, request_digest.as_slice()),
                token.principal_id(),
            )
            .await?;
            if !same {
                return Err(key_reused());
            }
            (StatusCode::OK, upload)
        }
        Staged::Created(upload) => {
            let attached = attach(
                &mut tx,
                &actor,
                (control_id, evidence_request),
                prepared.as_ref(),
                &upload,
                &input,
                (&request_key, request_digest.as_slice()),
                token.principal_id(),
            )
            .await;
            if let Err(failure) = attached {
                let _ = tx.rollback().await;
                if wrote_object {
                    discard(state, &digest).await;
                }
                return Err(failure);
            }
            (StatusCode::CREATED, upload)
        }
    };
    if let Err(failure) = tx.commit().await.map_err(database_unavailable) {
        if wrote_object {
            discard(state, &digest).await;
        }
        return Err(failure);
    }
    Ok((
        status,
        Json(UploadedEvidence::new(upload, control_id, evidence_request)),
    ))
}

/// Whether an earlier upload of this token under `request_key` targeted the same control or
/// evidence request with the same metadata.
async fn same_target_replay(
    connection: &mut PgConnection,
    actor: &Member,
    (control_id, evidence_request): (i64, Option<i64>),
    input: &ValidFile,
    (request_key, request_digest): (&str, &[u8]),
    token_id: i64,
) -> Result<bool, AppError> {
    match evidence_request {
        Some(request_id) => Ok(evidence_requests::token_submission_by_key(
            connection,
            actor,
            control_id,
            request_key,
            token_id,
        )
        .await?
        .is_some_and(|(saved, saved_digest)| {
            saved == request_id && saved_digest.as_slice() == request_digest
        })),
        None => Ok(pinned_by_key(connection, actor, request_key, token_id)
            .await?
            .is_some_and(|(control, evidence_on)| {
                control == control_id && evidence_on == input.evidence_on
            })),
    }
}

/// Pins the stored version to the control, or submits it for the evidence request, naming the
/// token in Activity.
#[allow(clippy::too_many_arguments)]
async fn attach(
    tx: &mut Transaction<'static, Postgres>,
    actor: &Member,
    (control_id, evidence_request): (i64, Option<i64>),
    prepared: Option<&PreparedTokenSubmission>,
    upload: &Upload,
    input: &ValidFile,
    (request_key, request_digest): (&str, &[u8]),
    token: i64,
) -> Result<(), AppError> {
    let document = upload.document.id.parse::<i64>().map_err(|_| invalid())?;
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
            let prepared =
                prepared.ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))?;
            let content_digest = upload
                .version
                .digest
                .trim_start_matches("sha256:")
                .to_owned();
            evidence_requests::record_token_upload(
                tx,
                actor,
                (control_id, request_id),
                prepared,
                evidence_requests::TokenSubmission {
                    title: &input.title,
                    evidence_on: input.evidence_on,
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

/// The control and evidence date of the pin an earlier upload through `token_id` made under
/// this key.
async fn pinned_by_key(
    connection: &mut PgConnection,
    actor: &Member,
    request_key: &str,
    token_id: i64,
) -> Result<Option<(i64, NaiveDate)>, AppError> {
    sqlx::query_as(
        "SELECT p.control_id, p.evidence_on
         FROM control_document_pins p
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version) = (p.workspace_id, p.document_id, p.document_version)
         WHERE p.workspace_id = $1 AND p.pinned_by_member_id = $2
           AND p.request_id = $3 AND v.api_token_id = $4",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_key)
    .bind(token_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

/// Maps `stage_document` request-ID reuse conflicts to `idempotency_key_reused`, leaving any other
/// 409 conflict (such as a database constraint conflict) with its real error code.
fn map_stage_error(failure: AppError) -> AppError {
    if failure.status() == StatusCode::CONFLICT && failure.code() == ErrorCode::RequestIdReused {
        key_reused()
    } else {
        failure
    }
}

/// Removes the stored object of an upload whose transaction did not commit, unless another
/// record names it.
async fn discard(state: &AppState, digest: &str) {
    if let Ok(store) = evidence_documents::storage(state) {
        evidence_documents::discard_unreferenced(&state.pool, store, digest).await;
    }
}
