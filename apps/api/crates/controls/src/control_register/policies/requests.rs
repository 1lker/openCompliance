//! Multi-party signatures on a frozen published revision or uploaded agreement.
mod files;
mod seal;
pub use files::{PDF_COMMAND, pdf_command};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    attachment,
    canonical_json::{hex_lower, sha256_hex},
    connection_wait,
    evidence_store::EvidenceStore,
    limits,
    route_guard::MANAGE_PROGRAM,
    server_secret::EncryptionSecret,
};
use ring::signature::KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use std::sync::Arc;
use utoipa::ToSchema;

use super::{
    bind_session, invalid, not_found, pdf, positive_id, require_policy, revision, summary,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::database_unavailable as db,
    malware_scan,
    people::{PersonRef, person_sql},
};

fn unavailable() -> AppError {
    AppError::service_unavailable(ErrorCode::ExportUnavailable)
}
fn store(state: &AppState) -> Result<&EvidenceStore, AppError> {
    state.evidence_store.as_ref().ok_or_else(unavailable)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewSignatureRequest {
    workspace_id: String,
    member_id: String,
    signers: Vec<String>,
    policy_id: Option<String>,
    revision: Option<i32>,
    title: Option<String>,
    agreement: Option<String>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignatureRecipient {
    person: PersonRef,
    signed_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SigningRequest {
    id: String,
    title: String,
    policy_id: Option<String>,
    revision: Option<i32>,
    source_hash: String,
    state: String,
    requested_at: DateTime<Utc>,
    can_cancel: bool,
    #[sqlx(json)]
    signers: Vec<SignatureRecipient>,
}

// Serialize publication of a new live reference with retention's last-reference check.
async fn save(
    tx: &mut PgConnection,
    store: &EvidenceStore,
    bytes: Vec<u8>,
    digest: &str,
) -> Result<String, AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('evidence-object:' || $1, 0))")
        .bind(digest)
        .execute(tx)
        .await
        .map_err(db)?;
    store.write(bytes).await.map_err(|_| unavailable())
}

async fn event(tx: &mut PgConnection, m: &Member, id: i64, kind: &str) -> Result<(), AppError> {
    sqlx::query("INSERT INTO access_events(workspace_id,member_id,kind,signing_request_id) VALUES ($1,$2,$3,$4)").bind(&m.workspace_id).bind(&m.member_id).bind(kind).bind(id).execute(tx).await.map_err(db)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningQuery {
    pub(super) before: Option<String>,
    pub(super) policy_id: Option<String>,
    #[serde(default)]
    pub(super) personal: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SigningPage {
    items: Vec<SigningRequest>,
    next_before: Option<String>,
}

#[utoipa::path(
    get, path="/api/signature-requests", operation_id="listSignatureRequests",
    params(
        ("before"=Option<String>, Query, description="Use nextBefore from the preceding page"),
        ("policyId"=Option<String>, Query, description="Only this policy"),
        ("personal"=Option<bool>, Query, description="Pending or completed requests naming the current signer")
    ),
    responses((status=200,body=SigningPage),(status=400,body=ApiError))
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<SigningQuery>, QueryRejection>,
) -> Result<Json<SigningPage>, AppError> {
    let (mut tx, m) = access::guard(&state, &headers).await?;
    access::personal_session(&state, &headers)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let result = page(&mut tx, &m, query, false).await?;
    tx.commit().await.map_err(db)?;
    Ok(Json(result))
}

pub(super) async fn page(
    tx: &mut PgConnection,
    m: &Member,
    query: SigningQuery,
    signer_only: bool,
) -> Result<SigningPage, AppError> {
    use crate::control_register::PAGE_SIZE;
    let policy = query.policy_id.as_deref().map(positive_id).transpose()?;
    // Carry both parts of the pending-first sort in the cursor.
    let (pending, before) = match query.before.as_deref().and_then(|v| v.split_once(':')) {
        Some(("pending", id)) => (true, positive_id(id)?),
        Some(("closed", id)) => (false, positive_id(id)?),
        None if query.before.is_none() => (true, i64::MAX),
        _ => return Err(invalid()),
    };
    let mut items:Vec<SigningRequest> = sqlx::query_as(concat!(
        "SELECT r.id::text,r.title,r.policy_id::text,r.revision,r.source_hash,r.requested_at,
            COALESCE(o.state,'pending') AS state,($3 AND r.requester=$2 AND o.state IS NULL) AS can_cancel,
            (SELECT jsonb_agg(jsonb_build_object('person',(",
                person_sql!("s.workspace_id","s.member_id"),
            ")::jsonb - 'active','signedAt',c.signed_at) ORDER BY s.member_id)
             FROM signing_recipients s LEFT JOIN signing_confirmations c USING(workspace_id,request_id,member_id)
             WHERE (s.workspace_id,s.request_id)=(r.workspace_id,r.id)) AS signers
         FROM signing_requests r LEFT JOIN signing_outcomes o ON (o.workspace_id,o.request_id)=(r.workspace_id,r.id)
         WHERE r.workspace_id=$1 AND ($4::bigint IS NULL OR r.policy_id=$4)
           AND (NOT $5 OR o.state IS NULL OR o.state='completed')
           AND (($3 AND NOT $5 AND NOT $9 AND r.requester=$2) OR EXISTS(
               SELECT FROM signing_recipients s WHERE (s.workspace_id,s.request_id,s.member_id)=(r.workspace_id,r.id,$2)))
           AND (o.state IS NULL,r.id)<($6,$7)
         ORDER BY o.state IS NULL DESC,r.id DESC LIMIT $8"
    ))
    .bind(&m.workspace_id).bind(&m.member_id).bind(MANAGE_PROGRAM.admits(m))
    .bind(policy).bind(query.personal).bind(pending).bind(before).bind((PAGE_SIZE+1) as i64).bind(signer_only)
    .fetch_all(tx).await.map_err(db)?;
    let next_before = if items.len() > PAGE_SIZE {
        items.truncate(PAGE_SIZE);
        items.last().map(|row| {
            let group = if row.state == "pending" {
                "pending"
            } else {
                "closed"
            };
            format!("{group}:{}", row.id)
        })
    } else {
        None
    };
    Ok(SigningPage { items, next_before })
}

#[utoipa::path(post,path="/api/signature-requests/new",operation_id="createSignatureRequest",request_body=NewSignatureRequest,responses((status=200,body=String),(status=400,body=ApiError),(status=422,description="The signed PDF could not show some characters of the text or the title, or the malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored",body=pdf::MissingCharacters),(status=503,description="Signing is not set up, the malware scanner did not answer (malware_scanner_unavailable), or other documents are being written (`server_busy`); try again shortly",body=ApiError)))]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    secret: Option<Extension<Arc<EncryptionSecret>>>,
    payload: Result<Json<NewSignatureRequest>, JsonRejection>,
) -> Result<Json<String>, AppError> {
    access::personal_session(&state, &headers)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if !(1..=limits::SIGNATURE_SIGNERS).contains(&input.signers.len()) {
        return Err(invalid());
    }
    // A policy is written as a PDF with its pictures; an uploaded agreement is not.
    let turn = if input.policy_id.is_some() {
        Some(open_compliance_core::file_turns::document(&state, &headers).await?)
    } else {
        None
    };
    let (mut tx, m) = access::guard(&state, &headers).await?;
    bind_session(&m, &input.workspace_id, &input.member_id)?;
    if secret.is_none() {
        return Err(unavailable());
    }
    check_recipients(&mut tx, &m, &input.signers).await?;
    let (policy, title, bytes, checked) = match (
        input.policy_id,
        input.revision,
        input.title,
        input.agreement,
    ) {
        (Some(id), Some(n), None, None) => {
            let id = positive_id(&id)?;
            let document = published_document(&mut tx, &m, id, n).await?;
            tx.rollback().await.map_err(db)?;
            let (document, bytes) = tokio::task::spawn_blocking(move || {
                let _turn = turn;
                let bytes = pdf::render("Policy", std::slice::from_ref(&document), None)
                    .map_err(|_| unavailable())?
                    .complete()?;
                Ok::<_, AppError>((document, bytes))
            })
            .await
            .map_err(|_| unavailable())??;
            let bytes = files::check_source(bytes).await?;
            (
                Some(id),
                document.title.clone(),
                bytes,
                Some((id, n, document)),
            )
        }
        (None, None, Some(title), Some(data)) if valid_name(&title) => {
            // The completion certificate prints the title.
            pdf::require_printable(&title)?;
            tx.rollback().await.map_err(db)?;
            let bytes = STANDARD.decode(data).map_err(|_| invalid())?;
            malware_scan::check(&state.pool, &m, &title, &bytes).await?;
            (
                None,
                title.trim().to_owned(),
                files::prepare(bytes).await?,
                None,
            )
        }
        _ => return Err(invalid()),
    };

    let digest = sha256_hex(&bytes);
    // Re-read every input to the frozen PDF, including displayed names and publication facts.
    let mut tx = connection_wait::begin(&state.pool).await.map_err(db)?;
    access::require_same_member(&mut tx, &state, &headers, &m).await?;
    check_recipients(&mut tx, &m, &input.signers).await?;
    if let Some((id, n, expected)) = checked
        && published_document(&mut tx, &m, id, n).await? != expected
    {
        return Err(AppError::conflict(ErrorCode::RevisionChanged));
    }
    let storage = store(&state)?;
    let hash = save(&mut tx, storage, bytes, &digest).await?;
    let result = async {
        let id:i64 = sqlx::query_scalar(
            "INSERT INTO signing_requests(workspace_id,requester,policy_id,revision,title,source_hash)
             VALUES ($1,$2,$3,$4,$5,$6) RETURNING id")
            .bind(&m.workspace_id).bind(&m.member_id).bind(policy).bind(input.revision)
            .bind(title).bind(&hash).fetch_one(&mut *tx).await.map_err(db)?;
        sqlx::query("INSERT INTO signing_recipients(workspace_id,request_id,member_id)
                     SELECT $1,$2,unnest($3::text[])")
            .bind(&m.workspace_id).bind(id).bind(&input.signers).execute(&mut *tx).await.map_err(db)?;
        event(&mut tx, &m, id, "signature_requested").await?;
        Ok(Json(id.to_string()))
    }.await;
    commit_file(tx, &state, storage, &hash, result).await
}

async fn check_recipients(
    tx: &mut PgConnection,
    m: &Member,
    signers: &[String],
) -> Result<(), AppError> {
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT member_id FROM workspace_members WHERE workspace_id=$1 AND member_id=ANY($2)
         ORDER BY member_id FOR SHARE",
    )
    .bind(&m.workspace_id)
    .bind(signers)
    .fetch_all(tx)
    .await
    .map_err(db)?;
    if found.len() != signers.len() {
        return Err(invalid());
    }
    Ok(())
}

async fn published_document(
    tx: &mut PgConnection,
    m: &Member,
    id: i64,
    number: i32,
) -> Result<pdf::Document, AppError> {
    require_policy(tx, m, id, false).await?;
    let saved = revision(tx, m, id, number).await?;
    if saved.publication.is_none() {
        return Err(invalid());
    }
    let owner = summary(tx, m, id).await?.owner;
    let pictures = pdf::revision_pictures(tx, &m.workspace_id, &saved).await?;
    Ok(pdf::revision_document(&owner, &saved, pictures))
}

// Release the writer's advisory lock before checking references. A commit error
// can be ambiguous, so even on failure remove only an object no table names.
async fn commit_file<T>(
    tx: Transaction<'_, Postgres>,
    state: &AppState,
    storage: &EvidenceStore,
    hash: &str,
    result: Result<T, AppError>,
) -> Result<T, AppError> {
    let outcome = match result {
        Ok(value) => tx.commit().await.map(|()| value).map_err(db),
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    };
    if outcome.is_err() {
        crate::evidence_documents::discard_unreferenced_object(&state.pool, storage, hash).await;
    }
    outcome
}

fn valid_name(name: &str) -> bool {
    name.chars().count() <= limits::TITLE_MAX
        && name.chars().any(char::is_alphabetic)
        && !name.chars().any(attachment::is_unsafe_name_char)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureDecision {
    workspace_id: String,
    member_id: String,
    action: String,
    source_hash: Option<String>,
    full_name: Option<String>,
    consent: Option<bool>,
}

#[derive(FromRow, PartialEq, Eq)]
struct Source {
    id: i64,
    title: String,
    revision: Option<i32>,
    source_hash: String,
    owner: bool,
    signer: bool,
}

async fn source(tx: &mut PgConnection, m: &Member, id: i64) -> Result<Source, AppError> {
    let row:Source=sqlx::query_as("SELECT r.id,r.title,r.revision,r.source_hash,r.requester=$3 AND $4 AS owner,
 EXISTS(SELECT FROM signing_recipients WHERE workspace_id=$1 AND request_id=$2 AND member_id=$3) AS signer
 FROM signing_requests r WHERE workspace_id=$1 AND id=$2")
 .bind(&m.workspace_id).bind(id).bind(&m.member_id).bind(MANAGE_PROGRAM.admits(m)).fetch_optional(tx).await.map_err(db)?.ok_or_else(not_found)?;
    if !row.owner && !row.signer {
        return Err(not_found());
    }
    Ok(row)
}

#[utoipa::path(post,path="/api/signature-requests/{id}",operation_id="decideSignatureRequest",params(("id"=String,Path)),request_body=SignatureDecision,responses((status=200,body=String),(status=404,body=ApiError),(status=422,description="The certificate could not show some characters of the name",body=pdf::MissingCharacters)))]
pub async fn decide(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    secret: Option<Extension<Arc<EncryptionSecret>>>,
    payload: Result<Json<SignatureDecision>, JsonRejection>,
) -> Result<Json<String>, AppError> {
    let (mut tx, m) = access::guard(&state, &headers).await?;
    let session = access::personal_session(&state, &headers)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&m, &input.workspace_id, &input.member_id)?;
    let id = positive_id(&id)?;
    let (doc, pending) = lock_open_request(&mut tx, &m, id).await?;
    let result = match input.action.as_str() {
        "cancel" if doc.owner => "cancelled",
        "refuse" if pending => "refused",
        "sign"
            if pending
                && input.consent == Some(true)
                && input.source_hash.as_ref() == Some(&doc.source_hash) =>
        {
            let name = input
                .full_name
                .filter(|s| valid_name(s))
                .ok_or_else(invalid)?;
            // The completion certificate prints the name.
            pdf::require_printable(&name)?;
            let previous = prior_signatures(&mut tx, &m, id, &session).await?;
            let at = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
            let confirmation = Confirmation {
                name: name.trim().to_owned(),
                session,
                at,
            };
            if let Some(rows) = previous {
                // Until the completed file is ready this signer remains pending.
                // A failed job can be retried without a partial confirmation.
                tx.rollback().await.map_err(db)?;
                return finish(
                    &state,
                    &headers,
                    &m,
                    &doc,
                    &confirmation,
                    rows,
                    &secret.ok_or_else(unavailable)?.0,
                )
                .await;
            }
            confirm(&mut tx, &m, &doc, &confirmation).await?;
            "pending"
        }
        _ => return Err(invalid()),
    };
    if matches!(result, "cancelled" | "refused") {
        sqlx::query("INSERT INTO signing_outcomes(workspace_id,request_id,actor,state) VALUES ($1,$2,$3,$4)").bind(&m.workspace_id).bind(id).bind(&m.member_id).bind(result).execute(&mut *tx).await.map_err(db)?;
        event(
            &mut tx,
            &m,
            id,
            if result == "cancelled" {
                "signature_cancelled"
            } else {
                "signature_refused"
            },
        )
        .await?;
    }
    tx.commit().await.map_err(db)?;
    Ok(Json(result.to_owned()))
}

// Only decisions serialize on the request. Read the outcome in a fresh snapshot
// after acquiring the lock so a concurrent cancellation or completion wins.
async fn lock_open_request(
    tx: &mut PgConnection,
    m: &Member,
    id: i64,
) -> Result<(Source, bool), AppError> {
    sqlx::query("SELECT id FROM signing_requests WHERE workspace_id=$1 AND id=$2 FOR UPDATE")
        .bind(&m.workspace_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or_else(not_found)?;
    let doc = source(tx, m, id).await?;
    let (closed,signed):(bool,bool)=sqlx::query_as(
        "SELECT EXISTS(SELECT FROM signing_outcomes WHERE workspace_id=$1 AND request_id=$2),
                EXISTS(SELECT FROM signing_confirmations WHERE workspace_id=$1 AND request_id=$2 AND member_id=$3)")
        .bind(&m.workspace_id).bind(id).bind(&m.member_id).fetch_one(tx).await.map_err(db)?;
    if closed {
        return Err(invalid());
    }
    let pending = doc.signer && !signed;
    Ok((doc, pending))
}

type Signatures = Vec<(String, String, DateTime<Utc>)>;

// None means at least one other signer still has to act.
async fn prior_signatures(
    tx: &mut PgConnection,
    m: &Member,
    id: i64,
    session: &str,
) -> Result<Option<Signatures>, AppError> {
    let (viewed, remaining):(bool,bool)=sqlx::query_as(
        "SELECT EXISTS(SELECT FROM signing_views WHERE workspace_id=$1 AND request_id=$2 AND member_id=$3 AND session_ref=$4),
                EXISTS(SELECT FROM signing_recipients s LEFT JOIN signing_confirmations c
                       USING(workspace_id,request_id,member_id)
                       WHERE s.workspace_id=$1 AND s.request_id=$2 AND s.member_id<>$3 AND c.member_id IS NULL)")
        .bind(&m.workspace_id).bind(id).bind(&m.member_id).bind(session).fetch_one(&mut *tx).await.map_err(db)?;
    if !viewed {
        return Err(invalid());
    }
    if remaining {
        return Ok(None);
    }
    sqlx::query_as(
        "SELECT full_name,member_id,signed_at FROM signing_confirmations
                    WHERE workspace_id=$1 AND request_id=$2 ORDER BY signed_at,member_id",
    )
    .bind(&m.workspace_id)
    .bind(id)
    .fetch_all(tx)
    .await
    .map(Some)
    .map_err(db)
}

struct Confirmation {
    name: String,
    session: String,
    at: DateTime<Utc>,
}

async fn confirm(
    tx: &mut PgConnection,
    m: &Member,
    doc: &Source,
    confirmation: &Confirmation,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO signing_confirmations
        (workspace_id,request_id,member_id,full_name,session_ref,source_hash,signed_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&m.workspace_id)
    .bind(doc.id)
    .bind(&m.member_id)
    .bind(&confirmation.name)
    .bind(&confirmation.session)
    .bind(&doc.source_hash)
    .bind(confirmation.at)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    event(tx, m, doc.id, "signature_confirmed").await
}

async fn finish(
    state: &AppState,
    headers: &HeaderMap,
    m: &Member,
    doc: &Source,
    confirmation: &Confirmation,
    rows: Signatures,
    secret: &EncryptionSecret,
) -> Result<Json<String>, AppError> {
    let store = store(state)?;
    // A title or a name stored before such text was refused must not keep the request open for good.
    let legible = |text: &str| pdf::shown(text).map_err(|_| unavailable());
    let mut facts = vec![
        ("Document", legible(&doc.title)?),
        ("Request", doc.id.to_string()),
        ("Source SHA-256", doc.source_hash.clone()),
    ];
    if let Some(n) = doc.revision {
        facts.push(("Revision", n.to_string()))
    }
    for (name, member, at) in &rows {
        facts.push((
            "Signed",
            format!(
                "{} ({member}) · {}",
                pdf::isolated(&legible(name)?),
                at.to_rfc3339()
            ),
        ))
    }
    let at = confirmation.at;
    facts.push((
        "Signed",
        format!(
            "{} ({}) · {}",
            pdf::isolated(&confirmation.name),
            m.member_id,
            at.to_rfc3339()
        ),
    ));
    facts.push(("Completed", at.to_rfc3339()));
    let certificate = pdf::Document {
        title: "Completion certificate".into(),
        facts,
        content: String::new(),
        pictures: super::pictures::Pictures::default(),
        footer: format!("Signature request {}", doc.id),
        link_addresses: true,
    };
    let source = store
        .read(&doc.source_hash)
        .await
        .map_err(|_| unavailable())?;
    // Only the public document and completion certificate enter the PDF worker.
    // The signing key remains with the server that commits the sealed digest.
    let bytes = files::seal(source, certificate).await?;
    let digest = Sha256::digest(&bytes);
    let mut tx = connection_wait::begin(&state.pool).await.map_err(db)?;
    access::require_same_member(&mut tx, state, headers, m).await?;
    let (current, pending) = lock_open_request(&mut tx, m, doc.id).await?;
    if !pending
        || current != *doc
        || prior_signatures(&mut tx, m, doc.id, &confirmation.session)
            .await?
            .as_ref()
            != Some(&rows)
    {
        return Err(invalid());
    }
    confirm(&mut tx, m, doc, confirmation).await?;
    let pair = seal::key(&mut tx, &m.workspace_id, secret).await?;
    let public = pair.public_key().as_ref();
    let signature = pair.sign(&digest);
    let hash = save(&mut tx, store, bytes, &hex_lower(digest)).await?;
    let result = async {
        sqlx::query(
            "INSERT INTO signing_outcomes
            (workspace_id,request_id,actor,state,file_hash,key_id,public_key,signature,ended_at)
            VALUES ($1,$2,$3,'completed',$4,$5,$6,$7,$8)",
        )
        .bind(&m.workspace_id)
        .bind(doc.id)
        .bind(&m.member_id)
        .bind(&hash)
        .bind(sha256_hex(public))
        .bind(public)
        .bind(signature.as_ref())
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        event(&mut tx, m, doc.id, "signature_completed").await?;
        Ok(Json("completed".to_owned()))
    }
    .await;
    commit_file(tx, state, store, &hash, result).await
}

#[derive(FromRow)]
struct Seal {
    file_hash: String,
    key_id: String,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

#[utoipa::path(get,path="/api/signature-requests/{id}/{file}",operation_id="downloadSignatureRequest",params(("id"=String,Path),("file"=String,Path,description="source, signed or proof")),responses((status=200,content_type="application/octet-stream",body=Vec<u8>),(status=404,body=ApiError)))]
pub async fn download(
    State(state): State<AppState>,
    Path((id, file)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, m) = access::guard(&state, &headers).await?;
    let session = access::personal_session(&state, &headers)?;
    let id = positive_id(&id)?;
    let doc = source(&mut tx, &m, id).await?;
    let storage = store(&state)?;
    if file == "source" {
        // A failed read must not count as this session viewing the source.
        tx.rollback().await.map_err(db)?;
        let file = storage
            .pieces(&doc.source_hash)
            .await
            .map_err(|_| unavailable())?;
        let mut tx = connection_wait::begin(&state.pool).await.map_err(db)?;
        access::require_same_member(&mut tx, &state, &headers, &m).await?;
        if source(&mut tx, &m, id).await? != doc {
            return Err(not_found());
        }
        if doc.signer {
            sqlx::query(
                "INSERT INTO signing_views(workspace_id,request_id,member_id,session_ref)
                         VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
            )
            .bind(&m.workspace_id)
            .bind(id)
            .bind(&m.member_id)
            .bind(session)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        event(&mut tx, &m, id, "signature_downloaded").await?;
        tx.commit().await.map_err(db)?;
        return Ok(attachment::response("application/pdf", "source.pdf", file));
    }
    if !matches!(file.as_str(), "signed" | "proof") {
        return Err(not_found());
    }
    let s: Seal = sqlx::query_as(
        "SELECT file_hash,key_id,public_key,signature FROM signing_outcomes
         WHERE workspace_id=$1 AND request_id=$2 AND state='completed'",
    )
    .bind(&m.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    .ok_or_else(not_found)?;
    event(&mut tx, &m, id, "signature_downloaded").await?;
    tx.commit().await.map_err(db)?;

    // The outcome is immutable. The file is checked against its digest and the digest against its
    // seal, without parsing the PDF.
    let sealed = storage
        .pieces(&s.file_hash)
        .await
        .map_err(|_| unavailable())?;
    seal::verify(&s.file_hash, &s.key_id, &s.public_key, &s.signature)?;
    if file == "signed" {
        Ok(attachment::response(
            "application/pdf",
            "signed.pdf",
            sealed,
        ))
    } else {
        let proof = serde_json::json!({"sha256":s.file_hash,"keyId":s.key_id,"publicKey":hex_lower(&s.public_key),"signature":hex_lower(&s.signature),"algorithm":"Ed25519"});
        Ok(attachment::response(
            "application/json",
            "proof.json",
            proof.to_string(),
        ))
    }
}
