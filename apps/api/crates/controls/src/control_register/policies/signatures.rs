//! Revision assignments and the policy adapter for document signature requests.
use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::{hex_lower, sha256_hex};
use open_compliance_core::route_guard::{APPROVE, READ_POLICIES};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::ToSchema;

use super::{
    PolicyLifecycleState, PolicyReviewDecision, PolicyRevisionResponse, bind_session, invalid,
    not_found, pdf,
    pictures::{self, Pictures, PolicyPicture},
    positive_id, record_event, require_current, require_policy, revision, revision_number,
    second_text::{SecondText, second_text_sql, whole},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    people::PersonRef,
};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct Participant {
    pub(super) person: PersonRef,
    pub(super) duty: String,
    pub(super) decision: Option<PolicyReviewDecision>,
    decided_at: Option<DateTime<Utc>>,
    reason: Option<String>,
    single_operator: Option<bool>,
    request_id: Option<String>,
    pub(super) signed_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeParticipant {
    workspace_id: String,
    member_id: String,
    duty: String,
    target: String,
    add: bool,
}

#[utoipa::path(post, path="/api/program/policies/{id}/revisions/{revision}/participants",
    params(("id"=String,Path),("revision"=String,Path)), request_body=ChangeParticipant,
    responses((status=200,body=PolicyRevisionResponse),(status=409,body=ApiError)))]
pub async fn change(
    State(state): State<AppState>,
    Path((id, n)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ChangeParticipant>, JsonRejection>,
) -> Result<Json<PolicyRevisionResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let (id, n) = (positive_id(&id)?, revision_number(&n)?);
    require_policy(&mut tx, &member, id, true).await?;
    require_current(&mut tx, &member, id, n).await?;
    if revision(&mut tx, &member, id, n).await?.state != PolicyLifecycleState::Draft {
        return Err(errors::conflict(ErrorCode::RevisionNotDraft));
    }
    let kind = match (input.duty.as_str(), input.add) {
        ("approver", true) => "policy_approver_added",
        ("approver", false) => "policy_approver_removed",
        ("signatory", true) => "policy_signatory_added",
        ("signatory", false) => "policy_signatory_removed",
        _ => return Err(invalid()),
    };
    let result = if input.add {
        let sql=format!("INSERT INTO policy_participants (workspace_id,policy_id,revision,duty,member_id,assigned_by)
            SELECT $1,$2,$3,$4,m.member_id,$6 FROM workspace_members m
            WHERE m.workspace_id=$1 AND m.member_id=$5 AND ($4='signatory' OR {}) ON CONFLICT DO NOTHING",APPROVE.member_sql("m"));
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&member.workspace_id)
            .bind(id)
            .bind(n)
            .bind(&input.duty)
            .bind(&input.target)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?
    } else {
        sqlx::query(
            "DELETE FROM policy_participants
             WHERE workspace_id=$1 AND policy_id=$2 AND revision=$3 AND duty=$4 AND member_id=$5",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(n)
        .bind(&input.duty)
        .bind(&input.target)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?
    };
    if result.rows_affected() == 0 && input.add {
        return Err(invalid());
    }
    if result.rows_affected() == 1 {
        // Activity uses member_id for the affected person when an operator acts on their behalf.
        sqlx::query(
            "INSERT INTO access_events
                (workspace_id,member_id,actor_member_id,kind,policy_id,policy_revision)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(&member.workspace_id)
        .bind(&input.target)
        .bind(&member.member_id)
        .bind(kind)
        .bind(id)
        .bind(n)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let revision = revision(&mut tx, &member, id, n).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyRevisionResponse {
        access: member,
        revision,
    }))
}

pub(super) async fn validate(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    n: i32,
) -> Result<(), AppError> {
    let sql=format!("SELECT EXISTS(SELECT FROM policy_participants p WHERE workspace_id=$1 AND policy_id=$2 AND revision=$3
        AND NOT EXISTS (SELECT FROM workspace_members m WHERE (m.workspace_id,m.member_id)=(p.workspace_id,p.member_id)
        AND (p.duty='signatory' OR {})))", APPROVE.member_sql("m"));
    if sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(sql))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(n)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    Ok(())
}

pub(super) async fn request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    n: i32,
) -> Result<(), AppError> {
    // The text is signed as a PDF, so it is refused here, while its author can still change it.
    let text: Option<(String, String, Option<SqlJson<SecondText>>)> = sqlx::query_as(concat!(
            "SELECT r.title,r.content,",
            second_text_sql!("r"),
            " FROM program_policy_revisions r
         WHERE workspace_id=$1 AND policy_id=$2 AND revision=$3
           AND EXISTS (SELECT FROM policy_participants p WHERE p.duty='signatory'
               AND (p.workspace_id,p.policy_id,p.revision)=(r.workspace_id,r.policy_id,r.revision))"
        ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(n)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((title, content, second)) = text else {
        return Ok(());
    };
    // One signature covers a policy's two texts, so the signatory reads and signs both.
    let (title, content) = whole(&title, &content, second.as_deref());
    pdf::require_printable(&format!("{title}\n{content}"))?;
    sqlx::query("INSERT INTO document_signature_requests (workspace_id,document_kind,document_id,revision,member_id,title,content)
        SELECT workspace_id,'policy',policy_id::text,revision,member_id,$4,$5
        FROM policy_participants
        WHERE workspace_id=$1 AND policy_id=$2 AND revision=$3 AND duty='signatory'")
        .bind(&member.workspace_id).bind(id).bind(n).bind(&title).bind(&content)
        .execute(connection).await.map_err(errors::database_input)?;
    Ok(())
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignatureTask {
    id: String,
    title: String,
    revision: i32,
}

const OPEN: &str = " FROM document_signature_requests r
    JOIN program_policies p ON p.workspace_id=r.workspace_id AND p.id::text=r.document_id AND r.document_kind='policy'
    WHERE r.workspace_id=$1 AND r.member_id=$2 AND p.retired_at IS NULL
    AND NOT EXISTS (SELECT FROM program_policy_revisions v WHERE v.workspace_id=p.workspace_id AND v.policy_id=p.id AND v.revision>r.revision)
    AND NOT EXISTS (SELECT FROM document_signatures s WHERE s.workspace_id=r.workspace_id AND s.request_id=r.id)";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InboxQuery {
    #[serde(default)]
    requests: bool,
    before: Option<String>,
    policy_id: Option<String>,
    #[serde(default)]
    personal: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum SignatureInbox {
    Tasks(Vec<SignatureTask>),
    Requests(super::requests::SigningPage),
}

#[utoipa::path(get,path="/api/document-signatures",
 params(("requests"=Option<bool>,Query,description="List my assigned signature requests instead of revision tasks"),
        ("personal"=Option<bool>,Query,description="Only pending or completed requests"),
        ("policyId"=Option<String>,Query),("before"=Option<String>,Query)),
 responses((status=200,body=SignatureInbox)))]
pub async fn pending(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<InboxQuery>, QueryRejection>,
) -> Result<Json<SignatureInbox>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    if query.requests {
        access::personal_session(&state, &headers)?;
        let filter = super::requests::SigningQuery {
            before: query.before,
            policy_id: query.policy_id,
            personal: query.personal,
        };
        let page = super::requests::page(&mut tx, &member, filter, true).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(SignatureInbox::Requests(page)));
    }
    let sql = format!("SELECT r.id::text,r.title,r.revision {OPEN} ORDER BY r.id");
    let tasks = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(Json(SignatureInbox::Tasks(tasks)))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureAction {
    workspace_id: String,
    member_id: String,
    full_name: Option<String>,
    consent: Option<bool>,
}

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct SignatureDocument {
    title: String,
    content: String,
    revision: i32,
    viewed_at: DateTime<Utc>,
    signed_at: Option<DateTime<Utc>>,
    /// The pictures the text names.
    #[sqlx(skip)]
    pictures: Vec<PolicyPicture>,
}

#[utoipa::path(post,path="/api/document-signatures/{id}",params(("id"=String,Path)),request_body=SignatureAction,
    responses((status=200,body=SignatureDocument),(status=404,body=ApiError),(status=409,body=ApiError),
        (status=422,description="The signed PDF could not show some characters of the text or the name",body=pdf::MissingCharacters),
        (status=503,description="Other documents are being written (`server_busy`); try again shortly",body=ApiError)))]
pub async fn act(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SignatureAction>, JsonRejection>,
) -> Result<Json<SignatureDocument>, AppError> {
    // Signing writes the policy with its pictures. The turn comes before the transaction, as for a
    // download; opening the text needs none.
    let signs = payload
        .as_ref()
        .is_ok_and(|Json(input)| input.consent.is_some() || input.full_name.is_some());
    let turn = if signs {
        Some(open_compliance_core::file_turns::document(&state, &headers).await?)
    } else {
        None
    };
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let id = positive_id(&id)?;
    let sql = format!("SELECT p.id,r.revision {OPEN} AND r.id=$3");
    let (policy, n): (i64, i32) = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    require_policy(&mut tx, &member, policy, true).await?;
    require_current(&mut tx, &member, policy, n).await?;
    let workspace = &member.workspace_id;
    if input.consent.is_none() && input.full_name.is_none() {
        let viewed = sqlx::query(
            "UPDATE document_signature_requests SET viewed_at=clock_timestamp()
            WHERE workspace_id=$1 AND id=$2 AND member_id=$3 AND viewed_at IS NULL",
        )
        .bind(workspace)
        .bind(id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        if viewed.rows_affected() == 1 {
            record_event(&mut tx, &member, policy, n, "policy_signature_viewed").await?;
        }
    }
    let mut doc:SignatureDocument=sqlx::query_as("SELECT title,content,revision,viewed_at,NULL::timestamptz AS signed_at
        FROM document_signature_requests WHERE workspace_id=$1 AND id=$2 AND member_id=$3 AND viewed_at IS NOT NULL")
        .bind(workspace).bind(id).bind(&member.member_id).fetch_optional(&mut *tx).await.map_err(errors::database_unavailable)?
        .ok_or_else(invalid)?;
    let pictures = pictures::load(&mut tx, workspace, [doc.content.as_str()]).await?;
    doc.pictures = pictures.sent();
    if input.consent.is_some() || input.full_name.is_some() {
        let name = input.full_name.as_deref().unwrap_or_default().trim();
        if input.consent != Some(true)
            || name.chars().count() > open_compliance_core::limits::TITLE_MAX
            || name.chars().any(char::is_control)
            || !name.chars().any(char::is_alphabetic)
        {
            return Err(invalid());
        }
        // The signed PDF and its certificate print the name.
        pdf::require_printable(name)?;
        let (consented, signed): (DateTime<Utc>, DateTime<Utc>) =
            sqlx::query_as("SELECT clock_timestamp(),clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
        doc.signed_at = Some(signed);
        let receipt = Receipt {
            reference: format!("{workspace} / policy {policy} / revision {n} / request {id}"),
            signer: member.member_id.clone(),
            name: name.to_owned(),
            consented,
            signed,
            pictures,
        };
        let (doc_back, pdf, cert) = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            receipt.render(doc)
        })
        .await
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))??;
        doc = doc_back;
        sqlx::query("INSERT INTO document_signatures (workspace_id,request_id,viewed_at,consented_at,signed_at,full_name,signed_pdf,certificate)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(workspace).bind(id).bind(doc.viewed_at).bind(consented).bind(signed).bind(name).bind(pdf).bind(cert)
            .execute(&mut *tx).await.map_err(errors::database_input)?;
        record_event(&mut tx, &member, policy, n, "policy_revision_signed").await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(doc))
}

struct Receipt {
    reference: String,
    signer: String,
    name: String,
    consented: DateTime<Utc>,
    signed: DateTime<Utc>,
    pictures: Pictures,
}

impl Receipt {
    fn render(
        self,
        doc: SignatureDocument,
    ) -> Result<(SignatureDocument, Vec<u8>, Vec<u8>), AppError> {
        let unavailable = || AppError::internal(ErrorCode::ExportUnavailable);
        let source = serde_json::to_vec(&(&doc.title, &doc.content)).map_err(|_| unavailable())?;
        // A text requested before such characters were refused is still signed: the file says that it
        // cannot show them, and the digest is of the text the signer read.
        let title = pdf::shown(&doc.title).map_err(|_| unavailable())?;
        let mut facts = vec![
            ("Document", self.reference.clone()),
            ("Source SHA-256", sha256_hex(&source)),
            ("Signed by", self.name),
            ("Member", self.signer),
            ("Viewed", doc.viewed_at.to_rfc3339()),
            ("Consented", self.consented.to_rfc3339()),
            (
                "Consent",
                "I agree to sign this revision electronically.".to_owned(),
            ),
            ("Signed", self.signed.to_rfc3339()),
        ];
        let document = pdf::Document {
            link_addresses: true,
            title: title.clone(),
            facts: facts.clone(),
            content: doc.content.clone(),
            pictures: self.pictures,
            footer: self.reference.clone(),
        };
        // A signed copy and its certificate are sealed records: they carry no logo, so their
        // bytes never depend on a picture the workspace can change.
        let bytes = pdf::render(&title, &[document], None)
            .map_err(|_| unavailable())?
            .into_bytes();
        let (key, seal) = open_compliance_core::server_secret::document_seal(&bytes)
            .map_err(|_| unavailable())?;
        facts.extend([
            ("Title", title),
            ("PDF SHA-256", sha256_hex(&bytes)),
            ("Ed25519 public key", hex_lower(key)),
            ("Ed25519 signature", hex_lower(seal)),
        ]);
        let cert=pdf::Document{link_addresses: true, title:"Completion certificate".to_owned(),facts,
            content:"Verify the detached signature over the original PDF bytes using the public key in the workspace copy of this certificate.".to_owned(),
            pictures:Pictures::default(),footer:self.reference};
        Ok((
            doc,
            bytes,
            pdf::render("Completion certificate", &[cert], None)
                .map_err(|_| unavailable())?
                .complete()?,
        ))
    }
}

#[utoipa::path(get,path="/api/document-signatures/{id}/{file}",params(("id"=String,Path),("file"=String,Path)),
    responses((status=200,body=Vec<u8>,content_type="application/pdf"),(status=404,body=ApiError)))]
pub async fn download(
    State(state): State<AppState>,
    Path((id, file)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let cert = match file.as_str() {
        "certificate" => true,
        "signed" => false,
        _ => return Err(not_found()),
    };
    let bytes:Vec<u8>=sqlx::query_scalar("SELECT CASE WHEN $4 THEN s.certificate ELSE s.signed_pdf END
        FROM document_signatures s JOIN document_signature_requests r ON r.workspace_id=s.workspace_id AND r.id=s.request_id
        WHERE s.workspace_id=$1 AND r.id=$2 AND (r.member_id=$3 OR (r.document_kind='policy' AND $5))")
        .bind(&member.workspace_id).bind(positive_id(&id)?).bind(&member.member_id).bind(cert).bind(READ_POLICIES.admits(&member))
        .fetch_optional(&mut *tx).await.map_err(errors::database_unavailable)?.ok_or_else(not_found)?;
    Ok(open_compliance_core::attachment::response(
        "application/pdf",
        &format!("{file}-{id}.pdf"),
        bytes,
    ))
}
