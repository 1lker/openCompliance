//! A record write dispatches exactly one guarded browser request. The browser
//! transaction serializes retries and commits only a minimal receipt with the
//! mutation. No browser response (including contact details) leaves this module.
use std::sync::{Arc, OnceLock};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{Extensions, HeaderMap, Method, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::InternalApi;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    api_tokens::{self, ApiToken, Scope},
    errors::{self, database_unavailable as db},
    invalid_field::{InvalidFieldError, invalid_field, read_fields, refused_body},
    valid_id,
    validation::positive_id,
};

#[derive(Clone, Serialize, ToSchema)]
pub struct RecordWriteReceipt {
    id: String,
    version: i32,
}

struct Write {
    token: ApiToken,
    record_kind: &'static str,
    key: String,
    digest: [u8; 32],
    policy_owner: Option<String>,
    result: OnceLock<(RecordWriteReceipt, bool)>,
}

tokio::task_local! {
    static WRITE: Arc<Write>;
}

pub fn policy_owner() -> Option<String> {
    WRITE.try_with(|w| w.policy_owner.clone()).ok().flatten()
}

// Called after access::guard has checked the live role and locked the policy.
// A separate SELECT after the lock sees the previous writer's commit.
pub(crate) async fn begin(conn: &mut PgConnection) -> Result<(), AppError> {
    let Ok(write) = WRITE.try_with(Arc::clone) else {
        return Ok(());
    };
    let token = &write.token;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, $2))")
        .bind(&write.key)
        .bind(token.principal_id())
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    // Key reuse depends on the expiry time, not on when the sweeper ran.
    sqlx::query(
        "DELETE FROM api_token_record_writes
        WHERE workspace_id=$1 AND api_token_id=$2 AND idempotency_key=$3
          AND expires_at <= statement_timestamp()",
    )
    .bind(&token.workspace_id)
    .bind(token.principal_id())
    .bind(&write.key)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    let saved: Option<(Vec<u8>, String, i32)> = sqlx::query_as(
        "SELECT request_digest, record_id, version FROM api_token_record_writes
         WHERE workspace_id=$1 AND api_token_id=$2 AND idempotency_key=$3",
    )
    .bind(&token.workspace_id)
    .bind(token.principal_id())
    .bind(&write.key)
    .fetch_optional(conn)
    .await
    .map_err(db)?;
    if let Some((digest, id, version)) = saved {
        if digest == write.digest {
            // Short-circuit the browser handler. Only the outer token route
            // turns a matching committed receipt into a successful replay.
            let _ = write.result.set((RecordWriteReceipt { id, version }, true));
        }
        return Err(errors::conflict(ErrorCode::IdempotencyKeyReused));
    }
    Ok(())
}

/// Called immediately before the browser transaction commits. Session and MCP
/// calls have no token write context and perform no additional database work.
pub async fn finish(conn: &mut PgConnection, id: &str, version: i32) -> Result<(), AppError> {
    finish_with_change(conn, id, version, true).await
}

/// Remember successful no-ops for retries without claiming a change in Activity.
pub async fn finish_with_change(
    conn: &mut PgConnection,
    id: &str,
    version: i32,
    changed: bool,
) -> Result<(), AppError> {
    let Ok(write) = WRITE.try_with(Arc::clone) else {
        return Ok(());
    };
    let token = &write.token;
    sqlx::query(
        "INSERT INTO api_token_record_writes
         (workspace_id,api_token_id,idempotency_key,request_digest,record_id,version)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&token.workspace_id)
    .bind(token.principal_id())
    .bind(&write.key)
    .bind(write.digest.as_slice())
    .bind(id)
    .bind(version)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    if changed {
        let target = format!("{} {id}", write.record_kind);
        api_tokens::event_for_record(conn, token, "api_token_record_written", Some(&target))
            .await
            .map_err(db)?;
    }
    write
        .result
        .set((
            RecordWriteReceipt {
                id: id.to_owned(),
                version,
            },
            false,
        ))
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}

/// Bound each transaction and let concurrent replicas take different batches.
pub async fn purge_expired(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    let records = sqlx::query(
        "DELETE FROM api_token_record_writes WHERE ctid IN (
        SELECT ctid FROM api_token_record_writes WHERE expires_at <= statement_timestamp()
        ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED
    )",
    )
    .execute(pool)
    .await?
    .rows_affected();
    sqlx::query(
        "DELETE FROM ai_assistant_write_receipts WHERE ctid IN (
        SELECT ctid FROM ai_assistant_write_receipts WHERE expires_at <= statement_timestamp()
        ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED
    )",
    )
    .execute(pool)
    .await
    .map(|result| records + result.rows_affected())
}

pub async fn run_cleanup(pool: sqlx::PgPool) {
    loop {
        match purge_expired(&pool).await {
            Ok(count) if count >= 1000 => continue,
            Ok(_) => {}
            Err(error) => tracing::warn!(?error, "Could not purge expired token write receipts"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

struct Call {
    state: AppState,
    internal: InternalApi,
    extensions: Extensions,
    headers: HeaderMap,
}

impl Call {
    async fn send(self, scope: Scope, path: String, mut body: Value) -> Result<Response, AppError> {
        let (tx, token) = api_tokens::guard(&self.state, &self.headers).await?;
        if !token.scopes.contains(&scope) {
            return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
        }
        // The delegated handler rechecks the credential inside its transaction.
        tx.commit().await.map_err(db)?;
        let key = api_tokens::idempotency_key(&self.headers)?;
        let digest = Sha256::digest(json!([path, body]).to_string()).into();
        let fields = body.as_object_mut().ok_or_else(errors::invalid)?;
        let policy_owner = if path == "/program/policies" {
            let owner = fields.remove("ownerMemberId").filter(|v| !v.is_null());
            if token.service_account_id.is_some() {
                Some(
                    owner
                        .as_ref()
                        .and_then(Value::as_str)
                        .filter(|s| valid_id(s))
                        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidPolicyOwner))?
                        .to_owned(),
                )
            } else if owner.is_some() {
                return Err(errors::invalid_code(ErrorCode::InvalidPolicyOwner));
            } else {
                None
            }
        } else {
            None
        };
        let path = if path.ends_with("/submit") {
            let revision = fields
                .remove("expectedVersion")
                .and_then(|v| v.as_i64())
                .filter(|n| *n > 0)
                .ok_or_else(|| invalid_field("expectedVersion"))?;
            format!(
                "{}/revisions/{revision}/submit",
                path.trim_end_matches("/submit")
            )
        } else {
            path
        };
        let task = scope == Scope::WriteTasks;
        let edit_task = task && path != "/work-items/ad-hoc" && !path.ends_with("/complete");
        if fields
            .get("expectedVersion")
            .is_some_and(|version| version.as_i64().is_none_or(|version| version < 1))
        {
            return Err(invalid_field("expectedVersion"));
        }
        if !task && let Some(version) = fields.remove("expectedVersion") {
            fields.insert("expectedRevision".into(), version);
        }
        if !task || path == "/work-items/ad-hoc" {
            // Separate the browser's member-scoped request namespace from
            // caller-supplied keys, even for two tokens issued by one member.
            fields.insert(
                "requestId".into(),
                json!(
                    crate::access::random_token()
                        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
                ),
            );
        }
        fields.insert("workspaceId".into(), json!(token.workspace_id));
        fields.insert("memberId".into(), json!(token.actor_id));

        let record_kind = match scope {
            Scope::ManageFrameworks => "framework",
            Scope::WriteControls => "control",
            Scope::WriteRisks => "risk",
            Scope::WritePolicies => "policy",
            Scope::WriteVendors => "vendor",
            Scope::WriteTasks => "task",
            Scope::EmbedSignIn
            | Scope::ManageWebhooks
            | Scope::ReadStatus
            | Scope::PushResults
            | Scope::PushRecords
            | Scope::ReadCodeCheckSettings
            | Scope::PushCodeCheckResults
            | Scope::UploadEvidence
            | Scope::RecordChanges
            | Scope::ReadRecords
            | Scope::CreateEvidence
            | Scope::RunConnectorCheck
            | Scope::ExportAuditHandoff
            | Scope::AiAssistant
            | Scope::AiAssistantWrite
            | Scope::Scim
            | Scope::RotateToken => return Err(errors::invalid()),
        };
        let write = Arc::new(Write {
            token,
            record_kind,
            key,
            digest,
            policy_owner,
            result: OnceLock::new(),
        });
        let mut auth = HeaderMap::new();
        auth.insert(
            header::AUTHORIZATION,
            self.headers[header::AUTHORIZATION].clone(),
        );
        let method = if edit_task { Method::PUT } else { Method::POST };
        // Axum also stores the outer path captures in Extensions. Forward only
        // the configuration the record routes use, never a second record ID.
        let mut settings = Extensions::new();
        if let Some(window) = self.extensions.get::<crate::config::DueSoonWindow>() {
            settings.insert(*window);
        }
        let call = self.internal.dispatch(
            method,
            &path,
            Some(&body),
            &settings,
            Some(self.state.access.origin()),
        );
        let response = WRITE
            .scope(
                write.clone(),
                api_tokens::DELEGATED.scope((auth, scope), call),
            )
            .await?;
        match write.result.get() {
            Some((receipt, true)) => Ok(Json(receipt.clone()).into_response()),
            _ if !response.status().is_success() => Ok(response),
            Some((receipt, false)) => {
                Ok((response.status(), Json(receipt.clone())).into_response())
            }
            None => Err(AppError::internal(ErrorCode::AccessUnavailable)),
        }
    }
}

// The allow-list is independent of future browser fields. Pass the original
// JSON on after validation: omitted vendor risk fields differ from nulls.

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenTreatment {
    strategy: String,
    rationale: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenScores {
    impact: i16,
    likelihood: i16,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenVendorRisk {
    inherent: Option<String>,
    residual: Option<String>,
    treatment: Option<String>,
    inherent_scores: Option<TokenScores>,
    residual_scores: Option<TokenScores>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenCreateControl {
    title: String,
    objective: String,
    scope: String,
    owner_member_id: String,
    applicability: String,
    applicability_rationale: Option<String>,
    next_review_on: String,
    evidence_cadence: Option<String>,
    evidence_interval: Option<String>,
    evidence_grace_days: Option<i32>,
    automated_rule: Option<String>,
    evidence_assignee_member_id: Option<String>,
    review_interval_months: Option<i32>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenUpdateControl {
    expected_version: i32,
    title: String,
    objective: String,
    scope: String,
    owner_member_id: String,
    applicability: String,
    applicability_rationale: Option<String>,
    next_review_on: String,
    evidence_cadence: Option<String>,
    evidence_interval: Option<String>,
    evidence_grace_days: Option<i32>,
    automated_rule: Option<String>,
    evidence_assignee_member_id: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenCreateRisk {
    title: String,
    risk_statement: String,
    owner_member_id: String,
    impact: Option<String>,
    likelihood: Option<String>,
    residual_impact: Option<String>,
    residual_likelihood: Option<String>,
    impact_score: Option<i16>,
    likelihood_score: Option<i16>,
    residual_impact_score: Option<i16>,
    residual_likelihood_score: Option<i16>,
    treatment: Option<TokenTreatment>,
    scope_entry_ids: Option<Vec<String>>,
    annex_a_codes: Option<Vec<String>>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenUpdateRisk {
    expected_version: i32,
    title: String,
    risk_statement: String,
    owner_member_id: String,
    impact: Option<String>,
    likelihood: Option<String>,
    residual_impact: Option<String>,
    residual_likelihood: Option<String>,
    impact_score: Option<i16>,
    likelihood_score: Option<i16>,
    residual_impact_score: Option<i16>,
    residual_likelihood_score: Option<i16>,
    treatment: Option<TokenTreatment>,
    scope_entry_ids: Option<Vec<String>>,
    annex_a_codes: Option<Vec<String>>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenCreatePolicy {
    title: String,
    content: String,
    /// Required for a service account. Omit for a personal token.
    owner_member_id: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenUpdatePolicy {
    expected_version: i32,
    title: String,
    content: String,
    change_class: Option<String>,
    change_reason: Option<String>,
    /// Edit an unpublished draft without incrementing its revision.
    in_place: Option<bool>,
    /// The revision's `draftEdits` as you read it. Required with `inPlace` once the draft was saved in place
    /// (`400 expected_draft_edits_required`). If the draft was saved since, the answer is `409 revision_changed`:
    /// read the policy again, then save on the newer text.
    expected_draft_edits: Option<i32>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenCreateVendor {
    name: String,
    service: String,
    owner_member_id: String,
    country: String,
    data_shared: String,
    processing_role: String,
    legal_entity: Option<String>,
    website: Option<String>,
    contract_reference: Option<String>,
    contract_signed_on: Option<String>,
    dpa_reference: Option<String>,
    dpa_signed_on: Option<String>,
    dpa_url: Option<String>,
    security_page_url: Option<String>,
    subprocessors_url: Option<String>,
    trust_page_url: Option<String>,
    risk: Option<TokenVendorRisk>,
    catalog_vendor_id: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenUpdateVendor {
    expected_version: i32,
    name: String,
    service: String,
    owner_member_id: String,
    country: String,
    data_shared: String,
    processing_role: String,
    legal_entity: Option<String>,
    website: Option<String>,
    contract_reference: Option<String>,
    contract_signed_on: Option<String>,
    dpa_reference: Option<String>,
    dpa_signed_on: Option<String>,
    dpa_url: Option<String>,
    security_page_url: Option<String>,
    subprocessors_url: Option<String>,
    trust_page_url: Option<String>,
    risk: Option<TokenVendorRisk>,
    dpa_exemption_reason: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenCreateTask {
    title: String,
    details: Option<String>,
    due_on: String,
    owner_member_id: String,
    repeat: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenUpdateTask {
    expected_version: i32,
    title: String,
    details: Option<String>,
    due_on: String,
    owner_member_id: String,
    repeat: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenRetireControl {
    reason: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenReason {
    expected_version: i32,
    reason: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenSubmitPolicy {
    expected_version: i32,
    /// The revision's `draftEdits` as you read it. Required once the draft was saved in place
    /// (`400 expected_draft_edits_required`). If the draft was saved since, the answer is `409 revision_changed`.
    expected_draft_edits: Option<i32>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenRetirePolicy {}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenStartVendor {
    expected_version: i32,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenOffboardVendor {
    expected_version: i32,
    ended_on: String,
    confirmation: String,
    data_disposition: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenCompleteTask {
    note: Option<String>,
}

macro_rules! write {
    ($handler:ident, $operation:literal, $method:ident, $route:literal, $scope:ident,
     $input:ident, $target:literal $(, $id:ident, $param:literal)?) => {
        #[utoipa::path(
            $method, path = $route, operation_id = $operation,
            params(("Idempotency-Key" = String, Header, description = "Unique per token or service account")
                   $(,($param = String, Path))?),
            request_body = $input,
            responses(
                (status = 200, description = "Saved or replayed receipt", body = RecordWriteReceipt),
                (status = 201, description = "Record or revision created", body = RecordWriteReceipt),
                (status = 400, description = "A field is missing, unknown or invalid, which `field` and `problem` name, or the idempotency key is invalid", body = InvalidFieldError),
                (status = 403, description = "Scope or permission denied", body = ApiError),
                (status = 404, description = "Record not found", body = ApiError),
                (status = 409, description = "Version, state or idempotency conflict", body = ApiError)
            )
        )]
        pub async fn $handler(
            State(state): State<AppState>,
            Extension(internal): Extension<InternalApi>,
            extensions: Extensions,
            headers: HeaderMap,
            $(Path($id): Path<String>,)?
            payload: Result<Json<Value>, JsonRejection>,
        ) -> Result<Response, AppError> {
            let Json(body) = payload.map_err(refused_body)?;
            read_fields::<$input>(&body)?;
            let path = format!($target $(, positive_id(&$id)?)?);
            Call { state, internal, extensions, headers }.send(Scope::$scope, path, body).await
        }
    };
}

write!(
    create_control,
    "createTokenControl",
    post, "/api/v1/controls", WriteControls, TokenCreateControl, "/controls"
);
write!(
    update_control,
    "updateTokenControl",
    put,
    "/api/v1/controls/{id}",
    WriteControls,
    TokenUpdateControl,
    "/controls/{}/revisions",
    id,
    "id"
);
write!(
    retire_control,
    "retireTokenControl",
    post,
    "/api/v1/controls/{id}/retire",
    WriteControls,
    TokenRetireControl,
    "/controls/{}/retire",
    id,
    "id"
);
write!(
    create_risk,
    "createTokenRisk",
    post, "/api/v1/risks", WriteRisks, TokenCreateRisk, "/program/risks"
);
write!(
    update_risk,
    "updateTokenRisk",
    put, "/api/v1/risks/{id}", WriteRisks, TokenUpdateRisk, "/program/risks/{}/revisions", id, "id"
);
write!(
    close_risk,
    "closeTokenRisk",
    post, "/api/v1/risks/{id}/close", WriteRisks, TokenReason, "/program/risks/{}/close", id, "id"
);
write!(
    reopen_risk,
    "reopenTokenRisk",
    post,
    "/api/v1/risks/{id}/reopen",
    WriteRisks,
    TokenReason,
    "/program/risks/{}/reopen",
    id,
    "id"
);
write!(
    create_policy,
    "createTokenPolicy",
    post, "/api/v1/policies", WritePolicies, TokenCreatePolicy, "/program/policies"
);
write!(
    update_policy,
    "updateTokenPolicy",
    put,
    "/api/v1/policies/{id}",
    WritePolicies,
    TokenUpdatePolicy,
    "/program/policies/{}/revisions",
    id,
    "id"
);
write!(
    submit_policy,
    "submitTokenPolicy",
    post,
    "/api/v1/policies/{id}/submit",
    WritePolicies,
    TokenSubmitPolicy,
    "/program/policies/{}/submit",
    id,
    "id"
);
write!(
    retire_policy,
    "retireTokenPolicy",
    post,
    "/api/v1/policies/{id}/retire",
    WritePolicies,
    TokenRetirePolicy,
    "/program/policies/{}/retire",
    id,
    "id"
);
write!(
    create_vendor,
    "createTokenVendor",
    post, "/api/v1/vendors", WriteVendors, TokenCreateVendor, "/vendors"
);
write!(
    update_vendor,
    "updateTokenVendor",
    put, "/api/v1/vendors/{id}", WriteVendors, TokenUpdateVendor, "/vendors/{}/revisions", id, "id"
);
write!(
    use_vendor,
    "useTokenVendor",
    post, "/api/v1/vendors/{id}/use", WriteVendors, TokenStartVendor, "/vendors/{}/use", id, "id"
);
write!(
    offboarding_vendor,
    "offboardingTokenVendor",
    post,
    "/api/v1/vendors/{id}/offboarding",
    WriteVendors,
    TokenOffboardVendor,
    "/vendors/{}/offboarding",
    id,
    "id"
);
write!(
    reopen_vendor,
    "reopenTokenVendor",
    post, "/api/v1/vendors/{id}/reopen", WriteVendors, TokenReason, "/vendors/{}/reopen", id, "id"
);
write!(
    create_task,
    "createTokenTask",
    post, "/api/v1/tasks", WriteTasks, TokenCreateTask, "/work-items/ad-hoc"
);
write!(
    update_task,
    "updateTokenTask",
    put, "/api/v1/tasks/{id}", WriteTasks, TokenUpdateTask, "/work-items/ad-hoc/{}", id, "id"
);
write!(
    complete_task,
    "completeTokenTask",
    post,
    "/api/v1/tasks/{id}/complete",
    WriteTasks,
    TokenCompleteTask,
    "/work-items/ad-hoc/{}/complete",
    id,
    "id"
);

/// The controls crate resolves the public ID to a catalogue or custom pack.
pub async fn set_framework(
    state: AppState,
    internal: InternalApi,
    extensions: Extensions,
    headers: HeaderMap,
    path: String,
    enabled: bool,
) -> Result<Response, AppError> {
    Call {
        state,
        internal,
        extensions,
        headers,
    }
    .send(Scope::ManageFrameworks, path, json!({"active": enabled}))
    .await
}

pub fn is_token_write() -> bool {
    WRITE.try_with(|_| ()).is_ok()
}
