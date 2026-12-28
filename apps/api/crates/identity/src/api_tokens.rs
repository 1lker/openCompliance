//! API token administration: a member with workspace administration creates, lists and revokes the
//! workspace's API tokens. A new token's value is in the response that created it and nowhere
//! else: not in a later response, a log or an Activity event.

pub mod service;

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use open_compliance_core::api_tokens::{self, Scope, Settings, TokenControl, TokenEvidenceRequest};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    assignment_members::PAGE_SIZE,
    errors, limits,
    people::{PersonRef, person_json},
    route_guard, valid_id, validation,
};

/// Whether a token still works, as the server's clock decides it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = ApiTokenState)]
pub enum TokenState {
    Active,
    Expired,
    Revoked,
}

/// A token as the register shows it. Its value is never part of it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiTokenRow {
    pub(crate) id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_account_id: Option<String>,
    name: String,
    /// What the token may do, least first.
    scopes: Vec<Scope>,
    /// Whether an AI assistant token may also change the workspace through the MCP server, as its
    /// member allowed when it was made; false for every other token.
    allows_changes: bool,
    /// Present and true when the member explicitly allowed MCP record changes.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    allows_record_changes: bool,
    /// Present and true only for an assistant connection granted access to additional registers.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    allows_extended_records: bool,
    /// The custom rules a token with the push scope may report results for, by identifier; empty
    /// for a token without it.
    custom_rules: Vec<TokenCustomRule>,
    /// The lists of own records a token with the push scope for records may send; empty for a token
    /// without it.
    custom_lists: Vec<TokenCustomList>,
    /// The controls a token with the upload scope may upload evidence files to; empty for a token
    /// without it.
    controls: Vec<TokenControl>,
    /// The evidence requests a token with the upload scope may upload evidence files to; empty
    /// for a token without it.
    evidence_requests: Vec<TokenEvidenceRequest>,
    /// The start of the token's value, which may be shown: `oct_` and its public part.
    hint: String,
    state: TokenState,
    created_by: PersonRef,
    /// For a service account, the member who answers for it: its creator until an administrator
    /// hands it to another member. Its `active` says whether that member still belongs to the
    /// workspace.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    responsible: Option<PersonRef>,
    /// Original issue time, preserved when a service account rotates.
    created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_rotated_at: Option<DateTime<Utc>>,
    /// When the token stops working: the start of its expiry date, UTC.
    expires_at: DateTime<Utc>,
    /// The latest request the token proved itself on while it was current; null before the first.
    #[schema(required = true)]
    last_used_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    revoked_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    revoked_by: Option<PersonRef>,
    /// Whether to make a new token in its place: it provisions members, and its creator could not
    /// make such a token today. It keeps working. Only the provisioning settings say so.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(crate) replace_advised: bool,
}

/// A custom rule a token may report results for.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ApiTokenCustomRule)]
pub struct TokenCustomRule {
    id: String,
    title: String,
}

/// A list of own records a token may send.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ApiTokenCustomList)]
pub struct TokenCustomList {
    id: String,
    name: String,
}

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

#[derive(sqlx::FromRow)]
pub(crate) struct StoredRow {
    service_account_id: Option<String>,
    id: String,
    name: String,
    scopes: Vec<String>,
    allows_record_changes: bool,
    allows_extended_records: bool,
    #[sqlx(json)]
    custom_rules: Vec<TokenCustomRule>,
    #[sqlx(json)]
    custom_lists: Vec<TokenCustomList>,
    #[sqlx(json)]
    controls: Vec<TokenControl>,
    #[sqlx(json)]
    evidence_requests: Vec<TokenEvidenceRequest>,
    public_id: String,
    state: TokenState,
    #[sqlx(json)]
    created_by: PersonRef,
    #[sqlx(json(nullable))]
    responsible: Option<PersonRef>,
    created_at: DateTime<Utc>,
    last_rotated_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    revoked_by: Option<PersonRef>,
}

impl From<StoredRow> for ApiTokenRow {
    fn from(row: StoredRow) -> Self {
        let mut scopes: Vec<Scope> = row.scopes.iter().filter_map(|s| Scope::parse(s)).collect();
        scopes.sort();
        let allows_changes = scopes.contains(&Scope::AiAssistantWrite);
        scopes.retain(|scope| *scope != Scope::AiAssistantWrite);
        Self {
            id: row.id,
            service_account_id: row.service_account_id,
            name: row.name,
            scopes,
            allows_changes,
            allows_record_changes: row.allows_record_changes,
            allows_extended_records: row.allows_extended_records,
            custom_rules: row.custom_rules,
            custom_lists: row.custom_lists,
            controls: row.controls,
            evidence_requests: row.evidence_requests,
            hint: api_tokens::hint(&row.public_id),
            state: row.state,
            created_by: row.created_by,
            responsible: row.responsible,
            created_at: row.created_at,
            last_rotated_at: row.last_rotated_at,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
            revoked_by: row.revoked_by,
            replace_advised: false,
        }
    }
}

/// The expiry dates the create form offers and allows, from the deployment's settings and the
/// database's UTC date.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = ApiTokenExpiryChoice)]
pub struct ExpiryChoice {
    /// The expiry the form starts with.
    default_expires_on: NaiveDate,
    /// The earliest expiry a new token may have: tomorrow, UTC.
    pub(crate) earliest_expires_on: NaiveDate,
    /// The latest expiry a new token may have.
    pub(crate) latest_expires_on: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiTokenRegister {
    access: Member,
    /// Newest first, active, expired and revoked alike.
    tokens: Vec<ApiTokenRow>,
    #[schema(required = true)]
    next_after: Option<String>,
    expiry: ExpiryChoice,
    /// How many requests one token may make in a minute before it is refused with 429.
    requests_per_minute: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterQuery {
    after: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateApiToken {
    /// Create a workspace service account. Its credential is never reissued on replay.
    #[serde(default)]
    service_account: bool,
    request_id: String,
    /// What the token is for, as people will recognise it in Activity.
    name: String,
    /// At least one.
    scopes: Vec<Scope>,
    /// With the push scope, the identifiers of the custom rules the token may report results for:
    /// at least one. Without it, none.
    #[serde(default)]
    custom_rules: Vec<String>,
    /// With the scope that sends own records, the IDs of the lists the token may send: at least
    /// one. Without it, none.
    #[serde(default)]
    custom_lists: Vec<String>,
    /// With the upload scope, the IDs of the controls the token may upload evidence files to.
    /// With it the token names at least one control or evidence request; without it, none.
    #[serde(default)]
    controls: Vec<String>,
    /// With the upload scope, the IDs of the evidence requests the token may upload evidence
    /// files to.
    #[serde(default)]
    evidence_requests: Vec<String>,
    /// The UTC date the token stops working, from its start: after today, and no later than the
    /// deployment allows.
    expires_on: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatedApiToken {
    access: Member,
    token: ApiTokenRow,
    /// The token's value, present once. Repeating the request ID with the same request replaces it
    /// with a new value only for unused, unrevoked personal tokens. Otherwise it is
    /// null and the value cannot be shown again.
    #[schema(required = true)]
    value: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RevokedApiToken {
    access: Member,
    token: ApiTokenRow,
}

pub(crate) fn row_statement(filter: &str) -> String {
    format!(
        "SELECT t.id::text AS id, t.service_account_id::text AS service_account_id, t.name, t.scopes, t.allows_record_changes, t.allows_extended_records, t.public_id,
                COALESCE((SELECT jsonb_agg(jsonb_build_object('id', rule.id, 'title', rule.title)
                                           ORDER BY rule.id)
                          FROM api_token_custom_rules granted
                          JOIN custom_rules rule
                            ON (rule.workspace_id, rule.id) = (granted.workspace_id, granted.rule_id)
                          WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, COALESCE(t.service_account_id,t.id))),
                         '[]'::jsonb) AS custom_rules,
                COALESCE((SELECT jsonb_agg(jsonb_build_object('id', list.id::text, 'name', list.name)
                                           ORDER BY lower(list.name), list.id)
                          FROM api_token_custom_lists granted
                          JOIN custom_lists list
                            ON (list.workspace_id, list.id) = (granted.workspace_id, granted.list_id)
                          WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, COALESCE(t.service_account_id,t.id))),
                         '[]'::jsonb) AS custom_lists,
                COALESCE((SELECT jsonb_agg(jsonb_build_object('id', control.id::text,
                                                              'title', {control_title})
                                           ORDER BY control.id)
                          FROM api_token_controls granted
                          JOIN program_controls control
                            ON (control.workspace_id, control.id) = (granted.workspace_id, granted.control_id)
                          WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, COALESCE(t.service_account_id,t.id))),
                         '[]'::jsonb) AS controls,
                COALESCE((SELECT jsonb_agg(jsonb_build_object('id', request.id::text,
                                                              'controlId', control.id::text,
                                                              'controlTitle', {control_title},
                                                              'prompt', request.prompt)
                                           ORDER BY request.id)
                          FROM api_token_evidence_requests granted
                          JOIN control_evidence_requests request
                            ON (request.workspace_id, request.control_id, request.id)
                             = (granted.workspace_id, granted.control_id, granted.evidence_request_id)
                          JOIN program_controls control
                            ON (control.workspace_id, control.id) = (request.workspace_id, request.control_id)
                          WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, COALESCE(t.service_account_id,t.id))),
                         '[]'::jsonb) AS evidence_requests,
                CASE WHEN t.revoked_at IS NOT NULL THEN 'revoked'
                     WHEN t.expires_at <= statement_timestamp() THEN 'expired'
                     ELSE 'active' END AS state,
                {created_by} AS created_by,
                CASE WHEN t.service_account_id IS NOT NULL THEN {responsible} END AS responsible,
                COALESCE(original.created_at,t.created_at) AS created_at,
                CASE WHEN t.service_account_id <> t.id THEN t.created_at END AS last_rotated_at,
                t.expires_at, t.last_used_at,
                t.revoked_at, {revoked_by} AS revoked_by
         FROM api_tokens t
         LEFT JOIN api_tokens original ON (original.workspace_id,original.id)=(t.workspace_id,t.service_account_id)
         LEFT JOIN service_accounts service ON (service.workspace_id,service.id)=(t.workspace_id,t.service_account_id)
         WHERE t.workspace_id = $1 {filter}",
        created_by = person_json("t.workspace_id", "t.created_by_member_id"),
        revoked_by = person_json("t.workspace_id", "t.revoked_by_member_id"),
        responsible = person_json(
            "t.workspace_id",
            "COALESCE(service.responsible_member_id, t.created_by_member_id)"
        ),
        control_title = current_control_title("control"),
    )
}

pub(crate) async fn row(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<ApiTokenRow>, sqlx::Error> {
    Ok(
        sqlx::query_as::<_, StoredRow>(sqlx::AssertSqlSafe(&(row_statement("AND t.id = $2"))[..]))
            .bind(workspace)
            .bind(id)
            .fetch_optional(connection)
            .await?
            .map(ApiTokenRow::from),
    )
}

/// The expiry dates allowed at one instant of the database's clock, with that instant.
#[derive(sqlx::FromRow)]
pub(crate) struct ExpiryAt {
    pub(crate) at: DateTime<Utc>,
    #[sqlx(flatten)]
    pub(crate) choice: ExpiryChoice,
}

/// The expiry dates allowed now, and the instant they were read at: a token created with them
/// takes that instant as its creation time, so the date it was checked against is the date it is
/// created on. The settings were checked at startup against the server's date; the dates here come
/// from the database's, later, so neither the default nor the latest passes `LAST_EXPIRY`, the last
/// date the API can write. The longest life the workspace chose lowers both, never the earliest date.
pub(crate) async fn expiry_choice(
    connection: &mut PgConnection,
    workspace: &str,
    settings: Settings,
) -> Result<ExpiryAt, sqlx::Error> {
    sqlx::query_as(
        "SELECT at, today + LEAST($1, last_day - today, own_days) AS default_expires_on,
                today + 1 AS earliest_expires_on,
                today + LEAST($2, last_day - today, own_days) AS latest_expires_on
         FROM (SELECT statement_timestamp() AS at,
                      (statement_timestamp() AT TIME ZONE 'UTC')::date AS today,
                      $3::date AS last_day,
                      (SELECT api_access_max_days FROM workspace_periods
                       WHERE workspace_id = $4) AS own_days) clock",
    )
    .bind(settings.default_days)
    .bind(settings.max_days)
    .bind(api_tokens::LAST_EXPIRY)
    .bind(workspace)
    .fetch_one(connection)
    .await
}

pub(crate) fn settings(extension: Option<Extension<Settings>>) -> Settings {
    extension
        .map(|Extension(settings)| settings)
        .unwrap_or_default()
}

/// A token ID from the path; anything else reads as a token that does not exist.
pub(crate) fn token_id(value: &str) -> Result<i64, AppError> {
    validation::parse_positive_id(value).ok_or_else(errors::not_found)
}

#[utoipa::path(
    get, path = "/api/api-tokens", operation_id = "listApiTokens",
    params(("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 of the workspace's API tokens, newest first, without their values, and the expiry dates a new token may have", body = ApiTokenRegister),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 404, description = "API tokens are unavailable in this mode", body = ApiError),
        (status = 500, description = "API tokens could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
    query: Result<Query<RegisterQuery>, QueryRejection>,
) -> Result<Json<ApiTokenRegister>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let after = query
        .after
        .as_deref()
        .map(|after| token_id(after).map_err(|_| errors::invalid()))
        .transpose()?;
    let settings = settings(extension);
    let mut tokens: Vec<ApiTokenRow> = sqlx::query_as::<_, StoredRow>(sqlx::AssertSqlSafe(
        &(row_statement(
            "AND NOT t.replaced AND ($2::bigint IS NULL OR t.id < $2) ORDER BY t.id DESC LIMIT $3",
        ))[..],
    ))
    .bind(&actor.workspace_id)
    .bind(after)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(ApiTokenRow::from)
    .collect();
    let next_after = if tokens.len() > PAGE_SIZE {
        tokens.truncate(PAGE_SIZE);
        tokens.last().map(|token| token.id.clone())
    } else {
        None
    };
    let expiry = expiry_choice(&mut tx, &actor.workspace_id, settings)
        .await
        .map_err(errors::database_unavailable)?
        .choice;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ApiTokenRegister {
        access: actor,
        tokens,
        next_after,
        expiry,
        requests_per_minute: settings.requests_per_minute,
    }))
}

/// A create request that passed validation: the name trimmed and the scopes once each, least
/// first.
struct ValidCreate {
    service_account: bool,
    request_id: String,
    name: String,
    scopes: Vec<Scope>,
    /// Once each, in order.
    custom_rules: Vec<String>,
    /// Once each, in order.
    custom_lists: Vec<i64>,
    /// Once each, in order.
    controls: Vec<i64>,
    /// Once each, in order.
    evidence_requests: Vec<i64>,
    expires_on: NaiveDate,
}

/// Record IDs from a create request, once each and in order, or `None` when one is not an ID.
fn record_ids(values: &[String]) -> Option<Vec<i64>> {
    let mut ids = values
        .iter()
        .map(|value| validation::parse_positive_id(value))
        .collect::<Option<Vec<i64>>>()?;
    ids.sort_unstable();
    ids.dedup();
    Some(ids)
}

impl CreateApiToken {
    fn validate(self) -> Result<ValidCreate, AppError> {
        if !valid_id(&self.request_id) {
            return Err(errors::invalid());
        }
        let name = validation::single_line_text(&self.name, limits::TITLE_MAX)
            .ok_or_else(errors::invalid)?;
        let mut scopes = self.scopes;
        scopes.sort();
        scopes.dedup();
        // An AI assistant token reads as its creator: each member creates their own, alone, in
        // AI assistants (`ai_assistant::create_token`), never here.
        if scopes.is_empty()
            || (!self.service_account && scopes.contains(&Scope::RotateToken))
            || (self.service_account && scopes.contains(&Scope::Scim))
            || (scopes.contains(&Scope::Scim) && scopes.len() != 1)
            || scopes.contains(&Scope::AiAssistant)
            || scopes.contains(&Scope::AiAssistantWrite)
        {
            return Err(errors::invalid());
        }
        let mut custom_rules = self.custom_rules;
        custom_rules.sort();
        custom_rules.dedup();
        // A push token names the rules it may report for; any other token names none.
        if scopes.contains(&Scope::PushResults) == custom_rules.is_empty()
            || custom_rules.iter().any(|rule| rule.contains('\0'))
        {
            return Err(errors::invalid_code(ErrorCode::InvalidCustomRules));
        }
        // Likewise a token that sends own records names its lists.
        let custom_lists = record_ids(&self.custom_lists)
            .filter(|lists| scopes.contains(&Scope::PushRecords) != lists.is_empty())
            .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidCustomLists))?;
        let invalid_targets = || errors::invalid_code(ErrorCode::InvalidEvidenceTargets);
        let controls = record_ids(&self.controls).ok_or_else(invalid_targets)?;
        let evidence_requests = record_ids(&self.evidence_requests).ok_or_else(invalid_targets)?;
        // An upload token names where it may upload; any other token names nothing.
        if scopes.contains(&Scope::UploadEvidence)
            == (controls.is_empty() && evidence_requests.is_empty())
        {
            return Err(invalid_targets());
        }
        Ok(ValidCreate {
            service_account: self.service_account,
            request_id: self.request_id,
            name,
            scopes,
            custom_rules,
            custom_lists,
            controls,
            evidence_requests,
            expires_on: self.expires_on,
        })
    }
}

fn scope_names(scopes: &[Scope]) -> Vec<&'static str> {
    scopes.iter().map(|scope| scope.as_str()).collect()
}

#[utoipa::path(
    post, path = "/api/api-tokens", operation_id = "createApiToken",
    request_body = CreateApiToken,
    responses(
        (status = 200, description = "Token created. Its value is in this response once and is never shown again. Recorded in Activity. Repeating the request ID with the same request returns the token; only an unused, unrevoked personal token can receive a new value on replay", body = CreatedApiToken),
        (status = 400, description = "Invalid name, scopes, custom rules, evidence targets, request ID or expiry: the expiry must be after today, a token names custom rules exactly when it has the push scope, lists exactly when it has the scope that sends own records, and controls or evidence requests exactly when it has the upload scope", body = ApiError),
        (status = 403, description = "Request origin is not allowed, or the caller may not make a token with one of the scopes: a SCIM token needs the Administrator permissions", body = ApiError),
        (status = 404, description = "API tokens are unavailable in this mode", body = ApiError),
        (status = 409, description = "The request ID was used for a different request", body = ApiError),
        (status = 422, description = "The expiry is later than the deployment allows, or a custom rule or list does not exist in the workspace, or a control or evidence request the token names does not exist in the workspace or is not one the caller may upload to", body = ApiError),
        (status = 500, description = "The token could not be created", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
    payload: Result<Json<CreateApiToken>, JsonRejection>,
) -> Result<Json<CreatedApiToken>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let input = input.validate()?;
    let ExpiryAt { at, choice: expiry } =
        expiry_choice(&mut tx, &actor.workspace_id, settings(extension))
            .await
            .map_err(errors::database_unavailable)?;
    if input.expires_on < expiry.earliest_expires_on {
        return Err(errors::invalid_code(ErrorCode::InvalidExpiry));
    }
    if input.expires_on > expiry.latest_expires_on {
        return Err(errors::unprocessable(ErrorCode::ExpiryTooLate));
    }
    let scopes = scope_names(&input.scopes);
    let known_rules = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM custom_rules
         WHERE workspace_id = $1 AND id = ANY($2) AND retired_at IS NULL
           AND conditions IS NULL",
    )
    .bind(&actor.workspace_id)
    .bind(&input.custom_rules)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if usize::try_from(known_rules).ok() != Some(input.custom_rules.len()) {
        return Err(errors::unprocessable(ErrorCode::UnknownCustomRule));
    }
    let known_lists = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM custom_lists WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&actor.workspace_id)
    .bind(&input.custom_lists)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if usize::try_from(known_lists).ok() != Some(input.custom_lists.len()) {
        return Err(errors::unprocessable(ErrorCode::UnknownCustomList));
    }
    // A token never carries more than its creator can do in the browser: check capability
    // before reading target rows so a member who cannot act learns nothing about IDs.
    if input.scopes.iter().any(|scope| !scope.creatable_by(&actor)) {
        return Err(route_guard::wrong_role_error());
    }
    if !input.controls.is_empty() && !route_guard::OWN_CONTROLS.admits(&actor) {
        return Err(route_guard::wrong_role_error());
    }
    if !input.evidence_requests.is_empty() && !route_guard::ASSIGNED_WORK.admits(&actor) {
        return Err(route_guard::wrong_role_error());
    }
    // Keep the grant decision and its target under the same lock used by
    // control edits and request reassignment. Acquire locks in control order.
    if input.service_account && (!input.controls.is_empty() || !input.evidence_requests.is_empty())
    {
        sqlx::query(
            "SELECT id FROM program_controls WHERE workspace_id=$1 AND
            (id=ANY($2) OR id IN (SELECT control_id FROM control_evidence_requests
              WHERE workspace_id=$1 AND id=ANY($3))) ORDER BY id FOR SHARE",
        )
        .bind(&actor.workspace_id)
        .bind(&input.controls)
        .bind(&input.evidence_requests)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let known_controls = if input.controls.is_empty() {
        0
    } else if let Some(own) = actor.contribution_scope() {
        // A creator whose contribution reaches only their own controls cannot target another
        // owner's control; it reads like a missing one.
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM program_controls control
             WHERE control.workspace_id = $1 AND control.id = ANY($2) AND {owner} = $3",
            owner = current_control_owner("control"),
        )))
        .bind(&actor.workspace_id)
        .bind(&input.controls)
        .bind(own)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM program_controls WHERE workspace_id = $1 AND id = ANY($2)",
        )
        .bind(&actor.workspace_id)
        .bind(&input.controls)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
    };
    let known_requests = if input.evidence_requests.is_empty() {
        0
    } else {
        // A creator can only target evidence requests assigned to them; another member's request
        // reads like a missing one.
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM control_evidence_requests
             WHERE workspace_id = $1 AND id = ANY($2) AND assignee_member_id = $3",
        )
        .bind(&actor.workspace_id)
        .bind(&input.evidence_requests)
        .bind(&actor.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
    };
    if usize::try_from(known_controls).ok() != Some(input.controls.len())
        || usize::try_from(known_requests).ok() != Some(input.evidence_requests.len())
    {
        return Err(errors::unprocessable(ErrorCode::UnknownEvidenceTarget));
    }
    let earlier = sqlx::query_as::<_, (i64, bool, bool)>(
        "SELECT t.id,
                (t.service_account_id IS NOT NULL) = $10 AND t.name = $4 AND t.scopes = $5::text[]
                    AND t.expires_at = ($6::date)::timestamp AT TIME ZONE 'UTC'
                    AND ARRAY(SELECT granted.rule_id FROM api_token_custom_rules granted
                              WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, t.id)
                              ORDER BY granted.rule_id COLLATE \"C\") = $7::text[]
                    AND ARRAY(SELECT granted.control_id FROM api_token_controls granted
                              WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, t.id)
                              ORDER BY granted.control_id) = $8::bigint[]
                    AND ARRAY(SELECT granted.evidence_request_id FROM api_token_evidence_requests granted
                              WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, t.id)
                              ORDER BY granted.evidence_request_id) = $9::bigint[]
                    AND ARRAY(SELECT granted.list_id FROM api_token_custom_lists granted
                              WHERE (granted.workspace_id, granted.token_id) = (t.workspace_id, t.id)
                              ORDER BY granted.list_id) = $11::bigint[],
                t.service_account_id IS NULL AND t.last_used_at IS NULL AND t.revoked_at IS NULL
         FROM api_tokens t
         WHERE t.workspace_id = $1 AND t.created_by_member_id = $2 AND t.request_id = $3
         FOR UPDATE OF t",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(&input.name)
    .bind(&scopes)
    .bind(input.expires_on)
    .bind(&input.custom_rules)
    .bind(&input.controls)
    .bind(&input.evidence_requests)
    .bind(input.service_account)
    .bind(&input.custom_lists)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (id, value) = match earlier {
        Some((_, false, _)) => {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        Some((id, true, true)) => {
            let minted = api_tokens::mint()?;
            sqlx::query(
                "UPDATE api_tokens SET public_id = $3, secret_digest = $4
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&actor.workspace_id)
            .bind(id)
            .bind(&minted.public_id)
            .bind(&minted.secret_digest)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            (id, Some(minted.value))
        }
        Some((id, true, false)) if input.service_account => (
            service::current(&mut tx, &actor.workspace_id, id).await?,
            None,
        ),
        Some((id, true, false)) => (id, None),
        None => {
            let minted = api_tokens::mint()?;
            let id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
                                         created_by_member_id, expires_at, request_id, created_at)
                 VALUES ($1, $2, $3, $4, $5::text[], $6, ($7::date)::timestamp AT TIME ZONE 'UTC', $8,
                         $9)
                 RETURNING id",
            )
            .bind(&actor.workspace_id)
            .bind(&minted.public_id)
            .bind(&minted.secret_digest)
            .bind(&input.name)
            .bind(&scopes)
            .bind(&actor.member_id)
            .bind(input.expires_on)
            .bind(&input.request_id)
            .bind(at)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            sqlx::query(
                "INSERT INTO api_token_custom_rules (workspace_id, token_id, rule_id)
                 SELECT $1, $2, rule FROM unnest($3::text[]) rule",
            )
            .bind(&actor.workspace_id)
            .bind(id)
            .bind(&input.custom_rules)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            sqlx::query(
                "INSERT INTO api_token_custom_lists (workspace_id, token_id, list_id)
                 SELECT $1, $2, list FROM unnest($3::bigint[]) list",
            )
            .bind(&actor.workspace_id)
            .bind(id)
            .bind(&input.custom_lists)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            sqlx::query(
                "INSERT INTO api_token_controls (workspace_id, token_id, control_id)
                 SELECT $1, $2, control FROM unnest($3::bigint[]) control",
            )
            .bind(&actor.workspace_id)
            .bind(id)
            .bind(&input.controls)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            sqlx::query(
                "INSERT INTO api_token_evidence_requests
                     (workspace_id, token_id, control_id, evidence_request_id)
                 SELECT request.workspace_id, $2, request.control_id, request.id
                 FROM control_evidence_requests request
                 WHERE request.workspace_id = $1 AND request.id = ANY($3)",
            )
            .bind(&actor.workspace_id)
            .bind(id)
            .bind(&input.evidence_requests)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            if input.service_account {
                service::register(&mut tx, &actor, id, &input).await?;
            }
            record(&mut tx, &actor, id, "api_token_created")
                .await
                .map_err(errors::database_unavailable)?;
            (id, Some(minted.value))
        }
    };
    let token = row(&mut tx, &actor.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(CreatedApiToken {
        access: actor,
        token,
        value,
    }))
}

/// Records an administrator's action on a token in Activity.
pub(crate) async fn record(
    connection: &mut PgConnection,
    actor: &Member,
    token: i64,
    kind: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(kind)
    .bind(token)
    .execute(connection)
    .await?;
    Ok(())
}

#[utoipa::path(
    post, path = "/api/api-tokens/{token_id}/revoke", operation_id = "revokeApiToken",
    params(("token_id" = String, Path, description = "API token ID within the session workspace")),
    responses(
        (status = 200, description = "The token is revoked: every later request with it is refused with 401. Recorded in Activity. Revoking a revoked token changes nothing", body = RevokedApiToken),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "No such token in the workspace", body = ApiError),
        (status = 500, description = "The token could not be revoked", body = ApiError)
    )
)]
pub async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RevokedApiToken>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let id = token_id(&id)?;
    let revoked = sqlx::query_scalar::<_, i64>(
        "UPDATE api_tokens SET revoked_at = statement_timestamp(), revoked_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2 AND service_account_id IS NULL AND revoked_at IS NULL
         RETURNING id",
    )
    .bind(&actor.workspace_id)
    .bind(id)
    .bind(&actor.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if revoked.is_some() {
        record(&mut tx, &actor, id, "api_token_revoked")
            .await
            .map_err(errors::database_unavailable)?;
    }
    let token = row(&mut tx, &actor.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if token.service_account_id.is_some() {
        return Err(errors::not_found());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RevokedApiToken {
        access: actor,
        token,
    }))
}
