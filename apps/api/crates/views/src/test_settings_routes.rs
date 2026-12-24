//! The settings section of a test's page: each parameter the test judges with, where its value
//! comes from, and the change an operator holding `test_settings` makes. Every internal member
//! who reads the test reads its settings; an external reviewer reads none here, only the values
//! recorded on each result shared with them. Every change is recorded in Activity with the state
//! before and after it.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode, access, errors,
    people::{self, NamesPeople, PersonRef, person_json},
    test_catalog,
    test_settings::{
        self, Change, Kind, Parameter, Refusal, State as SettingState, TestParameterValue,
    },
};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "test_catalog::routes";

/// The kind of the Activity event a change records.
pub const CHANGED: &str = "test_setting_changed";

/// A default and the published source that states it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestSettingDefault)]
pub struct DefaultView {
    value: TestParameterValue,
    source: &'static str,
    version: &'static str,
}

/// One parameter of a test, with its current state.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestSettingView)]
pub struct SettingView {
    key: &'static str,
    label: &'static str,
    description: &'static str,
    kind: Kind,
    /// Semantic input control the client renders for this parameter.
    control: test_settings::Control,
    /// Inclusive provider-documented numeric bounds for `days`, `hours`, or `range` controls.
    #[serde(skip_serializing_if = "Option::is_none")]
    bounds: Option<test_settings::Bounds>,
    /// Allowed values for `choice` and `multi_choice` controls.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    options: Vec<&'static str>,
    /// What one name of a list is, such as "Google Directory user ID"; empty for other kinds.
    name_hint: &'static str,
    /// The state runs judge with from now on.
    current: SettingState,
    /// The default a published source states, when one does.
    #[schema(required = true)]
    default: Option<DefaultView>,
    /// Who set the operator's value, and when; none while the value is the default or unset.
    #[schema(required = true)]
    set_by: Option<PersonRef>,
    #[schema(required = true)]
    set_at: Option<DateTime<Utc>>,
}

/// What a change asks for: a value, "none" for a list, or back to the default (or unset).
#[derive(Deserialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = TestSettingChange)]
pub enum ChangeRequest {
    Operator {
        value: TestParameterValue,
        /// For a list: its names as they were read, empty when none were set. If someone changed them since, nothing
        /// is saved and the answer is `revision_changed`.
        #[serde(default, rename = "expectedNames")]
        #[schema(required = false)]
        expected_names: Option<Vec<String>>,
    },
    None {
        /// The names as they were read, as for `operator`.
        #[serde(default, rename = "expectedNames")]
        #[schema(required = false)]
        expected_names: Option<Vec<String>>,
    },
    Cleared {
        /// The names as they were read, as for `operator`.
        #[serde(default, rename = "expectedNames")]
        #[schema(required = false)]
        expected_names: Option<Vec<String>>,
    },
}

/// The settings of one test.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestSettings)]
pub struct SettingsView {
    rule_id: String,
    settings: Vec<SettingView>,
}

/// Structured refusal body when a setting value does not fit its parameter.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestSettingInvalidError)]
pub struct TestSettingInvalidError {
    pub error: ErrorCode,
    pub parameter: &'static str,
    pub detail: String,
}

/// Body of a 400 refusal from changing a test setting: either [`TestSettingInvalidError`]
/// (`invalid_test_setting`) when a value does not fit the parameter, or [`ApiError`]
/// (`invalid_request`) when the request body is malformed or rejected before validation.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
#[allow(dead_code)]
#[schema(as = TestSettingBadRequest)]
enum TestSettingBadRequest {
    InvalidSetting(TestSettingInvalidError),
    InvalidRequest(ApiError),
}

impl NamesPeople for SettingView {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.set_by.iter_mut().collect()
    }
}

/// The settings of `rule_id` in `workspace`, in the order the rule lists its parameters, as
/// `viewer` sees them. Empty for a rule without parameters.
pub async fn read(
    connection: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
    viewer: access::Role,
) -> Result<Vec<SettingView>, sqlx::Error> {
    let Some(rule) = test_catalog::parameters(rule_id) else {
        return Ok(Vec::new());
    };
    let current = test_settings::resolve(&mut *connection, workspace, &rule).await?;
    let people = sqlx::query_as::<_, (String, sqlx::types::Json<PersonRef>, DateTime<Utc>)>(
        sqlx::AssertSqlSafe(format!(
            "SELECT parameter, {} AS set_by, set_at FROM test_settings
             WHERE workspace_id = $1 AND rule_id = $2",
            person_json("$1", "set_by_member_id")
        )),
    )
    .bind(workspace)
    .bind(rule_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut settings: Vec<SettingView> = rule
        .parameters
        .iter()
        .map(|parameter| {
            let state = current
                .get(parameter.key)
                .map_or(SettingState::Unset, |setting| setting.state.clone());
            let stored = matches!(state, SettingState::Operator { .. } | SettingState::None);
            let (set_by, set_at) = people
                .iter()
                .find(|(key, _, _)| stored && key == parameter.key)
                .map(|(_, person, at)| (Some(person.0.clone()), Some(*at)))
                .unwrap_or((None, None));
            view(rule.rule_id, parameter, state, set_by, set_at)
        })
        .collect();
    people::as_seen_by(viewer, &mut settings);
    Ok(settings)
}

fn view(
    rule_id: &str,
    parameter: &Parameter,
    current: SettingState,
    set_by: Option<PersonRef>,
    set_at: Option<DateTime<Utc>>,
) -> SettingView {
    let input = test_catalog::parameter_input(rule_id, parameter);
    SettingView {
        key: parameter.key,
        label: parameter.label,
        description: parameter.description,
        kind: parameter.kind,
        control: input.control,
        bounds: input.bounds,
        options: input.options.to_vec(),
        name_hint: parameter.name_hint,
        current,
        default: parameter.default.map(|default| DefaultView {
            value: default.as_value(),
            source: default.source,
            version: default.version,
        }),
        set_by,
        set_at,
    }
}

fn invalid_setting(parameter: &Parameter) -> AppError {
    let expected = if parameter.name_hint.is_empty() {
        match parameter.kind {
            Kind::Days => "whole number of days",
            Kind::Count => "non-negative whole number",
            Kind::Names => "non-empty list of valid names",
            Kind::Range => "whole number range with minimum <= maximum",
            Kind::Label => "non-empty label without control characters",
        }
    } else {
        parameter.name_hint
    };
    let label = parameter.label;
    let key = parameter.key;
    let detail = format!("Invalid value for {label} ({key}): expected {expected}.");
    AppError::with_payload(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidTestSetting,
        TestSettingInvalidError {
            error: ErrorCode::InvalidTestSetting,
            parameter: parameter.key,
            detail,
        },
    )
}

#[utoipa::path(
    put,
    path = "/api/test-catalog/{ruleId}/settings/{parameter}",
    operation_id = "changeTestSetting",
    tag = OPENAPI_TAG,
    params(
        ("ruleId" = String, Path, description = "Rule identifier, such as github.dependabot-critical-within-sla"),
        ("parameter" = String, Path, description = "The parameter's key within the rule")
    ),
    request_body = ChangeRequest,
    responses(
        (status = 200, description = "The test's settings after the change. A change that alters the state is recorded in Activity with the state before and after it, and applies from the next run", body = SettingsView),
        (status = 400, description = "The value does not fit the parameter (`invalid_test_setting`: another kind, a negative or non-integer count, a value outside documented bounds or format, a range out of order, a blank label, or none for a parameter that is not a list), or the request body is malformed (`invalid_request`)", body = TestSettingBadRequest),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The member's presets do not grant test_settings, or the request origin is not allowed", body = ApiError),
        (status = 404, description = "No such test, or the test has no such setting", body = ApiError),
        (status = 409, description = "The list changed since `expectedNames` (`revision_changed`)", body = ApiError),
        (status = 500, description = "The setting could not be changed", body = ApiError)
    )
)]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
    payload: Result<Json<ChangeRequest>, JsonRejection>,
) -> Result<Json<SettingsView>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Path((rule_id, key)) = path.map_err(|_| errors::not_found())?;
    let rule = test_catalog::parameters(&rule_id).ok_or_else(errors::not_found)?;
    let parameter = rule
        .parameters
        .iter()
        .find(|parameter| parameter.key == key)
        .ok_or_else(errors::not_found)?;
    let Json(change) = payload.map_err(|error| match error {
        JsonRejection::JsonDataError(_) => invalid_setting(parameter),
        _ => errors::invalid(),
    })?;
    let (change, expected_names) = match change {
        ChangeRequest::Operator {
            value,
            expected_names,
        } => (Change::Operator { value }, expected_names),
        ChangeRequest::None { expected_names } => (Change::None, expected_names),
        ChangeRequest::Cleared { expected_names } => (Change::Cleared, expected_names),
    };
    if let Some(read) = expected_names {
        let no_names = TestParameterValue::Names { names: Vec::new() };
        // `guard_locking_workspace` holds the workspace, so the comparison stands until the commit.
        let current = test_settings::resolve(&mut tx, &member.workspace_id, &rule)
            .await
            .map_err(errors::database_unavailable)?
            .get(parameter.key)
            .and_then(|setting| setting.state.value())
            .unwrap_or_else(|| no_names.clone());
        let wanted = match &change {
            Change::Operator { value } => parameter.normalized(value.clone()),
            Change::None => no_names,
            Change::Cleared => parameter
                .default
                .map_or(no_names, |default| default.as_value()),
        };
        if current != wanted
            && current != parameter.normalized(TestParameterValue::Names { names: read })
        {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
    }
    let (before, after) = test_settings::change(
        &mut tx,
        &member.workspace_id,
        rule.rule_id,
        parameter,
        change,
        &member.member_id,
    )
    .await
    .map_err(errors::database_input)?
    .map_err(|refusal| match refusal {
        Refusal::Invalid => invalid_setting(parameter),
        Refusal::OutOfVendorRange(code) => {
            errors::invalid_code(ErrorCode::parse(code).unwrap_or(ErrorCode::InvalidTestSetting))
        }
    })?;
    if before != after {
        sqlx::query(
            "INSERT INTO access_events
                (workspace_id, member_id, kind, test_rule_id, test_setting,
                 test_setting_before, test_setting_after)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(CHANGED)
        .bind(rule.rule_id)
        .bind(parameter.key)
        .bind(sqlx::types::Json(&before))
        .bind(sqlx::types::Json(&after))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let settings = read(&mut tx, &member.workspace_id, rule.rule_id, member.role)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SettingsView {
        rule_id: rule.rule_id.to_owned(),
        settings,
    }))
}
