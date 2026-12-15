//! The program profile (`GET` and `PUT /api/program/profile`): what the workspace's company is and
//! runs, collected by the first-run setup right after the first administrator is created.
//!
//! The answers only suggest: the setup page offers the frameworks the markets and data kinds call
//! for and the connectors that match the systems named. Nothing here is evidence, no check reads it
//! and no count on the setup checklist depends on it. Each `PUT` saves one step: it replaces only
//! the answers that step asks (the company step its four, the systems step its five, the frameworks
//! step none) and adds the step to `completedSteps`, so a reload resumes at the first step not
//! saved yet. It names the `revision` it was read at and is refused with 409 `revision_changed`
//! when someone saved in between, so a stale page never overwrites newer answers. No row means
//! the profile was never started (revision 0).

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, not_found},
    limits,
    people::{PersonRef, person_sql},
};

/// How many people work for the company, employees and contractors together.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Headcount {
    #[serde(rename = "up_to_10")]
    UpTo10,
    #[serde(rename = "up_to_50")]
    UpTo50,
    #[serde(rename = "up_to_200")]
    UpTo200,
    #[serde(rename = "up_to_1000")]
    UpTo1000,
    #[serde(rename = "over_1000")]
    Over1000,
}

/// Where the team works.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkModel {
    Remote,
    Hybrid,
    Office,
}

/// Where the company's customers or the people whose data it holds are.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Market {
    Eu,
    Uk,
    Us,
    Tr,
    Other,
}

/// Kinds of data that bring their own frameworks.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DataKind {
    Personal,
    CardPayments,
    Health,
}

/// How staff sign in to work tools.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentityProvider {
    GoogleWorkspace,
    Entra,
    Okta,
    Jumpcloud,
    Other,
}

/// Where applications and data are hosted.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CloudProvider {
    Aws,
    Azure,
    GoogleCloud,
    Digitalocean,
    Heroku,
    Render,
    Vercel,
    Netlify,
    Cloudflare,
    Supabase,
    MongodbAtlas,
    Other,
}

/// Where source code lives.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeHost {
    Github,
    Gitlab,
    Bitbucket,
    AzureDevops,
    Other,
}

/// The HR system that holds the people list.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HrSystem {
    Rippling,
    Bamboohr,
    Deel,
    Other,
}

/// How laptops and phones are managed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceManagement {
    JamfPro,
    Kandji,
    Intune,
    Fleet,
    Jumpcloud,
    Other,
}

/// A step of the first-run setup that saves the profile.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileStep {
    Company,
    Frameworks,
    Systems,
}

impl ProfileStep {
    fn as_str(self) -> &'static str {
        match self {
            Self::Company => "company",
            Self::Frameworks => "frameworks",
            Self::Systems => "systems",
        }
    }
}

/// Every answer of the profile. An empty list means not answered yet or none.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProgramAnswers {
    #[serde(default)]
    #[schema(required = true)]
    pub headcount: Option<Headcount>,
    #[serde(default)]
    #[schema(required = true)]
    pub work_model: Option<WorkModel>,
    #[serde(default)]
    #[schema(required = true)]
    pub markets: Vec<Market>,
    #[serde(default)]
    #[schema(required = true)]
    pub data_kinds: Vec<DataKind>,
    #[serde(default)]
    #[schema(required = true)]
    pub identity_providers: Vec<IdentityProvider>,
    #[serde(default)]
    #[schema(required = true)]
    pub cloud_providers: Vec<CloudProvider>,
    #[serde(default)]
    #[schema(required = true)]
    pub code_hosts: Vec<CodeHost>,
    #[serde(default)]
    #[schema(required = true)]
    pub hr_systems: Vec<HrSystem>,
    #[serde(default)]
    #[schema(required = true)]
    pub device_management: Vec<DeviceManagement>,
}

/// The longest answer list: no list offers more values than this, so a longer one repeats some.
const LIST_MAX: usize = 12;

impl ProgramAnswers {
    /// True when no list repeats a value or runs past the longest list offered.
    fn well_formed(&self) -> bool {
        fn distinct<T: PartialEq>(values: &[T]) -> bool {
            values.len() <= LIST_MAX
                && values
                    .iter()
                    .enumerate()
                    .all(|(index, value)| !values[..index].contains(value))
        }
        distinct(&self.markets)
            && distinct(&self.data_kinds)
            && distinct(&self.identity_providers)
            && distinct(&self.cloud_providers)
            && distinct(&self.code_hosts)
            && distinct(&self.hr_systems)
            && distinct(&self.device_management)
    }
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgramProfile {
    /// Counts saves from 1; a `PUT` names it as `expectedRevision`.
    pub revision: i32,
    #[sqlx(json)]
    pub answers: ProgramAnswers,
    /// The setup steps already saved, in the order the setup shows them.
    #[sqlx(json)]
    pub completed_steps: Vec<ProfileStep>,
    #[sqlx(json)]
    pub updated_by: PersonRef,
    pub updated_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgramProfileResponse {
    pub access: Member,
    /// `null` until the first step is saved.
    #[schema(required = true)]
    pub profile: Option<ProgramProfile>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateProgramProfile {
    pub workspace_id: String,
    pub member_id: String,
    /// The profile's `revision` when it was read, `0` before the first save.
    pub expected_revision: i32,
    /// The step this save completes. Only the answers this step asks are saved.
    pub step: ProfileStep,
    pub answers: ProgramAnswers,
}

/// Body limit for the profile: nine short answer lists, with room.
pub const PROFILE_BODY_LIMIT: usize = limits::BODY_LIMIT_16K;

const STEP_ORDER: [&str; 3] = ["company", "frameworks", "systems"];

/// Reads the workspace's program profile, or `None` when it was never started.
pub async fn read(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Option<ProgramProfile>, AppError> {
    sqlx::query_as::<_, ProgramProfile>(concat!(
        "SELECT p.revision, jsonb_build_object(
                'headcount', p.headcount,
                'workModel', p.work_model,
                'markets', to_jsonb(p.markets),
                'dataKinds', to_jsonb(p.data_kinds),
                'identityProviders', to_jsonb(p.identity_providers),
                'cloudProviders', to_jsonb(p.cloud_providers),
                'codeHosts', to_jsonb(p.code_hosts),
                'hrSystems', to_jsonb(p.hr_systems),
                'deviceManagement', to_jsonb(p.device_management)
            ) AS answers,
            to_jsonb(ARRAY(
                SELECT step FROM unnest($2::text[]) WITH ORDINALITY AS shown(step, position)
                WHERE step = ANY (p.completed_steps) ORDER BY position
            )) AS completed_steps, ",
        person_sql!("p.workspace_id", "p.updated_by_member_id"),
        " AS updated_by, p.updated_at
         FROM program_profiles p
         WHERE p.workspace_id = $1"
    ))
    .bind(workspace_id)
    .bind(&STEP_ORDER[..])
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/program/profile",
    operation_id = "readProgramProfile",
    responses(
        (status = 200, description = "The program profile, or null when it was never started", body = ProgramProfileResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "The program profile could not be read", body = ApiError)
    )
)]
pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ProgramProfileResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let profile = read(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramProfileResponse {
        access: member,
        profile,
    }))
}

#[utoipa::path(
    put,
    path = "/api/program/profile",
    operation_id = "updateProgramProfile",
    request_body = UpdateProgramProfile,
    responses(
        (status = 200, description = "The answers were saved and the step marked done", body = ProgramProfileResponse),
        (status = 400, description = "An unknown or repeated answer", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Another workspace", body = ApiError),
        (status = 409, description = "Someone saved the profile since it was read", body = ApiError),
        (status = 500, description = "The program profile could not be saved", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateProgramProfile>, JsonRejection>,
) -> Result<Json<ProgramProfileResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !input.answers.well_formed() || input.expected_revision < 0 {
        return Err(invalid());
    }
    let answers = serde_json::to_value(&input.answers)
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;

    // One save at a time per workspace, without blocking the `FOR KEY SHARE` locks other writers
    // take on `workspaces`.
    sqlx::query("SELECT id FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&member.workspace_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    let current: i32 =
        sqlx::query_scalar("SELECT revision FROM program_profiles WHERE workspace_id = $1")
            .bind(&member.workspace_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .unwrap_or(0);
    if input.expected_revision != current {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    // The company step sets its four answers and the systems step its five; every other column
    // keeps what the row holds (or its default on the first save).
    sqlx::query(
        "WITH answers AS (SELECT $2::jsonb AS a)
         INSERT INTO program_profiles AS p
             (workspace_id, revision, headcount, work_model, markets, data_kinds,
              identity_providers, cloud_providers, code_hosts, hr_systems, device_management,
              completed_steps, updated_by_member_id)
         SELECT $1, 1,
                CASE WHEN $3 = 'company' THEN a->>'headcount' END,
                CASE WHEN $3 = 'company' THEN a->>'workModel' END,
                CASE WHEN $3 = 'company' THEN ARRAY(SELECT jsonb_array_elements_text(a->'markets')) ELSE '{}' END,
                CASE WHEN $3 = 'company' THEN ARRAY(SELECT jsonb_array_elements_text(a->'dataKinds')) ELSE '{}' END,
                CASE WHEN $3 = 'systems' THEN ARRAY(SELECT jsonb_array_elements_text(a->'identityProviders')) ELSE '{}' END,
                CASE WHEN $3 = 'systems' THEN ARRAY(SELECT jsonb_array_elements_text(a->'cloudProviders')) ELSE '{}' END,
                CASE WHEN $3 = 'systems' THEN ARRAY(SELECT jsonb_array_elements_text(a->'codeHosts')) ELSE '{}' END,
                CASE WHEN $3 = 'systems' THEN ARRAY(SELECT jsonb_array_elements_text(a->'hrSystems')) ELSE '{}' END,
                CASE WHEN $3 = 'systems' THEN ARRAY(SELECT jsonb_array_elements_text(a->'deviceManagement')) ELSE '{}' END,
                ARRAY[$3::text], $4
         FROM answers
         ON CONFLICT (workspace_id) DO UPDATE
         SET revision = p.revision + 1,
             headcount = CASE WHEN $3 = 'company' THEN EXCLUDED.headcount ELSE p.headcount END,
             work_model = CASE WHEN $3 = 'company' THEN EXCLUDED.work_model ELSE p.work_model END,
             markets = CASE WHEN $3 = 'company' THEN EXCLUDED.markets ELSE p.markets END,
             data_kinds = CASE WHEN $3 = 'company' THEN EXCLUDED.data_kinds ELSE p.data_kinds END,
             identity_providers = CASE WHEN $3 = 'systems' THEN EXCLUDED.identity_providers ELSE p.identity_providers END,
             cloud_providers = CASE WHEN $3 = 'systems' THEN EXCLUDED.cloud_providers ELSE p.cloud_providers END,
             code_hosts = CASE WHEN $3 = 'systems' THEN EXCLUDED.code_hosts ELSE p.code_hosts END,
             hr_systems = CASE WHEN $3 = 'systems' THEN EXCLUDED.hr_systems ELSE p.hr_systems END,
             device_management = CASE WHEN $3 = 'systems' THEN EXCLUDED.device_management ELSE p.device_management END,
             completed_steps = CASE
                 WHEN $3 = ANY (p.completed_steps) THEN p.completed_steps
                 ELSE p.completed_steps || $3::text
             END,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(answers)
    .bind(input.step.as_str())
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "program_profile_updated",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let profile = read(&mut tx, &member.workspace_id).await?;
    if profile.is_none() {
        return Err(AppError::internal(ErrorCode::AccessUnavailable));
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramProfileResponse {
        access: member,
        profile,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_refuse_unknown_values_and_fields() {
        assert!(serde_json::from_str::<ProgramAnswers>(r#"{"markets":["mars"]}"#).is_err());
        assert!(serde_json::from_str::<ProgramAnswers>(r#"{"shoeSize":42}"#).is_err());
        let answers: ProgramAnswers = serde_json::from_str(
            r#"{"headcount":"up_to_50","cloudProviders":["aws","google_cloud"]}"#,
        )
        .unwrap();
        assert_eq!(answers.headcount, Some(Headcount::UpTo50));
        assert_eq!(
            answers.cloud_providers,
            [CloudProvider::Aws, CloudProvider::GoogleCloud]
        );
        assert!(answers.well_formed());
    }

    #[test]
    fn answers_refuse_repeated_values() {
        let answers: ProgramAnswers = serde_json::from_str(r#"{"markets":["eu","eu"]}"#).unwrap();
        assert!(!answers.well_formed());
    }

    #[test]
    fn answers_serialize_to_the_names_the_migration_checks() {
        let answers = ProgramAnswers {
            headcount: Some(Headcount::Over1000),
            work_model: Some(WorkModel::Hybrid),
            markets: vec![Market::Tr],
            data_kinds: vec![DataKind::CardPayments],
            identity_providers: vec![IdentityProvider::GoogleWorkspace],
            cloud_providers: vec![CloudProvider::MongodbAtlas],
            code_hosts: vec![CodeHost::AzureDevops],
            hr_systems: vec![HrSystem::Bamboohr],
            device_management: vec![DeviceManagement::JamfPro],
        };
        let value = serde_json::to_value(&answers).unwrap();
        assert_eq!(value["headcount"], "over_1000");
        assert_eq!(value["dataKinds"][0], "card_payments");
        assert_eq!(value["identityProviders"][0], "google_workspace");
        assert_eq!(value["cloudProviders"][0], "mongodb_atlas");
        assert_eq!(value["codeHosts"][0], "azure_devops");
        assert_eq!(value["deviceManagement"][0], "jamf_pro");
        assert_eq!(ProfileStep::Systems.as_str(), "systems");
    }
}
