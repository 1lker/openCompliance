use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    access::{Member, Role},
    capabilities::Preset,
    errors, limits, valid_id, validation,
};

/// OIDC subjects accepted by `link-oidc-identity`.
pub(crate) const OIDC_SUBJECT_MAX_BYTES: usize = 255;

#[derive(Debug)]
pub enum MemberError {
    NotFound,
    MemberExists,
    LastOperator,
    RoleUnchanged,
    IdentityTaken,
    SignInMethodUnavailable,
    RequestReused,
    ExampleRosterMember,
    Entropy,
    InputDatabase(sqlx::Error),
    Database(sqlx::Error),
}

impl From<sqlx::Error> for MemberError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl fmt::Display for MemberError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotFound => "member not found",
            Self::MemberExists => "member already exists",
            Self::LastOperator => "the last administrator cannot lose administration",
            Self::RoleUnchanged => "member already has this role",
            Self::IdentityTaken => "identity or member is already linked",
            Self::SignInMethodUnavailable => "access codes are available only in preview mode",
            Self::RequestReused => "request ID was used for a different request",
            Self::ExampleRosterMember => "example roster members cannot be changed",
            Self::Entropy => "could not generate an access code",
            Self::InputDatabase(_) | Self::Database(_) => "database operation failed",
        })
    }
}

impl std::error::Error for MemberError {}

impl From<MemberError> for AppError {
    fn from(error: MemberError) -> Self {
        match error {
            MemberError::NotFound => errors::not_found(),
            MemberError::MemberExists => errors::conflict(ErrorCode::MemberExists),
            MemberError::LastOperator => errors::conflict(ErrorCode::LastOperator),
            MemberError::RoleUnchanged => errors::conflict(ErrorCode::RoleUnchanged),
            MemberError::IdentityTaken => errors::conflict(ErrorCode::IdentityLinked),
            MemberError::SignInMethodUnavailable => {
                errors::conflict(ErrorCode::SignInMethodUnavailable)
            }
            MemberError::RequestReused => errors::conflict(ErrorCode::RequestIdReused),
            MemberError::ExampleRosterMember => errors::conflict(ErrorCode::ExampleRosterMember),
            MemberError::Entropy => AppError::internal(ErrorCode::AccessUnavailable),
            MemberError::InputDatabase(error) => errors::database_input(error),
            MemberError::Database(error) => errors::database_unavailable(error),
        }
    }
}

pub enum SignInSetup<'a> {
    AccessCode,
    Identity { issuer: &'a str, subject: &'a str },
}

#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) enum SignInMethod {
    AccessCode,
    Oidc,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MemberRow {
    pub(crate) member_id: String,
    #[schema(required = true)]
    pub(crate) display_name: Option<String>,
    #[schema(required = true)]
    pub(crate) contact_email: Option<String>,
    /// Null once the member is deactivated.
    #[schema(required = true)]
    pub(crate) role: Option<Role>,
    /// The presets of an internal member; empty for an external or deactivated member.
    #[schema(required = false)]
    pub(crate) presets: Vec<Preset>,
    #[schema(required = true)]
    pub(crate) deactivated_at: Option<DateTime<Utc>>,
    pub(crate) identity_linked: bool,
    /// Expiry of an unused sign-in code, when one is pending.
    #[schema(required = true)]
    pub(crate) code_expires_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub(crate) last_signed_in_at: Option<DateTime<Utc>>,
    /// Scheduled deletion date under the `people_records` retention rule for a deactivated member.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) retention_due_at: Option<DateTime<Utc>>,
    /// When personal profile fields were scrubbed to a retention tombstone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) tombstoned_at: Option<DateTime<Utc>>,
    /// A member of the example roster: role, sign-in code and membership cannot be changed.
    #[sqlx(skip)]
    pub(crate) example_roster: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberDirectory {
    pub(crate) access: Member,
    pub(crate) sign_in_method: SignInMethod,
    pub(crate) members: Vec<MemberRow>,
    #[schema(required = true)]
    pub(crate) next_after: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OneTimeCode {
    /// Shown once. Only its digest is stored.
    pub code: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberChange {
    pub(crate) access: Member,
    pub(crate) member: MemberRow,
    #[schema(required = true)]
    pub(crate) access_code: Option<OneTimeCode>,
}

/// Every write names the session it expects and carries a request ID.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorRequest {
    pub(crate) workspace_id: String,
    pub(crate) member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub(crate) request_id: String,
}

impl OperatorRequest {
    /// Confirms the session and returns the request ID.
    pub fn check(self, actor: &Member) -> Result<String, AppError> {
        if self.workspace_id != actor.workspace_id {
            return Err(errors::not_found());
        }
        if self.member_id != actor.member_id {
            return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) {
            return Err(errors::invalid());
        }
        Ok(self.request_id)
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddMember {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub new_member_id: String,
    #[schema(min_length = 1, max_length = 160)]
    pub display_name: String,
    #[schema(max_length = 254)]
    pub contact_email: Option<String>,
    pub role: Role,
    /// For an internal member (role `operator`), the presets of the permission matrix. Left out,
    /// the member gets Administrator and Compliance manager, what every internal member held
    /// before presets existed. Refused for an external role.
    #[serde(default)]
    pub presets: Vec<Preset>,
    /// Required when the workspace signs in with OIDC; refused in access-code mode.
    #[schema(min_length = 1, max_length = 255)]
    pub oidc_subject: Option<String>,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
}

pub struct ValidAdd {
    pub member: NewMember,
    pub oidc_subject: Option<String>,
    pub request_id: String,
}

pub struct NewMember {
    pub workspace_id: String,
    pub member_id: String,
    pub display_name: String,
    pub contact_email: Option<String>,
    pub role: Role,
    /// Empty: the presets an internal member gets when none are named.
    pub presets: Vec<Preset>,
}

impl AddMember {
    pub fn validate(self, actor: &Member) -> Result<ValidAdd, AppError> {
        let request_id = OperatorRequest {
            workspace_id: self.workspace_id,
            member_id: self.member_id,
            request_id: self.request_id,
        }
        .check(actor)?;
        if !valid_id(&self.new_member_id) {
            return Err(errors::invalid());
        }
        let display_name = validation::single_line_text(&self.display_name, limits::TITLE_MAX)
            .ok_or_else(errors::invalid)?;
        let contact_email = match self.contact_email.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(email) => Some(valid_email(email).ok_or_else(errors::invalid)?),
        };
        if self
            .oidc_subject
            .as_deref()
            .is_some_and(|subject| !valid_subject(subject))
        {
            return Err(errors::invalid());
        }
        let presets = valid_presets(self.role, self.presets)?;
        Ok(ValidAdd {
            member: NewMember {
                workspace_id: actor.workspace_id.clone(),
                member_id: self.new_member_id,
                display_name,
                contact_email,
                role: self.role,
                presets,
            },
            oidc_subject: self.oidc_subject,
            request_id,
        })
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeRole {
    pub(crate) workspace_id: String,
    pub(crate) member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub(crate) request_id: String,
    pub(crate) role: Role,
    /// For role `operator`, the presets the member holds after the change. Left out, an internal
    /// member keeps theirs, and a member who becomes internal gets Administrator and Compliance
    /// manager. Refused for an external role.
    #[serde(default)]
    pub(crate) presets: Vec<Preset>,
}

/// The presets named for `role`, each once and in matrix order. Only an internal member holds
/// presets.
pub(crate) fn valid_presets(role: Role, mut presets: Vec<Preset>) -> Result<Vec<Preset>, AppError> {
    if role != Role::Operator && !presets.is_empty() {
        return Err(errors::invalid());
    }
    presets.sort();
    presets.dedup();
    Ok(presets)
}

fn valid_email(value: &str) -> Option<String> {
    let (local, domain) = value.split_once('@')?;
    (!local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && value.chars().count() <= limits::EMAIL_MAX
        && value.chars().all(|c| !c.is_whitespace() && !c.is_control()))
    .then(|| value.to_owned())
}

/// Same rule the `link-oidc-identity` command enforces.
pub fn valid_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject.len() <= OIDC_SUBJECT_MAX_BYTES
        && subject.bytes().all(|byte| byte.is_ascii_graphic())
}
