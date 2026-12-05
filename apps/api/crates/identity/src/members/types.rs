use std::fmt;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiFailure,
    access::{self, Member, Role},
    api_error,
    capabilities::Preset,
    valid_id,
};

/// Same bound the product uses for short record titles.
pub(crate) const DISPLAY_NAME_MAX_CHARS: usize = 160;
/// RFC 5321 limits a forward path, and so a usable address, to 254 characters.
pub(crate) const CONTACT_EMAIL_MAX_CHARS: usize = 254;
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
            Self::Database(_) => "database operation failed",
        })
    }
}

impl std::error::Error for MemberError {}

impl From<MemberError> for ApiFailure {
    fn from(error: MemberError) -> Self {
        match error {
            MemberError::NotFound => api_error(StatusCode::NOT_FOUND, "not_found"),
            MemberError::MemberExists => api_error(StatusCode::CONFLICT, "member_exists"),
            MemberError::LastOperator => api_error(StatusCode::CONFLICT, "last_operator"),
            MemberError::RoleUnchanged => api_error(StatusCode::CONFLICT, "role_unchanged"),
            MemberError::IdentityTaken => api_error(StatusCode::CONFLICT, "identity_linked"),
            MemberError::SignInMethodUnavailable => {
                api_error(StatusCode::CONFLICT, "sign_in_method_unavailable")
            }
            MemberError::RequestReused => api_error(StatusCode::CONFLICT, "request_id_reused"),
            MemberError::ExampleRosterMember => {
                api_error(StatusCode::CONFLICT, "example_roster_member")
            }
            MemberError::Entropy => {
                api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable")
            }
            MemberError::Database(error) => access::unavailable(error),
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
    pub fn check(self, actor: &Member) -> Result<String, ApiFailure> {
        if self.workspace_id != actor.workspace_id {
            return Err(api_error(StatusCode::NOT_FOUND, "not_found"));
        }
        if self.member_id != actor.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        if !valid_id(&self.request_id) {
            return Err(access::invalid());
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
    pub fn validate(self, actor: &Member) -> Result<ValidAdd, ApiFailure> {
        let request_id = OperatorRequest {
            workspace_id: self.workspace_id,
            member_id: self.member_id,
            request_id: self.request_id,
        }
        .check(actor)?;
        if !valid_id(&self.new_member_id) {
            return Err(access::invalid());
        }
        let display_name =
            bounded_text(&self.display_name, DISPLAY_NAME_MAX_CHARS).ok_or_else(access::invalid)?;
        let contact_email = match self.contact_email.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(email) => Some(valid_email(email).ok_or_else(access::invalid)?),
        };
        if self
            .oidc_subject
            .as_deref()
            .is_some_and(|subject| !valid_subject(subject))
        {
            return Err(access::invalid());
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
pub(crate) fn valid_presets(
    role: Role,
    mut presets: Vec<Preset>,
) -> Result<Vec<Preset>, ApiFailure> {
    if role != Role::Operator && !presets.is_empty() {
        return Err(access::invalid());
    }
    presets.sort();
    presets.dedup();
    Ok(presets)
}

pub(crate) fn bounded_text(value: &str, maximum: usize) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.chars().any(char::is_control) && value.chars().count() <= maximum)
        .then(|| value.to_owned())
}

fn valid_email(value: &str) -> Option<String> {
    let (local, domain) = value.split_once('@')?;
    (!local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && value.chars().count() <= CONTACT_EMAIL_MAX_CHARS
        && value.chars().all(|c| !c.is_whitespace() && !c.is_control()))
    .then(|| value.to_owned())
}

/// Same rule the `link-oidc-identity` command enforces.
pub fn valid_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject.len() <= OIDC_SUBJECT_MAX_BYTES
        && subject.bytes().all(|byte| byte.is_ascii_graphic())
}
