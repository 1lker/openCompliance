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
    /// The identity provider provisions the member (SCIM) and sets their details.
    ManagedByDirectory,
    /// The email cannot be this member's: the check a password's email passes refuses it.
    EmailUnavailable,
    /// The member may do more than the administrator who asks, whose own role is limited.
    HasMoreRights,
    /// The role given may do more than the administrator who gives it.
    GivesMoreRights,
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
            Self::ManagedByDirectory => "the identity provider manages this member",
            Self::EmailUnavailable => "the member cannot have this email",
            Self::HasMoreRights => "the member has permissions the administrator does not",
            Self::GivesMoreRights => "the role has permissions the administrator does not",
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
            MemberError::ManagedByDirectory => errors::conflict(ErrorCode::PersonManagedElsewhere),
            MemberError::EmailUnavailable => errors::conflict(ErrorCode::MemberEmailUnavailable),
            MemberError::HasMoreRights => errors::conflict(ErrorCode::MemberHasMoreRights),
            MemberError::GivesMoreRights => errors::conflict(ErrorCode::PermissionsNotHeld),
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
    /// Provision membership without issuing a bearer credential to the directory.
    Provisioned,
    AccessCode,
    /// An identity sign-in workspace, and no subject given: the member gets an invitation whose
    /// first identity sign-in links their identity.
    IdentityInvitation,
    Identity {
        issuer: &'a str,
        subject: &'a str,
    },
}

#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum SignInMethod {
    AccessCode,
    Oidc,
}

impl SignInMethod {
    /// Returns the workspace's active sign-in method from the deployment policy.
    pub fn for_policy(policy: &crate::access::AccessPolicy) -> Self {
        if policy.oidc.is_some() {
            Self::Oidc
        } else {
            Self::AccessCode
        }
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberRow {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub(crate) custom_role_name: Option<String>,
    #[schema(required = true)]
    pub(crate) deactivated_at: Option<DateTime<Utc>>,
    pub(crate) identity_linked: bool,
    /// Expiry of an unused sign-in code, when one is pending.
    #[schema(required = true)]
    pub(crate) code_expires_at: Option<DateTime<Utc>>,
    /// Whether an invitation or sign-in link was ever issued since the membership began. False for
    /// a member a directory or an identity subject provisioned, whom nobody invited.
    pub(crate) invitation_issued: bool,
    /// The member can sign in with a password they set, next to their sign-in links.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(crate) has_password: bool,
    /// The member can sign in with a passkey they added, next to their sign-in links.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(crate) has_passkey: bool,
    #[schema(required = true)]
    pub(crate) last_signed_in_at: Option<DateTime<Utc>>,
    /// Whether the member's latest identity sign-in used a second factor, as the identity
    /// provider reported it. Null when they have not signed in with the provider since this is
    /// recorded, or the provider did not say.
    #[schema(required = false)]
    pub(crate) second_factor: Option<bool>,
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
    /// The member may do more than the administrator who asks, who therefore cannot change them.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(crate) has_more_rights: bool,
    /// Where the member stands, which the list is grouped and ordered by: invited and not signed in
    /// yet, active, or deactivated.
    #[sqlx(try_from = "String")]
    pub(crate) standing: MemberStanding,
}

/// Where a member stands. The list shows the members who need an action first, then the active
/// ones, then the deactivated ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum MemberStanding {
    /// Holds a role but has not signed in yet: the invitation is still out.
    NeedsAction,
    Active,
    Deactivated,
}

impl MemberStanding {
    /// The standing's place in the list, which the page cursor carries.
    pub(crate) fn rank(self) -> i32 {
        match self {
            Self::NeedsAction => 0,
            Self::Active => 1,
            Self::Deactivated => 2,
        }
    }
}

/// How many members of the listed search stand in each group, on every page alike.
#[derive(Clone, Copy, Debug, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct MemberStandingTotals {
    pub(crate) needs_action: i64,
    pub(crate) active: i64,
    pub(crate) deactivated: i64,
}

impl TryFrom<String> for MemberStanding {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "needs_action" => Ok(Self::NeedsAction),
            "active" => Ok(Self::Active),
            "deactivated" => Ok(Self::Deactivated),
            other => Err(format!("unknown member standing {other}")),
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberDirectory {
    pub(crate) access: Member,
    pub(crate) sign_in_method: SignInMethod,
    pub(crate) members: Vec<MemberRow>,
    /// The presets the administrator who asks may give.
    pub(crate) givable_presets: Vec<Preset>,
    /// The members of each group across every page; null when the page holds no member.
    #[schema(required = true)]
    pub(crate) totals: Option<MemberStandingTotals>,
    /// The cursor of the next page: the last member's standing rank and member ID, as `<rank>:<id>`.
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
    /// Optional member identifier (`^[a-z0-9_-]+$`, up to 64 bytes). Left out, the server
    /// derives one from the contact email's local part (or display name) and adds a numeric
    /// suffix when that identifier is already in use in the workspace.
    #[serde(default)]
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub new_member_id: Option<String>,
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
    /// The member's subject at the identity provider, when the workspace signs in with OIDC and it
    /// is known; refused in access-code mode. Left out in OIDC mode, the member gets an
    /// invitation link instead, and their first identity sign-in links their identity.
    #[schema(min_length = 1, max_length = 255)]
    pub oidc_subject: Option<String>,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
}

pub struct ValidAdd {
    pub workspace_id: String,
    /// Explicit member ID when supplied by the caller; `None` when the server generates one.
    pub new_member_id: Option<String>,
    pub display_name: String,
    pub contact_email: Option<String>,
    pub role: Role,
    /// Empty: the presets an internal member gets when none are named.
    pub presets: Vec<Preset>,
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
        if self
            .new_member_id
            .as_deref()
            .is_some_and(|id| !valid_id(id))
        {
            return Err(errors::invalid());
        }
        let display_name = validation::single_line_text(&self.display_name, limits::TITLE_MAX)
            .ok_or_else(errors::invalid)?;
        let contact_email = match self.contact_email.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(email) => Some(validation::valid_email(email).ok_or_else(errors::invalid)?),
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
            workspace_id: actor.workspace_id.clone(),
            new_member_id: self.new_member_id,
            display_name,
            contact_email,
            role: self.role,
            presets,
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

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeEmail {
    pub(crate) workspace_id: String,
    pub(crate) member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub(crate) request_id: String,
    /// The member's new contact email, which they also sign in with when they use a password.
    #[schema(min_length = 3, max_length = 254)]
    pub(crate) contact_email: String,
}

/// The presets named for `role`, each once and in matrix order. Only an internal member holds
/// presets.
pub fn valid_presets(role: Role, mut presets: Vec<Preset>) -> Result<Vec<Preset>, AppError> {
    if role != Role::Operator && !presets.is_empty() {
        return Err(errors::invalid());
    }
    presets.sort();
    presets.dedup();
    Ok(presets)
}

/// Same rule the `link-oidc-identity` command enforces.
pub fn valid_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject.len() <= OIDC_SUBJECT_MAX_BYTES
        && subject.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Deterministic base ID when neither the contact email's local part nor the display name yields
/// any ASCII alphanumeric character (for example, an emoji-only display name).
pub(crate) const FALLBACK_MEMBER_ID: &str = "member";

/// Derives a base member ID matching `^[a-z0-9_-]+$` within `limits::ID_MAX` bytes from the
/// contact email's local part when given and usable, else from the display name, and finally
/// [`FALLBACK_MEMBER_ID`].
pub(crate) fn base_member_id(contact_email: Option<&str>, display_name: &str) -> String {
    if let Some(local) = contact_email.and_then(|email| email.split_once('@').map(|(l, _)| l))
        && let Some(slug) = slug_from(local)
    {
        return slug;
    }
    slug_from(display_name).unwrap_or_else(|| FALLBACK_MEMBER_ID.to_owned())
}

/// Appends `-{suffix}` to `base`, truncating `base` if needed so the result stays within
/// `limits::ID_MAX` bytes and passes [`valid_id`].
pub(crate) fn suffixed_member_id(base: &str, suffix: u64) -> String {
    let tag = format!("-{suffix}");
    let max_base = limits::ID_MAX - tag.len();
    let prefix = truncate_id_prefix(base, max_base);
    format!("{prefix}{tag}")
}

/// Shortest prefix shared by `base` and every [`suffixed_member_id`] derived from it for any
/// `u64` suffix, used to query conflicting member IDs in one pass.
pub(crate) fn member_id_search_prefix(base: &str) -> String {
    let max_tag_len = 1 + u64::MAX.to_string().len();
    truncate_id_prefix(base, limits::ID_MAX - max_tag_len)
}

fn slug_from(raw: &str) -> Option<String> {
    let mut slug = String::new();
    let mut pending_hyphen = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_hyphen && !slug.is_empty() && !slug.ends_with('_') {
                slug.push('-');
            }
            slug.push(ch.to_ascii_lowercase());
            pending_hyphen = false;
        } else if ch == '_' {
            if !slug.is_empty() && !slug.ends_with('_') && !slug.ends_with('-') {
                slug.push('_');
            }
            pending_hyphen = false;
        } else {
            pending_hyphen = true;
        }
    }
    let trimmed = slug.trim_matches(['-', '_']);
    if trimmed.is_empty() {
        return None;
    }
    Some(truncate_id_prefix(trimmed, limits::ID_MAX))
}

fn truncate_id_prefix(base: &str, max_len: usize) -> String {
    let cut = if base.len() <= max_len {
        base
    } else {
        &base[..max_len]
    };
    let trimmed = cut.trim_end_matches(['-', '_']);
    if trimmed.is_empty() {
        cut.to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_and_suffixed_member_ids_respect_id_max_and_search_prefix() {
        let long_name = format!("{}-{}", "a".repeat(63), "extra");
        let base = base_member_id(None, &long_name);
        assert!(valid_id(&base));
        assert_eq!(base.len(), 63);

        let full_len_base = base_member_id(None, &"a".repeat(100));
        assert_eq!(full_len_base.len(), limits::ID_MAX);
        assert!(valid_id(&full_len_base));

        let search_prefix = member_id_search_prefix(&full_len_base);
        assert!(full_len_base.starts_with(&search_prefix));
        for suffix in [2u64, 9, 10, 99, 100, u64::MAX] {
            let candidate = suffixed_member_id(&full_len_base, suffix);
            assert!(valid_id(&candidate), "{candidate}");
            assert!(candidate.len() <= limits::ID_MAX);
            assert!(candidate.ends_with(&format!("-{suffix}")));
            assert!(candidate.starts_with(&search_prefix));
        }

        let boundary_base = format!("{}-{}", "a".repeat(42), "b".repeat(21));
        assert_eq!(boundary_base.len(), limits::ID_MAX);
        let boundary_prefix = member_id_search_prefix(&boundary_base);
        assert!(boundary_base.starts_with(&boundary_prefix));
        for suffix in [2u64, 10, 1000, u64::MAX] {
            let candidate = suffixed_member_id(&boundary_base, suffix);
            assert!(valid_id(&candidate), "{candidate}");
            assert!(candidate.starts_with(&boundary_prefix));
        }
    }
}
