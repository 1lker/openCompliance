//! Per-workspace test settings, provider-bound validators, and offline replay judges for the
//! three AWS IAM Identity Center rules:
//! - `aws-identity-center-privileged-access-approved@1`
//! - `aws-identity-center-leavers-deactivated@1`
//! - `aws-identity-center-session-duration@1`
//!
//! Every parameter has `default: None` so unset settings evaluate as `insufficient_evidence`
//! instead of inventing numbers or organization-specific lists.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use chrono::{Days, NaiveDate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use super::{
    identity_center_constants::{
        IDENTITY_CENTER_MAX_SESSION_HOURS, IDENTITY_CENTER_MIN_SESSION_HOURS, SECONDS_PER_HOUR,
    },
    rules::{
        IDENTITY_CENTER_LEAVERS_DEACTIVATED, IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        IDENTITY_CENTER_SESSION_DURATION,
    },
};
use crate::{
    connector_contract::{
        Outcome, leavers,
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

/// Domain separator for hashed workforce principal identifiers stored in
/// [`JudgedPrivilegedAccess`], keeping raw emails and usernames out of `judged`.
const PRINCIPAL_DIGEST_DOMAIN: &str = "aws-idc-principal-v1:";

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn is_hex_16(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

// ---------------------------------------------------------------------------
// Provider-documented parameter validators (no invented bounds)
// ---------------------------------------------------------------------------

/// Validates an AWS IAM Identity Center workforce principal identifier (Identity Store `UserId`
/// 1..=47 chars, `UserName` 1..=128 chars, or RFC 5321 email address 1..=254 chars) with no
/// whitespace or control characters.
pub fn valid_identity_center_principal(value: &str) -> bool {
    let len = value.chars().count();
    (1..=254).contains(&len)
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

/// Validates a whole-hour `max_session_duration_hours` label within AWS IAM Identity Center's
/// documented `PermissionSet.SessionDuration` range of `1..=12` hours (`PT1H` to `PT12H`).
///
/// Source: <https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PermissionSet.html>
pub fn valid_session_duration_hours(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('0')
        && value.as_bytes().iter().all(u8::is_ascii_digit)
        && value.parse::<u32>().is_ok_and(|hours| {
            (IDENTITY_CENTER_MIN_SESSION_HOURS..=IDENTITY_CENTER_MAX_SESSION_HOURS).contains(&hours)
        })
}

/// Normalizes a candidate principal identifier for case-insensitive matching using the exact
/// same predicate as [`APPROVED_ADMIN_PRINCIPALS`]. Returns `None` when the trimmed value is
/// rejected by [`valid_identity_center_principal`].
pub(crate) fn normalize_principal_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    valid_identity_center_principal(trimmed).then(|| trimmed.to_ascii_lowercase())
}

/// Computes the domain-separated 16-lowercase-hex-char SHA-256 digest
/// (`SHA-256("aws-idc-principal-v1:" || normalized)[..8]`) of one normalized principal token.
pub(crate) fn principal_token_digest(normalized: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PRINCIPAL_DIGEST_DOMAIN.as_bytes());
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

// ---------------------------------------------------------------------------
// Parameter definitions (all default: None)
// ---------------------------------------------------------------------------

pub const APPROVED_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_admin_principals",
    label: "Approved administrator principals",
    description: "Workforce user IDs, usernames, or email addresses approved to hold administrator permission sets in AWS IAM Identity Center. Confirm none if no workforce user is approved for full administrator access.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_identity_center_principal,
    name_hint: "Identity Store user ID, username, or email address (1 to 254 chars, no whitespace)",
    ignore_case: true,
};

pub const LEAVER_GRACE_DAYS: Parameter = leavers::grace_days_parameter(
    "Days after a person's end date in the HR roster by which their AWS IAM Identity Center account must be disabled or removed.",
);

pub const MAX_SESSION_DURATION_HOURS: Parameter = Parameter {
    key: "max_session_duration_hours",
    label: "Maximum session duration (hours)",
    description: "Maximum allowed AWS IAM Identity Center permission set session duration in whole hours (1 to 12, matching AWS's PT1H to PT12H range).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_session_duration_hours,
    name_hint: "whole number of hours from 1 to 12 (AWS PermissionSet SessionDuration range)",
    ignore_case: false,
};

pub const PRIVILEGED_ACCESS_PARAMS: RuleParameters = RuleParameters {
    rule_id: IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id,
    parameters: &[APPROVED_ADMIN_PRINCIPALS],
};

pub const LEAVERS_PARAMS: RuleParameters = RuleParameters {
    rule_id: IDENTITY_CENTER_LEAVERS_DEACTIVATED.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

pub const SESSION_DURATION_PARAMS: RuleParameters = RuleParameters {
    rule_id: IDENTITY_CENTER_SESSION_DURATION.id,
    parameters: &[MAX_SESSION_DURATION_HOURS],
};

/// Parameter definitions for all three AWS IAM Identity Center rules.
pub const IDENTITY_CENTER_PARAMETERS: [RuleParameters; 3] = [
    PRIVILEGED_ACCESS_PARAMS,
    LEAVERS_PARAMS,
    SESSION_DURATION_PARAMS,
];

/// Input control metadata and provider-documented numeric bounds for AWS IAM Identity Center
/// settings (`leaver_grace_days` uses [`ParameterInput::default_for`] for `Kind::Days`).
pub const IDENTITY_CENTER_PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id,
        key: APPROVED_ADMIN_PRINCIPALS.key,
        input: ParameterInput {
            control: Control::Names,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: IDENTITY_CENTER_SESSION_DURATION.id,
        key: MAX_SESSION_DURATION_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds {
                min: IDENTITY_CENTER_MIN_SESSION_HOURS,
                max: Some(IDENTITY_CENTER_MAX_SESSION_HOURS),
            }),
            options: &[],
        },
    },
];

/// Offline replay judges for all three AWS IAM Identity Center rules.
pub const IDENTITY_CENTER_JUDGES: [Judge; 3] = [
    Judge {
        rule_id: IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id,
        rule_version: IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.version,
        judge: judge_privileged_access,
    },
    Judge {
        rule_id: IDENTITY_CENTER_LEAVERS_DEACTIVATED.id,
        rule_version: IDENTITY_CENTER_LEAVERS_DEACTIVATED.version,
        judge: judge_leavers,
    },
    Judge {
        rule_id: IDENTITY_CENTER_SESSION_DURATION.id,
        rule_version: IDENTITY_CENTER_SESSION_DURATION.version,
        judge: judge_session_duration,
    },
];

// ---------------------------------------------------------------------------
// Resolved per-run workspace settings
// ---------------------------------------------------------------------------

/// Resolved per-workspace test settings for all three AWS IAM Identity Center rules.
#[derive(Clone, Debug)]
pub(crate) struct IdentityCenterSettings {
    pub(crate) privileged_access: Settings,
    pub(crate) leavers: Settings,
    pub(crate) session_duration: Settings,
}

impl IdentityCenterSettings {
    /// All parameters unset, as in a workspace that has not configured any settings yet.
    #[cfg(test)]
    pub(crate) fn defaults() -> Self {
        Self {
            privileged_access: Settings::defaults(PRIVILEGED_ACCESS_PARAMS.parameters),
            leavers: Settings::defaults(LEAVERS_PARAMS.parameters),
            session_duration: Settings::defaults(SESSION_DURATION_PARAMS.parameters),
        }
    }

    /// Loads stored test settings for all three AWS IAM Identity Center rules from Postgres in
    /// one pass before network collection starts.
    pub(crate) async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            privileged_access: test_settings::resolve(
                &mut *connection,
                workspace,
                &PRIVILEGED_ACCESS_PARAMS,
            )
            .await?,
            leavers: test_settings::resolve(&mut *connection, workspace, &LEAVERS_PARAMS).await?,
            session_duration: test_settings::resolve(
                &mut *connection,
                workspace,
                &SESSION_DURATION_PARAMS,
            )
            .await?,
        })
    }

    /// Returns the resolved [`Settings`] for `rule_id` if it is one of the three AWS IAM Identity
    /// Center rules.
    pub(crate) fn for_rule(&self, rule_id: &str) -> Option<&Settings> {
        match rule_id {
            id if id == IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id => {
                Some(&self.privileged_access)
            }
            id if id == IDENTITY_CENTER_LEAVERS_DEACTIVATED.id => Some(&self.leavers),
            id if id == IDENTITY_CENTER_SESSION_DURATION.id => Some(&self.session_duration),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_approved_admin_principals(mut self, principals: &[&str]) -> Self {
        self.privileged_access = self.privileged_access.with_for(
            PRIVILEGED_ACCESS_PARAMS.parameters,
            APPROVED_ADMIN_PRINCIPALS.key,
            test_settings::Value::Names {
                names: principals.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_no_approved_admin_principals(mut self) -> Self {
        self.privileged_access = self.privileged_access.with_for(
            PRIVILEGED_ACCESS_PARAMS.parameters,
            APPROVED_ADMIN_PRINCIPALS.key,
            test_settings::Value::Names { names: Vec::new() },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_leaver_grace_days(mut self, days: u16) -> Self {
        self.leavers = self.leavers.with_for(
            LEAVERS_PARAMS.parameters,
            LEAVER_GRACE_DAYS.key,
            test_settings::Value::Days { days },
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_max_session_duration_hours(mut self, hours: u32) -> Self {
        self.session_duration = self.session_duration.with_for(
            SESSION_DURATION_PARAMS.parameters,
            MAX_SESSION_DURATION_HOURS.key,
            test_settings::Value::Label {
                label: hours.to_string(),
            },
        );
        self
    }
}

/// Builds the serialized unreadable judged payload for any of the three AWS IAM Identity Center
/// rules when the account or top-level Regions could not be read (`collect::not_read`).
pub(crate) fn unreadable_judged(rule_id: &str) -> Option<serde_json::Value> {
    if rule_id == IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id {
        Some(
            serde_json::to_value(JudgedPrivilegedAccess {
                has_active_instance: false,
                read_incomplete: true,
                unproven: false,
                admin_principals: Vec::new(),
                omitted_admin_principals: 0,
            })
            .expect("JudgedPrivilegedAccess serializes"),
        )
    } else if rule_id == IDENTITY_CENTER_LEAVERS_DEACTIVATED.id {
        Some(
            serde_json::to_value(JudgedIdentityCenterLeavers {
                has_active_instance: false,
                read_incomplete: true,
                roster_ready: false,
                users_listed: 0,
                unreadable_users: false,
                passed: 0,
                undecided: 0,
                still_active: BTreeMap::new(),
            })
            .expect("JudgedIdentityCenterLeavers serializes"),
        )
    } else if rule_id == IDENTITY_CENTER_SESSION_DURATION.id {
        Some(
            serde_json::to_value(JudgedSessionDuration {
                has_active_instance: false,
                read_incomplete: true,
                unproven: false,
                permission_set_count: 0,
                max_duration_secs: None,
            })
            .expect("JudgedSessionDuration serializes"),
        )
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// 1. aws-identity-center-privileged-access-approved@1
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct JudgedPrivilegedAccess {
    pub(crate) has_active_instance: bool,
    pub(crate) read_incomplete: bool,
    pub(crate) unproven: bool,
    /// Each entry is the sorted, strictly increasing, non-empty list of 16-hex-char
    /// SHA-256 digests (`SHA-256("aws-idc-principal-v1:" || normalized_token)[..8]`)
    /// of one unique full-admin principal's valid identifiers. Unapproved holders come first.
    /// Keeps raw workforce emails/usernames out of `judged` and fits 500+ principals in <30 KiB.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) admin_principals: Vec<Vec<String>>,
    /// Number of additional full-admin principals omitted ONLY when even after observation
    /// trimming the bundle would still exceed `portable::MAX_BYTES` (64 KiB). Zero on all
    /// normal and 500-principal runs; binary-searched by `collect::recorded` with zero invented cap.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) omitted_admin_principals: usize,
}

impl JudgedPrivilegedAccess {
    fn consistent(&self) -> bool {
        if !self.has_active_instance
            && (!self.admin_principals.is_empty() || self.omitted_admin_principals > 0)
        {
            return false;
        }
        if self.omitted_admin_principals > 0
            && (self.admin_principals.is_empty()
                || self
                    .admin_principals
                    .len()
                    .checked_add(self.omitted_admin_principals)
                    .is_none())
        {
            return false;
        }
        for tokens in &self.admin_principals {
            if tokens.is_empty()
                || !tokens.iter().all(|digest| is_hex_16(digest))
                || !tokens.windows(2).all(|pair| pair[0] < pair[1])
            {
                return false;
            }
        }
        true
    }
}

fn judge_privileged_access(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(PRIVILEGED_ACCESS_PARAMS.parameters)
    {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedPrivilegedAccess>(judged.judged.clone())
        .ok()
        .filter(JudgedPrivilegedAccess::consistent)?;
    let Some(approved) = judged.settings.names(APPROVED_ADMIN_PRINCIPALS.key) else {
        return Some(Outcome::InsufficientEvidence);
    };
    let approved_digests: BTreeSet<String> = approved
        .iter()
        .filter_map(|entry| normalize_principal_token(entry))
        .map(|norm| principal_token_digest(&norm))
        .collect();
    let has_unapproved = inputs.admin_principals.iter().any(|tokens| {
        !tokens
            .iter()
            .any(|digest| approved_digests.contains(digest))
    });
    if has_unapproved {
        Some(Outcome::Failed)
    } else if !inputs.has_active_instance
        || inputs.read_incomplete
        || inputs.unproven
        || inputs.omitted_admin_principals > 0
    {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

// ---------------------------------------------------------------------------
// 2. aws-identity-center-leavers-deactivated@1
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct JudgedIdentityCenterLeavers {
    pub(crate) has_active_instance: bool,
    pub(crate) read_incomplete: bool,
    pub(crate) roster_ready: bool,
    pub(crate) users_listed: usize,
    pub(crate) unreadable_users: bool,
    pub(crate) passed: usize,
    pub(crate) undecided: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) still_active: BTreeMap<NaiveDate, usize>,
}

impl JudgedIdentityCenterLeavers {
    fn consistent(&self) -> bool {
        if !self.has_active_instance && self.users_listed != 0 {
            return false;
        }
        if !self.still_active.values().all(|&count| count > 0) {
            return false;
        }
        let Some(total_leavers) = self
            .still_active
            .values()
            .try_fold(self.passed, |total, &count| total.checked_add(count))
            .and_then(|total| total.checked_add(self.undecided))
        else {
            return false;
        };
        if (!self.has_active_instance || !self.roster_ready || self.users_listed == 0)
            && (total_leavers != 0 || self.unreadable_users)
        {
            return false;
        }
        if total_leavers == 0 && self.unreadable_users {
            return false;
        }
        true
    }
}

fn judge_leavers(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(LEAVERS_PARAMS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedIdentityCenterLeavers>(judged.judged.clone())
        .ok()
        .filter(JudgedIdentityCenterLeavers::consistent)?;
    let grace = leavers::grace_days(&judged.settings);
    let today = judged.finished_at.date_naive();
    let mut any_failed = false;
    let mut any_grace_not_set = false;
    for &end in inputs.still_active.keys() {
        match grace {
            Some(days) => {
                let past_grace = end
                    .checked_add_days(Days::new(u64::from(days)))
                    .is_some_and(|last| last < today);
                if past_grace {
                    any_failed = true;
                }
            }
            None => {
                if end < today {
                    any_grace_not_set = true;
                }
            }
        }
    }
    if any_failed {
        Some(Outcome::Failed)
    } else if !inputs.has_active_instance
        || inputs.read_incomplete
        || !inputs.roster_ready
        || inputs.users_listed == 0
        || inputs.unreadable_users
        || inputs.undecided > 0
        || any_grace_not_set
    {
        Some(Outcome::InsufficientEvidence)
    } else if inputs.passed > 0 {
        Some(Outcome::Passed)
    } else {
        Some(Outcome::NotApplicable)
    }
}

// ---------------------------------------------------------------------------
// 3. aws-identity-center-session-duration@1
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct JudgedSessionDuration {
    pub(crate) has_active_instance: bool,
    pub(crate) read_incomplete: bool,
    pub(crate) unproven: bool,
    pub(crate) permission_set_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_duration_secs: Option<u64>,
}

impl JudgedSessionDuration {
    fn consistent(&self) -> bool {
        if let Some(secs) = self.max_duration_secs
            && (secs == 0 || self.permission_set_count == 0 || !self.has_active_instance)
        {
            return false;
        }
        if !self.has_active_instance
            && (self.permission_set_count != 0 || self.max_duration_secs.is_some())
        {
            return false;
        }
        if self.permission_set_count > 0
            && self.max_duration_secs.is_none()
            && !(self.unproven || self.read_incomplete)
        {
            return false;
        }
        true
    }
}

fn judge_session_duration(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(SESSION_DURATION_PARAMS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedSessionDuration>(judged.judged.clone())
        .ok()
        .filter(JudgedSessionDuration::consistent)?;
    let Some(max_hours) =
        test_settings::parse_hours_setting(&judged.settings, MAX_SESSION_DURATION_HOURS.key)
    else {
        return Some(Outcome::InsufficientEvidence);
    };
    let limit_secs = u64::from(max_hours).checked_mul(SECONDS_PER_HOUR)?;
    if inputs
        .max_duration_secs
        .is_some_and(|secs| secs > limit_secs)
    {
        Some(Outcome::Failed)
    } else if !inputs.has_active_instance
        || inputs.read_incomplete
        || inputs.permission_set_count == 0
        || inputs.unproven
    {
        Some(Outcome::InsufficientEvidence)
    } else {
        Some(Outcome::Passed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::{NaiveDate, TimeZone, Utc};

    use super::{
        APPROVED_ADMIN_PRINCIPALS, IDENTITY_CENTER_JUDGES, IDENTITY_CENTER_PARAMETER_INPUTS,
        IDENTITY_CENTER_PARAMETERS, IdentityCenterSettings, JudgedIdentityCenterLeavers,
        JudgedPrivilegedAccess, JudgedSessionDuration, MAX_SESSION_DURATION_HOURS, judge_leavers,
        judge_privileged_access, judge_session_duration, normalize_principal_token,
        principal_token_digest, unreadable_judged, valid_identity_center_principal,
        valid_session_duration_hours,
    };
    use crate::{
        aws_connector::rules::{
            IDENTITY_CENTER_LEAVERS_DEACTIVATED, IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
            IDENTITY_CENTER_SESSION_DURATION,
        },
        connector_contract::{Outcome, portable::Judged},
        test_settings::Value as SettingValue,
    };

    fn fixed_time() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
    }

    #[test]
    fn validators_enforce_documented_bounds() {
        assert!(valid_identity_center_principal("priya@northwind.example"));
        assert!(valid_identity_center_principal(
            "9067aa11-1111-2222-3333-444455556666"
        ));
        assert!(valid_identity_center_principal(&"a".repeat(254)));
        assert!(!valid_identity_center_principal(""));
        assert!(!valid_identity_center_principal(&"a".repeat(255)));
        assert!(!valid_identity_center_principal("priya nair"));
        assert!(!valid_identity_center_principal("priya\tnair"));
        assert!(!valid_identity_center_principal("priya\u{0007}"));

        for valid in ["1", "4", "8", "12"] {
            assert!(valid_session_duration_hours(valid), "{valid}");
        }
        for invalid in ["", "0", "01", "13", "24", "-1", "+1", "1.5", "PT1H", " 4"] {
            assert!(!valid_session_duration_hours(invalid), "{invalid}");
        }
        assert!(APPROVED_ADMIN_PRINCIPALS.accepts(&SettingValue::Names {
            names: vec!["Priya@Northwind.Example".to_owned()],
        }));
        assert!(MAX_SESSION_DURATION_HOURS.accepts(&SettingValue::Label {
            label: "1".to_owned(),
        }));
        assert!(MAX_SESSION_DURATION_HOURS.accepts(&SettingValue::Label {
            label: "12".to_owned(),
        }));
        assert!(!MAX_SESSION_DURATION_HOURS.accepts(&SettingValue::Label {
            label: "0".to_owned(),
        }));
        assert!(!MAX_SESSION_DURATION_HOURS.accepts(&SettingValue::Label {
            label: "13".to_owned(),
        }));
    }

    #[test]
    fn parameter_and_judge_exports_have_expected_counts() {
        assert_eq!(IDENTITY_CENTER_PARAMETERS.len(), 3);
        assert_eq!(IDENTITY_CENTER_PARAMETER_INPUTS.len(), 2);
        assert_eq!(IDENTITY_CENTER_JUDGES.len(), 3);
        for rule_id in [
            IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id,
            IDENTITY_CENTER_LEAVERS_DEACTIVATED.id,
            IDENTITY_CENTER_SESSION_DURATION.id,
        ] {
            assert!(unreadable_judged(rule_id).is_some(), "{rule_id}");
        }
        assert!(unreadable_judged("aws-root-mfa").is_none());
    }

    #[test]
    fn principal_digest_is_domain_separated_case_folded_and_16_lowercase_hex() {
        let a = principal_token_digest(
            &normalize_principal_token("  Priya@Northwind.Example ").unwrap(),
        );
        let b =
            principal_token_digest(&normalize_principal_token("priya@northwind.example").unwrap());
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert!(
            a.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(normalize_principal_token("Priya Nair"), None);
    }

    #[test]
    fn judge_privileged_access_enforces_consistency_and_verdict_order() {
        let digest = principal_token_digest("priya@northwind.example");
        let other = principal_token_digest("rogue@northwind.example");
        let settings = IdentityCenterSettings::defaults()
            .with_approved_admin_principals(&["priya@northwind.example"]);
        let unset = IdentityCenterSettings::defaults();

        // Unset setting returns InsufficientEvidence even with 0 admins.
        let empty_payload = serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: true,
            read_incomplete: false,
            unproven: false,
            admin_principals: Vec::new(),
            omitted_admin_principals: 0,
        })
        .unwrap();
        assert_eq!(
            judge_privileged_access(&Judged {
                settings: unset.privileged_access.clone(),
                judged: &empty_payload,
                finished_at: fixed_time(),
            }),
            Some(Outcome::InsufficientEvidence)
        );

        // Unapproved principal fails even when read_incomplete, unproven, and omitted > 0.
        let failing_payload = serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: true,
            read_incomplete: true,
            unproven: true,
            admin_principals: vec![vec![other]],
            omitted_admin_principals: 500,
        })
        .unwrap();
        assert_eq!(
            judge_privileged_access(&Judged {
                settings: settings.privileged_access.clone(),
                judged: &failing_payload,
                finished_at: fixed_time(),
            }),
            Some(Outcome::Failed)
        );

        // Omitted principals with only approved witnesses fail closed as InsufficientEvidence.
        let omitted_approved = serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: true,
            read_incomplete: false,
            unproven: false,
            admin_principals: vec![vec![digest.clone()]],
            omitted_admin_principals: 10,
        })
        .unwrap();
        assert_eq!(
            judge_privileged_access(&Judged {
                settings: settings.privileged_access.clone(),
                judged: &omitted_approved,
                finished_at: fixed_time(),
            }),
            Some(Outcome::InsufficientEvidence)
        );

        // Inconsistent payloads are rejected (`None`).
        for bad in [
            // Principals present while has_active_instance = false
            serde_json::to_value(JudgedPrivilegedAccess {
                has_active_instance: false,
                read_incomplete: false,
                unproven: false,
                admin_principals: vec![vec![digest.clone()]],
                omitted_admin_principals: 0,
            })
            .unwrap(),
            // omitted > 0 with empty admin_principals
            serde_json::to_value(JudgedPrivilegedAccess {
                has_active_instance: true,
                read_incomplete: false,
                unproven: false,
                admin_principals: Vec::new(),
                omitted_admin_principals: 1,
            })
            .unwrap(),
            // Empty inner token list
            serde_json::to_value(JudgedPrivilegedAccess {
                has_active_instance: true,
                read_incomplete: false,
                unproven: false,
                admin_principals: vec![Vec::new()],
                omitted_admin_principals: 0,
            })
            .unwrap(),
            // Unsorted / duplicate inner digests
            serde_json::to_value(JudgedPrivilegedAccess {
                has_active_instance: true,
                read_incomplete: false,
                unproven: false,
                admin_principals: vec![vec![digest.clone(), digest]],
                omitted_admin_principals: 0,
            })
            .unwrap(),
            // Non-hex digest (e.g. raw email tampered into judged)
            serde_json::to_value(JudgedPrivilegedAccess {
                has_active_instance: true,
                read_incomplete: false,
                unproven: false,
                admin_principals: vec![vec!["priya@northwind.".to_owned()]],
                omitted_admin_principals: 0,
            })
            .unwrap(),
        ] {
            assert_eq!(
                judge_privileged_access(&Judged {
                    settings: settings.privileged_access.clone(),
                    judged: &bad,
                    finished_at: fixed_time(),
                }),
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn judge_leavers_enforces_consistency_and_verdict_order() {
        let settings = IdentityCenterSettings::defaults().with_leaver_grace_days(2);
        let unset = IdentityCenterSettings::defaults();
        let past = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
        let future = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();

        // Active leaver past grace fails even with read_incomplete + unreadable_users + undecided.
        let failing = serde_json::to_value(JudgedIdentityCenterLeavers {
            has_active_instance: true,
            read_incomplete: true,
            roster_ready: true,
            users_listed: 10,
            unreadable_users: true,
            passed: 1,
            undecided: 1,
            still_active: BTreeMap::from([(past, 1)]),
        })
        .unwrap();
        assert_eq!(
            judge_leavers(&Judged {
                settings: settings.leavers.clone(),
                judged: &failing,
                finished_at: fixed_time(),
            }),
            Some(Outcome::Failed)
        );

        // Future end_date with grace unset -> NotApplicable.
        let not_due = serde_json::to_value(JudgedIdentityCenterLeavers {
            has_active_instance: true,
            read_incomplete: false,
            roster_ready: true,
            users_listed: 5,
            unreadable_users: false,
            passed: 0,
            undecided: 0,
            still_active: BTreeMap::from([(future, 1)]),
        })
        .unwrap();
        assert_eq!(
            judge_leavers(&Judged {
                settings: unset.leavers.clone(),
                judged: &not_due,
                finished_at: fixed_time(),
            }),
            Some(Outcome::NotApplicable)
        );

        // Past end_date with grace unset -> InsufficientEvidence.
        let grace_unset = serde_json::to_value(JudgedIdentityCenterLeavers {
            has_active_instance: true,
            read_incomplete: false,
            roster_ready: true,
            users_listed: 5,
            unreadable_users: false,
            passed: 0,
            undecided: 0,
            still_active: BTreeMap::from([(past, 1)]),
        })
        .unwrap();
        assert_eq!(
            judge_leavers(&Judged {
                settings: unset.leavers.clone(),
                judged: &grace_unset,
                finished_at: fixed_time(),
            }),
            Some(Outcome::InsufficientEvidence)
        );

        // Inconsistent payloads are rejected.
        for bad in [
            // zero count in still_active
            serde_json::to_value(JudgedIdentityCenterLeavers {
                has_active_instance: true,
                read_incomplete: false,
                roster_ready: true,
                users_listed: 5,
                unreadable_users: false,
                passed: 0,
                undecided: 0,
                still_active: BTreeMap::from([(past, 0)]),
            })
            .unwrap(),
            // unreadable_users with 0 leavers
            serde_json::to_value(JudgedIdentityCenterLeavers {
                has_active_instance: true,
                read_incomplete: false,
                roster_ready: true,
                users_listed: 5,
                unreadable_users: true,
                passed: 0,
                undecided: 0,
                still_active: BTreeMap::new(),
            })
            .unwrap(),
            // passed > 0 when roster_ready = false
            serde_json::to_value(JudgedIdentityCenterLeavers {
                has_active_instance: true,
                read_incomplete: false,
                roster_ready: false,
                users_listed: 5,
                unreadable_users: false,
                passed: 1,
                undecided: 0,
                still_active: BTreeMap::new(),
            })
            .unwrap(),
            // overflow in total leavers
            serde_json::to_value(JudgedIdentityCenterLeavers {
                has_active_instance: true,
                read_incomplete: false,
                roster_ready: true,
                users_listed: 5,
                unreadable_users: false,
                passed: usize::MAX,
                undecided: 1,
                still_active: BTreeMap::new(),
            })
            .unwrap(),
        ] {
            assert_eq!(
                judge_leavers(&Judged {
                    settings: settings.leavers.clone(),
                    judged: &bad,
                    finished_at: fixed_time(),
                }),
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn judge_session_duration_checks_failed_before_incomplete_and_enforces_consistency() {
        let settings = IdentityCenterSettings::defaults().with_max_session_duration_hours(4);

        // Exceeds limit -> Failed even when read_incomplete and unproven are both true.
        let failing_partial = serde_json::to_value(JudgedSessionDuration {
            has_active_instance: true,
            read_incomplete: true,
            unproven: true,
            permission_set_count: 2,
            max_duration_secs: Some(5 * 3_600),
        })
        .unwrap();
        assert_eq!(
            judge_session_duration(&Judged {
                settings: settings.session_duration.clone(),
                judged: &failing_partial,
                finished_at: fixed_time(),
            }),
            Some(Outcome::Failed)
        );

        // Inconsistent payloads are rejected.
        for bad in [
            // max_duration_secs = Some(0)
            serde_json::to_value(JudgedSessionDuration {
                has_active_instance: true,
                read_incomplete: false,
                unproven: false,
                permission_set_count: 1,
                max_duration_secs: Some(0),
            })
            .unwrap(),
            // permission_set_count > 0 with None duration while neither unproven nor incomplete
            serde_json::to_value(JudgedSessionDuration {
                has_active_instance: true,
                read_incomplete: false,
                unproven: false,
                permission_set_count: 1,
                max_duration_secs: None,
            })
            .unwrap(),
            // !has_active_instance with permission_set_count > 0
            serde_json::to_value(JudgedSessionDuration {
                has_active_instance: false,
                read_incomplete: false,
                unproven: true,
                permission_set_count: 1,
                max_duration_secs: None,
            })
            .unwrap(),
        ] {
            assert_eq!(
                judge_session_duration(&Judged {
                    settings: settings.session_duration.clone(),
                    judged: &bad,
                    finished_at: fixed_time(),
                }),
                None,
                "{bad}"
            );
        }
    }
}
