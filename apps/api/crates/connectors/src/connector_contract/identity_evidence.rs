//! Shared identity-evidence types and receipt contract used across identity connectors
//! (such as Okta and Microsoft Entra ID) so downstream features can read connector results
//! with no connector-specific step.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome, Provider};

/// How many of the evaluated accounts satisfy one part of an identity check
/// (for example MFA enrollment/capability or MFA enforcement).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Part {
    pub satisfied: usize,
    pub total: usize,
}

impl Part {
    pub fn passed(self) -> bool {
        self.total > 0 && self.satisfied == self.total
    }
}

/// Three-way verdict of an identity assessment or an evaluated account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence | ContractOutcome::NotApplicable => {
                Self::InsufficientEvidence
            }
        }
    }
}

/// Per-account outcome in an identity assessment, including accounts left out of
/// the pass condition (inactive, excluded, outside the roster, unread, or holding
/// no privileged role).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    /// Not evaluated (for example disabled, deactivated, suspended, excluded,
    /// outside the roster, unread, or holding no privileged role).
    Excluded,
}

impl AccountOutcome {
    pub fn from_evaluated(outcome: Option<Outcome>) -> Self {
        match outcome {
            Some(Outcome::Passed) => Self::Passed,
            Some(Outcome::Failed) => Self::Failed,
            Some(Outcome::InsufficientEvidence) => Self::InsufficientEvidence,
            None => Self::Excluded,
        }
    }

    pub fn evaluated(self) -> Option<Outcome> {
        match self {
            Self::Passed => Some(Outcome::Passed),
            Self::Failed => Some(Outcome::Failed),
            Self::InsufficientEvidence => Some(Outcome::InsufficientEvidence),
            Self::Excluded => None,
        }
    }
}

impl From<Outcome> for AccountOutcome {
    fn from(outcome: Outcome) -> Self {
        Self::from_evaluated(Some(outcome))
    }
}

/// Whether an evaluated account has MFA enrolled / is MFA capable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enrollment {
    Enrolled,
    NotEnrolled,
    Undetermined,
}

/// Whether MFA is enforced for an evaluated account by provider policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    Enforced,
    NotEnforced,
    Undetermined,
}

/// How a discovered privileged account differs from the confirmed/selected roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DifferenceKind {
    /// Holds a privileged role, is not in the confirmed/selected roster, and has no exclusion
    /// in force.
    Unexpected,
    /// In the confirmed/selected roster, but no longer holds a privileged role.
    Removed,
}

/// One difference between discovered privileged accounts and the confirmed/selected roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Difference {
    pub user_id: String,
    pub kind: DifferenceKind,
}

/// Where an account stands relative to the confirmed/selected administrator population.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStanding {
    /// Active in the confirmed/selected roster and evaluated by the rule.
    Evaluated,
    /// In the roster, but inactive (deactivated, suspended, or disabled) and not evaluated.
    Inactive,
    /// Excluded from evaluation (operator exclusion in force, selected account with no role,
    /// guest, or service principal).
    Excluded,
    /// Holds a privileged role outside the confirmed/selected roster (unexpected administrator).
    OutsideRoster,
    /// In the roster, but the provider returned no account details.
    Unread,
}

/// Normalized per-account identity evidence produced by any identity connector (Okta, Entra, …)
/// for downstream features such as access reviews (IAN-72).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountObservation {
    /// Immutable provider account ID (`user_id` in Okta, `object_id` in Entra).
    pub account_id: String,
    /// Login or user principal name if observed.
    pub login: Option<String>,
    /// Display name if observed.
    pub display_name: Option<String>,
    /// Whether the account is active/enabled; `None` when not observed.
    pub active: Option<bool>,
    pub standing: AccountStanding,
    /// Privileged roles observed on the account.
    pub roles: Vec<String>,
    /// Active MFA factors or registered authentication methods observed on the account.
    pub mfa_methods: Vec<String>,
    /// Normalized MFA enrollment / capability state; `None` when not evaluated.
    pub enrollment: Option<Enrollment>,
    /// Normalized MFA enforcement state; `None` when not evaluated.
    pub enforcement: Option<Enforcement>,
    pub outcome: AccountOutcome,
    /// Observation timestamp for this account.
    pub observed_at: DateTime<Utc>,
}

/// Shared identity-evidence receipt produced from an identity connector's run result.
/// Downstream consumers (such as IAN-72) read this type with no connector-specific step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityReceipt {
    pub provider: Provider,
    /// Immutable tenant or org identifier (`org` in Okta, `tenant_id` in Entra).
    pub target_id: String,
    pub rule_version: String,
    pub observed_at: DateTime<Utc>,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub enrollment: Part,
    pub enforcement: Part,
    /// Deterministic order: sorted by `account_id` (unique per account).
    pub accounts: Vec<AccountObservation>,
    /// Deterministic order: sorted by `user_id` (unique per user).
    pub differences: Vec<Difference>,
}

impl IdentityReceipt {
    /// Whether collection coverage was complete.
    pub fn is_complete(&self) -> bool {
        self.coverage == CoverageState::Complete
    }

    /// Looks up one account's observation by immutable provider account ID.
    pub fn account(&self, account_id: &str) -> Option<&AccountObservation> {
        self.accounts
            .iter()
            .find(|account| account.account_id == account_id)
    }
}

/// Implemented by each identity connector's run result so downstream consumers (such as IAN-72)
/// can read any identity connector's evidence through [`IdentityReceipt`] with no
/// connector-specific step.
pub trait IdentityEvidence {
    fn identity_receipt(&self) -> IdentityReceipt;
}

/// Implemented by connector-specific evidence payloads paired with a [`CheckResult`].
/// Tuples `(CheckResult, T)` and `(&CheckResult, &T)` implement [`IdentityEvidence`]
/// automatically so callers can pass a connector's `(CheckResult, Evidence)` result
/// directly to [`read`] without a connector-specific wrapper.
pub trait CheckIdentityEvidence {
    fn identity_receipt(&self, check: &CheckResult) -> IdentityReceipt;
}

impl<T: CheckIdentityEvidence> IdentityEvidence for (CheckResult, T) {
    fn identity_receipt(&self) -> IdentityReceipt {
        self.1.identity_receipt(&self.0)
    }
}

impl<T: CheckIdentityEvidence> IdentityEvidence for (&CheckResult, &T) {
    fn identity_receipt(&self) -> IdentityReceipt {
        self.1.identity_receipt(self.0)
    }
}

/// Reads any identity connector result through the shared [`IdentityReceipt`] shape.
pub fn read(source: &impl IdentityEvidence) -> IdentityReceipt {
    source.identity_receipt()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn part(satisfied: usize, total: usize) -> Part {
        Part { satisfied, total }
    }

    #[test]
    fn part_and_difference_json_shape_and_unknown_field_rejection() {
        let part_json = serde_json::to_value(part(1, 2)).unwrap();
        assert_eq!(part_json, json!({ "satisfied": 1, "total": 2 }));
        let part_raw = r#"{"satisfied":1,"total":2}"#;
        let parsed_part: Part = serde_json::from_str(part_raw).unwrap();
        assert_eq!(parsed_part, part(1, 2));
        let extra_part = r#"{"satisfied":1,"total":2,"extra":0}"#;
        assert!(serde_json::from_str::<Part>(extra_part).is_err());

        let unexpected = Difference {
            user_id: "u-1".to_owned(),
            kind: DifferenceKind::Unexpected,
        };
        let unexpected_json = serde_json::to_value(&unexpected).unwrap();
        let expected_unexpected = json!({ "userId": "u-1", "kind": "unexpected" });
        assert_eq!(unexpected_json, expected_unexpected);
        let diff_raw = r#"{"userId":"u-1","kind":"unexpected"}"#;
        let parsed_diff: Difference = serde_json::from_str(diff_raw).unwrap();
        assert_eq!(parsed_diff, unexpected);
        let extra_diff = r#"{"userId":"u-1","kind":"unexpected","extra":true}"#;
        assert!(serde_json::from_str::<Difference>(extra_diff).is_err());

        let removed = Difference {
            user_id: "u-2".to_owned(),
            kind: DifferenceKind::Removed,
        };
        let removed_json = serde_json::to_value(&removed).unwrap();
        let expected_removed = json!({ "userId": "u-2", "kind": "removed" });
        assert_eq!(removed_json, expected_removed);

        assert_eq!(
            serde_json::to_value(Outcome::InsufficientEvidence).unwrap(),
            json!("insufficient_evidence")
        );
        assert_eq!(
            serde_json::to_value(AccountOutcome::Excluded).unwrap(),
            json!("excluded")
        );
        assert_eq!(
            serde_json::to_value(Enrollment::NotEnrolled).unwrap(),
            json!("not_enrolled")
        );
        assert_eq!(
            serde_json::to_value(Enforcement::NotEnforced).unwrap(),
            json!("not_enforced")
        );
        assert_eq!(
            serde_json::to_value(AccountStanding::OutsideRoster).unwrap(),
            json!("outside_roster")
        );
    }
}
