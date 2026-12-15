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
    use crate::connector_contract::{Collection, CollectionRun, Coverage, RuleIdentity, Target};

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    struct FixtureSource(IdentityReceipt);

    impl IdentityEvidence for FixtureSource {
        fn identity_receipt(&self) -> IdentityReceipt {
            self.0.clone()
        }
    }

    struct DummyEvidence {
        enrollment: Part,
        enforcement: Part,
    }

    impl CheckIdentityEvidence for DummyEvidence {
        fn identity_receipt(&self, check: &CheckResult) -> IdentityReceipt {
            let collection = check.collection();
            IdentityReceipt {
                provider: collection.rule.provider,
                target_id: collection.target.id.clone(),
                rule_version: collection.rule.version.to_owned(),
                observed_at: collection.run.as_of,
                outcome: Outcome::from_contract(check.outcome()),
                coverage: collection.coverage.state(),
                coverage_reasons: collection.coverage.reasons().to_vec(),
                enrollment: self.enrollment,
                enforcement: self.enforcement,
                accounts: Vec::new(),
                differences: Vec::new(),
            }
        }
    }

    fn part(satisfied: usize, total: usize) -> Part {
        Part { satisfied, total }
    }

    #[test]
    fn part_passed_requires_non_empty_full_satisfaction() {
        assert_eq!(Part::default(), part(0, 0));
        assert!(!part(0, 0).passed());
        assert!(!part(0, 2).passed());
        assert!(!part(1, 2).passed());
        assert!(part(2, 2).passed());
        assert!(!part(3, 2).passed());
    }

    #[test]
    fn outcome_contract_round_trip_and_not_applicable_mapping() {
        for (shared, contract) in [
            (Outcome::Passed, ContractOutcome::Passed),
            (Outcome::Failed, ContractOutcome::Failed),
            (
                Outcome::InsufficientEvidence,
                ContractOutcome::InsufficientEvidence,
            ),
        ] {
            assert_eq!(shared.contract(), contract);
            assert_eq!(Outcome::from_contract(contract), shared);
        }
        assert_eq!(
            Outcome::from_contract(ContractOutcome::NotApplicable),
            Outcome::InsufficientEvidence
        );
    }

    #[test]
    fn account_outcome_round_trips_evaluated_and_excluded() {
        for (evaluated, account) in [
            (Some(Outcome::Passed), AccountOutcome::Passed),
            (Some(Outcome::Failed), AccountOutcome::Failed),
            (
                Some(Outcome::InsufficientEvidence),
                AccountOutcome::InsufficientEvidence,
            ),
            (None, AccountOutcome::Excluded),
        ] {
            assert_eq!(AccountOutcome::from_evaluated(evaluated), account);
            assert_eq!(account.evaluated(), evaluated);
        }
        for (outcome, expected) in [
            (Outcome::Passed, AccountOutcome::Passed),
            (Outcome::Failed, AccountOutcome::Failed),
            (
                Outcome::InsufficientEvidence,
                AccountOutcome::InsufficientEvidence,
            ),
        ] {
            assert_eq!(AccountOutcome::from(outcome), expected);
        }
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

    #[test]
    fn identity_receipt_round_trips_json_and_helpers_work() {
        let observed_at = at("2026-12-06T12:00:00Z");
        let priya = AccountObservation {
            account_id: "u-1".to_owned(),
            login: Some("priya@northwind.example".to_owned()),
            display_name: Some("Priya Nair".to_owned()),
            active: Some(true),
            standing: AccountStanding::Evaluated,
            roles: vec!["SUPER_ADMIN".to_owned()],
            mfa_methods: vec!["webauthn".to_owned()],
            enrollment: Some(Enrollment::Enrolled),
            enforcement: Some(Enforcement::Enforced),
            outcome: AccountOutcome::Passed,
            observed_at,
        };
        let unexpected = AccountObservation {
            account_id: "u-2".to_owned(),
            login: None,
            display_name: Some("Unexpected Admin".to_owned()),
            active: None,
            standing: AccountStanding::OutsideRoster,
            roles: vec!["ORG_ADMIN".to_owned()],
            mfa_methods: Vec::new(),
            enrollment: None,
            enforcement: None,
            outcome: AccountOutcome::Excluded,
            observed_at,
        };
        let receipt = IdentityReceipt {
            provider: Provider::Okta,
            target_id: "northwind.okta.com".to_owned(),
            rule_version: "2026-04-01".to_owned(),
            observed_at,
            outcome: Outcome::Passed,
            coverage: CoverageState::Complete,
            coverage_reasons: Vec::new(),
            enrollment: part(1, 1),
            enforcement: part(1, 1),
            accounts: vec![priya.clone(), unexpected.clone()],
            differences: vec![Difference {
                user_id: "u-2".to_owned(),
                kind: DifferenceKind::Unexpected,
            }],
        };

        let via_trait = read(&FixtureSource(receipt.clone()));
        assert_eq!(via_trait, receipt);
        assert!(receipt.is_complete());
        assert_eq!(receipt.account("u-1"), Some(&priya));
        assert_eq!(receipt.account("u-2"), Some(&unexpected));
        assert_eq!(receipt.account("missing"), None);

        let partial = IdentityReceipt {
            coverage: CoverageState::Partial,
            coverage_reasons: vec![CoverageReason::UnconfirmedRoster],
            outcome: Outcome::InsufficientEvidence,
            ..receipt.clone()
        };
        assert!(!partial.is_complete());

        let unknown = IdentityReceipt {
            coverage: CoverageState::Unknown,
            coverage_reasons: vec![CoverageReason::SourceUnavailable],
            outcome: Outcome::InsufficientEvidence,
            ..receipt.clone()
        };
        assert!(!unknown.is_complete());

        let encoded = serde_json::to_string(&receipt).unwrap();
        let decoded: IdentityReceipt = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, receipt);

        let mut receipt_value = serde_json::to_value(&receipt).unwrap();
        assert_eq!(receipt_value["provider"], "okta");
        assert_eq!(receipt_value["targetId"], "northwind.okta.com");
        assert_eq!(receipt_value["ruleVersion"], "2026-04-01");
        assert_eq!(receipt_value["coverageReasons"], json!([]));
        assert_eq!(receipt_value["accounts"][0]["accountId"], "u-1");
        assert_eq!(receipt_value["accounts"][0]["displayName"], "Priya Nair");
        assert_eq!(
            receipt_value["accounts"][0]["mfaMethods"],
            json!(["webauthn"])
        );
        receipt_value
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(true));
        let invalid_receipt = serde_json::from_value::<IdentityReceipt>(receipt_value);
        assert!(invalid_receipt.is_err());

        let mut account_value = serde_json::to_value(&priya).unwrap();
        account_value
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(true));
        let invalid_account = serde_json::from_value::<AccountObservation>(account_value);
        assert!(invalid_account.is_err());
    }

    #[test]
    fn check_identity_evidence_tuples_read_directly() {
        let started_at = at("2026-12-06T11:59:00Z");
        let observed_at = at("2026-12-06T12:00:00Z");
        let rule = RuleIdentity {
            id: "entra.admin-mfa",
            version: "2026-04-01",
            provider: Provider::Entra,
            permissions: &["Directory.Read.All"],
            check_prefix: "entra-admin-mfa",
            record_addressed: true,
            title: "Admin MFA",
            statement: "Every selected administrator has MFA.",
        };
        let collection = Collection {
            rule,
            target: Target {
                id: "tenant-1".to_owned(),
                name: "Northwind".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["Directory.Read.All".to_owned()],
                window_from: None,
                as_of: observed_at,
                collector_version: "test@1",
                started_at,
                finished_at: observed_at,
            },
            coverage: Coverage::complete(),
        };
        let check = CheckResult::new(
            collection,
            ContractOutcome::Passed,
            Vec::new(),
            "All passed.".to_owned(),
        );
        let evidence = DummyEvidence {
            enrollment: part(2, 2),
            enforcement: part(2, 2),
        };

        let from_refs = read(&(&check, &evidence));
        let from_owned = read(&(check, evidence));
        assert_eq!(from_refs, from_owned);
        assert_eq!(from_owned.provider, Provider::Entra);
        assert_eq!(from_owned.target_id, "tenant-1");
        assert_eq!(from_owned.rule_version, "2026-04-01");
        assert_eq!(from_owned.observed_at, observed_at);
        assert_eq!(from_owned.outcome, Outcome::Passed);
        assert!(from_owned.is_complete());
        assert_eq!(from_owned.enrollment, part(2, 2));
        assert_eq!(from_owned.enforcement, part(2, 2));
    }
}
