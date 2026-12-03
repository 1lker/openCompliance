//! How a control is evidenced: its category and, for an automated control, the rule that checks
//! it. Both are part of the control definition, so every revision keeps its own values.

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::invalid;
use crate::{ApiFailure, api_error, test_catalog};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceCategory {
    /// A shipped automated rule checks the control.
    AutomatedRule,
    /// Someone records evidence on a schedule.
    RecurringManualEvidence,
    /// An approved policy document.
    Policy,
    /// A record kept as the work happens.
    Record,
}

impl EvidenceCategory {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AutomatedRule => "automated_rule",
            Self::RecurringManualEvidence => "recurring_manual_evidence",
            Self::Policy => "policy",
            Self::Record => "record",
        }
    }
}

/// The register filter on the evidence category: one category, or the controls without one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CategoryFilter {
    AutomatedRule,
    RecurringManualEvidence,
    Policy,
    Record,
    /// Hand-written controls that no operator has given a category yet.
    NoCategory,
}

impl CategoryFilter {
    /// The value a definition's category has when it matches, `none` for no category.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AutomatedRule => EvidenceCategory::AutomatedRule.as_str(),
            Self::RecurringManualEvidence => EvidenceCategory::RecurringManualEvidence.as_str(),
            Self::Policy => EvidenceCategory::Policy.as_str(),
            Self::Record => EvidenceCategory::Record.as_str(),
            Self::NoCategory => NO_CATEGORY,
        }
    }
}

const NO_CATEGORY: &str = "none";

/// SQL: the category of a definition document (an SQL expression) as the register filter
/// compares it, `none` when the definition has no category.
pub(crate) fn category_of(definition: &str) -> String {
    format!("COALESCE({definition}->>'evidenceCategory', '{NO_CATEGORY}')")
}

/// The evidence part of a control definition, flattened into it.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceBasis {
    /// How the control is evidenced. Absent until an operator sets it on a hand-written control.
    #[serde(default)]
    pub(crate) evidence_category: Option<EvidenceCategory>,
    /// The rule that checks the control, with its version, such as
    /// `google-workspace.selected-super-admin-2sv@1`. Present exactly when the category is
    /// the automated rule, and always a rule this release knows.
    #[serde(default)]
    pub(crate) automated_rule: Option<String>,
}

impl EvidenceBasis {
    pub(crate) fn new(category: EvidenceCategory, rule: Option<&str>) -> Self {
        Self {
            evidence_category: Some(category),
            automated_rule: rule.map(str::to_owned),
        }
    }

    /// Refuses a rule the release does not know, a rule on a control that is not automated and
    /// an automated control without a rule.
    pub(crate) fn normalize(&mut self) -> Result<(), ApiFailure> {
        self.automated_rule = self
            .automated_rule
            .as_deref()
            .map(str::trim)
            .filter(|rule| !rule.is_empty())
            .map(str::to_owned);
        let Some(rule) = self.automated_rule.as_deref() else {
            return match self.evidence_category {
                Some(EvidenceCategory::AutomatedRule) => Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "automated_rule_required",
                )),
                _ => Ok(()),
            };
        };
        if test_catalog::rule_of(rule).is_none() {
            return Err(api_error(StatusCode::BAD_REQUEST, "automated_rule_unknown"));
        }
        if self.evidence_category != Some(EvidenceCategory::AutomatedRule) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GITHUB_RULE: &str = "github.change-approval@1";

    fn outcome(category: Option<EvidenceCategory>, rule: Option<&str>) -> Result<(), &'static str> {
        EvidenceBasis {
            evidence_category: category,
            automated_rule: rule.map(str::to_owned),
        }
        .normalize()
        .map_err(|(status, body)| {
            assert_eq!(status, StatusCode::BAD_REQUEST);
            body.0.error
        })
    }

    #[test]
    fn a_rule_is_kept_only_when_the_release_knows_it_and_the_control_is_automated() {
        let automated = Some(EvidenceCategory::AutomatedRule);
        assert_eq!(outcome(automated, Some(GITHUB_RULE)), Ok(()));
        assert_eq!(outcome(None, None), Ok(()));
        assert_eq!(outcome(Some(EvidenceCategory::Policy), None), Ok(()));
        assert_eq!(
            outcome(automated, Some("github.change-approval@9")),
            Err("automated_rule_unknown")
        );
        assert_eq!(
            outcome(None, Some("other.rule@1")),
            Err("automated_rule_unknown")
        );
        assert_eq!(outcome(automated, None), Err("automated_rule_required"));
        assert_eq!(
            outcome(automated, Some("  ")),
            Err("automated_rule_required")
        );
        assert_eq!(
            outcome(Some(EvidenceCategory::Record), Some(GITHUB_RULE)),
            Err("invalid_request")
        );
        assert_eq!(outcome(None, Some(GITHUB_RULE)), Err("invalid_request"));
    }

    #[test]
    fn the_filter_and_the_category_use_the_same_stored_values() {
        for (filter, category) in [
            (
                CategoryFilter::AutomatedRule,
                EvidenceCategory::AutomatedRule,
            ),
            (
                CategoryFilter::RecurringManualEvidence,
                EvidenceCategory::RecurringManualEvidence,
            ),
            (CategoryFilter::Policy, EvidenceCategory::Policy),
            (CategoryFilter::Record, EvidenceCategory::Record),
        ] {
            assert_eq!(filter.as_str(), category.as_str());
            assert_eq!(
                serde_json::to_value(category).unwrap(),
                serde_json::Value::String(category.as_str().to_owned())
            );
        }
    }
}
