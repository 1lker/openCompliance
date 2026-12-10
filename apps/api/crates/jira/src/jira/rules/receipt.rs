//! Stored receipts (`Receipt`, `AccessRequestReceipt`) and deterministic offline replay for Jira
//! Cloud change-approval (`@1` and `@2`) and access-request-approval (`@1`) checks.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{
    catalog::{
        ACCESS_RULE_ID, ACCESS_RULE_VERSION, COLLECTOR_VERSION, RULE_ID, RULE_VERSION,
        RULE_VERSION_V1, SCHEMA_VERSION,
    },
    evaluate::{evaluate_access_checked, evaluate_checked},
    types::{
        AccessJudgedInputs, AccessParameters, Assessment, Inputs, JudgedInputs, Outcome,
        Parameters, ReplayError,
    },
};
use crate::{test_settings::Settings, ticketing_approval::OverlapCoverageMode};

/// Stored sub-receipt for the separate Jira Cloud access-request approval check
/// (`jira.access-request-approvals@1`). Never holds tokens, descriptions, or comments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessRequestReceipt {
    pub schema_version: u32,
    pub rule_id: String,
    pub rule_version: String,
    pub collector_version: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: AccessParameters,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl AccessRequestReceipt {
    /// Evaluates `inputs` once and returns both the stored receipt and its compact
    /// [`AccessJudgedInputs`].
    pub(crate) fn build(inputs: Inputs, settings: &Settings) -> (Self, AccessJudgedInputs) {
        let parameters = AccessParameters::from_settings(settings).normalized();
        let observed_at = inputs.observed_at;
        let (assessment, judged) =
            evaluate_access_checked(&inputs, &parameters).unwrap_or_else(|_| {
                (
                    Assessment::overflow_fallback(),
                    AccessJudgedInputs::default(),
                )
            });
        (
            Self {
                schema_version: SCHEMA_VERSION,
                rule_id: ACCESS_RULE_ID.to_owned(),
                rule_version: ACCESS_RULE_VERSION.to_owned(),
                collector_version: COLLECTOR_VERSION.to_owned(),
                observed_at,
                parameters,
                inputs,
                assessment,
            },
            judged,
        )
    }

    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        Self::build(inputs, settings).0
    }

    /// Deterministically re-evaluates `self.inputs` and `self.parameters` offline using checked
    /// arithmetic.
    pub fn replay(&self) -> Result<Assessment, ReplayError> {
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != ACCESS_RULE_ID
            || self.rule_version != ACCESS_RULE_VERSION
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        if self.observed_at != self.inputs.observed_at
            || self.parameters != self.parameters.normalized()
        {
            return Err(ReplayError::Diverged);
        }
        let (replayed, _) = evaluate_access_checked(&self.inputs, &self.parameters)?;
        if replayed != self.assessment || replayed.outcome != self.assessment.outcome {
            return Err(ReplayError::Diverged);
        }
        Ok(replayed)
    }

    /// Re-evaluates the stored access-request inputs offline under a caller-supplied [`Settings`]
    /// snapshot.
    pub fn replay_with_settings(&self, settings: &Settings) -> Result<Assessment, ReplayError> {
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != ACCESS_RULE_ID
            || self.rule_version != ACCESS_RULE_VERSION
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        let parameters = AccessParameters::from_settings(settings).normalized();
        evaluate_access_checked(&self.inputs, &parameters).map(|(assessment, _)| assessment)
    }

    /// Whether this receipt's stored collection scope covers `settings` and replaying the receipt
    /// under `settings` reaches a decided outcome (`passed` or `failed`).
    pub fn decided_under(&self, settings: &Settings) -> bool {
        let requested = AccessParameters::from_settings(settings).normalized();
        if !self.parameters.covers(&requested) {
            return false;
        }
        self.replay_with_settings(settings)
            .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
    }
}

/// Stored record of one Jira run: schema version, rule identity, collector version, observation
/// timestamp, normalized parameters, normalized ticket inputs, full assessment, and optional
/// separate access-request sub-receipt. Never holds tokens, authorization headers, issue
/// descriptions, or comments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub schema_version: u32,
    pub rule_id: String,
    pub rule_version: String,
    pub collector_version: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub inputs: Inputs,
    pub assessment: Assessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_requests: Option<AccessRequestReceipt>,
}

impl Receipt {
    fn overlap_mode(&self) -> OverlapCoverageMode {
        if self.rule_version == RULE_VERSION_V1 {
            OverlapCoverageMode::LegacySettingNotSet
        } else {
            OverlapCoverageMode::OverlappingSettings
        }
    }

    /// Evaluates change-approval `inputs` once under normalized `settings` and returns both the
    /// stored receipt and its compact [`JudgedInputs`].
    pub(crate) fn build(inputs: Inputs, settings: &Settings) -> (Self, JudgedInputs) {
        let parameters = Parameters::from_settings(settings).normalized();
        let observed_at = inputs.observed_at;
        let (assessment, judged) = evaluate_checked(
            &inputs,
            &parameters,
            OverlapCoverageMode::OverlappingSettings,
        )
        .unwrap_or_else(|_| (Assessment::overflow_fallback(), JudgedInputs::default()));
        (
            Self {
                schema_version: SCHEMA_VERSION,
                rule_id: RULE_ID.to_owned(),
                rule_version: RULE_VERSION.to_owned(),
                collector_version: COLLECTOR_VERSION.to_owned(),
                observed_at,
                parameters,
                inputs,
                assessment,
                access_requests: None,
            },
            judged,
        )
    }

    /// Evaluates both change-approval and access-request inputs once and returns the combined
    /// receipt plus both compact judged summaries for single-pass [`crate::connector_contract::CheckResult`]
    /// construction.
    pub(crate) fn build_with_access(
        inputs: Inputs,
        settings: &Settings,
        access_inputs: Inputs,
        access_settings: &Settings,
    ) -> (Self, JudgedInputs, Option<AccessJudgedInputs>) {
        let (mut receipt, judged) = Self::build(inputs, settings);
        let (access_receipt, access_judged) =
            AccessRequestReceipt::build(access_inputs, access_settings);
        receipt.access_requests = Some(access_receipt);
        (receipt, judged, Some(access_judged))
    }

    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        Self::build(inputs, settings).0
    }

    pub fn new_with_access(
        inputs: Inputs,
        settings: &Settings,
        access_inputs: Inputs,
        access_settings: &Settings,
    ) -> Self {
        Self::build_with_access(inputs, settings, access_inputs, access_settings).0
    }

    /// Deterministically re-evaluates `self.inputs` and `self.parameters` offline (plus
    /// `self.access_requests` when present) using checked arithmetic, returning `Err` if
    /// schema/rule/collector metadata is unrecognized, stored parameters are unnormalized, counts
    /// overflow, or the replayed assessment diverges from the stored assessment.
    pub fn replay(&self) -> Result<Assessment, ReplayError> {
        let supported_version =
            self.rule_version == RULE_VERSION || self.rule_version == RULE_VERSION_V1;
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || !supported_version
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        if self.rule_version == RULE_VERSION_V1
            && (self.parameters.emergency_label.is_some()
                || self.parameters.retrospective_approval_days.is_some())
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        if self.observed_at != self.inputs.observed_at
            || self.parameters != self.parameters.normalized()
        {
            return Err(ReplayError::Diverged);
        }
        let (replayed, _) = evaluate_checked(&self.inputs, &self.parameters, self.overlap_mode())?;
        if replayed != self.assessment || replayed.outcome != self.assessment.outcome {
            return Err(ReplayError::Diverged);
        }
        if let Some(access) = &self.access_requests {
            access.replay()?;
        }
        Ok(replayed)
    }

    /// Re-evaluates the stored inputs offline under a caller-supplied [`Settings`] snapshot
    /// (for example to check whether the latest run still decides under updated settings).
    pub fn replay_with_settings(&self, settings: &Settings) -> Result<Assessment, ReplayError> {
        let supported_version =
            self.rule_version == RULE_VERSION || self.rule_version == RULE_VERSION_V1;
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || !supported_version
            || self.collector_version != COLLECTOR_VERSION
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        let parameters = Parameters::from_settings(settings).normalized();
        if self.rule_version == RULE_VERSION_V1
            && (parameters.emergency_label.is_some()
                || parameters.retrospective_approval_days.is_some())
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        evaluate_checked(&self.inputs, &parameters, self.overlap_mode())
            .map(|(assessment, _)| assessment)
    }

    /// Whether this receipt's stored collection scope covers `settings` and replaying the receipt
    /// under `settings` reaches a decided outcome (`passed` or `failed`).
    pub fn decided_under(&self, settings: &Settings) -> bool {
        let requested = Parameters::from_settings(settings).normalized();
        if self.rule_version == RULE_VERSION_V1
            && (requested.emergency_label.is_some()
                || requested.retrospective_approval_days.is_some())
        {
            return false;
        }
        if !self.parameters.covers(&requested) {
            return false;
        }
        self.replay_with_settings(settings)
            .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
    }
}
