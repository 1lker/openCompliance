//! Stored receipts and deterministic offline replay for Linear change-approval and
//! access-request-approval checks.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{
    catalog::{
        ACCESS_RULE_ID, ACCESS_RULE_VERSION, COLLECTOR_VERSION, COLLECTOR_VERSION_V1, RULE_ID,
        RULE_VERSION, RULE_VERSION_V1, RULE_VERSION_V2, SCHEMA_VERSION,
    },
    evaluate::{evaluate_access_checked, evaluate_checked, fallback_assessment},
    types::{
        AccessJudgedInputs, AccessParameters, Assessment, Inputs, JudgedInputs, Outcome,
        Parameters, ReplayError,
    },
};
use crate::{
    test_settings::Settings,
    ticketing_approval::{OverlapCoverageMode, rule_version_supports_emergency_settings},
};

fn supported_collector(rule: &str, collector: &str) -> bool {
    collector == COLLECTOR_VERSION || (collector == COLLECTOR_VERSION_V1 && rule != RULE_VERSION)
}

/// Stored sub-receipt for the separate Linear access-request approval check
/// (`linear.access-request-approvals@1`). Never holds tokens, descriptions, comments, or emails.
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
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        Self::build(inputs, settings).0
    }

    pub(crate) fn build(inputs: Inputs, settings: &Settings) -> (Self, AccessJudgedInputs) {
        let parameters = AccessParameters::from_settings(settings).normalized();
        let observed_at = inputs.observed_at;
        let (assessment, judged) = evaluate_access_checked(&inputs, &parameters)
            .unwrap_or_else(|_| (fallback_assessment(), AccessJudgedInputs::default()));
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

    /// Deterministically re-evaluates `self.inputs` and `self.parameters` offline using checked
    /// arithmetic.
    pub fn replay(&self) -> Result<Assessment, ReplayError> {
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != ACCESS_RULE_ID
            || self.rule_version != ACCESS_RULE_VERSION
            || !supported_collector(&self.rule_version, &self.collector_version)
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
            || !supported_collector(&self.rule_version, &self.collector_version)
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        let parameters = AccessParameters::from_settings(settings).normalized();
        evaluate_access_checked(&self.inputs, &parameters).map(|(assessment, _)| assessment)
    }

    /// Whether this receipt's stored collection scope covers `settings` and replaying the receipt
    /// under `settings` reaches a decided outcome (`passed` or `failed`).
    pub fn decided_under(&self, settings: &Settings) -> bool {
        let requested = AccessParameters::from_settings(settings);
        if !self.parameters.covers(&requested) {
            return false;
        }
        self.replay_with_settings(settings)
            .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
    }
}

/// Stored record of one Linear run: schema version, rule identity, collector version, observation
/// timestamp, normalized parameters, normalized issue inputs, full assessment, and optional
/// separate access-request sub-receipt. Never holds tokens, authorization headers, issue
/// descriptions, comments, or user emails.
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
    pub fn new(inputs: Inputs, settings: &Settings) -> Self {
        Self::build(inputs, settings).0
    }

    pub(crate) fn build(inputs: Inputs, settings: &Settings) -> (Self, JudgedInputs) {
        let parameters = Parameters::from_settings(settings).normalized();
        let observed_at = inputs.observed_at;
        let (assessment, judged) = evaluate_checked(
            &inputs,
            &parameters,
            OverlapCoverageMode::OverlappingSettings,
            true,
        )
        .unwrap_or_else(|_| (fallback_assessment(), JudgedInputs::default()));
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

    pub(crate) fn build_with_access(
        inputs: Inputs,
        settings: &Settings,
        access_inputs: Inputs,
        access_settings: &Settings,
    ) -> (Self, JudgedInputs, AccessJudgedInputs) {
        let (mut receipt, judged) = Self::build(inputs, settings);
        let (access_receipt, access_judged) =
            AccessRequestReceipt::build(access_inputs, access_settings);
        receipt.access_requests = Some(access_receipt);
        (receipt, judged, access_judged)
    }

    fn overlap_mode(&self) -> OverlapCoverageMode {
        if self.rule_version == RULE_VERSION_V1 {
            OverlapCoverageMode::LegacySettingNotSet
        } else {
            OverlapCoverageMode::OverlappingSettings
        }
    }

    /// Deterministically re-evaluates `self.inputs` and `self.parameters` offline (plus
    /// `self.access_requests` when present) using checked arithmetic, returning `Err` if
    /// schema/rule/collector metadata is unrecognized, parameters are unnormalized, counts
    /// overflow, or the replayed assessment diverges from the stored assessment.
    pub fn replay(&self) -> Result<Assessment, ReplayError> {
        let supported_version = matches!(
            self.rule_version.as_str(),
            RULE_VERSION | RULE_VERSION_V2 | RULE_VERSION_V1
        );
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || !supported_version
            || !supported_collector(&self.rule_version, &self.collector_version)
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        if !rule_version_supports_emergency_settings(
            &self.rule_version,
            RULE_VERSION_V1,
            self.parameters.emergency_label.as_deref(),
            self.parameters.retrospective_approval_days,
        ) {
            return Err(ReplayError::UnsupportedVersion);
        }
        if self.observed_at != self.inputs.observed_at
            || self.parameters != self.parameters.normalized()
        {
            return Err(ReplayError::Diverged);
        }
        let (replayed, _) = evaluate_checked(
            &self.inputs,
            &self.parameters,
            self.overlap_mode(),
            self.rule_version == RULE_VERSION,
        )?;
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
        let supported_version = matches!(
            self.rule_version.as_str(),
            RULE_VERSION | RULE_VERSION_V2 | RULE_VERSION_V1
        );
        if self.schema_version != SCHEMA_VERSION
            || self.rule_id != RULE_ID
            || !supported_version
            || !supported_collector(&self.rule_version, &self.collector_version)
        {
            return Err(ReplayError::UnsupportedVersion);
        }
        let parameters = Parameters::from_settings(settings).normalized();
        if !rule_version_supports_emergency_settings(
            &self.rule_version,
            RULE_VERSION_V1,
            parameters.emergency_label.as_deref(),
            parameters.retrospective_approval_days,
        ) {
            return Err(ReplayError::UnsupportedVersion);
        }
        evaluate_checked(
            &self.inputs,
            &parameters,
            self.overlap_mode(),
            self.rule_version == RULE_VERSION,
        )
        .map(|(assessment, _)| assessment)
    }
}
