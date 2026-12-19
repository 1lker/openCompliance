//! Manual evidence rules for Bitbucket Cloud settings that have no read-only API:
//! - `bitbucket-production-branch-restricted` (branch restrictions require `admin:repository:bitbucket`, which is excluded)
//! - `bitbucket-approvals-required-to-merge` (merge checks / branch restrictions require `admin:repository:bitbucket`, which is excluded; enforced merge checks also require Premium)
//! - `bitbucket-workspace-2fa-required` (no Bitbucket Cloud API exposes workspace Access controls two-step verification enforcement for private repositories and snippets; enforcement requires Premium)
//!
//! Each rule evaluates an operator-recorded manual evidence record (such as a settings-page
//! screenshot uploaded to Open Compliance private evidence documents, with title, evidence date,
//! custodian reference, pinned document version, verified SHA-256 digest, uploader, and timestamp)
//! within the operator's validity period.

use chrono::{DateTime, Days, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{merged_pr::COLLECTOR_VERSION, workspace::build_bounded_result};
use crate::{
    bitbucket::constants::{
        LATEST_UTC_OFFSET_SECONDS, SCOPE_REPOSITORY_READ, SCOPE_WORKSPACE_READ,
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

const SOURCE_MANUAL: &str = "Open Compliance Bitbucket manual evidence";
const SOURCE_SETTINGS: &str = "Open Compliance test settings";

pub const PRODUCTION_BRANCH_RESTRICTED: RuleIdentity = RuleIdentity {
    id: "bitbucket-production-branch-restricted",
    version: "bitbucket-production-branch-restricted@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_REPOSITORY_READ],
    check_prefix: "bb-branch-restricted",
    record_addressed: true,
    title: "Bitbucket production branch restricted",
    statement: "The production branch of every selected repository has branch restrictions verified by current manual evidence (Bitbucket exposes branch restrictions only to admin scopes, which this connector excludes).",
};

pub const APPROVALS_REQUIRED_TO_MERGE: RuleIdentity = RuleIdentity {
    id: "bitbucket-approvals-required-to-merge",
    version: "bitbucket-approvals-required-to-merge@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_REPOSITORY_READ],
    check_prefix: "bb-approvals-required",
    record_addressed: true,
    title: "Bitbucket approvals required to merge",
    statement: "Merging to the production branch of every selected repository requires at least one enforced approval, verified by current manual evidence (Bitbucket exposes branch restrictions only to admin scopes, which this connector excludes).",
};

pub const WORKSPACE_2FA_REQUIRED: RuleIdentity = RuleIdentity {
    id: "bitbucket-workspace-2fa-required",
    version: "bitbucket-workspace-2fa-required@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_WORKSPACE_READ],
    check_prefix: "bb-ws-2fa-required",
    record_addressed: true,
    title: "Bitbucket workspace two-step verification required",
    statement: "The Bitbucket Cloud workspace enforces Require two-step verification in Access controls for private repositories and snippets (source code and Git data only; public content and metadata such as pull request titles, comments, and repository names are not restricted), verified by current manual evidence (Bitbucket Cloud has no API endpoint exposing this setting).",
};

pub const MANUAL_RULE_IDS: [&str; 3] = [
    PRODUCTION_BRANCH_RESTRICTED.id,
    APPROVALS_REQUIRED_TO_MERGE.id,
    WORKSPACE_2FA_REQUIRED.id,
];

pub const MANUAL_EVIDENCE_PERIOD_DAYS: Parameter = Parameter {
    key: "manual_evidence_period_days",
    label: "Manual evidence validity period",
    description: "Whole number of days a recorded Bitbucket settings screenshot or custodian evidence record remains current.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Whole number of days",
    ignore_case: false,
};

const PARAMS: [Parameter; 1] = [MANUAL_EVIDENCE_PERIOD_DAYS];

pub const BRANCH_RESTRICTED_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: PRODUCTION_BRANCH_RESTRICTED.id,
    parameters: &PARAMS,
};

pub const APPROVALS_REQUIRED_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: APPROVALS_REQUIRED_TO_MERGE.id,
    parameters: &PARAMS,
};

pub const WORKSPACE_2FA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: WORKSPACE_2FA_REQUIRED.id,
    parameters: &PARAMS,
};

pub const JUDGES: [Judge; 3] = [
    Judge {
        rule_id: PRODUCTION_BRANCH_RESTRICTED.id,
        rule_version: PRODUCTION_BRANCH_RESTRICTED.version,
        judge: judge_branch_restricted,
    },
    Judge {
        rule_id: APPROVALS_REQUIRED_TO_MERGE.id,
        rule_version: APPROVALS_REQUIRED_TO_MERGE.version,
        judge: judge_approvals_required,
    },
    Judge {
        rule_id: WORKSPACE_2FA_REQUIRED.id,
        rule_version: WORKSPACE_2FA_REQUIRED.version,
        judge: judge_workspace_2fa,
    },
];

const BRANCH_RESTRICTED_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: PRODUCTION_BRANCH_RESTRICTED.version,
    why_it_matters: None,
    checks: "Checks that current manual evidence (such as a Repository settings -> Branch restrictions screenshot) verifies branch restrictions on the confirmed production branch without requesting admin:repository:bitbucket.",
    passes_when: "A manual evidence record covering the confirmed production branch is recorded within the validity period with outcome passed.",
    fails_when: "The latest current manual evidence record for the confirmed production branch records outcome failed.",
    insufficient_when: "The production branch is unconfirmed, the manual evidence validity period is unset, no manual evidence record exists for the branch, the latest record is expired, or its outcome is insufficient_evidence.",
}];

const APPROVALS_REQUIRED_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: APPROVALS_REQUIRED_TO_MERGE.version,
    why_it_matters: None,
    checks: "Checks that current manual evidence (such as a Repository settings -> Branch restrictions merge checks screenshot) verifies at least one enforced approval on the confirmed production branch without requesting admin:repository:bitbucket.",
    passes_when: "A manual evidence record covering the confirmed production branch is recorded within the validity period with outcome passed.",
    fails_when: "The latest current manual evidence record for the confirmed production branch records outcome failed.",
    insufficient_when: "The production branch is unconfirmed, the manual evidence validity period is unset, no manual evidence record exists for the branch, the latest record is expired, or its outcome is insufficient_evidence.",
}];

const WORKSPACE_2FA_VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: WORKSPACE_2FA_REQUIRED.version,
    why_it_matters: None,
    checks: "Checks that current manual evidence (such as a Workspace settings > Access Management > Access controls screenshot) verifies that Require two-step verification is enabled for private repositories and snippets (source code and Git data; public content and metadata such as pull request titles, comments, and repository names are not restricted by Access controls).",
    passes_when: "A manual evidence record for the Bitbucket workspace is recorded within the validity period with outcome passed.",
    fails_when: "The latest current manual evidence record for the Bitbucket workspace records outcome failed.",
    insufficient_when: "The manual evidence validity period is unset, no manual evidence record exists for the workspace, the latest record is expired, or its outcome is insufficient_evidence.",
}];

pub const CATALOG: [CatalogRule; 3] = [
    CatalogRule {
        rule: PRODUCTION_BRANCH_RESTRICTED,
        resource_scope: "The confirmed production branch of each selected Bitbucket Cloud repository (manual evidence).",
        how_to_fix: "Configure branch restrictions on the production branch in Bitbucket Cloud Repository settings, upload a PNG/JPEG screenshot (or PDF/text export) to Open Compliance Evidence documents, set the manual evidence validity period, and record the manual evidence for this repository.",
        versions: &BRANCH_RESTRICTED_VERSIONS,
    },
    CatalogRule {
        rule: APPROVALS_REQUIRED_TO_MERGE,
        resource_scope: "The confirmed production branch of each selected Bitbucket Cloud repository (manual evidence).",
        how_to_fix: "Require and enforce at least one approval on the production branch in Bitbucket Cloud Repository settings -> Branch restrictions (enforced merge checks require Bitbucket Premium), upload a screenshot to Open Compliance Evidence documents, set the validity period, and record the manual evidence.",
        versions: &APPROVALS_REQUIRED_VERSIONS,
    },
    CatalogRule {
        rule: WORKSPACE_2FA_REQUIRED,
        resource_scope: "The connected Bitbucket Cloud workspace (manual evidence).",
        how_to_fix: "Enable Require two-step verification in Bitbucket Cloud Workspace settings > Access Management > Access controls (requires Bitbucket Premium; restricts source code and Git data on private repositories and snippets only, not public content or metadata such as pull request titles, comments, and repository names), upload a screenshot to Open Compliance Evidence documents, set the validity period, and record the manual evidence.",
        versions: &WORKSPACE_2FA_VERSIONS,
    },
];

/// A manual evidence record stored for one of the three admin-only Bitbucket Cloud checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketManualEvidenceRecord)]
pub struct ManualEvidenceRecord {
    pub id: i64,
    pub rule_id: String,
    pub target_id: String,
    pub target_name: String,
    #[schema(required = true)]
    pub production_branch: Option<String>,
    #[schema(required = true)]
    pub evidence_document_id: Option<i64>,
    #[serde(default)]
    #[schema(required = true)]
    pub evidence_document_version: Option<i32>,
    pub title: String,
    pub evidence_date: NaiveDate,
    pub custodian_ref: String,
    pub digest: String,
    #[schema(value_type = String)]
    pub outcome: Outcome,
    #[schema(required = true)]
    pub notes: Option<String>,
    pub recorded_by_member_id: String,
    pub recorded_at: DateTime<Utc>,
}

/// Replayable judged payload for any of the three manual evidence rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManualJudged {
    rule_id: String,
    requires_branch: bool,
    expected_production_branch: Option<String>,
    record: Option<ManualEvidenceRecord>,
}

fn evaluate_manual_judged(
    payload: &ManualJudged,
    settings: &Settings,
    evaluated_at: DateTime<Utc>,
) -> (Outcome, String, bool) {
    if payload.requires_branch
        && payload
            .expected_production_branch
            .as_deref()
            .map(str::trim)
            .filter(|branch| !branch.is_empty())
            .is_none()
    {
        return (
            Outcome::InsufficientEvidence,
            "Production branch is not confirmed for this repository; confirm it before evaluating manual branch evidence."
                .to_owned(),
            false,
        );
    }

    let Some(period_days) = settings.days(MANUAL_EVIDENCE_PERIOD_DAYS.key) else {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "{} is not set on this test's page; configure it before evaluating manual Bitbucket settings evidence.",
                MANUAL_EVIDENCE_PERIOD_DAYS.label
            ),
            true,
        );
    };

    let Some(record) = &payload.record else {
        return (
            Outcome::InsufficientEvidence,
            "No manual evidence record (settings-page screenshot or custodian reference) has been recorded for this target."
                .to_owned(),
            false,
        );
    };

    if record.rule_id != payload.rule_id
        || !matches!(
            record.outcome,
            Outcome::Passed | Outcome::Failed | Outcome::InsufficientEvidence
        )
    {
        return (
            Outcome::InsufficientEvidence,
            "Recorded manual evidence does not match this rule or has an unsupported outcome."
                .to_owned(),
            false,
        );
    }

    if payload.requires_branch {
        let expected = payload
            .expected_production_branch
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();
        let actual = record.production_branch.as_deref().map(str::trim);
        if actual != Some(expected) {
            return (
                Outcome::InsufficientEvidence,
                format!(
                    "Latest manual evidence covers branch `{}` rather than confirmed production branch `{expected}`.",
                    actual.unwrap_or("unspecified")
                ),
                false,
            );
        }
    }

    let max_date =
        (evaluated_at + TimeDelta::seconds(i64::from(LATEST_UTC_OFFSET_SECONDS))).date_naive();
    if record.evidence_date > max_date {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "Manual evidence date {} is in the future.",
                record.evidence_date
            ),
            false,
        );
    }

    let Some(expires_on) = record
        .evidence_date
        .checked_add_days(Days::new(u64::from(period_days)))
    else {
        return (
            Outcome::InsufficientEvidence,
            "Manual evidence expiry date overflowed supported calendar range.".to_owned(),
            false,
        );
    };

    if evaluated_at.date_naive() > expires_on {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "Latest manual evidence \"{}\" dated {} expired on {} (validity period: {period_days} day(s)); upload fresh settings evidence.",
                record.title, record.evidence_date, expires_on
            ),
            false,
        );
    }

    let reason = match record.outcome {
        Outcome::Passed => format!(
            "Current manual evidence \"{}\" (dated {}, valid until {}, custodian {}, digest {}, recorded by {}) confirms the control is in place.",
            record.title,
            record.evidence_date,
            expires_on,
            record.custodian_ref,
            record.digest,
            record.recorded_by_member_id
        ),
        Outcome::Failed => format!(
            "Current manual evidence \"{}\" (dated {}, custodian {}, recorded by {}) shows the required Bitbucket setting is not enabled.",
            record.title, record.evidence_date, record.custodian_ref, record.recorded_by_member_id
        ),
        Outcome::InsufficientEvidence | Outcome::NotApplicable => format!(
            "Current manual evidence \"{}\" (dated {}, custodian {}, recorded by {}) was marked insufficient evidence.",
            record.title, record.evidence_date, record.custodian_ref, record.recorded_by_member_id
        ),
    };
    (record.outcome, reason, false)
}

fn judge_for(rule: RuleIdentity, requires_branch: bool, judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&PARAMS) {
        return None;
    }
    let payload: ManualJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if payload.rule_id != rule.id || payload.requires_branch != requires_branch {
        return None;
    }
    if let Some(record) = &payload.record
        && !matches!(
            record.outcome,
            Outcome::Passed | Outcome::Failed | Outcome::InsufficientEvidence
        )
    {
        return None;
    }
    Some(evaluate_manual_judged(&payload, &judged.settings, judged.finished_at).0)
}

fn judge_branch_restricted(judged: &Judged<'_>) -> Option<Outcome> {
    judge_for(PRODUCTION_BRANCH_RESTRICTED, true, judged)
}

fn judge_approvals_required(judged: &Judged<'_>) -> Option<Outcome> {
    judge_for(APPROVALS_REQUIRED_TO_MERGE, true, judged)
}

fn judge_workspace_2fa(judged: &Judged<'_>) -> Option<Outcome> {
    judge_for(WORKSPACE_2FA_REQUIRED, false, judged)
}

/// Evaluates one of the three manual evidence rules for a single target (repository or workspace).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_manual_rule(
    workspace: &str,
    rule: RuleIdentity,
    requires_branch: bool,
    target: Target,
    expected_production_branch: Option<&str>,
    record: Option<&ManualEvidenceRecord>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let payload = ManualJudged {
        rule_id: rule.id.to_owned(),
        requires_branch,
        expected_production_branch: expected_production_branch.map(str::to_owned),
        record: record.cloned(),
    };
    let (outcome, description, setting_missing) =
        evaluate_manual_judged(&payload, settings, finished_at);
    let summary = vec![Observation {
        key: "manual-evidence-verdict".to_owned(),
        label: "Manual evidence assessment".to_owned(),
        detail: description.clone(),
        source: SOURCE_MANUAL.to_owned(),
        observed_at: finished_at,
    }];
    let mut items = Vec::new();
    if let Some(record) = record {
        let doc_note = match (
            record.evidence_document_id,
            record.evidence_document_version,
        ) {
            (Some(id), Some(version)) => format!("document #{id} v{version}"),
            (Some(id), None) => format!("document #{id}"),
            (None, _) => "none linked".to_owned(),
        };
        items.push(Observation {
            key: "manual-evidence-record".to_owned(),
            label: "Latest manual evidence record".to_owned(),
            detail: format!(
                "Title: \"{}\"; date: {}; custodian: {}; digest: {}; document: {}; recorded by {} at {}.",
                record.title,
                record.evidence_date,
                record.custodian_ref,
                record.digest,
                doc_note,
                record.recorded_by_member_id,
                record.recorded_at.to_rfc3339()
            ),
            source: SOURCE_MANUAL.to_owned(),
            observed_at: finished_at,
        });
    }
    let scope_label = match expected_production_branch {
        Some(branch) => format!("{}@{branch}", target.name),
        None => target.name.clone(),
    };
    let undecided = setting_missing.then(|| {
        (
            vec![MANUAL_EVIDENCE_PERIOD_DAYS.key],
            Observation {
                key: "setting-missing".to_owned(),
                label: "Setting not set".to_owned(),
                detail: format!(
                    "{} is not set on this test's page. Set it to decide whether uploaded Bitbucket manual evidence is current.",
                    MANUAL_EVIDENCE_PERIOD_DAYS.label
                ),
                source: SOURCE_SETTINGS.to_owned(),
                observed_at: finished_at,
            },
        )
    });
    let result = build_bounded_result(
        workspace,
        Collection {
            rule,
            target,
            run: CollectionRun {
                requested_scope: vec![scope_label],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: Coverage::complete(),
        },
        outcome,
        summary,
        items,
        description,
        serde_json::to_value(&payload).unwrap_or_default(),
        Some(settings),
        undecided,
    );
    if requires_branch {
        super::workspace::repository_failure(workspace, result)
    } else {
        result
    }
}
