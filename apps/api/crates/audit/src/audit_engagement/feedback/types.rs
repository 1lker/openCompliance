use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::super::{AuditSelection, EngagementActor};
use crate::{
    AppError, ErrorCode,
    access::{Member, Role},
    check_review_store::Disposition,
    errors::invalid,
    limits,
    people::{NamesPeople, PersonRef},
    validation::{multiline_text, positive_id},
};

#[derive(Clone, Copy, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "audit_feedback_kind", rename_all = "snake_case")]
pub(super) enum AuditFeedbackKind {
    Disposition,
    FollowUp,
    Response,
    Resolution,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum ManualFeedbackTarget {
    #[serde(rename_all = "camelCase")]
    ManualEvidence {
        control_id: String,
        manual_evidence_id: String,
        control_revision: i32,
        #[serde(default)]
        document_digest: Option<String>,
    },
}

impl ManualFeedbackTarget {
    fn valid(&self) -> bool {
        match self {
            Self::ManualEvidence {
                control_id,
                manual_evidence_id,
                control_revision,
                document_digest,
            } => {
                positive_id(control_id).is_ok()
                    && positive_id(manual_evidence_id).is_ok()
                    && *control_revision > 0
                    && document_digest
                        .as_deref()
                        .is_none_or(crate::check_review::valid_revision)
            }
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum EvidenceKindFeedbackTarget {
    #[serde(rename_all = "camelCase")]
    DocumentVersion { document_id: String, version: i32 },
    #[serde(rename_all = "camelCase")]
    Control { control_id: String, revision: i32 },
    #[serde(rename_all = "camelCase")]
    Risk { risk_id: String, revision: i32 },
    #[serde(rename_all = "camelCase")]
    ApplicabilityStatement { statement_id: String },
    #[serde(rename_all = "camelCase")]
    ProwlerEvidence {
        control_id: String,
        prowler_evidence_id: String,
        control_revision: i32,
    },
}

impl EvidenceKindFeedbackTarget {
    fn valid(&self) -> bool {
        match self {
            Self::DocumentVersion {
                document_id,
                version,
            } => positive_id(document_id).is_ok() && *version > 0,
            Self::Control {
                control_id,
                revision,
            } => positive_id(control_id).is_ok() && *revision > 0,
            Self::Risk { risk_id, revision } => positive_id(risk_id).is_ok() && *revision > 0,
            Self::ApplicabilityStatement { statement_id } => positive_id(statement_id).is_ok(),
            Self::ProwlerEvidence {
                control_id,
                prowler_evidence_id,
                control_revision,
            } => {
                positive_id(control_id).is_ok()
                    && positive_id(prowler_evidence_id).is_ok()
                    && *control_revision > 0
            }
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Iso27001FeedbackTarget {
    #[serde(rename_all = "camelCase")]
    Iso27001Soa { soa_version_id: String },
    #[serde(rename_all = "camelCase")]
    RiskSnapshot { snapshot_id: String },
}

impl Iso27001FeedbackTarget {
    fn valid(&self) -> bool {
        match self {
            Self::Iso27001Soa { soa_version_id } => positive_id(soa_version_id).is_ok(),
            Self::RiskSnapshot { snapshot_id } => positive_id(snapshot_id).is_ok(),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum PolicyFeedbackTarget {
    #[serde(rename_all = "camelCase")]
    PolicyVersion { policy_id: String, revision: i32 },
    #[serde(rename_all = "camelCase")]
    PolicyRoster { policy_roster_id: String },
}

impl PolicyFeedbackTarget {
    fn valid(&self) -> bool {
        match self {
            Self::PolicyVersion {
                policy_id,
                revision,
            } => positive_id(policy_id).is_ok() && *revision > 0,
            Self::PolicyRoster { policy_roster_id } => positive_id(policy_roster_id).is_ok(),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(untagged)]
pub(super) enum DispositionSelection {
    Existing(AuditSelection),
    Manual(ManualFeedbackTarget),
    Iso27001(Iso27001FeedbackTarget),
    Policy(PolicyFeedbackTarget),
    Evidence(EvidenceKindFeedbackTarget),
}

impl DispositionSelection {
    fn valid(&self) -> bool {
        match self {
            Self::Existing(selection) => selection.valid(),
            Self::Manual(target) => target.valid(),
            Self::Iso27001(target) => target.valid(),
            Self::Policy(target) => target.valid(),
            Self::Evidence(target) => target.valid(),
        }
    }
}

impl From<DispositionSelection> for FeedbackSelection {
    fn from(selection: DispositionSelection) -> Self {
        match selection {
            DispositionSelection::Existing(existing) => Self::Existing(existing),
            DispositionSelection::Manual(target) => Self::Manual(target),
            DispositionSelection::Iso27001(target) => Self::Iso27001(target),
            DispositionSelection::Policy(target) => Self::Policy(target),
            DispositionSelection::Evidence(target) => Self::Evidence(target),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(untagged)]
pub(super) enum FeedbackSelection {
    Existing(AuditSelection),
    Manual(ManualFeedbackTarget),
    Iso27001(Iso27001FeedbackTarget),
    Policy(PolicyFeedbackTarget),
    Evidence(EvidenceKindFeedbackTarget),
}

impl FeedbackSelection {
    fn valid(&self) -> bool {
        match self {
            Self::Existing(selection) => selection.valid(),
            Self::Manual(target) => target.valid(),
            Self::Iso27001(target) => target.valid(),
            Self::Policy(target) => target.valid(),
            Self::Evidence(target) => target.valid(),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(super) enum AuditFeedbackAction {
    Disposition {
        selection: DispositionSelection,
        disposition: Disposition,
        rationale: String,
    },
    FollowUp {
        selection: FeedbackSelection,
        prompt: String,
    },
    Response {
        #[serde(rename = "followUpId")]
        follow_up_id: String,
        note: String,
    },
    Resolution {
        #[serde(rename = "followUpId")]
        follow_up_id: String,
        note: Option<String>,
    },
}

impl AuditFeedbackAction {
    pub(super) fn required_role(&self) -> Role {
        if matches!(self, Self::Response { .. }) {
            Role::Operator
        } else {
            Role::Reviewer
        }
    }

    pub(super) fn normalize(&mut self) -> Result<(), AppError> {
        match self {
            Self::Disposition {
                selection,
                rationale,
                ..
            } => {
                if !selection.valid() {
                    return Err(invalid());
                }
                normalize_message(rationale)
            }
            Self::FollowUp {
                selection,
                prompt: rationale,
            } => {
                if !selection.valid() {
                    return Err(invalid());
                }
                normalize_message(rationale)
            }
            Self::Response { follow_up_id, note } => {
                positive_id(follow_up_id)?;
                normalize_message(note)
            }
            Self::Resolution { follow_up_id, note } => {
                positive_id(follow_up_id)?;
                note.as_mut().map_or(Ok(()), normalize_message)
            }
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WriteAuditFeedback {
    #[serde(flatten)]
    pub(super) binding: EngagementActor,
    /// Reuse this ID when retrying this exact submission.
    pub(super) request_id: String,
    #[serde(flatten)]
    pub(super) action: AuditFeedbackAction,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackEvent {
    pub(super) id: String,
    pub(super) kind: AuditFeedbackKind,
    #[sqlx(json)]
    pub(super) selection: FeedbackSelection,
    follow_up_id: Option<String>,
    disposition: Option<Disposition>,
    message: Option<String>,
    author_member_id: String,
    /// Display name of the member who recorded the entry, when their profile has one.
    #[schema(required = true)]
    author_display_name: Option<String>,
    author_role: Role,
    recorded_at: DateTime<Utc>,
    /// The author by display name; left out of the handoff export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    author: Option<PersonRef>,
}

impl NamesPeople for AuditFeedbackEvent {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.author.iter_mut().collect()
    }
}

#[derive(Deserialize)]
pub struct AuditFeedbackCursor {
    pub(super) before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackPage {
    pub(super) access: Member,
    pub(super) entries: Vec<AuditFeedbackEvent>,
    pub(super) next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackThread {
    #[serde(flatten)]
    pub(super) page: AuditFeedbackPage,
    pub(super) follow_up: AuditFeedbackEvent,
    pub(super) resolved: bool,
}

fn normalize_message(message: &mut String) -> Result<(), AppError> {
    *message = multiline_text(message, limits::TEXT_MAX, ErrorCode::InvalidRequest)?;
    Ok(())
}
