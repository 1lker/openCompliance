use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::super::{AuditSelection, EngagementActor, is_false};
pub use crate::check_review_store::FollowUpTurnState;
use crate::{
    AppError, ErrorCode,
    access::{Member, Role},
    check_review_store::Disposition,
    errors::{invalid, invalid_code},
    evidence_retention::redactions::RedactionSummary,
    limits,
    people::{NamesPeople, PersonRef},
    validation::{multiline_text, positive_id},
};

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct FeedbackDocumentAttachmentInput {
    pub(super) document_id: String,
    pub(super) version: i32,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FeedbackDocumentAttachment {
    pub(crate) document_id: String,
    pub(crate) version: i32,
    pub(crate) title: String,
    pub(crate) file_name: String,
    pub(crate) content_type: String,
    pub(crate) size_bytes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) original_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) redacted_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) redacted_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) redaction: Option<Box<RedactionSummary>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) redacted: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) redaction_missing: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) withdrawn: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) withheld: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) withheld_reason: Option<String>,
    /// Path of the attached file inside a handoff package (`documents/...`). Absent when not
    /// packaged or when withheld.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tombstoned_at: Option<DateTime<Utc>>,
}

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
pub(crate) enum ManualFeedbackTarget {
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
pub(crate) enum EvidenceKindFeedbackTarget {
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
pub(crate) enum Iso27001FeedbackTarget {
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
pub(crate) enum PolicyFeedbackTarget {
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
pub(crate) enum FeedbackSelection {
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
        #[serde(
            rename = "sourceReference",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        source_reference: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment: Option<FeedbackDocumentAttachmentInput>,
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
            Self::Response {
                follow_up_id,
                note,
                source_reference,
                attachment,
            } => {
                positive_id(follow_up_id)?;
                normalize_message(note)?;
                if let Some(reference) = source_reference.as_mut() {
                    *reference = multiline_text(reference, 512, ErrorCode::InvalidSourceReference)?;
                    if !valid_reference(reference) {
                        return Err(invalid_code(ErrorCode::InvalidSourceReference));
                    }
                }
                if let Some(doc) = attachment {
                    positive_id(&doc.document_id)?;
                    if doc.version <= 0 {
                        return Err(invalid());
                    }
                }
                Ok(())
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
    pub(crate) selection: FeedbackSelection,
    pub(super) follow_up_id: Option<String>,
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
    /// Optional supporting HTTPS URL or reference identifier attached to an operator response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) source_reference: Option<String>,
    /// Optional evidence document version attached to an operator response. Included in handoff
    /// packages when readable; marked withheld when withdrawn or tombstoned.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) attachment: Option<FeedbackDocumentAttachment>,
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

/// The newest disposition on each record and every open follow-up, whichever ledger page holds them.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordFeedback {
    pub(super) entries: Vec<AuditFeedbackEvent>,
    /// Turn state of each open follow-up in `entries`, by its ID.
    pub(super) follow_up_states: BTreeMap<String, FollowUpTurnState>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackPage {
    pub(super) access: Member,
    pub(super) entries: Vec<AuditFeedbackEvent>,
    pub(super) next_before: Option<String>,
    /// Server-computed turn state (`waiting_on_operator`, `waiting_on_reviewer`, or `resolved`)
    /// keyed by follow-up ID for follow-ups appearing on this page.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) follow_up_states: BTreeMap<String, FollowUpTurnState>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackThread {
    #[serde(flatten)]
    pub(super) page: AuditFeedbackPage,
    pub(super) follow_up: AuditFeedbackEvent,
    pub(super) resolved: bool,
    pub(super) answered: bool,
    pub(super) turn_state: FollowUpTurnState,
}

fn normalize_message(message: &mut String) -> Result<(), AppError> {
    *message = multiline_text(message, limits::TEXT_MAX, ErrorCode::InvalidRequest)?;
    Ok(())
}

fn valid_reference(value: &str) -> bool {
    if value.contains(':') {
        return url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
        });
    }
    !value.starts_with("//")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./#".contains(&byte))
}
