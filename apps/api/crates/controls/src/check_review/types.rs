use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ErrorCode,
    check_review_store::{CheckReview, Disposition},
    checks,
    github_store::ReviewCapture,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct Binding {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    /// Reuse this token only when retrying the same action.
    pub(super) request_id: String,
    pub(super) evidence_revision_digest: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordDispositionRequest {
    #[serde(flatten)]
    pub(super) binding: Binding,
    pub(super) disposition: Disposition,
    pub(super) rationale: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateFollowUpRequest {
    #[serde(flatten)]
    pub(super) binding: Binding,
    pub(super) observation_id: Option<String>,
    pub(super) prompt: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FollowUpResponseRequest {
    #[serde(flatten)]
    pub(super) binding: Binding,
    pub(super) note: String,
    pub(super) source_reference: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResolveFollowUpRequest {
    #[serde(flatten)]
    pub(super) binding: Binding,
    pub(super) resolution_note: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReviewErrorBody {
    pub(super) error: ErrorCode,
    /// Present when the submitted evidence revision has changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) current_revision_digest: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviewResponse {
    #[serde(flatten)]
    pub(super) review: CheckReview,
    #[schema(value_type = checks::Check)]
    pub(super) evidence: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReplayKind {
    ReplayAcknowledged,
}

/// The original request committed. Read the current review card before another action.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplayAcknowledgement {
    pub(super) kind: ReplayKind,
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) check_id: String,
    pub(super) evidence_revision_digest: String,
    pub(super) request_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum ReviewMutationResponse {
    Updated(Box<ReviewResponse>),
    Acknowledged(ReplayAcknowledgement),
}

pub struct EvidenceRevision {
    pub digest: String,
    pub evidence: serde_json::Value,
    pub capture: Option<ReviewCapture>,
}

impl EvidenceRevision {
    pub fn capture_digest(&self) -> Option<&str> {
        self.capture.as_ref().map(|capture| capture.digest.as_str())
    }
}
