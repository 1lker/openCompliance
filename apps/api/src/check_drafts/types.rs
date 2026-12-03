use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftBinding {
    pub(crate) workspace_id: String,
    pub(crate) member_id: String,
    /// Reuse this token only when retrying the same action.
    pub(crate) request_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GenerateCheckDraft {
    #[serde(flatten)]
    pub(crate) binding: DraftBinding,
    /// The check revision the operator is reading.
    pub(crate) evidence_revision_digest: String,
}

#[derive(Deserialize, Serialize, ToSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DraftDecision {
    Edit,
    Approve,
    Dismiss,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DecideCheckDraft {
    #[serde(flatten)]
    pub(crate) binding: DraftBinding,
    /// The draft version the operator reviewed.
    pub(crate) version: i32,
    pub(crate) decision: DraftDecision,
    /// Required to edit; optional when approving with changes.
    pub(crate) text: Option<String>,
}

#[derive(Serialize, ToSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Drafting {
    Available,
    NotConfigured,
}

#[derive(Serialize, ToSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DraftStatus {
    Pending,
    Approved,
    Dismissed,
}

/// Whether every citation points to a source the model was given.
#[derive(Serialize, ToSchema, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CitationState {
    Cited,
    Uncited,
    Unverified,
}

#[derive(Serialize, Deserialize, ToSchema, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum DraftAction {
    Generated,
    Edited,
    Approved,
    Dismissed,
}

#[derive(Serialize, Deserialize, ToSchema, Clone)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftSource {
    pub(crate) id: String,
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) source: String,
    pub(crate) recorded_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CitedSource {
    #[serde(flatten)]
    pub(crate) source: DraftSource,
    pub(crate) cited: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftActor {
    pub(crate) id: String,
    pub(crate) display_name: String,
    pub(crate) active: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftEvent {
    pub(crate) version: i32,
    pub(crate) action: DraftAction,
    pub(crate) actor: DraftActor,
    pub(crate) recorded_at: DateTime<Utc>,
    /// The request text as this version left it.
    pub(crate) text: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckDraft {
    pub(crate) id: String,
    pub(crate) status: DraftStatus,
    pub(crate) version: i32,
    pub(crate) text: String,
    pub(crate) model: String,
    pub(crate) prompt_version: String,
    pub(crate) evidence_revision_digest: String,
    pub(crate) citation_state: CitationState,
    /// Citations that name no source the model was given.
    pub(crate) unverified_citations: i32,
    pub(crate) sources: Vec<CitedSource>,
    pub(crate) created_at: DateTime<Utc>,
    /// Newest first.
    pub(crate) history: Vec<DraftEvent>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckDraftState {
    pub(crate) drafting: Drafting,
    /// The newest draft of this check.
    #[schema(required = true)]
    pub(crate) draft: Option<CheckDraft>,
    /// Older drafts of this check, approved or dismissed, newest first.
    pub(crate) earlier: Vec<CheckDraft>,
}
