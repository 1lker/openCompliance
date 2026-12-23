use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::review;
use crate::{
    AppError, ErrorCode,
    access::Member,
    control_register::{
        TITLE_MAX,
        evidence_schedule::periods::{PersonRef, RequestPeriod},
        manual_evidence::{EvidenceDates, StoredEvidenceFile, validate_metadata},
    },
    errors::{conflict, invalid},
    people::{self, NamesPeople},
    validation::{positive_id, text},
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateEvidenceRequest {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    pub(super) expected_revision: i32,
    /// An active operator or participant.
    pub(super) assignee_member_id: String,
    pub(super) prompt: String,
    pub(super) due_on: NaiveDate,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkCreateEvidenceRequest {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    /// 1 to 30 distinct control IDs.
    pub(super) control_ids: Vec<String>,
    /// An active operator or participant.
    pub(super) assignee_member_id: String,
    pub(super) prompt: String,
    pub(super) due_on: NaiveDate,
}

/// The day or period the submitted evidence is about. A period is given only when the request
/// does not ask for one; the evidence date then falls within it.
#[derive(Clone, Copy, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeclaredPeriod {
    pub(super) covers_from: Option<NaiveDate>,
    pub(super) covers_to: Option<NaiveDate>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum SubmissionInput {
    /// A custody record already on the control. Operators only.
    Existing {
        #[serde(rename = "manualEvidenceId")]
        manual_evidence_id: String,
    },
    /// A custodian reference to a document kept elsewhere.
    Record {
        title: String,
        #[serde(rename = "documentReference")]
        document_reference: String,
        #[serde(default, rename = "documentDigest")]
        document_digest: Option<String>,
        /// Day the evidence is about; never after the upload.
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
        #[serde(flatten)]
        period: DeclaredPeriod,
    },
    /// A stored document version, uploaded for this request or, by an operator, from the
    /// document library.
    Document {
        title: String,
        #[serde(rename = "documentId")]
        document_id: String,
        version: i32,
        /// Day the evidence is about; never after the upload.
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
        #[serde(flatten)]
        period: DeclaredPeriod,
    },
}

impl SubmissionInput {
    pub(super) fn normalize(&mut self) -> Result<(), AppError> {
        match self {
            Self::Existing { manual_evidence_id } => positive_id(manual_evidence_id).map(|_| ()),
            Self::Record {
                title,
                document_reference,
                document_digest,
                evidence_on,
                ..
            } => validate_metadata(
                title,
                document_reference,
                document_digest.as_deref(),
                *evidence_on,
            ),
            Self::Document {
                title,
                document_id,
                version,
                evidence_on,
                ..
            } => {
                *title = text(title, TITLE_MAX)?;
                positive_id(document_id)?;
                if *version < 1 || !(1..=9999).contains(&evidence_on.year()) {
                    return Err(invalid());
                }
                Ok(())
            }
        }
    }

    pub(super) fn declared(&self) -> DeclaredPeriod {
        match self {
            Self::Existing { .. } => DeclaredPeriod::default(),
            Self::Record { period, .. } | Self::Document { period, .. } => *period,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitEvidenceRequest {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    pub(super) submission: SubmissionInput,
}

#[derive(Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(
    type_name = "control_evidence_request_status",
    rename_all = "snake_case"
)]
pub(super) enum EvidenceRequestStatus {
    /// Nothing submitted yet.
    Open,
    /// The latest submission waits for review or was reviewed.
    Submitted,
    /// The reviewer returned the latest submission; the assignee submits again.
    Returned,
}

/// What a submission proposes as evidence. It becomes control evidence only when a reviewer
/// accepts it.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct SubmittedEvidence {
    pub(super) control_revision: i32,
    pub(super) title: String,
    pub(super) document_reference: String,
    /// Null when none was given, and for a file made from an access review the member may not read.
    #[schema(required = true)]
    pub(super) document_digest: Option<String>,
    /// Day the evidence is about; it governs every period check.
    pub(super) evidence_on: NaiveDate,
    #[serde(flatten)]
    pub(super) dates: EvidenceDates,
    /// When the server received the evidence: the submission's upload time, or for an existing
    /// record the time it was recorded.
    pub(super) recorded_at: DateTime<Utc>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceRequestSubmission {
    /// 1 for the first submission, one more for each after a return.
    pub(super) attempt: i32,
    /// When the server received the submission: its upload time.
    pub(super) submitted_at: DateTime<Utc>,
    pub(super) submitted_by_member_id: String,
    /// The submitter by display name.
    pub(super) submitted_by: PersonRef,
    /// The control evidence this submission is: recorded when a reviewer accepted it, or the
    /// existing record an operator chose. Null while it waits for review, and for a returned or
    /// rejected submission.
    #[schema(required = true)]
    pub(super) manual_evidence_id: Option<String>,
    pub(super) evidence: SubmittedEvidence,
    #[schema(required = true)]
    pub(super) document: Option<StoredEvidenceFile>,
}

/// An earlier submission of the request and the review that returned it.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceRequestAttempt {
    pub(super) submission: EvidenceRequestSubmission,
    pub(super) review: review::EvidenceRequestReview,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceRequestReassignment {
    pub(super) from: PersonRef,
    pub(super) to: PersonRef,
    pub(super) reason: String,
    pub(super) reassigned_at: DateTime<Utc>,
    pub(super) reassigned_by: PersonRef,
}

/// A change of a request's due date.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceRequestDueDateChange {
    pub(super) from_due_on: NaiveDate,
    pub(super) to_due_on: NaiveDate,
    pub(super) reason: String,
    pub(super) changed_at: DateTime<Utc>,
    pub(super) changed_by: PersonRef,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceRequest {
    pub(super) id: String,
    pub(super) control_id: String,
    pub(super) control_revision: i32,
    pub(super) control_title: String,
    pub(super) prompt: String,
    pub(super) assignee_member_id: String,
    /// Whether the assignee is still an active member in a role that may be asked for evidence.
    pub(super) assignee_active: bool,
    /// The assignee by display name.
    #[sqlx(json)]
    pub(super) assignee: PersonRef,
    pub(super) due_on: NaiveDate,
    pub(super) requested_at: DateTime<Utc>,
    pub(super) requested_by_member_id: String,
    /// The requester by display name.
    #[sqlx(json)]
    pub(super) requested_by: PersonRef,
    pub(super) status: EvidenceRequestStatus,
    pub(super) overdue: bool,
    /// The latest submission.
    #[sqlx(json)]
    #[schema(required = true)]
    pub(super) submission: Option<EvidenceRequestSubmission>,
    /// The review of the latest submission.
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review: Option<review::EvidenceRequestReview>,
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) follows_up_on: Option<review::EvidenceRequestParent>,
    /// The calendar period this request asks evidence for, when it was made for a schedule period.
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) period: Option<RequestPeriod>,
    /// Earlier submissions the reviewer returned, oldest first, each with its review.
    #[sqlx(json)]
    pub(super) history: Vec<EvidenceRequestAttempt>,
    /// Each change of assignee, oldest first.
    #[sqlx(json)]
    pub(super) reassignments: Vec<EvidenceRequestReassignment>,
    /// Each change of due date, oldest first.
    #[sqlx(json)]
    pub(super) due_date_changes: Vec<EvidenceRequestDueDateChange>,
}

impl EvidenceRequest {
    /// The member the request was issued to, before any reassignment.
    pub(super) fn first_assignee(&self) -> &str {
        self.reassignments
            .first()
            .map_or(&self.assignee_member_id, |moved| &moved.from.id)
    }

    /// Whether the assignee has not answered it: nothing was submitted yet, or the reviewer
    /// returned the latest submission.
    fn unanswered(&self) -> bool {
        matches!(
            self.status,
            EvidenceRequestStatus::Open | EvidenceRequestStatus::Returned
        )
    }

    /// Whether passing evidence covers the period it asks for ([`RequestPeriod::covered`]), before
    /// anyone answered it.
    fn covered_before_answer(&self) -> bool {
        self.unanswered() && self.period.as_ref().is_some_and(RequestPeriod::covered)
    }

    /// Whether the assignee may submit now: they have not answered it, and passing evidence does
    /// not cover the period it asks for.
    pub(super) fn awaiting_submission(&self) -> bool {
        self.unanswered() && !self.covered_before_answer()
    }

    /// The refusal for a request that no longer waits for a submission: `evidence_request_covered`
    /// when passing evidence covers its period before anyone answered it, `answered` when a submission
    /// closed it.
    pub(super) fn not_waiting(&self, answered: ErrorCode) -> AppError {
        conflict(if self.covered_before_answer() {
            ErrorCode::EvidenceRequestCovered
        } else {
            answered
        })
    }
}

impl NamesPeople for EvidenceRequest {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.assignee, &mut self.requested_by];
        if let Some(submission) = &mut self.submission {
            people.push(&mut submission.submitted_by);
        }
        if let Some(review) = &mut self.review {
            people.push(review.reviewer());
        }
        for attempt in &mut self.history {
            people.push(&mut attempt.submission.submitted_by);
            people.push(attempt.review.reviewer());
        }
        for moved in &mut self.reassignments {
            people.extend([&mut moved.from, &mut moved.to, &mut moved.reassigned_by]);
        }
        for changed in &mut self.due_date_changes {
            people.push(&mut changed.changed_by);
        }
        people
    }
}

#[derive(Serialize, ToSchema)]
pub struct EvidenceRequestResponse {
    pub(super) access: Member,
    pub(super) request: EvidenceRequest,
}

impl EvidenceRequestResponse {
    pub(super) fn seen_by(access: Member, mut request: EvidenceRequest) -> Self {
        people::as_seen_by(access.role, [&mut request]);
        Self { access, request }
    }
}

#[derive(Serialize, ToSchema)]
pub struct BulkEvidenceRequestResponse {
    pub(super) access: Member,
    pub(super) requests: Vec<EvidenceRequest>,
}

impl BulkEvidenceRequestResponse {
    pub(super) fn seen_by(access: Member, mut requests: Vec<EvidenceRequest>) -> Self {
        people::as_seen_by(access.role, requests.iter_mut());
        Self { access, requests }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRequestPage {
    pub(super) access: Member,
    pub(super) requests: Vec<EvidenceRequest>,
    #[schema(required = true)]
    pub(super) next_before: Option<String>,
}
