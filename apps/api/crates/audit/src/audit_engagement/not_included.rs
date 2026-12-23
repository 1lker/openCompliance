//! Records selected for an engagement that the handoff package does not carry, counted so that
//! neither the preview nor the signed package leaves them out silently.

use std::fmt::Write as _;

use serde::Serialize;
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::AuditEngagement;
use crate::{AppError, errors};

/// A kind of record an engagement can select and a handoff package does not carry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum NotIncludedKind {
    Vendors,
    DataSubjectRequests,
    Incidents,
    Changes,
    Vulnerabilities,
    ProcessingRecords,
    ImpactAssessments,
    TransferAssessments,
    ResponsibilityRegister,
}

impl NotIncludedKind {
    /// Singular and plural words of the signed manifest, which is written in English.
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::Vendors => ("vendor", "vendors"),
            Self::DataSubjectRequests => ("data subject request", "data subject requests"),
            Self::Incidents => ("incident", "incidents"),
            Self::Changes => ("change record", "change records"),
            Self::Vulnerabilities => ("vulnerability", "vulnerabilities"),
            Self::ProcessingRecords => (
                "record of processing activities",
                "records of processing activities",
            ),
            Self::ImpactAssessments => (
                "data protection impact assessment",
                "data protection impact assessments",
            ),
            Self::TransferAssessments => ("transfer assessment", "transfer assessments"),
            Self::ResponsibilityRegister => ("responsibility register", "responsibility registers"),
        }
    }
}

/// How many records of one kind were selected for the engagement and are not in the package.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NotIncluded {
    pub kind: NotIncludedKind,
    pub count: u32,
}

/// Counts the engagement's selections that the package does not carry; kinds without any are
/// left out.
pub(super) async fn count(
    tx: &mut Transaction<'_, Postgres>,
    engagement: &AuditEngagement,
) -> Result<Vec<NotIncluded>, AppError> {
    use NotIncludedKind as Kind;
    let counts: [i64; 9] = sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64, i64, i64, i64)>(
        "SELECT
           (SELECT count(*) FROM audit_engagement_vendors
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(*) FROM audit_engagement_data_subject_requests
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(*) FROM audit_engagement_incidents
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(*) FROM audit_engagement_changes
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(*) FROM vulnerability_reviewer_selections
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(*) FROM audit_engagement_processing_exports
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(dpia_id) FROM audit_engagement_assessments
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(transfer_id) FROM audit_engagement_assessments
             WHERE workspace_id = $1 AND engagement_id = $2),
           (SELECT count(*) FROM audit_engagement_responsibilities
             WHERE workspace_id = $1 AND engagement_id = $2)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .into();
    let kinds = [
        Kind::Vendors,
        Kind::DataSubjectRequests,
        Kind::Incidents,
        Kind::Changes,
        Kind::Vulnerabilities,
        Kind::ProcessingRecords,
        Kind::ImpactAssessments,
        Kind::TransferAssessments,
        Kind::ResponsibilityRegister,
    ];
    Ok(kinds
        .into_iter()
        .zip(counts)
        .filter(|(_, count)| *count > 0)
        .map(|(kind, count)| NotIncluded {
            kind,
            count: u32::try_from(count).unwrap_or(u32::MAX),
        })
        .collect())
}

/// The sentence the signed manifest carries about them, or nothing when the package is whole.
pub(super) fn manifest_note(records: &[NotIncluded]) -> Option<String> {
    if records.is_empty() {
        return None;
    }
    let mut note = "Selected for this engagement and not in this package: ".to_owned();
    for (index, record) in records.iter().enumerate() {
        let (singular, plural) = record.kind.words();
        let separator = if index == 0 { "" } else { ", " };
        let words = if record.count == 1 { singular } else { plural };
        let _ = write!(note, "{separator}{} {words}", record.count);
    }
    note.push_str(". The audit team reads them in Open Compliance.");
    Some(note)
}
