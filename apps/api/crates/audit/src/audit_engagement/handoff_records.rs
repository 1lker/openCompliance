//! Vendors, incidents, change records and vulnerabilities selected for an engagement, as the
//! handoff package carries them: one JSON file each, as the record stood when the package was
//! exported and no more than the audit team may read of it in the app.

use std::collections::{BTreeSet, HashMap};

use open_compliance_core::canonical_json::sha256_prefixed;
use serde::Serialize;
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::AuditEngagement;
use crate::{AppError, access::Member, errors, handoff_package::package, incidents, vendors};
use open_compliance_controls::{change_records, vulnerabilities};

/// The kind of a record the package carries as a file of its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum HandoffRecordKind {
    Vendor,
    Incident,
    Change,
    Vulnerability,
}

impl HandoffRecordKind {
    fn folder(self) -> &'static str {
        match self {
            Self::Vendor => "vendors",
            Self::Incident => "incidents",
            Self::Change => "changes",
            Self::Vulnerability => "vulnerabilities",
        }
    }
}

/// A selected record and the package file that holds it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffRecord {
    pub kind: HandoffRecordKind,
    id: String,
    title: String,
    /// SHA-256 of the record's file.
    digest: String,
    /// Path of the record's JSON file inside the package.
    file: String,
}

/// A selected record with the bytes of its file.
pub(super) struct RecordFile {
    pub(super) record: HandoffRecord,
    pub(super) bytes: Vec<u8>,
}

/// A document version whose bytes the package carries, under the name and digest it has there.
pub(super) struct PackagedDocument {
    pub(super) file_name: String,
    pub(super) digest: String,
}

/// The document versions the package carries, by document ID and version.
pub(super) type PackagedDocuments = HashMap<(String, i32), PackagedDocument>;

/// What the rest of the package holds, so a record file links to nothing the auditor would miss.
pub(super) struct Carried<'a> {
    pub(super) documents: &'a PackagedDocuments,
    pub(super) risk_ids: &'a BTreeSet<&'a str>,
}

/// The selected records of one engagement, by kind.
#[derive(Default)]
pub(super) struct SelectedRecords {
    vendors: Vec<i64>,
    incidents: Vec<i64>,
    changes: Vec<i64>,
    vulnerabilities: Vec<i64>,
}

impl SelectedRecords {
    pub(super) fn vendors(&self) -> usize {
        self.vendors.len()
    }

    pub(super) fn incidents(&self) -> usize {
        self.incidents.len()
    }

    pub(super) fn changes(&self) -> usize {
        self.changes.len()
    }

    pub(super) fn vulnerabilities(&self) -> usize {
        self.vulnerabilities.len()
    }
}

/// Which vendors, incidents, change records and vulnerabilities the engagement selects.
pub(super) async fn selected(
    tx: &mut Transaction<'_, Postgres>,
    engagement: &AuditEngagement,
) -> Result<SelectedRecords, AppError> {
    let (vendors, incidents, changes, vulnerabilities) = sqlx::query_as(
        "SELECT
           ARRAY(SELECT vendor_id FROM audit_engagement_vendors
             WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY vendor_id),
           ARRAY(SELECT incident_id FROM audit_engagement_incidents
             WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY incident_id),
           ARRAY(SELECT change_id FROM audit_engagement_changes
             WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY change_id),
           ARRAY(SELECT vulnerability_id FROM vulnerability_reviewer_selections
             WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY vulnerability_id)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(SelectedRecords {
        vendors,
        incidents,
        changes,
        vulnerabilities,
    })
}

/// Reads the selected records and writes each one's file. A linked document is named only when
/// the package carries that version, and a linked risk only when the engagement selects it.
/// Refuses with `too_large` once the files pass `limit` bytes together.
pub(super) async fn files(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    engagement: &AuditEngagement,
    selected: &SelectedRecords,
    carried: &Carried<'_>,
    limit: usize,
    too_large: fn() -> AppError,
) -> Result<Vec<RecordFile>, AppError> {
    let mut files = Files {
        written: Vec::new(),
        remaining: limit,
        too_large,
    };
    let Carried {
        documents: packaged,
        risk_ids,
    } = carried;
    let document = |id: &str, version: i32| packaged.get(&(id.to_owned(), version));
    for &id in &selected.vendors {
        let vendor = vendors::selection::for_handoff(tx, member, id, |document_id, version| {
            document(document_id, version).map(|held| held.file_name.clone())
        })
        .await?;
        files.add(HandoffRecordKind::Vendor, id, vendor.name(), &vendor)?;
    }
    for &id in &selected.incidents {
        let mut incident = incidents::store::for_handoff(tx, member, &engagement.id, id).await?;
        incident
            .engagements
            .retain(|pin| pin.engagement_id == engagement.id);
        incident.engagement_count = incident.engagements.len() as i64;
        incident
            .linked_risks
            .retain(|risk| risk_ids.contains(risk.id.as_str()));
        incident
            .linked_documents
            .retain(|linked| packaged.keys().any(|(held, _)| *held == linked.id));
        files.add(HandoffRecordKind::Incident, id, &incident.title, &incident)?;
    }
    for &id in &selected.changes {
        let mut change = change_records::for_handoff(tx, &engagement.workspace_id, id).await?;
        change.evidence_documents.retain_mut(|linked| {
            let Some(held) = document(&linked.document_id, linked.version) else {
                return false;
            };
            linked.file_name = Some(held.file_name.clone());
            linked.digest = Some(held.digest.clone());
            true
        });
        change.change.evidence_document_count = change.evidence_documents.len() as i64;
        files.add(HandoffRecordKind::Change, id, &change.change.title, &change)?;
    }
    for &id in &selected.vulnerabilities {
        let mut found = vulnerabilities::store::for_handoff(tx, member, id).await?;
        let proof = found.vulnerability.closure_evidence_document_id.as_ref();
        if !proof.is_some_and(|proof| packaged.keys().any(|(held, _)| held == proof)) {
            found.vulnerability.closure_evidence_document_id = None;
            found.vulnerability.closure_evidence_document_title = None;
        }
        files.add(
            HandoffRecordKind::Vulnerability,
            id,
            &found.vulnerability.title,
            &found,
        )?;
    }
    Ok(files.written)
}

struct Files {
    written: Vec<RecordFile>,
    remaining: usize,
    too_large: fn() -> AppError,
}

impl Files {
    fn add(
        &mut self,
        kind: HandoffRecordKind,
        id: i64,
        title: &str,
        record: &impl Serialize,
    ) -> Result<(), AppError> {
        let bytes = serde_json::to_vec_pretty(record).map_err(|_| super::handoff::unavailable())?;
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or_else(self.too_large)?;
        self.written.push(RecordFile {
            record: HandoffRecord {
                kind,
                id: id.to_string(),
                title: title.to_owned(),
                digest: sha256_prefixed(&bytes),
                file: package::record_path(kind.folder(), id),
            },
            bytes,
        });
        Ok(())
    }
}

impl HandoffRecord {
    pub(super) fn file(&self) -> &str {
        &self.file
    }
}
