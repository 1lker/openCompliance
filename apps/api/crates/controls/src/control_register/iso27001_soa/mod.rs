//! ISO/IEC 27001:2022 Annex A versioned Statement of Applicability (93 controls, draft -> approved).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::applicability_statements::ImplementationStatus;
use crate::{
    access::Member,
    people::{NamesPeople, PersonRef},
};

pub mod defaults;
mod document;
pub mod export;
pub mod routes;
pub mod store;

pub use defaults::{SuggestedExclusion, annex_a_controls, is_valid_annex_a_code};
pub use export::{
    ExportIso27001SoaRequest, Iso27001SoaExport, Iso27001SoaExportFormat,
    download as export_download,
};
pub use routes::{
    ApproveIso27001Soa, CreateIso27001SoaDraft, Iso27001SoaEntryPatch, SeedIso27001SoaFromAdopted,
    UpdateIso27001SoaDraft, approve, create, detail, list, seed_from_adopted, update,
};
pub use store::{
    Iso27001SoaSummary, count_adopted_iso_controls, read_approved_detail, read_approved_export,
    read_header, read_summary,
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "iso27001_soa_status", rename_all = "snake_case")]
pub enum Iso27001SoaStatus {
    Draft,
    Approved,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SoaLinkedControl {
    pub control_id: String,
    pub control_revision: i32,
    pub control_title: String,
    /// Populated ONLY on operator-viewed draft SoA versions; always absent on approved versions,
    /// reviewer reads, exports, and content digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub evidence_defined: Option<bool>,
    /// Populated ONLY on operator-viewed draft SoA versions; always absent on approved versions,
    /// reviewer reads, exports, and content digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub readiness_state: Option<String>,
}

impl SoaLinkedControl {
    pub(crate) fn frozen(&self) -> Self {
        Self {
            control_id: self.control_id.clone(),
            control_revision: self.control_revision,
            control_title: self.control_title.clone(),
            evidence_defined: None,
            readiness_state: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001SoaHeader {
    pub id: String,
    pub version_number: i32,
    pub status: Iso27001SoaStatus,
    pub title: String,
    pub edition: String,
    pub revision: i32,
    pub applicable_count: i32,
    pub excluded_count: i32,
    pub missing_justification_count: i32,
    pub implemented_count: i32,
    pub in_progress_count: i32,
    pub not_implemented_count: i32,
    pub unlinked_applicable_count: i32,
    pub created_at: DateTime<Utc>,
    pub created_by_member_id: String,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub updated_at: DateTime<Utc>,
    pub updated_by_member_id: String,
    #[sqlx(json)]
    pub updated_by: PersonRef,
    #[schema(required = true)]
    pub approved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub approved_by_member_id: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub approved_by: Option<PersonRef>,
    pub single_operator: bool,
    #[schema(required = true)]
    pub approval_note: Option<String>,
    #[schema(required = true)]
    pub content_digest: Option<String>,
    pub seeded_from_adopted: bool,
}

impl NamesPeople for Iso27001SoaHeader {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.created_by, &mut self.updated_by];
        if let Some(approved_by) = &mut self.approved_by {
            people.push(approved_by);
        }
        people
    }
}

#[derive(Clone, Debug, Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001SoaEntry {
    pub annex_a_code: String,
    pub annex_a_title: String,
    pub domain: String,
    pub position: i32,
    pub applicable: bool,
    #[schema(required = true)]
    pub justification: Option<String>,
    #[schema(required = true)]
    pub implementation_status: Option<ImplementationStatus>,
    #[sqlx(json)]
    pub linked_controls: Vec<SoaLinkedControl>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub suggested_exclusion: Option<SuggestedExclusion>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001SoaPage {
    pub access: Member,
    pub versions: Vec<Iso27001SoaHeader>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001SoaDetail {
    pub access: Member,
    pub version: Iso27001SoaHeader,
    pub entries: Vec<Iso27001SoaEntry>,
}

impl NamesPeople for Iso27001SoaDetail {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.version.people()
    }
}
