//! What switching off one of the workspace's optional areas would put out of sight: the active
//! frameworks that use the area, its open work, and why it cannot be switched off now, if anything
//! stands in the way. The switch itself is `workspace_brand::set_areas`.

use axum::{Json, extract::State, http::HeaderMap};
use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    control_register::date_overdue,
    errors,
    my_work::{WorkKind, sources::SOURCES},
    workspace_brand::{AreaBlock, HIDEABLE_AREAS, area_block},
};

/// What the settings page knows about one optional area.
struct AreaFacts {
    /// The shipped frameworks with a requirement whose proof is kept in the area, by pack framework
    /// ID, with the name a reader knows them by. Read from the text of every pack, so a new pack needs
    /// its lines here. A requirement that names the area as only one of several ways does not count:
    /// SOC 2 CC4.1 accepts continuous monitoring in place of internal audits.
    frameworks: &'static [(&'static str, &'static str)],
    /// My work's kinds that are open until somebody finishes them.
    tasks: &'static [WorkKind],
    /// My work's kinds that come back on a date, such as a yearly review: open once the date has passed.
    reviews: &'static [WorkKind],
    /// SQL: whether the area holds any record of workspace `$1`.
    has_records: &'static str,
}

/// The ID My work gives the next audit or review of a yearly rhythm, which has no record yet.
const CADENCE_ID: &str = "cadence";

const SOC2: (&str, &str) = ("aicpa-soc2-security", "SOC 2");
const ISO_27001: (&str, &str) = ("iso-iec-27001", "ISO 27001");

fn facts(area: &str) -> AreaFacts {
    match area {
        "vulnerabilities" => AreaFacts {
            frameworks: &[
                SOC2,
                ISO_27001,
                ("pci-dss", "PCI DSS"),
                ("nist-csf", "NIST CSF"),
                ("nist-sp-800-53", "NIST SP 800-53"),
                ("nist-sp-800-171", "NIST SP 800-171"),
                ("cmmc", "CMMC"),
                ("fedramp", "FedRAMP"),
                ("eu-nis2", "NIS2"),
                ("eu-dora", "DORA"),
                ("eu-cra", "Cyber Resilience Act"),
                ("nydfs-500", "NYDFS Part 500"),
                ("ftc-safeguards", "FTC Safeguards Rule"),
                ("au-essential-eight", "Essential Eight"),
                ("uk-cyber-essentials", "Cyber Essentials"),
                ("tr-big-rehberi", "BİG Rehberi"),
            ],
            tasks: &[WorkKind::Vulnerability],
            reviews: &[],
            has_records: "EXISTS (SELECT FROM vulnerabilities r WHERE r.workspace_id = $1)",
        },
        "governance" => AreaFacts {
            frameworks: &[
                ISO_27001,
                ("iso-22301", "ISO 22301"),
                ("iso-iec-27701", "ISO 27701"),
                ("iso-iec-42001", "ISO 42001"),
                ("eu-ai-act", "EU AI Act"),
                ("nist-ai-rmf", "NIST AI RMF"),
                ("nist-csf", "NIST CSF"),
                ("eu-nis2", "NIS2"),
                ("eu-dora", "DORA"),
                ("nist-sp-800-53", "NIST SP 800-53"),
                ("fedramp", "FedRAMP"),
                ("hipaa-security-rule", "HIPAA"),
                ("fr-hds", "HDS"),
                ("tr-big-rehberi", "BİG Rehberi"),
            ],
            tasks: &[],
            reviews: &[
                WorkKind::AiSystemReview,
                WorkKind::ObligationReview,
                WorkKind::ProcessReview,
            ],
            has_records: "EXISTS (SELECT FROM governance_revisions r WHERE r.workspace_id = $1)",
        },
        "privacy" => AreaFacts {
            frameworks: &[
                ISO_27001,
                ("eu-gdpr", "GDPR"),
                ("uk-gdpr", "UK GDPR"),
                ("tr-kvkk", "KVKK"),
                ("ccpa-cpra", "CCPA and CPRA"),
                ("ca-pipeda", "PIPEDA"),
                ("iso-iec-27701", "ISO 27701"),
                ("aicpa-soc2-privacy", "SOC 2 Privacy"),
                ("fr-hds", "HDS"),
                ("ferpa", "FERPA"),
                ("eu-ai-act", "EU AI Act"),
                ("nist-sp-800-53", "NIST SP 800-53"),
                ("tr-big-rehberi", "BİG Rehberi"),
            ],
            tasks: &[WorkKind::DataSubjectRequest, WorkKind::PrivacyApproval],
            reviews: &[
                WorkKind::ProcessingActivity,
                WorkKind::DpiaReview,
                WorkKind::TransferAssessmentReview,
            ],
            has_records: "(EXISTS (SELECT FROM processing_activities r WHERE r.workspace_id = $1)
                  OR EXISTS (SELECT FROM data_subject_requests r WHERE r.workspace_id = $1))",
        },
        "changes" => AreaFacts {
            frameworks: &[
                SOC2,
                ISO_27001,
                ("pci-dss", "PCI DSS"),
                ("nist-sp-800-53", "NIST SP 800-53"),
                ("nist-sp-800-171", "NIST SP 800-171"),
                ("cmmc", "CMMC"),
                ("fedramp", "FedRAMP"),
                ("eu-nis2", "NIS2"),
                ("eu-dora", "DORA"),
                ("ftc-safeguards", "FTC Safeguards Rule"),
                ("nist-csf", "NIST CSF"),
                ("tr-big-rehberi", "BİG Rehberi"),
            ],
            tasks: &[WorkKind::ChangeRecord, WorkKind::ChangeApproval],
            reviews: &[],
            has_records: "EXISTS (SELECT FROM change_records r WHERE r.workspace_id = $1)",
        },
        // Management reviews are in the same registers and go with it.
        "internal-audits" => AreaFacts {
            frameworks: &[
                ISO_27001,
                ("iso-22301", "ISO 22301"),
                ("eu-dora", "DORA"),
                ("fr-hds", "HDS"),
                ("iso-iec-27701", "ISO 27701"),
                ("iso-iec-42001", "ISO 42001"),
                ("eu-nis2", "NIS2"),
                ("eu-ai-act", "EU AI Act"),
                ("eu-cra", "Cyber Resilience Act"),
                ("eu-gdpr", "GDPR"),
                ("uk-gdpr", "UK GDPR"),
                ("tr-kvkk", "KVKK"),
                ("ccpa-cpra", "CCPA and CPRA"),
                ("nydfs-500", "NYDFS Part 500"),
            ],
            tasks: &[
                WorkKind::InternalAudit,
                WorkKind::ManagementReview,
                WorkKind::ManagementReviewAction,
                WorkKind::CorrectiveAction,
            ],
            reviews: &[],
            has_records: "(EXISTS (SELECT FROM internal_audits r WHERE r.workspace_id = $1)
                  OR EXISTS (SELECT FROM management_reviews r WHERE r.workspace_id = $1)
                  OR EXISTS (SELECT FROM nonconformities r WHERE r.workspace_id = $1))",
        },
        // Neither SOC 2 documents nor questionnaires are a kind of My work: `area_block` refuses while one is open.
        "soc2-documents" => AreaFacts {
            frameworks: &[SOC2],
            tasks: &[],
            reviews: &[],
            has_records: "EXISTS (SELECT FROM soc2_documents r WHERE r.workspace_id = $1)",
        },
        "questionnaires" => AreaFacts {
            frameworks: &[],
            tasks: &[],
            reviews: &[],
            has_records: "EXISTS (SELECT FROM security_questionnaires r WHERE r.workspace_id = $1)",
        },
        "findings" => AreaFacts {
            frameworks: &[
                ("pci-dss", "PCI DSS"),
                ("nist-sp-800-53", "NIST SP 800-53"),
                ("cmmc", "CMMC"),
                ("eu-dora", "DORA"),
                ("nydfs-500", "NYDFS Part 500"),
                ("ftc-safeguards", "FTC Safeguards Rule"),
                ("tr-big-rehberi", "BİG Rehberi"),
                ("nist-sp-800-171", "NIST SP 800-171"),
                ("fedramp", "FedRAMP"),
                ("eu-nis2", "NIS2"),
                ("ccpa-cpra", "CCPA and CPRA"),
            ],
            tasks: &[WorkKind::Finding],
            reviews: &[],
            has_records: "EXISTS (SELECT FROM external_findings r WHERE r.workspace_id = $1)",
        },
        // The Trust Center belongs to no framework, and its requests are no kind of My work, so it is
        // refused while one waits: `area_block`.
        "trust-center" => AreaFacts {
            frameworks: &[],
            tasks: &[],
            reviews: &[],
            has_records: "(EXISTS (SELECT FROM trust_center_settings r WHERE r.workspace_id = $1)
                  OR EXISTS (SELECT FROM trust_center_documents r WHERE r.workspace_id = $1))",
        },
        _ => unreachable!("every optional area has its facts"),
    }
}

/// One optional area and what switching it off puts out of sight.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AreaUse {
    /// The area, as `hiddenAreas` names it.
    #[schema(value_type = String)]
    area: &'static str,
    /// The active frameworks with a requirement whose proof is kept in the area.
    #[schema(value_type = Vec<String>)]
    frameworks: Vec<&'static str>,
    /// Records of the area somebody still has to act on. A review that comes back on a date counts
    /// once the date has passed.
    open: i64,
    /// Those of the open records whose date has passed.
    overdue: i64,
    /// Whether the area holds any record.
    has_records: bool,
    /// Why the area cannot be switched off now; absent when it can be.
    #[serde(skip_serializing_if = "Option::is_none")]
    blocked: Option<AreaBlock>,
}

/// Every optional area with what it holds.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AreasInUse {
    pub(crate) access: Member,
    areas: Vec<AreaUse>,
}

/// SQL: the open and overdue records of the kinds of work in workspace `$1`. A record two kinds of work
/// ask about, such as an emergency change that waits for its approval, counts once.
fn work_sql(facts: &AreaFacts) -> Option<String> {
    let overdue = date_overdue("item.due_on");
    let planned = format!("(item.id <> '{CADENCE_ID}' OR {overdue})");
    let items = SOURCES
        .iter()
        .filter_map(|source| {
            let counted = if facts.tasks.contains(&source.kind) {
                // The yearly rhythm of audits and reviews is no record yet: it counts once its date has passed.
                &planned
            } else if facts.reviews.contains(&source.kind) {
                &overdue
            } else {
                return None;
            };
            let items = (source.everyone_items?)();
            Some(format!(
                "SELECT item.id, item.title, {overdue} AS overdue FROM ({items}) item WHERE {counted}"
            ))
        })
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    (!items.is_empty()).then(|| {
        format!(
            "SELECT count(*), count(*) FILTER (WHERE record.overdue)
             FROM (SELECT bool_or(work.overdue) AS overdue FROM ({items}) work
                   GROUP BY work.id, work.title) record"
        )
    })
}

#[utoipa::path(
    get, path = "/api/workspace/areas/usage", operation_id = "listWorkspaceAreaUse",
    responses(
        (status = 200, description = "Each optional area with the active frameworks that use it, its open work and why it cannot be switched off now", body = AreasInUse),
        (status = 401, description = "Workspace session required", body = ApiError),
        (status = 403, description = "Workspace administrator required (`role_not_allowed`)", body = ApiError),
        (status = 503, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AreasInUse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let workspace = &member.workspace_id;
    let active: Vec<String> = sqlx::query_scalar(
        "SELECT p.framework FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.origin = 'shipped' AND NOT p.superseded AND COALESCE((
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1), false)",
    )
    .bind(workspace)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut areas = Vec::with_capacity(HIDEABLE_AREAS.len());
    for area in HIDEABLE_AREAS {
        let facts = facts(area);
        let (open, overdue): (i64, i64) = match work_sql(&facts) {
            Some(sql) => sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(workspace)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?,
            None => (0, 0),
        };
        let has_records: bool =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {}", facts.has_records)))
                .bind(workspace)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
        areas.push(AreaUse {
            area,
            frameworks: facts
                .frameworks
                .iter()
                .filter(|(framework, _)| active.iter().any(|id| id == framework))
                .map(|(_, name)| *name)
                .collect(),
            open,
            overdue,
            has_records,
            blocked: area_block(&mut tx, workspace, area).await?,
        });
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AreasInUse {
        access: member,
        areas,
    }))
}
