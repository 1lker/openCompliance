use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::invalid_field::{InField, invalid_field, refused_body};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    LARGEST_PAGE, PAGE_SIZE, TODAY_UTC, invalid, not_found, positive_id,
    program_scope::{ScopeKind, lock_active_entries},
    reviews::stated,
    text,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, RiskReadScope, Role},
    check_review::exceptions::{
        ExceptionState,
        undecidable::{Listed, settle},
    },
    errors, limits,
    notices::{self, Change},
    people::{PersonRef, person_json, person_sql},
    route_guard::ANY_INTERNAL_MEMBER,
    valid_id,
};

pub mod acceptances;
pub mod asset_links;
pub mod closure;
pub mod export;
pub mod import;
pub mod method;
pub mod ratings;
pub mod reviews;
pub mod revisions;
mod snapshot_report;
pub mod snapshots;
pub mod treatment_controls;
pub mod treatment_items;

// Adoptions whose risks carry the draft mark until reassessed: those of library version 1 and those the first
// setup makes. Every other adoption starts active.
macro_rules! draft_adoptions {
    () => {
        "FROM starter_risk_adoption_entries adopted
         JOIN starter_risk_adoptions batch
           ON (batch.workspace_id, batch.id) = (adopted.workspace_id, adopted.adoption_id)
         WHERE (adopted.workspace_id, adopted.risk_id) = (risk.workspace_id, risk.id)
           AND (batch.library_version = 1 OR batch.as_drafts)"
    };
}

// Whether `risk` had not been reassessed by `snapshot.revision`.
macro_rules! not_reassessed_sql {
    () => {
        " AND (adopted.reassessed_revision IS NULL OR adopted.reassessed_revision > snapshot.revision)"
    };
}

// Only the first setup's drafts: those of library version 1 have always been read as rated, also in finished
// audits, and an update must not change that.
macro_rules! suggested_sql {
    () => {
        concat!(
            "EXISTS (SELECT 1 ",
            draft_adoptions!(),
            " AND batch.as_drafts",
            not_reassessed_sql!(),
            ")"
        )
    };
}

/// SQL: whether the ratings and treatment of `risk` at `snapshot.revision` are the library's suggestions, which
/// nobody has confirmed. A reader that reports them as an assessment leaves them out.
pub const SUGGESTED_SQL: &str = suggested_sql!();

macro_rules! risk_fields_head {
    () => {
        concat!(
            "risk.id::text AS id, snapshot.title, snapshot.risk_statement, snapshot.scenarios, snapshot.owner_member_id,
    snapshot.likelihood, snapshot.impact, snapshot.residual_likelihood, snapshot.residual_impact,
    snapshot.likelihood_score, snapshot.impact_score, snapshot.residual_likelihood_score,
    snapshot.residual_impact_score, snapshot.annex_a_codes, risk.created_at, risk.created_by_member_id,
    snapshot.revision, snapshot.revised_at, snapshot.revised_by_member_id,
    EXISTS (SELECT 1 ",
            draft_adoptions!(),
            not_reassessed_sql!(),
            ") AS draft, ",
            suggested_sql!(),
            " AS suggested, ",
            person_sql!("risk.workspace_id", "snapshot.owner_member_id"),
            " AS owner, ",
            person_sql!("risk.workspace_id", "risk.created_by_member_id"),
            " AS created_by, ",
            person_sql!("risk.workspace_id", "snapshot.revised_by_member_id"),
            " AS revised_by,
    EXISTS (SELECT 1 FROM workspace_members owner
            WHERE owner.workspace_id=risk.workspace_id AND owner.member_id=snapshot.owner_member_id
              AND owner.role='operator') AS owner_active,
    CASE WHEN snapshot.treatment_strategy IS NULL THEN 'null'::jsonb ELSE
        jsonb_build_object('strategy', snapshot.treatment_strategy, 'rationale', snapshot.treatment_rationale)
    END AS treatment,
    COALESCE(scope.entries,'[]'::jsonb) AS scope_entries,
    COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'id', p.id::text, 'checkId', p.check_id, 'checkTitle', recorded.title,
            'state', ",
            crate::check_review::exceptions::exception_state_sql!(),
            ", 'expiresAt', p.expires_at, 'singleOperator', COALESCE(d.single_operator, false)) ORDER BY p.id DESC)
        FROM check_exception_proposals p
        JOIN checks recorded ON (recorded.workspace_id, recorded.id) = (p.workspace_id, p.check_id)
        LEFT JOIN check_exception_decisions d
          ON (d.workspace_id, d.check_id, d.exception_id) = (p.workspace_id, p.check_id, p.id)
        WHERE (p.workspace_id, p.risk_id) = (risk.workspace_id, risk.id)"
        )
    };
}

macro_rules! risk_fields_tail {
    ($item_filter:expr, $control_filter:expr, $closure_filter:expr, $review_filter:expr) => {
        concat!(
            "
    ), '[]'::jsonb) AS exceptions, ",
            acceptances::acceptance_sql!(),
            " AS acceptance, ",
            acceptances::owner_acceptance_sql!(),
            " AS owner_acceptance,
    (SELECT jsonb_build_object(
        'total', count(*)::bigint,
        'open', count(*) FILTER (WHERE item.status = 'open')::bigint,
        'inProgress', count(*) FILTER (WHERE item.status = 'in_progress')::bigint,
        'completed', count(*) FILTER (WHERE item.status = 'completed')::bigint,
        'overdue', count(*) FILTER (
            WHERE item.status <> 'completed'
              AND item.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date
        )::bigint
     ) FROM program_risk_treatment_items item
     WHERE (item.workspace_id, item.risk_id) = (risk.workspace_id, risk.id)",
            $item_filter,
            ") AS treatment_item_counts,
    (SELECT count(*)::bigint
     FROM risk_treatment_controls link
     WHERE (link.workspace_id, link.risk_id) = (risk.workspace_id, risk.id)",
            $control_filter,
            ") AS treatment_control_count, ",
            closure::closure_sql!($closure_filter),
            " AS closure, ",
            reviews::review_schedule_sql!($review_filter),
            " AS review"
        )
    };
}

const FIELDS: &str = concat!(
    risk_fields_head!(),
    risk_fields_tail!(
        " AND item.cancelled_at IS NULL",
        " AND link.unlinked_at IS NULL",
        "",
        ""
    )
);
const OWNER_ACCEPTED_FIELDS: &str = concat!(
    risk_fields_head!(),
    " AND p.proposed_at <= $4",
    risk_fields_tail!(
        " AND item.created_at <= $4 AND (item.cancelled_at IS NULL OR item.cancelled_at > $4)",
        " AND link.linked_at <= $4 AND (link.unlinked_at IS NULL OR link.unlinked_at > $4)",
        " OR risk.closed_at > $4",
        " AND review.recorded_at <= $4"
    )
);
const SCOPE_JOIN: &str = "LEFT JOIN LATERAL (
    SELECT jsonb_agg(jsonb_build_object('id', entry.id::text, 'kind', entry.kind, 'name', entry.name)
                     ORDER BY entry.id) AS entries
    FROM (
        SELECT scope_entry_id FROM program_risk_scope_entries
        WHERE workspace_id=risk.workspace_id AND risk_id=risk.id AND snapshot.revision=1
        UNION ALL
        SELECT scope_entry_id FROM program_risk_revision_scope_entries
        WHERE workspace_id=risk.workspace_id AND risk_id=risk.id AND revision=snapshot.revision
    ) pin
    JOIN program_scope_current_entries entry ON (entry.workspace_id,entry.id)=(risk.workspace_id,pin.scope_entry_id)
) scope ON TRUE";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "risk_level", rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

/// The lowest and highest likelihood or impact score.
pub const RISK_SCORE_RANGE: std::ops::RangeInclusive<i16> = 1..=5;

impl RiskLevel {
    /// The band a 1-5 score falls in: 1-2 low, 3 medium, 4-5 high.
    #[must_use]
    pub const fn of_score(score: i16) -> Self {
        match score {
            ..=2 => Self::Low,
            3 => Self::Medium,
            _ => Self::High,
        }
    }

    /// The score a rating made before scores existed stands for.
    #[must_use]
    pub const fn score(self) -> i16 {
        match self {
            Self::Low => 1,
            Self::Medium => 3,
            Self::High => 5,
        }
    }
}

/// Completes one rating from whichever half was sent: a score sets its band, and a band alone
/// takes its score. A score outside 1-5, or a band that disagrees with its score, is refused.
///
/// # Errors
///
/// Invalid input when the score is off the scale or the two halves disagree.
pub fn settle_rating(
    level: &mut Option<RiskLevel>,
    score: &mut Option<i16>,
) -> Result<(), AppError> {
    match (*level, *score) {
        (_, Some(value)) if !RISK_SCORE_RANGE.contains(&value) => Err(invalid()),
        (Some(band), Some(value)) if RiskLevel::of_score(value) != band => Err(invalid()),
        (None, Some(value)) => {
            *level = Some(RiskLevel::of_score(value));
            Ok(())
        }
        (Some(band), None) => {
            *score = Some(band.score());
            Ok(())
        }
        _ => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "risk_treatment_strategy", rename_all = "snake_case")]
pub enum RiskTreatmentStrategy {
    Mitigate,
    Accept,
    Avoid,
    Transfer,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RiskTreatment {
    pub strategy: RiskTreatmentStrategy,
    /// Explanation of the planned treatment, up to 2,000 characters after trimming.
    #[schema(max_length = 2000)]
    pub rationale: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TreatmentItemCounts {
    pub total: i64,
    pub open: i64,
    pub in_progress: i64,
    pub completed: i64,
    pub overdue: i64,
}

#[derive(Deserialize, Serialize, ToSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RiskScenario {
    #[schema(max_length = 160)]
    threat: String,
    #[schema(max_length = 160)]
    vulnerability: String,
    #[schema(max_length = 160)]
    asset: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateProgramRisk {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// Up to 160 characters after trimming.
    #[schema(max_length = 160)]
    title: String,
    /// Up to 2,000 characters after trimming.
    #[schema(max_length = 2000)]
    risk_statement: String,
    #[serde(default)]
    #[schema(max_items = 10)]
    scenarios: Vec<RiskScenario>,
    owner_member_id: String,
    /// Up to 30 program scope entry IDs.
    #[serde(default)]
    #[schema(max_items = 30)]
    scope_entry_ids: Vec<String>,
    likelihood: Option<RiskLevel>,
    impact: Option<RiskLevel>,
    #[serde(default)]
    residual_likelihood: Option<RiskLevel>,
    #[serde(default)]
    residual_impact: Option<RiskLevel>,
    /// Inherent likelihood from 1 to 5. Sets `likelihood` to its band (1-2 low, 3 medium, 4-5
    /// high); a `likelihood` sent alone takes the score 1, 3 or 5.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    likelihood_score: Option<i16>,
    /// Inherent impact from 1 to 5, banded like `likelihoodScore`.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    impact_score: Option<i16>,
    /// Residual likelihood from 1 to 5, banded like `likelihoodScore`.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    residual_likelihood_score: Option<i16>,
    /// Residual impact from 1 to 5, banded like `likelihoodScore`.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    residual_impact_score: Option<i16>,
    treatment: Option<RiskTreatment>,
    /// Optional validated ISO/IEC 27001:2022 Annex A identifiers (`A.5.1`-`A.8.34`).
    #[serde(default)]
    #[schema(max_items = 93)]
    annex_a_codes: Vec<String>,
    /// UTC date after today on which the risk is reviewed next. On a reassessment, leaving the key
    /// out keeps the date the risk has, and sending it, also as null, records a review.
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<NaiveDate>)]
    next_review_on: Option<Option<NaiveDate>>,
}

impl CreateProgramRisk {
    fn normalize(&mut self, member: &Member) -> Result<Vec<i64>, AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        if !valid_id(&self.owner_member_id) {
            return Err(invalid_field("ownerMemberId"));
        }
        if self.scope_entry_ids.len() > PAGE_SIZE {
            return Err(invalid_field("scopeEntryIds"));
        }
        if self.annex_a_codes.len() > super::iso27001_soa::annex_a_controls().len() {
            return Err(invalid_field("annexACodes"));
        }
        self.title = text(&self.title, limits::TITLE_MAX).in_field("title")?;
        if self.scenarios.len() > 10 {
            return Err(invalid_field("scenarios"));
        }
        for scenario in &mut self.scenarios {
            scenario.threat =
                text(&scenario.threat, limits::TITLE_MAX).in_field("scenarios.threat")?;
            scenario.vulnerability = text(&scenario.vulnerability, limits::TITLE_MAX)
                .in_field("scenarios.vulnerability")?;
            scenario.asset =
                text(&scenario.asset, limits::TITLE_MAX).in_field("scenarios.asset")?;
        }
        self.risk_statement =
            text(&self.risk_statement, limits::TEXT_MAX).in_field("riskStatement")?;
        settle_rating(&mut self.likelihood, &mut self.likelihood_score)
            .in_field("likelihoodScore")?;
        settle_rating(&mut self.impact, &mut self.impact_score).in_field("impactScore")?;
        settle_rating(
            &mut self.residual_likelihood,
            &mut self.residual_likelihood_score,
        )
        .in_field("residualLikelihoodScore")?;
        settle_rating(&mut self.residual_impact, &mut self.residual_impact_score)
            .in_field("residualImpactScore")?;
        if let Some(treatment) = &mut self.treatment {
            treatment.rationale =
                text(&treatment.rationale, limits::TEXT_MAX).in_field("treatment.rationale")?;
        }
        let mut codes: Vec<String> = Vec::with_capacity(self.annex_a_codes.len());
        for raw in &self.annex_a_codes {
            let trimmed = raw.trim();
            if !super::iso27001_soa::is_valid_annex_a_code(trimmed) {
                return Err(invalid_field("annexACodes"));
            }
            codes.push(trimmed.to_owned());
        }
        codes.sort_unstable();
        codes.dedup();
        self.annex_a_codes = codes;
        let mut ids = self
            .scope_entry_ids
            .iter()
            .map(|id| positive_id(id))
            .collect::<Result<Vec<_>, _>>()
            .in_field("scopeEntryIds")?;
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
struct RiskScopeEntry {
    id: String,
    kind: ScopeKind,
    name: String,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ProgramRisk {
    #[sqlx(json)]
    scenarios: Vec<RiskScenario>,
    id: String,
    title: String,
    risk_statement: String,
    owner_member_id: String,
    owner_active: bool,
    #[sqlx(json)]
    scope_entries: Vec<RiskScopeEntry>,
    #[schema(required = true)]
    likelihood: Option<RiskLevel>,
    #[schema(required = true)]
    impact: Option<RiskLevel>,
    #[schema(required = false)]
    residual_likelihood: Option<RiskLevel>,
    #[schema(required = false)]
    residual_impact: Option<RiskLevel>,
    /// Inherent likelihood from 1 to 5; `likelihood` is its band.
    #[schema(required = false, minimum = 1, maximum = 5)]
    likelihood_score: Option<i16>,
    /// Inherent impact from 1 to 5; `impact` is its band.
    #[schema(required = false, minimum = 1, maximum = 5)]
    impact_score: Option<i16>,
    /// Residual likelihood from 1 to 5; `residualLikelihood` is its band.
    #[schema(required = false, minimum = 1, maximum = 5)]
    residual_likelihood_score: Option<i16>,
    /// Residual impact from 1 to 5; `residualImpact` is its band.
    #[schema(required = false, minimum = 1, maximum = 5)]
    residual_impact_score: Option<i16>,
    #[schema(required = true)]
    #[sqlx(json)]
    treatment: Option<RiskTreatment>,
    #[schema(required = false)]
    annex_a_codes: Vec<String>,
    #[schema(required = false)]
    #[sqlx(json)]
    treatment_item_counts: TreatmentItemCounts,
    /// Active (non-unlinked) treatment controls linked to this risk.
    #[schema(required = false)]
    treatment_control_count: i64,
    /// Set while the risk is closed; null when the risk is active.
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    closure: Option<closure::RiskClosure>,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
    revision: i32,
    revised_at: DateTime<Utc>,
    revised_by_member_id: String,
    /// Adopted from the starter risk library as a draft and not reassessed by this revision: its likelihood,
    /// impact and treatment are the library's suggestions until the team reassesses it. A revision
    /// that only changes the owner does not end the draft.
    #[schema(required = false)]
    draft: bool,
    /// A draft the first setup added: its likelihood, impact and treatment count as not assessed and not set.
    #[schema(required = false)]
    suggested: bool,
    /// The owner by display name.
    #[sqlx(json)]
    owner: PersonRef,
    #[sqlx(json)]
    created_by: PersonRef,
    #[sqlx(json)]
    revised_by: PersonRef,
    /// Check exceptions that name this risk as the one they accept, newest first.
    #[sqlx(json)]
    exceptions: Vec<RiskException>,
    /// The newest acceptance of the risk at or before this revision; null when none was proposed.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    acceptance: Option<acceptances::RiskAcceptance>,
    /// The risk owner's acceptance of this revision's residual risk; null until accepted by the owner.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    owner_acceptance: Option<acceptances::RiskOwnerAcceptance>,
    /// When the risk is reviewed next and when it last was.
    #[sqlx(json)]
    review: reviews::RiskReviewSchedule,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RiskException {
    id: String,
    check_id: String,
    check_title: String,
    state: ExceptionState,
    expires_at: DateTime<Utc>,
    /// The proposer or an owner approved it without an independent approver.
    single_operator: bool,
}

impl Listed for RiskException {
    fn id(&self) -> &str {
        &self.id
    }

    fn state(&self) -> &ExceptionState {
        &self.state
    }

    fn set_state(&mut self, state: ExceptionState) {
        self.state = state;
    }
}

/// Reads the exceptions listed under `risks` that can no longer be decided as such.
async fn settle_exceptions(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    risks: &mut [ProgramRisk],
) -> Result<(), AppError> {
    let listed = risks.iter_mut().flat_map(|risk| risk.exceptions.iter_mut());
    settle(state, tx, workspace, listed).await
}

impl ProgramRisk {
    fn matches(&self, input: &CreateProgramRisk, scope_ids: &[i64]) -> bool {
        self.title == input.title
            && self.risk_statement == input.risk_statement
            && self.scenarios == input.scenarios
            && self.owner_member_id == input.owner_member_id
            && self.likelihood == input.likelihood
            && self.impact == input.impact
            && self.residual_likelihood == input.residual_likelihood
            && self.residual_impact == input.residual_impact
            && self.likelihood_score == input.likelihood_score
            && self.impact_score == input.impact_score
            && self.residual_likelihood_score == input.residual_likelihood_score
            && self.residual_impact_score == input.residual_impact_score
            && self.treatment == input.treatment
            && self.annex_a_codes == input.annex_a_codes
            && self
                .scope_entries
                .iter()
                .map(|entry| entry.id.as_str())
                .eq(scope_ids.iter().map(i64::to_string))
    }
}

#[derive(Serialize, ToSchema)]
pub struct ProgramRiskResponse {
    access: Member,
    risk: ProgramRisk,
}

/// Treatment strategy filter on the risk register.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskTreatmentFilter {
    Mitigate,
    Accept,
    Avoid,
    Transfer,
    NotSet,
}

impl RiskTreatmentFilter {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Mitigate => "mitigate",
            Self::Accept => "accept",
            Self::Avoid => "avoid",
            Self::Transfer => "transfer",
            Self::NotSet => "not_set",
        }
    }
}

/// Lifecycle / acceptance status filter on the risk register.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskStatusFilter {
    Open,
    Closed,
    Accepted,
    PendingAcceptance,
    ReviewDue,
    NeedsAcceptance,
    /// Open risks adopted from the starter library and not reassessed yet.
    Draft,
}

impl RiskStatusFilter {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Accepted => "accepted",
            Self::PendingAcceptance => "pending_acceptance",
            Self::ReviewDue => "review_due",
            Self::NeedsAcceptance => "needs_acceptance",
            Self::Draft => "draft",
        }
    }
}

/// Peak inherent rating filter on the risk register.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskRatingFilter {
    High,
    Medium,
    Low,
    NotAssessed,
}

impl RiskRatingFilter {
    const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::NotAssessed => "not_assessed",
        }
    }
}

/// Sort order of the risk register page.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskSort {
    /// Newest risks first (by risk ID descending).
    #[default]
    Newest,
    /// Risk title A to Z (case-insensitive), then newest ID first.
    TitleAsc,
    /// Risk title Z to A (case-insensitive), then newest ID first.
    TitleDesc,
    /// Highest inherent rating first (unassessed and suggested last), then the higher score product, then newest
    /// ID first.
    RatingDesc,
    /// Lowest inherent rating first (unassessed and suggested last), then the lower score product, then newest ID
    /// first.
    RatingAsc,
}

impl RiskSort {
    const fn order_sql(self) -> &'static str {
        match self {
            Self::Newest => "risk.id DESC",
            Self::TitleAsc => "lower(snapshot.title) ASC, snapshot.title ASC, risk.id DESC",
            Self::TitleDesc => "lower(snapshot.title) DESC, snapshot.title DESC, risk.id DESC",
            Self::RatingDesc => {
                concat!(
                    suggested_sql!(),
                    " ASC, GREATEST(\
                CASE snapshot.likelihood WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END, \
                CASE snapshot.impact WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, \
                (CASE snapshot.likelihood WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END \
                + CASE snapshot.impact WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, \
                COALESCE(snapshot.likelihood_score, 0) * COALESCE(snapshot.impact_score, 0) DESC, \
                CASE snapshot.impact WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, \
                CASE snapshot.likelihood WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, \
                risk.id DESC"
                )
            }
            Self::RatingAsc => {
                concat!(
                    "(",
                    suggested_sql!(),
                    " OR (snapshot.likelihood IS NULL AND snapshot.impact IS NULL)) ASC, \
                GREATEST(\
                CASE snapshot.likelihood WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END, \
                CASE snapshot.impact WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) ASC, \
                (CASE snapshot.likelihood WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END \
                + CASE snapshot.impact WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) ASC, \
                COALESCE(snapshot.likelihood_score, 0) * COALESCE(snapshot.impact_score, 0) ASC, \
                CASE snapshot.impact WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END ASC, \
                CASE snapshot.likelihood WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END ASC, \
                risk.id DESC"
                )
            }
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgramRiskPage {
    access: Member,
    risks: Vec<ProgramRisk>,
    #[schema(required = true)]
    next_before: Option<String>,
    /// Whether another page follows under the active filters and sort.
    has_more: bool,
    /// Distinct owners of readable risks in this scope, sorted by display name then ID, for the
    /// owner filter.
    owners: Vec<PersonRef>,
    /// How many readable risks each list holds under the search and filters, for the Open and
    /// Closed tabs. An acceptance or draft status narrows only the Open count.
    counts: RiskListCounts,
}

/// Risks in the Open list (not closed) and the Closed one.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskListCounts {
    open: i64,
    closed: i64,
}

/// The risk register's search and facets on `risk`, its latest `snapshot` and its acceptance
/// `acc_state`, every one but the status: `$owner_scope`/`$acceptances` the read scope, then
/// search, owner, treatment and rating. A missing value matches every risk.
fn facets_sql(
    owner_scope: u8,
    acceptances: u8,
    search: u8,
    owner: u8,
    treatment: u8,
    rating: u8,
) -> String {
    format!(
        "(
             ${owner_scope}::text IS NULL
             OR snapshot.owner_member_id = ${owner_scope}
             OR (${acceptances} AND EXISTS (
                 SELECT 1 FROM program_risk_acceptances acceptance
                 WHERE (acceptance.workspace_id, acceptance.risk_id)
                     = (risk.workspace_id, risk.id)
             ))
         )
         AND (
             ${search}::text IS NULL
             OR strpos(lower(snapshot.title), lower(${search})) > 0
             OR strpos(lower(snapshot.risk_statement), lower(${search})) > 0
         )
         AND (${owner}::text IS NULL OR snapshot.owner_member_id = ${owner})
         AND (
             ${treatment}::text IS NULL
             OR (${treatment} = 'not_set' AND (snapshot.treatment_strategy IS NULL OR {SUGGESTED_SQL}))
             OR (${treatment} <> 'not_set' AND snapshot.treatment_strategy::text = ${treatment}
                 AND NOT {SUGGESTED_SQL})
         )
         AND (
             ${rating}::text IS NULL
             OR (${rating} = 'not_assessed'
                 AND ({SUGGESTED_SQL} OR (snapshot.likelihood IS NULL AND snapshot.impact IS NULL)))
             OR (NOT {SUGGESTED_SQL} AND (
                 (${rating} = 'high' AND (snapshot.likelihood = 'high' OR snapshot.impact = 'high'))
                 OR (${rating} = 'medium'
                     AND (snapshot.likelihood = 'medium' OR snapshot.impact = 'medium')
                     AND COALESCE(snapshot.likelihood::text, '') <> 'high'
                     AND COALESCE(snapshot.impact::text, '') <> 'high')
                 OR (${rating} = 'low'
                     AND (snapshot.likelihood = 'low' OR snapshot.impact = 'low')
                     AND COALESCE(snapshot.likelihood::text, '') NOT IN ('high', 'medium')
                     AND COALESCE(snapshot.impact::text, '') NOT IN ('high', 'medium'))
             ))
         )"
    )
}

/// The register's status filter bound to `$status`; a missing value matches every risk.
fn status_sql(status: u8) -> String {
    let adopted_as_draft = draft_adoptions!();
    let own_review_on = reviews::OWN_REVIEW_ON_SQL;
    format!(
        "(
             ${status}::text IS NULL
             OR (${status} = 'open' AND risk.closed_at IS NULL)
             OR (${status} = 'closed' AND risk.closed_at IS NOT NULL)
             OR (${status} = 'accepted' AND risk.closed_at IS NULL AND snapshot.treatment_strategy = 'accept' AND acc_state.state = 'approved')
             OR (${status} = 'pending_acceptance' AND risk.closed_at IS NULL AND snapshot.treatment_strategy = 'accept' AND acc_state.state = 'pending')
             OR (${status} = 'review_due' AND risk.closed_at IS NULL AND (acc_state.accepted_review_on < {TODAY_UTC}
                 OR (acc_state.accepted_review_on IS NULL AND {own_review_on} <= {TODAY_UTC})))
             OR (${status} = 'needs_acceptance' AND risk.closed_at IS NULL AND snapshot.treatment_strategy = 'accept'
                 AND (acc_state.state IS NULL OR acc_state.state IN ('superseded', 'withdrawn', 'rejected', 'lapsed')))
             OR (${status} = 'draft' AND risk.closed_at IS NULL AND EXISTS (
                 SELECT 1 {adopted_as_draft}
                   AND adopted.reassessed_revision IS NULL))
         )"
    )
}

/// The latest revision of `risk` as `snapshot` and its acceptance state as `acc_state`, joined
/// after `FROM program_risks risk`.
fn snapshot_join_sql() -> String {
    let acceptance_sql = acceptances::ACCEPTANCE_SQL;
    let accepted_review_on = reviews::ACCEPTED_REVIEW_ON_SQL;
    format!(
        "JOIN LATERAL (
             SELECT revision, owner_member_id, title, risk_statement, likelihood, impact, treatment_strategy,
                    likelihood_score, impact_score
             FROM program_risk_snapshots
             WHERE (workspace_id,risk_id)=(risk.workspace_id,risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         CROSS JOIN LATERAL (
             SELECT ({acceptance_sql})->>'state' AS state, {accepted_review_on} AS accepted_review_on
         ) acc_state"
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RiskListQuery {
    before: Option<String>,
    q: Option<String>,
    owner: Option<String>,
    treatment: Option<RiskTreatmentFilter>,
    status: Option<RiskStatusFilter>,
    rating: Option<RiskRatingFilter>,
    sort: Option<RiskSort>,
    page: Option<String>,
    page_size: Option<usize>,
}

#[utoipa::path(
    get, path = "/api/program/risks", operation_id = "listProgramRisks",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page (default newest order only; cannot be combined with page)"),
        ("q" = Option<String>, Query, description = "Case-insensitive text search across risk title and risk statement"),
        ("owner" = Option<String>, Query, description = "Only risks whose current revision names this owner"),
        ("treatment" = inline(Option<RiskTreatmentFilter>), Query, description = "Only risks with this treatment strategy; not_set for risks without a strategy or with one that is only suggested"),
        ("status" = inline(Option<RiskStatusFilter>), Query, description = "Only risks in this lifecycle or acceptance status"),
        ("rating" = inline(Option<RiskRatingFilter>), Query, description = "Only risks with this peak inherent rating. A suggested rating counts as not_assessed"),
        ("sort" = inline(Option<RiskSort>), Query, description = "Order of the page: newest (default), title_asc, title_desc, rating_desc or rating_asc"),
        ("page" = Option<String>, Query, description = "1-based page number; cannot be combined with before"),
        ("pageSize" = Option<usize>, Query, minimum = 1, maximum = 300, description = "Risks in one page; 30 when omitted")
    ),
    responses(
        (status = 200, description = "Up to pageSize retained risks readable by the active member, ordered by sort (newest first by default)", body = ProgramRiskPage),
        (status = 400, description = "Invalid page cursor, search, filter, sort, page or page size", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Program risks unavailable for this role", body = ApiError),
        (status = 500, description = "Program risks could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<RiskListQuery>, QueryRejection>,
) -> Result<Json<ProgramRiskPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let page_size = query.page_size.unwrap_or(PAGE_SIZE);
    if !(1..=LARGEST_PAGE).contains(&page_size) {
        return Err(invalid());
    }
    let page = read_page(&state, &mut tx, member, &query, page_size).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page))
}

/// The list under `query`, `page_size` risks at a time, as `member` may read it.
async fn read_page(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: Member,
    query: &RiskListQuery,
    page_size: usize,
) -> Result<ProgramRiskPage, AppError> {
    let scope = member.risk_read_scope()?;
    let sort = query.sort.unwrap_or_default();
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let page = query.page.as_deref().map(positive_id).transpose()?;
    if before.is_some() && (page.is_some() || sort != RiskSort::Newest) {
        return Err(invalid());
    }
    let offset = match page {
        Some(number) => (number - 1)
            .checked_mul(page_size as i64)
            .ok_or_else(invalid)?,
        None => 0,
    };
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.contains('\0') || value.chars().count() > limits::TITLE_MAX)
    {
        return Err(invalid());
    }
    if query.owner.as_deref().is_some_and(|owner| !valid_id(owner)) {
        return Err(invalid());
    }
    let (owner_scope, include_acceptances) = match scope {
        RiskReadScope::Workspace => (None, false),
        RiskReadScope::OwnedOrAcceptance(owner) => (Some(owner), true),
        RiskReadScope::Owned(owner) => (Some(owner), false),
    };
    let order = sort.order_sql();
    let snapshot_join = snapshot_join_sql();
    let facets = facets_sql(4, 5, 6, 7, 8, 10);
    let status = status_sql(9);
    let mut risks = sqlx::query_as::<_, ProgramRisk>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM (
             SELECT risk.id
             FROM program_risks risk
             {snapshot_join}
             WHERE risk.workspace_id=$1
               AND ($2::bigint IS NULL OR risk.id < $2)
               AND {facets}
               AND {status}
             ORDER BY {order}
             LIMIT $3 OFFSET $11
         ) page
         JOIN program_risks risk ON (risk.workspace_id,risk.id)=($1,page.id)
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE (workspace_id,risk_id)=(risk.workspace_id,risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         {SCOPE_JOIN} ORDER BY {order}"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((page_size + 1) as i64)
    .bind(owner_scope)
    .bind(include_acceptances)
    .bind(search)
    .bind(query.owner.as_deref())
    .bind(query.treatment.map(RiskTreatmentFilter::as_str))
    .bind(query.status.map(RiskStatusFilter::as_str))
    .bind(query.rating.map(RiskRatingFilter::as_str))
    .bind(offset)
    .fetch_all(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let has_more = risks.len() > page_size;
    if has_more {
        risks.truncate(page_size);
    }
    let next_before = (has_more && sort == RiskSort::Newest)
        .then(|| risks.last().map(|risk| risk.id.clone()))
        .flatten();
    let owners = sqlx::query_scalar::<_, DbJson<PersonRef>>(sqlx::AssertSqlSafe(format!(
        "SELECT person FROM (
             SELECT {owner} AS person
             FROM (
                 SELECT DISTINCT head.owner_member_id
                 FROM program_risks risk
                 JOIN LATERAL (
                     SELECT owner_member_id FROM program_risk_snapshots
                     WHERE (workspace_id,risk_id)=(risk.workspace_id,risk.id)
                     ORDER BY revision DESC LIMIT 1
                 ) head ON TRUE
                 WHERE risk.workspace_id = $1
                   AND (
                       $2::text IS NULL
                       OR head.owner_member_id = $2
                       OR ($3 AND EXISTS (
                           SELECT 1 FROM program_risk_acceptances acceptance
                           WHERE (acceptance.workspace_id, acceptance.risk_id)
                               = (risk.workspace_id, risk.id)
                       ))
                   )
             ) held
         ) named
         ORDER BY lower(named.person->>'displayName') ASC, named.person->>'id' ASC",
        owner = person_json("$1", "held.owner_member_id"),
    )))
    .bind(&member.workspace_id)
    .bind(owner_scope)
    .bind(include_acceptances)
    .fetch_all(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|DbJson(person)| person)
    .collect();
    // Open and Closed are the register's tabs: an acceptance or draft status is a state of an
    // open risk, so it narrows the Open count; `open` and `closed` are the tabs themselves.
    let open_status = query
        .status
        .filter(|status| !matches!(status, RiskStatusFilter::Open | RiskStatusFilter::Closed))
        .map(RiskStatusFilter::as_str);
    let count_facets = facets_sql(2, 3, 4, 5, 6, 7);
    let count_status = status_sql(8);
    let (open, closed) = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!(
        "SELECT
             count(*) FILTER (WHERE risk.closed_at IS NULL AND {count_status}),
             count(*) FILTER (WHERE risk.closed_at IS NOT NULL)
         FROM program_risks risk
         {snapshot_join}
         WHERE risk.workspace_id=$1 AND {count_facets}"
    )))
    .bind(&member.workspace_id)
    .bind(owner_scope)
    .bind(include_acceptances)
    .bind(search)
    .bind(query.owner.as_deref())
    .bind(query.treatment.map(RiskTreatmentFilter::as_str))
    .bind(query.rating.map(RiskRatingFilter::as_str))
    .bind(open_status)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    settle_exceptions(state, tx, &member.workspace_id, &mut risks).await?;
    Ok(ProgramRiskPage {
        access: member,
        risks,
        next_before,
        has_more,
        owners,
        counts: RiskListCounts { open, closed },
    })
}

#[utoipa::path(
    get, path = "/api/program/risks/{id}", operation_id = "readProgramRisk",
    params(("id" = String, Path, description = "Risk ID")),
    responses(
        (status = 200, description = "Latest revision of one retained risk readable by the active member", body = ProgramRiskResponse),
        (status = 400, description = "Invalid risk ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 500, description = "Program risk could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ProgramRiskResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let scope = member.risk_read_scope()?;
    let id = positive_id(&id)?;
    let (owner_scope, include_acceptances) = match scope {
        RiskReadScope::Workspace => (None, false),
        RiskReadScope::OwnedOrAcceptance(owner) => (Some(owner), true),
        RiskReadScope::Owned(owner) => (Some(owner), false),
    };
    let mut risk = sqlx::query_as::<_, ProgramRisk>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM program_risks risk
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE (workspace_id,risk_id)=(risk.workspace_id,risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         {SCOPE_JOIN}
         WHERE risk.workspace_id=$1 AND risk.id=$2
           AND (
               $3::text IS NULL
               OR snapshot.owner_member_id = $3
               OR ($4 AND EXISTS (
                   SELECT 1 FROM program_risk_acceptances acceptance
                   WHERE (acceptance.workspace_id, acceptance.risk_id)
                       = (risk.workspace_id, risk.id)
               ))
           )"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(owner_scope)
    .bind(include_acceptances)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    settle_exceptions(
        &state,
        &mut tx,
        &member.workspace_id,
        std::slice::from_mut(&mut risk),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramRiskResponse {
        access: member,
        risk,
    }))
}

#[utoipa::path(
    post, path = "/api/program/risks", operation_id = "createProgramRisk", request_body = CreateProgramRisk,
    responses(
        (status = 200, description = "The original risk for an identical request by this operator", body = ProgramRiskResponse),
        (status = 201, description = "Risk recorded with the supplied assessment and treatment plan", body = ProgramRiskResponse),
        (status = 400, description = "Invalid risk fields, assessment, treatment or identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Program risks, scope entry or owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already used for different risk contents", body = ApiError),
        (status = 500, description = "The risk could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateProgramRisk>, JsonRejection>,
) -> Result<(StatusCode, Json<ProgramRiskResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(refused_body)?;
    let scope_ids = input.normalize(&member)?;
    let existing = by_request(&mut tx, &member, &input.request_id).await?;
    let (status, mut risk) = if let Some(existing) = existing {
        (StatusCode::OK, existing)
    } else {
        require_active_scope(&mut tx, &member, &input.owner_member_id, &scope_ids).await?;
        let created = sqlx::query_scalar::<_, i64>(
            "INSERT INTO program_risks (workspace_id,title,risk_statement,owner_member_id,active_owner_member_id,
                 likelihood,impact,residual_likelihood,residual_impact,treatment_strategy,treatment_rationale,
                 annex_a_codes,created_by_member_id,request_id,
                 likelihood_score,impact_score,residual_likelihood_score,residual_impact_score,scenarios)
             VALUES ($1,$2,$3,$4,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
             ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(&input.title)
        .bind(&input.risk_statement)
        .bind(&input.owner_member_id)
        .bind(input.likelihood)
        .bind(input.impact)
        .bind(input.residual_likelihood)
        .bind(input.residual_impact)
        .bind(input.treatment.as_ref().map(|plan| plan.strategy))
        .bind(input.treatment.as_ref().map(|plan| plan.rationale.as_str()))
        .bind(&input.annex_a_codes)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .bind(input.likelihood_score)
        .bind(input.impact_score)
        .bind(input.residual_likelihood_score)
        .bind(input.residual_impact_score)
        .bind(DbJson(&input.scenarios))
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let status = if let Some(id) = created {
            sqlx::query(
                "INSERT INTO program_risk_scope_entries (workspace_id,risk_id,scope_entry_id)
                 SELECT $1,$2,entry_id FROM unnest($3::bigint[]) entry_id",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&scope_ids)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            if let Some(next_review_on @ Some(_)) = input.next_review_on {
                reviews::require_future(&mut tx, next_review_on).await?;
                let entry = reviews::Entry {
                    risk_revision: 1,
                    kind: reviews::RiskReviewKind::Scheduled,
                    note: None,
                    next_review_on,
                };
                reviews::insert(&mut tx, &member, id, &input.request_id, &entry).await?;
            }
            tell_owner(&mut tx, &member, id, &input.title, &input.owner_member_id).await?;
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        let risk = by_request(&mut tx, &member, &input.request_id)
            .await?
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        (status, risk)
    };
    let scheduled =
        reviews::by_request(&mut tx, &member, positive_id(&risk.id)?, &input.request_id)
            .await?
            .and_then(|entry| entry.next_review_on);
    if !risk.matches(&input, &scope_ids) || scheduled != input.next_review_on.flatten() {
        return Err(errors::conflict(ErrorCode::RequestIdReused));
    }
    settle_exceptions(
        &state,
        &mut tx,
        &member.workspace_id,
        std::slice::from_mut(&mut risk),
    )
    .await?;
    open_compliance_core::route_guard::record_writes::finish(&mut tx, &risk.id, risk.revision)
        .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProgramRiskResponse {
            access: member,
            risk,
        }),
    ))
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<ProgramRisk>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM program_risks risk
         JOIN program_risk_snapshots snapshot
           ON (snapshot.workspace_id,snapshot.risk_id,snapshot.revision)=(risk.workspace_id,risk.id,1)
         {SCOPE_JOIN}
         WHERE risk.workspace_id=$1 AND risk.created_by_member_id=$2 AND risk.request_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn require_active_scope(
    connection: &mut PgConnection,
    member: &Member,
    owner_member_id: &str,
    scope_ids: &[i64],
) -> Result<(), AppError> {
    access::require_workspace_role(
        connection,
        &member.workspace_id,
        owner_member_id,
        Role::Operator,
    )
    .await?;
    lock_active_entries(connection, member, scope_ids).await
}

/// Tells the member who became the owner of the risk. An internal member reads the risks they own.
pub async fn tell_owner(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    title: &str,
    owner: &str,
) -> Result<(), AppError> {
    notices::became_owner(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "risk",
            id: &id.to_string(),
            title,
            link: &format!("/risk-register?risk={id}"),
        },
        owner,
        ANY_INTERNAL_MEMBER,
    )
    .await
    .map_err(errors::database_unavailable)
}

#[cfg(test)]
mod score_tests {
    use super::{RiskLevel, settle_rating};

    #[test]
    fn refuses_a_score_off_the_scale_or_against_its_band() {
        for (level, score) in [
            (None, 0),
            (None, 6),
            (Some(RiskLevel::High), 3),
            (Some(RiskLevel::Low), 3),
        ] {
            let (mut level, mut value) = (level, Some(score));
            assert!(settle_rating(&mut level, &mut value).is_err());
        }
    }
}
