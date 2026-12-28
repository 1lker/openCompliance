use axum::{
    Extension, Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use open_compliance_core::invalid_field::{InField, invalid_field, refused_body};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::CheckStatus,
    config::DueSoonWindow,
    errors::{self, conflict, forbidden, invalid_code},
    framework_packs::{Origin, families::same_family_sql},
    people::{PersonRef, person_json, person_sql},
    route_guard::{Admits, OWN_CONTROLS},
    valid_id,
};

pub use crate::errors::{invalid, not_found};
pub use crate::limits::{BODY_LIMIT, EXTERNAL_CODE_MAX, PAGE_SIZE, TEXT_MAX, TITLE_MAX};
pub use crate::validation::{positive_id, text};

/// Members who may own a control: those who may change it, as the revision route admits them. An
/// owner who no longer may leaves the control without an owner.
pub const CONTROL_OWNERS: Admits = OWN_CONTROLS;

/// SQL predicate: the workspace uses framework pack `pack`: it is active, and no later edition took its
/// place. A replaced edition stays readable and an audit keeps it, but it says nothing about today.
pub const PACK_ACTIVE: &str =
    "NOT pack.superseded AND COALESCE((SELECT activation.active FROM framework_pack_activations activation
    WHERE (activation.workspace_id,activation.pack_id)=(pack.workspace_id,pack.id)
    ORDER BY activation.id DESC LIMIT 1),FALSE)";

/// The columns of a control (`c`) at a revision (`snapshot`), with whether its owner may still
/// own it, its live review state, and its evidence freshness, latest check, mapped frameworks and
/// section counts on the current revision.
fn control_fields(due_soon: &str) -> String {
    let review_state = date_state("review_schedule.due_on", due_soon);
    [
        "SELECT c.id::text AS id, c.created_by_member_id, c.created_at, c.external_code,
           snapshot.definition, snapshot.revision, snapshot.revised_by_member_id, snapshot.revised_at,
           EXISTS (
               SELECT 1 FROM workspace_members owner
               WHERE owner.workspace_id = c.workspace_id
                 AND owner.member_id = snapshot.definition->>'ownerMemberId'
                 AND ",
        &CONTROL_OWNERS.member_sql("owner"),
        "
           ) AS owner_active,
           CASE
               WHEN snapshot.definition ? 'reviewIntervalMonths'
                   THEN (snapshot.definition->>'reviewIntervalMonths')::integer
               WHEN rev_head.is_current
                   THEN c.review_interval_months
               ELSE NULL
           END AS review_interval_months,
           (snapshot.definition ? 'reviewIntervalMonths') AS review_interval_recorded,
           CASE
               WHEN snapshot.definition ? 'previousReviewIntervalMonths'
                   THEN (snapshot.definition->>'previousReviewIntervalMonths')::integer
               ELSE NULL
           END AS previous_review_interval_months,
           (snapshot.definition ? 'previousReviewIntervalMonths') AS previous_review_interval_recorded,
           review_schedule.due_on AS review_due_on,
           CASE WHEN rev_head.is_current AND review_schedule.due_on IS NOT NULL THEN ",
        &review_state,
        " ELSE NULL END AS review_state,
           CASE WHEN current_freshness.freshness IS NOT NULL
                THEN jsonb_build_object('state', current_freshness.freshness, 'date', current_freshness.freshness_on)
                ELSE NULL
           END AS freshness,
           control_health.health AS health,
           current_latest_check.latest_check AS latest_check,
           current_frameworks.frameworks AS frameworks,
           current_frameworks.requirement_refs AS requirement_refs,
           current_section_counts.section_counts AS section_counts, ",
        retirement::retirement_sql!(),
        " AS retirement, ",
        concat!(
            person_sql!("c.workspace_id", "snapshot.definition->>'ownerMemberId'"),
            " AS owner, ",
            person_sql!("c.workspace_id", "snapshot.revised_by_member_id"),
            " AS revised_by, ",
            person_sql!(
                "c.workspace_id",
                "snapshot.definition->>'evidenceAssigneeMemberId'"
            ),
            " AS evidence_assignee"
        ),
    ]
    .concat()
}

/// SQL joins computing the current-revision review schedule, evidence freshness, latest pinned
/// check, mapped active frameworks and live section counts for `c` and `snapshot`. Older revisions
/// skip current-state evaluation and return null/empty.
fn control_derived_joins() -> String {
    let counted = evidence_links::counted_link_join("link", None);
    let freshness = evidence_schedule::freshness_join(
        "c.workspace_id",
        "c.id",
        "snapshot.revision",
        "snapshot.definition",
    );
    let health = health::health_join(
        "c.workspace_id",
        "c.id",
        "snapshot.revision",
        "snapshot.definition",
        "c.retired_at",
        "current_freshness.freshness",
        "current_freshness.freshness_on",
    );
    // OFFSET 0 keeps PostgreSQL from inlining the revision lookup and due-date
    // rule into every field and lateral join that uses them.
    let awaiting = &evidence_requests::REQUEST_AWAITING_SUBMISSION;
    let review_due_on = reviews::review_due_on("c.workspace_id", "c.id", "snapshot.definition");
    let asked = evidence_items::item_asked_sql("item", None);
    format!(
        "CROSS JOIN LATERAL (
             SELECT snapshot.revision = (
                 SELECT COALESCE(max(head.revision), 1)
                 FROM program_control_revisions head
                 WHERE (head.workspace_id, head.control_id) = (c.workspace_id, c.id)
             ) AS is_current
             OFFSET 0
         ) rev_head
         CROSS JOIN LATERAL (
             SELECT CASE WHEN rev_head.is_current
                         THEN {review_due_on}
                         ELSE (snapshot.definition->>'nextReviewOn')::date
                    END AS due_on
             OFFSET 0
         ) review_schedule
         LEFT JOIN LATERAL (
             SELECT freshness.freshness, freshness.freshness_on
             FROM (SELECT TRUE) _only_current
             {freshness}
             WHERE rev_head.is_current
         ) current_freshness ON TRUE
         LEFT JOIN LATERAL (
             SELECT current_health.health
             FROM (SELECT TRUE) _only_current_health
             {health}
             WHERE rev_head.is_current
         ) control_health ON TRUE
         LEFT JOIN LATERAL (
             SELECT jsonb_build_object(
                 'checkId', link.check_id,
                 'checkTitle', link.check_title,
                 'result', counted.result,
                 'checkedAt', counted.checked_at
             ) AS latest_check
             FROM control_evidence_links link
             {counted}
             WHERE rev_head.is_current AND link.removed_at IS NULL
               AND (link.workspace_id, link.control_id, link.control_revision)
                   = (c.workspace_id, c.id, snapshot.revision)
               AND NOT EXISTS (
                   SELECT 1 FROM checks ch_t
                   WHERE (ch_t.workspace_id, ch_t.id) = (link.workspace_id, link.check_id)
                     AND ch_t.tombstoned_at IS NOT NULL
               )
               AND NOT EXISTS (
                   SELECT 1 FROM review_evidence_receipts r_t
                   WHERE (r_t.workspace_id, r_t.check_id, r_t.evidence_revision_digest)
                       = (link.workspace_id, link.check_id, link.evidence_revision_digest)
                     AND r_t.tombstoned_at IS NOT NULL
               )
             ORDER BY counted.checked_at DESC, link.id DESC
             LIMIT 1
         ) current_latest_check ON TRUE
         CROSS JOIN LATERAL (
             SELECT COALESCE(jsonb_agg(
                        jsonb_build_object('id', mapped.id::text, 'name', mapped.name,
                                           'slug', mapped.framework, 'origin', mapped.origin)
                        ORDER BY mapped.name, mapped.id
                    ) FILTER (WHERE mapped.pack_row = 1), '[]'::jsonb) AS frameworks,
                    COALESCE(jsonb_agg(
                        mapped.identifier ORDER BY mapped.name, mapped.id, mapped.position
                    ), '[]'::jsonb) AS requirement_refs,
                    count(*) AS requirement_count
             FROM (
                 SELECT pack.id, pack.name, pack.framework, pack.origin, requirement.identifier, requirement.position,
                        row_number() OVER (PARTITION BY pack.id ORDER BY requirement.position) AS pack_row
                 FROM framework_requirement_mappings mapping
                 JOIN framework_pack_requirements requirement
                   ON (requirement.workspace_id, requirement.id)
                       = (mapping.workspace_id, mapping.requirement_id)
                 JOIN framework_packs pack
                   ON (pack.workspace_id, pack.id)
                       = (requirement.workspace_id, requirement.pack_id)
                 WHERE rev_head.is_current
                   AND (mapping.workspace_id, mapping.control_id) = (c.workspace_id, c.id)
                   AND mapping.unmapped_at IS NULL
                   AND {PACK_ACTIVE}
             ) mapped
         ) current_frameworks
         LEFT JOIN LATERAL (
             SELECT jsonb_build_object(
                 'evidenceItems', (
                     SELECT count(*)
                     FROM control_evidence_items item
                     JOIN LATERAL (
                         SELECT rev.status
                         FROM control_evidence_item_revisions rev
                         WHERE (rev.workspace_id, rev.item_id) = (item.workspace_id, item.id)
                         ORDER BY rev.revision DESC
                         LIMIT 1
                     ) latest_item ON TRUE
                     WHERE (item.workspace_id, item.control_id) = (c.workspace_id, c.id)
                       AND latest_item.status = 'active' AND {asked}
                 ),
                 'openEvidenceRequests', (
                     SELECT count(*)
                     FROM control_evidence_requests request
                     WHERE (request.workspace_id, request.control_id) = (c.workspace_id, c.id)
                       AND {awaiting}
                 ),
                 'frameworkRequirements', current_frameworks.requirement_count,
                 'policies', (
                     SELECT count(*)
                     FROM program_policy_control_links policy_link
                     JOIN program_policies policy
                       ON (policy.workspace_id, policy.id)
                           = (policy_link.workspace_id, policy_link.policy_id)
                     WHERE (policy_link.workspace_id, policy_link.control_id) = (c.workspace_id, c.id)
                       AND policy_link.unlinked_at IS NULL
                       AND policy.retired_at IS NULL
                 ),
                 'scopeEntries', (
                     SELECT count(*)
                     FROM control_scope_links scope_link
                     WHERE (scope_link.workspace_id, scope_link.control_id, scope_link.control_revision)
                           = (c.workspace_id, c.id, snapshot.revision)
                 ),
                 'reviews', (
                     SELECT count(*)
                     FROM program_control_reviews review
                     WHERE (review.workspace_id, review.control_id) = (c.workspace_id, c.id)
                 ),
                 'activityEvents', (
                     SELECT count(*)
                     FROM access_events event
                     WHERE (event.workspace_id, event.control_id) = (c.workspace_id, c.id)
                 )
             ) AS section_counts
             WHERE rev_head.is_current
         ) current_section_counts ON TRUE"
    )
}

fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> Option<i32> {
    window.map(|Extension(window)| i32::from(window.days()))
}

pub const ORIGINAL_DEFINITION: &str = "jsonb_build_object(
    'title', c.title, 'objective', c.objective, 'scope', c.scope, 'ownerMemberId', c.owner_member_id,
    'applicability', c.applicability, 'applicabilityRationale', c.applicability_rationale,
    'nextReviewOn', c.next_review_on,
    'evidenceCadence', c.evidence_cadence, 'evidenceInterval', c.evidence_interval,
    'evidenceGraceDays', c.evidence_grace_days, 'evidenceAssigneeMemberId', c.evidence_assignee_member_id,
    'automatedRule', c.automated_rule, 'reviewIntervalMonths', c.review_interval_months
)";

pub const LATEST_CONTROL_REVISION: &str = "LEFT JOIN LATERAL (
             SELECT definition, revision, revised_by_member_id, revised_at
             FROM program_control_revisions r
             WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE";

/// SQL: today's calendar day in UTC on the database clock.
pub const TODAY_UTC: &str = "(statement_timestamp() AT TIME ZONE 'UTC')::date";

/// SQL: whether `owner_member_id` is a member of the workspace (`$1`) whom `admits` admits.
pub fn member_admitted(admits: Admits) -> String {
    format!(
        "EXISTS (
    SELECT 1 FROM workspace_members member
    WHERE member.workspace_id=$1 AND member.member_id=owner_member_id AND {}
)",
        admits.member_sql("member")
    )
}

/// SQL: whether `owner_member_id` is a current operator of the workspace (`$1`).
pub const OPERATOR_MEMBER: &str = "EXISTS (
    SELECT 1 FROM workspace_members member
    WHERE member.workspace_id=$1 AND member.member_id=owner_member_id AND member.role='operator'
)";

/// Seconds east of UTC of the largest offset in use, UTC+14. The calendar date there is the
/// latest one that has begun anywhere; a later date has not started for anyone yet.
pub(crate) const LATEST_UTC_OFFSET_SECONDS: i32 = 14 * 60 * 60;

/// SQL predicate: a due or review date that is before today in UTC. Every overdue list
/// uses this one definition so the same record is overdue everywhere.
///
/// `date` is a column or SQL expression the caller writes, never a value from a request; values
/// always travel as bind parameters. It stays `&str` rather than `&'static str` (as the Trust
/// Center's `listed_subprocessor_condition` takes) because some callers compose the expression
/// from other SQL fragments first, such as the vendor review and certificate states.
pub fn date_overdue(date: &str) -> String {
    format!("{date} < {TODAY_UTC}")
}

/// SQL: the time state of dated work, for a `date` that is not null: `overdue` before today in
/// UTC, `due_soon` within the due-soon window (`window`, a nullable whole number of days; without
/// a window nothing is due soon), otherwise `upcoming`. A control reports the state of its next
/// review by this rule; `work_date_state` sets the day's work apart.
fn date_state(date: &str, window: &str) -> String {
    format!(
        "CASE WHEN {overdue} THEN 'overdue'
              WHEN {window} IS NOT NULL AND {date} <= {TODAY_UTC} + {window} THEN 'due_soon'
              ELSE 'upcoming' END",
        overdue = date_overdue(date)
    )
}

/// SQL: the time state of dated work as My work groups it and the controls register filters it:
/// `date_state`, except that a `date` that is today in UTC is `due_today` whatever the window.
pub fn work_date_state(date: &str, window: &str) -> String {
    format!(
        "CASE WHEN {date} = {TODAY_UTC} THEN 'due_today' ELSE {} END",
        date_state(date, window)
    )
}

/// The time state of a control's next review, as the controls register reports it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ReviewState {
    Overdue,
    DueSoon,
    Upcoming,
}

/// The time state the register filters a control's next review by, as My work groups reviews: a review due today is `due_today` whatever the due-soon window, so `due_soon` and `upcoming` leave it out.
#[derive(Clone, Copy, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum ReviewFilter {
    Overdue,
    DueToday,
    DueSoon,
    Upcoming,
}

impl ReviewFilter {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Overdue => "overdue",
            Self::DueToday => "due_today",
            Self::DueSoon => "due_soon",
            Self::Upcoming => "upcoming",
        }
    }
}

/// SQL: one row per active (non-retired) control in the workspace (`$1`) with its current revision
/// number and definition, falling back to the original definition before the first revision.
pub fn current_control_definitions() -> String {
    format!(
        "SELECT c.id,COALESCE(latest.revision,1) AS revision,
                COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id=$1 AND c.retired_at IS NULL"
    )
}

/// SQL: one row per control in the workspace (`$1`), including retired controls, with its current
/// revision number and definition. Used for per-control ownership/reviewer lookups where retired
/// records stay readable.
pub fn current_control_definitions_including_retired() -> String {
    format!(
        "SELECT c.id,COALESCE(latest.revision,1) AS revision,
                COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id=$1"
    )
}

/// SQL predicate: manual evidence is recorded on the given control revision.
fn manual_evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM control_manual_evidence manual
            WHERE (manual.workspace_id,manual.control_id,manual.control_revision)=({workspace},{control},{revision})
         )"
    )
}

/// SQL predicate: a check receipt that is evidence ([`evidence_links::link_is_evidence`]) is pinned
/// to the given control revision.
fn check_evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    let is_evidence = evidence_links::link_is_evidence("check_link", None);
    format!(
        "EXISTS (
            SELECT 1 FROM control_evidence_links check_link
            WHERE (check_link.workspace_id,check_link.control_id,check_link.control_revision)=({workspace},{control},{revision})
              AND check_link.removed_at IS NULL AND {is_evidence}
         )"
    )
}

/// SQL predicate: a passing restore-drill record is attached to the given control revision.
fn restore_drill_evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM control_restore_drill_links drill_link
            JOIN restore_drills drill
              ON (drill.workspace_id,drill.id)=(drill_link.workspace_id,drill_link.restore_drill_id)
            WHERE (drill_link.workspace_id,drill_link.control_id,drill_link.control_revision)=({workspace},{control},{revision})
              AND drill.verify_recovery_passed
         )"
    )
}

// A reason for non-applicability stays pinned for review but cannot cover a period
// or make a control current, and neither can a version whose file retention or an erasure
// deleted. Later versions of the same document are independent.
const APPLICABLE_PIN: &str = "NOT EXISTS (
    SELECT 1 FROM evidence_forms ef
    WHERE (ef.workspace_id,ef.document_id,ef.document_version)
        = (pin.workspace_id,pin.document_id,pin.document_version)
      AND ef.not_applicable
) AND NOT EXISTS (
    SELECT 1 FROM evidence_document_versions deleted
    WHERE (deleted.workspace_id,deleted.document_id,deleted.version)
        = (pin.workspace_id,pin.document_id,pin.document_version)
      AND deleted.tombstoned_at IS NOT NULL
)";

/// SQL predicate: the document pin or linked check `link` still stood at `before` (a `timestamptz`
/// expression; a null value is now). Evidence taken off a control stops counting from then on, and
/// what an earlier day reads keeps it.
pub(crate) fn standing_link(link: &str, before: Option<&str>) -> String {
    before.map_or_else(
        || format!("{link}.removed_at IS NULL"),
        |before| format!("({link}.removed_at IS NULL OR {link}.removed_at>={before})"),
    )
}

/// SQL predicate: an applicable document version is pinned to the given control revision.
fn document_pin_evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM control_document_pins pin
            WHERE (pin.workspace_id,pin.control_id,pin.control_revision)=({workspace},{control},{revision})
              AND pin.removed_at IS NULL AND {APPLICABLE_PIN}
         )"
    )
}

/// SQL predicate: the given control revision has manual, pinned check, passing restore-drill or pinned document evidence.
fn evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "({} OR {} OR {} OR {})",
        manual_evidence_on(workspace, control, revision),
        check_evidence_on(workspace, control, revision),
        restore_drill_evidence_on(workspace, control, revision),
        document_pin_evidence_on(workspace, control, revision)
    )
}

pub mod applicability_statements;
pub mod audit_request_lists;
pub mod document_pins;
pub mod document_uses;
pub mod evidence_items;
pub mod evidence_links;
pub mod evidence_requests;
pub mod evidence_schedule;
pub mod export;
pub mod framework_references;
pub mod handover;
pub mod health;
pub mod isms_objectives;
pub mod iso27001_soa;
pub mod manual_evidence;
pub mod own_tests;
pub mod policies;
pub mod policy_templates;
pub mod program_profile;
pub mod program_risks;
pub mod program_scope;
pub mod prowler;
pub mod readiness;
pub mod required_documents;
pub mod responsibilities;
pub mod retirement;
pub mod reviews;
pub mod revisions;
pub mod scope_links;
pub mod starter_controls;
pub mod starter_risks;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "control_applicability", rename_all = "snake_case")]
pub(crate) enum Applicability {
    Applicable,
    Excluded,
}

impl Applicability {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Applicable => "applicable",
            Self::Excluded => "excluded",
        }
    }
}

/// Order of the controls register page.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlSort {
    /// Newest controls first (by control ID descending).
    #[default]
    Newest,
    /// Control title A to Z (case-insensitive), then newest ID first.
    TitleAsc,
    /// Control title Z to A (case-insensitive), then newest ID first.
    TitleDesc,
    /// Soonest next review date first (controls without a review date last), then title and ID.
    NextReviewAsc,
    /// Latest next review date first (controls without a review date last), then title and ID.
    NextReviewDesc,
}

impl ControlSort {
    const fn inner_order_sql(self) -> &'static str {
        match self {
            Self::Newest => "c.id DESC",
            Self::TitleAsc => {
                "lower(current_def.definition->>'title') ASC, current_def.definition->>'title' ASC, c.id DESC"
            }
            Self::TitleDesc => {
                "lower(current_def.definition->>'title') DESC, current_def.definition->>'title' DESC, c.id DESC"
            }
            Self::NextReviewAsc => {
                "current_review.due_on ASC NULLS LAST, lower(current_def.definition->>'title') ASC, current_def.definition->>'title' ASC, c.id DESC"
            }
            Self::NextReviewDesc => {
                "current_review.due_on DESC NULLS LAST, lower(current_def.definition->>'title') ASC, current_def.definition->>'title' ASC, c.id DESC"
            }
        }
    }

    const fn outer_order_sql(self) -> &'static str {
        match self {
            Self::Newest => "c.id DESC",
            Self::TitleAsc => {
                "lower(snapshot.definition->>'title') ASC, snapshot.definition->>'title' ASC, c.id DESC"
            }
            Self::TitleDesc => {
                "lower(snapshot.definition->>'title') DESC, snapshot.definition->>'title' DESC, c.id DESC"
            }
            Self::NextReviewAsc => {
                "review_schedule.due_on ASC NULLS LAST, lower(snapshot.definition->>'title') ASC, snapshot.definition->>'title' ASC, c.id DESC"
            }
            Self::NextReviewDesc => {
                "review_schedule.due_on DESC NULLS LAST, lower(snapshot.definition->>'title') ASC, snapshot.definition->>'title' ASC, c.id DESC"
            }
        }
    }
}

#[derive(Clone, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ControlDefinition {
    #[schema(max_length = 160)]
    title: String,
    #[schema(max_length = 2000)]
    objective: String,
    #[schema(max_length = 2000)]
    scope: String,
    owner_member_id: String,
    #[serde(deserialize_with = "applicability")]
    applicability: Applicability,
    #[schema(max_length = 2000)]
    applicability_rationale: Option<String>,
    #[serde(deserialize_with = "next_review_on")]
    next_review_on: NaiveDate,
    #[serde(flatten)]
    evidence: evidence_schedule::EvidenceSchedule,
}

open_compliance_core::named_fields! {
    applicability: Applicability = "applicability",
    next_review_on: NaiveDate = "nextReviewOn",
}

impl ControlDefinition {
    fn normalize(&mut self) -> Result<(), AppError> {
        self.title = text(&self.title, TITLE_MAX).in_field("title")?;
        self.objective = text(&self.objective, TEXT_MAX).in_field("objective")?;
        self.scope = text(&self.scope, TEXT_MAX).in_field("scope")?;
        self.applicability_rationale = self
            .applicability_rationale
            .as_deref()
            .filter(|reason| !reason.trim().is_empty())
            .map(|reason| text(reason, TEXT_MAX))
            .transpose()
            .in_field("applicabilityRationale")?;
        if self.applicability == Applicability::Excluded && self.applicability_rationale.is_none() {
            return Err(invalid_code(ErrorCode::ExclusionRationaleRequired));
        }
        if !valid_id(&self.owner_member_id) {
            return Err(invalid_field("ownerMemberId"));
        }
        if !(1..=9999).contains(&self.next_review_on.year()) {
            return Err(invalid_field("nextReviewOn"));
        }
        self.evidence.normalize()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ControlWriteInput {
    workspace_id: String,
    member_id: String,
    request_id: String,
    #[serde(flatten)]
    definition: ControlDefinition,
}

impl ControlWriteInput {
    fn validate(&mut self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        self.definition.normalize()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateControl {
    #[serde(flatten)]
    input: ControlWriteInput,
    /// Optional recurring review cadence in months for this control.
    #[serde(default)]
    review_interval_months: Option<i32>,
}

impl CreateControl {
    fn validate(&mut self, member: &Member) -> Result<(), AppError> {
        if self.review_interval_months.is_some_and(|months| months < 1) {
            return Err(invalid_field("reviewIntervalMonths"));
        }
        self.input.validate(member)
    }
}

/// An active framework pack mapped to a control or offered by the controls register filter.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlFramework {
    pub id: String,
    pub name: String,
    /// The pack's framework identifier and origin: the parts of a framework shipped in parts
    /// (SOC 2) are shown as one framework.
    pub slug: String,
    pub origin: Origin,
}

/// The newest non-tombstoned check receipt pinned to a control's current revision, with the result
/// it counts with: a pass that a later failure replaced reads failed, at that failure's time.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlLatestCheck {
    pub check_id: String,
    pub check_title: String,
    pub result: CheckStatus,
    pub checked_at: DateTime<Utc>,
}

/// Live section counts for a control's current revision.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlSectionCounts {
    /// Active evidence items defined for this control.
    pub evidence_items: i64,
    /// Open or returned evidence requests awaiting submission on this control.
    pub open_evidence_requests: i64,
    /// Active framework requirements mapped to this control.
    pub framework_requirements: i64,
    /// Current policies linked to this control.
    pub policies: i64,
    /// Scope entries linked to the current revision of this control.
    pub scope_entries: i64,
    /// Recorded control reviews for this control.
    pub reviews: i64,
    /// Activity events recorded for this control.
    pub activity_events: i64,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Control {
    id: String,
    /// Optional external control code preserved from a platform migration.
    #[serde(skip_serializing_if = "Option::is_none")]
    external_code: Option<String>,
    #[serde(flatten)]
    #[sqlx(json)]
    definition: ControlDefinition,
    created_by_member_id: String,
    created_at: DateTime<Utc>,
    revision: i32,
    revised_by_member_id: String,
    revised_at: DateTime<Utc>,
    /// The member who recorded this revision.
    #[sqlx(json)]
    revised_by: PersonRef,
    /// Whether the owner may still own controls: an operator of this workspace.
    owner_active: bool,
    /// The owner by display name.
    #[sqlx(json)]
    owner: PersonRef,
    /// The evidence assignee by display name, when the control names one.
    #[sqlx(json(nullable))]
    evidence_assignee: Option<PersonRef>,
    /// Months between reviews recorded on this revision; null when the control has none or on an
    /// older legacy revision written before review intervals were stored in each revision.
    review_interval_months: Option<i32>,
    #[serde(skip)]
    review_interval_recorded: bool,
    #[serde(skip)]
    previous_review_interval_months: Option<i32>,
    #[serde(skip)]
    previous_review_interval_recorded: bool,
    /// UTC day the next review is due: with a review interval, the latest review's day plus the
    /// interval; otherwise the day the latest review set, or the next review date the definition
    /// stores. Null when the latest review left the date empty: the control has no next review. An
    /// older revision shows the next review date it recorded.
    review_due_on: Option<NaiveDate>,
    /// Server-computed time state of the next review on the current revision, by the rule My work
    /// uses; null when the control has no next review or on an older revision.
    review_state: Option<ReviewState>,
    /// How recent the evidence on the current revision is under the control's schedule; null on an
    /// older revision.
    #[sqlx(json(nullable))]
    freshness: Option<evidence_schedule::Freshness>,
    /// Server-computed control health on the current revision combining freshness, linked check
    /// outcomes, required evidence items, source connector status, and open review remediation;
    /// null on an older revision.
    #[sqlx(json(nullable))]
    health: Option<health::ControlHealth>,
    /// Retirement details once the control has been retired; null while active.
    #[sqlx(json(nullable))]
    retirement: Option<retirement::ControlRetirement>,
    /// Newest non-tombstoned check receipt pinned to the current revision; null when none or on an
    /// older revision.
    #[sqlx(json(nullable))]
    latest_check: Option<ControlLatestCheck>,
    /// Active framework packs mapped to the current revision; empty on older revisions.
    #[sqlx(json)]
    #[schema(required = false)]
    frameworks: Vec<ControlFramework>,
    /// Identifiers of the active framework requirements mapped to the current revision, ordered by
    /// framework then requirement position (`CC6.1`); empty on older revisions.
    #[sqlx(json)]
    #[schema(required = false)]
    requirement_refs: Vec<String>,
    /// Live section counts for the current revision; null on older revisions.
    #[sqlx(json(nullable))]
    section_counts: Option<ControlSectionCounts>,
}

#[derive(Serialize, ToSchema)]
pub struct ControlResponse {
    access: Member,
    control: Control,
}

#[derive(Deserialize)]
pub struct ControlQuery {
    pub before: Option<String>,
}

/// Most records one page of the controls or risks list may hold. Both registers read their whole list, to group it by
/// health or to draw the matrix, and pages of [`PAGE_SIZE`] made that 50 requests for 1,500 records.
const LARGEST_PAGE: usize = 300;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlListQuery {
    before: Option<String>,
    q: Option<String>,
    applicability: Option<Applicability>,
    evidence_cadence: Option<evidence_schedule::CadenceFilter>,
    freshness: Option<evidence_schedule::FreshnessState>,
    framework: Option<String>,
    owner: Option<String>,
    review: Option<ReviewFilter>,
    sort: Option<ControlSort>,
    page: Option<String>,
    page_size: Option<usize>,
    include_retired: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlPage {
    access: Member,
    controls: Vec<Control>,
    #[schema(required = true)]
    next_before: Option<String>,
    /// Whether another page follows under the active filters and sort.
    has_more: bool,
    /// Total number of controls matching the active filters across all pages.
    total_count: i64,
    /// Distinct owners of controls in this workspace, sorted by display name then ID, for the
    /// owner filter.
    owners: Vec<PersonRef>,
    /// Active frameworks in this workspace, sorted by name then ID, for the framework filter.
    frameworks: Vec<ControlFramework>,
}

#[utoipa::path(
    get, path = "/api/controls", operation_id = "listControls",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page (default newest order only; cannot be combined with page)"),
        ("q" = Option<String>, Query, description = "Text the control title, objective or scope contains, ignoring case; at most 160 characters"),
        ("applicability" = inline(Option<Applicability>), Query, description = "Only controls whose current definition has this applicability"),
        ("evidenceCadence" = inline(Option<evidence_schedule::CadenceFilter>), Query, description = "Only controls whose current definition has this evidence type; not_set for controls without one"),
        ("freshness" = inline(Option<evidence_schedule::FreshnessState>), Query, description = "Only controls whose evidence on the current revision is in this state, the one each control reports as freshness"),
        ("framework" = Option<String>, Query, description = "Only controls mapped to a requirement in this active framework pack ID, or in any active part of the framework it is a part of (SOC 2)"),
        ("owner" = Option<String>, Query, description = "Only controls whose current definition names this owner"),
        ("review" = inline(Option<ReviewFilter>), Query, description = "Only controls whose next review is in this time state, by the rule My work uses"),
        ("sort" = inline(Option<ControlSort>), Query, description = "Order of the page: newest (default), title_asc, title_desc, next_review_asc or next_review_desc"),
        ("page" = Option<String>, Query, description = "1-based page number; cannot be combined with before"),
        ("pageSize" = Option<usize>, Query, minimum = 1, maximum = 300, description = "Controls in one page; 30 when omitted"),
        ("includeRetired" = Option<bool>, Query, description = "Include retired controls; omitted or false returns active controls only")
    ),
    responses(
        (status = 200, description = "Current definitions for up to pageSize controls in the active operator workspace, ordered by sort (newest first by default)", body = ControlPage),
        (status = 400, description = "Invalid page cursor, search, applicability, evidence type, evidence state, framework, owner, review state, sort, page or page size", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Controls unavailable in this scope", body = ApiError),
        (status = 500, description = "Controls could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<ControlListQuery>, QueryRejection>,
) -> Result<Json<ControlPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let page_size = query.page_size.unwrap_or(PAGE_SIZE);
    if !(1..=LARGEST_PAGE).contains(&page_size) {
        return Err(invalid());
    }
    let page = read_page(&mut tx, member, &query, due_soon_days(window), page_size).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page))
}

/// The list under `query`, `page_size` controls at a time.
async fn read_page(
    tx: &mut PgConnection,
    member: Member,
    query: &ControlListQuery,
    due_soon: Option<i32>,
    page_size: usize,
) -> Result<ControlPage, AppError> {
    let sort = query.sort.unwrap_or_default();
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let page = query.page.as_deref().map(positive_id).transpose()?;
    let framework = query.framework.as_deref().map(positive_id).transpose()?;
    if before.is_some() && (page.is_some() || sort != ControlSort::Newest) {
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
    if search.is_some_and(|value| value.contains('\0') || value.chars().count() > TITLE_MAX) {
        return Err(invalid());
    }
    if query.owner.as_deref().is_some_and(|owner| !valid_id(owner)) {
        return Err(invalid());
    }
    let cadence_filter = query
        .evidence_cadence
        .map(evidence_schedule::CadenceFilter::as_str);
    let review_filter = query.review.map(ReviewFilter::as_str);
    let applicability_filter = query.applicability.map(Applicability::as_str);
    let freshness_filter = query
        .freshness
        .map(evidence_schedule::FreshnessState::as_str);
    let cadence = evidence_schedule::cadence_of("current_def.definition");
    let filter_from = format!(
        "FROM program_controls c
         LEFT JOIN LATERAL (
             SELECT r.definition, r.revision, r.revised_by_member_id, r.revised_at FROM program_control_revisions r
             WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
             ORDER BY r.revision DESC LIMIT 1
         ) head ON TRUE
         CROSS JOIN LATERAL (
             SELECT COALESCE(head.definition, {ORIGINAL_DEFINITION}) AS definition
         ) current_def
         CROSS JOIN LATERAL (
             SELECT {review_due_on} AS due_on
         ) current_review",
        review_due_on = reviews::review_due_on("c.workspace_id", "c.id", "current_def.definition"),
    );
    let evidence_state_sql = |param: &str| {
        if query.freshness.is_some() {
            let freshness = evidence_schedule::freshness_join(
                "c.workspace_id",
                "c.id",
                "COALESCE(head.revision, 1)",
                "current_def.definition",
            );
            format!(
                "{param}::text = (SELECT freshness.freshness FROM (SELECT TRUE) _only_filtered {freshness})"
            )
        } else {
            format!("{param}::text IS NULL")
        }
    };
    let framework_filter_sql = |param: &str| {
        format!(
            "({param}::bigint IS NULL OR EXISTS (
                 SELECT 1
                 FROM framework_requirement_mappings mapping
                 JOIN framework_pack_requirements requirement
                   ON (requirement.workspace_id, requirement.id)
                       = (mapping.workspace_id, mapping.requirement_id)
                 JOIN framework_packs pack
                   ON (pack.workspace_id, pack.id)
                       = (requirement.workspace_id, requirement.pack_id)
                 WHERE (mapping.workspace_id, mapping.control_id) = (c.workspace_id, c.id)
                   AND mapping.unmapped_at IS NULL
                   AND (pack.id = {param} OR EXISTS (
                        SELECT 1 FROM framework_packs chosen
                        WHERE (chosen.workspace_id, chosen.id) = (pack.workspace_id, {param})
                          AND {same_family}
                   ))
                   AND {PACK_ACTIVE}
             ))",
            same_family = same_family_sql("chosen", "pack"),
        )
    };
    let review_state = work_date_state("current_review.due_on", "$7::int");
    let evidence_state = evidence_state_sql("$11");
    let framework_filter = framework_filter_sql("$12");
    let control_fields = control_fields("$7::int");
    let derived_joins = control_derived_joins();
    let inner_order = sort.inner_order_sql();
    let outer_order = sort.outer_order_sql();
    let include_retired = query.include_retired.unwrap_or(false);
    let mut controls = sqlx::query_as::<_, Control>(sqlx::AssertSqlSafe(format!(
        "{control_fields}
         FROM (
             SELECT c.*, head.definition AS head_definition, head.revision AS head_revision,
                    head.revised_by_member_id AS head_author, head.revised_at AS head_time
             {filter_from}
             WHERE c.workspace_id = $1 AND ($2::bigint IS NULL OR c.id < $2)
               AND ($13::boolean OR c.retired_at IS NULL)
               AND ($4::text IS NULL OR {cadence} = $4)
               AND ($5::text IS NULL OR current_def.definition->>'ownerMemberId' = $5)
               AND ($6::text IS NULL OR (current_review.due_on IS NOT NULL AND {review_state} = $6))
               AND ($8::text IS NULL OR current_def.definition->>'applicability' = $8)
               AND ($9::text IS NULL
                    OR strpos(lower(current_def.definition->>'title'), lower($9)) > 0
                    OR strpos(lower(current_def.definition->>'objective'), lower($9)) > 0
                    OR strpos(lower(current_def.definition->>'scope'), lower($9)) > 0)
               AND {evidence_state}
               AND {framework_filter}
             ORDER BY {inner_order}
             LIMIT $3 OFFSET $10
         ) c
         CROSS JOIN LATERAL (
             SELECT COALESCE(c.head_definition, {ORIGINAL_DEFINITION}) AS definition,
                    COALESCE(c.head_revision, 1) AS revision,
                    COALESCE(c.head_author, c.created_by_member_id) AS revised_by_member_id,
                    COALESCE(c.head_time, c.created_at) AS revised_at
             OFFSET 0
         ) snapshot
         {derived_joins}
         ORDER BY {outer_order}"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((page_size + 1) as i64)
    .bind(cadence_filter)
    .bind(query.owner.as_deref())
    .bind(review_filter)
    .bind(due_soon)
    .bind(applicability_filter)
    .bind(search)
    .bind(offset)
    .bind(freshness_filter)
    .bind(framework)
    .bind(include_retired)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let has_more = controls.len() > page_size;
    if has_more {
        controls.truncate(page_size);
    }
    let next_before = (has_more && sort == ControlSort::Newest)
        .then(|| controls.last().map(|control| control.id.clone()))
        .flatten();
    let count_review_state = work_date_state("current_review.due_on", "$5::int");
    let count_evidence_state = evidence_state_sql("$8");
    let count_framework_filter = framework_filter_sql("$9");
    let total_count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) {filter_from}
         WHERE c.workspace_id = $1
           AND ($10::boolean OR c.retired_at IS NULL)
           AND ($2::text IS NULL OR {cadence} = $2)
           AND ($3::text IS NULL OR current_def.definition->>'ownerMemberId' = $3)
           AND ($4::text IS NULL OR (current_review.due_on IS NOT NULL AND {count_review_state} = $4))
           AND ($6::text IS NULL OR current_def.definition->>'applicability' = $6)
           AND ($7::text IS NULL
                OR strpos(lower(current_def.definition->>'title'), lower($7)) > 0
                OR strpos(lower(current_def.definition->>'objective'), lower($7)) > 0
                OR strpos(lower(current_def.definition->>'scope'), lower($7)) > 0)
           AND {count_evidence_state}
           AND {count_framework_filter}"
    )))
    .bind(&member.workspace_id)
    .bind(cadence_filter)
    .bind(query.owner.as_deref())
    .bind(review_filter)
    .bind(due_soon)
    .bind(applicability_filter)
    .bind(search)
    .bind(freshness_filter)
    .bind(framework)
    .bind(include_retired)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let owners = sqlx::query_scalar::<_, DbJson<PersonRef>>(sqlx::AssertSqlSafe(format!(
        "SELECT person FROM (
             SELECT {owner} AS person
             FROM (
                 SELECT DISTINCT COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id) AS owner_member_id
                 FROM program_controls c
                 {LATEST_CONTROL_REVISION}
                 WHERE c.workspace_id = $1 AND ($2::boolean OR c.retired_at IS NULL)
             ) held
         ) named
         ORDER BY lower(named.person->>'displayName') ASC, named.person->>'id' ASC",
        owner = person_json("$1", "held.owner_member_id"),
    )))
    .bind(&member.workspace_id)
    .bind(include_retired)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|DbJson(person)| person)
    .collect();
    let frameworks =
        sqlx::query_as::<_, (String, String, String, Origin)>(sqlx::AssertSqlSafe(format!(
            "SELECT pack.id::text, pack.name, pack.framework, pack.origin
         FROM framework_packs pack
         WHERE pack.workspace_id = $1 AND {PACK_ACTIVE}
         ORDER BY pack.name ASC, pack.id ASC"
        )))
        .bind(&member.workspace_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|(id, name, slug, origin)| ControlFramework {
            id,
            name,
            slug,
            origin,
        })
        .collect();
    Ok(ControlPage {
        access: member,
        controls,
        next_before,
        has_more,
        total_count,
        owners,
        frameworks,
    })
}

#[utoipa::path(
    post, path = "/api/controls", operation_id = "createControl",
    request_body = CreateControl,
    responses(
        (status = 200, description = "Original control definition for the exact request", body = ControlResponse),
        (status = 201, description = "Control definition recorded", body = ControlResponse),
        (status = 400, description = "Invalid definition or excluded applicability has no rationale", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Controls or the requested operator owner are unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different definition", body = ApiError),
        (status = 500, description = "Control definition could not be recorded", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<CreateControl>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let due_soon = due_soon_days(window);
    let Json(mut payload) = payload.map_err(refused_body)?;
    payload.validate(&member)?;
    if let Some(months) = payload.review_interval_months {
        let max: i32 = sqlx::query_scalar("SELECT program_control_review_interval_max()")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        if months > max {
            return Err(invalid_code(ErrorCode::ReviewIntervalTooLong));
        }
    }
    let input = &payload.input;
    if let Some(control) = by_request(&mut tx, &member, &input.request_id, due_soon).await? {
        if control.review_interval_months != payload.review_interval_months {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        return finish_write(tx, member, control, &input.definition, StatusCode::OK).await;
    }

    let definition = &input.definition;
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &definition.owner_member_id,
        &CONTROL_OWNERS,
    )
    .await?;
    let created = insert_control(
        &mut tx,
        &member,
        definition,
        &input.request_id,
        payload.review_interval_months,
    )
    .await?;
    let status = if let Some(id) = created {
        record_activity(&mut tx, &member, id, 1, ControlActivity::Created).await?;
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let control = by_request(&mut tx, &member, &input.request_id, due_soon)
        .await?
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    if status == StatusCode::OK && control.review_interval_months != payload.review_interval_months
    {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    finish_write(tx, member, control, definition, status).await
}

/// Records a control at revision 1, with the review interval a starter control declares (none for
/// a control made by hand). Returns None when the member already used the request ID.
async fn insert_control(
    connection: &mut PgConnection,
    member: &Member,
    definition: &ControlDefinition,
    request_id: &str,
    review_interval_months: Option<i32>,
) -> Result<Option<i64>, AppError> {
    definition
        .evidence
        .require_assignee(&mut *connection, &member.workspace_id)
        .await?;
    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability,
             applicability_rationale, next_review_on, created_by_member_id, request_id,
             evidence_cadence, evidence_interval, evidence_grace_days, evidence_assignee_member_id,
             automated_rule, review_interval_months)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&definition.title)
    .bind(&definition.objective)
    .bind(&definition.scope)
    .bind(&definition.owner_member_id)
    .bind(definition.applicability)
    .bind(&definition.applicability_rationale)
    .bind(definition.next_review_on)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(definition.evidence.cadence())
    .bind(definition.evidence.interval())
    .bind(definition.evidence.grace_days())
    .bind(definition.evidence.assignee())
    .bind(definition.evidence.automated_rule())
    .bind(review_interval_months)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    if let Some(id) = created {
        revisions::tell_owner(connection, member, id, definition)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(created)
}

/// Evidence taken off a control, by the ID its pin or link keeps.
#[derive(Clone, Copy)]
pub(crate) enum RemovedEvidence {
    Document(i64),
    Check(i64),
}

pub(crate) enum ControlActivity {
    Created,
    Revised,
    Retired,
    ScopeUnlinked,
    FrameworkRequirementUnmapped,
    EvidenceAttached,
    /// Evidence was taken off the control; what it was.
    EvidenceRemoved(RemovedEvidence),
    /// An approved policy or statement was unlinked from an evidence item; the link by its ID.
    RecordUnlinked(i64),
    /// A document pinned before the control changed was confirmed to still fit; its pin.
    EvidenceConfirmed(i64),
    ManualEvidenceRecorded,
    EvidenceRequested,
    EvidenceSubmitted,
    EvidenceSubmissionReviewed,
    EvidenceRequestReassigned,
    /// A request's due date changed; the change by its ID.
    EvidenceRequestDueDateChanged(i64),
    /// A review was recorded; the review by its ID.
    Reviewed(i64),
}

pub(crate) async fn record_activity(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    revision: i32,
    activity: ControlActivity,
) -> Result<(), AppError> {
    record_activity_through(connection, member, (control_id, revision), activity, None).await
}

/// Records a control event under `member`, naming the API token when `member`'s token caused it.
async fn record_activity_through(
    connection: &mut PgConnection,
    member: &Member,
    (control_id, revision): (i64, i32),
    activity: ControlActivity,
    api_token_id: Option<i64>,
) -> Result<(), AppError> {
    let kind = match activity {
        ControlActivity::Created => "control_created",
        ControlActivity::Revised => "control_revised",
        ControlActivity::Retired => "control_retired",
        ControlActivity::ScopeUnlinked => "control_scope_unlinked",
        ControlActivity::FrameworkRequirementUnmapped => "framework_requirement_unmapped",
        ControlActivity::EvidenceAttached => "control_evidence_attached",
        ControlActivity::EvidenceRemoved(_) | ControlActivity::RecordUnlinked(_) => {
            "control_evidence_removed"
        }
        ControlActivity::EvidenceConfirmed(_) => "control_evidence_confirmed",
        ControlActivity::ManualEvidenceRecorded => "control_manual_evidence_recorded",
        ControlActivity::EvidenceRequested => "control_evidence_requested",
        ControlActivity::EvidenceSubmitted => "control_evidence_submitted",
        ControlActivity::EvidenceSubmissionReviewed => "control_evidence_submission_reviewed",
        ControlActivity::EvidenceRequestReassigned => "control_evidence_request_reassigned",
        ControlActivity::EvidenceRequestDueDateChanged(_) => {
            "control_evidence_request_due_date_changed"
        }
        ControlActivity::Reviewed(_) => "control_reviewed",
    };
    let item = match activity {
        ControlActivity::EvidenceRequestDueDateChanged(item) | ControlActivity::Reviewed(item) => {
            Some(item.to_string())
        }
        ControlActivity::EvidenceRemoved(RemovedEvidence::Document(pin))
        | ControlActivity::EvidenceConfirmed(pin) => Some(format!("document:{pin}")),
        ControlActivity::EvidenceRemoved(RemovedEvidence::Check(link)) => {
            Some(format!("check:{link}"))
        }
        ControlActivity::RecordUnlinked(link) => Some(format!("record:{link}")),
        _ => None,
    };
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,control_id,control_revision,audit_item_id,
                                    api_token_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(control_id)
    .bind(revision)
    .bind(item)
    .bind(api_token_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn finish_write(
    mut tx: Transaction<'_, Postgres>,
    member: Member,
    control: Control,
    expected: &ControlDefinition,
    status: StatusCode,
) -> Result<(StatusCode, Json<ControlResponse>), AppError> {
    if &control.definition != expected {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    open_compliance_core::route_guard::record_writes::finish(
        &mut tx,
        &control.id,
        control.revision,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ControlResponse {
            access: member,
            control,
        }),
    ))
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    due_soon: Option<i32>,
) -> Result<Option<Control>, AppError> {
    let control_fields = control_fields("$4::int");
    let derived_joins = control_derived_joins();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{control_fields}
         FROM program_controls c
         CROSS JOIN LATERAL (
             SELECT {ORIGINAL_DEFINITION} AS definition, 1 AS revision,
                    c.created_by_member_id AS revised_by_member_id, c.created_at AS revised_at
         ) snapshot
         {derived_joins}
         WHERE c.workspace_id=$1 AND c.created_by_member_id=$2 AND c.request_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(due_soon)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}
