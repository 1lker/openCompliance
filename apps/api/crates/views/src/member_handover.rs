//! A member's owned work and its handover to new owners (IAN-103), for the members who manage
//! members (`ADMINISTER`). Owned work is the controls, open risks, evidence requests waiting for a
//! submission, open remediation tasks, open corrective actions and policies in use a member owns. A
//! handover moves chosen items, a whole group or single items, to new owners in one transaction:
//! each item changes owner the way its own owner change does (a control, risk or corrective action
//! revision that changes only the owner, and also a control's evidence assignee when that was the
//! member, an evidence request reassignment, a remediation task assignment, a policy governance
//! revision) and keeps a handover record (from, to, by, when, reason) in `member_handover_items`,
//! which the item's history reads. An item the new owner may not own, or that is
//! no longer open work of the member, or whose new owner was deactivated meanwhile, is skipped with
//! its reason. A handover may name the membership change it leads to (deactivation or a role
//! change): the change runs in the same transaction, so a refused change moves no work, and it is
//! made only once every chosen item was handed over. What else the member owns, such as vendors and
//! incidents, is only counted: a handover does not move it. A handover is kept with its answer under
//! `(workspace_id, member_id, request_id)` in `member_handovers`, so an exact retry replays the answer
//! and records nothing twice. The members who may take over a kind of work are listed for the same
//! members, one page per search.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Acquire, PgConnection, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    capabilities::{Preset, UNCHANGED_INTERNAL_MEMBER},
    control_register::{
        CONTROL_OWNERS, PAGE_SIZE, current_control_definitions,
        evidence_requests::{
            PINNED_REQUEST_JOINS, REQUEST_AWAITING_SUBMISSION, pinned_request_fields,
            roles::ASSIGNEES,
        },
        policies::governance::hand_over_policy,
    },
    errors::{self, conflict, forbidden, invalid, not_found},
    github_inventory,
    limits::TEXT_MAX,
    members::{example_roster, store, types::MemberError, types::MemberRow, types::valid_presets},
    my_work::{
        WorkKind,
        bulk::{self, ParsedItem},
    },
    needs_attention::open_remediations,
    people::profile_display_name_sql,
    remediation_tasks::REMEDIATION_OWNERS,
    route_guard::{ANY_INTERNAL_MEMBER, Admits},
    valid_id,
    validation::{positive_id, text},
};

/// A kind of work a member owns.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OwnedKind {
    Control,
    Risk,
    EvidenceRequest,
    RemediationTask,
    /// A nonconformity's corrective action, by the nonconformity's ID.
    CorrectiveAction,
    Policy,
}

impl OwnedKind {
    const ALL: [Self; 6] = [
        Self::Control,
        Self::Risk,
        Self::EvidenceRequest,
        Self::RemediationTask,
        Self::CorrectiveAction,
        Self::Policy,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Risk => "risk",
            Self::EvidenceRequest => "evidence_request",
            Self::RemediationTask => "remediation_task",
            Self::CorrectiveAction => "corrective_action",
            Self::Policy => "policy",
        }
    }

    /// The work queue kind whose owner change this kind uses; a policy has none and is locked by
    /// the handover itself.
    const fn work_kind(self) -> Option<WorkKind> {
        match self {
            Self::Control => Some(WorkKind::ControlOwner),
            Self::Risk => Some(WorkKind::RiskOwner),
            Self::EvidenceRequest => Some(WorkKind::EvidenceRequest),
            Self::RemediationTask => Some(WorkKind::RemediationTask),
            Self::CorrectiveAction => Some(WorkKind::CorrectiveAction),
            Self::Policy => None,
        }
    }

    /// Who may own an item of this kind: the rule the item's own owner change applies.
    const fn owners(self) -> Admits {
        match self {
            Self::Control => CONTROL_OWNERS,
            Self::Risk => ANY_INTERNAL_MEMBER,
            Self::EvidenceRequest => ASSIGNEES,
            Self::RemediationTask | Self::CorrectiveAction => REMEDIATION_OWNERS,
            Self::Policy => ANY_INTERNAL_MEMBER,
        }
    }
}

/// A kind of record a member can own that a handover does not move: its owner is changed on its own
/// page. Work whose owner cannot be changed, an incident's follow-up or a management review's
/// action, is not one: once its owner left it waits in the program managers' work queue.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum OtherOwnedKind {
    Vendor,
    ProcessingActivity,
    DataSubjectRequest,
    Incident,
    Vulnerability,
    /// An unfinished action of an open risk's treatment plan.
    RiskTreatmentAction,
    AuditRequest,
    /// A task a member wrote, not one a check or a finding opened.
    Task,
    Asset,
}

/// SQL: how many records of each kind the handover does not move are in use or open and owned by
/// member `$2` of workspace `$1`, as `(kind text, total bigint)`, without the kinds they own none
/// of. An audit request counts while the organization still has to answer it in an engagement that
/// did not end, as it does in the work queue. A vulnerability whose acceptance is in force has a
/// fixed owner until that ends, so it does not count.
const OTHER_OWNED_SQL: &str = "SELECT owned.kind, owned.total FROM (
         SELECT 1 AS place, 'vendor' AS kind, count(*) AS total FROM vendor_current
         WHERE workspace_id = $1 AND owner_member_id = $2 AND status <> 'ended'
         UNION ALL
         SELECT 2, 'processing_activity', count(*) FROM processing_activity_current
         WHERE workspace_id = $1 AND owner_member_id = $2 AND status = 'active'
         UNION ALL
         SELECT 3, 'data_subject_request', count(*) FROM data_subject_requests
         WHERE workspace_id = $1 AND owner_member_id = $2 AND closed_at IS NULL
         UNION ALL
         SELECT 4, 'incident', count(*) FROM incidents
         WHERE workspace_id = $1 AND owner_member_id = $2 AND closed_at IS NULL
         UNION ALL
         SELECT 5, 'vulnerability', count(*) FROM vulnerabilities
         WHERE workspace_id = $1 AND owner_member_id = $2
           AND (status IN ('open', 'in_progress') OR (status = 'accepted'
                AND accepted_expires_on < (statement_timestamp() AT TIME ZONE 'UTC')::date))
         UNION ALL
         SELECT 6, 'risk_treatment_action', count(*) FROM program_risk_treatment_items item
         JOIN program_risks risk ON (risk.workspace_id, risk.id) = (item.workspace_id, item.risk_id)
         WHERE item.workspace_id = $1 AND item.owner_member_id = $2
           AND item.status <> 'completed' AND item.cancelled_at IS NULL AND risk.closed_at IS NULL
         UNION ALL
         SELECT 7, 'audit_request', count(*) FROM audit_engagement_requests request
         JOIN audit_engagements engagement
           ON (engagement.workspace_id, engagement.id) = (request.workspace_id, request.engagement_id)
         WHERE request.workspace_id = $1 AND request.owner_member_id = $2
           AND request.state IN ('open', 'in_review', 'returned')
           AND engagement.revoked_at IS NULL AND engagement.completed_at IS NULL
           AND (engagement.access_ends_on IS NULL
                OR engagement.access_ends_on >= (now() AT TIME ZONE 'UTC')::date)
         UNION ALL
         SELECT 8, 'task', count(*) FROM ad_hoc_tasks
         WHERE workspace_id = $1 AND owner_member_id = $2 AND outcome IS NULL
         UNION ALL
         SELECT 9, 'asset', count(*) FROM assets
         WHERE workspace_id = $1 AND owner_member_id = $2 AND state = 'active'
     ) owned
     WHERE owned.total > 0
     ORDER BY owned.place";

/// SQL: the open items of `kind` that member `$2` of workspace `$1` owns, as
/// `(id bigint, parent_id bigint, title text, detail text)`. Remediation tasks read the GitHub
/// organization rule IDs from `org` and the current GitHub installation from `installation`.
fn owned_sql(kind: OwnedKind, org: &str, installation: &str) -> String {
    match kind {
        OwnedKind::Control => format!(
            "SELECT control.id, NULL::bigint AS parent_id, control.definition->>'title' AS title,
                    NULL::text AS detail
             FROM ({controls}) control
             WHERE control.definition->>'ownerMemberId' = $2",
            controls = current_control_definitions(),
        ),
        OwnedKind::Risk => "SELECT risk.id, NULL::bigint AS parent_id,
                    COALESCE(latest.title, risk.title) AS title, NULL::text AS detail
             FROM program_risks risk
             LEFT JOIN LATERAL (
                 SELECT title, owner_member_id FROM program_risk_revisions revision
                 WHERE (revision.workspace_id, revision.risk_id) = (risk.workspace_id, risk.id)
                 ORDER BY revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE risk.workspace_id = $1 AND risk.closed_at IS NULL
               AND COALESCE(latest.owner_member_id, risk.owner_member_id) = $2"
            .to_owned(),
        OwnedKind::EvidenceRequest => format!(
            "SELECT pinned.id::bigint AS id, pinned.control_id::bigint AS parent_id,
                    pinned.control_title AS title, pinned.prompt AS detail
             FROM (
                 SELECT {fields}
                 FROM control_evidence_requests request
                 {PINNED_REQUEST_JOINS}
                 WHERE request.workspace_id = $1
                   AND request.assignee_member_id = $2
                   AND control.retired_at IS NULL
                   AND {REQUEST_AWAITING_SUBMISSION}
             ) pinned",
            fields = pinned_request_fields(),
        ),
        OwnedKind::RemediationTask => format!(
            "SELECT task.id, NULL::bigint AS parent_id, task.title, task.vendor_name AS detail
             FROM ({tasks}) task
             WHERE task.owner_member_id = $2 AND task.fixed_at IS NULL
               AND task.source_kind <> 'nonconformity'",
            tasks = open_remediations(org, installation),
        ),
        OwnedKind::CorrectiveAction => "SELECT nc.id, NULL::bigint AS parent_id, latest.title,
                    NULL::text AS detail
             FROM nonconformities nc
             JOIN LATERAL (
                 SELECT title, status, owner_member_id FROM nonconformity_revisions revision
                 WHERE (revision.workspace_id, revision.nonconformity_id) = (nc.workspace_id, nc.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE nc.workspace_id = $1 AND latest.status <> 'closed'
               AND latest.owner_member_id = $2"
            .to_owned(),
        OwnedKind::Policy => "SELECT policy.id, NULL::bigint AS parent_id, head.title,
                    NULL::text AS detail
             FROM program_policies policy
             LEFT JOIN LATERAL (
                 SELECT title FROM program_policy_revisions revision
                 WHERE (revision.workspace_id, revision.policy_id) = (policy.workspace_id, policy.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE policy.workspace_id = $1 AND policy.retired_at IS NULL
               AND policy.owner_member_id = $2"
            .to_owned(),
    }
}

/// The GitHub inputs remediation task queries bind.
struct GithubInputs {
    organization_rules: Vec<&'static str>,
    installation: Option<String>,
}

impl GithubInputs {
    fn new(installation: Option<NonZeroU64>) -> Self {
        Self {
            organization_rules: github_inventory::organization_rule_ids(),
            installation: installation.map(|id| id.to_string()),
        }
    }
}

/// One item a member owns.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OwnedWorkItem {
    pub id: String,
    /// The control an evidence request belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub parent_id: Option<String>,
    pub title: String,
    /// What an evidence request asks for, or the vendor of a remediation task.
    #[schema(required = true)]
    pub detail: Option<String>,
}

/// The items of one kind a member owns: how many, whether the member may own this kind (with
/// their current membership, or with the role and presets the request names), and one page.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OwnedWorkGroup {
    pub kind: OwnedKind,
    pub total: i64,
    pub member_may_own: bool,
    pub items: Vec<OwnedWorkItem>,
    #[schema(required = true)]
    pub next_after: Option<String>,
}

/// How many records of a kind that a handover does not move a member owns.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct OtherOwnedWork {
    pub kind: OtherOwnedKind,
    pub total: i64,
}

/// The work a member owns, one group per kind.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OwnedWork {
    pub access: Member,
    pub member_id: String,
    pub groups: Vec<OwnedWorkGroup>,
    /// What else in use or open the member owns that a handover does not move, by kind; only kinds
    /// they own something of. Empty when the request names one kind.
    pub other_work: Vec<OtherOwnedWork>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnedWorkQuery {
    kind: Option<OwnedKind>,
    after: Option<String>,
    /// The role the member would hold after a role change, to tell whether they may still own
    /// each kind.
    #[serde(rename = "role")]
    prospective_role: Option<Role>,
    presets: Option<String>,
}

/// Hands items of a member to a new owner: every open item of `kind` the member owns, or, with
/// `id`, that one item (`parentId` names an evidence request's control). An item assignment wins
/// over its kind's group assignment.
#[derive(Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoverAssignment {
    pub kind: OwnedKind,
    #[serde(default)]
    #[schema(required = false)]
    pub id: Option<String>,
    #[serde(default)]
    #[schema(required = false)]
    pub parent_id: Option<String>,
    pub owner_member_id: String,
}

/// The membership change a handover leads to, made in the handover's transaction once every
/// chosen item was handed over. It is refused for the same reasons as the change's own route, and
/// a refused change moves no work.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemberChangeAfterHandover {
    /// Deactivates the member.
    Deactivate,
    /// Changes the member's role, or an internal member's presets; no presets keep an internal
    /// member's presets.
    ChangeRole {
        role: Role,
        #[serde(default)]
        #[schema(required = false)]
        presets: Vec<Preset>,
    },
}

/// Hands a member's owned work to new owners in one transaction.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberHandover {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    /// Recorded on every item handed over (1 to 2000 characters).
    pub reason: String,
    pub assignments: Vec<HandoverAssignment>,
    /// The deactivation or role change to make once every chosen item was handed over.
    #[serde(default)]
    #[schema(required = false)]
    pub member_change: Option<MemberChangeAfterHandover>,
}

/// Why one item was not handed over.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HandoverSkipReason {
    /// The new owner's role or presets may not own this kind of item.
    OwnerNotAllowed,
    /// The item is no longer open work the member owns.
    NotOwned,
    /// The new owner was deactivated after they were chosen.
    OwnerDeactivated,
}

/// One item handed over to its new owner.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandedOverItem {
    pub kind: OwnedKind,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub parent_id: Option<String>,
    pub owner_member_id: String,
}

/// One item left with its owner, and why.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedHandoverItem {
    pub kind: OwnedKind,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub parent_id: Option<String>,
    pub owner_member_id: String,
    pub reason: HandoverSkipReason,
}

/// What a handover moved and what it left.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberHandoverOutcome {
    pub access: Member,
    pub handed_over: Vec<HandedOverItem>,
    pub skipped: Vec<SkippedHandoverItem>,
    /// The member after the membership change the handover named; null when it named none, or
    /// when an item was skipped and the change was not made.
    #[schema(required = true)]
    pub member: Option<MemberRow>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredHandover {
    handed_over: Vec<HandedOverItem>,
    skipped: Vec<SkippedHandoverItem>,
    #[serde(default)]
    member_changed: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoverOwnersQuery {
    kind: OwnedKind,
    prefix: Option<String>,
    after: Option<String>,
}

/// A member who may take over a kind of work, by display name (empty when the member has not set
/// one), with their role and the contact email that tells two members of the same name apart.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct HandoverOwner {
    member_id: String,
    display_name: String,
    role: Role,
    #[schema(required = true)]
    contact_email: Option<String>,
}

/// One page of the members who may take over a kind of work.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoverOwnerPage {
    access: Member,
    member_ids: Vec<String>,
    /// The same members in the same order, with their display names, roles and contact emails.
    members: Vec<HandoverOwner>,
    #[schema(required = true)]
    next_after: Option<String>,
}

/// A validated handover request: one owner per kind for its group, and owners of single items.
struct Plan {
    groups: BTreeMap<OwnedKind, String>,
    items: BTreeMap<(OwnedKind, i64), (Option<i64>, String)>,
}

impl Plan {
    fn parse(assignments: &[HandoverAssignment], from: &str) -> Result<Self, AppError> {
        if assignments.is_empty() {
            return Err(invalid());
        }
        let mut plan = Self {
            groups: BTreeMap::new(),
            items: BTreeMap::new(),
        };
        for assignment in assignments {
            let owner = &assignment.owner_member_id;
            if !valid_id(owner) || owner == from {
                return Err(invalid());
            }
            let Some(raw_id) = assignment.id.as_deref() else {
                if assignment.parent_id.is_some()
                    || plan.groups.insert(assignment.kind, owner.clone()).is_some()
                {
                    return Err(invalid());
                }
                continue;
            };
            let id = positive_id(raw_id)?;
            let parent = match (assignment.kind, assignment.parent_id.as_deref()) {
                (OwnedKind::EvidenceRequest, Some(raw)) => Some(positive_id(raw)?),
                (OwnedKind::EvidenceRequest, None) | (_, Some(_)) => return Err(invalid()),
                (_, None) => None,
            };
            if plan
                .items
                .insert((assignment.kind, id), (parent, owner.clone()))
                .is_some()
            {
                return Err(invalid());
            }
        }
        Ok(plan)
    }

    fn digest(
        &self,
        from: &str,
        reason: &str,
        change: Option<&MemberChangeAfterHandover>,
    ) -> Result<[u8; 32], AppError> {
        let groups: Vec<(&str, &str)> = self
            .groups
            .iter()
            .map(|(kind, owner)| (kind.as_str(), owner.as_str()))
            .collect();
        let items: Vec<(&str, i64, Option<i64>, &str)> = self
            .items
            .iter()
            .map(|((kind, id), (parent, owner))| (kind.as_str(), *id, *parent, owner.as_str()))
            .collect();
        Ok(Sha256::digest(
            serde_json::to_vec(&(from, reason, groups, items, change)).map_err(|_| invalid())?,
        )
        .into())
    }

    fn owners(&self) -> BTreeSet<&str> {
        self.groups
            .values()
            .chain(self.items.values().map(|(_, owner)| owner))
            .map(String::as_str)
            .collect()
    }
}

/// The role and presets of member `member` of `workspace`: `Some` while active, `None` once
/// deactivated. A member the workspace never had answers `404`.
async fn membership(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<Member>, AppError> {
    let active = sqlx::query_as::<_, Member>(
        "SELECT * FROM effective_workspace_members WHERE workspace_id=$1 AND member_id=$2",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if active.is_none()
        && !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM workspace_member_profiles
             WHERE workspace_id=$1 AND member_id=$2 AND deactivated_at IS NOT NULL)",
        )
        .bind(workspace)
        .bind(member)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(not_found());
    }
    Ok(active)
}

/// The member as they would be with `role` and `presets`, the way a role change keeps presets: a
/// role change that names no presets keeps an operator's presets, and a new operator holds the
/// presets every internal member held before presets existed.
fn prospective(
    workspace: &str,
    member: &str,
    current: Option<&Member>,
    role: Role,
    presets: &[Preset],
) -> Member {
    if let Some(held) = current
        && held.require_role(role).is_ok()
        && (presets.is_empty() || presets == held.presets)
    {
        return held.clone();
    }
    let presets = if role == Role::Operator && presets.is_empty() {
        &UNCHANGED_INTERNAL_MEMBER[..]
    } else {
        presets
    };
    Member::new(workspace, member, role, presets)
}

fn parse_presets(role: Option<Role>, raw: Option<&str>) -> Result<Vec<Preset>, AppError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if role != Some(Role::Operator) {
        return Err(invalid());
    }
    let mut presets = raw
        .split(',')
        .map(|name| {
            serde_json::from_value::<Preset>(serde_json::Value::String(name.to_owned()))
                .map_err(|_| invalid())
        })
        .collect::<Result<Vec<_>, _>>()?;
    presets.sort();
    presets.dedup();
    Ok(presets)
}

async fn owned_total(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    kind: OwnedKind,
    github: &GithubInputs,
) -> Result<i64, AppError> {
    let sql = format!(
        "SELECT count(*) FROM ({}) owned",
        owned_sql(kind, "$3", "$4")
    );
    let query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace)
        .bind(member);
    let query = if kind == OwnedKind::RemediationTask {
        query
            .bind(&github.organization_rules)
            .bind(github.installation.as_deref())
    } else {
        query
    };
    query
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

type OwnedRow = (i64, Option<i64>, Option<String>, Option<String>);

async fn owned_page(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    kind: OwnedKind,
    after: Option<i64>,
    github: &GithubInputs,
) -> Result<Vec<OwnedRow>, AppError> {
    let sql = format!(
        "SELECT owned.id, owned.parent_id, owned.title, owned.detail
         FROM ({}) owned
         WHERE $3::bigint IS NULL OR owned.id > $3
         ORDER BY owned.id
         LIMIT $4",
        owned_sql(kind, "$5", "$6")
    );
    let query = sqlx::query_as::<_, OwnedRow>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace)
        .bind(member)
        .bind(after)
        .bind((PAGE_SIZE + 1) as i64);
    let query = if kind == OwnedKind::RemediationTask {
        query
            .bind(&github.organization_rules)
            .bind(github.installation.as_deref())
    } else {
        query
    };
    query
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Every open item of `kind` the member owns, with an evidence request's control.
async fn owned_ids(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    kind: OwnedKind,
    github: &GithubInputs,
) -> Result<Vec<(i64, Option<i64>)>, AppError> {
    let sql = format!(
        "SELECT owned.id, owned.parent_id FROM ({}) owned ORDER BY owned.id",
        owned_sql(kind, "$3", "$4")
    );
    let query = sqlx::query_as::<_, (i64, Option<i64>)>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace)
        .bind(member);
    let query = if kind == OwnedKind::RemediationTask {
        query
            .bind(&github.organization_rules)
            .bind(github.installation.as_deref())
    } else {
        query
    };
    query
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Whether item `id` (of control `parent` for an evidence request) is still open work of `member`.
async fn still_owned(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    (kind, id, parent): (OwnedKind, i64, Option<i64>),
    github: &GithubInputs,
) -> Result<bool, AppError> {
    let sql = format!(
        "SELECT EXISTS (SELECT 1 FROM ({}) owned
                        WHERE owned.id = $3 AND owned.parent_id IS NOT DISTINCT FROM $4)",
        owned_sql(kind, "$5", "$6")
    );
    let query = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace)
        .bind(member)
        .bind(id)
        .bind(parent);
    let query = if kind == OwnedKind::RemediationTask {
        query
            .bind(&github.organization_rules)
            .bind(github.installation.as_deref())
    } else {
        query
    };
    query
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get, path = "/api/members/{memberId}/owned-work", operation_id = "listMemberOwnedWork",
    params(
        ("memberId" = String, Path, description = "Active or deactivated member of the workspace"),
        ("kind" = Option<OwnedKind>, Query, description = "Only this kind of work; required with after"),
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page of the same kind"),
        ("role" = Option<Role>, Query, description = "Say whether the member may own each kind with this role instead of their current membership"),
        ("presets" = Option<String>, Query, description = "With role=operator: comma-separated presets the member would hold; absent keeps an operator's presets")
    ),
    responses(
        (status = 200, description = "Per kind: how many controls, open risks, evidence requests waiting for a submission, open remediation tasks, open corrective actions and policies in use the member owns, whether the member may own that kind, and up to 30 of them in ID order; and how many other records in use or open, which a handover does not move, the member owns", body = OwnedWork),
        (status = 400, description = "Invalid kind, cursor, role or presets", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only members who manage members may read owned work", body = ApiError),
        (status = 404, description = "Member unavailable in this workspace", body = ApiError),
        (status = 500, description = "Owned work could not be read", body = ApiError)
    )
)]
pub async fn owned_work(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<OwnedWorkQuery>, QueryRejection>,
) -> Result<Json<OwnedWork>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    if !valid_id(&member_id) {
        return Err(not_found());
    }
    let Query(query) = query.map_err(|_| invalid())?;
    let after = match (query.kind, query.after.as_deref()) {
        (_, None) => None,
        (Some(_), Some(raw)) => Some(positive_id(raw)?),
        (None, Some(_)) => return Err(invalid()),
    };
    let presets = parse_presets(query.prospective_role, query.presets.as_deref())?;
    let workspace = actor.workspace_id.clone();
    let current = membership(&mut tx, &workspace, &member_id).await?;
    let holder = match query.prospective_role {
        Some(role) => Some(prospective(
            &workspace,
            &member_id,
            current.as_ref(),
            role,
            &presets,
        )),
        None => current,
    };
    let github = GithubInputs::new(github_inventory::current_installation(&state, &workspace));
    let kinds = match query.kind {
        Some(kind) => vec![kind],
        None => OwnedKind::ALL.to_vec(),
    };
    let mut groups = Vec::with_capacity(kinds.len());
    for kind in kinds {
        let total = owned_total(&mut tx, &workspace, &member_id, kind, &github).await?;
        let mut rows = owned_page(&mut tx, &workspace, &member_id, kind, after, &github).await?;
        let next_after = if rows.len() > PAGE_SIZE {
            rows.truncate(PAGE_SIZE);
            rows.last().map(|(id, ..)| id.to_string())
        } else {
            None
        };
        groups.push(OwnedWorkGroup {
            kind,
            total,
            member_may_own: holder
                .as_ref()
                .is_some_and(|holder| kind.owners().admits(holder)),
            items: rows
                .into_iter()
                .map(|(id, parent, title, detail)| OwnedWorkItem {
                    id: id.to_string(),
                    parent_id: parent.map(|parent| parent.to_string()),
                    title: title.unwrap_or_default(),
                    detail,
                })
                .collect(),
            next_after,
        });
    }
    let other_work = if query.kind.is_none() {
        sqlx::query_as::<_, OtherOwnedWork>(OTHER_OWNED_SQL)
            .bind(&workspace)
            .bind(&member_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        Vec::new()
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OwnedWork {
        access: actor,
        member_id,
        groups,
        other_work,
    }))
}

#[utoipa::path(
    get, path = "/api/members/{memberId}/handover-owners", operation_id = "listHandoverOwners",
    params(
        ("memberId" = String, Path, description = "Active or deactivated member whose work is handed over"),
        ("kind" = OwnedKind, Query, description = "The kind of work the members may own"),
        ("prefix" = Option<String>, Query, description = "Literal prefix of the member ID or, ignoring case, of the display name; up to 64 characters"),
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page of the same kind and prefix")
    ),
    responses(
        (status = 200, description = "Up to 30 active members who may own this kind of work, with their display names, role and contact email, in ascending member ID order; the member whose work is handed over is listed when they may own it", body = HandoverOwnerPage),
        (status = 400, description = "Invalid kind, prefix or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only members who manage members may read who can take over work", body = ApiError),
        (status = 404, description = "Member unavailable in this workspace", body = ApiError),
        (status = 500, description = "Members could not be read", body = ApiError)
    )
)]
pub async fn handover_owners(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<HandoverOwnersQuery>, QueryRejection>,
) -> Result<Json<HandoverOwnerPage>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    if !valid_id(&member_id) {
        return Err(not_found());
    }
    let Query(query) = query.map_err(|_| invalid())?;
    let prefix = query.prefix.as_deref().unwrap_or_default();
    if prefix.chars().count() > 64
        || prefix.chars().any(char::is_control)
        || query.after.as_deref().is_some_and(|id| !valid_id(id))
    {
        return Err(invalid());
    }
    membership(&mut tx, &actor.workspace_id, &member_id).await?;
    let display_name_sql = profile_display_name_sql!("profile");
    let mut members = sqlx::query_as::<_, HandoverOwner>(sqlx::AssertSqlSafe(format!(
        "SELECT member.member_id, COALESCE({display_name_sql}, '') AS display_name, member.role,
                profile.contact_email
         FROM workspace_members member
         LEFT JOIN workspace_member_profiles profile
           ON (profile.workspace_id, profile.member_id) = (member.workspace_id, member.member_id)
         WHERE member.workspace_id = $1 AND {owners}
           AND ($2::text IS NULL OR member.member_id > $2)
           AND (starts_with(member.member_id, $3)
                OR starts_with(lower(COALESCE({display_name_sql}, '')), lower($3)))
         ORDER BY member.member_id LIMIT $4",
        owners = query.kind.owners().member_sql("member"),
    )))
    .bind(&actor.workspace_id)
    .bind(query.after)
    .bind(prefix)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_after = if members.len() > PAGE_SIZE {
        members.truncate(PAGE_SIZE);
        members.last().map(|member| member.member_id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(HandoverOwnerPage {
        access: actor,
        member_ids: members
            .iter()
            .map(|member| member.member_id.clone())
            .collect(),
        members,
        next_after,
    }))
}

/// The answer an earlier handover recorded under `request_id`, if any. It holds a lock on the
/// request until the transaction ends, so a concurrent retry waits for the first attempt. A request
/// ID reused for a different handover is refused.
async fn replay(
    connection: &mut PgConnection,
    actor: &Member,
    request_id: &str,
    digest: &[u8],
) -> Result<Option<StoredHandover>, AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('member-handover'::text, $1::text, $2::text, $3::text)::text, 0))",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let recorded = sqlx::query_as::<_, (Vec<u8>, DbJson<StoredHandover>)>(
        "SELECT request_digest, result FROM member_handovers
         WHERE (workspace_id, member_id, request_id) = ($1, $2, $3)",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    match recorded {
        None => Ok(None),
        Some((saved, DbJson(result))) if saved == digest => Ok(Some(result)),
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
    }
}

/// The new owners: an active member of the workspace, held against deactivation until the
/// transaction ends, or `None` for a member the workspace deactivated. An owner the workspace never
/// had answers `404`.
async fn new_owners(
    connection: &mut PgConnection,
    workspace: &str,
    owners: BTreeSet<&str>,
) -> Result<BTreeMap<String, Option<Member>>, AppError> {
    let mut found = BTreeMap::new();
    for owner in owners {
        let active = sqlx::query_as::<_, Member>(
            "SELECT * FROM effective_workspace_members
             WHERE workspace_id = $1 AND member_id = $2
             FOR SHARE",
        )
        .bind(workspace)
        .bind(owner)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let holder = match active {
            Some(member) => Some(member),
            None => {
                let deactivated = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM workspace_member_profiles
                                    WHERE workspace_id = $1 AND member_id = $2
                                      AND deactivated_at IS NOT NULL)",
                )
                .bind(workspace)
                .bind(owner)
                .fetch_one(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?;
                if !deactivated {
                    return Err(not_found());
                }
                None
            }
        };
        found.insert(owner.to_owned(), holder);
    }
    Ok(found)
}

/// Makes the membership change a handover named, with the change's own preconditions.
async fn change_membership(
    connection: &mut PgConnection,
    actor: &Member,
    member: &str,
    change: &MemberChangeAfterHandover,
) -> Result<(), AppError> {
    match change {
        MemberChangeAfterHandover::Deactivate => {
            store::deactivate(connection, &actor.workspace_id, member, &actor.member_id).await
        }
        MemberChangeAfterHandover::ChangeRole { role, presets } => {
            store::change_role(
                connection,
                &actor.workspace_id,
                member,
                *role,
                presets,
                &actor.member_id,
            )
            .await
        }
    }
    .map_err(Into::into)
}

/// Refuses with `404` an evidence request that control `parent` of the workspace does not hold.
async fn require_request(
    connection: &mut PgConnection,
    workspace: &str,
    parent: i64,
    id: i64,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM control_evidence_requests
         WHERE (workspace_id, control_id, id) = ($1, $2, $3)",
    )
    .bind(workspace)
    .bind(parent)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn record_item(
    connection: &mut PgConnection,
    actor: &Member,
    request_id: &str,
    from: &str,
    reason: &str,
    item: &HandedOverItem,
    (id, parent): (i64, Option<i64>),
    remediation_history_id: Option<i64>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO member_handover_items
             (workspace_id, handed_over_by_member_id, request_id, item_kind, item_id, parent_id,
              from_member_id, to_member_id, reason, remediation_history_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_id)
    .bind(item.kind.as_str())
    .bind(id)
    .bind(parent)
    .bind(from)
    .bind(&item.owner_member_id)
    .bind(reason)
    .bind(remediation_history_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Changes one item's owner from `from` the way the work queue's owner batch does, or a policy's
/// the way its owner change does; `true` when it changed. A control's evidence assignee moves with
/// it when it is `from`.
#[allow(clippy::too_many_arguments)]
async fn change_owner(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Member,
    (kind, id, parent): (OwnedKind, i64, Option<i64>),
    from: &str,
    owner: &str,
    reason: &str,
    item_request_id: &str,
    digest: &[u8],
    installation: Option<NonZeroU64>,
) -> Result<bool, AppError> {
    let skipped = match kind {
        OwnedKind::Control => {
            bulk::assign_control_owner(tx, actor, id, owner, item_request_id, Some(from)).await?
        }
        OwnedKind::Risk => {
            let skipped = bulk::assign_risk_owner(tx, actor, id, owner, item_request_id).await?;
            if skipped.is_none() {
                sqlx::query(
                    "INSERT INTO access_events (workspace_id, member_id, kind, risk_id)
                     VALUES ($1, $2, 'risk_revised', $3)",
                )
                .bind(&actor.workspace_id)
                .bind(&actor.member_id)
                .bind(id)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_input)?;
            }
            skipped
        }
        OwnedKind::EvidenceRequest => {
            let control = parent.ok_or_else(invalid)?;
            bulk::assign_evidence_request_owner(
                tx,
                actor,
                control,
                id,
                owner,
                reason,
                item_request_id,
                digest,
            )
            .await?
        }
        OwnedKind::RemediationTask => {
            bulk::assign_remediation_owner(tx, actor, id, owner, installation).await?
        }
        OwnedKind::CorrectiveAction => {
            bulk::assign_corrective_action_owner(tx, actor, id, owner, item_request_id, digest)
                .await?
        }
        OwnedKind::Policy => {
            return hand_over_policy(tx, actor, id, owner, item_request_id).await;
        }
    };
    Ok(skipped.is_none())
}

/// The remediation task whose history shows an item's owner change, locked until the transaction
/// ends: the task itself, or a corrective action's task.
async fn history_task(
    connection: &mut PgConnection,
    workspace: &str,
    kind: OwnedKind,
    id: i64,
) -> Result<Option<i64>, AppError> {
    let task = match kind {
        OwnedKind::RemediationTask => Some(id),
        OwnedKind::CorrectiveAction => sqlx::query_scalar::<_, Option<i64>>(
            "SELECT remediation_task_id FROM nonconformities WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .flatten(),
        _ => None,
    };
    let Some(task) = task else {
        return Ok(None);
    };
    sqlx::query("SELECT 1 FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(workspace)
        .bind(task)
        .execute(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(Some(task))
}

/// The newest history row of remediation task `task`, or 0.
async fn newest_history_id(
    connection: &mut PgConnection,
    workspace: &str,
    task: i64,
) -> Result<i64, AppError> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(max(id), 0) FROM remediation_task_history
         WHERE workspace_id = $1 AND task_id = $2",
    )
    .bind(workspace)
    .bind(task)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The assignment of task `task` to `owner` by `actor` recorded after history row `after`: with
/// the task locked, the row the handover's owner change wrote.
async fn assignment_history_id(
    connection: &mut PgConnection,
    workspace: &str,
    (task, after): (i64, i64),
    actor: &str,
    owner: &str,
) -> Result<Option<i64>, AppError> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM remediation_task_history
         WHERE workspace_id = $1 AND task_id = $2 AND id > $3 AND kind = 'assigned'
           AND actor_member_id = $4 AND owner_member_id = $5
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(task)
    .bind(after)
    .bind(actor)
    .bind(owner)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Locks policies `ids` of the workspace in the order given; a policy the workspace does not hold
/// answers `404`.
async fn lock_policies(
    connection: &mut PgConnection,
    workspace: &str,
    ids: impl Iterator<Item = i64>,
) -> Result<(), AppError> {
    for id in ids {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM program_policies WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }
    Ok(())
}

/// Locks the departing member's row for the membership change, after every item: the last lock a
/// handover takes. The writers of items lock the item, then its owner's row (`FOR SHARE`), and a
/// member's own write holds their row (`FOR SHARE`, by the guard) before it locks an item. Waiting
/// here while holding items could close a cycle with the second, so a row someone holds answers
/// `409 member_busy` at once, and rolls the handover back, for the drawer to send again.
async fn lock_leaver(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT 1 FROM workspace_members
         WHERE workspace_id = $1 AND member_id = $2
         FOR UPDATE NOWAIT",
    )
    .bind(workspace)
    .bind(member)
    .execute(connection)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database)
            if database.code().as_deref() == Some(LOCK_NOT_AVAILABLE) =>
        {
            conflict(ErrorCode::MemberBusy)
        }
        _ => errors::database_unavailable(error),
    })?;
    Ok(())
}

/// PostgreSQL's SQLSTATE for a `NOWAIT` lock someone else holds.
const LOCK_NOT_AVAILABLE: &str = "55P03";

#[utoipa::path(
    post, path = "/api/members/{memberId}/handover", operation_id = "handOverMemberWork",
    params(("memberId" = String, Path, description = "Active or deactivated member whose work is handed over")),
    request_body = MemberHandover,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = MemberHandoverOutcome),
        (status = 201, description = "Each chosen item the member still owns moved to its new owner, with a handover record and the owner change its register records; an item the new owner may not own, that is no longer open work of the member, or whose new owner was deactivated, is listed as skipped. The membership change the request named was made when nothing was skipped", body = MemberHandoverOutcome),
        (status = 400, description = "Invalid reason, request ID, owner, assignment list or membership change, or the member named as their own new owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "The member, an item or a new owner is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused, a record reached the revision limit, the membership change was refused (role unchanged, the workspace would have no administrator, or an example roster member), or another request held the member when the change was due (member_busy: send the same request again); nothing was handed over", body = ApiError),
        (status = 500, description = "The handover could not be recorded", body = ApiError)
    )
)]
pub async fn hand_over(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<MemberHandover>, JsonRejection>,
) -> Result<(StatusCode, Json<MemberHandoverOutcome>), AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    if !valid_id(&member_id) {
        return Err(not_found());
    }
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != actor.workspace_id {
        return Err(not_found());
    }
    if input.member_id != actor.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let reason = text(&input.reason, TEXT_MAX)?;
    let plan = Plan::parse(&input.assignments, &member_id)?;
    let change = match input.member_change {
        Some(MemberChangeAfterHandover::ChangeRole { role, presets }) => {
            Some(MemberChangeAfterHandover::ChangeRole {
                role,
                presets: valid_presets(role, presets)?,
            })
        }
        other => other,
    };
    if change.is_some()
        && example_roster::is_roster_member(&state.access, &actor.workspace_id, &member_id)
    {
        return Err(MemberError::ExampleRosterMember.into());
    }
    let digest = plan.digest(&member_id, &reason, change.as_ref())?;
    if let Some(result) = replay(&mut tx, &actor, &input.request_id, &digest).await? {
        let member = changed_member(&mut tx, &actor, &member_id, &result).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, outcome(actor, result, member)));
    }
    let workspace = actor.workspace_id.clone();
    membership(&mut tx, &workspace, &member_id).await?;
    sqlx::query(
        "INSERT INTO member_handovers
             (workspace_id, member_id, request_id, from_member_id, request_digest, result)
         VALUES ($1, $2, $3, $4, $5, '{}'::jsonb)",
    )
    .bind(&workspace)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(&member_id)
    .bind(digest.as_slice())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let owners = new_owners(&mut tx, &workspace, plan.owners()).await?;
    let installation = github_inventory::current_installation(&state, &workspace);
    let github = GithubInputs::new(installation);
    for ((kind, id), (parent, _)) in &plan.items {
        if let (OwnedKind::EvidenceRequest, Some(parent)) = (kind, parent) {
            require_request(&mut tx, &workspace, *parent, *id).await?;
        }
    }
    let mut items = plan.items.clone();
    for (kind, owner) in &plan.groups {
        for (id, parent) in owned_ids(&mut tx, &workspace, &member_id, *kind, &github).await? {
            items
                .entry((*kind, id))
                .or_insert_with(|| (parent, owner.clone()));
        }
    }
    // Lock order: the workspace and the actor's own row (the guard), the new owners' rows
    // (`FOR SHARE`), the policies, the other items (`lock_targets`), and the departing member's row
    // last (`lock_leaver`). Policies come first because linking a policy to a control locks the
    // policy, then the control; items come before the member because each item's writer locks the
    // item, then its owner's row.
    lock_policies(
        &mut tx,
        &workspace,
        items
            .keys()
            .filter(|(kind, _)| *kind == OwnedKind::Policy)
            .map(|(_, id)| *id),
    )
    .await?;
    let parsed: Vec<ParsedItem> = items
        .iter()
        .filter_map(|((kind, id), (parent, _))| {
            Some(ParsedItem {
                kind: kind.work_kind()?,
                id: *id,
                parent_id: *parent,
            })
        })
        .collect();
    if !parsed.is_empty() {
        bulk::lock_targets(&mut tx, &actor, &parsed, installation).await?;
    }
    let mut result = StoredHandover::default();
    for ((kind, id), (parent, owner)) in items {
        let skip = |reason| SkippedHandoverItem {
            kind,
            id: id.to_string(),
            parent_id: parent.map(|parent| parent.to_string()),
            owner_member_id: owner.clone(),
            reason,
        };
        if !still_owned(&mut tx, &workspace, &member_id, (kind, id, parent), &github).await? {
            result.skipped.push(skip(HandoverSkipReason::NotOwned));
            continue;
        }
        let Some(holder) = owners.get(&owner) else {
            return Err(not_found());
        };
        let Some(holder) = holder else {
            result
                .skipped
                .push(skip(HandoverSkipReason::OwnerDeactivated));
            continue;
        };
        if !kind.owners().admits(holder) {
            result
                .skipped
                .push(skip(HandoverSkipReason::OwnerNotAllowed));
            continue;
        }
        let item_request_id = format!("{}:handover:{}:{id}", input.request_id, kind.as_str());
        let history_floor = match history_task(&mut tx, &workspace, kind, id).await? {
            Some(task) => Some((task, newest_history_id(&mut tx, &workspace, task).await?)),
            None => None,
        };
        let changed = change_owner(
            &mut tx,
            &actor,
            (kind, id, parent),
            &member_id,
            &owner,
            &reason,
            &item_request_id,
            &digest,
            installation,
        )
        .await?;
        if !changed {
            result.skipped.push(skip(HandoverSkipReason::NotOwned));
            continue;
        }
        let item = HandedOverItem {
            kind,
            id: id.to_string(),
            parent_id: parent.map(|parent| parent.to_string()),
            owner_member_id: owner.clone(),
        };
        let history_id = match history_floor {
            Some(floor) => {
                assignment_history_id(&mut tx, &workspace, floor, &actor.member_id, &owner).await?
            }
            None => None,
        };
        record_item(
            &mut tx,
            &actor,
            &input.request_id,
            &member_id,
            &reason,
            &item,
            (id, parent),
            history_id,
        )
        .await?;
        result.handed_over.push(item);
    }
    if let Some(change) = &change {
        lock_leaver(&mut tx, &workspace, &member_id).await?;
        // The change runs after the items moved, so a refusal rolls them back with it. With an item
        // skipped the change waits for the next handover, but a refusal still moves nothing.
        let mut savepoint = (&mut tx)
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        change_membership(&mut savepoint, &actor, &member_id, change).await?;
        if result.skipped.is_empty() {
            savepoint
                .commit()
                .await
                .map_err(errors::database_unavailable)?;
            result.member_changed = true;
        } else {
            savepoint
                .rollback()
                .await
                .map_err(errors::database_unavailable)?;
        }
    }
    sqlx::query(
        "UPDATE member_handovers SET result = $4
         WHERE (workspace_id, member_id, request_id) = ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(DbJson(&result))
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let member = changed_member(&mut tx, &actor, &member_id, &result).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, outcome(actor, result, member)))
}

/// The member as the membership change left them, when the handover made one.
async fn changed_member(
    connection: &mut PgConnection,
    actor: &Member,
    member: &str,
    result: &StoredHandover,
) -> Result<Option<MemberRow>, AppError> {
    if !result.member_changed {
        return Ok(None);
    }
    Ok(Some(
        store::row(connection, &actor.workspace_id, member).await?,
    ))
}

fn outcome(
    access: Member,
    result: StoredHandover,
    member: Option<MemberRow>,
) -> Json<MemberHandoverOutcome> {
    Json(MemberHandoverOutcome {
        access,
        handed_over: result.handed_over,
        skipped: result.skipped,
        member,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment(kind: OwnedKind, id: Option<&str>, parent: Option<&str>) -> HandoverAssignment {
        HandoverAssignment {
            kind,
            id: id.map(str::to_owned),
            parent_id: parent.map(str::to_owned),
            owner_member_id: "new-owner".to_owned(),
        }
    }

    #[test]
    fn a_plan_refuses_empty_duplicate_self_and_parentless_assignments() {
        assert!(Plan::parse(&[], "leaver").is_err());
        let group = assignment(OwnedKind::Control, None, None);
        assert!(Plan::parse(&[group.clone(), group.clone()], "leaver").is_err());
        assert!(Plan::parse(std::slice::from_ref(&group), "new-owner").is_err());
        let item = assignment(OwnedKind::Risk, Some("4"), None);
        assert!(Plan::parse(&[item.clone(), item.clone()], "leaver").is_err());
        assert!(
            Plan::parse(
                &[assignment(OwnedKind::EvidenceRequest, Some("4"), None)],
                "leaver"
            )
            .is_err()
        );
        assert!(
            Plan::parse(
                &[assignment(OwnedKind::Risk, Some("4"), Some("1"))],
                "leaver"
            )
            .is_err()
        );
        let plan = Plan::parse(
            &[
                group,
                item,
                assignment(OwnedKind::EvidenceRequest, Some("9"), Some("3")),
            ],
            "leaver",
        )
        .unwrap();
        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.items.len(), 2);
        assert_eq!(plan.owners(), BTreeSet::from(["new-owner"]));
    }

    #[test]
    fn the_digest_ignores_assignment_order_and_names_the_reason() {
        let first = [
            assignment(OwnedKind::Control, None, None),
            assignment(OwnedKind::Risk, Some("4"), None),
        ];
        let second = [first[1].clone(), first[0].clone()];
        let left = Plan::parse(&first, "leaver").unwrap();
        let right = Plan::parse(&second, "leaver").unwrap();
        assert_eq!(
            left.digest("leaver", "Leaving", None).unwrap(),
            right.digest("leaver", "Leaving", None).unwrap()
        );
        assert_ne!(
            left.digest("leaver", "Leaving", None).unwrap(),
            left.digest("leaver", "Moving teams", None).unwrap()
        );
    }

    #[test]
    fn a_role_change_without_presets_keeps_an_operators_presets() {
        let held = Member::new("w", "m", Role::Operator, &[Preset::ControlOwner]);
        let kept = prospective("w", "m", Some(&held), Role::Operator, &[]);
        assert!(CONTROL_OWNERS.admits(&kept));
        assert!(!crate::route_guard::ADMINISTER.admits(&kept));
        let participant = prospective("w", "m", Some(&held), Role::Participant, &[]);
        assert!(!CONTROL_OWNERS.admits(&participant));
        assert!(ASSIGNEES.admits(&participant));
        assert!(!ANY_INTERNAL_MEMBER.admits(&participant));
    }
}
