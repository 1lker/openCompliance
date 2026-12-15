//! Links between policies and the controls they support, and the required-policy list built
//! from them. A link names a policy and a control; requirements follow through the control's
//! framework mappings. Unlinking ends a link and keeps it as history. A link never changes a
//! control's evidence or readiness.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{PolicyLifecycleState, PolicySummary, SUMMARY_SELECT, bind_actor, require_policy};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        ControlQuery, PAGE_SIZE, current_control_definitions, invalid, positive_id,
        retirement::require_not_retired,
        revisions::{current_revision, require_control},
    },
    errors,
    framework_packs::catalogue::{self, PolicyNeed},
    people::{PersonRef, person_sql},
};

/// SQL predicate: the framework pack aliased `p` is active in its workspace.
const PACK_ACTIVE: &str = "COALESCE((SELECT a.active FROM framework_pack_activations a
         WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
         ORDER BY a.id DESC LIMIT 1), false)";

const LINK_SELECT: &str = concat!(
    "SELECT link.id, link.policy_id, link.control_id, link.policy_revision, link.control_revision,
        link.linked_at, link.linked_by_member_id, ",
    person_sql!("link.workspace_id", "link.linked_by_member_id"),
    " AS linked_by,
        link.unlinked_at, link.unlinked_by_member_id, ",
    person_sql!("link.workspace_id", "link.unlinked_by_member_id"),
    " AS unlinked_by,
        COALESCE(latest.definition->>'title', c.title) AS control_title,
        link.unlinked_at IS NULL AND policy.retired_at IS NULL AS current
     FROM program_policy_control_links link
     JOIN program_policies policy ON (policy.workspace_id, policy.id) = (link.workspace_id, link.policy_id)
     JOIN program_controls c ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
     LEFT JOIN LATERAL (
         SELECT r.definition FROM program_control_revisions r
         WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
         ORDER BY r.revision DESC LIMIT 1
     ) latest ON TRUE
     WHERE link.workspace_id = $1"
);

/// Where a policy stands today, from its latest revision and the revision in force.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyStanding {
    policy_id: String,
    title: String,
    /// State of the latest revision.
    state: PolicyLifecycleState,
    current_revision: i32,
    /// The latest published revision whose effective date has arrived.
    #[schema(required = true)]
    in_force_revision: Option<i32>,
    #[schema(required = true)]
    next_review_on: Option<NaiveDate>,
    /// True from the day after the next review date (UTC) while a revision is in force.
    review_due: bool,
}

impl PolicyStanding {
    pub(crate) fn policy_id(&self) -> &str {
        &self.policy_id
    }

    pub(crate) fn title(&self) -> &str {
        &self.title
    }

    /// Whether a published revision has reached its effective date.
    pub(crate) fn in_force(&self) -> bool {
        self.in_force_revision.is_some()
    }
}

/// A policy standing for another module's tests: in force at revision 1, or a draft.
#[cfg(test)]
pub(crate) fn example_standing(id: &str, title: &str, in_force: bool) -> PolicyStanding {
    PolicyStanding {
        policy_id: id.into(),
        title: title.into(),
        state: if in_force {
            super::PolicyLifecycleState::InForce
        } else {
            super::PolicyLifecycleState::Draft
        },
        current_revision: 1,
        in_force_revision: in_force.then_some(1),
        next_review_on: None,
        review_due: false,
    }
}

impl From<PolicySummary> for PolicyStanding {
    fn from(summary: PolicySummary) -> Self {
        Self {
            policy_id: summary.id,
            title: summary.title,
            state: summary.current_state,
            current_revision: summary.current_revision,
            in_force_revision: summary.in_force_revision,
            next_review_on: summary.next_review_on,
            review_due: summary.review_due,
        }
    }
}

/// A requirement of an active framework that a control is mapped to.
#[derive(Clone, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LinkedRequirement {
    #[serde(skip)]
    control_id: i64,
    framework: String,
    edition: String,
    pack_name: String,
    identifier: String,
    title: String,
}

#[derive(FromRow)]
struct LinkRow {
    id: i64,
    policy_id: i64,
    control_id: i64,
    policy_revision: i32,
    control_revision: i32,
    linked_at: DateTime<Utc>,
    linked_by_member_id: String,
    #[sqlx(json)]
    linked_by: PersonRef,
    unlinked_at: Option<DateTime<Utc>>,
    unlinked_by_member_id: Option<String>,
    #[sqlx(json(nullable))]
    unlinked_by: Option<PersonRef>,
    control_title: String,
    current: bool,
}

/// A link between a policy and a control, current or ended.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyControlLink {
    id: String,
    policy: PolicyStanding,
    control_id: String,
    control_title: String,
    /// The policy's latest revision when the link was recorded.
    policy_revision: i32,
    /// The control's current revision when the link was recorded.
    control_revision: i32,
    linked_at: DateTime<Utc>,
    linked_by_member_id: String,
    linked_by: PersonRef,
    /// Set once the link is ended; the link is kept as history.
    #[schema(required = true)]
    unlinked_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    unlinked_by_member_id: Option<String>,
    #[schema(required = true)]
    unlinked_by: Option<PersonRef>,
    /// Requirements of active frameworks the control is mapped to.
    requirements: Vec<LinkedRequirement>,
    /// True while the link is not ended and its policy is not retired: only a current link
    /// supports the control and its requirements.
    current: bool,
}

/// Whether a required policy has a linked revision in force.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequiredPolicyStatus {
    /// No linked policy has a revision in force.
    Missing,
    /// A linked policy has a revision in force that is not due for review.
    InForce,
    /// Every linked policy in force is past its next review date.
    DueForReview,
}

/// The one rule for a required-policy row: in force when a linked policy has a revision in
/// force and is not due for review, due for review when every linked policy in force is due,
/// missing otherwise. A draft, a revision in review or an approved revision not yet effective
/// never counts as in force.
fn status_of(policies: &[PolicyStanding]) -> RequiredPolicyStatus {
    let in_force = policies
        .iter()
        .filter(|policy| policy.in_force_revision.is_some());
    let mut status = RequiredPolicyStatus::Missing;
    for policy in in_force {
        if !policy.review_due {
            return RequiredPolicyStatus::InForce;
        }
        status = RequiredPolicyStatus::DueForReview;
    }
    status
}

/// Order of linked policies on a row: the one the status comes from first.
fn standing_rank(policy: &PolicyStanding) -> u8 {
    match (policy.in_force_revision, policy.review_due) {
        (Some(_), false) => 0,
        (Some(_), true) => 1,
        (None, _) => 2,
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequiredPolicyLink {
    link_id: String,
    linked_at: DateTime<Utc>,
    linked_by_member_id: String,
    linked_by: PersonRef,
    policy: PolicyStanding,
    /// Acknowledgements of the revision in force; absent while nothing is in force.
    #[schema(required = true)]
    acknowledgements: Option<AcknowledgementCounts>,
}

/// Recipients a revision is assigned to now, and how many of them have acknowledged it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AcknowledgementCounts {
    pub(crate) assigned: i64,
    pub(crate) acknowledged: i64,
}

/// Why one active framework lists a required policy.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequiredPolicyNeed {
    framework: String,
    edition: String,
    pack_name: String,
    need: PolicyNeed,
    /// Requirements the pack lists for the policy.
    #[serde(skip)]
    requirements: &'static [String],
}

/// The requirements each need's pack lists for the policy, in need order, so a row's codes
/// always match its needs.
fn listed_requirements(control_id: i64, needs: &[RequiredPolicyNeed]) -> Vec<LinkedRequirement> {
    needs
        .iter()
        .flat_map(|need| {
            let pack = catalogue::find(&need.framework, &need.edition);
            need.requirements.iter().filter_map(move |identifier| {
                let requirement = pack?
                    .file
                    .requirements
                    .iter()
                    .find(|requirement| &requirement.identifier == identifier)?;
                Some(LinkedRequirement {
                    control_id,
                    framework: need.framework.clone(),
                    edition: need.edition.clone(),
                    pack_name: need.pack_name.clone(),
                    identifier: identifier.clone(),
                    title: requirement.title.clone(),
                })
            })
        })
        .collect()
}

/// A policy an active framework's pack lists, on the adopted starter control that carries it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequiredPolicy {
    /// The policy's name in the pack list.
    title: String,
    /// One entry per active framework that lists the policy, in pack order.
    needs: Vec<RequiredPolicyNeed>,
    control_id: String,
    control_title: String,
    control_revision: i32,
    /// Requirements each need's pack lists for the policy, in need order.
    requirements: Vec<LinkedRequirement>,
    status: RequiredPolicyStatus,
    /// Current links; the policy the status comes from is first.
    policies: Vec<RequiredPolicyLink>,
}

/// A policy an active framework's pack lists whose starter control the workspace has not
/// adopted, including one it declined when the control was offered.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UnadoptedRequiredPolicy {
    /// The policy's name in the pack list.
    title: String,
    /// One entry per active framework that lists the policy, in pack order.
    needs: Vec<RequiredPolicyNeed>,
    /// The starter library entry that carries the policy once adopted.
    starter_entry_id: String,
    /// Requirements each need's pack lists for the policy, in need order.
    requirements: Vec<LinkedRequirement>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequiredPolicyPage {
    access: Member,
    required: Vec<RequiredPolicy>,
    /// Listed policies with no adopted starter control, by title; on the first page only.
    not_adopted: Vec<UnadoptedRequiredPolicy>,
    #[schema(required = true)]
    next_after: Option<String>,
}

#[derive(Deserialize)]
pub struct RequiredQuery {
    after: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyControlLinkPage {
    access: Member,
    /// Current and ended links, newest first.
    links: Vec<PolicyControlLink>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkPolicyControls {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// Controls to link, none of them already linked to the policy; at most 30.
    control_ids: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlinkPolicyControl {
    workspace_id: String,
    member_id: String,
    request_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestorePolicyControl {
    workspace_id: String,
    member_id: String,
    /// The request ID of the caller's own unlink; only that unlink is undone.
    unlink_request_id: String,
}

#[derive(Serialize, ToSchema)]
pub struct PolicyControlLinksResponse {
    access: Member,
    links: Vec<PolicyControlLink>,
}

#[derive(Serialize, ToSchema)]
pub struct PolicyControlLinkResponse {
    access: Member,
    link: PolicyControlLink,
}

#[utoipa::path(
    get, path="/api/program/policies/required", operation_id="listRequiredPolicies",
    params(("after"=Option<String>,Query,description="Use nextAfter from the preceding page")),
    responses(
        (status=200,description="Up to 30 policies the active shipped frameworks list, each on the adopted starter control that carries it, oldest control first, with their linked policies; the first page also lists the policies whose starter control is not adopted",body=RequiredPolicyPage),
        (status=400,description="Invalid cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policies unavailable in this scope",body=ApiError),
        (status=500,description="Required policies could not be read",body=ApiError)
    )
)]
pub async fn required(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<RequiredQuery>, QueryRejection>,
) -> Result<Json<RequiredPolicyPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let after = query.after.as_deref().map(positive_id).transpose()?;
    let packs = sqlx::query_as::<_, (String, String, String)>(sqlx::AssertSqlSafe(format!(
        "SELECT p.framework, p.edition, p.name FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.origin = 'shipped' AND {PACK_ACTIVE} ORDER BY p.id"
    )))
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut listed: BTreeMap<&'static str, (&'static str, Vec<RequiredPolicyNeed>)> =
        BTreeMap::new();
    for (framework, edition, pack_name) in packs {
        for item in catalogue::required_policies(&framework, &edition) {
            listed
                .entry(item.starter_control.as_str())
                .or_insert((item.title.as_str(), Vec::new()))
                .1
                .push(RequiredPolicyNeed {
                    framework: framework.clone(),
                    edition: edition.clone(),
                    pack_name: pack_name.clone(),
                    need: item.need,
                    requirements: &item.requirements,
                });
        }
    }
    let entries: Vec<&str> = listed.keys().copied().collect();
    // An excluded control keeps its row only while a need holds whatever the applicability.
    let unconditional: Vec<&str> = listed
        .iter()
        .filter(|(_, (_, needs))| {
            needs
                .iter()
                .any(|need| need.need != PolicyNeed::RequiredWhenApplicable)
        })
        .map(|(entry, _)| *entry)
        .collect();
    let mut controls =
        sqlx::query_as::<_, (i64, i32, String, String, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT c.id, c.revision, c.definition->>'title', entry.library_entry_id,
                COALESCE(c.definition->>'applicability' = 'excluded', false)
         FROM ({definitions}) c
         JOIN control_adoption_entries entry
           ON (entry.workspace_id, entry.control_id) = ($1, c.id)
         WHERE entry.library_entry_id = ANY($4)
           AND (c.definition->>'applicability' IS DISTINCT FROM 'excluded'
                OR entry.library_entry_id = ANY($5))
           AND ($2::bigint IS NULL OR c.id > $2)
         ORDER BY c.id LIMIT $3",
            definitions = current_control_definitions(),
        )))
        .bind(&member.workspace_id)
        .bind(after)
        .bind((PAGE_SIZE + 1) as i64)
        .bind(&entries)
        .bind(&unconditional)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let mut not_adopted = Vec::new();
    if after.is_none() {
        let adopted: Vec<String> = sqlx::query_scalar(
            "SELECT library_entry_id FROM control_adoption_entries
             WHERE workspace_id = $1 AND library_entry_id = ANY($2) AND control_id IS NOT NULL",
        )
        .bind(&member.workspace_id)
        .bind(&entries)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        not_adopted = listed
            .iter()
            .filter(|(entry, _)| !adopted.iter().any(|id| id == *entry))
            .map(|(entry, (title, needs))| UnadoptedRequiredPolicy {
                title: (*title).to_owned(),
                requirements: listed_requirements(0, needs),
                needs: needs.clone(),
                starter_entry_id: (*entry).to_owned(),
            })
            .collect();
        not_adopted.sort_by_key(|policy| policy.title.clone());
    }
    let next_after = if controls.len() > PAGE_SIZE {
        controls.truncate(PAGE_SIZE);
        controls.last().map(|(id, ..)| id.to_string())
    } else {
        None
    };
    // An excluded control drops the needs that hold only while it is applicable.
    let controls: Vec<(i64, i32, String, &'static str, Vec<RequiredPolicyNeed>)> = controls
        .into_iter()
        .filter_map(|(id, revision, title, entry, excluded)| {
            let (policy, needs) = listed.get(entry.as_str())?;
            let needs: Vec<RequiredPolicyNeed> = needs
                .iter()
                .filter(|need| !(excluded && need.need == PolicyNeed::RequiredWhenApplicable))
                .cloned()
                .collect();
            Some((id, revision, title, *policy, needs))
        })
        .collect();
    let ids: Vec<i64> = controls.iter().map(|(id, ..)| *id).collect();
    let links = sqlx::query_as::<_, LinkRow>(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND link.control_id = ANY($2) AND link.unlinked_at IS NULL
         AND policy.retired_at IS NULL ORDER BY link.id"
    )))
    .bind(&member.workspace_id)
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let standings = standings(&mut tx, &member, links.iter().map(|link| link.policy_id)).await?;
    let acknowledgements = acknowledgement_counts(&mut tx, &member, standings.values()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let mut linked: HashMap<i64, Vec<RequiredPolicyLink>> = HashMap::new();
    for link in links {
        let Some(policy) = standings.get(&link.policy_id) else {
            continue;
        };
        linked
            .entry(link.control_id)
            .or_default()
            .push(RequiredPolicyLink {
                link_id: link.id.to_string(),
                linked_at: link.linked_at,
                linked_by_member_id: link.linked_by_member_id,
                linked_by: link.linked_by,
                acknowledgements: policy.in_force_revision.map(|revision| {
                    acknowledgements
                        .get(&(link.policy_id, revision))
                        .copied()
                        .unwrap_or_default()
                }),
                policy: policy.clone(),
            });
    }
    let required = controls
        .into_iter()
        .map(|(id, revision, title, policy, needs)| {
            let mut policies = linked.remove(&id).unwrap_or_default();
            policies.sort_by_key(|link| standing_rank(&link.policy));
            let status = status_of(
                &policies
                    .iter()
                    .map(|link| link.policy.clone())
                    .collect::<Vec<_>>(),
            );
            RequiredPolicy {
                title: policy.to_owned(),
                requirements: listed_requirements(id, &needs),
                needs,
                control_id: id.to_string(),
                control_title: title,
                control_revision: revision,
                status,
                policies,
            }
        })
        .collect();
    Ok(Json(RequiredPolicyPage {
        access: member,
        required,
        not_adopted,
        next_after,
    }))
}

#[utoipa::path(
    get, path="/api/program/policies/{id}/controls", operation_id="listProgramPolicyControls",
    params(("id"=String,Path,description="Policy ID"),("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 links of the policy to controls, current and ended, newest first, with each control's requirements",body=PolicyControlLinkPage),
        (status=400,description="Invalid policy ID or cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=500,description="Policy links could not be read",body=ApiError)
    )
)]
pub async fn for_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyControlLinkPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_policy(&mut tx, &member, id, false).await?;
    let page = link_page(&mut tx, &member, "link.policy_id", id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page.into_page(member)))
}

#[utoipa::path(
    get, path="/api/controls/{id}/policies", operation_id="listControlPolicies",
    params(("id"=String,Path,description="Control ID"),("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 links of policies to the control, current and ended, newest first",body=PolicyControlLinkPage),
        (status=400,description="Invalid control ID or cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Control unavailable in this scope",body=ApiError),
        (status=500,description="Control policies could not be read",body=ApiError)
    )
)]
pub async fn for_control(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyControlLinkPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let page = link_page(&mut tx, &member, "link.control_id", id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page.into_page(member)))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/controls", operation_id="linkProgramPolicyControls",
    params(("id"=String,Path,description="Policy ID")),request_body=LinkPolicyControls,
    responses(
        (status=200,description="The links recorded for an exact retry",body=PolicyControlLinksResponse),
        (status=201,description="Links recorded against the policy's latest revision and each control's current revision",body=PolicyControlLinksResponse),
        (status=400,description="Invalid input, or more than 30 controls (too_many_controls)",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy or a control unavailable in this scope",body=ApiError),
        (status=409,description="Retired policy, a control already linked, or request ID reused",body=ApiError),
        (status=500,description="Links could not be recorded",body=ApiError)
    )
)]
pub async fn link(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<LinkPolicyControls>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyControlLinksResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let controls = input
        .control_ids
        .iter()
        .map(|control| positive_id(control))
        .collect::<Result<BTreeSet<i64>, _>>()?;
    if controls.is_empty() || controls.len() != input.control_ids.len() {
        return Err(invalid());
    }
    if controls.len() > PAGE_SIZE {
        return Err(errors::invalid_code(ErrorCode::TooManyControls));
    }
    require_policy(&mut tx, &member, id, true).await?;
    let replay = sqlx::query_as::<_, LinkRow>(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND link.linked_by_member_id = $2 AND link.request_id = $3 ORDER BY link.id"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !replay.is_empty() {
        let recorded: BTreeSet<i64> = replay.iter().map(|link| link.control_id).collect();
        if replay.iter().any(|link| link.policy_id != id) || recorded != controls {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let links = assemble(&mut tx, &member, replay).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(PolicyControlLinksResponse {
                access: member,
                links,
            }),
        ));
    }
    let policy_revision = head_revision(&mut tx, &member, id).await?;
    let ids: Vec<i64> = controls.iter().copied().collect();
    let mut revisions = Vec::with_capacity(ids.len());
    for control in &ids {
        require_control(&mut tx, &member, *control, true).await?;
        require_not_retired(&mut tx, &member, *control).await?;
        revisions.push(current_revision(&mut tx, &member, *control).await?);
    }
    let already = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM program_policy_control_links
         WHERE workspace_id = $1 AND policy_id = $2 AND control_id = ANY($3) AND unlinked_at IS NULL)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&ids)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if already {
        return Err(errors::conflict(ErrorCode::ControlAlreadyLinked));
    }
    sqlx::query(
        "INSERT INTO program_policy_control_links
            (workspace_id, policy_id, control_id, policy_revision, control_revision, linked_by_member_id, request_id)
         SELECT $1, $2, control, $3, revision, $4, $5
         FROM UNNEST($6::bigint[], $7::integer[]) AS chosen (control, revision)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(policy_revision)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&ids)
    .bind(&revisions)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    for (control, revision) in ids.iter().zip(&revisions) {
        record_link_event(
            &mut tx,
            &member,
            (id, policy_revision),
            (*control, *revision),
            "policy_control_linked",
        )
        .await?;
    }
    let created = sqlx::query_as::<_, LinkRow>(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND link.linked_by_member_id = $2 AND link.request_id = $3 ORDER BY link.id"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let links = assemble(&mut tx, &member, created).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(PolicyControlLinksResponse {
            access: member,
            links,
        }),
    ))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/controls/{link_id}/unlink", operation_id="unlinkProgramPolicyControl",
    params(("id"=String,Path,description="Policy ID"),("link_id"=String,Path,description="Link ID")),request_body=UnlinkPolicyControl,
    responses(
        (status=200,description="The link is ended and kept as history",body=PolicyControlLinkResponse),
        (status=400,description="Invalid input",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy or link unavailable in this scope",body=ApiError),
        (status=409,description="Link already ended, or request ID reused",body=ApiError),
        (status=500,description="The link could not be ended",body=ApiError)
    )
)]
pub async fn unlink(
    State(state): State<AppState>,
    Path((id, link_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<UnlinkPolicyControl>, JsonRejection>,
) -> Result<Json<PolicyControlLinkResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let link_id = positive_id(&link_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    // A retired policy's links can still be ended; the policy row lock serialises this with
    // linking and with the policy's own lifecycle writes.
    super::policy_retired(&mut tx, &member, id, true).await?;
    let (control, ended_by, ended_request) = sqlx::query_as::<_, (i64, Option<String>, Option<String>)>(
        "SELECT control_id, unlinked_by_member_id, unlink_request_id FROM program_policy_control_links
         WHERE workspace_id = $1 AND policy_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(link_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(crate::control_register::not_found)?;
    match (ended_by, ended_request) {
        (Some(by), Some(request)) => {
            if by != member.member_id || request != input.request_id {
                return Err(errors::conflict(ErrorCode::LinkAlreadyEnded));
            }
        }
        _ => {
            require_control(&mut tx, &member, control, true).await?;
            require_not_retired(&mut tx, &member, control).await?;
            let reused = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM program_policy_control_links
                 WHERE workspace_id = $1 AND unlinked_by_member_id = $2 AND unlink_request_id = $3)",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if reused {
                return Err(errors::conflict(ErrorCode::RequestIdReused));
            }
            sqlx::query(
                "UPDATE program_policy_control_links
                 SET unlinked_at = statement_timestamp(), unlinked_by_member_id = $3, unlink_request_id = $4
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(link_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            let revision = head_revision(&mut tx, &member, id).await?;
            let control_revision = current_revision(&mut tx, &member, control).await?;
            record_link_event(
                &mut tx,
                &member,
                (id, revision),
                (control, control_revision),
                "policy_control_unlinked",
            )
            .await?;
        }
    }
    let row = sqlx::query_as::<_, LinkRow>(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND link.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(link_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let link = assemble(&mut tx, &member, vec![row])
        .await?
        .pop()
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyControlLinkResponse {
        access: member,
        link,
    }))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/controls/{link_id}/restore", operation_id="restoreProgramPolicyControl",
    params(("id"=String,Path,description="Policy ID"),("link_id"=String,Path,description="Link ID")),request_body=RestorePolicyControl,
    responses(
        (status=200,description="The same link is current again, with its original date, linker and revisions; also the answer when it is already current",body=PolicyControlLinkResponse),
        (status=400,description="Invalid input",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy, link or control unavailable in this scope",body=ApiError),
        (status=409,description="Retired policy, the control linked again since (control_already_linked), or the link ended by another unlink since (link_changed)",body=ApiError),
        (status=500,description="The link could not be restored",body=ApiError)
    )
)]
pub async fn restore(
    State(state): State<AppState>,
    Path((id, link_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<RestorePolicyControl>, JsonRejection>,
) -> Result<Json<PolicyControlLinkResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let link_id = positive_id(&link_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.unlink_request_id,
    )?;
    // The policy row lock serialises this with linking, unlinking and retirement.
    require_policy(&mut tx, &member, id, true).await?;
    let (control, policy_revision, control_revision, ended_by, ended_request) =
        sqlx::query_as::<_, (i64, i32, i32, Option<String>, Option<String>)>(
            "SELECT control_id, policy_revision, control_revision, unlinked_by_member_id, unlink_request_id
             FROM program_policy_control_links
             WHERE workspace_id = $1 AND policy_id = $2 AND id = $3 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(link_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(crate::control_register::not_found)?;
    match (ended_by, ended_request) {
        (None, _) => {}
        (Some(by), Some(request))
            if by == member.member_id && request == input.unlink_request_id =>
        {
            require_control(&mut tx, &member, control, true).await?;
            require_not_retired(&mut tx, &member, control).await?;
            let relinked = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM program_policy_control_links
                 WHERE workspace_id = $1 AND policy_id = $2 AND control_id = $3 AND unlinked_at IS NULL)",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(control)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if relinked {
                return Err(errors::conflict(ErrorCode::ControlAlreadyLinked));
            }
            sqlx::query(
                "UPDATE program_policy_control_links
                 SET unlinked_at = NULL, unlinked_by_member_id = NULL, unlink_request_id = NULL
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(link_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            record_link_event(
                &mut tx,
                &member,
                (id, policy_revision),
                (control, control_revision),
                "policy_control_link_restored",
            )
            .await?;
        }
        _ => return Err(errors::conflict(ErrorCode::LinkChanged)),
    }
    let row = sqlx::query_as::<_, LinkRow>(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND link.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(link_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let link = assemble(&mut tx, &member, vec![row])
        .await?
        .pop()
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyControlLinkResponse {
        access: member,
        link,
    }))
}

/// Policies currently linked to each of `controls`, by control ID, each with where it stands
/// today. An ended link or a retired policy is left out, as on the requirement view.
pub(crate) async fn for_controls(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<HashMap<i64, Vec<PolicyStanding>>, AppError> {
    if controls.is_empty() {
        return Ok(HashMap::new());
    }
    let pairs = sqlx::query_as::<_, (i64, i64)>(
        "SELECT DISTINCT link.control_id, link.policy_id
         FROM program_policy_control_links link
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = (link.workspace_id, link.policy_id) AND policy.retired_at IS NULL
         WHERE link.workspace_id = $1 AND link.control_id = ANY($2) AND link.unlinked_at IS NULL
         ORDER BY link.control_id, link.policy_id",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let standings = standings(connection, member, pairs.iter().map(|(_, policy)| *policy)).await?;
    let mut by_control: HashMap<i64, Vec<PolicyStanding>> = HashMap::new();
    for (control, policy) in pairs {
        if let Some(standing) = standings.get(&policy) {
            by_control
                .entry(control)
                .or_default()
                .push(standing.clone());
        }
    }
    Ok(by_control)
}

/// A policy's standing on a past day, for [`for_controls_on`].
#[derive(FromRow)]
struct StandingThen {
    control_id: i64,
    policy_id: String,
    title: String,
    state: PolicyLifecycleState,
    current_revision: i32,
    in_force_revision: Option<i32>,
    next_review_on: Option<NaiveDate>,
}

/// [`for_controls`] as of the end of `day`: the links in place then, and each policy where it
/// stood on `day` from the records made before `before` (the start of the next day), by the one
/// lifecycle rule, `program_policy_revision_lifecycle_on`. A policy retired by then is left out,
/// and so is one with no revision yet. Its review date is the one recorded by then, and it is due
/// for review from the day after that date, as `program_policy_review_schedule` judges today.
pub(crate) async fn for_controls_on(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
    day: NaiveDate,
    before: DateTime<Utc>,
) -> Result<HashMap<i64, Vec<PolicyStanding>>, AppError> {
    if controls.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query_as::<_, StandingThen>(
        "SELECT linked.control_id, policy.id::text AS policy_id, head.title, head_state.state,
                head.revision AS current_revision, in_force.revision AS in_force_revision,
                CASE WHEN in_force.revision IS NOT NULL
                     THEN program_policy_next_review_on(
                         publication.effective_from,
                         publication.next_review_on,
                         COALESCE(publication.explicit_next_review, false),
                         periodic.reviewed_at,
                         periodic.next_review_on,
                         COALESCE(periodic.explicit_next_review, false),
                         CASE
                             WHEN gov_before.found THEN gov_before.review_interval_months
                             WHEN gov_after.found THEN gov_after.review_interval_months
                             ELSE policy.review_interval_months
                         END
                     )
                END AS next_review_on
         FROM (
             SELECT DISTINCT link.control_id, link.policy_id FROM program_policy_control_links link
             WHERE link.workspace_id = $1 AND link.control_id = ANY($2) AND link.linked_at < $4
               AND (link.unlinked_at IS NULL OR link.unlinked_at >= $4)
         ) linked
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = ($1, linked.policy_id)
          AND (policy.retired_at IS NULL OR policy.retired_at >= $4)
         JOIN LATERAL (
             SELECT revision, title FROM program_policy_revisions
             WHERE (workspace_id, policy_id) = (policy.workspace_id, policy.id) AND created_at < $4
             ORDER BY revision DESC LIMIT 1
         ) head ON TRUE
         JOIN program_policy_revision_lifecycle_on($3, $4) head_state
           ON (head_state.workspace_id, head_state.policy_id, head_state.revision) = (policy.workspace_id, policy.id, head.revision)
         LEFT JOIN program_policy_revision_lifecycle_on($3, $4) in_force
           ON (in_force.workspace_id, in_force.policy_id) = (policy.workspace_id, policy.id)
          AND in_force.state = 'in_force'
         LEFT JOIN program_policy_publications publication
           ON (publication.workspace_id, publication.policy_id, publication.revision)
            = (policy.workspace_id, policy.id, in_force.revision)
         LEFT JOIN LATERAL (
             SELECT review.reviewed_at, review.next_review_on, review.explicit_next_review
             FROM program_policy_periodic_reviews review
             WHERE (review.workspace_id, review.policy_id, review.revision)
                 = (policy.workspace_id, policy.id, in_force.revision)
               AND review.reviewed_at < $4
             ORDER BY review.id DESC LIMIT 1
         ) periodic ON TRUE
         LEFT JOIN LATERAL (
             SELECT rev.review_interval_months, true AS found
             FROM program_policy_governance_revisions rev
             WHERE (rev.workspace_id, rev.policy_id) = (policy.workspace_id, policy.id)
               AND rev.changed_at < $4
             ORDER BY rev.revision DESC LIMIT 1
         ) gov_before ON TRUE
         LEFT JOIN LATERAL (
             SELECT rev.previous_review_interval_months AS review_interval_months, true AS found
             FROM program_policy_governance_revisions rev
             WHERE (rev.workspace_id, rev.policy_id) = (policy.workspace_id, policy.id)
               AND rev.changed_at >= $4
             ORDER BY rev.revision ASC LIMIT 1
         ) gov_after ON TRUE
         ORDER BY linked.control_id, policy.id",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .bind(day)
    .bind(before)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_control: HashMap<i64, Vec<PolicyStanding>> = HashMap::new();
    for row in rows {
        by_control
            .entry(row.control_id)
            .or_default()
            .push(PolicyStanding {
                policy_id: row.policy_id,
                title: row.title,
                state: row.state,
                current_revision: row.current_revision,
                in_force_revision: row.in_force_revision,
                review_due: row.next_review_on.is_some_and(|next| next < day),
                next_review_on: row.next_review_on,
            });
    }
    Ok(by_control)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn for_controls_on_for_test(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    controls: &[i64],
    day: NaiveDate,
    before: DateTime<Utc>,
) -> Result<HashMap<i64, Vec<(String, Option<NaiveDate>, bool)>>, AppError> {
    let member = Member::new(workspace_id, member_id, crate::access::Role::Operator, &[]);
    let by_control = for_controls_on(connection, &member, controls, day, before).await?;
    Ok(by_control
        .into_iter()
        .map(|(control, standings)| {
            (
                control,
                standings
                    .into_iter()
                    .map(|standing| {
                        (
                            standing.policy_id,
                            standing.next_review_on,
                            standing.review_due,
                        )
                    })
                    .collect(),
            )
        })
        .collect())
}

struct LinkPage {
    links: Vec<PolicyControlLink>,
    next_before: Option<String>,
}

impl LinkPage {
    fn into_page(self, access: Member) -> PolicyControlLinkPage {
        PolicyControlLinkPage {
            access,
            links: self.links,
            next_before: self.next_before,
        }
    }
}

async fn link_page(
    connection: &mut PgConnection,
    member: &Member,
    column: &'static str,
    id: i64,
    before: Option<i64>,
) -> Result<LinkPage, AppError> {
    let mut rows = sqlx::query_as::<_, LinkRow>(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND {column} = $2 AND ($3::bigint IS NULL OR link.id < $3)
         ORDER BY link.id DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|link| link.id.to_string())
    } else {
        None
    };
    Ok(LinkPage {
        links: assemble(connection, member, rows).await?,
        next_before,
    })
}

/// Adds each link's policy standing and its control's requirements.
async fn assemble(
    connection: &mut PgConnection,
    member: &Member,
    rows: Vec<LinkRow>,
) -> Result<Vec<PolicyControlLink>, AppError> {
    let controls: Vec<i64> = rows
        .iter()
        .map(|row| row.control_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let requirements = requirements_of(connection, member, &controls).await?;
    let standings = standings(connection, member, rows.iter().map(|row| row.policy_id)).await?;
    rows.into_iter()
        .map(|row| {
            let policy = standings
                .get(&row.policy_id)
                .cloned()
                .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
            Ok(PolicyControlLink {
                id: row.id.to_string(),
                policy,
                control_id: row.control_id.to_string(),
                control_title: row.control_title,
                policy_revision: row.policy_revision,
                control_revision: row.control_revision,
                linked_at: row.linked_at,
                linked_by_member_id: row.linked_by_member_id,
                linked_by: row.linked_by,
                unlinked_at: row.unlinked_at,
                unlinked_by_member_id: row.unlinked_by_member_id,
                unlinked_by: row.unlinked_by,
                requirements: requirements
                    .get(&row.control_id)
                    .cloned()
                    .unwrap_or_default(),
                current: row.current,
            })
        })
        .collect()
}

/// Requirements of active frameworks each control is mapped to, in pack order.
async fn requirements_of(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<HashMap<i64, Vec<LinkedRequirement>>, AppError> {
    let rows = sqlx::query_as::<_, LinkedRequirement>(sqlx::AssertSqlSafe(format!(
        "SELECT m.control_id, p.framework, p.edition, p.name AS pack_name, r.identifier, r.title
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE m.workspace_id = $1 AND m.control_id = ANY($2) AND m.unmapped_at IS NULL AND {PACK_ACTIVE}
         ORDER BY m.control_id, p.id, r.position"
    )))
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_control: HashMap<i64, Vec<LinkedRequirement>> = HashMap::new();
    for row in rows {
        by_control.entry(row.control_id).or_default().push(row);
    }
    Ok(by_control)
}

/// Standings of the given policies, by policy ID.
async fn standings(
    connection: &mut PgConnection,
    member: &Member,
    policies: impl Iterator<Item = i64>,
) -> Result<HashMap<i64, PolicyStanding>, AppError> {
    let ids: Vec<i64> = policies.collect::<BTreeSet<_>>().into_iter().collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let summaries = sqlx::query_as::<_, PolicySummary>(sqlx::AssertSqlSafe(format!(
        "{SUMMARY_SELECT} AND policy.id = ANY($2)"
    )))
    .bind(&member.workspace_id)
    .bind(&ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    summaries
        .into_iter()
        .map(|summary| {
            let id = positive_id(&summary.id)?;
            Ok((id, PolicyStanding::from(summary)))
        })
        .collect()
}

/// Records a link or unlink entry naming the policy and the control, each at its revision then.
async fn record_link_event(
    connection: &mut PgConnection,
    member: &Member,
    (policy, policy_revision): (i64, i32),
    (control, control_revision): (i64, i32),
    kind: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, kind, policy_id, policy_revision, control_id, control_revision)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(policy)
    .bind(policy_revision)
    .bind(control)
    .bind(control_revision)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Live acknowledgement assignments of each policy's revision in force, by policy and revision.
async fn acknowledgement_counts(
    connection: &mut PgConnection,
    member: &Member,
    standings: impl Iterator<Item = &PolicyStanding>,
) -> Result<HashMap<(i64, i32), AcknowledgementCounts>, AppError> {
    let mut targets = Vec::new();
    for standing in standings {
        if let Some(revision) = standing.in_force_revision {
            targets.push((positive_id(&standing.policy_id)?, revision));
        }
    }
    in_force_acknowledgement_counts(connection, member, &targets).await
}

/// Live acknowledgement assignments of the given `(policy, revision in force)` pairs, by policy and revision. A pair
/// with nobody assigned has no entry.
pub(crate) async fn in_force_acknowledgement_counts(
    connection: &mut PgConnection,
    member: &Member,
    targets: &[(i64, i32)],
) -> Result<HashMap<(i64, i32), AcknowledgementCounts>, AppError> {
    let (policies, revisions): (Vec<i64>, Vec<i32>) = targets.iter().copied().unzip();
    if policies.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query_as::<_, (i64, i32, i64, i64)>(
        "WITH targets AS (
             SELECT DISTINCT policy_id, revision
             FROM UNNEST($2::bigint[], $3::integer[]) AS t(policy_id, revision)
         ),
         open_rounds AS (
             SELECT DISTINCT ON (a.policy_id, a.active_revision)
                    a.round_id, a.policy_id, a.active_revision AS revision
             FROM policy_distribution_active_rounds a
             JOIN targets t ON (t.policy_id, t.revision) = (a.policy_id, a.active_revision)
             WHERE a.workspace_id = $1
             ORDER BY a.policy_id, a.active_revision, a.round_number DESC
         ),
         round_counts AS (
             SELECT o.policy_id, o.revision,
                    count(rec.id) FILTER (WHERE rec.closed_state IS NULL)::bigint AS assigned,
                    count(rec.id) FILTER (
                        WHERE rec.closed_state IS NULL AND rec.acknowledged_at IS NOT NULL
                    )::bigint AS acknowledged
             FROM open_rounds o
             LEFT JOIN policy_distribution_recipients rec
               ON (rec.workspace_id, rec.round_id) = ($1, o.round_id)
             GROUP BY o.policy_id, o.revision
         ),
         legacy_counts AS (
             SELECT live.policy_id, live.revision,
                    count(*)::bigint AS assigned,
                    count(ack.assignment_id)::bigint AS acknowledged
             FROM policy_acknowledgement_grants live
             JOIN targets t ON (t.policy_id, t.revision) = (live.policy_id, live.revision)
             LEFT JOIN policy_acknowledgements ack
               ON (ack.workspace_id, ack.assignment_id) = (live.workspace_id, live.assignment_id)
             WHERE live.workspace_id = $1
               AND live.round_id IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM open_rounds o
                   WHERE (o.policy_id, o.revision) = (live.policy_id, live.revision)
               )
             GROUP BY live.policy_id, live.revision
         )
         SELECT policy_id, revision, assigned, acknowledged FROM round_counts
         UNION ALL
         SELECT policy_id, revision, assigned, acknowledged FROM legacy_counts",
    )
    .bind(&member.workspace_id)
    .bind(&policies)
    .bind(&revisions)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(policy, revision, assigned, acknowledged)| {
            (
                (policy, revision),
                AcknowledgementCounts {
                    assigned,
                    acknowledged,
                },
            )
        })
        .collect())
}

pub(super) async fn head_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<i32, AppError> {
    sqlx::query_scalar(
        "SELECT max(revision) FROM program_policy_revisions WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standing(
        in_force: Option<i32>,
        review_due: bool,
        state: PolicyLifecycleState,
    ) -> PolicyStanding {
        PolicyStanding {
            policy_id: "1".into(),
            title: "Access control policy".into(),
            state,
            current_revision: 1,
            in_force_revision: in_force,
            next_review_on: None,
            review_due,
        }
    }

    #[test]
    fn only_a_revision_in_force_makes_a_required_policy_in_force() {
        use PolicyLifecycleState::*;
        assert_eq!(status_of(&[]), RequiredPolicyStatus::Missing);
        for state in [Draft, InReview, ChangesRequested, Approved, Retired] {
            assert_eq!(
                status_of(&[standing(None, false, state)]),
                RequiredPolicyStatus::Missing,
                "{state:?}"
            );
        }
        assert_eq!(
            status_of(&[
                standing(None, false, Draft),
                standing(Some(1), false, InForce)
            ]),
            RequiredPolicyStatus::InForce
        );
        assert_eq!(
            status_of(&[standing(Some(2), true, InForce)]),
            RequiredPolicyStatus::DueForReview
        );
        assert_eq!(
            status_of(&[
                standing(Some(2), true, InForce),
                standing(Some(1), false, Draft)
            ]),
            RequiredPolicyStatus::InForce
        );
    }
}
