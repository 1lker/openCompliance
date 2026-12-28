//! What an engagement assures: its type, framework pack, program scope and auditor firm. They are
//! stated when the engagement is created and the operator may restate them while it is open.
//! Its dates never change: a point-in-time type keeps its as-of date and a period type its period.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditTarget, EngagementActor, MAX_ENGAGEMENT_RECORDS, engagement_in_scope,
    event, period::CreateConflict, pinned_records, team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::PAGE_SIZE as SCOPE_PERIODS,
    errors::{self, conflict, invalid, not_found},
    framework_packs::{
        Origin,
        format::{EDITION_MAX, IDENTIFIER_MAX},
    },
    limits,
    people::{PersonRef, person_sql},
    validation::positive_id,
};

/// Longest auditor firm name, the same bound as an engagement title.
const MAX_FIRM_CHARS: usize = limits::TITLE_MAX;

/// The assurance an engagement gives. Point-in-time types (SOC 2 Type 1, ISO/IEC 27001 stage 1)
/// are judged at an as-of date; the others, a GDPR review included, over an operating period.
/// Engagements recorded before types existed are unspecified and keep their period; a new
/// engagement may still omit its type, for clients written before types existed.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AssuranceType {
    #[default]
    Unspecified,
    Soc2Type1,
    Soc2Type2,
    Iso27001Stage1,
    Iso27001Stage2,
    Iso27001Surveillance,
    GdprReview,
}

impl AssuranceType {
    pub(crate) fn is_unspecified(&self) -> bool {
        *self == Self::Unspecified
    }

    pub(crate) fn point_in_time(self) -> bool {
        matches!(self, Self::Soc2Type1 | Self::Iso27001Stage1)
    }

    pub(super) fn stored(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Soc2Type1 => "soc2_type1",
            Self::Soc2Type2 => "soc2_type2",
            Self::Iso27001Stage1 => "iso27001_stage1",
            Self::Iso27001Stage2 => "iso27001_stage2",
            Self::Iso27001Surveillance => "iso27001_surveillance",
            Self::GdprReview => "gdpr_review",
        }
    }
}

impl TryFrom<String> for AssuranceType {
    type Error = serde_json::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        serde_json::from_value(serde_json::Value::String(value))
    }
}

/// Where the engagement is in its life: planned until it is released to the audit team, in
/// fieldwork until it is closed, then closed. Closing freezes selections and feedback.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Lifecycle {
    Planned,
    Fieldwork,
    Closed,
}

impl Lifecycle {
    /// None for a revoked engagement, which has left the lifecycle.
    pub(super) fn of(engagement: &AuditEngagement) -> Option<Self> {
        if engagement.completed_at.is_some() {
            Some(Self::Closed)
        } else if engagement.revoked_at.is_some() {
            None
        } else if engagement.released_at.is_none() {
            Some(Self::Planned)
        } else {
            Some(Self::Fieldwork)
        }
    }
}

/// A framework pack version recorded in the workspace, named the way the pack routes name it.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FrameworkPackKey {
    origin: Origin,
    framework: String,
    edition: String,
}

/// The framework pack and edition the engagement is judged against.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FrameworkPackRef {
    pub(super) origin: Origin,
    pub(super) framework: String,
    pub(super) edition: String,
    name: String,
}

/// A program scope entry the engagement covers, by its current name, or by the name it had when
/// the engagement was closed.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeEntryRef {
    id: String,
    /// system, entity or environment.
    kind: String,
    name: String,
    /// The stretches of days the scope register holds the entry in scope, oldest first: its
    /// newest in-scope periods, as many as the register's entry detail lists. A closed engagement
    /// keeps them as they stood at close. Left out of a change record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    in_scope: Vec<InScopeDates>,
}

impl ScopeEntryRef {
    pub(super) fn without_dates(self) -> Self {
        Self {
            in_scope: Vec::new(),
            ..self
        }
    }
}

/// One stretch of days a scope entry is in scope, as the scope register states it.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InScopeDates {
    /// First UTC day in scope.
    in_scope_from: NaiveDate,
    /// First UTC day out of scope; null while the entry stays in scope.
    #[schema(required = true)]
    retired_on: Option<NaiveDate>,
}

/// The type, framework pack, scope entries and auditor firm of an engagement at one moment, with
/// names as they read then.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AssuranceValues {
    assurance_type: AssuranceType,
    #[schema(required = true)]
    framework_pack: Option<FrameworkPackRef>,
    scope_entries: Vec<ScopeEntryRef>,
    #[schema(required = true)]
    auditor_firm: Option<String>,
}

impl AssuranceValues {
    fn of(engagement: &AuditEngagement) -> Self {
        Self {
            assurance_type: engagement.assurance_type,
            framework_pack: engagement.framework_pack.clone(),
            scope_entries: engagement
                .scope_entries
                .iter()
                .flatten()
                .cloned()
                .map(ScopeEntryRef::without_dates)
                .collect(),
            auditor_firm: engagement.auditor_firm.clone(),
        }
    }
}

/// A change to what the engagement assures, made after it was released to its audit team.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AssuranceChange {
    id: String,
    reason: String,
    changed_by_member_id: String,
    /// The person by display name. Left out of the handoff export, which names people by
    /// member ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = true, nullable = false)]
    changed_by: Option<PersonRef>,
    changed_at: DateTime<Utc>,
    previous: AssuranceValues,
    current: AssuranceValues,
}

impl AssuranceChange {
    pub(super) fn person(&mut self) -> Option<&mut PersonRef> {
        self.changed_by.as_mut()
    }

    /// The change as the handoff export records it: the person by member ID alone.
    pub(super) fn for_handoff(self) -> Self {
        Self {
            changed_by: None,
            ..self
        }
    }
}

/// The in-scope stretches of the scope entry `a.scope_entry_id` of workspace `a.workspace_id`, as
/// the scope register states them now: its newest periods, oldest first.
fn in_scope_sql() -> String {
    format!(
        "COALESCE((SELECT json_agg(json_build_object('inScopeFrom', p.in_scope_from, 'retiredOn', p.retired_on)
                                   ORDER BY p.in_scope_from, p.id)
                   FROM (SELECT newest.id, newest.in_scope_from, newest.retired_on FROM program_scope_periods newest
                         WHERE (newest.workspace_id, newest.scope_entry_id) = (a.workspace_id, a.scope_entry_id)
                         ORDER BY newest.id DESC LIMIT {SCOPE_PERIODS}) p), '[]'::json)"
    )
}

/// SQL: whether the scope register holds the entry `alias.scope_entry_id` in scope on `from` or a
/// later day.
pub(super) fn in_scope_after(alias: &str, from: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM program_scope_periods stretch
                 WHERE (stretch.workspace_id, stretch.scope_entry_id)
                       = ({alias}.workspace_id, {alias}.scope_entry_id)
                   AND (stretch.retired_on IS NULL
                        OR stretch.retired_on > GREATEST(stretch.in_scope_from, {from})))"
    )
}

/// The scope entries of the engagement that are in scope on a day after its period, as the scope
/// register names and dates them now.
pub(super) async fn scope_after(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<ScopeEntryRef>, AppError> {
    let sqlx::types::Json(entries) = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COALESCE(json_agg(json_build_object('id', s.id::text, 'kind', s.kind, 'name', s.name,
                                                    'inScope', {})
                                  ORDER BY s.name, s.id), '[]'::json)
         FROM audit_engagement_scope_entries a
         JOIN program_scope_current_entries s ON (s.workspace_id, s.id) = (a.workspace_id, a.scope_entry_id)
         WHERE a.workspace_id = $1 AND a.engagement_id = $2 AND {}",
        in_scope_sql(),
        in_scope_after("a", "$3")
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(engagement.period_until)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(entries)
}

/// Selected next to the columns of `audit_engagements e`. A closed engagement names its scope
/// entries and their in-scope stretches as they stood at close. Without `changes`, the
/// engagement's fieldwork changes are left out.
pub(super) fn assurance_sql(changes: bool) -> String {
    let in_scope = in_scope_sql();
    let changes = if changes {
        concat!(
            "(SELECT json_agg(json_build_object('id', c.id::text, 'reason', c.reason,
                                       'changedByMemberId', c.member_id, 'changedBy', ",
            person_sql!("c.workspace_id", "c.member_id"),
            ",
                                       'changedAt', c.recorded_at, 'previous', c.previous_values,
                                       'current', c.new_values) ORDER BY c.id)
     FROM audit_engagement_assurance_changes c
     WHERE (c.workspace_id, c.engagement_id) = (e.workspace_id, e.id))"
        )
    } else {
        "NULL::json"
    };
    format!(
        "
    (SELECT json_build_object('origin', p.origin, 'framework', p.framework, 'edition', p.edition, 'name', p.name)
     FROM framework_packs p WHERE (p.workspace_id, p.id) = (e.workspace_id, e.framework_pack_id)) AS framework_pack,
    (SELECT json_agg(json_build_object('id', s.id::text, 'kind', s.kind, 'name', COALESCE(closed.name, s.name),
                                       'inScope', CASE WHEN e.completed_at IS NOT NULL AND a.in_scope IS NOT NULL
                                                       THEN a.in_scope::json ELSE {in_scope} END)
                     ORDER BY COALESCE(closed.name, s.name), s.id)
     FROM audit_engagement_scope_entries a
     JOIN program_scope_current_entries s ON (s.workspace_id, s.id) = (a.workspace_id, a.scope_entry_id)
     LEFT JOIN program_scope_entry_snapshots closed
       ON e.completed_at IS NOT NULL
      AND (closed.workspace_id, closed.scope_entry_id, closed.revision) = (a.workspace_id, a.scope_entry_id, a.revision)
     WHERE (a.workspace_id, a.engagement_id) = (e.workspace_id, e.id)) AS scope_entries,
    {changes} AS assurance_changes"
    )
}

/// Records the revision and in-scope stretches of each scope entry of an engagement being closed,
/// so the names and dates it shows while closed, and exports, are those at close.
pub(super) async fn freeze_scope(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<(), AppError> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE audit_engagement_scope_entries a SET revision = s.revision, in_scope = ({})::jsonb
         FROM program_scope_current_entries s
         WHERE (s.workspace_id, s.id) = (a.workspace_id, a.scope_entry_id)
           AND a.workspace_id = $1 AND a.engagement_id = $2",
        in_scope_sql()
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Validated assurance attributes, ready to store.
pub(super) struct Attributes {
    pub(super) framework_pack: Option<FrameworkPackKey>,
    pub(super) scope_entry_ids: Vec<i64>,
    pub(super) auditor_firm: Option<String>,
}

/// Checks the shape of the attributes: positive, distinct IDs and a printable firm name.
pub(super) fn attributes(
    framework_pack: Option<&FrameworkPackKey>,
    scope_entry_ids: &[String],
    auditor_firm: Option<&str>,
) -> Result<Attributes, AppError> {
    if framework_pack.is_some_and(|pack| {
        pack.framework.is_empty()
            || pack.framework.len() > IDENTIFIER_MAX
            || pack.edition.is_empty()
            || pack.edition.len() > EDITION_MAX
    }) {
        return Err(invalid());
    }
    let mut scope = scope_entry_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    scope.sort_unstable();
    if scope.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid());
    }
    let auditor_firm = auditor_firm.map(str::trim).map(str::to_owned);
    if auditor_firm.as_deref().is_some_and(|firm| {
        firm.is_empty()
            || firm.chars().count() > MAX_FIRM_CHARS
            || firm.chars().any(char::is_control)
    }) {
        return Err(invalid());
    }
    Ok(Attributes {
        framework_pack: framework_pack.cloned(),
        scope_entry_ids: scope,
        auditor_firm,
    })
}

/// Stores the pack, firm and scope of an engagement. A pack or scope entry of another workspace
/// is reported like a missing one. A scope entry the scope register does not hold in scope on any
/// day of the period, or on the as-of date, is refused with every stretch it is in scope.
pub(super) async fn store(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    assurance_type: AssuranceType,
    attributes: &Attributes,
) -> Result<(), AppError> {
    let workspace_id = engagement.workspace_id.as_str();
    let engagement_id = engagement.id.as_str();
    let framework_pack_id = match &attributes.framework_pack {
        Some(pack) => Some(
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM framework_packs
                 WHERE workspace_id = $1 AND origin = $2 AND framework = $3 AND edition = $4 FOR SHARE",
            )
            .bind(workspace_id)
            .bind(pack.origin)
            .bind(&pack.framework)
            .bind(&pack.edition)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?,
        ),
        None => None,
    };
    let found = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM (SELECT 1 FROM program_scope_entries
         WHERE workspace_id = $1 AND id = ANY($2) FOR SHARE) entries",
    )
    .bind(workspace_id)
    .bind(&attributes.scope_entry_ids)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if found != attributes.scope_entry_ids.len() as i64 {
        return Err(not_found());
    }
    // The period's end is exclusive and the register's bounds inclusive, so the last day is the one
    // before it; a point-in-time engagement's period is its as-of date alone.
    let refused = sqlx::query_scalar::<_, Option<sqlx::types::Json<Vec<ScopeEntryRef>>>>(sqlx::AssertSqlSafe(format!(
        "SELECT json_agg(json_build_object('id', s.id::text, 'kind', s.kind, 'name', s.name, 'inScope', {})
                         ORDER BY s.name, s.id)
         FROM (SELECT workspace_id, id AS scope_entry_id FROM program_scope_entries
               WHERE workspace_id = $1 AND id = ANY($2)) a
         JOIN program_scope_current_entries s ON (s.workspace_id, s.id) = (a.workspace_id, a.scope_entry_id)
         WHERE NOT program_scope_entry_in_scope(a.workspace_id, a.scope_entry_id, $3, $4::date - 1)",
        in_scope_sql()
    )))
    .bind(workspace_id)
    .bind(&attributes.scope_entry_ids)
    .bind(engagement.period_from)
    .bind(engagement.period_until)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(sqlx::types::Json(entries)) = refused {
        let refusal = CreateConflict::scope(ErrorCode::ScopeEntryNotInScope, entries);
        return Err(AppError::with_payload(
            StatusCode::CONFLICT,
            refusal.error,
            refusal,
        ));
    }
    sqlx::query(
        "UPDATE audit_engagements SET assurance_type = $3, framework_pack_id = $4, auditor_firm = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(assurance_type.stored())
    .bind(framework_pack_id)
    .bind(&attributes.auditor_firm)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "DELETE FROM audit_engagement_scope_entries
         WHERE workspace_id = $1 AND engagement_id = $2 AND NOT (scope_entry_id = ANY($3))",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(&attributes.scope_entry_ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO audit_engagement_scope_entries (workspace_id, engagement_id, scope_entry_id)
         SELECT $1, $2, unnest($3::bigint[]) ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(&attributes.scope_entry_ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetAssurance {
    #[serde(flatten)]
    actor: EngagementActor,
    /// A point-in-time type for an engagement with an as-of date, a period type for one with a period.
    assurance_type: AssuranceType,
    /// A framework pack recorded in this workspace: imported, or a shipped one activated once.
    /// The request replaces every attribute: an omitted pack is cleared.
    #[serde(default)]
    framework_pack: Option<FrameworkPackKey>,
    /// Program scope entries of this workspace. Replaces the current list.
    #[serde(default)]
    scope_entry_ids: Vec<String>,
    /// An omitted firm is cleared.
    #[serde(default)]
    auditor_firm: Option<String>,
    /// Why the assurance changes. Required once the engagement is released to its audit team,
    /// and kept with the values before and after; not asked before release.
    #[serde(default)]
    reason: Option<String>,
    /// The values as the member read them. If someone changed any since, the request is refused with
    /// `revision_changed`.
    #[serde(default)]
    expected: Option<ReadAssurance>,
}

/// What an engagement assures as it was read; what was not set is null or left out.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadAssurance {
    /// Left out for an engagement whose type was not stated.
    #[serde(default)]
    assurance_type: AssuranceType,
    #[serde(default)]
    framework_pack: Option<FrameworkPackKey>,
    #[serde(default)]
    scope_entry_ids: Vec<String>,
    #[serde(default)]
    auditor_firm: Option<String>,
}

impl ReadAssurance {
    fn still_holds(&self, engagement: &AuditEngagement) -> bool {
        holds(
            engagement,
            self.assurance_type,
            self.framework_pack.as_ref(),
            &self.scope_entry_ids,
            self.auditor_firm.as_deref(),
        )
    }
}

/// Whether the engagement has exactly these values.
fn holds(
    engagement: &AuditEngagement,
    assurance_type: AssuranceType,
    pack: Option<&FrameworkPackKey>,
    scope_entry_ids: &[String],
    auditor_firm: Option<&str>,
) -> bool {
    let current = AssuranceValues::of(engagement);
    let same_pack = match (pack, &current.framework_pack) {
        (Some(read), Some(now)) => {
            (read.origin, &read.framework, &read.edition)
                == (now.origin, &now.framework, &now.edition)
        }
        (None, None) => true,
        _ => false,
    };
    let read: BTreeSet<&str> = scope_entry_ids.iter().map(String::as_str).collect();
    let now: BTreeSet<&str> = current
        .scope_entries
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    assurance_type == current.assurance_type
        && same_pack
        && read == now
        && auditor_firm == current.auditor_firm.as_deref()
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/assurance", operation_id = "setAuditEngagementAssurance",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = SetAssurance,
    responses(
        (status = 200, description = "Type, framework pack, scope and auditor firm recorded; after release, the change and its reason are recorded too", body = AuditEngagement),
        (status = 400, description = "Invalid input, or no reason for a change after release (reason_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "The engagement, framework pack or a scope entry is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is closed or revoked, the type does not take the engagement's dates (assurance_type_dates_mismatch), a scope entry is not in scope on the engagement's dates (scope_entry_not_in_scope, listed in scopeEntries), or the scope entries would take the engagement past 300 pinned records (audit_selection_limit), or a value changed since it was read (revision_changed)", body = super::period::CreateConflict)
    )
)]
pub async fn set(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SetAssurance>, JsonRejection>,
) -> Result<Json<AuditEngagement>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    let attributes = attributes(
        input.framework_pack.as_ref(),
        &input.scope_entry_ids,
        input.auditor_firm.as_deref(),
    )?;
    if input.assurance_type.is_unspecified() {
        return Err(invalid());
    }
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    // A repeat of a save whose answer got lost finds its own values, not a colleague's.
    let saved = holds(
        &engagement,
        input.assurance_type,
        input.framework_pack.as_ref(),
        &input.scope_entry_ids,
        attributes.auditor_firm.as_deref(),
    );
    if !saved
        && input
            .expected
            .as_ref()
            .is_some_and(|read| !read.still_holds(&engagement))
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let reason = match engagement.lifecycle {
        Some(Lifecycle::Fieldwork) => Some(team::window::reason(
            input.reason.as_deref().unwrap_or_default(),
        )?),
        _ => None,
    };
    if input.assurance_type.point_in_time() != engagement.as_of_on.is_some() {
        return Err(conflict(ErrorCode::AssuranceTypeDatesMismatch));
    }
    store(&mut tx, &engagement, input.assurance_type, &attributes).await?;
    if pinned_records(&mut tx, &engagement).await? > MAX_ENGAGEMENT_RECORDS {
        return Err(conflict(ErrorCode::AuditSelectionLimit));
    }
    let change = match reason {
        Some(reason) => {
            let changed = engagement_in_scope(&mut tx, &member, &id, false).await?;
            Some(record_change(&mut tx, &member, &engagement, &changed, &reason).await?)
        }
        None => None,
    };
    event(
        &mut tx,
        &member,
        "audit_engagement_assurance_set",
        match &change {
            Some(change) => AuditTarget::TeamRecord(&id, change),
            None => AuditTarget::Engagement(&id),
        },
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(engagement))
}

/// Records a change made during fieldwork with its reason and the values before and after, and
/// returns its ID for the activity event.
async fn record_change(
    connection: &mut PgConnection,
    member: &Member,
    before: &AuditEngagement,
    after: &AuditEngagement,
    reason: &str,
) -> Result<String, AppError> {
    let values = |engagement: &AuditEngagement| {
        serde_json::to_value(AssuranceValues::of(engagement)).map_err(|_| invalid())
    };
    sqlx::query_scalar::<_, String>(
        "INSERT INTO audit_engagement_assurance_changes
             (workspace_id, engagement_id, reason, member_id, previous_values, new_values)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text",
    )
    .bind(&member.workspace_id)
    .bind(&before.id)
    .bind(reason)
    .bind(&member.member_id)
    .bind(values(before)?)
    .bind(values(after)?)
    .fetch_one(connection)
    .await
    .map_err(errors::database_input)
}
