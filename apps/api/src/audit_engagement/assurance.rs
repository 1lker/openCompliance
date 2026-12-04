//! What an engagement assures: its type, framework pack, program scope and auditor firm. They are
//! stated when the engagement is created and the operator may restate them while it is open.
//! Its dates never change: a point-in-time type keeps its as-of date and a period type its period.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    AccessMode, AuditEngagement, AuditTarget, EngagementActor, actor, conflict,
    engagement_in_scope, event, invalid, not_found, team,
};
use crate::{
    ApiError, ApiFailure, AppState, access,
    control_register::positive_id,
    framework_packs::{
        Origin,
        format::{EDITION_MAX, IDENTIFIER_MAX},
    },
};

/// Longest auditor firm name, the same bound as an engagement title.
const MAX_FIRM_CHARS: usize = 160;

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
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FrameworkPackRef {
    origin: Origin,
    framework: String,
    edition: String,
    name: String,
}

/// A program scope entry the engagement covers, by its current name, or by the name it had when
/// the engagement was closed.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeEntryRef {
    id: String,
    /// system, entity or environment.
    kind: String,
    name: String,
}

/// Selected next to the columns of `audit_engagements e`.
pub(super) const ASSURANCE_SQL: &str = "
    (SELECT json_build_object('origin', p.origin, 'framework', p.framework, 'edition', p.edition, 'name', p.name)
     FROM framework_packs p WHERE (p.workspace_id, p.id) = (e.workspace_id, e.framework_pack_id)) AS framework_pack,
    (SELECT json_agg(json_build_object('id', s.id::text, 'kind', s.kind, 'name', COALESCE(closed.name, s.name))
                     ORDER BY COALESCE(closed.name, s.name), s.id)
     FROM audit_engagement_scope_entries a
     JOIN program_scope_current_entries s ON (s.workspace_id, s.id) = (a.workspace_id, a.scope_entry_id)
     LEFT JOIN program_scope_entry_snapshots closed
       ON e.completed_at IS NOT NULL
      AND (closed.workspace_id, closed.scope_entry_id, closed.revision) = (a.workspace_id, a.scope_entry_id, a.revision)
     WHERE (a.workspace_id, a.engagement_id) = (e.workspace_id, e.id)) AS scope_entries";

/// Records the revision of each scope entry of an engagement being closed, so the names it shows
/// while closed are the names at close.
pub(super) async fn freeze_scope(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<(), ApiFailure> {
    sqlx::query(
        "UPDATE audit_engagement_scope_entries a SET revision = s.revision
         FROM program_scope_current_entries s
         WHERE (s.workspace_id, s.id) = (a.workspace_id, a.scope_entry_id)
           AND a.workspace_id = $1 AND a.engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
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
) -> Result<Attributes, ApiFailure> {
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
/// is reported like a missing one.
pub(super) async fn store(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
    assurance_type: AssuranceType,
    attributes: &Attributes,
) -> Result<(), ApiFailure> {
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
            .map_err(access::unavailable)?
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
    .map_err(access::unavailable)?;
    if found != attributes.scope_entry_ids.len() as i64 {
        return Err(not_found());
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
    .map_err(access::unavailable)?;
    sqlx::query(
        "DELETE FROM audit_engagement_scope_entries
         WHERE workspace_id = $1 AND engagement_id = $2 AND NOT (scope_entry_id = ANY($3))",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(&attributes.scope_entry_ids)
    .execute(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    sqlx::query(
        "INSERT INTO audit_engagement_scope_entries (workspace_id, engagement_id, scope_entry_id)
         SELECT $1, $2, unnest($3::bigint[]) ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(&attributes.scope_entry_ids)
    .execute(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SetAssurance {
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
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/assurance", operation_id = "setAuditEngagementAssurance",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = SetAssurance,
    responses(
        (status = 200, description = "Type, framework pack, scope and auditor firm recorded", body = AuditEngagement),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Only operators state the assurance; the engagement, framework pack or a scope entry is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is closed or revoked, or the type does not take the engagement's dates (assurance_type_dates_mismatch)", body = ApiError)
    )
)]
pub(crate) async fn set(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SetAssurance>, JsonRejection>,
) -> Result<Json<AuditEngagement>, ApiFailure> {
    let (mut tx, member) = actor(&state, &headers, AccessMode::Manage).await?;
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
    if input.assurance_type.point_in_time() != engagement.as_of_on.is_some() {
        return Err(conflict("assurance_type_dates_mismatch"));
    }
    store(
        &mut tx,
        &member.workspace_id,
        &id,
        input.assurance_type,
        &attributes,
    )
    .await?;
    event(
        &mut tx,
        &member,
        "audit_engagement_assurance_set",
        AuditTarget::Engagement(&id),
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(engagement))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_names_match_the_wire_names() {
        for kind in [
            AssuranceType::Unspecified,
            AssuranceType::Soc2Type1,
            AssuranceType::Soc2Type2,
            AssuranceType::Iso27001Stage1,
            AssuranceType::Iso27001Stage2,
            AssuranceType::Iso27001Surveillance,
            AssuranceType::GdprReview,
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.stored());
            assert_eq!(
                AssuranceType::try_from(kind.stored().to_owned()).unwrap(),
                kind
            );
        }
    }

    #[test]
    fn firm_names_are_printable_and_bounded() {
        assert!(attributes(None, &[], Some("  ")).is_err());
        assert!(attributes(None, &[], Some("Firm\u{7}")).is_err());
        assert!(attributes(None, &[], Some(&"a".repeat(MAX_FIRM_CHARS + 1))).is_err());
        assert!(attributes(None, &["1".into(), "1".into()], None).is_err());
        let Ok(valid) = attributes(None, &["2".into(), "1".into()], Some(" Ledger & Co ")) else {
            panic!("valid attributes were refused");
        };
        assert_eq!(valid.scope_entry_ids, [1, 2]);
        assert_eq!(valid.auditor_firm.as_deref(), Some("Ledger & Co"));
    }
}
