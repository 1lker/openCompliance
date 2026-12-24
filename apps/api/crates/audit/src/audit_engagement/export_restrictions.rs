//! Engagement-level restricted export settings (`document_versions`, `check_receipts`).
//!
//! When a record type is restricted on an engagement, reviewer views, downloads, and handoff
//! exports serve only immutable redacted derivatives and fail closed if none exists.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use super::engagement_in_scope;
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{conflict, database_input, database_unavailable, invalid},
    evidence_retention::{
        activity::{
            EVENT_AUDIT_EXPORT_RESTRICTION_UPDATED, LifecycleEvent, TARGET_ENGAGEMENT,
            record_lifecycle_event,
        },
        types::{RestrictedExportClass, bind_actor},
    },
    limits::TEXT_MAX,
    validation::text,
};

/// Transparent SQL-decodable wrapper for `audit_engagements.restricted_export_classes text[]`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct RestrictedExportClassList(pub Vec<RestrictedExportClass>);

impl RestrictedExportClassList {
    pub fn contains(&self, class: RestrictedExportClass) -> bool {
        self.0.contains(&class)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn to_vec(&self) -> Vec<RestrictedExportClass> {
        self.0.clone()
    }
}

impl TryFrom<Vec<String>> for RestrictedExportClassList {
    type Error = &'static str;

    fn try_from(values: Vec<String>) -> Result<Self, Self::Error> {
        let mut parsed = BTreeSet::new();
        for raw in values {
            let class =
                RestrictedExportClass::parse(&raw).ok_or("unknown restricted export class")?;
            parsed.insert(class);
        }
        Ok(Self(parsed.into_iter().collect()))
    }
}

/// Deduplicates and canonically orders restricted export classes.
pub(crate) fn normalize(classes: &[RestrictedExportClass]) -> Vec<RestrictedExportClass> {
    let unique: BTreeSet<RestrictedExportClass> = classes.iter().copied().collect();
    unique.into_iter().collect()
}

/// Converts restricted export classes into PostgreSQL `text[]` wire strings.
pub(crate) fn to_sql_values(classes: &[RestrictedExportClass]) -> Vec<String> {
    normalize(classes)
        .into_iter()
        .map(|class| class.as_str().to_owned())
        .collect()
}

/// Request body for `PUT /api/audit-engagements/{id}/export-restrictions`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateExportRestrictionsRequest {
    pub workspace_id: String,
    pub member_id: String,
    pub restricted_export_classes: Vec<RestrictedExportClass>,
    #[schema(min_length = 1, max_length = 2000)]
    pub reason: String,
    /// The restrictions as the member read them. If someone changed them since, nothing is saved and the answer is
    /// `revision_changed`.
    #[serde(default)]
    pub expected_export_classes: Option<Vec<RestrictedExportClass>>,
}

/// Response for `PUT /api/audit-engagements/{id}/export-restrictions`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementExportRestrictionsResponse {
    pub access: crate::access::Member,
    pub engagement_id: String,
    pub restricted_export_classes: Vec<RestrictedExportClass>,
}

#[utoipa::path(
    put,
    path = "/api/audit-engagements/{id}/export-restrictions",
    operation_id = "updateAuditEngagementExportRestrictions",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = UpdateExportRestrictionsRequest,
    responses(
        (status = 200, description = "Engagement export restrictions updated and logged in Activity", body = EngagementExportRestrictionsResponse),
        (status = 400, description = "Invalid input or missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is already completed or revoked, or its restrictions changed since expectedExportClasses (revision_changed)", body = ApiError),
        (status = 500, description = "Export restrictions could not be updated", body = ApiError)
    )
)]
pub async fn update_export_restrictions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateExportRestrictionsRequest>, JsonRejection>,
) -> Result<Json<EngagementExportRestrictionsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let restricted_export_classes = normalize(&input.restricted_export_classes);
    let sql_values = to_sql_values(&restricted_export_classes);

    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if engagement.completed_at.is_some() || engagement.revoked_at.is_some() {
        return Err(conflict(ErrorCode::EngagementClosed));
    }
    let current = normalize(&engagement.restricted_export_classes_vec());
    // A repeat of a save whose answer got lost finds its own restrictions, not a colleague's.
    if current != restricted_export_classes
        && input
            .expected_export_classes
            .as_deref()
            .is_some_and(|read| normalize(read) != current)
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    sqlx::query(
        "UPDATE audit_engagements
         SET restricted_export_classes = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&sql_values)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;

    record_lifecycle_event(
        &mut tx,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_AUDIT_EXPORT_RESTRICTION_UPDATED,
            evidence_class: None,
            target_kind: Some(TARGET_ENGAGEMENT),
            target_ref: Some(&engagement.id),
            reason: Some(&reason),
            audit_engagement_id: Some(&engagement.id),
            metadata: json!({
                "engagementId": engagement.id,
                "restrictedExportClasses": restricted_export_classes,
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(EngagementExportRestrictionsResponse {
        access: member,
        engagement_id: engagement.id,
        restricted_export_classes,
    }))
}
