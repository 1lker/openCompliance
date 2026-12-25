//! What members decided that a check's result stands on: a confirmation of the people list kept by
//! hand that it was judged by, whether its test applies to the workspace, and the resources left
//! out of it. Everyone who may read the check reads them, with their history, also an auditor.

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::people_list;
use open_compliance_core::people::{self, NamesPeople, PersonRef};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::Member,
    check_review, errors,
    left_out_resources::{self, LeftOutResource},
    test_applicability::{self, Applicability},
    test_catalog,
};

/// The confirmation of the people list a check was judged by.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CheckPeopleList)]
pub struct PeopleList {
    /// The confirmation in force when the check ran.
    confirmation: people_list::Confirmation,
    /// Every other confirmation of the list, newest first.
    others: Vec<people_list::Confirmation>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CheckBasis)]
pub struct Basis {
    /// The check's test, when it is one this release ships, so it can be decided whether it applies.
    #[schema(required = true)]
    rule_id: Option<&'static str>,
    /// Null when the check was not judged by a people list kept by hand.
    #[schema(required = true)]
    people_list: Option<PeopleList>,
    /// Null when nothing was ever decided about the check's test.
    #[schema(required = true)]
    applicability: Option<Applicability>,
    /// The resources a member had left out of the tests when the check ran, by name. None of them
    /// counts as passed.
    left_out: Vec<LeftOutResource>,
}

impl Basis {
    /// The decisions as an audit handoff carries them: the people they name without whether they
    /// still belong to the workspace, which only operators see. None when nothing was decided.
    pub fn for_handoff(mut self) -> Option<Self> {
        if self.people_list.is_none() && self.applicability.is_none() && self.left_out.is_empty() {
            return None;
        }
        for person in self.people() {
            person.active = None;
        }
        Some(self)
    }

    /// The decisions beside a redacted copy of the check, where a name or a written reason can
    /// repeat what the copy masks: a resource left out goes by its ID, without the reason.
    #[must_use]
    pub fn without_resource_names(mut self) -> Self {
        for resource in &mut self.left_out {
            resource.name.clone_from(&resource.asset_id);
            resource.reason = None;
        }
        self
    }
}

impl NamesPeople for Basis {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let confirmations = self
            .people_list
            .iter_mut()
            .flat_map(|list| std::iter::once(&mut list.confirmation).chain(&mut list.others))
            .flat_map(NamesPeople::people);
        let decisions = self
            .applicability
            .iter_mut()
            .flat_map(|applicability| &mut applicability.decisions)
            .flat_map(NamesPeople::people);
        let left_out = self.left_out.iter_mut().flat_map(NamesPeople::people);
        confirmations.chain(decisions).chain(left_out).collect()
    }
}

#[utoipa::path(
    get,
    path = "/api/checks/{id}/basis",
    operation_id = "readCheckBasis",
    params(("id" = String, Path, description = "Workspace check ID")),
    responses(
        (status = 200, description = "The members' decisions the check's result stands on, with their history", body = Basis),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Check access restricted or withdrawn for this reviewer", body = ApiError),
        (status = 404, description = "Check unavailable in this scope", body = ApiError),
        (status = 500, description = "The decisions could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Basis>, AppError> {
    let (mut tx, member) = check_review::authorize(&state, &headers, &id, false).await?;
    let basis = of_check(&mut tx, &member, &id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(basis))
}

/// The decisions behind a check the caller has already been allowed to read, with the names as the
/// member may see them.
pub async fn of_check(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<Basis, AppError> {
    let workspace = &member.workspace_id;
    let record: Option<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT r.rule_id, c.checked_at FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE (r.workspace_id, r.check_id) = ($1, $2)",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut basis = Basis {
        rule_id: record
            .as_ref()
            .and_then(|(rule, _)| test_catalog::find(test_catalog::SHIPPED, rule))
            .map(|known| known.rule.id),
        people_list: None,
        applicability: None,
        left_out: left_out_resources::of_checks(&mut *connection, workspace, &[id])
            .await
            .map_err(errors::database_unavailable)?,
    };
    if let Some((rule, checked_at)) = record {
        if people_list::used_by_check(&mut *connection, workspace, id)
            .await
            .map_err(errors::database_unavailable)?
        {
            let mut others = people_list::confirmations(&mut *connection, workspace)
                .await
                .map_err(errors::database_unavailable)?;
            basis.people_list = others
                .iter()
                .position(|confirmation| confirmation.in_force_at(checked_at))
                .map(|index| PeopleList {
                    confirmation: others.remove(index),
                    others,
                });
        }
        let applicability = test_applicability::of_rule(&mut *connection, workspace, &rule)
            .await
            .map_err(errors::database_unavailable)?;
        basis.applicability = (!applicability.decisions.is_empty()).then_some(applicability);
    }
    people::as_seen_by(member.role, [&mut basis]);
    Ok(basis)
}
