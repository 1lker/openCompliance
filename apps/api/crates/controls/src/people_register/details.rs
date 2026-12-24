//! Correcting the name, email and department of a person who was added by hand. A person who came
//! from a directory, an HR roster or their workspace account is corrected there instead, because
//! the next read would bring the old value back. The activity event keeps both values,
//! for those who may open People.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    control_register::policies::audience::{
        ROSTER_REF_PATTERN, validate_optional_email, validate_optional_single_line,
    },
    errors, limits, validation,
};

/// What a manager may correct on a person added by hand.
#[derive(Clone, Debug, Deserialize, Eq, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersonDetails {
    #[schema(max_length = 160)]
    pub display_name: String,
    #[schema(required = true, max_length = 254)]
    pub email: Option<String>,
    #[schema(required = true, max_length = 160)]
    pub department: Option<String>,
}

impl PersonDetails {
    fn validated(&self) -> Result<Self, AppError> {
        Ok(Self {
            display_name: validation::single_line_text(&self.display_name, limits::TITLE_MAX)
                .ok_or_else(errors::invalid)?,
            email: validate_optional_email(self.email.as_deref())?,
            department: validate_optional_single_line(
                self.department.as_deref(),
                limits::TITLE_MAX,
            )?,
        })
    }
}

/// One of a person's details, as an activity event names what was corrected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum PersonDetail {
    DisplayName,
    Email,
    Department,
}

impl PersonDetails {
    fn changed_fields(&self, new: &Self) -> Vec<PersonDetail> {
        [
            (
                PersonDetail::DisplayName,
                self.display_name != new.display_name,
            ),
            (PersonDetail::Email, self.email != new.email),
            (PersonDetail::Department, self.department != new.department),
        ]
        .into_iter()
        .filter_map(|(field, changed)| changed.then_some(field))
        .collect()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorrectPersonDetails {
    pub workspace_id: String,
    pub member_id: String,
    /// The details the form was opened with. The change is refused when they are no longer the
    /// saved ones, so nobody overwrites a correction they have not seen.
    pub previous: PersonDetails,
    pub details: PersonDetails,
}

/// Refuses `email` when somebody else who works here already has it: screenings, devices, access
/// reviews and acknowledgements find a person by their email. `of_person` are the directory rows of
/// the person the email is for, none for a new one. The caller holds the workspace row.
pub(crate) async fn require_free_email(
    connection: &mut PgConnection,
    workspace_id: &str,
    of_person: &[i64],
    email: Option<&str>,
) -> Result<(), AppError> {
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM policy_directory_people
                        WHERE workspace_id = $1 AND id <> ALL($2) AND active
                          AND lower(email) = lower($3))",
    )
    .bind(workspace_id)
    .bind(of_person)
    .bind(email)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if taken {
        return Err(errors::conflict(ErrorCode::PersonEmailTaken));
    }
    Ok(())
}

#[utoipa::path(
    put,
    path = "/api/program/people/{id}/details",
    operation_id = "correctPersonDetails",
    params(("id" = String, Path, description = "Directory person")),
    request_body = CorrectPersonDetails,
    responses(
        (status = 204, description = "Details saved; the activity log keeps the earlier ones"),
        (status = 400, description = "Invalid name, email or department", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Person unavailable in this scope", body = ApiError),
        (status = 409, description = "The person comes from a directory or a workspace account (person_managed_elsewhere), somebody else has this email (person_email_taken), or the details changed since they were read (person_changed)", body = ApiError),
        (status = 500, description = "Details could not be saved", body = ApiError)
    )
)]
pub async fn correct(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CorrectPersonDetails>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if input.member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    let id = validation::positive_id(&id)?;
    let details = input.details.validated()?;
    // Two people given the same email at once would each miss the other without this lock.
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let by_hand = sqlx::query_scalar::<_, bool>(
        "SELECT member_id IS NULL AND COALESCE(external_ref !~ $3, true)
         FROM policy_directory_people WHERE workspace_id = $1 AND id = $2 FOR NO KEY UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(ROSTER_REF_PATTERN)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if !by_hand {
        return Err(errors::conflict(ErrorCode::PersonManagedElsewhere));
    }
    let saved = sqlx::query_as::<_, PersonDetails>(
        "SELECT display_name, email, department FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // A repeated press sends the same details again: they are saved already.
    if saved == details {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(StatusCode::NO_CONTENT);
    }
    if saved != input.previous {
        return Err(errors::conflict(ErrorCode::PersonChanged));
    }
    if saved.email != details.email {
        require_free_email(
            &mut tx,
            &member.workspace_id,
            &[id],
            details.email.as_deref(),
        )
        .await?;
    }
    sqlx::query(
        "UPDATE policy_directory_people
         SET display_name = $3, email = $4, department = $5, details_erased_at = NULL,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&details.display_name)
    .bind(&details.email)
    .bind(&details.department)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, person_change)
         VALUES ($1, $2, 'people_person_corrected',
                 jsonb_build_object('personId', $3::bigint::text, 'changedFields', $6::jsonb,
                                    'previous', $4::jsonb, 'new', $5::jsonb))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(id)
    .bind(sqlx::types::Json(&saved))
    .bind(sqlx::types::Json(&details))
    .bind(sqlx::types::Json(saved.changed_fields(&details)))
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}
