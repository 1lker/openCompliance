//! One directory person on their own page: who they are, each policy and training asked of them, and
//! their accounts, as the connected systems list them now and as access reviews list them. Program
//! management reads all of it already, in the people register, its list of accounts, the training and
//! policy screens and the access reviews.
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    access_reviews::{AccessReviewAccountState, AccessReviewSource, live::Connections},
    control_register::policies::audience::{PolicyDirectoryPerson, load_person},
    errors::{self, database_unavailable},
    people_register::{self, RegisterPerson},
    system_accounts::{self, SystemAccount, SystemAccountSource},
    validation::positive_id,
};

/// Where one policy or training asked of a person stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum PersonTaskState {
    Overdue,
    Open,
    Done,
}

/// One policy or training asked of a person.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PersonTask {
    /// The policy's or the training's ID.
    id: String,
    title: String,
    state: PersonTaskState,
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    /// The day it was acknowledged or completed.
    #[schema(required = true)]
    done_on: Option<NaiveDate>,
}

/// An account an access review lists for the person, from the newest review of that system.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PersonAccount {
    review_id: String,
    /// The same account in `systemAccounts`; null when the systems connected now do not list it.
    #[schema(required = true)]
    #[sqlx(skip)]
    system_account_id: Option<String>,
    /// The email the system gave the account when the review started.
    #[serde(skip)]
    email: Option<String>,
    source: AccessReviewSource,
    /// The review's own name for what it covers.
    system_name: String,
    /// The connected system; null for a pasted list and for workspace members.
    #[schema(required = true)]
    provider: Option<String>,
    /// The login in that system; for workspace members the member's ID.
    account: String,
    /// The role a pasted list or the workspace gives the account.
    #[schema(required = true)]
    role: Option<String>,
    /// The roles a connected system gives the account; null when it stated none.
    #[schema(required = true)]
    groups: Option<Vec<String>>,
    state: AccessReviewAccountState,
    /// The day the access was removed in the system.
    #[schema(required = true)]
    removed_on: Option<NaiveDate>,
    /// The day a requested change was made in the system.
    #[schema(required = true)]
    changed_on: Option<NaiveDate>,
    /// When the review froze its list of accounts.
    as_of: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PersonRecord {
    access: Member,
    person: RegisterPerson,
    /// The person as the directory lists them, with the app membership that marking them as left can
    /// close and that undoing their departure opens again.
    directory_person: PolicyDirectoryPerson,
    /// The person's newest checklist as a new hire; null when they have none.
    #[schema(required = true)]
    new_hire_id: Option<String>,
    policies: Vec<PersonTask>,
    trainings: Vec<PersonTask>,
    /// Their accounts in the newest access review of each system.
    accounts: Vec<PersonAccount>,
    /// Their accounts in the connected systems, as of each system's last complete read.
    system_accounts: Vec<SystemAccount>,
    system_sources: Vec<SystemAccountSource>,
    /// How many systems an access review has covered so far.
    reviewed_systems: i64,
    /// Whether somebody else has the same work email, so an account listed only by it may be neither's:
    /// someone who works here, or for a person who left anybody else, also one who left.
    shared_email: bool,
}

/// SQL: each system an access review has covered in workspace `$1`, with its newest review.
const NEWEST_REVIEWS: &str = "SELECT DISTINCT ON (covered.system) covered.system, covered.review_id
     FROM (SELECT DISTINCT COALESCE(account.provider, review.source || ':' || lower(review.system_name)) AS system,
                  review.id AS review_id
           FROM access_reviews review
           JOIN access_review_accounts account
             ON (account.workspace_id, account.review_id) = (review.workspace_id, review.id)
           WHERE review.workspace_id = $1) covered
     ORDER BY covered.system, covered.review_id DESC";

async fn policies(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Vec<PersonTask>, AppError> {
    sqlx::query_as::<_, PersonTask>(
        "SELECT recipient.policy_id::text AS id, revision.title,
                CASE WHEN recipient.acknowledged_at IS NOT NULL THEN 'done'
                     WHEN recipient.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date THEN 'overdue'
                     ELSE 'open' END AS state,
                recipient.due_on, (recipient.acknowledged_at AT TIME ZONE 'UTC')::date AS done_on
         FROM policy_distribution_recipients recipient
         JOIN policy_distribution_active_rounds round
           ON (round.workspace_id, round.round_id) = (recipient.workspace_id, recipient.round_id)
         JOIN program_policy_revisions revision
           ON (revision.workspace_id, revision.policy_id, revision.revision)
              = (round.workspace_id, round.policy_id, round.active_revision)
         WHERE (recipient.workspace_id, recipient.person_id) = ($1, $2)
           AND (recipient.closed_state IS NULL OR recipient.acknowledged_at IS NOT NULL)
         ORDER BY recipient.acknowledged_at IS NOT NULL, recipient.due_on, lower(revision.title), recipient.id",
    )
    .bind(workspace)
    .bind(id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

async fn trainings(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Vec<PersonTask>, AppError> {
    sqlx::query_as::<_, PersonTask>(
        "SELECT training.id::text AS id, training.title,
                CASE status.state WHEN 'complete' THEN 'done' WHEN 'overdue' THEN 'overdue' ELSE 'open' END AS state,
                status.due_on, status.completed_on AS done_on
         FROM training_person_status status
         JOIN trainings training ON (training.workspace_id, training.id) = (status.workspace_id, status.training_id)
         WHERE (status.workspace_id, status.person_id) = ($1, $2) AND status.state <> 'excluded'
         ORDER BY status.state = 'complete', status.due_on, lower(training.title), training.id",
    )
    .bind(workspace)
    .bind(id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// The person's accounts: linked to their workspace member, or under their work email when nobody
/// else active has it. An account missing from the newest review of its system is not listed.
async fn accounts(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
    shared_email: bool,
) -> Result<Vec<PersonAccount>, AppError> {
    sqlx::query_as::<_, PersonAccount>(sqlx::AssertSqlSafe(format!(
        "SELECT review.id::text AS review_id, review.source, review.system_name, account.provider, account.account, account.email, account.role, account.groups,
                CASE WHEN account.decision IS NULL THEN 'to_decide'
                     WHEN account.decision = 'keep' THEN 'kept'
                     WHEN account.decision = 'change' THEN 'changed'
                     WHEN account.removed_on IS NULL THEN 'removal_open'
                     ELSE 'removed' END AS state,
                account.removed_on, account.changed_on, review.as_of
         FROM ({NEWEST_REVIEWS}) newest
         JOIN access_reviews review ON (review.workspace_id, review.id) = ($1, newest.review_id)
         JOIN access_review_accounts account
           ON (account.workspace_id, account.review_id) = (review.workspace_id, review.id)
          AND COALESCE(account.provider, review.source || ':' || lower(review.system_name)) = newest.system
         JOIN policy_directory_people person ON (person.workspace_id, person.id) = ($1, $2)
         WHERE account.service_account_id IS NULL
           AND (account.member_id = person.member_id OR person.member_id = ANY(account.linked_members)
                OR (NOT $3 AND lower(person.email) IN (lower(account.email), lower(account.account))))
         ORDER BY (account.decision = 'revoke' AND account.removed_on IS NULL) IS TRUE DESC,
                  account.removed_on IS NOT NULL, lower(COALESCE(account.provider, review.system_name)), account.id"
    )))
    .bind(workspace)
    .bind(id)
    .bind(shared_email)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// Names, for each reviewed account, the same account as its system lists it now: the one of that
/// name, else the only one with its email, since a review keeps the name an account had then. An account
/// first listed after the review started was not the one reviewed.
fn match_listed(reviewed: &mut [PersonAccount], listed: &[SystemAccount]) {
    let find = |account: &PersonAccount, by_email: bool, taken: &[String]| {
        let mut same =
            listed.iter().filter(|now| {
                account.provider.as_deref() == Some(now.provider.as_str())
                    && !taken.contains(&now.id)
                    && if by_email {
                        now.first_listed_at <= account.as_of
                            && account.email.as_ref().zip(now.email.as_ref()).is_some_and(
                                |(then, now)| then.to_lowercase() == now.to_lowercase(),
                            )
                    } else {
                        account.account == now.account
                    }
            });
        same.next()
            .filter(|_| same.next().is_none())
            .map(|now| now.id.clone())
    };
    let mut taken = Vec::new();
    for by_email in [false, true] {
        for account in reviewed.iter_mut() {
            if account.system_account_id.is_none()
                && let Some(id) = find(account, by_email, &taken)
            {
                taken.push(id.clone());
                account.system_account_id = Some(id);
            }
        }
    }
}

#[utoipa::path(
    get, path = "/api/program/people/{id}", operation_id = "getPersonRecord",
    params(("id" = String, Path, description = "Directory person")),
    responses(
        (status = 200, description = "The person with each policy and training asked of them, and their accounts in the connected systems and in the newest access review of each system", body = PersonRecord),
        (status = 400, description = "Invalid person ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Person unavailable in this scope", body = ApiError),
        (status = 500, description = "The person could not be read", body = ApiError)
    )
)]
pub async fn read(
    connections: Connections,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PersonRecord>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let workspace = member.workspace_id.as_str();
    let person = people_register::person(&mut tx, workspace, id)
        .await?
        .ok_or_else(errors::not_found)?;
    let shared_email = people_register::shares_email(&mut tx, workspace, id)
        .await?
        .ok_or_else(errors::not_found)?;
    let directory_person = load_person(&mut tx, workspace, id).await?;
    let policies = policies(&mut tx, workspace, id).await?;
    let trainings = trainings(&mut tx, workspace, id).await?;
    let mut accounts = accounts(&mut tx, workspace, id, shared_email).await?;
    let (system_accounts, system_sources) =
        system_accounts::of_person(&mut tx, &state, &connections, workspace, id).await?;
    match_listed(&mut accounts, &system_accounts);
    let reviewed_systems = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM ({NEWEST_REVIEWS}) newest"
    )))
    .bind(workspace)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let shared_email = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM policy_directory_people other
                        WHERE other.workspace_id = person.workspace_id AND other.id <> person.id
                          AND other.details_erased_at IS NULL AND (other.active OR NOT person.active)
                          AND lower(btrim(other.email)) = lower(btrim(person.email)))
         FROM policy_directory_people person WHERE (person.workspace_id, person.id) = ($1, $2)",
    )
    .bind(workspace)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let new_hire_id = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM new_hires
         WHERE (workspace_id, person_id) = ($1, $2) AND dismissed_at IS NULL
         ORDER BY start_on DESC, id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(PersonRecord {
        access: member,
        person,
        directory_person,
        new_hire_id,
        policies,
        trainings,
        accounts,
        system_accounts,
        system_sources,
        reviewed_systems,
        shared_email,
    }))
}
