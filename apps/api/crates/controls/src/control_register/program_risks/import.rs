//! Importing risks from a CSV file: a preview, then the write the member confirmed.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use sqlx::PgConnection;

use super::{RISK_SCORE_RANGE, RiskLevel, RiskTreatment, RiskTreatmentStrategy};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member, Role},
    control_register::iso27001_soa::{annex_a_controls, is_valid_annex_a_code},
    errors::{self, invalid},
    limits::{TEXT_MAX, TITLE_MAX},
    register_import::{
        self as shared, ApplyRegisterImport, Begin, Column, Format, FoundBy, ImportIssueCode,
        KnownName, OWNER, Plan, Register, RegisterImportFile, RegisterImportPreview,
        RegisterImportResult, RowReader,
    },
    route_guard::ANY_INTERNAL_MEMBER,
};

const TITLE: &str = "title";
const STATEMENT: &str = "risk_statement";
const LIKELIHOOD: &str = "likelihood";
const IMPACT: &str = "impact";
const RESIDUAL_LIKELIHOOD: &str = "residual_likelihood";
const RESIDUAL_IMPACT: &str = "residual_impact";
const TREATMENT: &str = "treatment";
const TREATMENT_PLAN: &str = "treatment_plan";
const ANNEX_A: &str = "annex_a_controls";

const FORMAT: Format = Format {
    columns: &[
        Column {
            key: TITLE,
            aliases: &["risk", "name", "risk_title", "risk_name"],
            required: true,
        },
        Column {
            key: STATEMENT,
            aliases: &["statement", "description", "risk_description"],
            required: true,
        },
        Column {
            key: OWNER,
            aliases: &["risk_owner", "owner_email"],
            required: false,
        },
        Column {
            key: LIKELIHOOD,
            aliases: &["inherent_likelihood", "probability"],
            required: false,
        },
        Column {
            key: IMPACT,
            aliases: &["inherent_impact", "severity"],
            required: false,
        },
        Column {
            key: RESIDUAL_LIKELIHOOD,
            aliases: &[],
            required: false,
        },
        Column {
            key: RESIDUAL_IMPACT,
            aliases: &[],
            required: false,
        },
        Column {
            key: TREATMENT,
            aliases: &["treatment_strategy", "response"],
            required: false,
        },
        Column {
            key: TREATMENT_PLAN,
            aliases: &["treatment_rationale", "mitigation_plan"],
            required: false,
        },
        Column {
            key: ANNEX_A,
            aliases: &["annex_a", "annex_a_codes"],
            required: false,
        },
    ],
    name: TITLE,
    name_max: TITLE_MAX,
    found_by: FoundBy::Name,
    owner_required: true,
    owners: ANY_INTERNAL_MEMBER,
};

/// A likelihood or impact, as a score or as the level it stands for.
const RATINGS: [(&str, i16); 8] = [
    ("1", *RISK_SCORE_RANGE.start()),
    ("2", 2),
    ("3", 3),
    ("4", 4),
    ("5", *RISK_SCORE_RANGE.end()),
    ("low", RiskLevel::Low.score()),
    ("medium", RiskLevel::Medium.score()),
    ("high", RiskLevel::High.score()),
];

const TREATMENTS: [(&str, RiskTreatmentStrategy); 4] = [
    ("mitigate", RiskTreatmentStrategy::Mitigate),
    ("accept", RiskTreatmentStrategy::Accept),
    ("avoid", RiskTreatmentStrategy::Avoid),
    ("transfer", RiskTreatmentStrategy::Transfer),
];

struct Draft {
    title: String,
    statement: String,
    owner: String,
    likelihood: Option<i16>,
    impact: Option<i16>,
    residual_likelihood: Option<i16>,
    residual_impact: Option<i16>,
    treatment: Option<RiskTreatment>,
    annex_a: Vec<String>,
}

fn read(row: &mut RowReader<'_>, owner: Option<&str>) -> Option<Draft> {
    let title = row.cell(TITLE).map(str::to_owned);
    let statement = row.text(STATEMENT, TEXT_MAX);
    let [likelihood, impact, residual_likelihood, residual_impact] =
        [LIKELIHOOD, IMPACT, RESIDUAL_LIKELIHOOD, RESIDUAL_IMPACT]
            .map(|column| row.optional_choice(column, &RATINGS));
    let strategy = row.optional_choice(TREATMENT, &TREATMENTS);
    let rationale = row.optional_text(TREATMENT_PLAN, TEXT_MAX);
    row.both_or_neither([TREATMENT, TREATMENT_PLAN]);
    let mut annex_a = Vec::new();
    for code in row.list(ANNEX_A, annex_a_controls().len()) {
        if is_valid_annex_a_code(code) {
            annex_a.push(code.to_owned());
        } else {
            row.refuse_value(ImportIssueCode::Unknown, ANNEX_A, code);
        }
    }
    annex_a.sort_unstable();
    annex_a.dedup();
    Some(Draft {
        title: title?,
        statement: statement?,
        owner: owner?.to_owned(),
        likelihood,
        impact,
        residual_likelihood,
        residual_impact,
        treatment: strategy
            .zip(rationale)
            .map(|(strategy, rationale)| RiskTreatment {
                strategy,
                rationale,
            }),
        annex_a,
    })
}

async fn plan(
    connection: &mut PgConnection,
    member: &Member,
    file: &RegisterImportFile,
) -> Result<Plan<Draft>, AppError> {
    // Open and closed risks alike, under every title they have had.
    let known = sqlx::query_as::<_, KnownName>(
        "SELECT DISTINCT risk_id AS id, title AS known_as,
                first_value(title) OVER (PARTITION BY risk_id ORDER BY revision DESC) AS name
         FROM program_risk_snapshots WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    shared::plan(connection, member, file, &FORMAT, known, read).await
}

#[utoipa::path(
    post, path = "/api/program/risks/import/preview", operation_id = "previewRiskImport",
    request_body = RegisterImportFile,
    responses(
        (status = 200, description = "What importing the file would do, row by row, or why it cannot be read; nothing is saved", body = RegisterImportPreview),
        (status = 400, description = "Malformed request, or no default owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Workspace or default owner unavailable in this scope", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError),
        (status = 500, description = "The register could not be read", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RegisterImportFile>, JsonRejection>,
) -> Result<Json<RegisterImportPreview>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(file) = payload.map_err(|_| invalid())?;
    let plan = plan(&mut tx, &member, &file).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(plan.preview(member)))
}

#[utoipa::path(
    post, path = "/api/program/risks/import/apply", operation_id = "applyRiskImport",
    request_body = ApplyRegisterImport,
    responses(
        (status = 200, description = "Every new row of the confirmed preview added as an open risk; no existing risk is changed. A retry adds nothing and answers the same", body = RegisterImportResult),
        (status = 400, description = "Malformed request, or no default owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Workspace or default owner unavailable in this scope", body = ApiError),
        (status = 409, description = "The import would no longer do what was previewed (import_preview_changed), or the request ID imported another file", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError),
        (status = 500, description = "The risks could not be stored; none was added", body = ApiError)
    )
)]
pub async fn apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApplyRegisterImport>, JsonRejection>,
) -> Result<Json<RegisterImportResult>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let created = match shared::begin(&mut tx, &member, Register::Risks, &input).await? {
        Begin::Done(created) => created,
        Begin::Write(ids) => {
            let new = plan(&mut tx, &member, &input.file)
                .await?
                .confirmed(&input)?;
            for record in &new {
                insert(&mut tx, &member, &record.draft, &ids.of_line(record.line)).await?;
            }
            new.len()
        }
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RegisterImportResult {
        access: member,
        created,
    }))
}

async fn insert(
    connection: &mut PgConnection,
    member: &Member,
    draft: &Draft,
    request_id: &str,
) -> Result<(), AppError> {
    access::require_workspace_role(
        connection,
        &member.workspace_id,
        &draft.owner,
        Role::Operator,
    )
    .await?;
    let level = |score: Option<i16>| score.map(RiskLevel::of_score);
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risks (workspace_id,title,risk_statement,owner_member_id,active_owner_member_id,
             likelihood,impact,residual_likelihood,residual_impact,treatment_strategy,treatment_rationale,
             annex_a_codes,created_by_member_id,request_id,
             likelihood_score,impact_score,residual_likelihood_score,residual_impact_score)
         VALUES ($1,$2,$3,$4,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&draft.title)
    .bind(&draft.statement)
    .bind(&draft.owner)
    .bind(level(draft.likelihood))
    .bind(level(draft.impact))
    .bind(level(draft.residual_likelihood))
    .bind(level(draft.residual_impact))
    .bind(draft.treatment.as_ref().map(|plan| plan.strategy))
    .bind(draft.treatment.as_ref().map(|plan| plan.rationale.as_str()))
    .bind(&draft.annex_a)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(draft.likelihood)
    .bind(draft.impact)
    .bind(draft.residual_likelihood)
    .bind(draft.residual_impact)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    super::tell_owner(connection, member, id, &draft.title, &draft.owner).await
}
