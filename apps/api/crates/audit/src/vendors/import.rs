//! Importing vendors from a CSV file: a preview, then the write the member confirmed. Each new
//! vendor starts proposed, like one added by hand, so nothing in a file approves a vendor.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_controls::register_import::{
    self as shared, ApplyRegisterImport, Begin, Column, Format, FoundBy, ImportIssueCode,
    KnownName, OWNER, Plan, Register, RegisterImportFile, RegisterImportPreview,
    RegisterImportResult, RowReader,
};
use sqlx::PgConnection;

use super::{
    DataShared, ProcessingRole, VendorChange, catalog, insert_revision, request_digest,
    requests::VendorFields, today, writer,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors::{self, invalid},
    limits::{TEXT_MAX, TITLE_MAX},
    route_guard::VENDOR_OWNERS,
};

const NAME: &str = "name";
const SERVICE: &str = "service";
const COUNTRY: &str = "country";
const DATA_SHARED: &str = "data_shared";
const PROCESSING_ROLE: &str = "processing_role";
const LEGAL_ENTITY: &str = "legal_entity";
const WEBSITE: &str = "website";
const TRUST_PAGE: &str = "trust_page_url";
const SECURITY_PAGE: &str = "security_page_url";
const DPA_URL: &str = "dpa_url";
const SUBPROCESSORS: &str = "subprocessors_url";
const CONTRACT: &str = "contract_reference";
const CONTRACT_DATE: &str = "contract_signed_on";
const DPA: &str = "dpa_reference";
const DPA_DATE: &str = "dpa_signed_on";

const fn optional(key: &'static str) -> Column {
    Column {
        key,
        aliases: &[],
        required: false,
    }
}

const FORMAT: Format = Format {
    columns: &[
        Column {
            key: NAME,
            aliases: &["vendor", "vendor_name", "supplier", "company"],
            required: true,
        },
        Column {
            key: SERVICE,
            aliases: &["service_provided", "description"],
            required: true,
        },
        Column {
            key: COUNTRY,
            aliases: &["processing_country", "location"],
            required: true,
        },
        Column {
            key: DATA_SHARED,
            aliases: &["data"],
            required: true,
        },
        Column {
            key: PROCESSING_ROLE,
            aliases: &["role"],
            required: true,
        },
        Column {
            key: OWNER,
            aliases: &["vendor_owner", "owner_email"],
            required: false,
        },
        optional(LEGAL_ENTITY),
        Column {
            key: WEBSITE,
            aliases: &["url"],
            required: false,
        },
        optional(TRUST_PAGE),
        optional(SECURITY_PAGE),
        optional(DPA_URL),
        optional(SUBPROCESSORS),
        optional(CONTRACT),
        optional(CONTRACT_DATE),
        optional(DPA),
        optional(DPA_DATE),
    ],
    name: NAME,
    name_max: TITLE_MAX,
    found_by: FoundBy::Name,
    owner_required: true,
    owners: VENDOR_OWNERS,
};

const DATA: [(&str, DataShared); 4] = [
    ("none", DataShared::None),
    ("internal", DataShared::Internal),
    ("personal", DataShared::Personal),
    ("special_category", DataShared::SpecialCategory),
];

const ROLES: [(&str, ProcessingRole); 3] = [
    ("none", ProcessingRole::None),
    ("processor", ProcessingRole::Processor),
    ("subprocessor", ProcessingRole::Subprocessor),
];

fn link(row: &mut RowReader<'_>, column: &str) -> Option<String> {
    let link = row.optional_text(column, TEXT_MAX)?;
    if catalog::is_https_link(&link) {
        return Some(link);
    }
    row.refuse(ImportIssueCode::InvalidLink, column);
    None
}

fn read(row: &mut RowReader<'_>, owner: Option<&str>) -> Option<VendorFields> {
    let name = row.cell(NAME).map(str::to_owned);
    let service = row.text(SERVICE, TEXT_MAX);
    let country = row.text(COUNTRY, TITLE_MAX);
    let data_shared = row.choice(DATA_SHARED, &DATA);
    let processing_role = row.choice(PROCESSING_ROLE, &ROLES);
    let legal_entity = row.optional_text(LEGAL_ENTITY, TITLE_MAX);
    let [
        website,
        trust_page_url,
        security_page_url,
        dpa_url,
        subprocessors_url,
    ] = [WEBSITE, TRUST_PAGE, SECURITY_PAGE, DPA_URL, SUBPROCESSORS]
        .map(|column| link(row, column));
    let contract_reference = row.optional_text(CONTRACT, TITLE_MAX);
    let contract_signed_on = row.optional_date(CONTRACT_DATE);
    row.both_or_neither([CONTRACT, CONTRACT_DATE]);
    let dpa_reference = row.optional_text(DPA, TITLE_MAX);
    let dpa_signed_on = row.optional_date(DPA_DATE);
    row.both_or_neither([DPA, DPA_DATE]);
    Some(VendorFields {
        name: name?,
        service: service?,
        owner_member_id: owner?.to_owned(),
        data_shared: data_shared?,
        processing_role: processing_role?,
        country: country?,
        contract_reference,
        contract_signed_on,
        dpa_reference,
        dpa_signed_on,
        legal_entity,
        website,
        trust_page_url,
        security_page_url,
        dpa_url,
        subprocessors_url,
        contacts: None,
        risk: None,
    })
}

async fn plan(
    connection: &mut PgConnection,
    member: &Member,
    file: &RegisterImportFile,
) -> Result<Plan<VendorFields>, AppError> {
    // Every vendor, ended ones too, under every name it has had.
    let known = sqlx::query_as::<_, KnownName>(
        "SELECT DISTINCT vendor_id AS id, name AS known_as,
                first_value(name) OVER (PARTITION BY vendor_id ORDER BY revision DESC) AS name
         FROM vendor_revisions WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    shared::plan(connection, member, file, &FORMAT, known, read).await
}

#[utoipa::path(
    post, path = "/api/vendors/import/preview", operation_id = "previewVendorImport",
    request_body = RegisterImportFile,
    responses(
        (status = 200, description = "What importing the file would do, row by row, or why it cannot be read; nothing is saved", body = RegisterImportPreview),
        (status = 400, description = "Malformed request, or no default owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Workspace or default owner unavailable in this scope, or a default owner who cannot open vendors", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError),
        (status = 500, description = "The register could not be read", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RegisterImportFile>, JsonRejection>,
) -> Result<Json<RegisterImportPreview>, AppError> {
    let (mut tx, member) = writer(&state, &headers).await?;
    let Json(file) = payload.map_err(|_| invalid())?;
    let plan = plan(&mut tx, &member, &file).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(plan.preview(member)))
}

#[utoipa::path(
    post, path = "/api/vendors/import/apply", operation_id = "applyVendorImport",
    request_body = ApplyRegisterImport,
    responses(
        (status = 200, description = "Every new row of the confirmed preview added as a proposed vendor; no existing vendor is changed. A retry adds nothing and answers the same", body = RegisterImportResult),
        (status = 400, description = "Malformed request, or no default owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Workspace or default owner unavailable in this scope, or a default owner who cannot open vendors", body = ApiError),
        (status = 409, description = "The import would no longer do what was previewed (import_preview_changed), or the request ID imported another file", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError),
        (status = 500, description = "The vendors could not be stored; none was added", body = ApiError)
    )
)]
pub async fn apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApplyRegisterImport>, JsonRejection>,
) -> Result<Json<RegisterImportResult>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let created = match shared::begin(&mut tx, &member, Register::Vendors, &input).await? {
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
    fields: &VendorFields,
    request_id: &str,
) -> Result<(), AppError> {
    access::require_admitted_member(
        connection,
        &member.workspace_id,
        &fields.owner_member_id,
        &VENDOR_OWNERS,
    )
    .await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vendors (workspace_id,created_by_member_id,request_id,catalog_vendor_id)
         SELECT $1,$2,$3,CASE WHEN NOT EXISTS (
             SELECT 1 FROM vendors other WHERE other.workspace_id=$1 AND other.catalog_vendor_id=$4
         ) THEN $4 END
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    // The catalog vendor of exactly this name, whose logo it shows, unless one is linked to it.
    .bind(catalog::id_named(&fields.name))
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let draft = fields.proposed().settle(None, today(connection).await?)?;
    insert_revision(
        connection,
        member,
        id,
        1,
        VendorChange::Created,
        &draft,
        None,
        request_id,
        &request_digest("import", fields)?,
    )
    .await
}
