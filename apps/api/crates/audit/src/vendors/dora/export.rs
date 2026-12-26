//! The register as a ZIP: one CSV file for each official template, the facts still missing, and a
//! note that says what the files are not.

use std::fmt::Write as _;

use axum::{
    extract::{RawQuery, State},
    http::HeaderMap,
    response::Response,
};
use chrono::Utc;
use open_compliance_core::register_csv_export::{self, CsvSeparator, ExportQuery, RegisterCsv};

use super::{
    companies::Companies,
    gaps::{self, DoraGap},
    register::Register,
    tables::TEMPLATES,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, attachment, errors, file_turns,
    handoff_package::zip,
};

/// The most rows the files hold together. More than the other registers' `EXPORT_ROWS_MAX`: a contract
/// takes a row for each combination of its lists, and no filter makes this download smaller.
const ROWS_MAX: usize = 200_000;

const NOTE: &str = "Register of information (Regulation (EU) 2022/2554, Article 28(3))

One CSV file for each template of Annex I to Implementing Regulation (EU) 2024/2956, with the
column codes as corrected on 19 September 2025.

These files are working tables. They are not the file an authority takes: they have its columns,
not its file format, its codes for the options or its validation rules, and nobody has checked
them against those rules.

- missing-facts.csv names what is still missing. Those cells are empty.
- B_01.01.0050 (competent authority) is empty where none was recorded, and that is not counted as
  missing: only a report needs it.
- B_01.01.0060 (date of the reporting) is always empty.
- B_01.02 has the entity alone while no other company of a group is recorded. Its total assets are
  asked for only in a group: add them to B_01.02.0100 and B_01.02.0110 yourself.
- B_01.02.0050 follows from the direct parents recorded. The option for a provider that all operational
  activities are outsourced to is never written.
- B_01.02.0080 is the day the company was recorded here. B_01.02.0090 is always 9999-12-31: a company
  that was removed leaves the file.
- B_02.02 names the functions of each company that uses a contract. A branch counts as its head office.
- B_02.03 has the contracts recorded as linked. Nobody checked that none is missing.
- B_03.03 has the contracts of vendors whose LEI is that of a financial entity of the group.
- B_02.01.0050 is empty where the cost stands on the other level of an overarching arrangement, and
  that is not counted as missing.
- B_05.01.0010 holds no passport or national number. Add it here yourself, in every table that
  names the provider.
- B_05.01.0100 adds up the costs recorded on the company's own contracts. It is empty where they are
  in several currencies or one lacks its cost, which is counted as missing, and where the costs stand
  on contracts of another provider, which is not.
- B_06.01.0020 holds the licensed activity as it was typed, not checked against Annex II.
- B_02.02 names every function of a contract beside each of its types of service. The register does
  not know which service supports which function.
- B_07.01 has contracts that support a critical or important function. A contract is assessed as a
  whole, so each of its types of service repeats the same assessment.
- B_05.02 holds the subcontractors recorded on each vendor. Nobody checked that none is missing.
  Whom one serves holds for all of its contracts. Where that differs, correct the rows here.
- B_05.02.0060 repeats the provider's own code at rank 1. The regulation leaves it empty there, but
  it is part of the table's key, and the authorities refuse a file with an empty key (EBA FAQ, Q40, Q65).
  B_05.02.0070 stays empty at rank 1.
- Not Applicable stands in other key columns that have nothing to say for a contract, as the EBA
  FAQ of 19 March 2025 asks (Q59, Q61, Q63, Q64, Q124).
- B_05.01 has one row for each code, also where the company is recorded for several vendors, as a
  subcontractor or as an ultimate parent. A cell is empty where its records differ, and
  missing-facts.csv says so. A company without a code takes a row for each record.
- B_05.01.0090 and B_05.01.0100 are empty for a company that is no direct provider.
- Where a contract has several countries, each takes a row. The countries in one row do not
  belong together.
";

#[utoipa::path(
    get, path = "/api/vendors/dora-register/export", operation_id = "exportDoraRegister",
    params(
        ("separator" = inline(Option<CsvSeparator>), Query, description = "What stands between the cells: comma (default) or semicolon")
    ),
    responses(
        (status = 200, description = "A ZIP with one CSV file for each official template, the missing facts and a note. It is not an authority's submission package.", body = Vec<u8>, content_type = "application/zip"),
        (status = 400, description = "Unknown separator", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 422, description = "The files together hold more than 200,000 rows (`export_too_large`)", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError),
        (status = 503, description = "Another register is being written (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: RawQuery,
) -> Result<Response, AppError> {
    // Many registers at once would take all the memory; no database connection is held meanwhile.
    let turn = file_turns::dora_register().await?;
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let separator = ExportQuery::read(query)?
        .take("separator")?
        .unwrap_or_default();
    let register = Register::load(&mut tx, &access.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    // Very many rows take a while, and other requests must not wait for them.
    let archive = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        archive(&register, separator)
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))??;
    Ok(attachment::response(
        "application/zip",
        &format!("dora-register-{}.zip", Utc::now().date_naive()),
        archive,
    ))
}

/// The whole archive in memory, so its files together hold at most [`ROWS_MAX`] rows.
fn archive(register: &Register, separator: CsvSeparator) -> Result<Vec<u8>, AppError> {
    let mut writer = zip::Writer::new(Utc::now());
    let mut archive = Vec::new();
    let mut add = |name: &str, content: Vec<u8>| {
        let header = writer
            .entry(name, &content)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        archive.extend(header);
        archive.extend(content);
        Ok::<_, AppError>(())
    };
    let mut rows = 0;
    let mut write = |file: &mut RegisterCsv, row: &[&str]| {
        rows += 1;
        register_csv_export::refuse_more(rows > ROWS_MAX)?;
        file.row(row);
        Ok::<_, AppError>(())
    };
    let mut note = NOTE.to_owned();
    note.push_str("\nTemplates with a header and no rows, because the application does not hold their facts:\n");
    for template in &TEMPLATES {
        let header: Vec<_> = template
            .columns
            .iter()
            .map(|(column, name)| format!("{}.{column} {name}", template.code))
            .collect();
        let header: Vec<_> = header.iter().map(String::as_str).collect();
        let mut file = RegisterCsv::new(separator, &header);
        if let Some(fill) = template.fill {
            for row in fill(register) {
                let row: Vec<_> = row.iter().map(String::as_str).collect();
                write(&mut file, &row)?;
            }
        } else {
            let _ = writeln!(note, "- {} {}", template.code, template.name);
        }
        add(&format!("{}.csv", template.code), file.into_bytes())?;
    }
    let mut file = RegisterCsv::new(
        separator,
        &[
            "Vendor",
            "Contract, subcontractor, function or company",
            "Column",
            "Missing",
        ],
    );
    let mut name = |vendor: &str, subject: &str, gaps: Vec<DoraGap>| {
        gaps.into_iter().try_for_each(|gap| {
            let (column, words) = gap.column();
            write(&mut file, &[vendor, subject, column, words])
        })
    };
    let companies = Companies::of(register);
    name("", "", register.entity_gaps())?;
    for unit in &register.group.items {
        name("", &unit.name, gaps::of_unit(unit))?;
    }
    for function in &register.functions.items {
        name("", &function.name, register.function_gaps(function))?;
    }
    for vendor in register.providers() {
        name(&vendor.name, "", vendor.gaps(&companies))?;
        for contract in &vendor.contracts {
            name(
                &vendor.name,
                &contract.reference,
                register.contract_gaps(vendor, contract),
            )?;
        }
        for (subcontractor, gaps) in vendor.subcontractor_gaps(&companies) {
            name(&vendor.name, &subcontractor.name, gaps)?;
        }
    }
    add("missing-facts.csv", file.into_bytes())?;
    add("README.txt", note.into_bytes())?;
    archive.extend(writer.finish());
    Ok(archive)
}
