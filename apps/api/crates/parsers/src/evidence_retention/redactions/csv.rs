use super::text_matcher::LeftmostLongestMatcher;
use crate::{AppError, ErrorCode, errors::invalid};
use open_compliance_core::attachment::CSV_BOM;

struct BoundedCsvWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl std::io::Write for BoundedCsvWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            return Err(std::io::Error::from(std::io::ErrorKind::FileTooLarge));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn map_csv_write_err(err: csv::Error) -> AppError {
    if matches!(
        err.kind(),
        csv::ErrorKind::Io(io_err) if io_err.kind() == std::io::ErrorKind::FileTooLarge
    ) {
        AppError::payload_too_large(ErrorCode::DocumentTooLarge)
    } else {
        AppError::internal(ErrorCode::DocumentUnavailable)
    }
}

/// RFC 4180 cell-by-cell CSV redaction: builds the Aho-Corasick matcher once, parses every CSV
/// cell, streams redacted fields directly into the bounded writer, and writes RFC 4180
/// quote-preserved output bounded by `max_bytes`. The reader drops a leading byte order mark, so an
/// input that starts with one gets it back.
pub fn redact_csv_terms_bounded(
    input: &str,
    terms: &[String],
    max_bytes: usize,
) -> Result<(String, bool), AppError> {
    let matcher = LeftmostLongestMatcher::build(terms);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input.as_bytes());
    let mut buf = Vec::with_capacity(input.len().min(max_bytes));
    if input.starts_with(CSV_BOM) {
        buf.extend_from_slice(CSV_BOM.as_bytes());
    }
    let mut writer = csv::WriterBuilder::new().from_writer(BoundedCsvWriter { buf, max_bytes });
    let mut record = csv::StringRecord::new();
    let mut any_changed = false;
    let mut min_output_bytes = 0usize;

    while reader.read_record(&mut record).map_err(|_| invalid())? {
        for (field_idx, field) in record.iter().enumerate() {
            let sep_bytes = usize::from(field_idx > 0);
            if min_output_bytes.saturating_add(sep_bytes) > max_bytes {
                return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
            }
            let remaining = max_bytes - min_output_bytes - sep_bytes;
            if let Some(matcher) = matcher.as_ref() {
                let (redacted_cell, cell_changed) = matcher.replace_bounded(field, remaining)?;
                if cell_changed {
                    any_changed = true;
                }
                min_output_bytes = min_output_bytes
                    .saturating_add(sep_bytes)
                    .saturating_add(redacted_cell.len());
                writer
                    .write_field(&redacted_cell)
                    .map_err(map_csv_write_err)?;
            } else {
                if field.len() > remaining {
                    return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
                }
                min_output_bytes = min_output_bytes
                    .saturating_add(sep_bytes)
                    .saturating_add(field.len());
                writer.write_field(field).map_err(map_csv_write_err)?;
            }
        }
        min_output_bytes = min_output_bytes.saturating_add(1);
        if min_output_bytes > max_bytes {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        writer
            .write_record(None::<&[u8]>)
            .map_err(map_csv_write_err)?;
    }

    let inner = writer.into_inner().map_err(|err| {
        if err.error().kind() == std::io::ErrorKind::FileTooLarge {
            AppError::payload_too_large(ErrorCode::DocumentTooLarge)
        } else {
            AppError::internal(ErrorCode::DocumentUnavailable)
        }
    })?;
    if inner.buf.len() > max_bytes {
        return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
    }
    let redacted = String::from_utf8(inner.buf)
        .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))?;
    let changed = any_changed && redacted != input;
    Ok((redacted, changed))
}
