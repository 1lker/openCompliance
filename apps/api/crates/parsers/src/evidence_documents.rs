pub mod file_type;
pub mod settings;

use crate::evidence_store;
pub use open_compliance_core::attachment::response as attachment;
use settings::DocumentLimits;

/// Longest evidence file name, in characters.
pub const FILE_NAME_LIMIT: usize = 255;

/// A file verified against the evidence document allow-list, size ceiling and safe-name rules.
pub struct VerifiedImportFile {
    pub file_name: String,
    pub content_type: String,
    pub digest: String,
}

/// Why an imported evidence file was rejected by the document store rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportFileError {
    Empty,
    TooLarge,
    UnsafeFileName,
    UnsupportedType,
}

/// Validates an uploaded or imported file name: rejects control or Unicode bidirectional
/// characters before trimming ordinary spaces, then rejects empty names, names longer than
/// [`FILE_NAME_LIMIT`] characters, path separators (`/` or `\`), dot-only names (such as `.` or
/// `..`), and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
/// `LPT1`–`LPT9`, with or without an extension).
pub fn validate_file_name(file_name: &str) -> Result<String, ImportFileError> {
    if file_name.chars().any(file_type::unsafe_name_character) {
        return Err(ImportFileError::UnsafeFileName);
    }
    let trimmed = file_name.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > FILE_NAME_LIMIT
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .all(|character| character == '.' || character.is_whitespace())
        || open_compliance_core::attachment::is_windows_reserved_name(trimmed)
    {
        return Err(ImportFileError::UnsafeFileName);
    }
    Ok(trimmed.to_owned())
}

/// Checks a file name and raw bytes against the same rules as `POST /api/documents`.
pub fn verify_import_file(
    limits: &DocumentLimits,
    file_name: &str,
    bytes: &[u8],
) -> Result<VerifiedImportFile, ImportFileError> {
    let trimmed = validate_file_name(file_name)?;
    if bytes.is_empty() {
        return Err(ImportFileError::Empty);
    }
    if bytes.len() > limits.max_bytes() {
        return Err(ImportFileError::TooLarge);
    }
    let Some(content_type) = limits.content_types().iter().find(|media_type| {
        file_type::name_matches(media_type, &trimmed)
            && file_type::content_matches(media_type, bytes)
    }) else {
        return Err(ImportFileError::UnsupportedType);
    };
    Ok(VerifiedImportFile {
        file_name: trimmed,
        content_type: content_type.clone(),
        digest: evidence_store::sha256(bytes),
    })
}

/// True when `character` is a control or Unicode bidirectional control disallowed in file names.
pub fn unsafe_file_name_char(character: char) -> bool {
    file_type::unsafe_name_character(character)
}
