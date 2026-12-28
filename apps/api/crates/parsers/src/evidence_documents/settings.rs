use std::io;

use axum::http::{HeaderMap, header};
use serde::Serialize;
use utoipa::ToSchema;

use super::file_type;
use crate::{
    config::{invalid_setting, setting},
    evidence_store::MAX_OBJECT_BYTES,
};

pub(crate) const MAX_BYTES_SETTING: &str = "OPEN_COMPLIANCE_DOCUMENT_MAX_BYTES";
pub(crate) const CONTENT_TYPES_SETTING: &str = "OPEN_COMPLIANCE_DOCUMENT_CONTENT_TYPES";
/// PDF, images, text, CSV and macro-free Office documents.
pub(crate) const DEFAULT_CONTENT_TYPES: [&str; 8] = [
    "application/pdf",
    "image/png",
    "image/jpeg",
    "text/plain",
    "text/csv",
    file_type::DOCX,
    file_type::PPTX,
    file_type::XLSX,
];

/// Training material: PDF, PowerPoint slides, Word documents, MP4 videos, PNG and JPEG.
pub(crate) const TRAINING_CONTENT_TYPES: [&str; 6] = [
    "application/pdf",
    file_type::PPTX,
    file_type::DOCX,
    file_type::MP4,
    "image/png",
    "image/jpeg",
];

/// Upload limits read once at startup. The size limit never exceeds the evidence store bound.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DocumentLimits {
    max_bytes: usize,
    content_types: Vec<String>,
}

impl Default for DocumentLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_OBJECT_BYTES,
            content_types: DEFAULT_CONTENT_TYPES.map(str::to_owned).to_vec(),
        }
    }
}

impl DocumentLimits {
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn content_types(&self) -> &[String] {
        &self.content_types
    }

    pub fn for_questionnaire(&self, cap: usize) -> Self {
        Self {
            max_bytes: self.max_bytes.min(cap),
            content_types: vec![
                "text/csv".to_owned(),
                file_type::XLSX.to_owned(),
                file_type::DOCX.to_owned(),
                file_type::PDF.to_owned(),
            ],
        }
    }

    /// The limits for training material: the same size limit, and PDF, slides, Word documents,
    /// MP4 videos and images, whatever the evidence allow-list says.
    pub fn for_training(&self) -> Self {
        Self {
            max_bytes: self.max_bytes,
            content_types: TRAINING_CONTENT_TYPES.map(str::to_owned).to_vec(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_bytes(self, max_bytes: usize) -> Self {
        Self { max_bytes, ..self }
    }

    /// The declared media type without parameters, when the allow-list contains it.
    pub fn allowed_type(&self, headers: &HeaderMap) -> Option<String> {
        let declared = headers
            .get(header::CONTENT_TYPE)?
            .to_str()
            .ok()?
            .split(';')
            .next()?
            .trim()
            .to_ascii_lowercase();
        self.content_types.contains(&declared).then_some(declared)
    }
}

pub fn configure() -> io::Result<DocumentLimits> {
    let defaults = DocumentLimits::default();
    let max_bytes = match setting(MAX_BYTES_SETTING) {
        None => defaults.max_bytes,
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|bytes| (1..=MAX_OBJECT_BYTES).contains(bytes))
            .ok_or_else(|| {
                invalid_setting(
                    MAX_BYTES_SETTING,
                    &format!("must be a byte count from 1 to {MAX_OBJECT_BYTES}"),
                )
            })?,
    };
    let content_types = match setting(CONTENT_TYPES_SETTING) {
        None => defaults.content_types,
        Some(value) => {
            let types: Vec<String> = value
                .split(',')
                .map(|item| item.trim().to_ascii_lowercase())
                .collect();
            if !types.iter().all(|item| verifiable(item)) {
                let supported: Vec<&str> = file_type::verifiable_types().collect();
                return Err(invalid_setting(
                    CONTENT_TYPES_SETTING,
                    &format!("must list media types from: {}", supported.join(", ")),
                ));
            }
            types
        }
    };
    Ok(DocumentLimits {
        max_bytes,
        content_types,
    })
}

/// A media type whose file names and contents the server can check.
fn verifiable(value: &str) -> bool {
    file_type::verifiable_types().any(|media_type| media_type == value)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn the_https_ingress_accepts_the_largest_configurable_document() {
        let template = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../../deploy/nginx/open-compliance.conf.template"
        ))
        .unwrap();
        // The public questionnaire upload (1 MiB in base64 and 16 KiB) and the policy import have limits
        // of their own.
        let (everywhere, questionnaires) = template
            .split_once("location ~ ^/api/public/trust-center/[a-z0-9_-]+/questionnaires$ {")
            .unwrap();
        let sizes = |part: &str| -> Vec<String> {
            part.lines()
                .filter_map(|line| line.trim().strip_prefix("client_max_body_size "))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(sizes(everywhere), [format!("{MAX_OBJECT_BYTES};")]);
        assert_eq!(
            sizes(questionnaires),
            [
                format!("{};", (1024_usize * 1024).div_ceil(3) * 4 + 16 * 1024),
                format!(
                    "{};",
                    open_compliance_core::limits::POLICY_IMPORT_BODY_BYTES
                ),
            ]
        );
    }

    #[test]
    fn allow_list_matches_the_media_type_without_parameters() {
        let limits = DocumentLimits::default();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("Text/Plain; charset=utf-8"),
        );
        assert_eq!(limits.allowed_type(&headers).as_deref(), Some("text/plain"));
        for refused in ["text/html", "application/javascript", "image/svg+xml"] {
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(refused));
            assert_eq!(limits.allowed_type(&headers), None);
        }
        headers.remove(header::CONTENT_TYPE);
        assert_eq!(limits.allowed_type(&headers), None);
        assert_eq!(limits.max_bytes(), MAX_OBJECT_BYTES);
        for office in [file_type::DOCX, file_type::PPTX, file_type::XLSX] {
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(office).unwrap());
            assert_eq!(limits.allowed_type(&headers).as_deref(), Some(office));
            let restricted = DocumentLimits {
                content_types: vec!["application/pdf".into()],
                ..limits.clone()
            };
            assert_eq!(restricted.allowed_type(&headers), None);
        }
    }

    #[test]
    fn only_types_the_server_can_verify_are_allowed() {
        assert!(DEFAULT_CONTENT_TYPES.iter().all(|item| verifiable(item)));
        for refused in [
            "",
            "pdf",
            "text/plain;x=1",
            "text/html",
            "application/vnd.ms-excel",
        ] {
            assert!(!verifiable(refused), "{refused}");
        }
    }
}
