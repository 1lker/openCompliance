//! How a Trust Center looks and what it answers before anyone asks: the accent its public page
//! takes, the favicon it shows, the questions and answers it lists, and the addresses and work
//! domains whose grants open without the confidentiality terms.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    errors::{self, invalid},
    validation::{multiline_text, single_line_text, valid_email},
};
use open_compliance_email_domain::email_domain::records::domain_valid;

/// Largest favicon accepted, in bytes.
pub const FAVICON_MAX_BYTES: usize = 32 * 1024;
/// Questions and answers one Trust Center lists at most.
pub const FAQ_MAX: usize = 50;
/// Longest question, in characters.
pub const FAQ_QUESTION_MAX: usize = 300;
/// Longest answer, in characters.
pub const FAQ_ANSWER_MAX: usize = 4_000;
/// Security commitments one Trust Center shows at most.
pub const COMMITMENT_MAX: usize = 12;
/// Longest commitment title, in characters.
pub const COMMITMENT_TITLE_MAX: usize = 120;
/// Longest commitment description, in characters.
pub const COMMITMENT_DESCRIPTION_MAX: usize = 600;
/// Longest heading a group of commitments sits under, in characters.
pub const COMMITMENT_GROUP_MAX: usize = 80;
/// Longest small label over a commitment's title, in characters.
pub const COMMITMENT_LABEL_MAX: usize = 40;
/// Addresses and work domains whose grants skip the terms, at most.
pub const NDA_EXEMPT_MAX: usize = 200;

/// The accent the public page takes: one of the app's accent palettes, each checked for contrast
/// in light and dark mode.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum BrandAccent {
    Blue,
    Violet,
    Teal,
    Cyan,
    Pink,
    Orange,
    Amber,
}

/// One question and its answer.
#[derive(Clone, Debug, Deserialize, Eq, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustCenterFaq {
    /// Up to 300 characters, one line.
    pub(crate) question: String,
    /// Up to 4,000 characters; line breaks are kept.
    pub(crate) answer: String,
}

/// A favicon the server accepted.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Favicon {
    pub(crate) bytes: Vec<u8>,
    pub(crate) content_type: &'static str,
}

/// Reads a base64 favicon. Only PNG and ICO files are taken, recognised by their signature, so
/// what the page later serves as an image is one.
pub(crate) fn favicon(encoded: &str) -> Result<Favicon, AppError> {
    let bytes = STANDARD.decode(encoded.trim()).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > FAVICON_MAX_BYTES {
        return Err(invalid());
    }
    let content_type = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.len() > 6 && bytes.starts_with(&[0, 0, 1, 0]) && bytes[4..6] != [0, 0] {
        "image/x-icon"
    } else {
        return Err(invalid());
    };
    Ok(Favicon {
        bytes,
        content_type,
    })
}

/// Where the page loads its favicon from. The query names the file's content, so a new favicon
/// is a new address and a browser never keeps showing the old one.
pub(crate) fn favicon_path(slug: &str, bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let version: String = digest[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("/api/public/trust-center/{slug}/favicon?v={version}")
}

/// Where the page loads the icon made from the workspace's logo, while no favicon is set. The
/// query names the logo's upload time, so a replaced logo is a new address.
pub(crate) fn logo_favicon_path(slug: &str, updated_at: chrono::DateTime<chrono::Utc>) -> String {
    format!(
        "/api/public/trust-center/{slug}/favicon?v=logo-{}",
        updated_at.timestamp_millis()
    )
}

/// Where the page loads the workspace's logo from. The query names the upload time, so a
/// replaced logo is a new address.
pub(crate) fn logo_path(slug: &str, updated_at: chrono::DateTime<chrono::Utc>) -> String {
    format!(
        "/api/public/trust-center/{slug}/logo?v={}",
        updated_at.timestamp_millis()
    )
}

/// A section of the public page an operator can leave out without deleting what it holds.
/// Documents, updates, frameworks and subprocessors are not here: each has its own control.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PublicSection {
    Commitments,
    Faqs,
    Links,
}

impl PublicSection {
    const ALL: [Self; 3] = [Self::Commitments, Self::Faqs, Self::Links];

    fn name(self) -> &'static str {
        match self {
            Self::Commitments => "commitments",
            Self::Faqs => "faqs",
            Self::Links => "links",
        }
    }
}

/// The names to store for the hidden sections: each once, in a fixed order.
pub(crate) fn section_names(sections: &[PublicSection]) -> Vec<String> {
    PublicSection::ALL
        .into_iter()
        .filter(|section| sections.contains(section))
        .map(|section| section.name().to_owned())
        .collect()
}

/// The hidden sections a stored row names. A name this version does not know hides nothing.
pub(crate) fn stored_sections(names: &[String]) -> Vec<PublicSection> {
    PublicSection::ALL
        .into_iter()
        .filter(|section| names.iter().any(|name| name == section.name()))
        .collect()
}

/// One security commitment the organisation states about itself, such as "Data is encrypted at
/// rest". The organisation writes it; no check derives or confirms it.
#[derive(Clone, Debug, Deserialize, Eq, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustCenterCommitment {
    /// Up to 120 characters, one line.
    pub(crate) title: String,
    /// Up to 600 characters; line breaks are kept.
    pub(crate) description: String,
    /// The heading this commitment sits under on the public page, up to 80 characters, one
    /// line. Neighbouring commitments that name the same group share one heading; null or
    /// blank puts the commitment under no heading.
    #[serde(default)]
    #[sqlx(rename = "group_title")]
    pub(crate) group: Option<String>,
    /// A small label over the title, such as "Encryption", up to 40 characters, one line.
    #[serde(default)]
    pub(crate) label: Option<String>,
    /// The picture on the card. It illustrates the subject and states nothing about it.
    #[serde(default)]
    pub(crate) icon: CommitmentIcon,
}

/// The picture on a commitment's card. None of them is a check mark: a card states what the
/// organisation says and confirms nothing.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum CommitmentIcon {
    #[default]
    Shield,
    Lock,
    Key,
    Eye,
    Server,
    Database,
    Cloud,
    Code,
    Bug,
    People,
    Document,
    Monitoring,
}

impl CommitmentIcon {
    fn name(self) -> &'static str {
        match self {
            Self::Shield => "shield",
            Self::Lock => "lock",
            Self::Key => "key",
            Self::Eye => "eye",
            Self::Server => "server",
            Self::Database => "database",
            Self::Cloud => "cloud",
            Self::Code => "code",
            Self::Bug => "bug",
            Self::People => "people",
            Self::Document => "document",
            Self::Monitoring => "monitoring",
        }
    }
}

/// An optional one-line text: blank is none, and a text with a line break or over `maximum`
/// characters is refused.
fn optional_line(value: Option<&str>, maximum: usize) -> Result<Option<String>, AppError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(raw) => single_line_text(raw, maximum).map(Some).ok_or_else(invalid),
    }
}

/// The security commitments, trimmed and checked, in order.
pub(crate) fn commitments(
    input: Vec<TrustCenterCommitment>,
) -> Result<Vec<TrustCenterCommitment>, AppError> {
    if input.len() > COMMITMENT_MAX {
        return Err(invalid());
    }
    input
        .into_iter()
        .map(|commitment| {
            let title =
                single_line_text(&commitment.title, COMMITMENT_TITLE_MAX).ok_or_else(invalid)?;
            let description = multiline_text(
                &commitment.description,
                COMMITMENT_DESCRIPTION_MAX,
                ErrorCode::InvalidRequest,
            )?;
            Ok(TrustCenterCommitment {
                title,
                description,
                group: optional_line(commitment.group.as_deref(), COMMITMENT_GROUP_MAX)?,
                label: optional_line(commitment.label.as_deref(), COMMITMENT_LABEL_MAX)?,
                icon: commitment.icon,
            })
        })
        .collect()
}

/// The questions and answers, trimmed and checked, in order.
pub(crate) fn faqs(input: Vec<TrustCenterFaq>) -> Result<Vec<TrustCenterFaq>, AppError> {
    if input.len() > FAQ_MAX {
        return Err(invalid());
    }
    input
        .into_iter()
        .map(|faq| {
            let question = single_line_text(&faq.question, FAQ_QUESTION_MAX).ok_or_else(invalid)?;
            let answer = multiline_text(&faq.answer, FAQ_ANSWER_MAX, ErrorCode::InvalidRequest)?;
            Ok(TrustCenterFaq { question, answer })
        })
        .collect()
}

/// Lowercase addresses and work domains, each named once, sorted. An entry with `@` and text
/// before it is an address; anything else is a domain (a leading `@` is dropped).
pub(crate) fn nda_exempt(input: Vec<String>) -> Result<Vec<String>, AppError> {
    if input.len() > NDA_EXEMPT_MAX {
        return Err(invalid());
    }
    let mut entries = input
        .iter()
        .map(|raw| {
            let entry = raw.trim().to_lowercase();
            match entry.split_once('@') {
                Some((local, _)) if !local.is_empty() => valid_email(&entry)
                    .filter(|email| email.rsplit_once('@').is_some_and(|(_, d)| domain_valid(d)))
                    .ok_or_else(invalid),
                _ => {
                    let domain = entry.trim_start_matches('@').to_owned();
                    domain_valid(&domain).then_some(domain).ok_or_else(invalid)
                }
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    entries.dedup();
    Ok(entries)
}

/// The entry of `exempt` that covers `email`: the address itself first, then its domain.
pub(crate) fn exempt_match<'a>(email: &str, exempt: &'a [String]) -> Option<&'a str> {
    let email = email.trim();
    let (_, domain) = email.rsplit_once('@')?;
    exempt
        .iter()
        .find(|entry| entry.contains('@') && entry.eq_ignore_ascii_case(email))
        .or_else(|| {
            exempt
                .iter()
                .find(|entry| !entry.contains('@') && entry.eq_ignore_ascii_case(domain))
        })
        .map(String::as_str)
}

pub(crate) async fn load_commitments(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<TrustCenterCommitment>, AppError> {
    sqlx::query_as(
        "SELECT title, description, group_title, label, icon FROM trust_center_commitments
         WHERE workspace_id = $1 ORDER BY position",
    )
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn store_commitments(
    connection: &mut PgConnection,
    workspace_id: &str,
    commitments: &[TrustCenterCommitment],
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM trust_center_commitments WHERE workspace_id = $1")
        .bind(workspace_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    let titles: Vec<&str> = commitments.iter().map(|item| item.title.as_str()).collect();
    let descriptions: Vec<&str> = commitments
        .iter()
        .map(|item| item.description.as_str())
        .collect();
    let groups: Vec<Option<&str>> = commitments
        .iter()
        .map(|item| item.group.as_deref())
        .collect();
    let labels: Vec<Option<&str>> = commitments
        .iter()
        .map(|item| item.label.as_deref())
        .collect();
    let icons: Vec<&str> = commitments.iter().map(|item| item.icon.name()).collect();
    sqlx::query(
        "INSERT INTO trust_center_commitments
             (workspace_id, position, title, description, group_title, label, icon)
         SELECT $1, (row.n - 1)::integer, row.title, row.description, row.group_title, row.label, row.icon
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
              WITH ORDINALITY AS row(title, description, group_title, label, icon, n)",
    )
    .bind(workspace_id)
    .bind(&titles)
    .bind(&descriptions)
    .bind(&groups)
    .bind(&labels)
    .bind(&icons)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

pub(crate) async fn load_faqs(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<TrustCenterFaq>, AppError> {
    sqlx::query_as(
        "SELECT question, answer FROM trust_center_faqs WHERE workspace_id = $1 ORDER BY position",
    )
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn store_faqs(
    connection: &mut PgConnection,
    workspace_id: &str,
    faqs: &[TrustCenterFaq],
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM trust_center_faqs WHERE workspace_id = $1")
        .bind(workspace_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    let questions: Vec<&str> = faqs.iter().map(|faq| faq.question.as_str()).collect();
    let answers: Vec<&str> = faqs.iter().map(|faq| faq.answer.as_str()).collect();
    sqlx::query(
        "INSERT INTO trust_center_faqs (workspace_id, position, question, answer)
         SELECT $1, (row.n - 1)::integer, row.question, row.answer
         FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS row(question, answer, n)",
    )
    .bind(workspace_id)
    .bind(&questions)
    .bind(&answers)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
    const ICO: &[u8] = &[0, 0, 1, 0, 1, 0, 16, 16];

    #[test]
    fn a_favicon_is_taken_by_its_signature_and_size() {
        let png = favicon(&STANDARD.encode(PNG)).unwrap();
        assert_eq!(png.content_type, "image/png");
        assert_eq!(png.bytes, PNG);
        assert_eq!(
            favicon(&STANDARD.encode(ICO)).unwrap().content_type,
            "image/x-icon"
        );
        for refused in [
            STANDARD.encode(b"<svg onload=alert(1)>"),
            STANDARD.encode(b"GIF89a"),
            STANDARD.encode([0, 0, 1, 0, 0, 0, 16]),
            STANDARD.encode([PNG, &vec![0; FAVICON_MAX_BYTES]].concat()),
            String::new(),
            "not base64!".to_owned(),
        ] {
            assert!(favicon(&refused).is_err(), "{refused:.40}");
        }
        let path = favicon_path("acme", PNG);
        assert!(path.starts_with("/api/public/trust-center/acme/favicon?v="));
        assert_eq!(
            path.len(),
            "/api/public/trust-center/acme/favicon?v=".len() + 12
        );
        assert_ne!(path, favicon_path("acme", ICO));
    }

    #[test]
    fn an_address_is_exempt_by_itself_or_by_its_domain_only() {
        let exempt = vec![
            "auditor.example".to_owned(),
            "legal@partner.example".to_owned(),
        ];
        assert_eq!(
            exempt_match("Kim@Auditor.example", &exempt),
            Some("auditor.example")
        );
        assert_eq!(
            exempt_match("LEGAL@partner.example", &exempt),
            Some("legal@partner.example")
        );
        assert_eq!(exempt_match("sales@partner.example", &exempt), None);
        assert_eq!(exempt_match("kim@sub.auditor.example", &exempt), None);
        assert_eq!(exempt_match("kim@auditor.example.evil", &exempt), None);
    }

    #[test]
    fn questions_and_answers_are_trimmed_and_bounded() {
        let faqs = faqs(vec![TrustCenterFaq {
            question: "  Do you encrypt data at rest? ".to_owned(),
            answer: " Yes.\nAES-256. ".to_owned(),
        }])
        .unwrap();
        assert_eq!(faqs[0].question, "Do you encrypt data at rest?");
        assert_eq!(faqs[0].answer, "Yes.\nAES-256.");
        let one = |question: &str, answer: &str| {
            super::faqs(vec![TrustCenterFaq {
                question: question.to_owned(),
                answer: answer.to_owned(),
            }])
        };
        assert!(one("Two\nlines?", "Answer").is_err());
        assert!(one("Question?", " ").is_err());
        assert!(one(&"q".repeat(FAQ_QUESTION_MAX + 1), "Answer").is_err());
        assert!(one("Question?", &"a".repeat(FAQ_ANSWER_MAX + 1)).is_err());
        let many = vec![
            TrustCenterFaq {
                question: "Q?".to_owned(),
                answer: "A.".to_owned()
            };
            FAQ_MAX + 1
        ];
        assert!(super::faqs(many).is_err());
    }
}
