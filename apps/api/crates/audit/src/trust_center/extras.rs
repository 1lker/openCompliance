//! What a Trust Center shows beside its documents: a contact address, the privacy notice, the
//! organisation's own links, a status and a certificate per framework, and the work domains whose
//! access requests are approved on arrival.
//!
//! A framework's status is what the organisation states; the page never derives it from check
//! results, and a framework with no stated status is listed by its name, with the emblem of a
//! shipped framework and none for one the operator imported.

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{TrustCenterDocumentAccess, public_download_path};
use crate::{
    AppError,
    errors::{self, invalid},
    framework_packs::{Origin, families::family_of},
    limits::TITLE_MAX,
    validation::{parse_positive_id, single_line_text, valid_email},
    vendors::catalog::is_https_link,
};
use open_compliance_email_domain::email_domain::records::domain_valid;

/// One link the organisation lists on its Trust Center, such as a status page.
#[derive(Clone, Debug, Deserialize, Eq, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustCenterLink {
    /// Up to 160 characters, one line.
    pub(crate) label: String,
    /// An `https://` address.
    pub(crate) url: String,
}

/// What the organisation states about a framework on its public page.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum FrameworkStatus {
    InProgress,
    Compliant,
}

/// An active framework with what the public page says about it, as operators see it.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrustCenterFramework {
    pack_id: String,
    /// Where the pack comes from, with `framework`: the page shows the parts of a framework
    /// shipped in parts (SOC 2) as one framework.
    origin: Origin,
    framework: String,
    name: String,
    #[schema(required = true)]
    status: Option<FrameworkStatus>,
    /// Trust Center publication that proves the status; null when none is chosen.
    #[schema(required = true)]
    certificate_id: Option<String>,
}

/// The published document a framework's status cites, as visitors see it.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicCertificate {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) access: TrustCenterDocumentAccess,
    /// Anonymous download path; null for a document shared on request.
    #[schema(required = true)]
    pub(crate) download_path: Option<String>,
}

/// One active framework as the public page names it.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicFramework {
    pub(crate) name: String,
    /// Which shipped framework this is (`iso-iec-27001`), so the page can draw its emblem; null for
    /// a framework the operator imported, whose identifier stays private.
    #[schema(required = true)]
    pub(crate) mark: Option<String>,
    #[schema(required = true)]
    pub(crate) status: Option<FrameworkStatus>,
    #[schema(required = true)]
    pub(crate) certificate: Option<PublicCertificate>,
}

/// One framework entry of a settings update.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FrameworkSetting {
    pack_id: String,
    #[serde(default)]
    status: Option<FrameworkStatus>,
    /// A currently published Trust Center document; omitted or null cites none.
    #[serde(default)]
    certificate_id: Option<String>,
}

/// The `FROM` clause of a workspace's active framework packs as `p`, joined to what the Trust
/// Center says about each as `f`.
const ACTIVE_FRAMEWORKS: &str = "framework_packs p
    JOIN LATERAL (
        SELECT a.active FROM framework_pack_activations a
        WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
        ORDER BY a.id DESC LIMIT 1
    ) latest ON latest.active AND NOT p.superseded
    LEFT JOIN trust_center_frameworks f
      ON (f.workspace_id, f.pack_id) = (p.workspace_id, p.id)";

/// A contact address, trimmed; `None` for a blank one.
pub(crate) fn contact_email(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) => valid_email(value).map(Some).ok_or_else(invalid),
    }
}

/// An `https://` address, trimmed; `None` for a blank one.
pub(crate) fn https_url(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) if is_https_link(value) => Ok(Some(value.to_owned())),
        Some(_) => Err(invalid()),
    }
}

pub(crate) fn links(input: Vec<TrustCenterLink>) -> Result<Vec<TrustCenterLink>, AppError> {
    input
        .into_iter()
        .map(|link| {
            let label = single_line_text(&link.label, TITLE_MAX).ok_or_else(invalid)?;
            let url = https_url(Some(&link.url))?.ok_or_else(invalid)?;
            Ok(TrustCenterLink { label, url })
        })
        .collect()
}

/// Lowercase work domains, each named once, in order.
pub(crate) fn domains(input: Vec<String>) -> Result<Vec<String>, AppError> {
    let mut domains = input
        .iter()
        .map(|raw| {
            let domain = raw.trim().trim_start_matches('@').to_ascii_lowercase();
            domain_valid(&domain).then_some(domain).ok_or_else(invalid)
        })
        .collect::<Result<Vec<_>, _>>()?;
    domains.sort();
    domains.dedup();
    Ok(domains)
}

/// The domain of `email` when it is one of `domains`.
pub(crate) fn approved_domain<'a>(email: &str, domains: &'a [String]) -> Option<&'a str> {
    let (_, domain) = email.rsplit_once('@')?;
    domains
        .iter()
        .find(|candidate| candidate.eq_ignore_ascii_case(domain))
        .map(String::as_str)
}

pub(crate) async fn load_links(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<TrustCenterLink>, AppError> {
    sqlx::query_as(
        "SELECT label, url FROM trust_center_links WHERE workspace_id = $1 ORDER BY position",
    )
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn store_links(
    connection: &mut PgConnection,
    workspace_id: &str,
    links: &[TrustCenterLink],
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM trust_center_links WHERE workspace_id = $1")
        .bind(workspace_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    let labels: Vec<&str> = links.iter().map(|link| link.label.as_str()).collect();
    let urls: Vec<&str> = links.iter().map(|link| link.url.as_str()).collect();
    sqlx::query(
        "INSERT INTO trust_center_links (workspace_id, position, label, url)
         SELECT $1, (row.n - 1)::integer, row.label, row.url
         FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS row(label, url, n)",
    )
    .bind(workspace_id)
    .bind(&labels)
    .bind(&urls)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Every active framework, with what the public page says about it. A proof shows only while
/// its document is published, as on the public page, so a withdrawn one reads as no proof.
pub(crate) async fn load_frameworks(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<TrustCenterFramework>, AppError> {
    let statement = format!(
        "SELECT p.id::text AS pack_id, p.origin, p.framework, p.name, f.status, t.id AS certificate_id
         FROM {ACTIVE_FRAMEWORKS}
         LEFT JOIN trust_center_documents t
           ON (t.workspace_id, t.id) = (f.workspace_id, f.certificate_publication_id)
          AND t.withdrawn_at IS NULL
         WHERE p.workspace_id = $1
         ORDER BY lower(p.name) ASC, p.id ASC"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Every active framework as visitors see it: a certificate shows only while it is published.
pub(crate) async fn load_public_frameworks(
    connection: &mut PgConnection,
    slug: &str,
) -> Result<Vec<PublicFramework>, AppError> {
    #[derive(FromRow)]
    struct Row {
        origin: Origin,
        framework: String,
        name: String,
        status: Option<FrameworkStatus>,
        certificate_id: Option<String>,
        certificate_title: Option<String>,
        certificate_access: Option<TrustCenterDocumentAccess>,
    }
    let statement = format!(
        "SELECT p.origin, p.framework, p.name, f.status, t.id AS certificate_id, t.public_title AS certificate_title,
                t.access AS certificate_access
         FROM {ACTIVE_FRAMEWORKS}
         LEFT JOIN trust_center_documents t
           ON (t.workspace_id, t.id) = (f.workspace_id, f.certificate_publication_id)
          AND t.withdrawn_at IS NULL
         WHERE p.workspace_id = $1
         ORDER BY lower(p.name) ASC, p.id ASC"
    );
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(&statement[..]))
        .bind(slug)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    let frameworks = rows
        .into_iter()
        .map(|row| {
            let certificate = match (
                row.certificate_id,
                row.certificate_title,
                row.certificate_access,
            ) {
                (Some(id), Some(title), Some(access)) => Some(PublicCertificate {
                    download_path: (access == TrustCenterDocumentAccess::Public)
                        .then(|| public_download_path(slug, &id)),
                    id,
                    title,
                    access,
                }),
                _ => None,
            };
            (
                family_of(row.origin, &row.framework).map(|family| family.name),
                PublicFramework {
                    name: row.name,
                    mark: (row.origin == Origin::Shipped).then_some(row.framework.clone()),
                    status: row.status,
                    certificate,
                },
            )
        })
        .collect();
    Ok(fold_families(frameworks))
}

/// The active frameworks as visitors see them: the parts of a framework shipped in parts (SOC 2)
/// as one entry under its name, at the place of its first part.
fn fold_families(packs: Vec<(Option<&'static str>, PublicFramework)>) -> Vec<PublicFramework> {
    let mut frameworks: Vec<(Option<&'static str>, PublicFramework)> = Vec::new();
    for (family, mut framework) in packs {
        match frameworks
            .iter_mut()
            .find(|(listed, _)| listed.is_some() && *listed == family)
        {
            Some((_, listed)) => merge_part(listed, framework),
            None => {
                if let Some(name) = family {
                    name.clone_into(&mut framework.name);
                }
                frameworks.push((family, framework));
            }
        }
    }
    frameworks
        .into_iter()
        .map(|(_, framework)| framework)
        .collect()
}

/// Folds one more active part into its framework's entry. The operator page states one status
/// for the whole framework; parts stated apart read as in progress while any part is, and the
/// first published proof stands.
fn merge_part(listed: &mut PublicFramework, part: PublicFramework) {
    listed.status = match (listed.status, part.status) {
        (Some(FrameworkStatus::InProgress), _) | (_, Some(FrameworkStatus::InProgress)) => {
            Some(FrameworkStatus::InProgress)
        }
        (status, None) | (None, status) => status,
        (Some(FrameworkStatus::Compliant), Some(FrameworkStatus::Compliant)) => {
            Some(FrameworkStatus::Compliant)
        }
    };
    if listed.certificate.is_none() {
        listed.certificate = part.certificate;
    }
}

/// Replaces what the public page says about the workspace's frameworks. Each entry names an
/// active framework at most once, and a certificate must be published now.
pub(crate) async fn store_frameworks(
    connection: &mut PgConnection,
    workspace_id: &str,
    input: Vec<FrameworkSetting>,
) -> Result<(), AppError> {
    let mut pack_ids = Vec::new();
    let mut statuses = Vec::new();
    let mut certificates = Vec::new();
    for entry in input {
        let pack_id = parse_positive_id(&entry.pack_id).ok_or_else(invalid)?;
        let certificate = entry.certificate_id.filter(|id| !id.trim().is_empty());
        if pack_ids.contains(&pack_id) {
            return Err(invalid());
        }
        if entry.status.is_none() && certificate.is_none() {
            continue;
        }
        pack_ids.push(pack_id);
        statuses.push(entry.status.map(|status| match status {
            FrameworkStatus::InProgress => "in_progress",
            FrameworkStatus::Compliant => "compliant",
        }));
        certificates.push(certificate);
    }
    let statement = format!(
        "SELECT count(*) FROM {ACTIVE_FRAMEWORKS} WHERE p.workspace_id = $1 AND p.id = ANY($2)"
    );
    let active: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .bind(&pack_ids)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let cited: Vec<&str> = certificates.iter().flatten().map(String::as_str).collect();
    let published: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT id) FROM trust_center_documents
         WHERE workspace_id = $1 AND id = ANY($2) AND withdrawn_at IS NULL",
    )
    .bind(workspace_id)
    .bind(&cited)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut distinct_cited = cited.clone();
    distinct_cited.sort_unstable();
    distinct_cited.dedup();
    if active != pack_ids.len() as i64 || published != distinct_cited.len() as i64 {
        return Err(invalid());
    }
    sqlx::query("DELETE FROM trust_center_frameworks WHERE workspace_id = $1")
        .bind(workspace_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO trust_center_frameworks
             (workspace_id, pack_id, status, certificate_publication_id)
         SELECT $1, row.pack_id, row.status, row.certificate
         FROM unnest($2::bigint[], $3::text[], $4::text[]) AS row(pack_id, status, certificate)",
    )
    .bind(workspace_id)
    .bind(&pack_ids)
    .bind(&statuses)
    .bind(&certificates)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_lowercased_deduplicated_and_validated() {
        assert_eq!(
            domains(vec![
                " Example.COM ".into(),
                "@example.com".into(),
                "buyer.example".into()
            ])
            .unwrap(),
            vec!["buyer.example".to_owned(), "example.com".to_owned()]
        );
        for bad in ["", "localhost", "exa mple.com", "*.example.com", "10.0.0.1"] {
            assert!(domains(vec![bad.into()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn approved_domain_matches_the_whole_domain_only() {
        let list = vec!["example.com".to_owned()];
        assert_eq!(
            approved_domain("ana@Example.com", &list),
            Some("example.com")
        );
        assert_eq!(approved_domain("ana@sub.example.com", &list), None);
        assert_eq!(approved_domain("ana@example.com.evil.test", &list), None);
        assert_eq!(approved_domain("no-at-sign", &list), None);
    }

    #[test]
    fn links_and_addresses_must_be_https_and_one_line() {
        assert!(https_url(Some("http://example.com")).is_err());
        assert!(https_url(Some("https://user@example.com")).is_err());
        assert_eq!(https_url(Some("  ")).unwrap(), None);
        assert!(
            links(vec![TrustCenterLink {
                label: "Status\npage".into(),
                url: "https://status.example.com".into()
            }])
            .is_err()
        );
        assert_eq!(contact_email(Some("")).unwrap(), None);
        assert!(contact_email(Some("not an email")).is_err());
    }

    fn listed(
        family: Option<&'static str>,
        name: &str,
        status: Option<FrameworkStatus>,
        certificate: Option<&str>,
    ) -> (Option<&'static str>, PublicFramework) {
        (
            family,
            PublicFramework {
                name: name.to_owned(),
                mark: None,
                status,
                certificate: certificate.map(|id| PublicCertificate {
                    id: id.to_owned(),
                    title: format!("Report {id}"),
                    access: TrustCenterDocumentAccess::OnRequest,
                    download_path: None,
                }),
            },
        )
    }

    #[test]
    fn a_framework_shipped_in_parts_is_listed_once_under_its_name() {
        let soc2 = Some("SOC 2");
        let shown = fold_families(vec![
            listed(None, "ISO/IEC 27001", None, None),
            listed(
                soc2,
                "SOC 2 Availability",
                Some(FrameworkStatus::Compliant),
                None,
            ),
            listed(
                soc2,
                "SOC 2 Security (Common Criteria)",
                Some(FrameworkStatus::Compliant),
                Some("7"),
            ),
        ]);
        assert_eq!(shown.len(), 2);
        assert_eq!(shown[0].name, "ISO/IEC 27001");
        assert_eq!(shown[1].name, "SOC 2");
        assert_eq!(shown[1].status, Some(FrameworkStatus::Compliant));
        assert_eq!(
            shown[1].certificate.as_ref().map(|proof| proof.id.as_str()),
            Some("7")
        );
    }

    #[test]
    fn a_part_in_progress_keeps_the_framework_in_progress() {
        let soc2 = Some("SOC 2");
        for parts in [
            [
                Some(FrameworkStatus::Compliant),
                Some(FrameworkStatus::InProgress),
            ],
            [
                Some(FrameworkStatus::InProgress),
                Some(FrameworkStatus::Compliant),
            ],
            [None, Some(FrameworkStatus::InProgress)],
        ] {
            let shown = fold_families(
                parts
                    .iter()
                    .map(|status| listed(soc2, "SOC 2 part", *status, None))
                    .collect(),
            );
            assert_eq!(
                shown[0].status,
                Some(FrameworkStatus::InProgress),
                "{parts:?}"
            );
        }
        let unstated = fold_families(vec![
            listed(soc2, "a", None, None),
            listed(soc2, "b", None, None),
        ]);
        assert_eq!(unstated[0].status, None);
    }
}
