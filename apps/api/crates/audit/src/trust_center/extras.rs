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

use super::{
    TrustCenterDocumentAccess, UnprovenStatus, proof_expiry::EXPIRED, public_download_path,
};
use crate::{
    AppError, ErrorCode,
    errors::{self, conflict, invalid},
    framework_packs::{
        Origin,
        families::{family_of, same_family_sql},
    },
    limits::TITLE_MAX,
    validation::{parse_positive_id, single_line_text, valid_mailbox},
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

/// One framework entry of a settings update. A part of SOC 2 that names a document without a status is stored as
/// `compliant` while another part is.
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
pub(super) const ACTIVE_FRAMEWORKS: &str = "framework_packs p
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
        Some(value) => valid_mailbox(value).map(Some).ok_or_else(invalid),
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

/// Mail services anyone can sign up to: never an organisation's own domain, so an address there says
/// nothing about who asks. The web app keeps the same list (`src/shared/publicMailDomains.ts`).
const PUBLIC_MAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "outlook.de",
    "outlook.fr",
    "outlook.es",
    "outlook.it",
    "outlook.pt",
    "outlook.be",
    "outlook.at",
    "outlook.dk",
    "outlook.ie",
    "outlook.jp",
    "outlook.co.th",
    "outlook.com.br",
    "outlook.com.tr",
    "outlook.com.au",
    "hotmail.com",
    "hotmail.co.uk",
    "hotmail.fr",
    "hotmail.de",
    "hotmail.es",
    "hotmail.it",
    "hotmail.nl",
    "hotmail.be",
    "hotmail.se",
    "hotmail.no",
    "hotmail.dk",
    "hotmail.fi",
    "hotmail.ch",
    "hotmail.gr",
    "hotmail.ca",
    "hotmail.co.jp",
    "hotmail.co.th",
    "hotmail.com.br",
    "hotmail.com.tr",
    "hotmail.com.ar",
    "hotmail.com.au",
    "live.com",
    "windowslive.com",
    "live.co.uk",
    "live.fr",
    "live.de",
    "live.nl",
    "live.it",
    "live.be",
    "live.se",
    "live.no",
    "live.dk",
    "live.ca",
    "live.jp",
    "live.cn",
    "live.com.au",
    "live.com.mx",
    "live.com.pt",
    "msn.com",
    "yahoo.com",
    "yahoo.co.uk",
    "yahoo.fr",
    "yahoo.de",
    "yahoo.es",
    "yahoo.it",
    "yahoo.nl",
    "yahoo.ie",
    "yahoo.gr",
    "yahoo.se",
    "yahoo.pl",
    "yahoo.ro",
    "yahoo.ca",
    "yahoo.in",
    "yahoo.co.in",
    "yahoo.co.jp",
    "yahoo.co.id",
    "yahoo.co.kr",
    "yahoo.com.br",
    "yahoo.com.tr",
    "yahoo.com.ar",
    "yahoo.com.mx",
    "yahoo.com.au",
    "yahoo.com.hk",
    "yahoo.com.sg",
    "yahoo.com.tw",
    "yahoo.com.ph",
    "yahoo.com.vn",
    "ymail.com",
    "rocketmail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "aol.co.uk",
    "aol.de",
    "aol.fr",
    "aim.com",
    "proton.me",
    "protonmail.com",
    "protonmail.ch",
    "pm.me",
    "tutanota.com",
    "tutanota.de",
    "tuta.io",
    "tuta.com",
    "tutamail.com",
    "gmx.com",
    "gmx.net",
    "gmx.de",
    "gmx.at",
    "gmx.ch",
    "gmx.fr",
    "gmx.es",
    "gmx.co.uk",
    "mail.com",
    "email.com",
    "web.de",
    "t-online.de",
    "freenet.de",
    "posteo.de",
    "mailbox.org",
    "orange.fr",
    "wanadoo.fr",
    "free.fr",
    "sfr.fr",
    "laposte.net",
    "bbox.fr",
    "neuf.fr",
    "libero.it",
    "virgilio.it",
    "alice.it",
    "tiscali.it",
    "tin.it",
    "btinternet.com",
    "sky.com",
    "virginmedia.com",
    "talktalk.net",
    "ntlworld.com",
    "blueyonder.co.uk",
    "ziggo.nl",
    "kpnmail.nl",
    "xs4all.nl",
    "planet.nl",
    "hetnet.nl",
    "home.nl",
    "telenet.be",
    "skynet.be",
    "bluewin.ch",
    "hispeed.ch",
    "telefonica.net",
    "sapo.pt",
    "wp.pl",
    "o2.pl",
    "onet.pl",
    "interia.pl",
    "seznam.cz",
    "centrum.cz",
    "mynet.com",
    "uol.com.br",
    "bol.com.br",
    "terra.com.br",
    "ig.com.br",
    "yandex.com",
    "yandex.ru",
    "yandex.com.tr",
    "ya.ru",
    "mail.ru",
    "bk.ru",
    "inbox.ru",
    "list.ru",
    "rambler.ru",
    "ukr.net",
    "comcast.net",
    "verizon.net",
    "att.net",
    "sbcglobal.net",
    "cox.net",
    "charter.net",
    "bellsouth.net",
    "rogers.com",
    "shaw.ca",
    "bigpond.com",
    "rediffmail.com",
    "naver.com",
    "hanmail.net",
    "daum.net",
    "docomo.ne.jp",
    "ezweb.ne.jp",
    "softbank.ne.jp",
    "qq.com",
    "foxmail.com",
    "163.com",
    "126.com",
    "yeah.net",
    "sina.com",
    "sohu.com",
    "aliyun.com",
    "zoho.com",
    "fastmail.com",
    "fastmail.fm",
    "hey.com",
    "hushmail.com",
    "mailinator.com",
    "yopmail.com",
];

/// The domains whose requests are approved on arrival, after an edit. A public mail service is
/// refused as a new entry; one that `existing` already holds stays, so an upgrade changes nothing.
pub(crate) fn approved_domains(
    input: Vec<String>,
    existing: &[String],
) -> Result<Vec<String>, AppError> {
    let domains = domains(input)?;
    if domains
        .iter()
        .any(|domain| PUBLIC_MAIL_DOMAINS.contains(&domain.as_str()) && !existing.contains(domain))
    {
        return Err(invalid());
    }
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

/// Every active framework as visitors see it: a certificate shows only while it is published and valid.
/// A framework stated as compliant whose certificate expired is listed by name only.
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
        expired: bool,
    }
    let statement = format!(
        "SELECT p.origin, p.framework, p.name, f.status, t.id AS certificate_id, t.public_title AS certificate_title,
                t.access AS certificate_access, {EXPIRED} AS expired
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
    // One status is stated for a whole framework, so an expired part takes it from every part.
    let expired_families: Vec<&'static str> = rows
        .iter()
        .filter(|row| row.expired && row.status == Some(FrameworkStatus::Compliant))
        .filter_map(|row| family_of(row.origin, &row.framework).map(|family| family.name))
        .collect();
    let frameworks = rows
        .into_iter()
        .map(|mut row| {
            let family = family_of(row.origin, &row.framework).map(|family| family.name);
            if row.expired {
                row.certificate_id = None;
            }
            if row.status == Some(FrameworkStatus::Compliant)
                && (row.expired || family.is_some_and(|name| expired_families.contains(&name)))
            {
                row.status = None;
                row.certificate_id = None;
            }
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
                family,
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

/// What a withdrawal did to the frameworks its document proved.
pub(crate) struct Restated {
    /// What a framework is stated as changed.
    pub(crate) changed: bool,
    /// The answer that decided about a listed framework; one that decided nothing is not recorded.
    pub(crate) decided: Option<UnprovenStatus>,
}

/// Restates the frameworks shown as compliant with publication `proof`, which is being withdrawn,
/// and tells what it did. Refused while one is listed and `status` is not given, or keeps
/// "Compliant" for a proof that expired: visitors would read it with nothing behind it. A framework
/// that is not active is on no page, so nobody can be asked about it: it loses its status, or it
/// would read "Compliant" as soon as it is activated again.
pub(crate) async fn restate_unproven(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    proof: &str,
    status: Option<UnprovenStatus>,
) -> Result<Restated, AppError> {
    // A save of the settings holds this lock while it replaces the frameworks, also the first
    // save, when there is no row to lock yet.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('trust_center_settings:' || $1, 0))",
    )
    .bind(workspace_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let statement = format!(
        "UPDATE trust_center_frameworks SET status = NULL
         WHERE workspace_id = $1 AND certificate_publication_id = $2 AND status = 'compliant'
           AND pack_id NOT IN (SELECT p.id FROM {ACTIVE_FRAMEWORKS} WHERE p.workspace_id = $1)"
    );
    let inactive = sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .bind(proof)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?
        .rows_affected();
    // What is left is active.
    let next = match status {
        Some(UnprovenStatus::Keep) => Some("compliant"),
        Some(UnprovenStatus::InProgress) => Some("in_progress"),
        Some(UnprovenStatus::Unset) | None => None,
    };
    // Past its last day the proof had already taken "Compliant" off the page: keeping it would bring it back
    // with nothing behind it.
    let expired: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {EXPIRED} FROM trust_center_documents t WHERE t.workspace_id = $1 AND t.id = $2"
    )))
    .bind(workspace_id)
    .bind(proof)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let undecided = match status {
        None => true,
        Some(UnprovenStatus::Keep) => expired,
        Some(UnprovenStatus::InProgress | UnprovenStatus::Unset) => false,
    };
    let proven: Vec<i64> = sqlx::query_scalar(
        "UPDATE trust_center_frameworks SET status = $3
         WHERE workspace_id = $1 AND certificate_publication_id = $2 AND status = 'compliant'
         RETURNING pack_id",
    )
    .bind(workspace_id)
    .bind(proof)
    .bind(next)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let active = proven.len();
    if active > 0 && undecided {
        // The caller's transaction ends here, so nothing above is kept.
        return Err(conflict(ErrorCode::FrameworkStatusUndecided));
    }
    if active > 0 && !matches!(status, Some(UnprovenStatus::Keep)) {
        restate_families(&mut *connection, workspace_id, &proven, next, expired).await?;
    }
    if active > 0 || inactive > 0 {
        // Settings opened before this must not write the old status or the withdrawn proof back.
        sqlx::query(
            "UPDATE trust_center_settings
             SET updated_at = statement_timestamp(), updated_by_member_id = $2
             WHERE workspace_id = $1",
        )
        .bind(workspace_id)
        .bind(member_id)
        .execute(connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(Restated {
        changed: inactive > 0 || (active > 0 && !matches!(status, Some(UnprovenStatus::Keep))),
        decided: status.filter(|_| active > 0),
    })
}

/// Gives the parts of the frameworks that packs `proven` belong to the status `next`: the member gave one
/// answer for the whole framework, so no part may keep "Compliant" with nothing behind it. A part that names
/// another published document keeps its status, unless the withdrawn proof had `ended`. The page had then
/// dropped "Compliant" for the framework, and the answer covers every part, also one "In progress". A part
/// that is not active is on no page: with nothing behind it, its row goes, or it would bring the word back.
async fn restate_families(
    connection: &mut PgConnection,
    workspace_id: &str,
    proven: &[i64],
    next: Option<&str>,
    ended: bool,
) -> Result<(), AppError> {
    let same_family = same_family_sql("own", "other");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM trust_center_frameworks stated
         USING framework_packs own, framework_packs other
         WHERE stated.workspace_id = $1 AND stated.status = 'compliant'
           AND (own.workspace_id, own.id) = (stated.workspace_id, stated.pack_id)
           AND other.workspace_id = $1 AND other.id = ANY($2) AND {same_family}
           AND stated.pack_id NOT IN (SELECT p.id FROM {ACTIVE_FRAMEWORKS} WHERE p.workspace_id = $1)
           AND NOT EXISTS (
               SELECT 1 FROM trust_center_documents t
               WHERE (t.workspace_id, t.id) = (stated.workspace_id, stated.certificate_publication_id)
                 AND t.withdrawn_at IS NULL
           )"
    )))
    .bind(workspace_id)
    .bind(proven)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let mut packs = framework_parts(&mut *connection, workspace_id, proven).await?;
    if !ended {
        packs = sqlx::query_scalar(
            "SELECT f.pack_id FROM trust_center_frameworks f
             WHERE f.workspace_id = $1 AND f.pack_id = ANY($2) AND f.status = 'compliant'
               AND NOT EXISTS (
                   SELECT 1 FROM trust_center_documents t
                   WHERE (t.workspace_id, t.id) = (f.workspace_id, f.certificate_publication_id)
                     AND t.withdrawn_at IS NULL
               )",
        )
        .bind(workspace_id)
        .bind(&packs)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    // A row says a status, a document or both: a part left with neither has nothing to say.
    if next.is_none() {
        sqlx::query(
            "DELETE FROM trust_center_frameworks
             WHERE workspace_id = $1 AND pack_id = ANY($2) AND certificate_publication_id IS NULL",
        )
        .bind(workspace_id)
        .bind(&packs)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    sqlx::query(
        "UPDATE trust_center_frameworks SET status = $3
         WHERE workspace_id = $1 AND pack_id = ANY($2) AND status IS NOT NULL",
    )
    .bind(workspace_id)
    .bind(&packs)
    .bind(next)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// The active packs `packs` names, with every other active part of the frameworks they belong to.
async fn framework_parts(
    connection: &mut PgConnection,
    workspace_id: &str,
    packs: &[i64],
) -> Result<Vec<i64>, AppError> {
    let statement = format!(
        "SELECT p.id, p.origin, p.framework
         FROM {ACTIVE_FRAMEWORKS} WHERE p.workspace_id = $1"
    );
    let active: Vec<(i64, Origin, String)> = sqlx::query_as(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    let family = |origin: Origin, framework: &str| family_of(origin, framework).map(|it| it.name);
    let named: Vec<&str> = active
        .iter()
        .filter(|(id, ..)| packs.contains(id))
        .filter_map(|(_, origin, framework)| family(*origin, framework))
        .collect();
    Ok(active
        .iter()
        .filter(|(id, origin, framework)| {
            packs.contains(id)
                || family(*origin, framework).is_some_and(|name| named.contains(&name))
        })
        .map(|(id, ..)| *id)
        .collect())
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
    // The status is stated for a whole framework, so a part that only names a document shares "Compliant" with the
    // others. The day that document ends or is withdrawn then counts for the framework.
    for index in 0..pack_ids.len() {
        if statuses[index].is_some() || !statuses.contains(&Some("compliant")) {
            continue;
        }
        let parts =
            framework_parts(&mut *connection, workspace_id, &pack_ids[index..=index]).await?;
        if pack_ids
            .iter()
            .zip(&statuses)
            .any(|(id, status)| *status == Some("compliant") && parts.contains(id))
        {
            statuses[index] = Some("compliant");
        }
    }
    // A proof past its last day had taken "Compliant" off the page for the whole framework. The word comes back only
    // with a valid document on one of its parts.
    let ended: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT f.pack_id FROM trust_center_frameworks f
         JOIN trust_center_documents t
           ON (t.workspace_id, t.id) = (f.workspace_id, f.certificate_publication_id)
         WHERE f.workspace_id = $1 AND t.withdrawn_at IS NULL AND {EXPIRED}"
    )))
    .bind(workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !ended.is_empty() {
        let expired: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT t.id FROM trust_center_documents t
             WHERE t.workspace_id = $1 AND t.id = ANY($2) AND {EXPIRED}"
        )))
        .bind(workspace_id)
        .bind(&cited)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        for pack in ended {
            let parts = framework_parts(&mut *connection, workspace_id, &[pack]).await?;
            // What each part states after this save, and whether its document is past its day.
            let next: Vec<(Option<&str>, Option<bool>)> = pack_ids
                .iter()
                .zip(statuses.iter().zip(&certificates))
                .filter(|(id, _)| parts.contains(id))
                .map(|(_, (status, certificate))| {
                    let past = certificate.as_ref().map(|id| expired.contains(id));
                    (*status, past)
                })
                .collect();
            let states = |status: &str| next.iter().any(|(stated, _)| *stated == Some(status));
            // The page drops the word itself while a part names an ended document.
            if !states("compliant") || next.iter().any(|(_, past)| past.is_some()) {
                continue;
            }
            if !states("in_progress") {
                return Err(conflict(ErrorCode::FrameworkStatusUndecided));
            }
            // The page reads "In progress" while any part is. Every part says so from here on, or the word
            // would come back once that part is off.
            for (id, status) in pack_ids.iter().zip(&mut statuses) {
                if parts.contains(id) {
                    *status = Some("in_progress");
                }
            }
        }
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
