//! Shipped starter vendor catalog: common SaaS vendors with vendor-stated links, legal entities,
//! hosting notes, and certifications. Defaults live in
//! `apps/api/vendor-catalog/vendor-catalog.json`; see `docs/vendor-register.md`.

use std::{collections::HashSet, io, sync::OnceLock};

use axum::{Json, extract::State, http::HeaderMap};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    limits::{TEXT_MAX, TITLE_MAX},
    validation::text,
};

const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor-catalog/vendor-catalog.json"
));
const FORMAT_VERSION: u32 = 1;

/// The 14 vendor categories used by the shipped starter catalog.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum VendorCategory {
    AiProviders,
    AnalyticsAndProduct,
    CloudInfrastructure,
    CommunicationAndEmailDelivery,
    CrmSupportAndMarketing,
    DataAndDatabases,
    DeveloperAndCode,
    ESignatureAndDocuments,
    IdentityAndAccess,
    MonitoringAndIncident,
    PaymentsAndFinance,
    PeopleHrAndRecruiting,
    ProductivityAndCollaboration,
    SecurityAndEndpoint,
}

/// How an operator obtains a vendor's stated certification or report.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CertificationAccess {
    Public,
    TrustPortal,
    OnRequest,
    Gated,
}

/// Provenance of a catalog certification claim. Catalog entries are always vendor-stated and
/// never independently verified.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificationBasis {
    /// Stated by the vendor on the linked page; not independently verified.
    StatedByVendor,
}

/// One legal entity listed by a catalog vendor. Vendors with regional contracting entities keep
/// the full list rather than picking one country for the operator.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogLegalEntity {
    pub name: String,
    #[schema(required = true)]
    pub country: Option<String>,
    #[schema(required = true)]
    pub role: Option<String>,
    #[schema(required = true)]
    pub source_url: Option<String>,
    #[schema(required = true)]
    pub date_read: Option<NaiveDate>,
}

/// Vendor-stated hosting and data residency options.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogHosting {
    #[schema(required = true)]
    pub regions: Option<String>,
    #[schema(required = true)]
    pub eu_data_residency_offered: Option<bool>,
    #[schema(required = true)]
    pub source_url: Option<String>,
    #[schema(required = true)]
    pub date_read: Option<NaiveDate>,
}

/// One certification or assurance claim stated by the vendor on a public source page.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogCertification {
    #[serde(rename = "type")]
    pub kind: String,
    #[schema(required = true)]
    pub scope: Option<String>,
    #[schema(required = true)]
    pub period_or_expiry: Option<String>,
    #[schema(required = true)]
    pub access: Option<CertificationAccess>,
    /// Always `stated_by_vendor`; never independently verified.
    pub basis: CertificationBasis,
    pub source_url: String,
    pub date_read: NaiveDate,
}

/// One starter vendor entry. Contains vendor facts only; workspace fields (`dataShared`,
/// `processingRole`, `tierAnswers`, `computedTier`) are never carried in the catalog.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogVendor {
    pub id: String,
    pub name: String,
    #[schema(required = true)]
    pub parent: Option<String>,
    pub category: VendorCategory,
    pub service: String,
    pub website: String,
    pub legal_entities: Vec<CatalogLegalEntity>,
    /// Descriptive hint of the data the vendor typically handles; never written to a register
    /// record as `dataShared`.
    pub typical_data_access: Vec<String>,
    #[schema(required = true)]
    pub hosting: Option<CatalogHosting>,
    #[schema(required = true)]
    pub trust_page_url: Option<String>,
    #[schema(required = true)]
    pub security_page_url: Option<String>,
    #[schema(required = true)]
    pub privacy_policy_url: Option<String>,
    #[schema(required = true)]
    pub dpa_url: Option<String>,
    #[schema(required = true)]
    pub subprocessors_url: Option<String>,
    #[schema(required = true)]
    pub status_page_url: Option<String>,
    #[schema(required = true)]
    pub security_contact: Option<String>,
    pub certifications: Vec<CatalogCertification>,
    pub last_checked: NaiveDate,
}

/// The starter vendor catalog as shipped on disk.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorCatalog {
    pub format_version: u32,
    pub note: String,
    pub vendors: Vec<CatalogVendor>,
}

/// API response for `GET /api/vendors/catalog`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorCatalogResponse {
    access: Member,
    format_version: u32,
    note: String,
    vendors: Vec<CatalogVendor>,
}

fn check_text(value: &str, maximum: usize, field: &str) -> Result<String, String> {
    text(value, maximum).map_err(|_| format!("{field} must be 1 to {maximum} characters"))
}

pub(crate) fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= TITLE_MAX
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

const HTTPS_PREFIX: &str = "https://";

/// An https URL written out as `https://` and a host, no credentials, no whitespace and at most
/// `TEXT_MAX` characters: the links of the catalog and of the register. The parser alone also takes
/// `https:host`, `https:/path`, `https:\path` and `https:///host`, which a browser reads as a path on
/// the page the link is shown on, and `https://@host`, so the text itself must have the form.
pub(crate) fn is_https_link(value: &str) -> bool {
    if value.chars().count() > TEXT_MAX
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    let Some((scheme, after_scheme)) = value.split_at_checked(HTTPS_PREFIX.len()) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case(HTTPS_PREFIX) {
        return false;
    }
    let authority = after_scheme
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    Url::parse(value).is_ok_and(|parsed| {
        parsed.scheme() == "https"
            && parsed.host_str().is_some_and(|host| !host.is_empty())
            && parsed.username().is_empty()
            && parsed.password().is_none()
    })
}

fn check_url(value: &str, field: &str) -> Result<(), String> {
    if is_https_link(value) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be an https URL with a host, no credentials and no surrounding whitespace"
        ))
    }
}

/// The file as read; each vendor is then parsed on its own so an error names the vendor.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CatalogFile {
    format_version: u32,
    note: String,
    vendors: Vec<serde_json::Value>,
}

fn parse(source: &str) -> Result<VendorCatalog, String> {
    let file: CatalogFile = serde_json::from_str(source).map_err(|error| error.to_string())?;
    if file.format_version != FORMAT_VERSION {
        return Err(format!("format version must be {FORMAT_VERSION}"));
    }
    let note = check_text(&file.note, TEXT_MAX, "catalog note")?;
    if file.vendors.is_empty() {
        return Err("catalog must contain at least one vendor".to_owned());
    }
    let mut vendors = Vec::with_capacity(file.vendors.len());
    for (index, value) in file.vendors.into_iter().enumerate() {
        let label = value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| format!("vendor {}", index + 1), str::to_owned);
        let vendor = serde_json::from_value::<CatalogVendor>(value)
            .map_err(|error| format!("{label}: {error}"))?;
        vendors.push(vendor);
    }
    let mut catalog = VendorCatalog {
        format_version: file.format_version,
        note,
        vendors,
    };
    let mut ids = HashSet::with_capacity(catalog.vendors.len());
    let mut names = HashSet::with_capacity(catalog.vendors.len());
    for vendor in &mut catalog.vendors {
        if !valid_slug(&vendor.id) {
            return Err(format!("{}: invalid vendor id", vendor.id));
        }
        if !ids.insert(vendor.id.clone()) {
            return Err(format!("{}: duplicate vendor id", vendor.id));
        }
        let id = vendor.id.clone();
        vendor.name = check_text(&vendor.name, TITLE_MAX, &format!("{id} name"))?;
        if !names.insert(vendor.name.to_lowercase()) {
            return Err(format!("{id}: duplicate vendor name: {}", vendor.name));
        }
        vendor.service = check_text(&vendor.service, TEXT_MAX, &format!("{id} service"))?;
        if let Some(parent) = &vendor.parent
            && !valid_slug(parent)
        {
            return Err(format!("{id}: invalid parent id"));
        }
        check_url(&vendor.website, &format!("{id} website"))?;
        for entity in &mut vendor.legal_entities {
            entity.name = check_text(&entity.name, TITLE_MAX, &format!("{id} legal entity name"))?;
            if let Some(country) = &mut entity.country {
                *country = check_text(country, TITLE_MAX, &format!("{id} country"))?;
            }
            if let Some(role) = &mut entity.role {
                *role = check_text(role, TEXT_MAX, &format!("{id} legal entity role"))?;
            }
            if let Some(url) = &entity.source_url {
                check_url(url, &format!("{id} legal entity sourceUrl"))?;
            }
        }
        for hint in &mut vendor.typical_data_access {
            *hint = check_text(hint, TITLE_MAX, &format!("{id} typicalDataAccess"))?;
        }
        if let Some(hosting) = &mut vendor.hosting {
            if let Some(regions) = &mut hosting.regions {
                *regions = check_text(regions, TEXT_MAX, &format!("{id} hosting regions"))?;
            }
            if let Some(url) = &hosting.source_url {
                check_url(url, &format!("{id} hosting sourceUrl"))?;
            }
        }
        for (label, url) in [
            ("trustPageUrl", &vendor.trust_page_url),
            ("securityPageUrl", &vendor.security_page_url),
            ("privacyPolicyUrl", &vendor.privacy_policy_url),
            ("dpaUrl", &vendor.dpa_url),
            ("subprocessorsUrl", &vendor.subprocessors_url),
            ("statusPageUrl", &vendor.status_page_url),
        ] {
            if let Some(url) = url {
                check_url(url, &format!("{id} {label}"))?;
            }
        }
        if let Some(contact) = &mut vendor.security_contact {
            *contact = check_text(contact, TEXT_MAX, &format!("{id} securityContact"))?;
        }
        for cert in &mut vendor.certifications {
            cert.kind = check_text(&cert.kind, TITLE_MAX, &format!("{id} certification type"))?;
            if let Some(scope) = &mut cert.scope {
                *scope = check_text(scope, TEXT_MAX, &format!("{id} certification scope"))?;
            }
            if let Some(period) = &mut cert.period_or_expiry {
                *period = check_text(
                    period,
                    TEXT_MAX,
                    &format!("{id} certification periodOrExpiry"),
                )?;
            }
            check_url(&cert.source_url, &format!("{id} certification sourceUrl"))?;
        }
    }
    Ok(catalog)
}

fn loaded() -> &'static Result<VendorCatalog, String> {
    static CATALOG: OnceLock<Result<VendorCatalog, String>> = OnceLock::new();
    CATALOG.get_or_init(|| parse(SHIPPED))
}

fn startup_check(loaded: &Result<VendorCatalog, String>) -> io::Result<()> {
    loaded
        .as_ref()
        .map(|_| ())
        .map_err(|error| io::Error::other(format!("vendor catalog is invalid: {error}")))
}

/// Validates the shipped starter vendor catalog before the server starts.
pub fn require_valid() -> io::Result<()> {
    startup_check(loaded())
}

/// The shipped catalog; startup refuses an invalid one, so the error is only a safeguard.
pub fn shipped() -> Result<&'static VendorCatalog, AppError> {
    loaded()
        .as_ref()
        .map_err(|_| AppError::internal(ErrorCode::VendorCatalogUnavailable))
}

#[utoipa::path(
    get,
    path = "/api/vendors/catalog",
    operation_id = "listVendorCatalog",
    responses(
        (status = 200, description = "Shipped starter vendor catalog; facts and certifications are vendor-stated and never independently verified, and no workspace tiering answers are included", body = VendorCatalogResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the starter vendor catalog", body = ApiError),
        (status = 404, description = "Vendor catalog unavailable in this workspace", body = ApiError),
        (status = 500, description = "Vendor catalog could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<VendorCatalogResponse>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let catalog = shipped()?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VendorCatalogResponse {
        access: member,
        format_version: catalog.format_version,
        note: catalog.note.clone(),
        vendors: catalog.vendors.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};

    use super::*;

    fn shipped_json_ref() -> &'static Value {
        static PARSED: OnceLock<Value> = OnceLock::new();
        PARSED.get_or_init(|| serde_json::from_str(SHIPPED).unwrap())
    }

    fn single_vendor_catalog() -> Value {
        static SINGLE: OnceLock<Value> = OnceLock::new();
        SINGLE
            .get_or_init(|| {
                let shipped = shipped_json_ref();
                let vendor = shipped["vendors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|vendor| {
                        vendor["legalEntities"]
                            .as_array()
                            .is_some_and(|entities| !entities.is_empty())
                            && vendor["hosting"].is_object()
                            && vendor["certifications"]
                                .as_array()
                                .is_some_and(|certs| !certs.is_empty())
                    })
                    .expect("a vendor with a legal entity, hosting and a certification")
                    .clone();
                json!({
                    "formatVersion": shipped["formatVersion"],
                    "note": shipped["note"],
                    "vendors": [vendor],
                })
            })
            .clone()
    }

    fn two_vendor_catalog() -> Value {
        let shipped = shipped_json_ref();
        let vendors = shipped["vendors"].as_array().unwrap();
        json!({
            "formatVersion": shipped["formatVersion"],
            "note": shipped["note"],
            "vendors": [vendors[0].clone(), vendors[1].clone()],
        })
    }

    #[test]
    fn shipped_catalog_passes_require_valid() {
        assert!(require_valid().is_ok());
        let catalog = parse(SHIPPED).unwrap();
        assert_eq!(Ok(&catalog), loaded().as_ref());
        assert_eq!(catalog.vendors.len(), 235);
        assert!(
            !SHIPPED.contains('\u{2014}'),
            "shipped catalog must not contain em dashes"
        );
        let categories: BTreeSet<VendorCategory> = catalog
            .vendors
            .iter()
            .map(|vendor| vendor.category)
            .collect();
        assert_eq!(categories.len(), 14);
        for vendor in &catalog.vendors {
            for cert in &vendor.certifications {
                assert_eq!(cert.basis, CertificationBasis::StatedByVendor);
            }
        }
    }

    #[test]
    fn format_version_mismatch_stops_startup() {
        let mut broken = single_vendor_catalog();
        broken["formatVersion"] = json!(FORMAT_VERSION + 1);
        assert!(startup_check(&parse(&broken.to_string())).is_err());
    }

    #[test]
    fn empty_vendor_list_stops_startup() {
        let mut broken = single_vendor_catalog();
        broken["vendors"] = json!([]);
        assert!(startup_check(&parse(&broken.to_string())).is_err());
    }

    #[test]
    fn name_over_register_limit_stops_startup() {
        let mut at_limit = single_vendor_catalog();
        at_limit["vendors"][0]["name"] = json!("a".repeat(TITLE_MAX));
        assert!(startup_check(&parse(&at_limit.to_string())).is_ok());

        let mut over_limit = single_vendor_catalog();
        over_limit["vendors"][0]["name"] = json!("a".repeat(TITLE_MAX + 1));
        assert!(startup_check(&parse(&over_limit.to_string())).is_err());
    }

    #[test]
    fn service_over_register_limit_stops_startup() {
        let mut at_limit = single_vendor_catalog();
        at_limit["vendors"][0]["service"] = json!("a".repeat(TEXT_MAX));
        assert!(startup_check(&parse(&at_limit.to_string())).is_ok());

        let mut over_limit = single_vendor_catalog();
        over_limit["vendors"][0]["service"] = json!("a".repeat(TEXT_MAX + 1));
        assert!(startup_check(&parse(&over_limit.to_string())).is_err());
    }

    #[test]
    fn country_and_legal_entity_name_over_limit_stop_startup() {
        let base = single_vendor_catalog();

        let mut at_limit = base.clone();
        at_limit["vendors"][0]["legalEntities"][0]["country"] = json!("a".repeat(TITLE_MAX));
        assert!(startup_check(&parse(&at_limit.to_string())).is_ok());

        let mut country_over = base.clone();
        country_over["vendors"][0]["legalEntities"][0]["country"] =
            json!("a".repeat(TITLE_MAX + 1));
        assert!(startup_check(&parse(&country_over.to_string())).is_err());

        let mut entity_name_over = base;
        entity_name_over["vendors"][0]["legalEntities"][0]["name"] =
            json!("a".repeat(TITLE_MAX + 1));
        assert!(startup_check(&parse(&entity_name_over.to_string())).is_err());
    }

    #[test]
    fn duplicate_or_invalid_id_stops_startup() {
        let mut duplicate = two_vendor_catalog();
        let first_id = duplicate["vendors"][0]["id"].clone();
        duplicate["vendors"][1]["id"] = first_id;
        assert!(startup_check(&parse(&duplicate.to_string())).is_err());

        let mut bad_slug = single_vendor_catalog();
        bad_slug["vendors"][0]["id"] = json!("Not_A_Slug");
        assert!(startup_check(&parse(&bad_slug.to_string())).is_err());
    }

    #[test]
    fn unknown_category_stops_startup() {
        let mut broken = single_vendor_catalog();
        broken["vendors"][0]["category"] = json!("unknown-category");
        assert!(startup_check(&parse(&broken.to_string())).is_err());
    }

    #[test]
    fn unknown_field_and_workspace_answers_stop_startup() {
        let mut unknown = single_vendor_catalog();
        unknown["vendors"][0]["unexpectedField"] = json!("extra");
        assert!(startup_check(&parse(&unknown.to_string())).is_err());

        for (field, value) in [
            ("dataShared", json!("personal")),
            ("processingRole", json!("processor")),
            ("tierAnswers", json!({"system_access": "yes"})),
            ("computedTier", json!("high")),
            ("tieringRationale", json!("typical")),
            ("registerDefaults", json!({})),
            ("country", json!("US")),
        ] {
            let mut broken = single_vendor_catalog();
            broken["vendors"][0][field] = value;
            assert!(
                startup_check(&parse(&broken.to_string())).is_err(),
                "{field} must be refused"
            );
        }
    }

    #[test]
    fn invalid_url_and_verified_certification_basis_stop_startup() {
        let mut bad_website = single_vendor_catalog();
        bad_website["vendors"][0]["website"] = json!("not-a-url");
        assert!(startup_check(&parse(&bad_website.to_string())).is_err());

        let base = single_vendor_catalog();

        let mut bad_cert_url = base.clone();
        bad_cert_url["vendors"][0]["certifications"][0]["sourceUrl"] = json!("");
        assert!(startup_check(&parse(&bad_cert_url.to_string())).is_err());

        let mut verified_cert = base;
        verified_cert["vendors"][0]["certifications"][0]["basis"] = json!("verified");
        assert!(startup_check(&parse(&verified_cert.to_string())).is_err());
    }

    fn set(target: &mut Value, path: &str, value: Value) {
        let slot = path
            .split('/')
            .fold(target, |node, key| match key.parse::<usize>() {
                Ok(index) if node.is_array() => &mut node[index],
                _ => &mut node[key],
            });
        *slot = value;
    }

    #[test]
    fn every_vendor_field_rule_stops_startup_and_names_the_vendor() {
        let base = single_vendor_catalog();
        let id = base["vendors"][0]["id"].as_str().unwrap().to_owned();
        let over_title = json!("a".repeat(TITLE_MAX + 1));
        let over_text = json!("a".repeat(TEXT_MAX + 1));
        let not_a_url = json!("example.com/page");
        let cases = [
            ("parent", json!("Not A Slug")),
            ("website", json!("ftp://example.com")),
            ("legalEntities/0/role", over_text.clone()),
            ("legalEntities/0/sourceUrl", not_a_url.clone()),
            ("typicalDataAccess", json!([over_title.clone()])),
            ("hosting/regions", over_text.clone()),
            ("hosting/sourceUrl", not_a_url.clone()),
            ("trustPageUrl", not_a_url.clone()),
            ("securityPageUrl", not_a_url.clone()),
            ("privacyPolicyUrl", not_a_url.clone()),
            ("dpaUrl", not_a_url.clone()),
            ("subprocessorsUrl", not_a_url.clone()),
            ("statusPageUrl", not_a_url),
            ("securityContact", over_text.clone()),
            ("certifications/0/type", over_title),
            ("certifications/0/scope", over_text.clone()),
            ("certifications/0/periodOrExpiry", over_text),
            ("certifications/0/basis", json!("verified")),
            ("certifications/0/dateRead", json!("4 Dec 2026")),
            ("category", json!("unknown-category")),
            ("lastChecked", json!("4 Dec 2026")),
            ("dataShared", json!("personal")),
        ];
        for (path, value) in cases {
            let mut broken = base.clone();
            set(&mut broken["vendors"][0], path, value);
            let Err(error) = parse(&broken.to_string()) else {
                panic!("{path} must stop startup");
            };
            assert!(error.contains(&id), "{path}: {error}");
        }

        let mut long_note = base;
        long_note["note"] = json!("a".repeat(TEXT_MAX + 1));
        assert!(parse(&long_note.to_string()).is_err());
    }

    fn fixture_catalog(vendors: Value) -> Value {
        json!({
            "formatVersion": FORMAT_VERSION,
            "note": "Fixture starter catalog.",
            "vendors": vendors
        })
    }

    fn minimal_vendor_fixture(id: &str, name: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "parent": null,
            "category": "developer-and-code",
            "service": "Hosted developer tooling",
            "website": "https://example.com",
            "legalEntities": [],
            "typicalDataAccess": [],
            "hosting": null,
            "trustPageUrl": null,
            "securityPageUrl": null,
            "privacyPolicyUrl": null,
            "dpaUrl": null,
            "subprocessorsUrl": null,
            "statusPageUrl": null,
            "securityContact": null,
            "certifications": [],
            "lastChecked": "2026-12-07"
        })
    }

    fn populated_vendor_fixture(id: &str, name: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "parent": "example-parent",
            "category": "developer-and-code",
            "service": "Hosted developer tooling",
            "website": "https://example.com",
            "legalEntities": [
                {
                    "name": "Example Inc.",
                    "country": "US",
                    "role": "Primary contracting entity",
                    "sourceUrl": "https://example.com/legal",
                    "dateRead": "2026-12-07"
                }
            ],
            "typicalDataAccess": ["account_emails", "source_code"],
            "hosting": {
                "regions": "US and EU regions",
                "euDataResidencyOffered": true,
                "sourceUrl": "https://example.com/hosting",
                "dateRead": "2026-12-07"
            },
            "trustPageUrl": "https://trust.example.com",
            "securityPageUrl": "https://example.com/security",
            "privacyPolicyUrl": "https://example.com/privacy",
            "dpaUrl": "https://example.com/dpa",
            "subprocessorsUrl": "https://example.com/subprocessors",
            "statusPageUrl": "https://status.example.com",
            "securityContact": "security@example.com",
            "certifications": [
                {
                    "type": "SOC 2 Type II",
                    "scope": "Platform services",
                    "periodOrExpiry": "2026-01-01 to 2026-12-31",
                    "access": "trust-portal",
                    "basis": "stated_by_vendor",
                    "sourceUrl": "https://trust.example.com/soc2",
                    "dateRead": "2026-12-07"
                }
            ],
            "lastChecked": "2026-12-07"
        })
    }

    #[test]
    fn minimal_vendor_with_empty_optional_fields_parses_and_serializes() {
        let mut nested_nulls = minimal_vendor_fixture("nested-nulls", "Nested Nulls Vendor");
        nested_nulls["legalEntities"] = json!([
            {
                "name": "Nested Nulls LLC",
                "country": null,
                "role": null,
                "sourceUrl": null,
                "dateRead": null
            }
        ]);
        nested_nulls["hosting"] = json!({
            "regions": null,
            "euDataResidencyOffered": null,
            "sourceUrl": null,
            "dateRead": null
        });
        nested_nulls["certifications"] = json!([
            {
                "type": "ISO/IEC 27001",
                "scope": null,
                "periodOrExpiry": null,
                "access": null,
                "basis": "stated_by_vendor",
                "sourceUrl": "https://example.com/iso",
                "dateRead": "2026-12-07"
            }
        ]);

        let raw = fixture_catalog(json!([
            minimal_vendor_fixture("minimal-vendor", "Minimal Vendor"),
            nested_nulls,
        ]));
        let parsed = parse(&raw.to_string()).expect("minimal catalog must parse");
        assert!(startup_check(&Ok(parsed.clone())).is_ok());

        let minimal = &parsed.vendors[0];
        assert_eq!(minimal.id, "minimal-vendor");
        assert!(minimal.parent.is_none());
        assert!(minimal.legal_entities.is_empty());
        assert!(minimal.typical_data_access.is_empty());
        assert!(minimal.hosting.is_none());
        assert!(minimal.trust_page_url.is_none());
        assert!(minimal.security_page_url.is_none());
        assert!(minimal.privacy_policy_url.is_none());
        assert!(minimal.dpa_url.is_none());
        assert!(minimal.subprocessors_url.is_none());
        assert!(minimal.status_page_url.is_none());
        assert!(minimal.security_contact.is_none());
        assert!(minimal.certifications.is_empty());

        let serialized = serde_json::to_string(&parsed).expect("minimal catalog must serialize");
        assert_eq!(parse(&serialized), Ok(parsed));
    }

    #[test]
    fn whitespace_optional_fields_invalid_access_and_malformed_dates_stop_startup() {
        let vendor = populated_vendor_fixture("fixture-vendor", "Fixture Vendor");
        let base = fixture_catalog(json!([vendor]));
        assert!(
            parse(&base.to_string()).is_ok(),
            "populated fixture must parse cleanly"
        );

        let cases = [
            ("legalEntities/0/country", json!("   ")),
            ("legalEntities/0/role", json!("   ")),
            ("typicalDataAccess", json!(["   "])),
            ("hosting/regions", json!("   ")),
            ("securityContact", json!("   ")),
            ("certifications/0/scope", json!("   ")),
            ("certifications/0/periodOrExpiry", json!("   ")),
            ("certifications/0/access", json!("invite-only")),
            ("legalEntities/0/dateRead", json!("7 Dec 2026")),
            ("hosting/dateRead", json!("7 Dec 2026")),
        ];

        for (path, value) in cases {
            let mut broken = base.clone();
            set(&mut broken["vendors"][0], path, value);
            let result = parse(&broken.to_string());
            assert!(startup_check(&result).is_err(), "{path} must stop startup");
            let Err(error) = result else {
                panic!("{path} must stop startup");
            };
            assert!(error.contains("fixture-vendor"), "{path}: {error}");
        }
    }

    #[test]
    fn duplicate_vendor_names_stop_startup_case_insensitively() {
        let distinct = fixture_catalog(json!([
            minimal_vendor_fixture("acme-primary", "Acme"),
            minimal_vendor_fixture("acme-secondary", "Beacon"),
        ]));
        assert!(parse(&distinct.to_string()).is_ok());

        for (first, second) in [
            ("Acme", "Acme"),
            ("Acme", "acme"),
            ("Acme", "ACME"),
            ("Acme", "  acme  "),
            ("Éclair", "éclair"),
        ] {
            let duplicate = fixture_catalog(json!([
                minimal_vendor_fixture("acme-primary", first),
                minimal_vendor_fixture("acme-secondary", second),
            ]));
            let result = parse(&duplicate.to_string());
            assert!(
                startup_check(&result).is_err(),
                "duplicate names ({first:?}, {second:?}) must stop startup"
            );
            let Err(error) = result else {
                panic!("duplicate names ({first:?}, {second:?}) must stop startup");
            };
            assert!(
                error.contains("acme-secondary"),
                "({first:?}, {second:?}): {error}"
            );
        }
    }

    fn shipped_vendor<'a>(catalog: &'a VendorCatalog, id: &str) -> &'a CatalogVendor {
        catalog
            .vendors
            .iter()
            .find(|vendor| vendor.id == id)
            .unwrap_or_else(|| panic!("shipped vendor {id}"))
    }

    #[test]
    fn legal_entity_countries_are_two_letter_codes() {
        let catalog = parse(SHIPPED).unwrap();
        for vendor in &catalog.vendors {
            for entity in &vendor.legal_entities {
                if let Some(country) = &entity.country {
                    assert!(
                        country.len() == 2 && country.chars().all(|c| c.is_ascii_uppercase()),
                        "{}: country {country} is not an ISO 3166-1 alpha-2 code",
                        vendor.id
                    );
                }
            }
        }
    }

    #[test]
    fn a_trust_page_is_never_a_privacy_centre() {
        let catalog = parse(SHIPPED).unwrap();
        for vendor in &catalog.vendors {
            if let Some(url) = &vendor.trust_page_url {
                assert!(
                    !url.contains("privacy-cent"),
                    "{}: {url} is a privacy centre, not a security or trust page",
                    vendor.id
                );
            }
        }
        assert_eq!(shipped_vendor(&catalog, "stripe").trust_page_url, None);
    }

    #[test]
    fn empty_4_dec_slots_take_the_vendor_pages_the_5_dec_research_read() {
        let catalog = parse(SHIPPED).unwrap();

        let okta = shipped_vendor(&catalog, "okta");
        assert_eq!(okta.legal_entities.len(), 1);
        assert_eq!(okta.legal_entities[0].name, "Okta, Inc.");
        assert_eq!(okta.legal_entities[0].country.as_deref(), Some("US"));
        assert!(okta.hosting.is_some());

        assert_eq!(
            shipped_vendor(&catalog, "cloudflare").dpa_url.as_deref(),
            Some("https://www.cloudflare.com/cloudflare-customer-dpa/")
        );

        let netlify = shipped_vendor(&catalog, "netlify");
        assert_eq!(
            netlify.security_page_url.as_deref(),
            Some("https://www.netlify.com/security/")
        );
        let iso_18 = netlify
            .certifications
            .iter()
            .find(|cert| cert.kind == "ISO/IEC 27018")
            .expect("netlify ISO/IEC 27018");
        assert!(
            iso_18
                .scope
                .as_deref()
                .unwrap_or_default()
                .contains("27018:2025"),
            "netlify ISO/IEC 27018 scope should reflect the July 2026 certificate: {:?}",
            iso_18.scope
        );
        assert_eq!(iso_18.access, Some(CertificationAccess::Public));
        assert!(
            iso_18
                .period_or_expiry
                .as_deref()
                .unwrap_or_default()
                .contains("2028-09-01"),
            "netlify ISO/IEC 27018 expiry should reflect certificate #MMIND-25090201: {:?}",
            iso_18.period_or_expiry
        );

        // A 4 Dec value stays where it has one.
        let github = shipped_vendor(&catalog, "github");
        assert_eq!(
            github.dpa_url.as_deref(),
            Some("https://github.com/customer-terms/github-data-protection-agreement")
        );
    }

    #[test]
    fn certification_scopes_do_not_name_the_privacy_certification_body() {
        let catalog = parse(SHIPPED).unwrap();
        let scopes = |id: &str| -> Vec<String> {
            shipped_vendor(&catalog, id)
                .certifications
                .iter()
                .filter_map(|cert| cert.scope.clone())
                .collect()
        };
        assert!(
            scopes("stripe")
                .iter()
                .any(|scope| scope == "APEC CBPR and PRP privacy certifications")
        );
        let marketo = scopes("adobe-marketo-engage");
        assert!(marketo.iter().any(|scope| {
            scope == "GDPR Privacy Practices Management validation and APEC PRP certification (Experience Cloud row)"
        }));
        assert!(marketo.iter().any(|scope| {
            scope.ends_with("; GDPR validation and APEC PRP processor certification")
        }));
    }

    fn with_link(path: &str, value: &str) -> Result<VendorCatalog, String> {
        let mut broken = single_vendor_catalog();
        set(&mut broken["vendors"][0], path, json!(value));
        parse(&broken.to_string())
    }

    fn assert_link_refused(value: &str) {
        let id = single_vendor_catalog()["vendors"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let Err(error) = with_link("trustPageUrl", value) else {
            panic!("{value:?} must stop startup");
        };
        assert!(error.contains(&id), "{value:?}: {error}");
    }

    #[test]
    fn a_link_with_surrounding_whitespace_stops_startup() {
        for value in [
            " https://example.com",
            "https://example.com ",
            "https://example.com\r\n",
            "\thttps://example.com",
        ] {
            assert_link_refused(value);
        }
    }

    #[test]
    fn a_link_with_whitespace_or_control_characters_inside_stops_startup() {
        for value in [
            "https://example.com/a b",
            "https://example.com/a\tb",
            "https://example.com/a\nb",
            "https://example.com/a\u{a0}b",
            "https://example.com/\u{0}",
        ] {
            assert_link_refused(value);
        }
    }

    #[test]
    fn a_link_over_the_text_limit_stops_startup() {
        let prefix = "https://example.com/";
        let at_limit = format!("{prefix}{}", "a".repeat(TEXT_MAX - prefix.len()));
        assert!(with_link("trustPageUrl", &at_limit).is_ok());
        assert_link_refused(&format!("{at_limit}a"));
    }

    #[test]
    fn a_link_must_be_https() {
        for value in [
            "http://example.com",
            "ftp://example.com",
            "//example.com",
            "example.com",
        ] {
            assert_link_refused(value);
        }
        assert!(with_link("trustPageUrl", "https://example.com/a?b=c#d").is_ok());
        assert!(with_link("trustPageUrl", "https://example.com:8443/path").is_ok());
    }

    #[test]
    fn a_link_is_written_out_as_https_and_a_host() {
        // Not one is written as `https://` and a host, though the parser takes most as an https URL and a
        // browser reads them as a path on the page the link is shown on.
        for value in [
            "https:example.com",
            "https:/settings",
            "https:\\settings",
            "https:\\\\example.com",
            "https:///example.com",
            "https://\\example.com",
            "https://@example.com",
            "https://:@example.com",
        ] {
            assert_link_refused(value);
        }
        for value in [
            "https://example.com",
            "HTTPS://Example.com/Path",
            "https://example.com/a@b",
            "https://example.com?mail=a@b",
        ] {
            assert!(with_link("trustPageUrl", value).is_ok(), "{value}");
        }
    }

    #[test]
    fn a_link_needs_a_host() {
        for value in ["https://", "https://?", "https://:80"] {
            assert_link_refused(value);
        }
    }

    #[test]
    fn a_link_with_credentials_stops_startup() {
        for value in [
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://:pass@example.com",
        ] {
            assert_link_refused(value);
        }
    }

    fn host(url: &str) -> String {
        let parsed = Url::parse(url).unwrap();
        parsed.host_str().unwrap().to_lowercase()
    }

    fn site(url: &str) -> String {
        let host = host(url);
        let labels: Vec<&str> = host.split('.').collect();
        let count = labels.len();
        let second_level = count >= 3
            && labels[count - 1].len() == 2
            && ["com", "co", "org", "net", "gov", "edu", "ac"].contains(&labels[count - 2]);
        let take = if second_level { 3 } else { 2 };
        labels[count.saturating_sub(take)..].join(".")
    }

    /// Sites other than the vendor's own that a source link may use, one reviewed pair at a time:
    /// the vendor's parent or owner, its hosted documents, or the company it is part of. A link
    /// to a third-party trust-portal product host has no place here. Shared public-suffix hosting
    /// domains belong in `OTHER_HOSTS`, pinned to one reviewed host at a time.
    const OTHER_DOMAINS: &[(&str, &str)] = &[
        ("amazon-web-services", "awsstatic.com"),
        ("anthropic", "claude.com"),
        ("auth0", "okta.com"),
        ("azure-devops", "aka.ms"),
        ("azure-openai-service", "aka.ms"),
        ("basecamp", "37signals.com"),
        ("bitbucket", "atlassian.com"),
        ("braintree", "paypal.com"),
        ("braze", "sanity.io"),
        ("breezy-hr", "ltgplc.com"),
        ("dbt-labs", "fivetran.com"),
        ("duo-security", "cisco.com"),
        ("factorial", "factorial.co"),
        ("google-analytics", "safety.google"),
        ("google-gemini-api-vertex-ai", "safety.google"),
        ("greenhouse", "greenhouse.io"),
        ("hackerone", "hacker.one"),
        ("heap", "contentsquare.com"),
        ("heroku", "salesforce.com"),
        ("hotjar", "contentsquare.com"),
        ("jobvite", "jobvite.com"),
        ("keeper-security", "keeper.io"),
        ("lever", "employinc.com"),
        ("loom", "atlassian.com"),
        ("lucca", "luccasoftware.com"),
        ("mailchimp", "intuit.com"),
        ("mailgun", "sinch.com"),
        ("neon", "databricks.com"),
        ("notion", "notion.so"),
        ("onelogin", "oneidentity.com"),
        ("oracle-netsuite", "oracle.com"),
        ("outreach", "outreach.io"),
        ("paypal", "paypal-trustcenter.com"),
        ("postmark", "activecampaign.com"),
        ("segment", "twilio.com"),
        ("slack", "salesforce.com"),
        ("splunk", "cisco.com"),
        ("statsig", "amplitude.com"),
        ("sterling", "fadv.com"),
        ("supabase", "supabase.io"),
        ("trello", "atlassian.com"),
        ("wiz", "google.com"),
        ("workato", "ctfassets.net"),
    ];

    /// Exact hosts on shared public-suffix domains that a source link may use, one reviewed
    /// `(vendor_id, host)` pair at a time. Sibling subdomains on the same suffix are refused.
    const OTHER_HOSTS: &[(&str, &str)] = &[
        ("netlify", "compliance-buddy-gateway.netlify.app"),
        ("notion", "notion.notion.site"),
    ];

    const CSA_STAR_REGISTRY: &str = "cloudsecurityalliance.org";

    /// Reviewed official public certification registries and certification-body certificate
    /// directories (non-PSL domains) that certification `sourceUrl` links may cite directly
    /// alongside the vendor's own site.
    const CERTIFICATION_REGISTRIES: &[&str] = &[
        "cloudsecurityalliance.org",
        "globalcbpr.org",
        "govramp.org",
        "schellman.com",
    ];

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ReviewedSite<'a> {
        Own,
        CertificationRegistry(&'a str),
        OtherDomain(&'a str),
        OtherHost(&'a str),
    }

    fn reviewed_site_for(
        vendor_id: &str,
        own_site: &str,
        url: &str,
        allow_certification_registry: bool,
    ) -> Result<ReviewedSite<'static>, String> {
        let linked_site = site(url);
        if allow_certification_registry
            && let Some(&registry) = CERTIFICATION_REGISTRIES
                .iter()
                .find(|&&candidate| candidate == linked_site)
        {
            return Ok(ReviewedSite::CertificationRegistry(registry));
        }
        if linked_site == own_site {
            return Ok(ReviewedSite::Own);
        }
        let linked_host = host(url);
        if let Some((_, allowed_host)) = OTHER_HOSTS
            .iter()
            .find(|&&(id, candidate)| id == vendor_id && candidate == linked_host)
        {
            return Ok(ReviewedSite::OtherHost(allowed_host));
        }
        if let Some((_, allowed_domain)) = OTHER_DOMAINS
            .iter()
            .find(|&&(id, candidate)| id == vendor_id && candidate == linked_site)
        {
            return Ok(ReviewedSite::OtherDomain(allowed_domain));
        }
        Err(format!(
            "{vendor_id}: {url} is on a site that is neither the vendor's own nor reviewed"
        ))
    }

    #[test]
    fn every_source_link_is_on_the_vendors_own_site_or_a_reviewed_site() {
        let catalog = parse(SHIPPED).unwrap();
        let mut used_domains = BTreeSet::new();
        let mut used_hosts = BTreeSet::new();
        let mut used_registries = BTreeSet::new();
        for (id, allowed_host) in OTHER_HOSTS {
            let suffix = site(&format!("https://{allowed_host}"));
            assert!(
                !OTHER_DOMAINS.contains(&(*id, suffix.as_str())),
                "{id}: exact host {allowed_host} must not also allow its entire suffix {suffix}"
            );
        }
        for vendor in &catalog.vendors {
            let own = site(&vendor.website);
            let mut links: Vec<(&str, &str, bool)> = Vec::new();
            for entity in &vendor.legal_entities {
                if let Some(url) = &entity.source_url {
                    links.push(("legal entity sourceUrl", url, false));
                }
            }
            if let Some(url) = vendor
                .hosting
                .as_ref()
                .and_then(|hosting| hosting.source_url.as_ref())
            {
                links.push(("hosting sourceUrl", url, false));
            }
            for cert in &vendor.certifications {
                links.push(("certification sourceUrl", &cert.source_url, true));
            }
            for (field, url) in [
                ("trustPageUrl", &vendor.trust_page_url),
                ("securityPageUrl", &vendor.security_page_url),
                ("privacyPolicyUrl", &vendor.privacy_policy_url),
                ("dpaUrl", &vendor.dpa_url),
                ("subprocessorsUrl", &vendor.subprocessors_url),
            ] {
                if let Some(url) = url {
                    links.push((field, url, false));
                }
            }
            for (field, url, allow_registry) in links {
                match reviewed_site_for(&vendor.id, &own, url, allow_registry) {
                    Ok(ReviewedSite::Own) => {}
                    Ok(ReviewedSite::CertificationRegistry(registry)) => {
                        used_registries.insert(registry.to_owned());
                    }
                    Ok(ReviewedSite::OtherDomain(linked)) => {
                        used_domains.insert((vendor.id.clone(), linked.to_owned()));
                    }
                    Ok(ReviewedSite::OtherHost(linked)) => {
                        used_hosts.insert((vendor.id.clone(), linked.to_owned()));
                    }
                    Err(_) => {
                        panic!(
                            "{}: {field} {url} is on a site that is neither the vendor's own nor reviewed",
                            vendor.id
                        );
                    }
                }
            }
        }
        for (id, linked) in OTHER_DOMAINS {
            assert!(
                used_domains.contains(&((*id).to_owned(), (*linked).to_owned())),
                "{id}: reviewed site {linked} is no longer linked; remove it from the list"
            );
        }
        for (id, linked) in OTHER_HOSTS {
            assert!(
                used_hosts.contains(&((*id).to_owned(), (*linked).to_owned())),
                "{id}: reviewed host {linked} is no longer linked; remove it from the list"
            );
        }
        for registry in CERTIFICATION_REGISTRIES {
            assert!(
                used_registries.contains(*registry),
                "reviewed certification registry {registry} is no longer linked; remove it from the list"
            );
        }
    }

    #[test]
    fn exact_host_allowlist_pins_shared_suffix_hosts_and_refuses_siblings() {
        assert_eq!(
            reviewed_site_for(
                "netlify",
                "netlify.com",
                "https://compliance-buddy-gateway.netlify.app/api/trust/doc?id=netlify-iso-27001-27018-certificate-award-20260723-pdf",
                true,
            ),
            Ok(ReviewedSite::OtherHost(
                "compliance-buddy-gateway.netlify.app"
            ))
        );
        assert_eq!(
            reviewed_site_for(
                "notion",
                "notion.com",
                "https://notion.notion.site/Notion-s-List-of-Subprocessors-268fa5bcfa0f46b6bc29436b21676734",
                false,
            ),
            Ok(ReviewedSite::OtherHost("notion.notion.site"))
        );

        for (vendor_id, own_site, url) in [
            (
                "netlify",
                "netlify.com",
                "https://untrusted-site.netlify.app/fake-cert.pdf",
            ),
            ("netlify", "netlify.com", "https://netlify.app/fake"),
            (
                "netlify",
                "netlify.com",
                "https://sub.compliance-buddy-gateway.netlify.app/fake",
            ),
            (
                "vercel",
                "vercel.com",
                "https://compliance-buddy-gateway.netlify.app/fake",
            ),
            (
                "notion",
                "notion.com",
                "https://untrusted-workspace.notion.site/fake",
            ),
            ("notion", "notion.com", "https://notion.site/fake"),
            (
                "notion",
                "notion.com",
                "https://sub.notion.notion.site/fake",
            ),
            (
                "digitalocean",
                "digitalocean.com",
                "https://dpfapi.azurewebsites.net/api/participants/5296",
            ),
        ] {
            assert!(
                reviewed_site_for(vendor_id, own_site, url, true).is_err(),
                "{vendor_id}: unreviewed shared-suffix URL {url} must be refused"
            );
        }

        assert_eq!(
            reviewed_site_for(
                "supabase",
                "supabase.com",
                "https://trust.supabase.io/",
                false
            ),
            Ok(ReviewedSite::OtherDomain("supabase.io"))
        );
        assert_eq!(
            reviewed_site_for(
                "heroku",
                "heroku.com",
                "https://compliance.salesforce.com/en/documents/a006e00000t086XAAQ",
                true,
            ),
            Ok(ReviewedSite::OtherDomain("salesforce.com"))
        );

        assert_eq!(
            reviewed_site_for(
                "digitalocean",
                "digitalocean.com",
                "https://www.globalcbpr.org/privacy-certifications/directory/",
                true,
            ),
            Ok(ReviewedSite::CertificationRegistry("globalcbpr.org"))
        );
        assert!(
            reviewed_site_for(
                "digitalocean",
                "digitalocean.com",
                "https://www.globalcbpr.org/privacy-certifications/directory/",
                false,
            )
            .is_err(),
            "certification registries must not be accepted for non-certification links"
        );
        assert_eq!(
            reviewed_site_for(
                "cloudflare",
                "cloudflare.com",
                "https://govramp.org/program-participants#apl",
                true,
            ),
            Ok(ReviewedSite::CertificationRegistry("govramp.org"))
        );
        assert_eq!(
            reviewed_site_for(
                "cloudflare",
                "cloudflare.com",
                "https://integrator.schellman.com/public/v2/certificate/1188448-7/file",
                true,
            ),
            Ok(ReviewedSite::CertificationRegistry("schellman.com"))
        );
        assert!(
            reviewed_site_for(
                "cloudflare",
                "cloudflare.com",
                "https://integrator.schellman.com/public/v2/certificate/1188448-7/file",
                false,
            )
            .is_err(),
            "the certificate directory must not be accepted for non-certification links"
        );
    }

    const MICROSOFT_REGULATORY_PREFIX: &str = "/en-us/compliance/regulatory/offering-";
    const MICROSOFT_AZURE_OFFERING_PREFIX: &str = "/en-us/azure/compliance/offerings/offering-";
    const MICROSOFT_COUNTRY_PREFIXES: &[&str] = &[
        "australia-",
        "canada-",
        "china-",
        "eu-",
        "germany-",
        "korea-",
        "qatar-",
        "singapore-",
        "uae-",
        "uk-",
    ];
    const MICROSOFT_COUNTRY_SUFFIXES: &[&str] = &[
        "-australia",
        "-france",
        "-germany",
        "-india",
        "-japan",
        "-netherlands",
        "-singapore",
        "-spain",
        "-switzerland",
        "-uk",
        "-us",
    ];
    const MICROSOFT_LEADING_COUNTRIES: &[&str] = &[
        "australia",
        "canada",
        "china",
        "eu",
        "france",
        "germany",
        "india",
        "japan",
        "korea",
        "netherlands",
        "qatar",
        "singapore",
        "spain",
        "switzerland",
        "uae",
        "uk",
        "us",
    ];

    fn ascii_alnum_lower(value: &str) -> String {
        value
            .to_ascii_lowercase()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect()
    }

    fn normalize_microsoft_standard(kind: &str) -> String {
        ascii_alnum_lower(kind)
            .replace("iec", "")
            .replace("nistsp", "nist")
    }

    fn check_microsoft_offering_url(
        vendor_id: &str,
        kind: &str,
        source_url: &str,
    ) -> Result<(), String> {
        if kind.trim().eq_ignore_ascii_case("other") {
            return Err(format!(
                "{vendor_id}: Microsoft certifications must name their standard rather than \"other\""
            ));
        }
        let url = Url::parse(source_url).map_err(|error| {
            format!("{vendor_id}: {kind} has invalid URL {source_url}: {error}")
        })?;
        if url.scheme() != "https" || url.query().is_some() || url.fragment().is_some() {
            return Err(format!(
                "{vendor_id}: {kind} must cite a canonical offering or registry URL without query or fragment: {source_url}"
            ));
        }
        let host = url
            .host_str()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let standard = normalize_microsoft_standard(kind);

        if host == CSA_STAR_REGISTRY {
            if !standard.starts_with("csastar") {
                return Err(format!(
                    "{vendor_id}: {kind} is not a CSA STAR entry and must not cite {source_url}"
                ));
            }
            let expected_path = match vendor_id {
                "microsoft-azure" => "/star/registry/microsoft/services/microsoft-azure",
                "microsoft-365" => "/star/registry/microsoft/services/microsoft-office-365",
                _ => {
                    return Err(format!(
                        "{vendor_id}: {kind} must cite a Microsoft Learn offering page, not {source_url}"
                    ));
                }
            };
            if url.path().trim_end_matches('/') != expected_path {
                return Err(format!(
                    "{vendor_id}: {kind} must cite its direct CSA STAR listing ({expected_path}), not {source_url}"
                ));
            }
            return Ok(());
        }

        if host != "learn.microsoft.com" {
            return Err(format!(
                "{vendor_id}: {kind} must cite learn.microsoft.com, not {source_url}"
            ));
        }

        let allows_azure_path = matches!(vendor_id, "microsoft-365" | "microsoft-azure");
        let page = url
            .path()
            .strip_prefix(MICROSOFT_REGULATORY_PREFIX)
            .or_else(|| {
                if allows_azure_path {
                    url.path().strip_prefix(MICROSOFT_AZURE_OFFERING_PREFIX)
                } else {
                    None
                }
            })
            .ok_or_else(|| format!("{vendor_id}: {kind} cites {source_url}"))?
            .to_ascii_lowercase();

        if page.is_empty() || page == "home" || page.contains('/') {
            return Err(format!(
                "{vendor_id}: {kind} cites non-offering page {source_url}"
            ));
        }

        let stripped = MICROSOFT_COUNTRY_PREFIXES
            .iter()
            .find_map(|prefix| page.strip_prefix(prefix))
            .or_else(|| {
                MICROSOFT_COUNTRY_SUFFIXES
                    .iter()
                    .find_map(|suffix| page.strip_suffix(suffix))
            })
            .unwrap_or(page.as_str());

        let aliased = if stripped == "hipaa-hitech" {
            "hipaa"
        } else {
            stripped
        };
        let wanted = ascii_alnum_lower(aliased).replace("nistsp", "nist");
        let unstripped_wanted = ascii_alnum_lower(&page).replace("nistsp", "nist");
        if wanted.is_empty() || MICROSOFT_LEADING_COUNTRIES.contains(&wanted.as_str()) {
            return Err(format!(
                "{vendor_id}: {kind} cites invalid offering slug {page}"
            ));
        }

        let trimmed_kind = kind.trim().to_ascii_lowercase();
        let stripped_kind = MICROSOFT_LEADING_COUNTRIES.iter().find_map(|country| {
            trimmed_kind
                .strip_prefix(country)
                .and_then(|rest| rest.strip_prefix([' ', '-']))
                .map(normalize_microsoft_standard)
        });

        let matches_standard = standard.starts_with(&wanted)
            || standard.starts_with(&unstripped_wanted)
            || stripped_kind.as_deref().is_some_and(|candidate| {
                candidate.starts_with(&wanted) || candidate.starts_with(&unstripped_wanted)
            });

        if !matches_standard {
            return Err(format!(
                "{vendor_id}: {kind} cites the offering page for {page}"
            ));
        }
        Ok(())
    }

    fn cert_by_kind<'a>(vendor: &'a CatalogVendor, kind: &str) -> &'a CatalogCertification {
        vendor
            .certifications
            .iter()
            .find(|cert| cert.kind == kind)
            .unwrap_or_else(|| panic!("{}: missing certification {kind}", vendor.id))
    }

    /// A Microsoft product is in scope of a standard only where the standard's offering page
    /// (or, for CSA STAR, the product's direct CSA STAR Registry listing) lists it. Defender for
    /// Endpoint, Entra ID and Intune stay on `/en-us/compliance/regulatory/offering-`; Microsoft
    /// 365 and Azure also accept `/en-us/azure/compliance/offerings/offering-` where Microsoft
    /// hosts the canonical offering page there.
    #[test]
    fn microsoft_product_certifications_cite_the_offering_page_of_their_own_standard() {
        let catalog = parse(SHIPPED).unwrap();
        for id in [
            "microsoft-365",
            "microsoft-azure",
            "microsoft-defender-for-endpoint",
            "microsoft-entra-id",
            "microsoft-intune",
        ] {
            for cert in &shipped_vendor(&catalog, id).certifications {
                if let Err(error) = check_microsoft_offering_url(id, &cert.kind, &cert.source_url) {
                    panic!("{error}");
                }
            }
        }
    }

    #[test]
    fn microsoft_offering_page_rule_accepts_research_positives_and_rejects_negatives() {
        const POSITIVE_CASES: &[(&str, &str, &str)] = &[
            // Existing Defender for Endpoint (7), Entra ID (5), Intune (5) = 17
            (
                "microsoft-defender-for-endpoint",
                "SOC 1 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-1",
            ),
            (
                "microsoft-defender-for-endpoint",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-defender-for-endpoint",
                "ISO/IEC 27001",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27001",
            ),
            (
                "microsoft-defender-for-endpoint",
                "ISO/IEC 27017",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27017",
            ),
            (
                "microsoft-defender-for-endpoint",
                "ISO/IEC 27018",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27018",
            ),
            (
                "microsoft-defender-for-endpoint",
                "ISO/IEC 27701",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27701",
            ),
            (
                "microsoft-defender-for-endpoint",
                "ISO 22301",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-22301",
            ),
            (
                "microsoft-entra-id",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-entra-id",
                "ISO/IEC 27001",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27001",
            ),
            (
                "microsoft-entra-id",
                "ISO/IEC 27017",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27017",
            ),
            (
                "microsoft-entra-id",
                "ISO/IEC 27018",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27018",
            ),
            (
                "microsoft-entra-id",
                "ISO/IEC 27701",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27701",
            ),
            (
                "microsoft-intune",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-intune",
                "ISO/IEC 27001",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27001",
            ),
            (
                "microsoft-intune",
                "ISO/IEC 27017",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27017",
            ),
            (
                "microsoft-intune",
                "ISO/IEC 27018",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27018",
            ),
            (
                "microsoft-intune",
                "ISO/IEC 27701",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27701",
            ),
            // Microsoft 365 kept and updated (14)
            (
                "microsoft-365",
                "SOC 1 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-1",
            ),
            (
                "microsoft-365",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-365",
                "SOC 3",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-3",
            ),
            (
                "microsoft-365",
                "ISO/IEC 27001",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27001",
            ),
            (
                "microsoft-365",
                "ISO/IEC 27017",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27017",
            ),
            (
                "microsoft-365",
                "ISO/IEC 27018",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27018",
            ),
            (
                "microsoft-365",
                "ISO/IEC 27701",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27701",
            ),
            (
                "microsoft-365",
                "C5",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-c5-germany",
            ),
            (
                "microsoft-365",
                "FedRAMP (High)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-fedramp",
            ),
            (
                "microsoft-365",
                "HDS",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-hds-france",
            ),
            (
                "microsoft-365",
                "IRAP",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-irap-australia",
            ),
            (
                "microsoft-365",
                "ENS",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-ens-spain",
            ),
            (
                "microsoft-365",
                "TISAX",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-tisax",
            ),
            (
                "microsoft-365",
                "PCI DSS (Level 1 service provider, v4.0.1)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-pci-dss",
            ),
            // Microsoft Azure kept and updated (18)
            (
                "microsoft-azure",
                "SOC 1 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-1",
            ),
            (
                "microsoft-azure",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-azure",
                "SOC 3",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-3",
            ),
            (
                "microsoft-azure",
                "ISO/IEC 27001",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27001",
            ),
            (
                "microsoft-azure",
                "ISO/IEC 27017",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27017",
            ),
            (
                "microsoft-azure",
                "ISO/IEC 27018",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27018",
            ),
            (
                "microsoft-azure",
                "ISO/IEC 27701",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27701",
            ),
            (
                "microsoft-azure",
                "ISO 9001",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-iso-9001",
            ),
            (
                "microsoft-azure",
                "PCI DSS (Level 1 service provider, v4.0.1)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-pci-dss",
            ),
            (
                "microsoft-azure",
                "HIPAA BAA offered",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-hipaa-hitech",
            ),
            (
                "microsoft-azure",
                "FedRAMP (High)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-fedramp",
            ),
            (
                "microsoft-azure",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-azure",
            ),
            (
                "microsoft-azure",
                "C5",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-germany-c5",
            ),
            (
                "microsoft-azure",
                "TISAX",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-tisax",
            ),
            (
                "microsoft-azure",
                "HDS",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-hds-france",
            ),
            (
                "microsoft-azure",
                "IRAP",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-australia-irap",
            ),
            (
                "microsoft-azure",
                "ENS",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-ens-spain",
            ),
            (
                "microsoft-azure",
                "Cyber Essentials Plus",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-uk-cyber-essentials-plus",
            ),
            // Microsoft 365 research missing offerings (21)
            (
                "microsoft-365",
                "HIPAA BAA offered",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-hipaa-hitech",
            ),
            (
                "microsoft-365",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-office-365",
            ),
            (
                "microsoft-365",
                "ISO 9001",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-iso-9001",
            ),
            (
                "microsoft-365",
                "ISO 22301",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-22301",
            ),
            (
                "microsoft-365",
                "HITRUST CSF",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-hitrust",
            ),
            (
                "microsoft-365",
                "ISMAP",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-ismap",
            ),
            (
                "microsoft-365",
                "MTCS (Level 3)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-mtcs-singapore",
            ),
            (
                "microsoft-365",
                "DoD IL2",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-dod-il2",
            ),
            (
                "microsoft-365",
                "DoD IL5",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-dod-il5",
            ),
            (
                "microsoft-365",
                "NIST SP 800-171",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-nist-sp-800-171",
            ),
            (
                "microsoft-365",
                "NIST CSF",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-nist-csf",
            ),
            (
                "microsoft-365",
                "FISC (Japan)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-fisc-japan",
            ),
            (
                "microsoft-365",
                "KY3P (formerly TruSight)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-ky3p",
            ),
            (
                "microsoft-365",
                "ISO/IEC 20000-1",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-iso-20000-1",
            ),
            (
                "microsoft-365",
                "UK G-Cloud",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-g-cloud-uk",
            ),
            (
                "microsoft-365",
                "CCCS Medium",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-cccs-medium",
            ),
            (
                "microsoft-365",
                "MeitY (India)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-meity-india",
            ),
            (
                "microsoft-365",
                "UAE DESC",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-uae-desc",
            ),
            (
                "microsoft-365",
                "OSPAR (Singapore)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-ospar-singapore",
            ),
            (
                "microsoft-365",
                "CyberGRX",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-cybergrx",
            ),
            (
                "microsoft-365",
                "DFARS (Clause 252.204-7012)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-dfars",
            ),
            // Microsoft Azure research missing offerings (37)
            (
                "microsoft-azure",
                "ISO 22301",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-iso-22301",
            ),
            (
                "microsoft-azure",
                "StateRAMP (High)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-stateramp",
            ),
            (
                "microsoft-azure",
                "HITRUST CSF",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-hitrust",
            ),
            (
                "microsoft-azure",
                "ISMAP",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-ismap",
            ),
            (
                "microsoft-azure",
                "EU Cloud CoC (Level 2)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-eu-cloud-coc",
            ),
            (
                "microsoft-azure",
                "MTCS (Level 3)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-singapore-mtcs",
            ),
            (
                "microsoft-azure",
                "DoD IL2",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-dod-il2",
            ),
            (
                "microsoft-azure",
                "DoD IL4",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-dod-il4",
            ),
            (
                "microsoft-azure",
                "DoD IL5",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-dod-il5",
            ),
            (
                "microsoft-azure",
                "DoD IL6",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-dod-il6",
            ),
            (
                "microsoft-azure",
                "PCI 3DS",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-pci-3ds",
            ),
            (
                "microsoft-azure",
                "Korea CSAP",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-korea-csap",
            ),
            (
                "microsoft-azure",
                "NIST SP 800-171",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-nist-800-171",
            ),
            (
                "microsoft-azure",
                "NIST CSF",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-nist-csf",
            ),
            (
                "microsoft-azure",
                "FISC (Japan)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-fisc-japan",
            ),
            (
                "microsoft-azure",
                "KY3P (formerly TruSight)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-ky3p",
            ),
            (
                "microsoft-azure",
                "ISO/IEC 20000-1",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-iso-20000-1",
            ),
            (
                "microsoft-azure",
                "UK G-Cloud",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-uk-g-cloud",
            ),
            (
                "microsoft-azure",
                "CCCS Medium (Canada Protected B)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-cccs-medium",
            ),
            (
                "microsoft-azure",
                "Korea K-ISMS",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-korea-k-isms",
            ),
            (
                "microsoft-azure",
                "MeitY (India)",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-meity-india",
            ),
            (
                "microsoft-azure",
                "OSPAR (Singapore)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-ospar-singapore",
            ),
            (
                "microsoft-azure",
                "UAE DESC",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-uae-desc",
            ),
            (
                "microsoft-azure",
                "Qatar NIA",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-qatar-nia",
            ),
            (
                "microsoft-azure",
                "GSMA SAS-SM",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-gsma",
            ),
            (
                "microsoft-azure",
                "UK PASF",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-uk-pasf",
            ),
            (
                "microsoft-azure",
                "CNSSI 1253",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-cnssi-1253",
            ),
            (
                "microsoft-azure",
                "ICD 503",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-icd-503",
            ),
            (
                "microsoft-azure",
                "JSIG",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-jsig",
            ),
            (
                "microsoft-azure",
                "MARS-E",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-mars-e-us",
            ),
            (
                "microsoft-azure",
                "NIST SP 800-161",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-nist-800-161",
            ),
            (
                "microsoft-azure",
                "CyberGRX",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-cybergrx",
            ),
            (
                "microsoft-azure",
                "China DJCP (MLPS Level 3)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-china-djcp",
            ),
            (
                "microsoft-azure",
                "China TCS",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-china-tcs",
            ),
            (
                "microsoft-azure",
                "China GB 18030",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-china-gb-18030",
            ),
            (
                "microsoft-azure",
                "DPP (UK) Committed to Security (Broadcast)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-dpp-uk",
            ),
            (
                "microsoft-azure",
                "DFARS (Clause 252.204-7012)",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-dfars",
            ),
        ];

        const NEGATIVE_CASES: &[(&str, &str, &str)] = &[
            (
                "microsoft-365",
                "SOC 1 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-365",
                "SOC 3",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-365",
                "C5",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-365",
                "ISO/IEC 27017",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27001",
            ),
            (
                "microsoft-365",
                "ISO/IEC 27018",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-iso-27001",
            ),
            (
                "microsoft-365",
                "ISO/IEC 42001",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-home",
            ),
            (
                "microsoft-azure",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/azure/compliance/",
            ),
            (
                "microsoft-azure",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/",
            ),
            (
                "microsoft-azure",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry?search=microsoft",
            ),
            (
                "microsoft-azure",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry",
            ),
            (
                "microsoft-azure",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/microsoft",
            ),
            (
                "microsoft-azure",
                "ISO/IEC 27001",
                "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-azure",
            ),
            (
                "microsoft-365",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-azure",
            ),
            (
                "microsoft-azure",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-office-365",
            ),
            (
                "microsoft-defender-for-endpoint",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-soc-2",
            ),
            (
                "microsoft-azure",
                "HIPAA BAA offered",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-hitrust",
            ),
            (
                "microsoft-365",
                "SOC 2 Type II",
                "https://example.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-365",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2/extra",
            ),
            (
                "microsoft-365",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2?view=o365",
            ),
            (
                "microsoft-azure",
                "other",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-soc-2",
            ),
            (
                "microsoft-365",
                "SOC 2 Type II",
                "https://learn.microsoft.com/en-us/compliance/regulatory/offering-",
            ),
        ];

        assert_eq!(POSITIVE_CASES.len(), 107);
        for (vendor_id, kind, source_url) in POSITIVE_CASES {
            assert!(
                check_microsoft_offering_url(vendor_id, kind, source_url).is_ok(),
                "expected positive case to pass: ({vendor_id}, {kind}, {source_url}) -> {:?}",
                check_microsoft_offering_url(vendor_id, kind, source_url)
            );
        }

        assert!(NEGATIVE_CASES.len() >= 15);
        for (vendor_id, kind, source_url) in NEGATIVE_CASES {
            assert!(
                check_microsoft_offering_url(vendor_id, kind, source_url).is_err(),
                "expected negative case to fail: ({vendor_id}, {kind}, {source_url})"
            );
        }
    }

    #[test]
    fn microsoft_365_and_azure_carry_the_verified_certifications_and_scopes() {
        let catalog = parse(SHIPPED).unwrap();

        let m365 = shipped_vendor(&catalog, "microsoft-365");
        let m365_types: BTreeSet<&str> = m365
            .certifications
            .iter()
            .map(|cert| cert.kind.as_str())
            .collect();
        let expected_m365 = BTreeSet::from([
            "SOC 1 Type II",
            "SOC 2 Type II",
            "SOC 3",
            "ISO/IEC 27001",
            "ISO/IEC 27017",
            "ISO/IEC 27018",
            "ISO/IEC 27701",
            "C5",
            "FedRAMP (High)",
            "HDS",
            "IRAP",
            "ENS",
            "TISAX",
            "PCI DSS (Level 1 service provider, v4.0.1)",
            "HIPAA BAA offered",
            "CSA STAR (Level 1)",
            "ISO 22301",
            "HITRUST CSF",
            "ISMAP",
            "MTCS (Level 3)",
        ]);
        assert_eq!(m365.certifications.len(), expected_m365.len());
        assert_eq!(m365_types, expected_m365);

        for omitted in [
            "Cyber Essentials Plus",
            "CSA STAR (attestation)",
            "ISO/IEC 42001",
            "ISO 9001",
            "ISO/IEC 20000-1",
            "OSPAR (Singapore)",
        ] {
            assert!(
                !m365_types.contains(omitted),
                "microsoft-365 must omit {omitted}"
            );
        }

        let m365_csa = cert_by_kind(m365, "CSA STAR (Level 1)");
        assert_eq!(
            m365_csa.source_url,
            "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-office-365"
        );
        assert_eq!(m365_csa.access, Some(CertificationAccess::Public));

        let m365_fedramp = cert_by_kind(m365, "FedRAMP (High)");
        let fedramp_scope = m365_fedramp
            .scope
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            fedramp_scope.contains("government")
                && (fedramp_scope.contains("gcc") || fedramp_scope.contains("only")),
            "microsoft-365 FedRAMP scope must note US Government clouds only: {fedramp_scope:?}"
        );

        let m365_pci = cert_by_kind(m365, "PCI DSS (Level 1 service provider, v4.0.1)");
        let pci_scope = m365_pci
            .scope
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            pci_scope.contains("onedrive")
                && pci_scope.contains("sharepoint")
                && (pci_scope.contains("acs") || pci_scope.contains("azure communication service")),
            "microsoft-365 PCI DSS scope must note OneDrive for Business, SharePoint Online and ACS: {pci_scope:?}"
        );

        let m365_tisax = cert_by_kind(m365, "TISAX");
        assert_eq!(
            m365_tisax.source_url,
            "https://learn.microsoft.com/en-us/azure/compliance/offerings/offering-tisax"
        );
        let tisax_scope = m365_tisax
            .scope
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            tisax_scope.contains("datacenter")
                || tisax_scope.contains("data-centre")
                || tisax_scope.contains("data centre"),
            "microsoft-365 TISAX scope must note physical datacenter scope: {tisax_scope:?}"
        );

        let azure = shipped_vendor(&catalog, "microsoft-azure");
        let azure_types: BTreeSet<&str> = azure
            .certifications
            .iter()
            .map(|cert| cert.kind.as_str())
            .collect();
        let expected_azure = BTreeSet::from([
            "SOC 1 Type II",
            "SOC 2 Type II",
            "SOC 3",
            "ISO/IEC 27001",
            "ISO/IEC 27017",
            "ISO/IEC 27018",
            "ISO/IEC 27701",
            "ISO 9001",
            "PCI DSS (Level 1 service provider, v4.0.1)",
            "HIPAA BAA offered",
            "FedRAMP (High)",
            "CSA STAR (Level 1 and Level 2)",
            "C5",
            "TISAX",
            "HDS",
            "IRAP",
            "ENS",
            "Cyber Essentials Plus",
            "ISO 22301",
            "StateRAMP (High)",
            "HITRUST CSF",
            "ISMAP",
            "EU Cloud CoC (Level 2)",
            "MTCS (Level 3)",
            "ISO/IEC 20000-1",
        ]);
        assert_eq!(azure.certifications.len(), expected_azure.len());
        assert_eq!(azure_types, expected_azure);
        assert!(!azure_types.contains("ISO/IEC 42001"));

        let azure_csa = cert_by_kind(azure, "CSA STAR (Level 1 and Level 2)");
        assert_eq!(
            azure_csa.source_url,
            "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-azure"
        );
        assert_eq!(azure_csa.access, Some(CertificationAccess::Public));
    }

    #[test]
    fn microsoft_service_trust_portal_soc_reports_read_as_trust_portal() {
        let catalog = parse(SHIPPED).unwrap();
        for id in [
            "microsoft-365",
            "microsoft-azure",
            "microsoft-defender-for-endpoint",
            "microsoft-entra-id",
            "microsoft-intune",
            "azure-devops",
        ] {
            let soc_certs: Vec<&CatalogCertification> = shipped_vendor(&catalog, id)
                .certifications
                .iter()
                .filter(|cert| cert.kind.starts_with("SOC "))
                .collect();
            assert!(!soc_certs.is_empty(), "{id}: expected SOC certifications");
            for cert in soc_certs {
                assert_eq!(
                    cert.access,
                    Some(CertificationAccess::TrustPortal),
                    "{id}: {} should read as trust-portal",
                    cert.kind
                );
            }
        }
    }

    #[test]
    fn no_certification_type_carries_the_level_placeholder() {
        let catalog = parse(SHIPPED).unwrap();
        for vendor in &catalog.vendors {
            for cert in &vendor.certifications {
                assert!(
                    !cert.kind.contains("(level)"),
                    "{}: certification type {}",
                    vendor.id,
                    cert.kind
                );
            }
        }
    }

    #[test]
    fn no_certification_type_carries_a_not_stated_suffix() {
        let catalog = parse(SHIPPED).unwrap();
        for vendor in &catalog.vendors {
            for cert in &vendor.certifications {
                assert!(
                    !cert.kind.to_ascii_lowercase().contains("not stated"),
                    "{}: certification type {} must move unstated details into scope",
                    vendor.id,
                    cert.kind
                );
            }
        }
    }

    #[test]
    fn verified_csa_star_rows_cite_registry_status() {
        let catalog = parse(SHIPPED).unwrap();
        for (vendor_id, expected_kind, expected_url) in [
            (
                "aha",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/aha/services/aha",
            ),
            (
                "box",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/box/services/box",
            ),
            (
                "ibm-cloud",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/ibm-cloud",
            ),
            (
                "monday-com",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/monday-com/services/monday-com",
            ),
            (
                "new-relic",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/new-relic/services/apm",
            ),
            (
                "slack",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/salesforce-com-inc/services/slack",
            ),
        ] {
            let vendor = shipped_vendor(&catalog, vendor_id);
            let cert = cert_by_kind(vendor, expected_kind);
            assert_eq!(cert.source_url, expected_url, "{vendor_id}");
            assert_eq!(
                cert.access,
                Some(CertificationAccess::Public),
                "{vendor_id}"
            );
        }

        let new_relic = cert_by_kind(shipped_vendor(&catalog, "new-relic"), "CSA STAR (Level 1)");
        assert!(
            new_relic
                .scope
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("deprecated"),
            "new-relic CSA STAR scope must note its deprecated registry listing"
        );

        let auth0 = cert_by_kind(shipped_vendor(&catalog, "auth0"), "CSA STAR");
        assert_eq!(
            auth0.source_url,
            "https://auth0.com/docs/secure/data-privacy-and-compliance"
        );
        assert!(
            auth0
                .scope
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("okta"),
            "auth0 CSA STAR scope must note parent Okta context"
        );
    }

    #[test]
    fn regional_only_dpa_links_are_not_prefilled() {
        let catalog = parse(SHIPPED).unwrap();
        for id in ["workday", "ovhcloud", "quickbooks", "remote", "recurly"] {
            assert_eq!(
                shipped_vendor(&catalog, id).dpa_url,
                None,
                "{id}: regional-only DPA must not be prefilled"
            );
        }
    }

    #[test]
    fn absent_facts_ship_absent() {
        let catalog = parse(SHIPPED).unwrap();
        for vendor in &catalog.vendors {
            if let Some(regions) = vendor
                .hosting
                .as_ref()
                .and_then(|hosting| hosting.regions.as_deref())
            {
                let lower = regions.to_lowercase();
                assert!(
                    !lower.starts_with("not stated") || lower.contains([';', ':', ',', '.']),
                    "{}: hosting that only says nothing is stated must be left out",
                    vendor.id
                );
            }
            for cert in &vendor.certifications {
                assert!(
                    !cert
                        .scope
                        .as_deref()
                        .unwrap_or_default()
                        .contains("no individual certification"),
                    "{}: an entry that records no certification must be left out",
                    vendor.id
                );
            }
        }
    }

    #[test]
    fn vendor_facts_carry_no_collection_notes() {
        let text = SHIPPED.to_lowercase();
        for note in ["pass 1", "pass 2", "not opened", "opened in pass"] {
            assert!(
                !text.contains(note),
                "collection note {note:?} in the catalog"
            );
        }
    }

    #[test]
    fn eight_platform_providers_carry_verified_connector_research_updates() {
        let catalog = parse(SHIPPED).unwrap();
        let research_date = NaiveDate::from_ymd_opt(2026, 12, 6).unwrap();
        let fix_date = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        let audit_date = NaiveDate::from_ymd_opt(2026, 12, 9).unwrap();
        let prp_review_date = NaiveDate::from_ymd_opt(2026, 12, 16).unwrap();

        for (id, expected_last_checked) in [
            ("supabase", research_date),
            ("vercel", fix_date),
            ("cloudflare", audit_date),
            ("netlify", fix_date),
            ("heroku", fix_date),
            ("render", fix_date),
            ("digitalocean", prp_review_date),
            ("mongodb-atlas", fix_date),
        ] {
            let vendor = shipped_vendor(&catalog, id);
            assert_eq!(
                vendor.last_checked, expected_last_checked,
                "{id}: lastChecked"
            );
            assert!(
                !vendor.legal_entities.is_empty(),
                "{id}: expected legal entities"
            );
            for entity in &vendor.legal_entities {
                assert!(
                    entity
                        .source_url
                        .as_deref()
                        .is_some_and(|url| !url.trim().is_empty()),
                    "{id}: legal entity {} missing sourceUrl",
                    entity.name
                );
                assert!(
                    entity
                        .date_read
                        .is_some_and(|date| date >= research_date && date <= vendor.last_checked),
                    "{id}: legal entity {} dateRead {:?}",
                    entity.name,
                    entity.date_read
                );
            }
            let hosting = vendor
                .hosting
                .as_ref()
                .unwrap_or_else(|| panic!("{id}: expected hosting"));
            assert!(
                hosting
                    .source_url
                    .as_deref()
                    .is_some_and(|url| !url.trim().is_empty()),
                "{id}: hosting missing sourceUrl"
            );
            assert!(
                hosting
                    .date_read
                    .is_some_and(|date| date >= research_date && date <= vendor.last_checked),
                "{id}: hosting dateRead {:?}",
                hosting.date_read
            );
            assert!(
                !vendor.certifications.is_empty(),
                "{id}: expected certifications"
            );
            for cert in &vendor.certifications {
                assert_eq!(cert.basis, CertificationBasis::StatedByVendor, "{id}");
                assert!(
                    cert.date_read >= research_date && cert.date_read <= vendor.last_checked,
                    "{id}: {} dateRead {}",
                    cert.kind,
                    cert.date_read
                );
            }
        }

        fn cert_kinds(vendor: &CatalogVendor) -> BTreeSet<&str> {
            vendor
                .certifications
                .iter()
                .map(|cert| cert.kind.as_str())
                .collect()
        }

        // Supabase (IAN-392)
        let supabase = shipped_vendor(&catalog, "supabase");
        assert_eq!(supabase.legal_entities.len(), 2);
        assert_eq!(supabase.legal_entities[0].name, "Supabase Pte. Ltd.");
        assert_eq!(supabase.legal_entities[0].country.as_deref(), Some("SG"));
        assert_eq!(supabase.legal_entities[1].country.as_deref(), Some("US"));
        assert_eq!(
            supabase.trust_page_url.as_deref(),
            Some("https://trust.supabase.io/")
        );
        assert_eq!(
            supabase.dpa_url.as_deref(),
            Some("https://supabase.com/legal/customer-resources/data-processing-addendum")
        );
        let supabase_soc2 = cert_by_kind(supabase, "SOC 2 Type II");
        assert_eq!(supabase_soc2.access, Some(CertificationAccess::Gated));
        assert!(
            cert_by_kind(supabase, "ISO/IEC 27001")
                .scope
                .as_deref()
                .unwrap_or_default()
                .contains("27001:2022")
        );
        assert_eq!(
            cert_by_kind(supabase, "HIPAA BAA offered").source_url,
            "https://supabase.com/legal/customer-resources/business-associate-agreement"
        );

        // Vercel (IAN-393)
        let vercel = shipped_vendor(&catalog, "vercel");
        assert_eq!(
            vercel.security_page_url.as_deref(),
            Some("https://vercel.com/docs/security/compliance")
        );
        assert_eq!(
            vercel.privacy_policy_url.as_deref(),
            Some("https://vercel.com/legal/privacy-notice")
        );
        assert_eq!(
            vercel.subprocessors_url.as_deref(),
            Some("https://security.vercel.com/subprocessors")
        );
        let vercel_contact = vercel.security_contact.as_deref().unwrap_or_default();
        assert!(vercel_contact.contains("https://hackerone.com/vercel"));
        assert!(vercel_contact.contains("responsible.disclosure@vercel.com"));
        let vercel_hosting = vercel.hosting.as_ref().expect("vercel hosting");
        assert_eq!(vercel_hosting.eu_data_residency_offered, Some(false));
        assert_eq!(vercel_hosting.date_read, Some(fix_date));
        let vercel_regions = vercel_hosting.regions.as_deref().unwrap_or_default();
        assert!(vercel_regions.contains("London"));
        assert!(vercel_regions.contains("United States"));
        for required in [
            "SOC 2 Type II",
            "SOC 3",
            "ISO/IEC 27001",
            "ISO/IEC 42001",
            "PCI DSS",
            "HIPAA BAA offered",
            "TISAX",
        ] {
            let _ = cert_by_kind(vercel, required);
        }
        for trust_center_kind in ["SOC 2 Type II", "PCI DSS", "TISAX"] {
            let cert = cert_by_kind(vercel, trust_center_kind);
            assert_eq!(
                cert.source_url, "https://security.vercel.com/",
                "vercel {trust_center_kind}"
            );
            assert_eq!(cert.date_read, fix_date, "vercel {trust_center_kind}");
        }
        assert_eq!(
            cert_by_kind(vercel, "SOC 3").access,
            Some(CertificationAccess::Public)
        );
        assert!(
            cert_by_kind(vercel, "PCI DSS")
                .scope
                .as_deref()
                .unwrap_or_default()
                .contains("v4.0")
        );
        let vercel_baa = cert_by_kind(vercel, "HIPAA BAA offered");
        assert_eq!(
            vercel_baa.source_url,
            "https://vercel.com/docs/security/compliance"
        );
        assert_eq!(vercel_baa.access, Some(CertificationAccess::OnRequest));
        assert_eq!(vercel_baa.date_read, fix_date);
        assert!(vercel.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://security.vercel.com/"
                && cert.access == Some(CertificationAccess::TrustPortal)
                && cert.date_read == fix_date
                && cert.scope.as_deref().unwrap_or_default().contains("HITECH")
        }));
        assert!(vercel.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://vercel.com/legal/dora-addendum"
                && cert.access == Some(CertificationAccess::Public)
                && cert.date_read == fix_date
        }));
        assert!(vercel.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://security.vercel.com/"
                && cert.access == Some(CertificationAccess::TrustPortal)
                && cert.date_read == fix_date
                && cert
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .contains("Latacora")
        }));
        assert!(vercel.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://security.vercel.com/"
                && cert.access == Some(CertificationAccess::TrustPortal)
                && cert.date_read == fix_date
                && cert.scope.as_deref().unwrap_or_default().contains("BCP")
        }));

        // Cloudflare (IAN-394)
        let cloudflare = shipped_vendor(&catalog, "cloudflare");
        assert_eq!(cloudflare.legal_entities[0].date_read, Some(fix_date));
        assert!(
            !cloudflare.legal_entities[0]
                .role
                .as_deref()
                .unwrap_or_default()
                .contains("18 Cloudflare Group international subsidiaries")
        );
        assert_eq!(
            cloudflare
                .hosting
                .as_ref()
                .and_then(|hosting| hosting.eu_data_residency_offered),
            Some(true)
        );
        let cf_kinds = cert_kinds(cloudflare);
        for required in [
            "SOC 2 Type II",
            "ISO/IEC 27001",
            "ISO/IEC 27017",
            "ISO/IEC 27018",
            "ISO/IEC 27701",
            "PCI DSS (Level 1 Service Provider)",
            "FedRAMP (High)",
            "FedRAMP (Moderate)",
            "C5",
            "EU Cloud CoC (Level 2)",
            "HIPAA BAA offered",
            "ENS",
            "Cyber Essentials",
            "ISMAP",
            "IRAP",
            "CSA STAR (Level 1)",
        ] {
            assert!(cf_kinds.contains(required), "cloudflare missing {required}");
        }
        for omitted in ["SOC 1 Type II", "SOC 3", "CSA STAR"] {
            assert!(
                !cf_kinds.contains(omitted),
                "cloudflare must omit {omitted}"
            );
        }
        // All four rows state facts of joint certificate #1188448-7, so each cites the public
        // certificate file Schellman serves for it (it states the number, version, dates, SoA
        // versions and in-scope location) and lists only the one in-scope location printed there.
        for iso_kind in [
            "ISO/IEC 27001",
            "ISO/IEC 27017",
            "ISO/IEC 27018",
            "ISO/IEC 27701",
        ] {
            let cert = cert_by_kind(cloudflare, iso_kind);
            assert_eq!(
                cert.source_url,
                "https://integrator.schellman.com/public/v2/certificate/1188448-7/file",
                "cloudflare {iso_kind}"
            );
            assert_eq!(
                cert.access,
                Some(CertificationAccess::Public),
                "cloudflare {iso_kind}"
            );
            assert_eq!(cert.date_read, audit_date, "cloudflare {iso_kind}");
            let scope = cert.scope.as_deref().unwrap_or_default();
            assert!(
                scope.contains("1188448-7"),
                "cloudflare {iso_kind} must cite joint certificate 1188448-7"
            );
            assert!(
                scope.contains("101 Townsend St., San Francisco, CA"),
                "cloudflare {iso_kind} must name the one in-scope location on the certificate"
            );
            assert!(
                !scope.to_ascii_lowercase().contains("subsidiar"),
                "cloudflare {iso_kind}: the certificate lists no subsidiary office in scope"
            );
            assert!(
                cert.period_or_expiry
                    .as_deref()
                    .unwrap_or_default()
                    .contains("2026-03-09 to 2028-04-09"),
                "cloudflare {iso_kind} must match certificate validity"
            );
        }
        assert!(
            cert_by_kind(cloudflare, "ISO/IEC 27018")
                .scope
                .as_deref()
                .unwrap_or_default()
                .contains("27018:2025"),
            "cloudflare ISO/IEC 27018 scope must reflect 27018:2025 edition"
        );
        let cf_csa = cert_by_kind(cloudflare, "CSA STAR (Level 1)");
        assert_eq!(
            cf_csa.source_url,
            "https://cloudsecurityalliance.org/star/registry/cloudflare-inc/services/cloudflare-inc"
        );
        assert_eq!(cf_csa.access, Some(CertificationAccess::Public));
        assert_eq!(cf_csa.date_read, audit_date);
        assert!(
            cf_csa
                .scope
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("deprecated"),
            "cloudflare CSA STAR (Level 1) scope must note its deprecated registry listing"
        );
        let cf_irap = cert_by_kind(cloudflare, "IRAP");
        assert_eq!(
            cf_irap.source_url,
            "https://www.cloudflare.com/cloudflare-for-government/australia/irap/"
        );
        assert_eq!(cf_irap.access, Some(CertificationAccess::TrustPortal));
        assert_eq!(cf_irap.date_read, fix_date);
        assert!(cf_irap.scope.as_deref().unwrap_or_default().contains("36"));
        assert!(
            cf_irap
                .period_or_expiry
                .as_deref()
                .unwrap_or_default()
                .contains("2-year")
        );
        assert!(cloudflare.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url
                    == "https://www.cloudflare.com/trust-hub/compliance-resources/korea-isms/"
                && cert.access == Some(CertificationAccess::Public)
                && cert.date_read == fix_date
                && cert.scope.as_deref().unwrap_or_default().contains("KISA")
        }));
        assert!(cloudflare.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://govramp.org/program-participants#apl"
                && cert.access == Some(CertificationAccess::Public)
                && cert.date_read == fix_date
                && cert
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .contains("SR26002")
        }));

        // Netlify (IAN-395)
        let netlify = shipped_vendor(&catalog, "netlify");
        assert_eq!(netlify.legal_entities.len(), 6);
        assert_eq!(netlify.legal_entities[0].name, "Netlify, Inc.");
        assert!(netlify.security_contact.is_some());
        let netlify_hosting = netlify.hosting.as_ref().expect("netlify hosting");
        assert_eq!(netlify_hosting.date_read, Some(fix_date));
        let netlify_regions = netlify_hosting.regions.as_deref().unwrap_or_default();
        assert!(netlify_regions.contains("UK"));
        assert!(netlify_regions.contains("DPA"));
        assert!(netlify_regions.contains("us-east-2"));
        assert_eq!(
            cert_by_kind(netlify, "SOC 2 Type II").access,
            Some(CertificationAccess::TrustPortal)
        );
        let netlify_iso27001 = cert_by_kind(netlify, "ISO/IEC 27001");
        assert_eq!(netlify_iso27001.access, Some(CertificationAccess::Public));
        assert_eq!(netlify_iso27001.date_read, fix_date);
        assert!(
            netlify_iso27001
                .scope
                .as_deref()
                .unwrap_or_default()
                .contains("MMIND-25090201")
        );
        let netlify_pci = cert_by_kind(netlify, "PCI DSS");
        assert_eq!(netlify_pci.access, Some(CertificationAccess::TrustPortal));
        assert_eq!(netlify_pci.date_read, fix_date);
        assert!(
            netlify_pci
                .scope
                .as_deref()
                .unwrap_or_default()
                .contains("v4.0.1")
        );
        let netlify_hipaa = cert_by_kind(netlify, "HIPAA BAA offered");
        assert_eq!(
            netlify_hipaa.source_url,
            "https://www.netlify.com/trust-center/"
        );
        assert_eq!(netlify_hipaa.access, Some(CertificationAccess::OnRequest));
        assert_eq!(netlify_hipaa.date_read, fix_date);
        assert!(netlify.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://www.netlify.com/trust-center/"
                && cert.access == Some(CertificationAccess::TrustPortal)
                && cert.date_read == fix_date
                && cert.scope.as_deref().unwrap_or_default().contains("DORA")
        }));

        // Heroku (IAN-396)
        let heroku = shipped_vendor(&catalog, "heroku");
        assert_eq!(heroku.legal_entities.len(), 14);
        assert_eq!(heroku.legal_entities[0].name, "Salesforce, Inc.");
        assert!(heroku.dpa_url.is_some());
        assert!(heroku.subprocessors_url.is_some());
        assert!(heroku.security_contact.is_some());
        let heroku_hosting = heroku.hosting.as_ref().expect("heroku hosting");
        assert_eq!(
            heroku_hosting.source_url.as_deref(),
            Some("https://devcenter.heroku.com/articles/regions")
        );
        assert_eq!(heroku_hosting.date_read, Some(fix_date));
        let heroku_regions = heroku_hosting.regions.as_deref().unwrap_or_default();
        assert!(heroku_regions.contains("Private Spaces"));
        assert!(heroku_regions.contains("United States"));
        assert_eq!(
            cert_by_kind(heroku, "SOC 3").access,
            Some(CertificationAccess::TrustPortal)
        );
        let heroku_kinds = cert_kinds(heroku);
        for required in [
            "SOC 1 Type II",
            "SOC 2 Type II",
            "SOC 3",
            "ISO/IEC 27001",
            "ISO/IEC 27017",
            "ISO/IEC 27018",
            "PCI DSS (Level 1 Service Provider)",
            "HIPAA BAA offered",
            "ISO 22301",
            "HDS",
            "ISMAP",
            "ISO 9001",
            "Cyber Essentials",
            "Cyber Essentials Plus",
        ] {
            assert!(heroku_kinds.contains(required), "heroku missing {required}");
        }
        assert!(
            !heroku_kinds.iter().any(|kind| kind.starts_with("FedRAMP")),
            "heroku must omit FedRAMP"
        );
        assert!(
            !heroku_kinds.iter().any(|kind| kind.starts_with("CSA STAR")),
            "heroku must keep standalone CAIQ under other rather than CSA STAR"
        );
        assert!(heroku.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url
                    == "https://compliance.salesforce.com/en/documents/a005A00000s227fQAA"
                && cert.date_read == fix_date
                && cert
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .contains("CSA CAIQ")
        }));
        for fir_kind in [
            "SOC 1 Type II",
            "SOC 2 Type II",
            "SOC 3",
            "ISO/IEC 27001",
            "ISO/IEC 27017",
            "ISO/IEC 27018",
        ] {
            assert!(
                cert_by_kind(heroku, fir_kind)
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .contains("Fir"),
                "heroku {fir_kind} must include the Fir Private Spaces scope caveat"
            );
        }
        for corporate_kind in ["ISO 9001", "Cyber Essentials", "Cyber Essentials Plus"] {
            let cert = cert_by_kind(heroku, corporate_kind);
            assert_eq!(cert.date_read, fix_date, "heroku {corporate_kind}");
            assert!(
                cert.scope
                    .as_deref()
                    .unwrap_or_default()
                    .contains("confirm exact Heroku scope"),
                "heroku {corporate_kind} must warn to confirm Heroku scope inside certificate"
            );
        }
        assert!(heroku.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url
                    == "https://compliance.salesforce.com/en/documents/a005A00000kehJ7QAI"
                && cert.date_read == fix_date
                && cert
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .contains("confirm exact Heroku scope")
        }));

        // Render (IAN-397)
        let render = shipped_vendor(&catalog, "render");
        assert_eq!(
            render.trust_page_url.as_deref(),
            Some("https://render.com/security")
        );
        assert_eq!(
            render.security_page_url.as_deref(),
            Some("https://render.com/security")
        );
        assert_eq!(
            render.subprocessors_url.as_deref(),
            Some("https://render.com/security")
        );
        let render_hosting = render.hosting.as_ref().expect("render hosting");
        assert_eq!(
            render_hosting.source_url.as_deref(),
            Some("https://render.com/docs/regions")
        );
        assert_eq!(render_hosting.date_read, Some(fix_date));
        let render_regions = render_hosting.regions.as_deref().unwrap_or_default();
        assert!(render_regions.contains("DPA"));
        assert!(render_regions.contains("United States"));
        for gated in [
            "SOC 2 Type II",
            "SOC 3",
            "ISO/IEC 27001",
            "HIPAA BAA offered",
        ] {
            assert_eq!(
                cert_by_kind(render, gated).access,
                Some(CertificationAccess::Gated),
                "render {gated}"
            );
        }

        // DigitalOcean (IAN-398)
        let digitalocean = shipped_vendor(&catalog, "digitalocean");
        assert_eq!(
            digitalocean.security_page_url.as_deref(),
            Some("https://www.digitalocean.com/security")
        );
        let do_kinds = cert_kinds(digitalocean);
        for required in [
            "SOC 2 Type II",
            "SOC 3",
            "PCI DSS (SAQ A)",
            "CSA STAR (Level 1)",
            "HIPAA BAA offered",
        ] {
            assert!(
                do_kinds.contains(required),
                "digitalocean missing {required}"
            );
        }
        assert!(
            !do_kinds.contains("ISO/IEC 27001"),
            "digitalocean holds no platform-level ISO/IEC 27001"
        );
        let do_csa = cert_by_kind(digitalocean, "CSA STAR (Level 1)");
        assert_eq!(
            do_csa.source_url,
            "https://cloudsecurityalliance.org/star/registry/digitalocean/services/digitalocean"
        );
        assert!(
            do_csa
                .scope
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("deprecated")
        );
        assert!(digitalocean.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://www.globalcbpr.org/privacy-certifications/directory/"
                && cert.access == Some(CertificationAccess::Public)
                && cert.date_read == prp_review_date
                && cert.period_or_expiry.as_deref()
                    == Some("Dec 2022 to Dec 2026 (renewal unconfirmed as of 2026-12-16)")
        }));
        assert!(digitalocean.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://www.digitalocean.com/legal/privacy-policy"
                && cert.period_or_expiry.is_none()
                && cert.date_read == fix_date
        }));

        // MongoDB Atlas (IAN-399)
        let mongodb = shipped_vendor(&catalog, "mongodb-atlas");
        assert_eq!(mongodb.legal_entities.len(), 3);
        let mongo_countries: BTreeSet<&str> = mongodb
            .legal_entities
            .iter()
            .filter_map(|entity| entity.country.as_deref())
            .collect();
        assert_eq!(mongo_countries, BTreeSet::from(["BR", "IE", "US"]));
        let mongo_hosting = mongodb.hosting.as_ref().expect("mongodb-atlas hosting");
        assert_eq!(
            mongo_hosting.source_url.as_deref(),
            Some("https://www.mongodb.com/docs/atlas/cloud-providers-regions/")
        );
        assert_eq!(mongo_hosting.date_read, Some(fix_date));
        let mongo_kinds = cert_kinds(mongodb);
        for required in [
            "SOC 2 Type II",
            "ISO/IEC 27001",
            "ISO/IEC 27017",
            "ISO/IEC 27018",
            "CSA STAR (Level 1 and Level 2)",
            "PCI DSS",
            "HIPAA BAA offered",
            "FedRAMP (High)",
            "TISAX",
            "HDS",
            "ISO 9001",
            "IRAP",
            "ENS",
            "Cyber Essentials",
        ] {
            assert!(
                mongo_kinds.contains(required),
                "mongodb-atlas missing {required}"
            );
        }
        assert_eq!(
            cert_by_kind(mongodb, "ISO/IEC 27001").access,
            Some(CertificationAccess::Public)
        );
        assert_eq!(
            cert_by_kind(mongodb, "CSA STAR (Level 1 and Level 2)").source_url,
            "https://cloudsecurityalliance.org/star/registry/mongodb/services/mongodb-cloud-platform"
        );
        let mongo_tisax = cert_by_kind(mongodb, "TISAX");
        assert_eq!(
            mongo_tisax.source_url,
            "https://www.mongodb.com/products/platform/trust/tisax"
        );
        assert_eq!(mongo_tisax.access, Some(CertificationAccess::Gated));
        assert_eq!(mongo_tisax.date_read, fix_date);
        assert!(mongodb.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://trust.mongodb.com/api/public/documents/9ynDmK.pdf"
                && cert.date_read == fix_date
                && cert.scope.as_deref().unwrap_or_default().contains("2.2")
                && cert
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .contains("EN 301 549")
        }));
        for (url, expected_access) in [
            (
                "https://www.mongodb.com/products/platform/trust/cjis",
                CertificationAccess::OnRequest,
            ),
            (
                "https://www.mongodb.com/products/platform/trust/irs",
                CertificationAccess::TrustPortal,
            ),
            (
                "https://www.mongodb.com/docs/atlas/government/security/",
                CertificationAccess::Public,
            ),
        ] {
            assert!(
                mongodb.certifications.iter().any(|cert| {
                    cert.kind == "other"
                        && cert.source_url == url
                        && cert.access == Some(expected_access)
                        && cert.date_read == fix_date
                }),
                "mongodb-atlas missing Atlas for Government row citing {url}"
            );
        }
        assert!(
            mongodb.certifications.iter().all(|cert| {
                !cert
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("itar")
            }),
            "mongodb-atlas must not assert unsubstantiated ITAR scope"
        );
    }

    /// Documented non-registry exception for deprecated CSA STAR rows: Auth0's docs link a 404
    /// registry URL, so this row cites Auth0's compliance page and notes parent Okta's deprecated
    /// Level 1 CAIQ in scope (pinned in `verified_csa_star_rows_cite_registry_status`).
    const DEPRECATED_CSA_STAR_NON_REGISTRY_EXCEPTION: (&str, &str, &str) = (
        "auth0",
        "CSA STAR",
        "https://auth0.com/docs/secure/data-privacy-and-compliance",
    );

    fn is_direct_csa_star_registry_page(source_url: &str) -> bool {
        let Ok(url) = Url::parse(source_url) else {
            return false;
        };
        let Some(host) = url.host_str() else {
            return false;
        };
        if url.scheme() != "https"
            || url.port().is_some()
            || !host.eq_ignore_ascii_case(CSA_STAR_REGISTRY)
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return false;
        }
        url.path()
            .strip_prefix("/star/registry/")
            .is_some_and(|rest| !rest.trim_matches('/').is_empty())
    }

    fn is_csa_star_registry_site(source_url: &str) -> bool {
        let Ok(url) = Url::parse(source_url) else {
            return false;
        };
        let Some(host) = url.host_str() else {
            return false;
        };
        let lower = host.to_ascii_lowercase();
        lower
            .strip_suffix(CSA_STAR_REGISTRY)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    }

    fn has_search_query(source_url: &str) -> bool {
        Url::parse(source_url).is_ok_and(|url| {
            url.query_pairs()
                .any(|(key, _)| key.eq_ignore_ascii_case("search"))
        })
    }

    fn check_csa_star_rows(catalog: &VendorCatalog) -> Result<(), String> {
        let (exception_vendor, exception_kind, exception_url) =
            DEPRECATED_CSA_STAR_NON_REGISTRY_EXCEPTION;
        let mut saw_exception = false;
        let mut errors = Vec::new();

        for vendor in &catalog.vendors {
            for cert in &vendor.certifications {
                if !cert.kind.to_ascii_lowercase().starts_with("csa star") {
                    continue;
                }

                let mut flagged_url = false;
                if is_csa_star_registry_site(&cert.source_url)
                    && !is_direct_csa_star_registry_page(&cert.source_url)
                {
                    errors.push(format!(
                        "{}: {} must cite a direct CSA STAR Registry page, got {}",
                        vendor.id, cert.kind, cert.source_url
                    ));
                    flagged_url = true;
                } else if has_search_query(&cert.source_url) {
                    errors.push(format!(
                        "{}: {} must not cite a search URL, got {}",
                        vendor.id, cert.kind, cert.source_url
                    ));
                    flagged_url = true;
                }

                let period_deprecated = cert
                    .period_or_expiry
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("deprecated");
                let scope_deprecated = cert
                    .scope
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("deprecated");

                if period_deprecated && !scope_deprecated {
                    errors.push(format!(
                        "{}: {} notes deprecated in periodOrExpiry but omits deprecated from scope",
                        vendor.id, cert.kind
                    ));
                }
                if !period_deprecated && !scope_deprecated {
                    continue;
                }

                if vendor.id == exception_vendor
                    && cert.kind == exception_kind
                    && cert.source_url == exception_url
                {
                    if !cert
                        .scope
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains("okta")
                    {
                        errors.push(format!(
                            "{}: {} exception must note parent Okta context in scope",
                            vendor.id, cert.kind
                        ));
                    }
                    saw_exception = true;
                    continue;
                }

                if !flagged_url && !is_direct_csa_star_registry_page(&cert.source_url) {
                    errors.push(format!(
                        "{}: deprecated {} row must cite a direct CSA STAR Registry page, got {}",
                        vendor.id, cert.kind, cert.source_url
                    ));
                }
                if cert.access != Some(CertificationAccess::Public) {
                    errors.push(format!(
                        "{}: deprecated {} row must have public access, got {:?}",
                        vendor.id, cert.kind, cert.access
                    ));
                }
            }
        }

        if !saw_exception {
            errors.push(format!(
                "{exception_vendor}: documented non-registry CSA STAR exception ({exception_kind}) is no longer matched; remove it"
            ));
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }

    #[test]
    fn deprecated_csa_star_level_1_rows_mark_deprecated_in_scope_and_cite_registry() {
        let catalog = parse(SHIPPED).unwrap();

        // Catalog-wide invariant: every CSA STAR row (active or deprecated) refuses registry
        // search links and non-direct cloudsecurityalliance.org URLs, and every deprecated CSA
        // STAR row marks deprecated in scope, cites a direct CSA STAR Registry page, and has
        // public access, except the one documented Auth0 row pinned in
        // `verified_csa_star_rows_cite_registry_status`.
        if let Err(err) = check_csa_star_rows(&catalog) {
            panic!("{err}");
        }

        // Every deprecated CSA STAR Level 1 row added or updated in the 9 Dec 2026 audit
        // cites its direct CSA STAR Registry page with public access and marks deprecated in scope.
        for (vendor_id, expected_kind, expected_url) in [
            (
                "1password",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/agilebits-inc/services/1password",
            ),
            (
                "asana",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/asana-inc/services/asana",
            ),
            (
                "bitbucket",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/atlassian/services/bitbucket",
            ),
            (
                "calendly",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/calendly-llc/services/calendly",
            ),
            (
                "chargebee",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/chargebee-inc/services/chargebee",
            ),
            (
                "cloudflare",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/cloudflare-inc/services/cloudflare-inc",
            ),
            (
                "deel",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/deel/services/deel",
            ),
            (
                "hackerone",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/hackerone-inc/services/hackerone-inc",
            ),
            (
                "hcp-terraform",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/hashicorp-inc/services/hashicorp-inc",
            ),
            (
                "ironclad",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/ironclad-inc/services/ironclad",
            ),
            (
                "jamf",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/jamf/services/jamf",
            ),
            (
                "keeper-security",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/keeper-security-inc/services/keeper-security-inc",
            ),
            (
                "lastpass",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/logmein/services/logmein-portfolio-of-solution",
            ),
            (
                "loom",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/atlassian/services/loom",
            ),
            (
                "lucid",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/lucid-software-inc/services/lucidsuite",
            ),
            (
                "microsoft-365",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/microsoft/services/microsoft-office-365",
            ),
            (
                "okta",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/okta-inc/services/oktainc",
            ),
            (
                "omni-analytics",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/omni-analytics-inc/services/omni-analytics-platform",
            ),
            (
                "openai",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/openai/services/openai-api-chatgpt-enterprise-teams-dall-e",
            ),
            (
                "outreach",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/outreach/services/outreach",
            ),
            (
                "ovhcloud",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/ovh-us/services/ovh-us-llc-dba-ovhcloud",
            ),
            (
                "ping-identity",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/ping-identity/services/pingone-pingone-advanced-services",
            ),
            (
                "postman",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/postman-inc/services/postman-inc",
            ),
            (
                "redis-cloud",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/redis/services/redis-cloud",
            ),
            (
                "trello",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/atlassian/services/trello",
            ),
            (
                "wiz",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/wiz/services/wiz",
            ),
            (
                "zendesk",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/zendesk/services/zendesk",
            ),
            (
                "zoom",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/zoom-video-communications-inc/services/zoom-video-communications-inc",
            ),
            (
                "zscaler",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/zscaler/services/zscaler",
            ),
        ] {
            let vendor = shipped_vendor(&catalog, vendor_id);
            let cert = cert_by_kind(vendor, expected_kind);
            assert_eq!(cert.source_url, expected_url, "{vendor_id}");
            assert_eq!(
                cert.access,
                Some(CertificationAccess::Public),
                "{vendor_id}"
            );
            assert!(
                cert.scope
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("deprecated"),
                "{vendor_id}: {expected_kind} scope must mark its deprecated listing"
            );
        }

        // Qualys: all 3 live registry listings are current; stale deprecated text is removed.
        let qualys = cert_by_kind(
            shipped_vendor(&catalog, "qualys"),
            "CSA STAR (Level 1 and Level 2)",
        );
        assert_eq!(
            qualys.source_url,
            "https://cloudsecurityalliance.org/star/registry/qualys-inc"
        );
        assert_eq!(qualys.access, Some(CertificationAccess::Public));
        assert!(
            !qualys
                .scope
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("deprecated")
                && !qualys
                    .period_or_expiry
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("deprecated"),
            "qualys CSA STAR must not retain stale deprecated claims"
        );

        // Google Cloud: direct service page with deprecated Level 2 Attestation noted in scope.
        let gcp = cert_by_kind(
            shipped_vendor(&catalog, "google-cloud"),
            "CSA STAR (Level 1 and Level 2)",
        );
        assert_eq!(
            gcp.source_url,
            "https://cloudsecurityalliance.org/star/registry/google/services/google-cloud"
        );
        assert_eq!(gcp.access, Some(CertificationAccess::Public));
        assert!(
            gcp.scope
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("deprecated"),
            "google-cloud CSA STAR scope must note its deprecated Level 2 Attestation"
        );

        // The 13 already-compliant deprecated Level 1 rows continue to mark deprecated in scope.
        for (vendor_id, expected_kind) in [
            ("algolia", "CSA STAR (Level 1)"),
            ("atlassian-statuspage", "CSA STAR (Level 1)"),
            ("auth0", "CSA STAR"),
            ("digitalocean", "CSA STAR (Level 1)"),
            ("fivetran", "CSA STAR (Level 1)"),
            ("ibm-cloud", "CSA STAR (Level 1 and Level 2)"),
            ("mailgun", "CSA STAR (Level 1)"),
            ("new-relic", "CSA STAR (Level 1)"),
            ("opsgenie", "CSA STAR (Level 1)"),
            ("pagerduty", "CSA STAR (Level 1)"),
            ("sigma-computing", "CSA STAR (Level 1)"),
            ("sinch", "CSA STAR (Level 1)"),
            ("sumo-logic", "CSA STAR (Level 1)"),
        ] {
            let vendor = shipped_vendor(&catalog, vendor_id);
            let cert = cert_by_kind(vendor, expected_kind);
            assert!(
                cert.scope
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("deprecated"),
                "{vendor_id}: already-compliant {expected_kind} row must keep deprecated in scope"
            );
        }
    }

    #[test]
    fn csa_star_catalogue_check_refuses_search_urls_and_non_public_access() {
        let base = parse(SHIPPED).unwrap();
        assert_eq!(check_csa_star_rows(&base), Ok(()));

        type Case = (
            &'static str,
            &'static str,
            &'static str,
            fn(&mut CatalogCertification),
        );
        let cases: &[Case] = &[
            (
                "search URL on active row",
                "datadog",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url =
                        format!("https://{CSA_STAR_REGISTRY}/star/registry?search=datadog");
                },
            ),
            (
                "search URL with trailing slash on active row",
                "datadog",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url =
                        format!("https://{CSA_STAR_REGISTRY}/star/registry/?search=datadog");
                },
            ),
            (
                "registry root without listing slug on active row",
                "datadog",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url = format!("https://{CSA_STAR_REGISTRY}/star/registry/");
                },
            ),
            (
                "non-canonical registry subdomain on active row",
                "datadog",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url = format!(
                        "https://www.{CSA_STAR_REGISTRY}/star/registry/datadog/services/datadog"
                    );
                },
            ),
            (
                "registry URL with query on active row",
                "datadog",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url = format!(
                        "https://{CSA_STAR_REGISTRY}/star/registry/datadog/services/datadog?tab=1"
                    );
                },
            ),
            (
                "registry URL with fragment on active row",
                "datadog",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url = format!(
                        "https://{CSA_STAR_REGISTRY}/star/registry/datadog/services/datadog#listings"
                    );
                },
            ),
            (
                "search query on active vendor compliance URL",
                "amazon-ses",
                "CSA STAR (Level 1 and Level 2)",
                |cert| {
                    cert.source_url =
                        "https://aws.amazon.com/compliance/csa/?search=aws".to_owned();
                },
            ),
            (
                "search URL on unlisted deprecated row",
                "confluent-cloud",
                "CSA STAR (Level 1 and Level 2)",
                |cert| {
                    cert.source_url =
                        format!("https://{CSA_STAR_REGISTRY}/star/registry?search=confluent");
                },
            ),
            (
                "search URL with trailing slash on deprecated row",
                "algolia",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url =
                        format!("https://{CSA_STAR_REGISTRY}/star/registry/?search=algolia");
                },
            ),
            (
                "registry root without listing slug",
                "algolia",
                "CSA STAR (Level 1)",
                |cert| {
                    cert.source_url = format!("https://{CSA_STAR_REGISTRY}/star/registry/");
                },
            ),
            (
                "non-registry URL on scope-only deprecated row",
                "ibm-cloud",
                "CSA STAR (Level 1 and Level 2)",
                |cert| {
                    cert.source_url = "https://www.ibm.com/cloud/compliance".to_owned();
                },
            ),
            (
                "non-public access on deprecated row",
                "confluent-cloud",
                "CSA STAR (Level 1 and Level 2)",
                |cert| {
                    cert.access = Some(CertificationAccess::OnRequest);
                },
            ),
            (
                "missing access on scope-only deprecated row",
                "ibm-cloud",
                "CSA STAR (Level 1 and Level 2)",
                |cert| {
                    cert.access = None;
                },
            ),
            (
                "deprecated periodOrExpiry missing deprecated from scope",
                "confluent-cloud",
                "CSA STAR (Level 1 and Level 2)",
                |cert| {
                    cert.scope = Some("Confluent Cloud".to_owned());
                },
            ),
            (
                "search URL on documented Auth0 exception",
                "auth0",
                "CSA STAR",
                |cert| {
                    cert.source_url =
                        format!("https://{CSA_STAR_REGISTRY}/star/registry?search=auth0");
                },
            ),
        ];

        for &(label, vendor_id, kind, edit) in cases {
            let mut mutated = base.clone();
            let vendor = mutated
                .vendors
                .iter_mut()
                .find(|vendor| vendor.id == vendor_id)
                .unwrap_or_else(|| panic!("missing vendor {vendor_id}"));
            let cert = vendor
                .certifications
                .iter_mut()
                .find(|cert| cert.kind == kind)
                .unwrap_or_else(|| panic!("{vendor_id}: missing certification {kind}"));
            edit(cert);
            assert!(
                check_csa_star_rows(&mutated).is_err(),
                "catalogue-wide check must refuse: {label}"
            );
        }

        // Active CSA STAR rows citing a vendor's own compliance page remain valid.
        let mut vendor_page = base;
        let datadog = vendor_page
            .vendors
            .iter_mut()
            .find(|vendor| vendor.id == "datadog")
            .expect("missing vendor datadog");
        let datadog_csa = datadog
            .certifications
            .iter_mut()
            .find(|cert| cert.kind == "CSA STAR (Level 1)")
            .expect("datadog: missing certification CSA STAR (Level 1)");
        datadog_csa.source_url = "https://www.datadoghq.com/trust/".to_owned();
        assert_eq!(check_csa_star_rows(&vendor_page), Ok(()));
    }

    #[test]
    fn active_csa_star_rows_cite_direct_registry_pages_and_knowbe4_is_current() {
        let catalog = parse(SHIPPED).unwrap();
        assert_eq!(check_csa_star_rows(&catalog), Ok(()));
        let audit_date = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();

        for (vendor_id, expected_kind, expected_url) in [
            (
                "amazon-web-services",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/amazon/services/amazon-web-services",
            ),
            (
                "anthropic",
                "CSA STAR",
                "https://cloudsecurityalliance.org/star/registry/anthropic/services/anthropic",
            ),
            (
                "bugcrowd",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/bugcrowd-inc/services/bugcrowd-inc",
            ),
            (
                "crowdstrike",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/crowdstrike-inc/services/falcon-platform",
            ),
            (
                "github",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/github-inc/services/github",
            ),
            (
                "gitlab",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/gitlab",
            ),
            (
                "jfrog",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/jfrog/services/jfrog",
            ),
            (
                "knowbe4",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/knowbe4-inc/services/knowbe4-platform",
            ),
            (
                "rapid7",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/rapid7/services/the-command-platform",
            ),
            (
                "sentinelone",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/sentinelone/services/sentinelone-singularity-platform",
            ),
            (
                "sophos",
                "CSA STAR (Level 1 and Level 2)",
                "https://cloudsecurityalliance.org/star/registry/sophos/services/sophos-central",
            ),
            (
                "tenable",
                "CSA STAR (Level 1)",
                "https://cloudsecurityalliance.org/star/registry/tenable-inc",
            ),
        ] {
            let vendor = shipped_vendor(&catalog, vendor_id);
            let cert = cert_by_kind(vendor, expected_kind);
            assert_eq!(cert.source_url, expected_url, "{vendor_id}");
            assert_eq!(
                cert.access,
                Some(CertificationAccess::Public),
                "{vendor_id}"
            );
            assert_eq!(cert.date_read, audit_date, "{vendor_id}");
            assert!(
                vendor.last_checked >= cert.date_read,
                "{vendor_id}: lastChecked {} must be on or after dateRead {}",
                vendor.last_checked,
                cert.date_read
            );
        }

        // KnowBe4 renewed its CAIQ v4.1.0 listing on 2026-12-09; stale expiry status is removed.
        let knowbe4 = cert_by_kind(shipped_vendor(&catalog, "knowbe4"), "CSA STAR (Level 1)");
        for text in [
            knowbe4.scope.as_deref().unwrap_or_default(),
            knowbe4.period_or_expiry.as_deref().unwrap_or_default(),
        ] {
            let lower = text.to_ascii_lowercase();
            for stale in ["nearing expiration", "expiring", "deprecated"] {
                assert!(
                    !lower.contains(stale),
                    "knowbe4 CSA STAR must not retain stale status {stale:?}"
                );
            }
        }
    }

    #[test]
    fn csa_star_level_2_in_type_is_reserved_for_ccm_star_level_2_listings() {
        // The CSA STAR Registry pages of microsoft-365 and zendesk hold the same tiers: a
        // current CCM STAR Level 1 CAIQ, a deprecated STAR for AI Level 1 self-assessment,
        // and STAR for AI Level 2 with an ISO/IEC 42001 partner entry. Neither lists a CCM
        // STAR Level 2 certification or attestation, and STAR for AI Level 2 is a different
        // programme, so both carry the same Level 1 type. Anthropic's registry page holds
        // only an ISO/IEC 42001 Partner Entry with no CCM STAR Level 1 or Level 2 listing.
        let catalog = parse(SHIPPED).unwrap();
        let csa_kinds = |vendor_id: &str| -> Vec<String> {
            shipped_vendor(&catalog, vendor_id)
                .certifications
                .iter()
                .filter(|cert| cert.kind.starts_with("CSA STAR"))
                .map(|cert| cert.kind.clone())
                .collect()
        };
        let expected = vec!["CSA STAR (Level 1)".to_owned()];
        assert_eq!(csa_kinds("microsoft-365"), expected);
        assert_eq!(csa_kinds("zendesk"), expected);
        assert_eq!(csa_kinds("anthropic"), vec!["CSA STAR".to_owned()]);
    }
}
