//! Shipped starter vendor catalog: common SaaS vendors with vendor-stated links, legal entities,
//! hosting notes, and certifications. Defaults live in
//! `apps/api/vendor-catalog/vendor-catalog.json`; see `docs/vendor-register.md`.

use std::{collections::HashSet, io, sync::OnceLock};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{TEXT_MAX, TITLE_MAX, text},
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

fn valid_slug(value: &str) -> bool {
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
    for vendor in &mut catalog.vendors {
        if !valid_slug(&vendor.id) {
            return Err(format!("{}: invalid vendor id", vendor.id));
        }
        if !ids.insert(vendor.id.clone()) {
            return Err(format!("{}: duplicate vendor id", vendor.id));
        }
        let id = vendor.id.clone();
        vendor.name = check_text(&vendor.name, TITLE_MAX, &format!("{id} name"))?;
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
pub fn shipped() -> Result<&'static VendorCatalog, ApiFailure> {
    loaded().as_ref().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "vendor_catalog_unavailable",
        )
    })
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
) -> Result<Json<VendorCatalogResponse>, ApiFailure> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let catalog = shipped()?;
    tx.commit().await.map_err(access::unavailable)?;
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

    fn shipped_json() -> Value {
        serde_json::from_str(SHIPPED).unwrap()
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
        let mut broken = shipped_json();
        broken["formatVersion"] = json!(FORMAT_VERSION + 1);
        assert!(startup_check(&parse(&broken.to_string())).is_err());
    }

    #[test]
    fn empty_vendor_list_stops_startup() {
        let mut broken = shipped_json();
        broken["vendors"] = json!([]);
        assert!(startup_check(&parse(&broken.to_string())).is_err());
    }

    #[test]
    fn name_over_register_limit_stops_startup() {
        let mut at_limit = shipped_json();
        at_limit["vendors"][0]["name"] = json!("a".repeat(TITLE_MAX));
        assert!(startup_check(&parse(&at_limit.to_string())).is_ok());

        let mut over_limit = shipped_json();
        over_limit["vendors"][0]["name"] = json!("a".repeat(TITLE_MAX + 1));
        assert!(startup_check(&parse(&over_limit.to_string())).is_err());
    }

    #[test]
    fn service_over_register_limit_stops_startup() {
        let mut at_limit = shipped_json();
        at_limit["vendors"][0]["service"] = json!("a".repeat(TEXT_MAX));
        assert!(startup_check(&parse(&at_limit.to_string())).is_ok());

        let mut over_limit = shipped_json();
        over_limit["vendors"][0]["service"] = json!("a".repeat(TEXT_MAX + 1));
        assert!(startup_check(&parse(&over_limit.to_string())).is_err());
    }

    #[test]
    fn country_and_legal_entity_name_over_limit_stop_startup() {
        let base = shipped_json();
        let index = base["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .position(|vendor| {
                vendor["legalEntities"]
                    .as_array()
                    .is_some_and(|entities| !entities.is_empty())
            })
            .expect("at least one vendor with a legal entity");

        let mut at_limit = base.clone();
        at_limit["vendors"][index]["legalEntities"][0]["country"] = json!("a".repeat(TITLE_MAX));
        assert!(startup_check(&parse(&at_limit.to_string())).is_ok());

        let mut country_over = base.clone();
        country_over["vendors"][index]["legalEntities"][0]["country"] =
            json!("a".repeat(TITLE_MAX + 1));
        assert!(startup_check(&parse(&country_over.to_string())).is_err());

        let mut entity_name_over = base;
        entity_name_over["vendors"][index]["legalEntities"][0]["name"] =
            json!("a".repeat(TITLE_MAX + 1));
        assert!(startup_check(&parse(&entity_name_over.to_string())).is_err());
    }

    #[test]
    fn duplicate_or_invalid_id_stops_startup() {
        let mut duplicate = shipped_json();
        let first_id = duplicate["vendors"][0]["id"].clone();
        duplicate["vendors"][1]["id"] = first_id;
        assert!(startup_check(&parse(&duplicate.to_string())).is_err());

        let mut bad_slug = shipped_json();
        bad_slug["vendors"][0]["id"] = json!("Not_A_Slug");
        assert!(startup_check(&parse(&bad_slug.to_string())).is_err());
    }

    #[test]
    fn unknown_category_stops_startup() {
        let mut broken = shipped_json();
        broken["vendors"][0]["category"] = json!("unknown-category");
        assert!(startup_check(&parse(&broken.to_string())).is_err());
    }

    #[test]
    fn unknown_field_and_workspace_answers_stop_startup() {
        let mut unknown = shipped_json();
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
            let mut broken = shipped_json();
            broken["vendors"][0][field] = value;
            assert!(
                startup_check(&parse(&broken.to_string())).is_err(),
                "{field} must be refused"
            );
        }
    }

    #[test]
    fn invalid_url_and_verified_certification_basis_stop_startup() {
        let mut bad_website = shipped_json();
        bad_website["vendors"][0]["website"] = json!("not-a-url");
        assert!(startup_check(&parse(&bad_website.to_string())).is_err());

        let base = shipped_json();
        let cert_vendor = base["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .position(|vendor| {
                vendor["certifications"]
                    .as_array()
                    .is_some_and(|certs| !certs.is_empty())
            })
            .expect("at least one vendor with a certification");

        let mut bad_cert_url = base.clone();
        bad_cert_url["vendors"][cert_vendor]["certifications"][0]["sourceUrl"] = json!("");
        assert!(startup_check(&parse(&bad_cert_url.to_string())).is_err());

        let mut verified_cert = base;
        verified_cert["vendors"][cert_vendor]["certifications"][0]["basis"] = json!("verified");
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
        let base = shipped_json();
        let index = base["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .position(|vendor| {
                vendor["legalEntities"]
                    .as_array()
                    .is_some_and(|entities| !entities.is_empty())
                    && vendor["hosting"].is_object()
                    && vendor["certifications"]
                        .as_array()
                        .is_some_and(|certs| !certs.is_empty())
            })
            .expect("a vendor with a legal entity, hosting and a certification");
        let id = base["vendors"][index]["id"].as_str().unwrap().to_owned();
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
            set(&mut broken["vendors"][index], path, value);
            let Err(error) = parse(&broken.to_string()) else {
                panic!("{path} must stop startup");
            };
            assert!(error.contains(&id), "{path}: {error}");
        }

        let mut long_note = base;
        long_note["note"] = json!("a".repeat(TEXT_MAX + 1));
        assert!(parse(&long_note.to_string()).is_err());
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
        assert_eq!(iso_18.scope.as_deref(), Some("2019 edition"));
        assert_eq!(iso_18.access, Some(CertificationAccess::Public));
        assert_eq!(iso_18.period_or_expiry, None);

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
        let mut broken = shipped_json();
        set(&mut broken["vendors"][0], path, json!(value));
        parse(&broken.to_string())
    }

    fn assert_link_refused(value: &str) {
        let id = shipped_json()["vendors"][0]["id"]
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

    fn site(url: &str) -> String {
        let parsed = Url::parse(url).unwrap();
        let host = parsed.host_str().unwrap().to_lowercase();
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
    /// to a third-party trust-portal product host has no place here.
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
        ("lever", "employinc.com"),
        ("loom", "atlassian.com"),
        ("lucca", "luccasoftware.com"),
        ("mailchimp", "intuit.com"),
        ("mailgun", "sinch.com"),
        ("neon", "databricks.com"),
        ("notion", "notion.site"),
        ("notion", "notion.so"),
        ("onelogin", "oneidentity.com"),
        ("outreach", "outreach.io"),
        ("postmark", "activecampaign.com"),
        ("segment", "twilio.com"),
        ("slack", "salesforce.com"),
        ("statsig", "amplitude.com"),
        ("sterling", "fadv.com"),
        ("trello", "atlassian.com"),
        ("vonage", "ericsson.com"),
        ("vonage", "vonage.com.au"),
        ("workato", "ctfassets.net"),
    ];

    const CERTIFICATION_REGISTRY: &str = "cloudsecurityalliance.org";

    #[test]
    fn every_source_link_is_on_the_vendors_own_site_or_a_reviewed_site() {
        let catalog = parse(SHIPPED).unwrap();
        let mut used = BTreeSet::new();
        for vendor in &catalog.vendors {
            let own = site(&vendor.website);
            let mut links: Vec<(&str, &str)> = Vec::new();
            for entity in &vendor.legal_entities {
                if let Some(url) = &entity.source_url {
                    links.push(("legal entity sourceUrl", url));
                }
            }
            if let Some(url) = vendor
                .hosting
                .as_ref()
                .and_then(|hosting| hosting.source_url.as_ref())
            {
                links.push(("hosting sourceUrl", url));
            }
            for cert in &vendor.certifications {
                if site(&cert.source_url) != CERTIFICATION_REGISTRY {
                    links.push(("certification sourceUrl", &cert.source_url));
                }
            }
            for (field, url) in [
                ("trustPageUrl", &vendor.trust_page_url),
                ("securityPageUrl", &vendor.security_page_url),
                ("dpaUrl", &vendor.dpa_url),
                ("subprocessorsUrl", &vendor.subprocessors_url),
            ] {
                if let Some(url) = url {
                    links.push((field, url));
                }
            }
            for (field, url) in links {
                let linked = site(url);
                if linked == own {
                    continue;
                }
                let pair = (vendor.id.as_str(), linked.as_str());
                assert!(
                    OTHER_DOMAINS.contains(&pair),
                    "{}: {field} {url} is on a site that is neither the vendor's own nor reviewed",
                    vendor.id
                );
                used.insert((vendor.id.clone(), linked));
            }
        }
        for (id, linked) in OTHER_DOMAINS {
            assert!(
                used.contains(&((*id).to_owned(), (*linked).to_owned())),
                "{id}: reviewed site {linked} is no longer linked; remove it from the list"
            );
        }
    }

    /// A Microsoft product is in scope of a standard only where the standard's regulatory
    /// offering page lists it, so each certification cites the offering page of its own
    /// standard, never the Azure-only page, a hub or the offering index.
    #[test]
    fn microsoft_product_certifications_cite_the_offering_page_of_their_own_standard() {
        let catalog = parse(SHIPPED).unwrap();
        for id in [
            "microsoft-defender-for-endpoint",
            "microsoft-entra-id",
            "microsoft-intune",
        ] {
            for cert in &shipped_vendor(&catalog, id).certifications {
                let url = Url::parse(&cert.source_url).unwrap();
                let page = url
                    .path()
                    .strip_prefix("/en-us/compliance/regulatory/offering-")
                    .unwrap_or_else(|| panic!("{id}: {} cites {}", cert.kind, cert.source_url));
                let standard: String = cert
                    .kind
                    .to_lowercase()
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .collect::<String>()
                    .replace("iec", "");
                let wanted: String = page.chars().filter(char::is_ascii_alphanumeric).collect();
                assert!(
                    standard.starts_with(&wanted),
                    "{id}: {} cites the offering page for {page}",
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
}
