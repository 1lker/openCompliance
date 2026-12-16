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

    fn set(target: &mut Value, path: &str, value: Value) {
        let slot = path
            .split('/')
            .fold(target, |node, key| match key.parse::<usize>() {
                Ok(index) if node.is_array() => &mut node[index],
                _ => &mut node[key],
            });
        *slot = value;
    }

    fn fixture_catalog(vendors: Value) -> Value {
        json!({
            "formatVersion": FORMAT_VERSION,
            "note": "Fixture starter catalog.",
            "vendors": vendors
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

    fn shipped_vendor<'a>(catalog: &'a VendorCatalog, id: &str) -> &'a CatalogVendor {
        catalog
            .vendors
            .iter()
            .find(|vendor| vendor.id == id)
            .unwrap_or_else(|| panic!("shipped vendor {id}"))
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
    fn a_link_over_the_text_limit_stops_startup() {
        let prefix = "https://example.com/";
        let at_limit = format!("{prefix}{}", "a".repeat(TEXT_MAX - prefix.len()));
        assert!(with_link("trustPageUrl", &at_limit).is_ok());
        assert_link_refused(&format!("{at_limit}a"));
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
    fn digitalocean_global_prp_preserves_the_registry_term_and_renewal_caveat() {
        let digitalocean = shipped_vendor(shipped().unwrap(), "digitalocean");
        let prp_review_date = NaiveDate::from_ymd_opt(2026, 12, 16).unwrap();
        assert!(digitalocean.last_checked >= prp_review_date);
        assert!(digitalocean.certifications.iter().any(|cert| {
            cert.kind == "other"
                && cert.source_url == "https://www.globalcbpr.org/privacy-certifications/directory/"
                && cert.access == Some(CertificationAccess::Public)
                && cert.date_read == prp_review_date
                && cert.period_or_expiry.as_deref()
                    == Some("Dec 2022 to Dec 2026 (renewal unconfirmed as of 2026-12-16)")
        }));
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
}
