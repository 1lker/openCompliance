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

/// The ID of the catalog vendor named exactly `name`, ignoring case and the spaces around it. The
/// public Trust Center shows that vendor's logo beside a subprocessor published under that name,
/// whether its record was started from the catalog or typed by hand. A name that only resembles a
/// catalog vendor's matches none.
pub(crate) fn id_named(name: &str) -> Option<&'static str> {
    let lowered = |value: &'_ str| {
        value
            .trim()
            .chars()
            .flat_map(char::to_lowercase)
            .collect::<String>()
    };
    let wanted = lowered(name);
    shipped()
        .ok()?
        .vendors
        .iter()
        .find(|vendor| lowered(&vendor.name) == wanted)
        .map(|vendor| vendor.id.as_str())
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
        ("groq", "groqstatus.com"),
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
        ("moonshot-ai", "kimi.com"),
        ("neon", "databricks.com"),
        ("notion", "notion.so"),
        ("onelogin", "oneidentity.com"),
        ("oracle-netsuite", "oracle.com"),
        ("outreach", "outreach.io"),
        ("paypal", "paypal-trustcenter.com"),
        ("perplexity", "perplexity.com"),
        ("postmark", "activecampaign.com"),
        ("qdrant-cloud", "qdrant.com"),
        ("qdrant-cloud", "qdrant.io"),
        ("replicate", "cloudflarestatus.com"),
        ("runway", "runwayml.com"),
        ("segment", "twilio.com"),
        ("slack", "salesforce.com"),
        ("splunk", "cisco.com"),
        ("statsig", "amplitude.com"),
        ("sterling", "fadv.com"),
        ("supabase", "supabase.io"),
        ("trello", "atlassian.com"),
        ("wiz", "google.com"),
        ("workato", "ctfassets.net"),
        ("xai", "x.ai"),
    ];

    /// Exact hosts on shared public-suffix domains that a source link may use, one reviewed
    /// `(vendor_id, host)` pair at a time. Sibling subdomains on the same suffix are refused.
    const OTHER_HOSTS: &[(&str, &str)] = &[
        ("netlify", "compliance-buddy-gateway.netlify.app"),
        ("notion", "notion.notion.site"),
        ("voyage-ai", "voyageai-status.statuspage.io"),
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
