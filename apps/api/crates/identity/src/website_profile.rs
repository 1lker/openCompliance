//! What a company's public website says about it, read once so the first sign-in can suggest the
//! workspace's name, description, logo and markets. Nothing read here is saved: the administrator
//! sees every suggestion and saves the ones they keep through the routes that already exist.
//!
//! The website is untrusted input and so is everything it answers. Only `https` addresses are
//! requested; every address, each redirect and the logo's address included, is resolved and
//! checked by the outbound guard first, so a name that resolves to a private, loopback or
//! link-local address is never contacted. The page is read up to [`MAX_PAGE_BYTES`], the logo up
//! to the size the workspace keeps, and the whole read ends after [`READ_BUDGET`].

use std::{future::Future, io, net::SocketAddr, time::Duration};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use base64::Engine as _;
use open_compliance_core::net_guard::{self, HttpGuardPolicy, NetGuardError};
use reqwest::header;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, access, errors,
    workspace_brand::{LOGO_MAX_BYTES, logo_media_type, website_value},
};

/// The most of the home page read: the facts wanted are in its `<head>`.
const MAX_PAGE_BYTES: usize = 512 * 1024;
/// Redirects followed for the page or the logo before the read gives up.
const MAX_REDIRECTS: usize = 3;
/// How long one website may take, the logo included.
const READ_BUDGET: Duration = Duration::from_secs(10);
/// Logo addresses tried, best first.
const MAX_LOGO_TRIES: usize = 2;
const NAME_MAX: usize = 120;
const DESCRIPTION_MAX: usize = 300;

/// EU languages and country domains that suggest customers in the European Union.
const EU_CODES: &[&str] = &[
    "at", "be", "bg", "cy", "cz", "de", "dk", "ee", "es", "fi", "fr", "gr", "hr", "hu", "ie", "it",
    "lt", "lu", "lv", "mt", "nl", "pl", "pt", "ro", "se", "si", "sk", "eu", "cs", "da", "el", "et",
    "sv", "sl",
];

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadWebsiteProfile {
    /// The company's website, an `https` address.
    website: String,
}

/// A logo the website declares, small enough and of a type the workspace keeps.
#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedLogo {
    /// `image/png`, `image/jpeg` or `image/webp`, decided from the image's leading bytes.
    media_type: String,
    /// The image, base64 encoded, for the administrator to see and upload if they keep it.
    data: String,
}

/// Suggestions for the administrator to confirm. Every field may be missing.
#[derive(Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteProfile {
    #[schema(required = true)]
    name: Option<String>,
    #[schema(required = true)]
    description: Option<String>,
    /// Markets the page's languages and domain point to: `eu`, `uk`, `us` or `tr`.
    markets: Vec<String>,
    #[schema(required = true)]
    logo: Option<SuggestedLogo>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteProfileRead {
    /// The suggestions, or null when the website could not be read.
    #[schema(required = true)]
    profile: Option<WebsiteProfile>,
    /// Why there are no suggestions: `refused` (not a public https website) or `unreachable`.
    #[schema(required = true)]
    problem: Option<String>,
}

/// Why a website gave no suggestions.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadProblem {
    /// The outbound guard refused the address or one it redirects to.
    Refused,
    /// The website did not answer with an HTML page in time.
    Unreachable,
}

/// What the page's `<head>` declares, before anything is fetched for it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PageFacts {
    pub name: Option<String>,
    pub description: Option<String>,
    pub markets: Vec<String>,
    /// Logo addresses as the page wrote them, best first.
    pub icons: Vec<String>,
}

fn clean(value: &str, max: usize) -> Option<String> {
    let text = decode_entities(value);
    let text = text
        .split(|ch: char| ch.is_whitespace() || ch.is_control())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        return None;
    }
    Some(text.chars().take(max).collect())
}

fn decode_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
}

/// The attributes of one start tag, names lowercased. `rest` starts after the tag's name.
fn attributes(rest: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut chars = rest.char_indices().peekable();
    while let Some(&(start, ch)) = chars.peek() {
        if ch.is_whitespace() || ch == '/' {
            chars.next();
            continue;
        }
        let mut end = start;
        while let Some(&(at, ch)) = chars.peek() {
            if ch == '=' || ch.is_whitespace() {
                break;
            }
            end = at + ch.len_utf8();
            chars.next();
        }
        let name = rest[start..end].to_ascii_lowercase();
        while chars.peek().is_some_and(|(_, ch)| ch.is_whitespace()) {
            chars.next();
        }
        let mut value = String::new();
        if chars.peek().is_some_and(|(_, ch)| *ch == '=') {
            chars.next();
            while chars.peek().is_some_and(|(_, ch)| ch.is_whitespace()) {
                chars.next();
            }
            match chars.peek().copied() {
                Some((_, quote @ ('"' | '\''))) => {
                    chars.next();
                    for (_, ch) in chars.by_ref() {
                        if ch == quote {
                            break;
                        }
                        value.push(ch);
                    }
                }
                _ => {
                    while let Some(&(_, ch)) = chars.peek() {
                        if ch.is_whitespace() {
                            break;
                        }
                        value.push(ch);
                        chars.next();
                    }
                }
            }
        }
        if !name.is_empty() {
            found.push((name, value));
        }
    }
    found
}

fn attribute<'a>(attributes: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// The market a language tag or a country domain points to.
fn market_of(code: &str) -> Option<&'static str> {
    let lower = code.trim().to_ascii_lowercase();
    let (language, region) = match lower.split_once(['-', '_']) {
        Some((language, region)) => (language, Some(region)),
        None => (lower.as_str(), None),
    };
    match (language, region) {
        (_, Some("gb" | "uk")) | ("uk", None) => Some("uk"),
        (_, Some("us")) | ("us", None) => Some("us"),
        (_, Some("tr")) | ("tr", None) => Some("tr"),
        (_, Some(region)) if EU_CODES.contains(&region) => Some("eu"),
        // A bare language says where customers are only when it is not a world language.
        ("en" | "es" | "pt" | "fr", None) => None,
        (language, None) if EU_CODES.contains(&language) => Some("eu"),
        _ => None,
    }
}

/// The company's name out of a page title such as "Northwind Labs | Fleet telemetry": the part
/// that matches the domain's own label, or else the first part.
fn name_from_title(title: &str, host: &str) -> Option<String> {
    let label = host
        .trim_start_matches("www.")
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut parts = vec![title];
    for separator in [" | ", " - ", " – ", " — ", " · ", ": "] {
        parts = parts
            .into_iter()
            .flat_map(|part| part.split(separator))
            .collect();
    }
    let parts: Vec<&str> = parts
        .into_iter()
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    let squashed = |part: &str| {
        part.chars()
            .filter(|ch| ch.is_alphanumeric())
            .collect::<String>()
            .to_lowercase()
    };
    parts
        .iter()
        .find(|part| !label.is_empty() && squashed(part).contains(&label))
        .or(parts.first())
        .and_then(|part| clean(part, NAME_MAX))
}

/// Reads the facts a page's `<head>` declares. `host` is the website's own host name.
pub(crate) fn parse_page(html: &str, host: &str) -> PageFacts {
    let mut site_name = None;
    let mut application_name = None;
    let mut title = None;
    let mut og_description = None;
    let mut description = None;
    let mut markets: Vec<String> = Vec::new();
    let mut touch_icons = Vec::new();
    let mut icons = Vec::new();
    let mut add_market = |code: &str| {
        if let Some(market) = market_of(code)
            && !markets.iter().any(|known| known == market)
        {
            markets.push(market.to_owned());
        }
    };

    let mut rest = html;
    while let Some(open) = rest.find('<') {
        rest = &rest[open + 1..];
        let Some(close) = rest.find('>') else { break };
        let tag = &rest[..close];
        let name_end = tag
            .find(|ch: char| ch.is_whitespace() || ch == '/')
            .unwrap_or(tag.len());
        let name = tag[..name_end].to_ascii_lowercase();
        let after = &rest[close + 1..];
        match name.as_str() {
            "body" | "/head" => break,
            "html" => {
                if let Some(lang) = attribute(&attributes(&tag[name_end..]), "lang") {
                    add_market(lang);
                }
            }
            "title" if title.is_none() => {
                let end = after.to_ascii_lowercase().find("</title").unwrap_or(0);
                title = Some(after[..end].to_owned());
            }
            "meta" => {
                let attrs = attributes(&tag[name_end..]);
                let key = attribute(&attrs, "property")
                    .or(attribute(&attrs, "name"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let content = attribute(&attrs, "content").unwrap_or_default();
                match key.as_str() {
                    "og:site_name" if site_name.is_none() => site_name = clean(content, NAME_MAX),
                    "application-name" if application_name.is_none() => {
                        application_name = clean(content, NAME_MAX);
                    }
                    "og:description" if og_description.is_none() => {
                        og_description = clean(content, DESCRIPTION_MAX);
                    }
                    "description" if description.is_none() => {
                        description = clean(content, DESCRIPTION_MAX);
                    }
                    "og:locale" => add_market(content),
                    _ => {}
                }
            }
            "link" => {
                let attrs = attributes(&tag[name_end..]);
                let rel = attribute(&attrs, "rel")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let href = attribute(&attrs, "href").unwrap_or_default().trim();
                if rel.split_whitespace().any(|part| part == "alternate") {
                    if let Some(lang) = attribute(&attrs, "hreflang") {
                        add_market(lang);
                    }
                } else if !href.is_empty() && !href.to_ascii_lowercase().ends_with(".svg") {
                    if rel.contains("apple-touch-icon") {
                        touch_icons.push(href.to_owned());
                    } else if rel.split_whitespace().any(|part| part == "icon")
                        && !href.to_ascii_lowercase().ends_with(".ico")
                    {
                        icons.push(href.to_owned());
                    }
                }
            }
            _ => {}
        }
        rest = after;
    }
    if let Some(tld) = host.rsplit('.').next() {
        add_market(tld);
    }
    touch_icons.extend(icons);
    PageFacts {
        name: site_name.or(application_name).or_else(|| {
            title
                .as_deref()
                .and_then(|title| name_from_title(&decode_entities(title), host))
        }),
        description: og_description.or(description),
        markets,
        icons: touch_icons,
    }
}

/// One guarded `GET`, following `https` redirects, each checked again. Returns the final address
/// and up to `max_bytes + 1` bytes of the body, so the caller can tell a body that is too large.
async fn fetch<L, Fut>(
    address: &str,
    accept: &str,
    max_bytes: usize,
    lookup: &L,
) -> Result<(url::Url, Option<String>, Vec<u8>), ReadProblem>
where
    L: Fn(String, u16) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let mut address = address.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let target = net_guard::resolve_and_validate_http_url_with_lookup(
            &address,
            HttpGuardPolicy::default(),
            &lookup,
        )
        .await
        .map_err(|error| match error {
            // A name that does not resolve is a mistyped or offline website, not a refused one.
            NetGuardError::DnsLookupFailed | NetGuardError::NoResolvedAddresses => {
                ReadProblem::Unreachable
            }
            _ => ReadProblem::Refused,
        })?;
        let client = target
            .build_client()
            .map_err(|_| ReadProblem::Unreachable)?;
        let mut response = client
            .get(target.url().clone())
            .header(header::ACCEPT, accept)
            .send()
            .await
            .map_err(|_| ReadProblem::Unreachable)?;
        if response.status().is_redirection() {
            let next = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|location| target.url().join(location).ok())
                .filter(|next| next.scheme() == "https")
                .ok_or(ReadProblem::Unreachable)?;
            address = next.to_string();
            continue;
        }
        if !response.status().is_success() {
            return Err(ReadProblem::Unreachable);
        }
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().to_ascii_lowercase());
        let mut bytes = Vec::new();
        while bytes.len() <= max_bytes {
            match response.chunk().await {
                Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(_) => return Err(ReadProblem::Unreachable),
            }
        }
        bytes.truncate(max_bytes + 1);
        return Ok((target.into_url(), content_type, bytes));
    }
    Err(ReadProblem::Unreachable)
}

/// Reads `website` (an address [`website_value`] accepted) and what its home page declares.
pub(crate) async fn read_website<L, Fut>(
    website: &str,
    lookup: L,
) -> Result<WebsiteProfile, ReadProblem>
where
    L: Fn(String, u16) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let (page_url, content_type, mut bytes) =
        fetch(website, "text/html", MAX_PAGE_BYTES, &lookup).await?;
    if !content_type.is_some_and(|value| value.starts_with("text/html")) {
        return Err(ReadProblem::Unreachable);
    }
    bytes.truncate(MAX_PAGE_BYTES);
    let facts = parse_page(
        &String::from_utf8_lossy(&bytes),
        page_url.host_str().unwrap_or_default(),
    );
    let mut logo = None;
    for icon in facts.icons.iter().take(MAX_LOGO_TRIES) {
        let Some(address) = page_url
            .join(icon)
            .ok()
            .filter(|url| url.scheme() == "https")
        else {
            continue;
        };
        // A logo that is refused, missing, too large or of another type is left out: the
        // administrator uploads one instead.
        let Ok((_, _, image)) = fetch(address.as_str(), "image/*", LOGO_MAX_BYTES, &lookup).await
        else {
            continue;
        };
        if image.len() > LOGO_MAX_BYTES {
            continue;
        }
        if let Some(media_type) = logo_media_type(&image) {
            logo = Some(SuggestedLogo {
                media_type: media_type.to_owned(),
                data: base64::engine::general_purpose::STANDARD.encode(&image),
            });
            break;
        }
    }
    Ok(WebsiteProfile {
        name: facts.name,
        description: facts.description,
        markets: facts.markets,
        logo,
    })
}

async fn system_lookup(host: String, port: u16) -> io::Result<Vec<SocketAddr>> {
    tokio::net::lookup_host((host.as_str(), port))
        .await
        .map(Iterator::collect)
}

#[utoipa::path(
    post, path = "/api/workspace/website-profile", operation_id = "readWebsiteProfile",
    request_body = ReadWebsiteProfile,
    responses(
        (status = 200, description = "What the website's home page suggests for the workspace, or why it could not be read. Nothing is saved.", body = WebsiteProfileRead),
        (status = 400, description = "The website is not an https address of up to 2,000 characters", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only workspace administrators read a website, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ReadWebsiteProfile>, JsonRejection>,
) -> Result<Json<WebsiteProfileRead>, AppError> {
    // The session is checked before the network is touched, and no transaction is open while
    // the website answers: this route writes nothing.
    access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let website = website_value(Some(&input.website))?.ok_or_else(errors::invalid)?;
    let read = tokio::time::timeout(READ_BUDGET, read_website(&website, system_lookup)).await;
    Ok(Json(match read {
        Ok(Ok(profile)) => WebsiteProfileRead {
            profile: Some(profile),
            problem: None,
        },
        Ok(Err(ReadProblem::Refused)) => WebsiteProfileRead {
            profile: None,
            problem: Some("refused".to_owned()),
        },
        Ok(Err(ReadProblem::Unreachable)) | Err(_) => WebsiteProfileRead {
            profile: None,
            problem: Some("unreachable".to_owned()),
        },
    }))
}
