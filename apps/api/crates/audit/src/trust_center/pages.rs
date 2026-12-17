//! The public Trust Center as pages crawlers and link previews read: the page rendered into the
//! web app's `index.html` (title, description, canonical address, Open Graph and Twitter tags,
//! schema.org data, the page's content as plain HTML, and the payload the web app starts from),
//! `robots.txt` and `sitemap.xml`. The web app then renders the same page over the plain HTML.
//!
//! On the app (`APP_ORIGIN`) the page answers at `/trust/<workspace>`; on the Trust Center site
//! (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`) at `/`. Both name the site as the canonical address
//! when the workspace is the one the site serves.

use std::{fmt::Write as _, path::Path, sync::Arc};

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, SecondsFormat, Utc};
use futures_util::TryStreamExt;
use serde_json::{Value, json};

use super::{
    PublicPage, PublicTrustCenter, extras::FrameworkStatus, has_public_content,
    listed_subprocessor_condition, load_public, public_url,
};
use crate::{
    AppState, access,
    route_guard::{NOINDEX, X_ROBOTS_TAG},
    valid_id,
};
use open_compliance_core::trust_center_site::{PageRenderer, PageRequest, Surface};

/// The meta tag that tells the web app it runs on the Trust Center site, whose page is `/`.
const SITE_META: &str = "oc-trust-center-site";
/// The element holding the payload the web app starts from, so it renders without a second read.
const PAYLOAD_ID: &str = "oc-public-trust-center";
/// What the page says when the operator wrote no summary.
const DEFAULT_DESCRIPTION: &str = "Security and compliance documents this organization publishes.";
/// The protocol's own limit on URLs in one sitemap file.
const SITEMAP_MAX_URLS: usize = 50_000;
/// Used when the web app's build is missing, so the page still carries its content.
const FALLBACK_TEMPLATE: &str = "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"UTF-8\" />\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n    <title>Open Compliance</title>\n  </head>\n  <body>\n    <div id=\"root\"></div>\n  </body>\n</html>\n";

/// The renderer `route_guard` calls for every page path that is not a file of the web app.
pub fn renderer() -> PageRenderer {
    Arc::new(|state: AppState, request: PageRequest| Box::pin(render(state, request)))
}

async fn render(state: AppState, request: PageRequest) -> Option<Response> {
    let site = state.access.trust_center.clone();
    match (request.surface, request.path.as_str()) {
        (_, "/robots.txt") => Some(robots(&state, request.surface)),
        (_, "/sitemap.xml") => Some(sitemap(&state, request.surface).await),
        (Surface::TrustCenter, "/" | "/index.html") => {
            let site = site?;
            Some(
                page(
                    &state,
                    site.workspace(),
                    true,
                    &request.web_dist,
                    request.email_enabled,
                )
                .await,
            )
        }
        (Surface::TrustCenter, path) if path.starts_with("/access/") => {
            let site = site?;
            let token = path.strip_prefix("/access/")?;
            access_page(site.workspace(), token, true, &request.web_dist).await
        }
        (Surface::App, path) => {
            let rest = path.strip_prefix("/trust/")?;
            if let Some((slug, token)) = rest.split_once("/access/") {
                return access_page(slug, token, false, &request.web_dist).await;
            }
            Some(
                page(
                    &state,
                    rest,
                    false,
                    &request.web_dist,
                    request.email_enabled,
                )
                .await,
            )
        }
        (Surface::TrustCenter, _) => None,
    }
}

/// The page an approved access link opens (`/trust/<workspace>/access/<token>` on the app,
/// `/access/<token>` on the site, where the meta tag names the site's workspace). The web app
/// reads the grant itself, so the page carries no content of the request: only the app, kept out
/// of search because the address holds a private token.
async fn access_page(slug: &str, token: &str, on_site: bool, web_dist: &Path) -> Option<Response> {
    if slug.is_empty() || slug.contains('/') || token.is_empty() || token.contains('/') {
        return None;
    }
    let template = tokio::fs::read_to_string(web_dist.join("index.html"))
        .await
        .unwrap_or_else(|_| FALLBACK_TEMPLATE.to_owned());
    let mut response = html(
        StatusCode::OK,
        fill(
            &template,
            "Shared documents",
            &status_head(on_site.then_some(slug)),
            "",
        ),
    );
    response
        .headers_mut()
        .insert(X_ROBOTS_TAG, HeaderValue::from_static(NOINDEX));
    Some(response)
}

async fn page(
    state: &AppState,
    slug: &str,
    on_site: bool,
    web_dist: &Path,
    email_enabled: bool,
) -> Response {
    let template = tokio::fs::read_to_string(web_dist.join("index.html"))
        .await
        .unwrap_or_else(|_| FALLBACK_TEMPLATE.to_owned());
    // On the site every page names the site's workspace, so the web app renders that Trust
    // Center (or its not-found state) and never the workspace app.
    let site_slug = on_site.then_some(slug);
    if state.access.require_private_mode().is_err() || !valid_id(slug) {
        return html(StatusCode::NOT_FOUND, not_found_page(&template, site_slug));
    }
    match load_public(state, slug, email_enabled).await {
        Ok(Some(found)) => {
            let canonical = public_url(&state.access, slug);
            html(
                StatusCode::OK,
                published_page(&template, &found, &canonical, on_site),
            )
        }
        Ok(None) => html(StatusCode::NOT_FOUND, not_found_page(&template, site_slug)),
        Err(error) => {
            tracing::error!(?error, "the public Trust Center page could not be read");
            html(
                StatusCode::SERVICE_UNAVAILABLE,
                unavailable_page(&template, site_slug),
            )
        }
    }
}

fn html(status: StatusCode, body: String) -> Response {
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    // Published documents change at the operator's word: always ask before reusing a copy.
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

fn text(content_type: &'static str, body: String) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// Escapes text for an HTML text node or a double-quoted attribute.
fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// JSON safe inside a `<script>` data block: no `<` can close the element or open a comment.
fn script_json(value: &Value) -> String {
    serde_json::to_string(value)
        .expect("JSON values serialize")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// The page's description: the operator's summary on one line, or the default.
fn description(payload: &PublicTrustCenter) -> String {
    payload
        .summary
        .as_deref()
        .map(|summary| summary.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|summary| !summary.is_empty())
        .unwrap_or_else(|| DEFAULT_DESCRIPTION.to_owned())
}

/// The canonical origin without a trailing slash, for absolute document links.
fn origin_of(canonical: &str) -> &str {
    match canonical.find("://") {
        Some(scheme_end) => {
            let rest = &canonical[scheme_end + 3..];
            match rest.find('/') {
                Some(slash) => &canonical[..scheme_end + 3 + slash],
                None => canonical,
            }
        }
        None => canonical,
    }
}

fn structured_data(payload: &PublicTrustCenter, canonical: &str, description: &str) -> Value {
    let origin = origin_of(canonical);
    let documents: Vec<Value> = payload
        .documents
        .iter()
        .enumerate()
        .map(|(index, document)| {
            let mut item = json!({
                "@type": "DigitalDocument",
                "name": document.title,
                "encodingFormat": document.content_type,
                "datePublished": document.published_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            });
            // A document shared on request has no public address to point to.
            if let Some(path) = &document.download_path {
                item["url"] = Value::String(format!("{origin}{path}"));
            }
            if let Some(summary) = &document.summary {
                item["description"] = Value::String(summary.clone());
            }
            json!({ "@type": "ListItem", "position": index + 1, "item": item })
        })
        .collect();
    let mut page = json!({
        "@context": "https://schema.org",
        "@type": "WebPage",
        "name": payload.title,
        "description": description,
        "url": canonical,
        "mainEntity": {
            "@type": "ItemList",
            "name": "Published documents",
            "numberOfItems": documents.len(),
            "itemListElement": documents,
        },
    });
    if let Some(updated_at) = payload.updated_at {
        page["dateModified"] = Value::String(updated_at.to_rfc3339_opts(SecondsFormat::Secs, true));
    }
    if !payload.faqs.is_empty() {
        let questions: Vec<Value> = payload
            .faqs
            .iter()
            .map(|faq| {
                json!({
                    "@type": "Question",
                    "name": faq.question,
                    "acceptedAnswer": { "@type": "Answer", "text": faq.answer },
                })
            })
            .collect();
        page["hasPart"] = json!({ "@type": "FAQPage", "mainEntity": questions });
    }
    page
}

fn long_date(at: DateTime<Utc>) -> String {
    at.format("%B %-d, %Y").to_string()
}

/// The page's content as plain HTML, for crawlers that do not run the web app. The web app
/// replaces it when it starts.
fn content(payload: &PublicTrustCenter) -> String {
    let mut out = String::from("<main class=\"oc-prerender\">");
    let _ = write!(out, "<h1>{}</h1>", escape(&payload.title));
    if let Some(summary) = payload.summary.as_deref() {
        for paragraph in summary
            .split('\n')
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let _ = write!(out, "<p>{}</p>", escape(paragraph));
        }
    }
    if let Some(updated_at) = payload.updated_at {
        let _ = write!(
            out,
            "<p>Updated <time datetime=\"{}\">{}</time></p>",
            updated_at.format("%Y-%m-%d"),
            escape(&long_date(updated_at))
        );
    }
    out.push_str("<section><h2>Published documents</h2>");
    if payload.documents.is_empty() {
        out.push_str("<p>Nothing published yet.</p>");
    } else {
        out.push_str("<ul>");
        for document in &payload.documents {
            match &document.download_path {
                Some(path) => {
                    let _ = write!(
                        out,
                        "<li><a href=\"{}\">{}</a>",
                        escape(path),
                        escape(&document.title)
                    );
                }
                None => {
                    let _ = write!(out, "<li>{} (shared on request)", escape(&document.title));
                }
            }
            if let Some(summary) = document.summary.as_deref() {
                let _ = write!(out, "<p>{}</p>", escape(summary));
            }
            let _ = write!(
                out,
                "<p>{} · published <time datetime=\"{}\">{}</time></p></li>",
                escape(&document.file_name),
                document.published_at.format("%Y-%m-%d"),
                escape(&long_date(document.published_at))
            );
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
    if !payload.frameworks.is_empty() {
        out.push_str("<section><h2>Frameworks</h2><ul>");
        for framework in &payload.frameworks {
            let _ = write!(out, "<li>{}", escape(&framework.name));
            match framework.status {
                Some(FrameworkStatus::Compliant) => out.push_str(" · compliant"),
                Some(FrameworkStatus::InProgress) => out.push_str(" · in progress"),
                None => {}
            }
            if let Some(certificate) = &framework.certificate {
                match &certificate.download_path {
                    Some(path) => {
                        let _ = write!(
                            out,
                            " · <a href=\"{}\">{}</a>",
                            escape(path),
                            escape(&certificate.title)
                        );
                    }
                    None => {
                        let _ =
                            write!(out, " · {} (shared on request)", escape(&certificate.title));
                    }
                }
            }
            out.push_str("</li>");
        }
        out.push_str("</ul></section>");
    }
    if !payload.commitments.is_empty() {
        out.push_str("<section><h2>Security commitments</h2>");
        // Neighbouring commitments of one group share a heading, as on the scripted page; a run
        // without a group that follows a grouped one is headed "Other", so it does not read as
        // part of the group above it.
        let any_group = payload.commitments.iter().any(|item| item.group.is_some());
        let mut previous: Option<Option<&str>> = None;
        for commitment in &payload.commitments {
            let group = commitment.group.as_deref();
            if any_group && previous != Some(group) {
                match (group, previous) {
                    (Some(title), _) => {
                        let _ = write!(out, "<h3>{}</h3>", escape(title));
                    }
                    (None, Some(_)) => out.push_str("<h3>Other</h3>"),
                    (None, None) => {}
                }
            }
            previous = Some(group);
            let level = if any_group { "h4" } else { "h3" };
            let _ = write!(out, "<{level}>");
            if let Some(label) = commitment.label.as_deref() {
                let _ = write!(out, "{}: ", escape(label));
            }
            let _ = write!(out, "{}</{level}>", escape(&commitment.title));
            for paragraph in commitment
                .description
                .split('\n')
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                let _ = write!(out, "<p>{}</p>", escape(paragraph));
            }
        }
        out.push_str("</section>");
    }
    if !payload.faqs.is_empty() {
        out.push_str("<section><h2>Questions and answers</h2>");
        for faq in &payload.faqs {
            let _ = write!(out, "<h3>{}</h3>", escape(&faq.question));
            for paragraph in faq
                .answer
                .split('\n')
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                let _ = write!(out, "<p>{}</p>", escape(paragraph));
            }
        }
        out.push_str("</section>");
    }
    if !payload.updates.is_empty() {
        let _ = write!(
            out,
            "<section><h2>{}</h2>",
            escape(&super::mail::ENGLISH.updates)
        );
        for post in &payload.updates {
            let _ = write!(
                out,
                "<article><h3>{}</h3><time datetime=\"{}\">{}</time><p>{}</p></article>",
                escape(&post.title),
                post.published_at.format("%Y-%m-%d"),
                escape(&long_date(post.published_at)),
                escape(&post.body)
            );
        }
        out.push_str("</section>");
    }
    if payload.subprocessors_enabled && !payload.subprocessors.is_empty() {
        out.push_str("<section><h2>Subprocessors</h2><ul>");
        for subprocessor in &payload.subprocessors {
            let _ = write!(out, "<li>{}</li>", escape(&subprocessor.name));
        }
        out.push_str("</ul></section>");
    }
    if payload.contact_email.is_some() || payload.privacy_url.is_some() || !payload.links.is_empty()
    {
        out.push_str("<section><h2>Contact and links</h2><ul>");
        if let Some(email) = payload.contact_email.as_deref() {
            let _ = write!(
                out,
                "<li><a href=\"mailto:{}\">{}</a></li>",
                escape(email),
                escape(email)
            );
        }
        if let Some(url) = payload.privacy_url.as_deref() {
            let _ = write!(
                out,
                "<li><a href=\"{}\">Privacy notice</a></li>",
                escape(url)
            );
        }
        for link in &payload.links {
            let _ = write!(
                out,
                "<li><a href=\"{}\">{}</a></li>",
                escape(&link.url),
                escape(&link.label)
            );
        }
        out.push_str("</ul></section>");
    }
    out.push_str("</main>");
    out
}

/// The web app's `index.html` without the `<link rel="icon">` tags it names.
fn without_icons(template: &str) -> String {
    const ICON: &str = "<link rel=\"icon\"";
    let mut page = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find(ICON) {
        let Some(end) = rest[start..].find('>') else {
            break;
        };
        page.push_str(&rest[..start]);
        rest = &rest[start + end + 1..];
    }
    page.push_str(rest);
    page
}

/// Puts `title`, the `head` tags and the root's content into the web app's `index.html`.
fn fill(template: &str, title: &str, head: &str, root: &str) -> String {
    let mut page = template.to_owned();
    let title_tag = format!("<title>{}</title>", escape(title));
    match (page.find("<title>"), page.find("</title>")) {
        (Some(start), Some(end)) if start < end => {
            page.replace_range(start..end + "</title>".len(), &title_tag);
        }
        _ => {
            if let Some(head_end) = page.find("</head>") {
                page.insert_str(head_end, &title_tag);
            }
        }
    }
    if let Some(head_end) = page.find("</head>") {
        page.insert_str(head_end, head);
    }
    let empty_root = "<div id=\"root\"></div>";
    if let Some(root_start) = page.find(empty_root) {
        page.replace_range(
            root_start..root_start + empty_root.len(),
            &format!("<div id=\"root\">{root}</div>"),
        );
    }
    page
}

/// Hides the content the server writes from a browser that runs the web app, until the web app
/// replaces it with the same page, so it never flashes.
const HIDE_UNTIL_REPLACED: &str = "@media (scripting:enabled){.oc-prerender{visibility:hidden}}";

/// Styles for the content the server writes, which the web app's stylesheet does not know: a
/// reader without scripts gets the web app's 960 px column.
const CONTENT_STYLE: &str = "\
    .oc-prerender{box-sizing:border-box;max-inline-size:60rem;margin-inline:auto;\
    padding:var(--spacing-8,2rem) var(--spacing-6,1.5rem);\
    font-family:var(--font-family-body,system-ui,sans-serif);line-height:1.5;overflow-wrap:anywhere}\
    .oc-prerender h1{font-size:1.75rem;font-weight:600;margin-block:0 var(--spacing-2,0.5rem)}\
    .oc-prerender h2{font-size:1.125rem;font-weight:600;margin-block:var(--spacing-8,2rem) var(--spacing-4,1rem)}\
    .oc-prerender a{color:inherit;text-decoration:underline;font-weight:600}\
    .oc-prerender ul{padding-inline-start:0;list-style:none}\
    .oc-prerender li+li{margin-block-start:var(--spacing-4,1rem)}\
    .oc-prerender p{margin-block:var(--spacing-1,0.25rem)}";

fn published_page(template: &str, found: &PublicPage, canonical: &str, on_site: bool) -> String {
    let payload = &found.payload;
    let title = &payload.title;
    let description = description(payload);
    let robots = if found.indexable {
        "index, follow"
    } else {
        NOINDEX
    };
    let mut head = String::new();
    let _ = write!(
        head,
        "<meta name=\"description\" content=\"{description}\" />\
         <meta name=\"robots\" content=\"{robots}\" />\
         <link rel=\"canonical\" href=\"{canonical}\" />\
         <meta property=\"og:type\" content=\"website\" />\
         <meta property=\"og:title\" content=\"{title}\" />\
         <meta property=\"og:description\" content=\"{description}\" />\
         <meta property=\"og:url\" content=\"{canonical}\" />\
         <meta property=\"og:site_name\" content=\"{title}\" />\
         <meta name=\"twitter:card\" content=\"summary\" />\
         <meta name=\"twitter:title\" content=\"{title}\" />\
         <meta name=\"twitter:description\" content=\"{description}\" />",
        description = escape(&description),
        canonical = escape(canonical),
        title = escape(title),
    );
    // The organisation's icon takes the place of the product's own, which the web app's page
    // names: a browser picks among every icon a page names, not the last one.
    let without_product_icons;
    let mut template = template;
    if let Some(favicon) = payload.favicon_url.as_deref() {
        without_product_icons = without_icons(template);
        template = &without_product_icons;
        let _ = write!(head, "<link rel=\"icon\" href=\"{}\" />", escape(favicon));
    }
    if on_site {
        let _ = write!(
            head,
            "<meta name=\"{SITE_META}\" content=\"{}\" />",
            escape(&payload.slug)
        );
    }
    let _ = write!(
        head,
        "<script type=\"application/ld+json\">{}</script>\
         <script type=\"application/json\" id=\"{PAYLOAD_ID}\">{}</script>",
        script_json(&structured_data(payload, canonical, &description)),
        script_json(&serde_json::to_value(payload).expect("the payload serializes")),
    );
    head.push_str("<style>");
    // Without the web app's build nothing replaces the content, so it stays readable.
    if template != FALLBACK_TEMPLATE {
        head.push_str(HIDE_UNTIL_REPLACED);
    }
    head.push_str(CONTENT_STYLE);
    head.push_str("</style>");
    fill(template, title, &head, &content(payload))
}

fn not_found_page(template: &str, site_slug: Option<&str>) -> String {
    fill(
        template,
        "Trust Center not found",
        &status_head(site_slug),
        "",
    )
}

fn unavailable_page(template: &str, site_slug: Option<&str>) -> String {
    fill(
        template,
        "Trust Center unavailable",
        &status_head(site_slug),
        "",
    )
}

/// The head of a page that is not the Trust Center itself: kept out of search, and on the site
/// naming the site's workspace.
fn status_head(site_slug: Option<&str>) -> String {
    let mut head = format!("<meta name=\"robots\" content=\"{NOINDEX}\" />");
    if let Some(slug) = site_slug {
        let _ = write!(
            head,
            "<meta name=\"{SITE_META}\" content=\"{}\" />",
            escape(slug)
        );
    }
    head
}

fn robots(state: &AppState, surface: Surface) -> Response {
    let body = match surface {
        Surface::TrustCenter => match &state.access.trust_center {
            Some(site) => format!(
                "User-agent: *\nAllow: /\n\nSitemap: {}/sitemap.xml\n",
                site.origin()
            ),
            None => "User-agent: *\nDisallow: /\n".to_owned(),
        },
        Surface::App if state.access.public_demo => "User-agent: *\nDisallow: /\n".to_owned(),
        Surface::App => format!(
            "User-agent: *\nDisallow: /\nAllow: /trust/\nAllow: /assets/\nAllow: /api/public/trust-center/\n\nSitemap: {}/sitemap.xml\n",
            state.access.origin()
        ),
    };
    text("text/plain; charset=utf-8", body)
}

async fn sitemap(state: &AppState, surface: Surface) -> Response {
    let entries = match sitemap_entries(state, surface).await {
        Ok(entries) => entries,
        Err(error) => return error.into_response(),
    };
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for (location, modified) in entries {
        let _ = write!(body, "  <url><loc>{}</loc>", escape(&location));
        if let Some(modified) = modified {
            let _ = write!(
                body,
                "<lastmod>{}</lastmod>",
                modified.to_rfc3339_opts(SecondsFormat::Secs, true)
            );
        }
        body.push_str("</url>\n");
    }
    body.push_str("</urlset>\n");
    let mut response = text("application/xml; charset=utf-8", body);
    response
        .headers_mut()
        .insert(X_ROBOTS_TAG, HeaderValue::from_static("noindex"));
    response
}

/// The Trust Center pages worth offering to crawlers: those the page itself asks crawlers to
/// index, which have public content ([`has_public_content`]). The site lists its own page; the
/// app lists every other workspace's page, since the site's page has the site as its canonical
/// address.
async fn sitemap_entries(
    state: &AppState,
    surface: Surface,
) -> Result<Vec<(String, Option<DateTime<Utc>>)>, crate::AppError> {
    if state.access.public_demo {
        return Ok(Vec::new());
    }
    let site_workspace = state
        .access
        .trust_center
        .as_ref()
        .map(|site| site.workspace().to_owned());
    if surface == Surface::TrustCenter && site_workspace.is_none() {
        return Ok(Vec::new());
    }
    // Every workspace that has settings or a publication; a workspace with neither has
    // nothing public. `has_public_content` then decides, as it does for the page: the list counts
    // only when it is switched on and has a vendor the page would show.
    let statement = format!(
        "SELECT w.id, d.workspace_id IS NOT NULL OR u.workspace_id IS NOT NULL,
                COALESCE(s.subprocessors_enabled, false)
                    AND EXISTS (SELECT 1 FROM vendor_current v WHERE {listed}),
                GREATEST(s.updated_at, d.published_at, u.published_at)
         FROM workspaces w
         LEFT JOIN trust_center_settings s ON s.workspace_id = w.id
         LEFT JOIN (
             SELECT workspace_id, max(published_at) AS published_at
             FROM trust_center_documents
             WHERE withdrawn_at IS NULL
             GROUP BY workspace_id
         ) d ON d.workspace_id = w.id
         LEFT JOIN (
             SELECT workspace_id, max(published_at) AS published_at
             FROM trust_center_updates GROUP BY workspace_id
         ) u ON u.workspace_id = w.id
         WHERE w.id <> $1
           AND COALESCE(s.public_visible AND s.indexing_enabled, true)
           AND (s.workspace_id IS NOT NULL OR d.workspace_id IS NOT NULL OR u.workspace_id IS NOT NULL)
           AND ($2::text IS NULL OR ($3 AND w.id = $2) OR (NOT $3 AND w.id <> $2))
         ORDER BY w.id",
        listed = listed_subprocessor_condition("w.id"),
    );
    let mut candidates = sqlx::query_as::<_, (String, bool, bool, Option<DateTime<Utc>>)>(
        sqlx::AssertSqlSafe(&statement[..]),
    )
    .bind(access::DEMO_WORKSPACE)
    .bind(site_workspace.as_deref())
    .bind(surface == Surface::TrustCenter)
    .fetch(&state.pool);
    let mut entries = Vec::new();
    while entries.len() < SITEMAP_MAX_URLS
        && let Some((workspace, has_publication, has_subprocessor, modified)) = candidates
            .try_next()
            .await
            .map_err(crate::errors::database_unavailable)?
    {
        if has_public_content(has_publication, has_subprocessor) {
            entries.push((public_url(&state.access, &workspace), modified));
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_center::{
        PublicFramework, PublicSubprocessor, PublicTrustCenterDocument, TrustCenterDocumentAccess,
    };
    use crate::vendors::{ProcessingRole, VendorStatus};

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn payload() -> PublicTrustCenter {
        PublicTrustCenter {
            slug: "acme".to_owned(),
            title: "Acme <Trust> Center".to_owned(),
            summary: Some("We protect data.\nAsk us anything & everything.".to_owned()),
            updated_at: Some(at("2026-12-14T08:00:00Z")),
            updates: vec![],
            email_enabled: false,
            privacy_requests_enabled: false,
            questionnaire_uploads_enabled: false,
            documents: vec![PublicTrustCenterDocument {
                id: "soc2".to_owned(),
                title: "SOC 2 </script> summary".to_owned(),
                summary: Some("Type II".to_owned()),
                file_name: "soc2.pdf".to_owned(),
                content_type: "application/pdf".to_owned(),
                size_bytes: 10,
                published_at: at("2026-12-01T10:00:00Z"),
                access: TrustCenterDocumentAccess::Public,
                download_path: Some(
                    "/api/public/trust-center/acme/documents/soc2/download".to_owned(),
                ),
            }],
            subprocessors_enabled: true,
            subprocessors: vec![PublicSubprocessor {
                name: "Northwind Mail".to_owned(),
                processing_role: ProcessingRole::Subprocessor,
                status: VendorStatus::InUse,
            }],
            frameworks: vec![PublicFramework {
                name: "SOC 2".to_owned(),
                mark: None,
                status: None,
                certificate: None,
            }],
            nda_required: false,
            contact_email: None,
            privacy_url: None,
            links: Vec::new(),
            brand_accent: None,
            favicon_url: None,
            logo_url: None,
            faqs: Vec::new(),
            commitments: Vec::new(),
        }
    }

    fn page(indexable: bool, on_site: bool) -> String {
        published_page(
            FALLBACK_TEMPLATE,
            &PublicPage {
                payload: payload(),
                indexable,
            },
            "https://trust.acme.test/",
            on_site,
        )
    }

    #[test]
    fn script_data_cannot_close_its_element() {
        let page = page(true, true);
        let scripts: Vec<&str> = page.split("<script").skip(1).collect();
        assert_eq!(scripts.len(), 2);
        for script in scripts {
            let body = &script[script.find('>').unwrap() + 1..script.find("</script>").unwrap()];
            assert!(!body.contains('<'), "{body}");
            let value: Value = serde_json::from_str(body).unwrap();
            assert!(value.is_object());
        }
        assert!(page.contains(&format!("<meta name=\"{SITE_META}\" content=\"acme\" />")));
    }

    #[test]
    fn structured_data_describes_the_page_and_its_documents() {
        let value = structured_data(&payload(), "https://trust.acme.test/", "d");
        assert_eq!(value["@type"], "WebPage");
        assert_eq!(value["url"], "https://trust.acme.test/");
        assert_eq!(value["dateModified"], "2026-12-14T08:00:00Z");
        let item = &value["mainEntity"]["itemListElement"][0]["item"];
        assert_eq!(item["@type"], "DigitalDocument");
        assert_eq!(
            item["url"],
            "https://trust.acme.test/api/public/trust-center/acme/documents/soc2/download"
        );
    }

    #[test]
    fn the_content_is_readable_without_the_web_app() {
        let page = page(true, false);
        let root = &page[page.find("<div id=\"root\">").unwrap()..];
        assert!(root.contains("<h1>Acme &lt;Trust&gt; Center</h1>"));
        assert!(root.contains("<p>We protect data.</p><p>Ask us anything &amp; everything.</p>"));
        assert!(root.contains("<time datetime=\"2026-12-14\">December 14, 2026</time>"));
        assert!(root.contains(
            "<a href=\"/api/public/trust-center/acme/documents/soc2/download\">SOC 2 &lt;/script&gt; summary</a>"
        ));
        assert!(root.contains("<h2>Subprocessors</h2><ul><li>Northwind Mail</li></ul>"));
    }

    #[test]
    fn the_content_is_hidden_only_where_the_web_app_replaces_it() {
        const WEB_APP: &str = "<!doctype html><html><head><title>Open Compliance</title>\
            <script type=\"module\" src=\"/assets/app.js\"></script></head>\
            <body><div id=\"root\"></div></body></html>";
        let found = PublicPage {
            payload: payload(),
            indexable: true,
        };
        let canonical = "https://trust.acme.test/";
        let with_app = published_page(WEB_APP, &found, canonical, false);
        assert!(with_app.contains(HIDE_UNTIL_REPLACED), "{with_app}");
        let without_app = published_page(FALLBACK_TEMPLATE, &found, canonical, false);
        assert!(!without_app.contains("visibility:hidden"), "{without_app}");
        assert!(
            without_app.contains(".oc-prerender{box-sizing"),
            "it keeps its own styles"
        );
    }

    #[test]
    fn an_untouched_trust_center_is_not_offered_to_crawlers() {
        let page = page(false, false);
        assert!(page.contains(&format!("<meta name=\"robots\" content=\"{NOINDEX}\" />")));
    }

    #[test]
    fn not_found_keeps_the_web_app_and_asks_not_to_index() {
        let page = not_found_page(FALLBACK_TEMPLATE, None);
        assert!(page.contains("<title>Trust Center not found</title>"));
        assert!(page.contains(&format!("<meta name=\"robots\" content=\"{NOINDEX}\" />")));
        assert!(page.contains("<div id=\"root\"></div>"));
        assert!(!page.contains(SITE_META));
    }

    #[test]
    fn the_sites_status_pages_keep_the_web_app_on_the_sites_trust_center() {
        for page in [
            not_found_page(FALLBACK_TEMPLATE, Some("acme")),
            unavailable_page(FALLBACK_TEMPLATE, Some("acme")),
        ] {
            assert!(page.contains(&format!("<meta name=\"{SITE_META}\" content=\"acme\" />")));
            assert!(page.contains(&format!("<meta name=\"robots\" content=\"{NOINDEX}\" />")));
        }
    }

    #[test]
    fn the_favicon_and_the_questions_reach_crawlers() {
        let mut shown = payload();
        shown.favicon_url = Some("/api/public/trust-center/acme/favicon?v=0123456789ab".to_owned());
        shown.faqs = vec![super::super::branding::TrustCenterFaq {
            question: "Do you <encrypt> data?".to_owned(),
            answer: "Yes.\nAt rest & in transit.".to_owned(),
        }];
        let html = published_page(
            FALLBACK_TEMPLATE,
            &PublicPage {
                payload: shown,
                indexable: true,
            },
            "https://trust.acme.test/",
            false,
        );
        assert!(html.contains(
            "<link rel=\"icon\" href=\"/api/public/trust-center/acme/favicon?v=0123456789ab\" />"
        ));
        assert!(html.contains(
            "<h2>Questions and answers</h2><h3>Do you &lt;encrypt&gt; data?</h3><p>Yes.</p><p>At rest &amp; in transit.</p>"
        ));
        assert!(html.contains("\"@type\":\"FAQPage\""));
        assert!(!page(true, false).contains("rel=\"icon\""));
        assert!(!page(true, false).contains("Questions and answers"));
    }

    #[test]
    fn origin_of_strips_the_path() {
        assert_eq!(
            origin_of("https://trust.acme.test/"),
            "https://trust.acme.test"
        );
        assert_eq!(
            origin_of("http://127.0.0.1:3000/trust/acme"),
            "http://127.0.0.1:3000"
        );
    }
}
