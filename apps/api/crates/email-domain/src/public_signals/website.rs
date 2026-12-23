//! Collect references, never a verdict. Keep only classified links and known identifiers,
//! never response bodies, arbitrary link text or request parameters.
use std::time::Duration;

use html5gum::{DefaultEmitter, Token, Tokenizer};
use open_compliance_core::net_guard::{self, HttpGuardPolicy};
use reqwest::{StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Lookup;

const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebsiteKind {
    Security,
    Subprocessors,
    Dpa,
    Iso27001,
    Iso27701,
    Iso42001,
    Soc2Type1,
    Soc2Type2,
    PciDss,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteFinding {
    pub kind: WebsiteKind,
    /// The page containing the link or mention.
    pub source_url: String,
    /// The linked document, or the page itself for a certification mention.
    pub url: String,
}

/// Whether the address lies on the domain or below it.
fn is_on(domain: &str, url: &Url) -> bool {
    let root = domain.strip_prefix("www.").unwrap_or(domain);
    url.domain().is_some_and(|host| {
        host == root || host.strip_suffix(root).is_some_and(|s| s.ends_with('.'))
    })
}

/// Whether `page` lies on the domain or below it, so a read of the domain should cover it.
pub fn covers(domain: &str, page: &str) -> bool {
    Url::parse(page).is_ok_and(|url| is_on(domain, &url))
}

fn link(domain: &str, base: &Url, raw: &str) -> Option<Url> {
    if raw.len() > 1024 || raw.trim().starts_with('#') || raw.trim().is_empty() {
        return None;
    }
    let mut url = base.join(raw).ok()?;
    url.set_fragment(None);
    if !is_on(domain, &url)
        || url.port().is_some()
        || url.query().is_some()
        || url.as_str().len() > 1024
    {
        return None;
    }
    net_guard::parse_and_validate_http_url(url.as_str(), HttpGuardPolicy::default()).ok()
}

async fn fetch(domain: &str, mut url: Url, lookup: &Lookup) -> Option<(Url, String)> {
    for _ in 0..=2 {
        let target = net_guard::resolve_and_validate_http_url_with_lookup(
            url.as_str(),
            HttpGuardPolicy::default(),
            |host, port| lookup(host, port),
        )
        .await
        .ok()?;
        let mut response = target
            .build_client()
            .ok()?
            .get(target.url().clone())
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .ok()?;
        if response.status().is_redirection() {
            url = link(
                domain,
                &url,
                response.headers().get(header::LOCATION)?.to_str().ok()?,
            )?;
            continue;
        }
        if !response.status().is_success()
            || !response
                .headers()
                .get(header::CONTENT_TYPE)?
                .to_str()
                .ok()?
                .split(';')
                .next()?
                .trim()
                .eq_ignore_ascii_case("text/html")
        {
            return None;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            let n = chunk.len().min(MAX_BYTES - bytes.len());
            bytes.extend_from_slice(&chunk[..n]);
            if bytes.len() == MAX_BYTES {
                break;
            }
        }
        return Some((url, String::from_utf8_lossy(&bytes).into_owned()));
    }
    None
}

/// How long one page may take to say whether it exists.
const PAGE_BUDGET: Duration = Duration::from_secs(4);

/// Whether the page is there, on the domain or below it. A redirect is followed like any read; one
/// that leaves the domain, and any answer but a success or "not found", says nothing.
pub(super) async fn exists(domain: &str, page: &str, lookup: &Lookup) -> Option<bool> {
    tokio::time::timeout(PAGE_BUDGET, answers(domain, page, lookup))
        .await
        .ok()?
}

async fn answers(domain: &str, page: &str, lookup: &Lookup) -> Option<bool> {
    let mut url = link(domain, &Url::parse(page).ok()?, page)?;
    for _ in 0..=2 {
        let target = net_guard::resolve_and_validate_http_url_with_lookup(
            url.as_str(),
            HttpGuardPolicy::default(),
            |host, port| lookup(host, port),
        )
        .await
        .ok()?;
        let response = target
            .build_client()
            .ok()?
            .get(target.url().clone())
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .ok()?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => return Some(false),
            status if status.is_success() => return Some(true),
            status if status.is_redirection() => {
                url = link(
                    domain,
                    &url,
                    response.headers().get(header::LOCATION)?.to_str().ok()?,
                )?;
            }
            _ => return None,
        }
    }
    None
}

#[derive(Default)]
struct Pages {
    findings: Vec<WebsiteFinding>,
    security: Option<Url>,
    legal: Option<Url>,
}

impl Pages {
    fn record(&mut self, kind: WebsiteKind, source: &Url, url: &Url) {
        if !self.findings.iter().any(|item| item.kind == kind) {
            self.findings.push(WebsiteFinding {
                kind,
                source_url: source.to_string(),
                url: url.to_string(),
            });
        }
    }

    fn anchor(&mut self, source: &Url, url: Url, label: &str) {
        let path = url
            .path()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let words = format!("{label} {path}")
            .to_ascii_lowercase()
            .replace(['-', '_'], " ");
        let has = |phrase: &str| format!(" {words} ").contains(&format!(" {phrase} "));
        if has("subprocessors") || has("sub processors") || has("subprocessor list") {
            self.record(WebsiteKind::Subprocessors, source, &url);
        } else if has("dpa") || has("data processing agreement") || has("data processing addendum")
        {
            self.record(WebsiteKind::Dpa, source, &url);
        } else if has("security") || has("trust") || has("trust center") {
            self.record(WebsiteKind::Security, source, &url);
            self.security.get_or_insert(url);
        } else if has("legal") || has("privacy") {
            self.legal.get_or_insert(url);
        }
    }

    fn extract(&mut self, domain: &str, source: &Url, html: &str) {
        let mut emitter = DefaultEmitter::<()>::default();
        emitter.naively_switch_states(true);
        let mut text = String::new();
        let mut anchor = None;
        let mut hidden = false;
        for token in Tokenizer::new_with_emitter(html, emitter).flatten() {
            match token {
                Token::StartTag(tag)
                    if matches!(&tag.name.0[..], b"script" | b"style" | b"title") =>
                {
                    hidden = true
                }
                Token::EndTag(tag)
                    if matches!(&tag.name.0[..], b"script" | b"style" | b"title") =>
                {
                    hidden = false
                }
                Token::StartTag(tag) if tag.name.0 == b"a" && !hidden => {
                    anchor = tag
                        .attributes
                        .get(&b"href"[..])
                        .and_then(|attr| {
                            link(domain, source, std::str::from_utf8(&attr.value.0).ok()?)
                        })
                        .map(|url| (url, text.len()));
                }
                Token::String(s) if !hidden => {
                    text.push_str(&String::from_utf8_lossy(&s.value.0));
                    text.push(' ');
                }
                Token::EndTag(tag) if tag.name.0 == b"a" => {
                    if let Some((url, start)) = anchor.take() {
                        self.anchor(source, url, &text[start..]);
                    }
                }
                _ => {}
            }
        }
        let words = text
            .to_ascii_lowercase()
            .replace(|c: char| !c.is_ascii_alphanumeric(), " ");
        let words = format!(
            " {} ",
            words.split_whitespace().collect::<Vec<_>>().join(" ")
        );
        for (kind, names) in [
            (
                WebsiteKind::Iso27001,
                &["iso 27001", "iso iec 27001", "iso27001"][..],
            ),
            (
                WebsiteKind::Iso27701,
                &["iso 27701", "iso iec 27701", "iso27701"],
            ),
            (
                WebsiteKind::Iso42001,
                &["iso 42001", "iso iec 42001", "iso42001"],
            ),
            (
                WebsiteKind::Soc2Type1,
                &["soc 2 type i", "soc 2 type 1", "soc2 type i"],
            ),
            (
                WebsiteKind::Soc2Type2,
                &["soc 2 type ii", "soc 2 type 2", "soc2 type ii"],
            ),
            (WebsiteKind::PciDss, &["pci dss"]),
        ] {
            if names
                .iter()
                .any(|name| words.contains(&format!(" {name} ")))
            {
                self.record(kind, source, source);
            }
        }
    }
}

pub(super) async fn read(domain: &str, lookup: &Lookup) -> Option<Vec<WebsiteFinding>> {
    let home = Url::parse(&format!("https://{domain}/")).ok()?;
    let (source, body) = tokio::time::timeout(Duration::from_secs(4), fetch(domain, home, lookup))
        .await
        .ok()??;
    let mut pages = Pages::default();
    pages.extract(domain, &source, &body);
    // Follow only the first security and legal hubs. Keep homepage links if a hub times out.
    let hubs = [pages.security.take(), pages.legal.take()];
    let reads = hubs
        .into_iter()
        .flatten()
        .filter(|url| url != &source)
        .map(|url| tokio::time::timeout(Duration::from_secs(3), fetch(domain, url, lookup)));
    for (url, html) in futures_util::future::join_all(reads)
        .await
        .into_iter()
        .filter_map(Result::ok)
        .flatten()
    {
        pages.extract(domain, &url, &html);
    }
    Some(pages.findings)
}

#[cfg(test)]
pub(super) fn website_findings_keep_provenance_and_exclude_untrusted_targets() {
    let source = Url::parse("https://vendor.example/legal/").unwrap();
    let mut pages = Pages::default();
    pages.extract(
        "vendor.example",
        &source,
        r#"
        <script>ISO 27701 <a href="/dpa">DPA</a></script>
        <a href="https://fakevendor.example/security">Security</a>
        <a href="https://vendor.example:8443/dpa">DPA</a>
        <a href="https://user:pw@vendor.example/dpa">DPA</a>
        <a href="/dpa?token=secret">DPA</a>
        <a href="http://vendor.example/dpa">DPA</a>
        <a href="https://127.0.0.1/dpa">DPA</a>
        <a href="terms"><span>Data processing agreement</span></a>
        <a href="https://trust.vendor.example/security">Security</a>
        <a href="/sub-processors">List</a> SOC 2 Type II, ISO/IEC 27001
    "#,
    );
    assert_eq!(pages.findings.len(), 5);
    assert!(
        pages
            .findings
            .iter()
            .all(|item| item.source_url == source.as_str())
    );
    assert_eq!(pages.findings[0].url, "https://vendor.example/legal/terms");
    assert_eq!(
        pages.findings[1].url,
        "https://trust.vendor.example/security"
    );
    assert_eq!(
        pages.findings[2].url,
        "https://vendor.example/sub-processors"
    );
    assert_eq!(pages.findings[3].kind, WebsiteKind::Iso27001);
    assert_eq!(pages.findings[4].kind, WebsiteKind::Soc2Type2);
}
