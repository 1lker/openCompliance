//! OCI Signature v1. Only the region label varies in the four commercial endpoints.
//! A page token is an opaque query value, never a URL to follow.
use super::{
    Config, Failure, ocid,
    rules::{Fact, Source},
};
use crate::connector_contract::CoverageReason as Gap;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use open_compliance_core::connector_response_limit::read_response_body;
use reqwest::{Client, header::HeaderValue, redirect::Policy};
use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde_json::Value;
use std::{
    collections::HashSet,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::time::Instant;
use url::Url;
const INVALID: Gap = Gap::SourceUnavailable;

pub fn signing_key(pem: &str) -> Option<RsaKeyPair> {
    let pem = pem.trim().trim_end_matches("OCI_API_KEY").trim();
    for label in ["PRIVATE KEY", "RSA PRIVATE KEY"] {
        if let Some(body) = pem
            .strip_prefix(&format!("-----BEGIN {label}-----"))
            .and_then(|s| s.strip_suffix(&format!("-----END {label}-----")))
        {
            let bytes = STANDARD
                .decode(body.split_whitespace().collect::<String>())
                .ok()?;
            return if label == "PRIVATE KEY" {
                RsaKeyPair::from_pkcs8(&bytes)
            } else {
                RsaKeyPair::from_der(&bytes)
            }
            .ok();
        }
    }
    None
}

struct Reader<'a> {
    config: &'a Config,
    key: RsaKeyPair,
    http: Client,
    deadline: Instant,
    refused: AtomicBool,
    users: tokio::sync::OnceCell<Result<Vec<Value>, Gap>>,
}
fn segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str, Gap> {
    row[key]
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .ok_or(INVALID)
}
impl Reader<'_> {
    async fn get(
        &self,
        service: &str,
        path: &str,
        query: &[(&str, &str)],
        page: Option<&str>,
    ) -> Result<(Value, Option<String>), Gap> {
        let region = &self.config.region;
        let endpoint = match service {
            "identity" => format!("identity.{region}.oci.oraclecloud.com"),
            "cloudguard" => format!("cloudguard-cp-api.{region}.oci.oraclecloud.com"),
            "audit" | "objectstorage" => format!("{service}.{region}.oraclecloud.com"),
            _ => return Err(INVALID),
        };
        let mut url = Url::parse(&format!("https://{endpoint}{path}")).map_err(|_| INVALID)?;
        #[cfg(feature = "test-support")]
        if let Some(origin) = &self.config.test_origin {
            url = origin.join(path).map_err(|_| INVALID)?;
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        if let Some(token) = page {
            url.query_pairs_mut().append_pair("page", token);
        }
        let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let target = &url[url::Position::BeforePath..];
        let date = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let input = format!("(request-target): get {target}\nhost: {host}\ndate: {date}");
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| INVALID)?;
        let mut auth = HeaderValue::from_str(&format!(
            r#"Signature version="1",keyId="{}",algorithm="rsa-sha256",headers="(request-target) host date",signature="{}""#,
            self.config.key_id, STANDARD.encode(signature)
        )).map_err(|_| INVALID)?;
        auth.set_sensitive(true);
        let response = self
            .http
            .get(url)
            .header("date", date)
            .header("authorization", auth)
            .send()
            .await
            .map_err(|_| INVALID)?;
        match response.status().as_u16() {
            200 => (),
            401 => {
                self.refused.store(true, Ordering::Relaxed);
                return Err(INVALID);
            }
            // Oracle answers 404 (NotAuthorizedOrNotFound) for a missing permission and a missing
            // resource alike; the permission is what a reader can check.
            403 | 404 => return Err(Gap::MissingPermission),
            429 => return Err(Gap::RateLimit),
            _ => return Err(INVALID),
        }
        let next = response
            .headers()
            .get("opc-next-page")
            .map(|v| {
                v.to_str()
                    .map(str::to_owned)
                    .map_err(|_| Gap::PaginationGap)
            })
            .transpose()?;
        let body = read_response_body(response, Some(self.deadline), Some(8 * 1024 * 1024))
            .await
            .map_err(|_| INVALID)?;
        Ok((serde_json::from_slice(&body).map_err(|_| INVALID)?, next))
    }
    async fn one(&self, service: &str, path: &str, query: &[(&str, &str)]) -> Result<Value, Gap> {
        let (value, next) = self.get(service, path, query, None).await?;
        if next.is_some() {
            return Err(Gap::PaginationGap);
        }
        Ok(value)
    }
    async fn list(
        &self,
        service: &str,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<Vec<Value>, Gap> {
        let mut seen = HashSet::new();
        let mut page = None;
        let mut rows = Vec::new();
        loop {
            let (body, next) = self.get(service, path, query, page.as_deref()).await?;
            rows.extend(body.as_array().ok_or(INVALID)?.iter().cloned());
            if rows.len() > 50000 {
                return Err(Gap::PaginationGap);
            }
            let Some(token) = next else { return Ok(rows) };
            if token.trim().is_empty() || seen.len() >= 1000 || !seen.insert(token.clone()) {
                return Err(Gap::PaginationGap);
            }
            page = Some(token);
        }
    }
    async fn users(&self) -> Result<Vec<Value>, Gap> {
        self.list(
            "identity",
            "/20160918/users",
            &[("compartmentId", &self.config.tenancy)],
        )
        .await
    }
    async fn identity(&self, keys: bool) -> Result<Vec<Fact>, Gap> {
        let mut facts = Vec::new();
        let mut seen = HashSet::new();
        let users = self
            .users
            .get_or_init(|| self.users())
            .await
            .as_ref()
            .map_err(|gap| *gap)?;
        for user in users {
            match field(user, "lifecycleState")? {
                "ACTIVE" => (),
                "INACTIVE" | "DELETED" => continue,
                _ => return Err(INVALID),
            }
            let id = field(user, "id")?;
            if !ocid(id, "ocid1.user.oc1..") || !seen.insert(id.to_owned()) {
                return Err(INVALID);
            }
            let name = field(user, "name")?;
            if !keys {
                // canUseConsolePassword is not used to leave anyone out: it is also off for people
                // who sign in through an identity provider, and nothing here surely tells them apart.
                facts.push(Fact {
                    id: id.into(),
                    name: name.into(),
                    value: user["isMfaActivated"].as_bool().ok_or(INVALID)?.into(),
                });
                continue;
            }
            let rows = self
                .one("identity", &format!("/20160918/users/{id}/apiKeys"), &[])
                .await?;
            for key in rows.as_array().ok_or(INVALID)? {
                match field(key, "lifecycleState")? {
                    "ACTIVE" => (),
                    "INACTIVE" | "DELETED" => continue,
                    _ => return Err(INVALID),
                }
                let created = DateTime::parse_from_rfc3339(field(key, "timeCreated")?)
                    .map_err(|_| INVALID)?;
                let age = Utc::now().signed_duration_since(created);
                if age < chrono::Duration::zero() {
                    return Err(INVALID);
                }
                let fingerprint = field(key, "fingerprint")?;
                if fingerprint.len() != 47
                    || !fingerprint
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b == b':')
                {
                    return Err(INVALID);
                }
                facts.push(Fact {
                    id: format!("{id}/{fingerprint}"),
                    name: format!(
                        "{} / {fingerprint}",
                        name.chars().take(200).collect::<String>()
                    ),
                    value: (age.num_seconds() as u64).div_ceil(86400),
                });
            }
        }
        Ok(facts)
    }
    async fn buckets(&self) -> Result<Vec<Fact>, Gap> {
        let mut compartments = vec![self.config.tenancy.clone()];
        for row in self
            .list(
                "identity",
                "/20160918/compartments",
                &[
                    ("compartmentId", &self.config.tenancy),
                    ("compartmentIdInSubtree", "true"),
                    ("accessLevel", "ANY"),
                ],
            )
            .await?
        {
            match field(&row, "lifecycleState")? {
                "ACTIVE" => compartments.push(field(&row, "id")?.into()),
                "DELETED" => (),
                _ => return Err(INVALID),
            }
        }
        let namespace = self.one("objectstorage", "/n/", &[]).await?;
        let ns = namespace.as_str().filter(|s| segment(s)).ok_or(INVALID)?;
        let mut facts = Vec::new();
        for compartment in compartments {
            let path = format!("/n/{ns}/b");
            for bucket in self
                .list("objectstorage", &path, &[("compartmentId", &compartment)])
                .await?
            {
                let name = field(&bucket, "name")?;
                if !segment(name) {
                    return Err(INVALID);
                }
                let detail = self
                    .one("objectstorage", &format!("{path}/{name}"), &[])
                    .await?;
                if field(&detail, "name")? != name
                    || field(&detail, "compartmentId")? != compartment
                {
                    return Err(INVALID);
                }
                let value = match field(&detail, "publicAccessType")? {
                    "NoPublicAccess" => 1,
                    "ObjectRead" | "ObjectReadWithoutList" => 0,
                    _ => return Err(INVALID),
                };
                facts.push(Fact {
                    id: field(&detail, "id")?.into(),
                    name: name.into(),
                    value,
                });
            }
        }
        Ok(facts)
    }
    async fn configuration(&self, audit: bool) -> Result<Vec<Fact>, Gap> {
        let (service, path) = if audit {
            ("audit", "/20190901/configuration")
        } else {
            ("cloudguard", "/20200131/configuration")
        };
        let body = self
            .one(service, path, &[("compartmentId", &self.config.tenancy)])
            .await?;
        let value = if audit {
            body["retentionPeriodDays"].as_u64().ok_or(INVALID)?
        } else {
            match field(&body, "status")? {
                "ENABLED" => 1,
                "DISABLED" => 0,
                _ => return Err(INVALID),
            }
        };
        Ok(vec![Fact {
            id: self.config.tenancy.clone(),
            name: self.config.tenancy.clone(),
            value,
        }])
    }
    async fn source(&self, read: impl Future<Output = Result<Vec<Fact>, Gap>>) -> Source {
        match tokio::time::timeout_at(self.deadline, read)
            .await
            .unwrap_or(Err(INVALID))
        {
            Ok(facts) => Source { facts, gap: None },
            Err(gap) => Source {
                facts: Vec::new(),
                gap: Some(gap),
            },
        }
    }
}

pub(super) async fn collect(
    config: &Config,
    key: Option<RsaKeyPair>,
    deadline: Instant,
) -> ([Source; 5], Option<Failure>) {
    let unavailable = || {
        std::array::from_fn(|_| Source {
            facts: vec![],
            gap: Some(INVALID),
        })
    };
    let Some(key) = key else {
        return (unavailable(), Some(Failure::SecretUnreadable));
    };
    let Ok(http) = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
    else {
        return (unavailable(), Some(Failure::Unavailable));
    };
    let r = Reader {
        config,
        key,
        http,
        deadline,
        refused: AtomicBool::new(false),
        users: tokio::sync::OnceCell::new(),
    };
    let (mfa, keys, buckets, audit, guard) = tokio::join!(
        r.source(r.identity(false)),
        r.source(r.identity(true)),
        r.source(r.buckets()),
        r.source(r.configuration(true)),
        r.source(r.configuration(false))
    );
    let sources = [mfa, keys, buckets, audit, guard];
    let failure = if r.refused.load(Ordering::Relaxed) {
        Some(Failure::TokenRefused)
    } else if sources.iter().all(|s| s.gap == Some(INVALID)) {
        Some(Failure::Unavailable)
    } else {
        None
    };
    (sources, failure)
}
