//! A run pins its validated DNS answers and trusts only the operator-supplied cluster CA.
use super::{
    Config,
    rules::{Inputs, SourceError},
};
use open_compliance_connectors::secret_file;
use open_compliance_core::connector_response_limit::read_response_body;
use reqwest::{Certificate, Client, StatusCode, header, redirect::Policy};
use serde_json::Value;
use std::{collections::BTreeSet, fmt, net::IpAddr, path::Path, time::Duration};
use tokio::time::Instant;
use url::Url;
/// Kubernetes auth token held in memory only for one run; never prints and is wiped on drop.
pub struct AuthToken(String);

impl fmt::Debug for AuthToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthToken(..)")
    }
}

impl Drop for AuthToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl AuthToken {
    /// Trims surrounding whitespace; returns `None` when empty or containing whitespace,
    /// control characters, or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut formatted = format!("Bearer {trimmed}");
        if header::HeaderValue::from_str(&formatted).is_err() {
            secret_file::wipe_string(&mut formatted);
            return None;
        }
        Some(Self(formatted))
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

pub async fn ca(path: &Path) -> Option<Vec<Certificate>> {
    let pem = secret_file::read(path).await.ok()?;
    Certificate::from_pem_bundle(pem.as_bytes())
        .ok()
        .filter(|v| !v.is_empty())
}

// As for self-managed GitLab, private cluster networks are permitted. Reject
// local, metadata and IPv4 translation destinations before pinning every answer.
fn forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.octets()[0] == 0
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_unspecified()
                || v.is_loopback()
                || v.is_multicast()
                || v.is_unicast_link_local()
                || v.to_ipv4().is_some()
                || s[..2] == [0x64, 0xff9b]
                || s[..6] == [0, 0, 0, 0, 0xffff, 0]
        }
    }
}

pub(super) async fn connect(config: &Config) -> Result<Client, SourceError> {
    let roots = ca(&config.ca_file)
        .await
        .ok_or(SourceError::SecretUnreadable)?;
    let domain = config.origin.domain().ok_or(SourceError::Unavailable)?;
    let addresses: Vec<_> = tokio::net::lookup_host((domain, config.origin.port().unwrap_or(443)))
        .await
        .map_err(|_| SourceError::Unavailable)?
        .collect();
    if addresses.is_empty() || addresses.iter().any(|a| forbidden(a.ip())) {
        return Err(SourceError::Unavailable);
    }
    let mut builder = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(30))
        .tls_built_in_root_certs(false)
        .resolve_to_addrs(domain, &addresses);
    for root in roots {
        builder = builder.add_root_certificate(root);
    }
    builder.build().map_err(|_| SourceError::SecretUnreadable)
}

const LISTS: [(&str, &str); 4] = [
    (
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        "ClusterRoleBindingList",
    ),
    ("/api/v1/namespaces", "NamespaceList"),
    (
        "/apis/networking.k8s.io/v1/networkpolicies",
        "NetworkPolicyList",
    ),
    ("/api/v1/pods", "PodList"),
];

pub(super) async fn collect(
    client: &Client,
    origin: &Url,
    token: &AuthToken,
    inputs: &mut Inputs,
    deadline: Instant,
) {
    for (i, (path, kind)) in LISTS.iter().enumerate() {
        let mut url = origin.clone();
        url.set_path(path);
        url.set_query(Some("limit=100"));
        inputs.errors[i] = list(client, url, token, kind, inputs, deadline).await.err();
    }
}

async fn list(
    client: &Client,
    mut url: Url,
    token: &AuthToken,
    kind: &str,
    inputs: &mut Inputs,
    deadline: Instant,
) -> Result<(), SourceError> {
    use SourceError::*;
    let mut seen = BTreeSet::new();
    for _ in 0..1000 {
        let response = client
            .get(url.clone())
            .header(header::AUTHORIZATION, token.header_value()?)
            .send()
            .await
            .map_err(|_| Unavailable)?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::UNAUTHORIZED => return Err(Authentication),
            StatusCode::FORBIDDEN => return Err(PermissionDenied),
            StatusCode::GONE => return Err(PaginationGap),
            StatusCode::TOO_MANY_REQUESTS => return Err(RateLimited),
            _ => return Err(Unavailable),
        }
        let bytes = read_response_body(response, Some(deadline), None)
            .await
            .map_err(|_| Unavailable)?;
        let page: Value = serde_json::from_slice(&bytes).map_err(|_| InvalidResponse)?;
        if page["kind"] != kind || !page["metadata"].is_object() {
            return Err(InvalidResponse);
        }
        for item in page["items"].as_array().ok_or(InvalidResponse)? {
            ingest(inputs, kind, item).ok_or(InvalidResponse)?;
        }
        let cursor = match page["metadata"].get("continue") {
            None => return Ok(()),
            Some(v) => v.as_str().ok_or(InvalidResponse)?,
        };
        if cursor.is_empty() {
            return Ok(());
        }
        if cursor.len() > 16384 || !seen.insert(cursor.to_owned()) {
            return Err(PaginationGap);
        }
        url.query_pairs_mut()
            .clear()
            .append_pair("limit", "100")
            .append_pair("continue", cursor);
    }
    Err(PaginationGap)
}

fn name(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= 253
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b':')
            })
    })
}
fn ingest(inputs: &mut Inputs, kind: &str, item: &Value) -> Option<()> {
    let meta = &item["metadata"];
    // RBAC binding names are path segments and can include uppercase letters or underscores.
    let id = if kind == "ClusterRoleBindingList" {
        meta["name"].as_str().filter(|s| {
            !s.is_empty()
                && s.len() <= 256
                && !s.contains(['/', '%'])
                && !s.chars().any(char::is_control)
        })?
    } else {
        name(&meta["name"])?
    };
    match kind {
        "ClusterRoleBindingList" => {
            let role = &item["roleRef"];
            if role["kind"] != "ClusterRole" || role["apiGroup"] != "rbac.authorization.k8s.io" {
                return None;
            }
            let admin = role["name"].as_str().filter(|s| !s.is_empty())? == "cluster-admin";
            if inputs.bindings.insert(id.into(), admin).is_some() {
                return None;
            }
        }
        "NamespaceList" => {
            let labels = match meta.get("labels") {
                Some(v) => Some(v.as_object()?),
                None => None,
            };
            let enforce = match labels.and_then(|v| v.get("pod-security.kubernetes.io/enforce")) {
                Some(v) => v.as_str()?,
                None => "",
            };
            if inputs
                .namespaces
                .insert(id.into(), !matches!(enforce, "baseline" | "restricted"))
                .is_some()
            {
                return None;
            }
            if let Some(uid) = meta["uid"].as_str() {
                inputs.namespace_uids.insert(id.into(), uid.into());
            }
        }
        "NetworkPolicyList" => {
            inputs.policies.insert(name(&meta["namespace"])?.into());
        }
        "PodList" => {
            let ns = name(&meta["namespace"])?;
            let spec = item["spec"].as_object()?;
            let mut privileged = false;
            for key in ["containers", "initContainers", "ephemeralContainers"] {
                let Some(value) = spec.get(key) else {
                    if key == "containers" {
                        return None;
                    }
                    continue;
                };
                let containers = value.as_array()?;
                if key == "containers" && containers.is_empty() {
                    return None;
                }
                for c in containers {
                    name(&c["name"])?;
                    if let Some(sc) = c.get("securityContext")
                        && let Some(flag) = sc.as_object()?.get("privileged")
                    {
                        privileged |= flag.as_bool()?;
                    }
                }
            }
            if inputs
                .pods
                .insert(format!("{ns}/{id}"), privileged)
                .is_some()
            {
                return None;
            }
        }
        _ => return None,
    }
    Some(())
}

#[cfg(feature = "test-support")]
pub async fn fixture(port: u16, token: &str) -> super::rules::Receipt {
    let mut inputs = Inputs::new("api.example.com".into(), chrono::Utc::now());
    let url = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .build()
        .unwrap();
    collect(
        &client,
        &url,
        &AuthToken::new(token).unwrap(),
        &mut inputs,
        super::deadline(),
    )
    .await;
    super::rules::Receipt::new(inputs)
}
