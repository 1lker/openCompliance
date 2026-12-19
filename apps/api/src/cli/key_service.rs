//! Unwrap a single operator-provisioned ciphertext before logging or starting the server.
//! Provider errors, credentials and response bodies never cross the startup boundary.
use aws_smithy_http_client::{
    Builder,
    tls::{Provider, rustls_provider::CryptoMode},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use open_compliance_core::{
    config::{environment, secret_file_wiped},
    secret_wipe::{WipedBytes, WipedString},
    server_secret::{self, KeyService},
};
use reqwest::{Client, RequestBuilder, header::HeaderValue};
use ring::{
    digest,
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde::Deserialize;
use serde_json::json;
use std::{io, time::Duration};

pub(super) async fn initialize() -> io::Result<()> {
    server_secret::initialize_service(async |service| {
        tokio::time::timeout(Duration::from_secs(30), unwrap_key(service))
            .await
            .ok()
            .flatten()
    })
    .await
}

fn setting(field: &str) -> Option<String> {
    environment(&format!("OPEN_COMPLIANCE_KMS_{field}"))
}

fn file(field: &str) -> Option<WipedString> {
    secret_file_wiped(&environment, &format!("OPEN_COMPLIANCE_KMS_{field}_FILE")).ok()
}

async fn unwrap_key(service: KeyService) -> Option<WipedBytes> {
    let key = setting("KEY_ID")?;
    let wrapped = file("CIPHERTEXT")?;
    let ciphertext = wrapped.as_str();
    if service == KeyService::Aws {
        let region = environment("AWS_REGION")?;
        if !segment(&region) {
            return None;
        }
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .http_client(
                Builder::new()
                    .tls_provider(Provider::Rustls(CryptoMode::AwsLc))
                    .build_https(),
            )
            .region(aws_config::Region::new(region.clone()))
            .load()
            .await;
        let kms = aws_sdk_kms::config::Builder::from(&config)
            .endpoint_url(format!("https://kms.{region}.amazonaws.com"))
            .build();
        let response = aws_sdk_kms::Client::from_conf(kms)
            .decrypt()
            .key_id(key)
            .ciphertext_blob(aws_sdk_kms::primitives::Blob::new(
                STANDARD.decode(ciphertext).ok()?,
            ))
            .send()
            .await
            .ok()?;
        return Some(WipedBytes::new(response.plaintext?.into_inner()));
    }

    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .build()
        .ok()?;
    let request = match service {
        KeyService::Google => {
            let [
                "projects",
                project,
                "locations",
                location,
                "keyRings",
                ring,
                "cryptoKeys",
                id,
            ] = *key.split('/').collect::<Vec<_>>().as_slice()
            else {
                return None;
            };
            if ![project, location, ring, id].into_iter().all(segment) {
                return None;
            }
            client
                .post(format!("https://cloudkms.googleapis.com/v1/{key}:decrypt"))
                .bearer_auth(file("ACCESS_TOKEN")?.as_str())
                .json(&json!({"ciphertext":ciphertext}))
        }
        KeyService::Azure => {
            let [vault, name, version] = *key.split('/').collect::<Vec<_>>().as_slice() else {
                return None;
            };
            if ![vault, name, version].into_iter().all(segment) {
                return None;
            }
            client.post(format!("https://{vault}.vault.azure.net/keys/{name}/{version}/unwrapkey?api-version=2025-07-01"))
                .bearer_auth(file("ACCESS_TOKEN")?.as_str())
                .json(&json!({"alg":"RSA-OAEP-256","value":ciphertext}))
        }
        KeyService::Oracle => oracle(&client, &key, ciphertext)?,
        KeyService::Aws => return None,
    };
    let mut response = request.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    const LIMIT: usize = 64 * 1024;
    let mut body = WipedBytes::new(Vec::with_capacity(LIMIT));
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > LIMIT - body.len() {
            return None;
        }
        body.as_mut_vec().extend_from_slice(&chunk);
    }
    #[derive(Deserialize)]
    struct Reply<'a> {
        value: Option<&'a str>,
        plaintext: Option<&'a str>,
    }
    let reply: Reply<'_> = serde_json::from_slice(body.as_slice()).ok()?;
    let (encoding, encoded) = if service == KeyService::Azure {
        (URL_SAFE_NO_PAD, reply.value?)
    } else {
        (STANDARD, reply.plaintext?)
    };
    let mut plain = WipedBytes::new(Vec::with_capacity(encoded.len()));
    encoding.decode_vec(encoded, plain.as_mut_vec()).ok()?;
    Some(plain)
}

fn segment(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// OCI Signature v1 authenticates the exact JSON bytes, including their length and digest.
fn oracle(client: &Client, key: &str, ciphertext: &str) -> Option<RequestBuilder> {
    let vault = setting("VAULT_PREFIX")?;
    let region = setting("REGION")?;
    if !segment(&vault) || !segment(&region) {
        return None;
    }
    let host = format!("{vault}-crypto.kms.{region}.oraclecloud.com");
    let signer = setting("SIGNER_ID")?;
    if !signer
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"./:-_".contains(&b))
    {
        return None;
    }
    let pem = file("PRIVATE_KEY")?;
    let der = WipedString::new(
        pem.as_str()
            .trim()
            .strip_prefix("-----BEGIN PRIVATE KEY-----")?
            .strip_suffix("-----END PRIVATE KEY-----")?
            .split_whitespace()
            .collect(),
    );
    let mut bytes = WipedBytes::new(Vec::with_capacity(der.len()));
    STANDARD.decode_vec(der.as_str(), bytes.as_mut_vec()).ok()?;
    let pair = RsaKeyPair::from_pkcs8(bytes.as_slice()).ok()?;
    let body = json!({"keyId":key,"ciphertext":ciphertext}).to_string();
    let hash = STANDARD.encode(digest::digest(&digest::SHA256, body.as_bytes()));
    let date = chrono::Utc::now()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let length = body.len();
    let signed = format!(
        "(request-target): post /20180608/decrypt\nhost: {host}\ndate: {date}\nx-content-sha256: {hash}\ncontent-type: application/json\ncontent-length: {length}"
    );
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signed.as_bytes(),
        &mut signature,
    )
    .ok()?;
    let signature = STANDARD.encode(signature);
    let mut auth = HeaderValue::from_str(&format!(r#"Signature version="1",keyId="{signer}",algorithm="rsa-sha256",headers="(request-target) host date x-content-sha256 content-type content-length",signature="{signature}""#)).ok()?;
    auth.set_sensitive(true);
    Some(
        client
            .post(format!("https://{host}/20180608/decrypt"))
            .header("authorization", auth)
            .header("date", date)
            .header("x-content-sha256", hash)
            .header("content-type", "application/json")
            .header("content-length", length)
            .body(body),
    )
}
