use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Cursor,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
};

use axum::{
    Extension, Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use chrono::{DateTime, TimeDelta, Utc};
use futures_util::stream;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    aws_connector,
    capabilities::Preset,
    control_register::prowler::{ImportScope, offline as legacy_offline},
    evidence_store::{EvidenceStore, MAX_OBJECT_BYTES},
    prowler_imports::{offline::VERIFICATION_FORMAT_V1, versions},
};

mod findings;
mod offline;
mod suggestions;
mod upload;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

const ORIGIN: &str = "http://127.0.0.1:3000";

const ACCOUNT_A: &str = "111122223333";

const ACCOUNT_B: &str = "222233334444";

const OTHER_ACCOUNT: &str = "999988887777";

const SETTINGS: &str = "/api/prowler-imports/settings";

const CATALOG: &str = "/api/prowler-imports/catalog";

const IMPORTS: &str = "/api/prowler-imports";

const CONTROLS: &str = "/api/controls";

const SOC2_PACK: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";

const ISO_PACK: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";

struct Fixture {
    _root: TempDir,
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
}

impl Fixture {
    async fn new(aws_account: Option<&str>) -> Self {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = access::random_token().unwrap();
        let state = AppState {
            pool: pool.clone(),
            evidence_store: Some(EvidenceStore::open(root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let mut app = crate::app(state, Path::new("unused"));
        if let Some(account) = aws_account {
            app = app.layer(Extension(aws_config(&workspace, account)));
        }
        let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
        Self {
            _root: root,
            pool,
            app,
            workspace,
            operator,
        }
    }

    async fn db_now(&self) -> DateTime<Utc> {
        sqlx::query_scalar("SELECT statement_timestamp()")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    fn router(&self, aws_account: Option<&str>) -> Router {
        let state = AppState {
            pool: self.pool.clone(),
            evidence_store: Some(EvidenceStore::open(self._root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let mut app = crate::app(state, Path::new("unused"));
        if let Some(account) = aws_account {
            app = app.layer(Extension(aws_config(&self.workspace, account)));
        }
        app
    }
}

fn aws_config(workspace: &str, account_id: &str) -> Arc<aws_connector::Config> {
    let values = BTreeMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", account_id.to_owned()),
    ]);
    aws_connector::Config::from_settings(|key| values.get(key).cloned(), false, true)
        .unwrap()
        .unwrap()
}

async fn sign_in_as(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match body {
        Some(value) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|err| panic!("expected JSON body on {path} ({status}): {err}"));
    (status, parsed)
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    bytes: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    for (name, value) in extra_headers {
        request = request.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, headers, body.to_vec())
}

async fn upload_report(
    app: &Router,
    cookie: &str,
    file_name: Option<&str>,
    bytes: Vec<u8>,
) -> (StatusCode, Value) {
    let path = match file_name {
        Some(name) => format!("{IMPORTS}?fileName={name}"),
        None => IMPORTS.to_owned(),
    };
    let (status, headers, body) = send_raw(
        app,
        Method::POST,
        &path,
        cookie,
        Some("application/json"),
        &[],
        bytes,
    )
    .await;
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let parsed = serde_json::from_slice(&body)
        .unwrap_or_else(|err| panic!("expected JSON body on upload ({status}): {err}"));
    (status, parsed)
}

async fn create_control(
    app: &Router,
    workspace: &str,
    cookie: &str,
    request_id: &str,
    title: &str,
    owner: &str,
    automated_rule: Option<&str>,
) -> String {
    let mut body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": request_id,
        "title": title,
        "objective": "Verify AWS security posture.",
        "scope": "AWS production account",
        "ownerMemberId": owner,
        "applicability": "applicable",
        "nextReviewOn": "2035-01-01",
    });
    if let Some(rule) = automated_rule {
        body["evidenceCadence"] = json!("continuous_automated");
        body["automatedRule"] = json!(rule);
    }
    let (status, created) = send_json(app, Method::POST, CONTROLS, cookie, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

async fn activate_pack(app: &Router, workspace: &str, cookie: &str, pack_path: &str, req_id: &str) {
    let (status, body) = send_json(
        app,
        Method::POST,
        &format!("{pack_path}/activation"),
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": req_id,
            "active": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

struct FindingSpec<'a> {
    version: &'a str,
    account: &'a str,
    provider: &'a str,
    check_id: &'a str,
    service: &'a str,
    region: &'a str,
    resource_uid: String,
    finding_uid: String,
    title: String,
    observed_at: DateTime<Utc>,
    muted: bool,
    status_code: &'a str,
    compliance: Option<Value>,
    secret_canary: Option<&'a str>,
}

impl<'a> FindingSpec<'a> {
    fn new(
        account: &'a str,
        check_id: &'a str,
        service: &'a str,
        region: &'a str,
        observed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            version: "5.53.0",
            account,
            provider: "aws",
            check_id,
            service,
            region,
            resource_uid: format!("arn:aws:{service}:{region}:{account}:resource/{check_id}"),
            finding_uid: format!("prowler-aws-{check_id}-{account}-{region}"),
            title: format!("Check {check_id}"),
            observed_at,
            muted: false,
            status_code: "PASS",
            compliance: None,
            secret_canary: None,
        }
    }

    fn to_ocsf_json(&self) -> Value {
        let (status, status_id) = if self.muted {
            ("Suppressed", 3)
        } else {
            ("New", 1)
        };
        let mut resource = json!({
            "uid": self.resource_uid,
            "region": self.region,
            "type": "AwsResource",
            "group": { "name": self.service },
        });
        let mut unmapped = serde_json::Map::new();
        if let Some(compliance) = &self.compliance {
            unmapped.insert("compliance".to_owned(), compliance.clone());
        }
        let mut row = json!({
            "class_uid": 2004,
            "type_uid": 200401,
            "category_uid": 2,
            "activity_id": 1,
            "status": status,
            "status_id": status_id,
            "status_code": self.status_code,
            "time": self.observed_at.timestamp(),
            "cloud": {
                "provider": self.provider,
                "region": self.region,
                "account": { "uid": self.account },
            },
            "metadata": {
                "version": "1.5.0",
                "profiles": ["cloud", "datetime"],
                "event_code": self.check_id,
                "product": {
                    "uid": "prowler",
                    "version": self.version,
                },
            },
            "finding_info": {
                "uid": self.finding_uid,
                "title": self.title,
            },
        });
        if let Some(canary) = self.secret_canary {
            resource["data"] = json!({"secretAccessKey": canary});
            unmapped.insert("secret".to_owned(), json!(canary));
            row["message"] = json!(format!("raw message {canary}"));
            row["status_detail"] = json!(format!("raw detail {canary}"));
        }
        row["resources"] = Value::Array(vec![resource]);
        if !unmapped.is_empty() {
            row["unmapped"] = Value::Object(unmapped);
        }
        row
    }
}

fn encode_findings(specs: &[FindingSpec<'_>]) -> Vec<u8> {
    let rows: Vec<Value> = specs.iter().map(FindingSpec::to_ocsf_json).collect();
    serde_json::to_vec(&rows).unwrap()
}

fn synthetic_300_report(account: &str, base: DateTime<Utc>, canary: &str) -> Vec<u8> {
    let regions = ["us-east-1", "eu-west-1", "ap-southeast-2"];
    let checks = [
        ("s3_account_level_public_access_blocks", "s3"),
        ("ec2_ebs_default_encryption", "ec2"),
        ("rds_instance_storage_encrypted", "rds"),
        ("iam_root_mfa_enabled", "iam"),
        ("kms_key_not_publicly_accessible", "kms"),
        ("cloudtrail_multi_region_enabled", "cloudtrail"),
        ("custom_org_unmapped_check", "ec2"),
    ];
    let mut specs = Vec::with_capacity(300);
    for idx in 0..300_usize {
        let region = regions[idx % regions.len()];
        let (check_id, service) = checks[idx % checks.len()];
        let muted = idx % 20 == 0;
        let status_code = if muted || idx % 7 == 0 {
            "FAIL"
        } else if idx % 13 == 0 {
            "MANUAL"
        } else {
            "PASS"
        };
        let mut spec = FindingSpec::new(
            account,
            check_id,
            service,
            region,
            base - TimeDelta::seconds(i64::try_from(300 - idx).unwrap()),
        );
        spec.resource_uid =
            format!("arn:aws:{service}:{region}:{account}:resource/{check_id}-{idx}");
        spec.finding_uid = format!("prowler-aws-{check_id}-{account}-{region}-{idx}");
        spec.title = format!("Check {check_id} #{idx}");
        spec.muted = muted;
        spec.status_code = status_code;
        if idx % 30 == 0 {
            spec.secret_canary = Some(canary);
        }
        specs.push(spec);
    }
    encode_findings(&specs)
}
