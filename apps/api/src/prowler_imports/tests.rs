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
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn imports_300_finding_multi_region_report_opens_by_control_and_verifies_offline() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let canary = "SYNTHETIC_SECRET_CANARY_IAN91_DO_NOT_STORE";

    let iam_control = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-iam-mfa",
        "IAM root MFA",
        "operator",
        Some("aws-root-mfa@1"),
    )
    .await;

    let (status, saved_settings) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "catalogRuleIds": ["aws-root-mfa", "aws-ec2-ebs-default-encryption"],
            "expectedRegions": ["us-east-1", "eu-west-1", "ap-southeast-2"],
            "expectedServices": ["s3", "ec2", "rds"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_settings}");
    assert_eq!(saved_settings["settings"]["expectedAccountId"], ACCOUNT_A);
    assert_eq!(
        saved_settings["settings"]["accountSource"],
        "prowler_settings"
    );

    let report_bytes = synthetic_300_report(ACCOUNT_A, now - TimeDelta::minutes(5), canary);
    let expected_sha = format!("sha256:{:x}", Sha256::digest(&report_bytes));

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        Some("multi-region-300.ocsf.json"),
        report_bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["deduplicated"], false);
    assert_eq!(imported["import"]["findingCount"], 300);
    assert_eq!(imported["import"]["sourceDigest"], expected_sha);
    assert_eq!(imported["import"]["scannerVersion"], "5.53.0");
    assert_eq!(imported["import"]["accountId"], ACCOUNT_A);
    assert_eq!(imported["import"]["isLatestByObservationTime"], true);
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    // Scan detail returns expected-scope assessments across checks, regions, services, and check_region.
    let (status, detail) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["import"]["findingCount"], 300);
    assert!(!detail.to_string().contains(canary));

    // Paginate through all 300 findings and verify filters.
    let mut collected = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let path = match &after {
            Some(cursor) => format!("{IMPORTS}/{scan_id}/findings?after={cursor}"),
            None => format!("{IMPORTS}/{scan_id}/findings"),
        };
        let (status, page) = send_json(&f.app, Method::GET, &path, &f.operator, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let items = page["findings"].as_array().unwrap();
        collected.extend(items.iter().cloned());
        after = page["nextAfter"].as_str().map(ToOwned::to_owned);
        if after.is_none() {
            break;
        }
    }
    assert_eq!(collected.len(), 300);
    let seen_regions: BTreeSet<&str> = collected
        .iter()
        .map(|row| row["region"].as_str().unwrap())
        .collect();
    assert_eq!(
        seen_regions,
        BTreeSet::from(["us-east-1", "eu-west-1", "ap-southeast-2"])
    );

    let (status, muted_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings?suppressed=true&region=eu-west-1"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{muted_page}");
    let muted_items = muted_page["findings"].as_array().unwrap();
    assert!(!muted_items.is_empty());
    assert!(
        muted_items
            .iter()
            .all(|row| row["scannerSuppressed"] == true && row["region"] == "eu-west-1")
    );

    // Open findings by control.
    let (status, by_control) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_control}");
    assert_eq!(by_control["catalogRuleIds"], json!(["aws-root-mfa"]));
    let control_findings = by_control["findings"].as_array().unwrap();
    assert!(!control_findings.is_empty());
    assert!(
        control_findings
            .iter()
            .all(|row| row["prowlerCheckId"] == "iam_root_mfa_enabled")
    );
    assert!(!by_control.to_string().contains(canary));

    // Secret canary never landed in findings, observations, or checks tables.
    let leaked_findings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM prowler_scan_findings
         WHERE workspace_id = $1 AND row_to_json(prowler_scan_findings)::text LIKE $2",
    )
    .bind(&f.workspace)
    .bind(format!("%{canary}%"))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let leaked_observations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observations
         WHERE workspace_id = $1 AND row_to_json(observations)::text LIKE $2",
    )
    .bind(&f.workspace)
    .bind(format!("%{canary}%"))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(leaked_findings, 0);
    assert_eq!(leaked_observations, 0);

    // Fetch per-finding offline verification receipt AND exact stored original report bytes.
    let target = muted_items[0].clone();
    let finding_id = target["id"].as_str().unwrap();
    let (status, receipt) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings/{finding_id}/verification"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["format"], VERIFICATION_FORMAT_V1);
    assert_eq!(receipt["finding"]["sourceDigest"], expected_sha);
    assert_eq!(receipt["finding"]["checkId"], target["checkId"]);

    let (status, source_headers, downloaded_source) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/source"),
        &f.operator,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(downloaded_source, report_bytes);
    assert_eq!(source_headers["x-content-sha256"], expected_sha.as_str());
    assert!(
        source_headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(source_headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        source_headers[header::CONTENT_SECURITY_POLICY],
        "sandbox; default-src 'none'"
    );

    // Offline verification succeeds directly against the fetched receipt and fetched /source bytes.
    let receipt_bytes = serde_json::to_vec(&receipt).unwrap();
    let verified = legacy_offline::verify_json(
        Cursor::new(receipt_bytes.as_slice()),
        Cursor::new(downloaded_source.as_slice()),
    )
    .unwrap();
    assert_eq!(verified["sourceVerified"], true);
    assert_eq!(verified["format"], VERIFICATION_FORMAT_V1);
    assert_eq!(verified["checkId"], target["checkId"]);
    assert_eq!(verified["findingIndex"], target["findingIndex"]);
    assert_eq!(verified["scannerSuppressed"], true);
    assert_eq!(verified["reportedVerdict"], "fail");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rejects_unsupported_version_oversized_truncated_malformed_and_non_aws_with_distinct_errors()
 {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let observed = now - TimeDelta::minutes(10);

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Unsupported versions (including legacy 4.2.4 with incompatible OCSF field shapes).
    let legacy_424 = serde_json::to_vec(&[json!({
        "class_uid": 2004,
        "time": "2024-05-01T00:00:00Z",
        "metadata": { "version": "1.1.0", "product": { "uid": "prowler", "version": "4.2.4" } },
        "cloud": { "provider": "aws", "account": { "uid": ACCOUNT_A } },
        "resources": "not-an-array",
    })])
    .unwrap();
    let mut spec_550 = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    spec_550.version = "5.50.0";
    let mut spec_555 = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    spec_555.version = "5.55.0";

    let mut seen_error_codes = BTreeSet::new();
    for (expected_ver, payload) in [
        ("4.2.4", legacy_424),
        ("5.50.0", encode_findings(&[spec_550])),
        ("5.55.0", encode_findings(&[spec_555])),
    ] {
        let (status, body) = upload_report(&f.app, &f.operator, None, payload).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["error"], "unsupported_prowler_version", "{body}");
        assert_eq!(body["reportVersion"], expected_ver, "{body}");
        assert_eq!(
            body["supportedRange"],
            versions::SUPPORTED_VERSION_RANGE,
            "{body}"
        );
        let versions_list: Vec<&str> = body["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(versions_list, versions::supported_versions());
        seen_error_codes.insert(body["error"].as_str().unwrap().to_owned());
    }

    // 2. Oversized via Content-Length header -> 413 prowler_report_too_large.
    let too_big_len = (MAX_OBJECT_BYTES + 1).to_string();
    let (status, _, body_bytes) = send_raw(
        &f.app,
        Method::POST,
        IMPORTS,
        &f.operator,
        Some("application/json"),
        &[("content-length", &too_big_len)],
        b"[]".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let oversized_cl: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(oversized_cl["error"], "prowler_report_too_large");
    assert_eq!(oversized_cl["maxBytes"], MAX_OBJECT_BYTES);
    seen_error_codes.insert(oversized_cl["error"].as_str().unwrap().to_owned());

    // 2b. Oversized streamed WITHOUT Content-Length and cut off mid-object -> STILL 413 prowler_report_too_large!
    let chunk_size = 64 * 1024;
    let full_chunks = MAX_OBJECT_BYTES / chunk_size;
    let mut chunks: Vec<Result<Bytes, std::io::Error>> = Vec::with_capacity(full_chunks + 2);
    chunks.push(Ok(Bytes::from_static(br#"[{"class_uid":2004,"pad":""#)));
    let pad = Bytes::from(vec![b'a'; chunk_size]);
    for _ in 0..full_chunks {
        chunks.push(Ok(pad.clone()));
    }
    let streamed_oversized = Request::builder()
        .method(Method::POST)
        .uri(IMPORTS)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &f.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream::iter(chunks)))
        .unwrap();
    let response = f.app.clone().oneshot(streamed_oversized).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let streamed_body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(streamed_body["error"], "prowler_report_too_large");
    assert_eq!(streamed_body["maxBytes"], MAX_OBJECT_BYTES);

    // 3. Truncated JSON (mid-object, empty body, truncated multi-byte UTF-8, mid-stream I/O error).
    let valid_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    for payload in [
        valid_bytes[..valid_bytes.len() / 2].to_vec(),
        Vec::new(),
        b"[{\"title\":\"\xE2\x82".to_vec(),
    ] {
        let (status, body) = upload_report(&f.app, &f.operator, None, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "prowler_report_truncated", "{body}");
        seen_error_codes.insert(body["error"].as_str().unwrap().to_owned());
    }
    let broken_stream = Request::builder()
        .method(Method::POST)
        .uri(IMPORTS)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &f.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream::iter(vec![
            Ok(Bytes::from_static(b"[{\"class_uid\":2004")),
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection dropped",
            )),
        ])))
        .unwrap();
    let broken_resp = f.app.clone().oneshot(broken_stream).await.unwrap();
    assert_eq!(broken_resp.status(), StatusCode::BAD_REQUEST);
    let broken_body: Value =
        serde_json::from_slice(&to_bytes(broken_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(broken_body["error"], "prowler_report_truncated");

    // 4. Malformed JSON (object root, non-object array element, nested array, bad syntax, trailing garbage).
    let mut with_trailing = valid_bytes.clone();
    with_trailing.extend_from_slice(b" junk");
    for payload in [
        b"{}".to_vec(),
        b"[123]".to_vec(),
        b"[[]]".to_vec(),
        b"{bad}".to_vec(),
        with_trailing,
    ] {
        let (status, body) = upload_report(&f.app, &f.operator, None, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "prowler_report_malformed", "{body}");
        seen_error_codes.insert(body["error"].as_str().unwrap().to_owned());
    }

    // 5. Empty array `[]`.
    let (status, empty_body) = upload_report(&f.app, &f.operator, None, b"[]".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{empty_body}");
    assert_eq!(empty_body["error"], "prowler_report_empty");
    seen_error_codes.insert(empty_body["error"].as_str().unwrap().to_owned());

    // 6. Non-AWS provider (`gcp`).
    let mut gcp_spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    gcp_spec.provider = "gcp";
    let (status, gcp_body) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[gcp_spec])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{gcp_body}");
    assert_eq!(gcp_body["error"], "unsupported_prowler_provider");
    assert_eq!(gcp_body["reportProvider"], "gcp");
    seen_error_codes.insert(gcp_body["error"].as_str().unwrap().to_owned());

    // 7. Non-JSON Content-Type -> 415 unsupported_media_type.
    let (status, _, plain_bytes) = send_raw(
        &f.app,
        Method::POST,
        IMPORTS,
        &f.operator,
        Some("text/plain"),
        &[],
        valid_bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let plain_body: Value = serde_json::from_slice(&plain_bytes).unwrap();
    assert_eq!(plain_body["error"], "unsupported_media_type");
    seen_error_codes.insert(plain_body["error"].as_str().unwrap().to_owned());

    // 8. Future observation timestamp -> 422 prowler_observation_in_future.
    let future_spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        now + TimeDelta::days(1),
    );
    let (status, future_body) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[future_spec])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{future_body}");
    assert_eq!(future_body["error"], "prowler_observation_in_future");
    seen_error_codes.insert(future_body["error"].as_str().unwrap().to_owned());

    // Every single error class returned a distinct error code.
    assert_eq!(seen_error_codes.len(), 8, "{seen_error_codes:?}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn enforces_aws_connector_account_and_settings_fallback_refusing_other_accounts() {
    // Part 1: Workspace WITHOUT AWS connector — requires declared Prowler settings account.
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let report_a = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    let (status, unconfigured) = upload_report(&f.app, &f.operator, None, report_a.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{unconfigured}");
    assert_eq!(unconfigured["error"], "prowler_account_not_configured");

    // Declare fallback account ACCOUNT_A in settings.
    let (status, declared) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{declared}");
    assert_eq!(declared["settings"]["expectedAccountId"], ACCOUNT_A);
    assert_eq!(declared["settings"]["accountSource"], "prowler_settings");
    assert_eq!(declared["settings"]["accountLocked"], false);

    // Wrong cloud.account.uid refused naming BOTH report and expected accounts.
    let report_other = encode_findings(&[FindingSpec::new(
        OTHER_ACCOUNT,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    let (status, mismatch) = upload_report(&f.app, &f.operator, None, report_other).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{mismatch}");
    assert_eq!(mismatch["error"], "prowler_account_mismatch");
    assert_eq!(mismatch["reportAccountId"], OTHER_ACCOUNT);
    assert_eq!(mismatch["expectedAccountId"], ACCOUNT_A);

    // Mixed cloud.account.uid across findings in one scan is also refused naming BOTH accounts.
    let mixed_first = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_default_encryption",
        "ec2",
        "us-east-1",
        observed,
    );
    let mixed_second = FindingSpec::new(
        OTHER_ACCOUNT,
        "ec2_ebs_default_encryption",
        "ec2",
        "us-east-1",
        observed,
    );
    let (status, mixed_mismatch) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[mixed_first, mixed_second]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{mixed_mismatch}");
    assert_eq!(mixed_mismatch["error"], "prowler_account_mismatch");
    assert_eq!(mixed_mismatch["reportAccountId"], OTHER_ACCOUNT);
    assert_eq!(mixed_mismatch["expectedAccountId"], ACCOUNT_A);

    // Report for ACCOUNT_A succeeds and locks the fallback account while still allowing scope edits.
    let (status, ok_import) = upload_report(&f.app, &f.operator, None, report_a).await;
    assert_eq!(status, StatusCode::CREATED, "{ok_import}");
    assert_eq!(ok_import["import"]["accountSource"], "prowler_settings");

    let (status, scope_omit) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "expectedRegions": ["us-east-1", "eu-west-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scope_omit}");
    assert_eq!(scope_omit["settings"]["accountLocked"], true);
    assert_eq!(scope_omit["settings"]["expectedAccountId"], ACCOUNT_A);

    let (status, scope_same) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scope_same}");

    let (status, locked_change) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": OTHER_ACCOUNT })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{locked_change}");
    assert_eq!(locked_change["error"], "prowler_account_locked");

    let (status, locked_clear) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": null })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{locked_clear}");
    assert_eq!(locked_clear["error"], "prowler_account_locked");

    // Part 2: Workspace WITH configured AWS connector (ACCOUNT_B) — connector governs even if disconnected.
    let f_aws = Fixture::new(Some(ACCOUNT_B)).await;
    let observed_b = f_aws.db_now().await - TimeDelta::minutes(10);

    // Seed an older different declared fallback account directly and mark AWS connector disconnected.
    sqlx::query(
        "INSERT INTO prowler_import_settings
             (workspace_id, aws_account_id, updated_by_member_id)
         VALUES ($1, $2, 'operator')",
    )
    .bind(&f_aws.workspace)
    .bind(ACCOUNT_A)
    .execute(&f_aws.pool)
    .await
    .unwrap();
    let (status, disconnected) = send_json(
        &f_aws.app,
        Method::POST,
        "/api/connectors/inventory/aws/disconnect",
        &f_aws.operator,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");

    let (status, aws_settings) =
        send_json(&f_aws.app, Method::GET, SETTINGS, &f_aws.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{aws_settings}");
    assert_eq!(aws_settings["settings"]["accountSource"], "aws_connector");
    assert_eq!(aws_settings["settings"]["expectedAccountId"], ACCOUNT_B);
    assert_eq!(
        aws_settings["settings"]["configuredAwsConnectorAccountId"],
        ACCOUNT_B
    );

    // Conflicting account in PUT settings refused; scope update without conflict succeeds.
    let (status, managed_err) = send_json(
        &f_aws.app,
        Method::PUT,
        SETTINGS,
        &f_aws.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{managed_err}");
    assert_eq!(
        managed_err["error"],
        "prowler_account_managed_by_aws_connector"
    );

    let (status, scope_ok) = send_json(
        &f_aws.app,
        Method::PUT,
        SETTINGS,
        &f_aws.operator,
        Some(json!({ "expectedServices": ["s3"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scope_ok}");

    // Report for ACCOUNT_A is refused naming both ACCOUNT_A and connector's ACCOUNT_B.
    let report_wrong_for_aws = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed_b,
    )]);
    let (status, aws_mismatch) =
        upload_report(&f_aws.app, &f_aws.operator, None, report_wrong_for_aws).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{aws_mismatch}");
    assert_eq!(aws_mismatch["error"], "prowler_account_mismatch");
    assert_eq!(aws_mismatch["reportAccountId"], ACCOUNT_A);
    assert_eq!(aws_mismatch["expectedAccountId"], ACCOUNT_B);

    // Report for connector account ACCOUNT_B succeeds even though live AWS connector is disconnected!
    let report_b = encode_findings(&[FindingSpec::new(
        ACCOUNT_B,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed_b,
    )]);
    let (status, imported_b) = upload_report(&f_aws.app, &f_aws.operator, None, report_b).await;
    assert_eq!(status, StatusCode::CREATED, "{imported_b}");
    assert_eq!(imported_b["import"]["accountSource"], "aws_connector");
    assert_eq!(imported_b["import"]["accountId"], ACCOUNT_B);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn marks_unscanned_expected_scope_not_assessed_without_adding_passing_control_evidence() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    // Three controls:
    // C1 -> global IAM root access key check (will pass)
    // C2 -> GuardDuty check (expected, ZERO findings in scan)
    // C3 -> regional EBS default encryption check (expected in us-east-1 AND eu-west-1, only us-east-1 scanned)
    let ctrl_c1 = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "c1",
        "No root access keys",
        "operator",
        Some("aws-root-no-access-keys@1"),
    )
    .await;
    let ctrl_c2 = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "c2",
        "GuardDuty threat detection",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;
    let ctrl_c3 = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "c3",
        "EBS default encryption",
        "operator",
        Some("aws-ec2-ebs-default-encryption@1"),
    )
    .await;

    // Verify catalog version filtering and verified Prowler documentation links.
    let (status, cat_551) = send_json(
        &f.app,
        Method::GET,
        &format!("{CATALOG}?version=5.51.0"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat_551}");
    assert!(
        !cat_551["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["prowlerCheckId"] == "backup_vaults_lock_enabled")
    );
    let releases = cat_551["supportedReleases"].as_array().unwrap();
    assert_eq!(releases.len(), 4);
    for release in releases {
        assert!(
            release["releaseNotesUrl"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/prowler-cloud/prowler/releases/tag/")
        );
        assert!(
            release["reportingDocsUrl"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/prowler-cloud/prowler/blob/")
        );
        assert!(
            release["mutelistDocsUrl"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/prowler-cloud/prowler/blob/")
        );
    }

    let (status, cat_552) = send_json(
        &f.app,
        Method::GET,
        &format!("{CATALOG}?version=5.52.0"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat_552}");
    assert!(
        cat_552["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["prowlerCheckId"] == "backup_vaults_lock_enabled")
    );
    assert!(
        cat_552["services"]
            .as_array()
            .unwrap()
            .iter()
            .any(|service| service == "backup")
    );

    // Save expected scope combining catalog rule IDs + regions (ap-southeast-2 unscanned) + services (kms unscanned).
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "catalogRuleIds": [
                "aws-root-no-access-keys",
                "aws-guardduty-enabled",
                "aws-ec2-ebs-default-encryption",
            ],
            "expectedRegions": ["us-east-1", "eu-west-1", "ap-southeast-2"],
            "expectedServices": ["iam", "ec2", "kms"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Before ANY scan is imported, control C2 shows synthesized `not_assessed` items and hasPassingEvidence == false.
    let (status, pre_c2) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c2}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pre_c2}");
    assert_eq!(pre_c2["summary"]["passingCount"], 0);
    assert!(pre_c2["summary"]["notAssessedCount"].as_i64().unwrap() >= 1);
    assert_eq!(pre_c2["summary"]["hasPassingEvidence"], false);
    assert!(
        pre_c2["scopeAssessments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["assessmentState"] == "not_assessed" && item["verdict"].is_null())
    );

    // Import scan:
    // - Global IAM root access key check passes in us-east-1
    // - Regional EBS encryption check passes ONLY in us-east-1 (NOT in eu-west-1 or ap-southeast-2)
    // - Another unrelated check runs in eu-west-1 (so eu-west-1 region is assessed, yet EBS@eu-west-1 is NOT!)
    // - GuardDuty has ZERO findings; ap-southeast-2 has ZERO findings; kms has ZERO findings.
    let report = encode_findings(&[
        FindingSpec::new(
            ACCOUNT_A,
            "iam_no_root_access_key",
            "iam",
            "us-east-1",
            observed,
        ),
        FindingSpec::new(
            ACCOUNT_A,
            "ec2_ebs_default_encryption",
            "ec2",
            "us-east-1",
            observed,
        ),
        FindingSpec::new(
            ACCOUNT_A,
            "rds_instance_storage_encrypted",
            "rds",
            "eu-west-1",
            observed,
        ),
    ]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");

    let assessments = imported["scopeAssessments"].as_array().unwrap();
    let find_scope = |kind: &str, key: &str| -> Value {
        assessments
            .iter()
            .find(|item| item["itemKind"] == kind && item["itemKey"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("missing scope assessment ({kind}, {key}): {assessments:?}"))
    };

    // Every expected item is either assessed with a verdict or not_assessed with null verdict.
    for item in assessments {
        let state = item["assessmentState"].as_str().unwrap();
        if state == "assessed" {
            assert!(item["verdict"].is_string(), "{item}");
        } else {
            assert_eq!(state, "not_assessed", "{item}");
            assert!(item["verdict"].is_null(), "{item}");
            assert_eq!(item["findingCount"], 0, "{item}");
        }
    }

    assert_eq!(
        find_scope("check", "iam_no_root_access_key")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("check", "iam_no_root_access_key")["verdict"],
        "passed"
    );
    assert_eq!(
        find_scope("check", "guardduty_is_enabled")["assessmentState"],
        "not_assessed"
    );
    assert!(find_scope("check", "guardduty_is_enabled")["verdict"].is_null());

    assert_eq!(
        find_scope("region", "us-east-1")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("region", "eu-west-1")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("region", "ap-southeast-2")["assessmentState"],
        "not_assessed"
    );
    assert!(find_scope("region", "ap-southeast-2")["verdict"].is_null());

    assert_eq!(find_scope("service", "iam")["assessmentState"], "assessed");
    assert_eq!(find_scope("service", "ec2")["assessmentState"], "assessed");
    assert_eq!(
        find_scope("service", "kms")["assessmentState"],
        "not_assessed"
    );
    assert!(find_scope("service", "kms")["verdict"].is_null());

    // Cross-dimension check_region: EBS passed in us-east-1, NOT assessed in eu-west-1 & ap-southeast-2.
    assert_eq!(
        find_scope("check_region", "ec2_ebs_default_encryption@us-east-1")["verdict"],
        "passed"
    );
    assert_eq!(
        find_scope("check_region", "ec2_ebs_default_encryption@eu-west-1")["assessmentState"],
        "not_assessed"
    );
    assert_eq!(
        find_scope("check_region", "ec2_ebs_default_encryption@ap-southeast-2")["assessmentState"],
        "not_assessed"
    );
    // Parent regional check MUST NOT be `passed` when any expected region was not assessed!
    assert_eq!(
        find_scope("check", "ec2_ebs_default_encryption")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("check", "ec2_ebs_default_encryption")["verdict"],
        "insufficient_evidence"
    );

    // Control C1 (global passing check) has passing evidence; C2 and C3 MUST NOT.
    let (_, c1_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c1}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(c1_view["summary"]["passingCount"], 1);
    assert_eq!(c1_view["summary"]["notAssessedCount"], 0);
    assert_eq!(c1_view["summary"]["hasPassingEvidence"], true);

    let (_, c2_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c2}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(c2_view["summary"]["passingCount"], 0);
    assert!(c2_view["summary"]["notAssessedCount"].as_i64().unwrap() >= 1);
    assert_eq!(c2_view["summary"]["hasPassingEvidence"], false);

    let (_, c3_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c3}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert!(c3_view["summary"]["notAssessedCount"].as_i64().unwrap() >= 2);
    assert_eq!(c3_view["summary"]["hasPassingEvidence"], false);

    // Verify zero passing `checks` for GuardDuty and zero `control_evidence_links` created automatically.
    let guardduty_passing_checks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM checks c
         JOIN connector_check_records r ON (r.workspace_id, r.check_id) = (c.workspace_id, c.id)
         WHERE c.workspace_id = $1 AND r.rule_id = 'aws-guardduty-enabled' AND c.status = 'passed'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let evidence_links: i64 =
        sqlx::query_scalar("SELECT count(*) FROM control_evidence_links WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(guardduty_passing_checks, 0);
    assert_eq!(evidence_links, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn imports_muted_finding_as_failed_until_covered_by_approved_check_exception() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let approver = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "approver",
        Role::Operator,
        &[],
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Scan T1 with two muted failing findings: one will have a rejected exception and one an approved exception.
    let approved_arn = format!("arn:aws:ec2:eu-west-1:{ACCOUNT_A}:volume/vol-approved");
    let rejected_arn = format!("arn:aws:ec2:eu-west-1:{ACCOUNT_A}:volume/vol-rejected");

    let mut muted_t1_approved = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::hours(2),
    );
    muted_t1_approved.resource_uid = approved_arn.clone();
    muted_t1_approved.finding_uid = "prowler-muted-approved-t1".to_owned();
    muted_t1_approved.muted = true;
    muted_t1_approved.status_code = "FAIL";

    let mut muted_t1_rejected = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::hours(2),
    );
    muted_t1_rejected.resource_uid = rejected_arn.clone();
    muted_t1_rejected.finding_uid = "prowler-muted-rejected-t1".to_owned();
    muted_t1_rejected.muted = true;
    muted_t1_rejected.status_code = "FAIL";

    let (status, scan1) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[muted_t1_approved, muted_t1_rejected]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan1}");
    assert_eq!(scan1["import"]["failedCount"], 2);
    assert_eq!(scan1["import"]["mutedCount"], 2);
    let scan1_id = scan1["import"]["id"].as_str().unwrap().to_owned();

    let read_finding_by_resource = |scan_id: String, resource: String| {
        let app = f.app.clone();
        let cookie = f.operator.clone();
        async move {
            let (status, page) = send_json(
                &app,
                Method::GET,
                &format!("{IMPORTS}/{scan_id}/findings"),
                &cookie,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{page}");
            page["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["resourceId"] == resource)
                .cloned()
                .unwrap_or_else(|| panic!("missing finding for {resource}: {page}"))
        }
    };

    let f1_app = read_finding_by_resource(scan1_id.clone(), approved_arn.clone()).await;
    let f1_rej = read_finding_by_resource(scan1_id.clone(), rejected_arn.clone()).await;
    let check_approved = f1_app["checkId"].as_str().unwrap().to_owned();
    let check_rejected = f1_rej["checkId"].as_str().unwrap().to_owned();
    assert_eq!(f1_app["reportedVerdict"], "fail");
    assert_eq!(f1_app["scannerSuppressed"], true);
    assert!(
        f1_app["suppressionNote"]
            .as_str()
            .is_some_and(|note| !note.is_empty())
    );
    assert_eq!(f1_app["exceptionActive"], false);
    assert_eq!(f1_app["effectiveVerdict"], "failed");
    assert_eq!(f1_app["countsAsFailure"], true);

    // Verify IAN-82 check detail shows failed status + both `finding` and `scanner-suppression` observations.
    let (status, check_detail) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check_approved}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_detail}");
    assert_eq!(check_detail["check"]["status"], "failed");
    let obs_ids: BTreeSet<&str> = check_detail["check"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|obs| obs["id"].as_str().unwrap())
        .collect();
    assert!(
        obs_ids.contains(format!("{check_approved}:finding").as_str()),
        "{obs_ids:?}"
    );
    assert!(
        obs_ids.contains(format!("{check_approved}:scanner-suppression").as_str()),
        "{obs_ids:?}"
    );

    // Read review digests for both muted checks.
    let (_, rev_rej) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check_rejected}/review"),
        &f.operator,
        None,
    )
    .await;
    let digest_rej = rev_rej["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, rev_app) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check_approved}/review"),
        &f.operator,
        None,
    )
    .await;
    let digest_app = rev_app["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // Pending exception MUST NOT stop muted finding from counting as failure.
    let (status, proposed_rej) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_rejected}/exceptions"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "exc-reject-1",
            "evidenceRevisionDigest": digest_rej,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Temporary exception pending review.",
            "expiresAt": (now + TimeDelta::days(30)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed_rej}");
    let exc_rej_id = proposed_rej["exception"]["id"].as_str().unwrap().to_owned();

    let pending_view = read_finding_by_resource(scan1_id.clone(), rejected_arn.clone()).await;
    assert_eq!(pending_view["exceptionActive"], false);
    assert_eq!(pending_view["effectiveVerdict"], "failed");
    assert_eq!(pending_view["countsAsFailure"], true);

    // Rejected exception MUST NOT stop muted finding from counting as failure.
    let (status, rejected) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_rejected}/exceptions/{exc_rej_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "approver",
            "requestId": "dec-reject-1",
            "evidenceRevisionDigest": digest_rej,
            "decision": "rejected",
            "reason": "Missing compensating control details.",
            "singleOperator": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    let rejected_view = read_finding_by_resource(scan1_id.clone(), rejected_arn.clone()).await;
    assert_eq!(rejected_view["exceptionActive"], false);
    assert_eq!(rejected_view["effectiveVerdict"], "failed");
    assert_eq!(rejected_view["countsAsFailure"], true);

    // Approved unexpired exception on check_approved stops muted finding from counting as failure.
    let (status, proposed_app) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_approved}/exceptions"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "exc-approve-2",
            "evidenceRevisionDigest": digest_app,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Volume encryption enforced via KMS policy during migration.",
            "expiresAt": (now + TimeDelta::days(30)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed_app}");
    let exc_app_id = proposed_app["exception"]["id"].as_str().unwrap().to_owned();
    let (status, approved) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_approved}/exceptions/{exc_app_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "approver",
            "requestId": "dec-approve-2",
            "evidenceRevisionDigest": digest_app,
            "decision": "approved",
            "reason": "Approved for migration window.",
            "singleOperator": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    let approved_view = read_finding_by_resource(scan1_id.clone(), approved_arn.clone()).await;
    assert_eq!(approved_view["exceptionActive"], true);
    assert_eq!(approved_view["effectiveVerdict"], "excepted");
    assert_eq!(approved_view["countsAsFailure"], false);

    // Place the approval timeline before scan T2 (`T1 = now - 2h`, `approved = now - 1h`,
    // `T2 = now - 15m`) so T2 is observed after `decision.decided_at` and before `expires_at`.
    let exc_app_i64 = exc_app_id.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '90 minutes'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_app_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE check_exception_decisions
         SET decided_at = statement_timestamp() - interval '60 minutes'
         WHERE workspace_id = $1 AND exception_id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_app_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // Newer scan T2 repeating BOTH muted failures:
    // - vol-approved is automatically covered via check_exception_coverage
    // - vol-rejected (whose exception was rejected) still counts as failure!
    let mut muted_t2_approved = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(15),
    );
    muted_t2_approved.resource_uid = approved_arn.clone();
    muted_t2_approved.finding_uid = "prowler-muted-approved-t2".to_owned();
    muted_t2_approved.muted = true;
    muted_t2_approved.status_code = "FAIL";

    let mut muted_t2_rejected = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(15),
    );
    muted_t2_rejected.resource_uid = rejected_arn.clone();
    muted_t2_rejected.finding_uid = "prowler-muted-rejected-t2".to_owned();
    muted_t2_rejected.muted = true;
    muted_t2_rejected.status_code = "FAIL";

    let (status, scan2) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[muted_t2_approved, muted_t2_rejected]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan2}");
    let scan2_id = scan2["import"]["id"].as_str().unwrap().to_owned();

    let f2_covered = read_finding_by_resource(scan2_id.clone(), approved_arn.clone()).await;
    assert_ne!(f2_covered["checkId"], approved_view["checkId"]);
    assert_eq!(f2_covered["scannerSuppressed"], true);
    assert_eq!(f2_covered["exceptionActive"], true);
    assert_eq!(f2_covered["effectiveVerdict"], "excepted");
    assert_eq!(f2_covered["countsAsFailure"], false);

    let f2_still_failed = read_finding_by_resource(scan2_id.clone(), rejected_arn.clone()).await;
    assert_eq!(f2_still_failed["exceptionActive"], false);
    assert_eq!(f2_still_failed["effectiveVerdict"], "failed");
    assert_eq!(f2_still_failed["countsAsFailure"], true);

    // Once the approved exception expires, BOTH T1 and T2 vol-approved findings revert to counting as failure!
    sqlx::query(
        "UPDATE check_exception_proposals
         SET expires_at = statement_timestamp() - interval '10 minutes'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_app_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    for id in [scan1_id, scan2_id] {
        let expired = read_finding_by_resource(id, approved_arn.clone()).await;
        assert_eq!(expired["exceptionActive"], false);
        assert_eq!(expired["effectiveVerdict"], "failed");
        assert_eq!(expired["countsAsFailure"], true);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn records_ian82_checks_maps_controls_via_catalog_and_requires_operator_confirmation_for_framework_tags()
 {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(20);

    // Activate SOC 2 and ISO 27001 (leave EU GDPR inactive to test 409 framework_pack_not_active).
    activate_pack(&f.app, &f.workspace, &f.operator, SOC2_PACK, "act-soc2").await;
    activate_pack(&f.app, &f.workspace, &f.operator, ISO_PACK, "act-iso").await;

    // Link #1: Control with `automatedRule` (aws-root-no-access-keys@1).
    let ctrl_auto = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-auto",
        "Root access key automated rule control",
        "operator",
        Some("aws-root-no-access-keys@1"),
    )
    .await;

    // Link #2: Adopted starter control (`logging-and-monitoring` -> aws-guardduty-enabled@1, ...).
    let library_version = crate::control_register::starter_controls::library::require_valid()
        .unwrap()
        .version;
    let (status, adopted) = send_json(
        &f.app,
        Method::POST,
        "/api/starter-controls/adoptions",
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "adopt-logging",
            "libraryVersion": library_version,
            "packs": [{ "framework": "aicpa-soc2-security", "edition": "2017" }],
            "entryIds": ["logging-and-monitoring"],
            "shownEntryIds": ["logging-and-monitoring"],
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let ctrl_adopted = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Link #3: Control with active `control_evidence_items` (`rule: aws-kms-keys-not-public@1`).
    let ctrl_item = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-item",
        "KMS evidence item control",
        "operator",
        None,
    )
    .await;
    let (status, item_resp) = send_json(
        &f.app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_item}/evidence-items"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "item-kms",
            "name": "KMS key policy automated test",
            "description": "Verifies KMS keys are not publicly accessible.",
            "type": "automated",
            "cadence": "continuous",
            "interval": null,
            "providingRole": "Security",
            "need": "suggested",
            "requiredWhen": null,
            "rule": "aws-kms-keys-not-public@1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");

    // Separate target control with zero mappings for testing explicit framework tag confirmation.
    let ctrl_target = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-target",
        "Framework tag target control",
        "operator",
        None,
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Build findings:
    // - IAM root access key finding with SOC2, ISO27001-2022, ISO27001-2013 (legacy unmatched code -> dropped at parse time),
    //   GDPR, and CIS-3.0 (ignored)
    // - TWO findings on the SAME GuardDuty detector ARN in one scan -> must produce TWO distinct IAN-82 check IDs
    // - KMS finding (maps to ctrl_item)
    // - Unmapped >120-char custom Prowler check ID -> rule_id <= 126, rule_version <= 128
    let mut iam_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        observed,
    );
    iam_spec.compliance = Some(json!({
        "SOC2": ["cc_6_1"],
        "ISO27001-2022": ["A.8.24"],
        "ISO27001-2013": ["A.10.1.A"],
        "GDPR": ["article_32"],
        "CIS-3.0": ["2.1.4"],
    }));

    let mut gd_one = FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        observed,
    );
    gd_one.resource_uid = format!("arn:aws:guardduty:us-east-1:{ACCOUNT_A}:detector/main");
    gd_one.finding_uid = "prowler-gd-finding-1".to_owned();

    let mut gd_two = FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        observed,
    );
    gd_two.resource_uid = format!("arn:aws:guardduty:us-east-1:{ACCOUNT_A}:detector/main");
    gd_two.finding_uid = "prowler-gd-finding-2".to_owned();
    gd_two.status_code = "FAIL";

    let kms_spec = FindingSpec::new(
        ACCOUNT_A,
        "kms_key_not_publicly_accessible",
        "kms",
        "eu-west-1",
        observed,
    );

    let long_check_id = format!("custom_{}", "a".repeat(121));
    assert_eq!(long_check_id.len(), 128);
    let long_spec = FindingSpec::new(ACCOUNT_A, &long_check_id, "ec2", "us-east-1", observed);

    let mappings_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let refs_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_framework_references WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[iam_spec, gd_one, gd_two, kms_spec, long_spec]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();
    assert_eq!(imported["import"]["findingCount"], 5);
    assert_eq!(imported["frameworkSuggestions"]["total"], 3);
    assert_eq!(imported["frameworkSuggestions"]["pending"], 3);

    // Importing MUST create ZERO framework requirement mappings or legacy references on its own!
    let mappings_after_import: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let refs_after_import: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_framework_references WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(mappings_after_import, mappings_before);
    assert_eq!(refs_after_import, refs_before);

    // All 3 live control mapping links resolve their Prowler findings.
    for (ctrl_id, expected_min) in [(&ctrl_auto, 1_usize), (&ctrl_adopted, 2), (&ctrl_item, 1)] {
        let (status, view) = send_json(
            &f.app,
            Method::GET,
            &format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert!(
            view["findings"].as_array().unwrap().len() >= expected_min,
            "{view}"
        );
    }

    // Two findings on the same GuardDuty detector ARN produced two distinct check IDs, and long check rule_version <= 128.
    let (_, scan_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let finding_rows = scan_findings["findings"].as_array().unwrap();
    let check_ids: BTreeSet<&str> = finding_rows
        .iter()
        .map(|row| row["checkId"].as_str().unwrap())
        .collect();
    assert_eq!(check_ids.len(), 5);
    let max_rule_version_len: i32 = sqlx::query_scalar(
        "SELECT max(length(rule_version)) FROM connector_check_records WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(max_rule_version_len <= 128);

    // List framework suggestions: SOC2, ISO27001-2022, GDPR present; ISO27001-2013 and CIS-3.0 dropped at parse time.
    let (status, sugg_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sugg_page}");
    let suggestions = sugg_page["suggestions"].as_array().unwrap();
    assert_eq!(suggestions.len(), 3, "{suggestions:?}");
    assert!(
        !suggestions
            .iter()
            .any(|row| row["sourceFrameworkKey"] == "CIS-3.0")
    );
    assert!(
        !suggestions
            .iter()
            .any(|row| row["sourceFrameworkKey"] == "ISO27001-2013")
    );

    let find_suggestion = |key: &str| -> Value {
        suggestions
            .iter()
            .find(|row| row["sourceFrameworkKey"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("missing suggestion for {key}: {suggestions:?}"))
    };
    let soc2_sugg = find_suggestion("SOC2");
    let iso2022_sugg = find_suggestion("ISO27001-2022");
    let gdpr_sugg = find_suggestion("GDPR");
    assert_eq!(soc2_sugg["suggestedRequirementIdentifier"], "CC6.1");
    assert_eq!(
        soc2_sugg["prowlerCheckIds"],
        json!(["iam_no_root_access_key"])
    );
    assert_eq!(iso2022_sugg["suggestedRequirementIdentifier"], "A.8.24");
    assert_eq!(gdpr_sugg["suggestedRequirementIdentifier"], "ART-32");

    // Stale expectedRevision returns 409 revision_changed.
    let soc2_id = soc2_sugg["id"].as_str().unwrap();
    let soc2_decision_path =
        format!("{IMPORTS}/{scan_id}/framework-suggestions/{soc2_id}/decision");
    let (status, stale) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "stale-rev",
            "decision": "confirm",
            "controlId": ctrl_target,
            "expectedRevision": 99,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // Confirm SOC2 suggestion -> creates mapping AND legacy reference; exact retry returns 200; conflict returns 409.
    let confirm_soc2 = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "confirm-soc2",
        "decision": "confirm",
        "controlId": ctrl_target,
        "expectedRevision": 1,
    });
    let (status, confirmed) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_soc2.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["suggestion"]["status"], "confirmed");
    assert_eq!(confirmed["suggestion"]["confirmedControlId"], ctrl_target);
    assert_eq!(
        confirmed["suggestion"]["prowlerCheckIds"],
        json!(["iam_no_root_access_key"])
    );

    let (status, retry_confirmed) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_soc2),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retry_confirmed}");

    let (status, conflicting) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "dismiss-after-confirm",
            "decision": "dismiss",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflicting}");
    assert_eq!(conflicting["error"], "suggestion_already_decided");

    let target_control_i64 = ctrl_target.parse::<i64>().unwrap();
    let target_mappings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings
         WHERE workspace_id = $1 AND control_id = $2",
    )
    .bind(&f.workspace)
    .bind(target_control_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let target_refs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_framework_references
         WHERE workspace_id = $1 AND control_id = $2 AND reference_code = 'CC6.1'",
    )
    .bind(&f.workspace)
    .bind(target_control_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(target_mappings, 1);
    assert_eq!(target_refs, 1);

    // ISO27001-2022 suggestion: explicit ISO 2022 target confirmation succeeds with 200 OK.
    let iso2022_id = iso2022_sugg["id"].as_str().unwrap();
    let iso2022_path = format!("{IMPORTS}/{scan_id}/framework-suggestions/{iso2022_id}/decision");
    let (status, iso_confirmed) = send_json(
        &f.app,
        Method::POST,
        &iso2022_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "iso-with-override",
            "decision": "confirm",
            "controlId": ctrl_target,
            "expectedRevision": 1,
            "packOrigin": "shipped",
            "packFramework": "iso-iec-27001",
            "packEdition": "2022",
            "requirementIdentifier": "A.8.24",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{iso_confirmed}");
    assert_eq!(iso_confirmed["suggestion"]["status"], "confirmed");

    // GDPR suggestion against inactive EU GDPR pack -> 409 framework_pack_not_active; dismissing succeeds with 0 new mappings.
    let gdpr_id = gdpr_sugg["id"].as_str().unwrap();
    let gdpr_path = format!("{IMPORTS}/{scan_id}/framework-suggestions/{gdpr_id}/decision");
    let (status, inactive) = send_json(
        &f.app,
        Method::POST,
        &gdpr_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "gdpr-inactive",
            "decision": "confirm",
            "controlId": ctrl_target,
            "expectedRevision": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{inactive}");
    assert_eq!(inactive["error"], "framework_pack_not_active");

    let (status, dismissed) = send_json(
        &f.app,
        Method::POST,
        &gdpr_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "gdpr-dismiss",
            "decision": "dismiss",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dismissed}");
    assert_eq!(dismissed["suggestion"]["status"], "dismissed");

    let final_target_mappings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings
         WHERE workspace_id = $1 AND control_id = $2",
    )
    .bind(&f.workspace)
    .bind(target_control_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(final_target_mappings, 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn deduplicates_byte_identical_reimports_and_supersedes_by_observation_time_preserving_history()
 {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;

    let iam_control = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-iam-history",
        "IAM history control",
        "operator",
        Some("aws-root-no-access-keys@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["iam_no_root_access_key"],
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let snapshot_counts = || {
        let pool = f.pool.clone();
        let workspace = f.workspace.clone();
        async move {
            let mut counts = BTreeMap::new();
            for table in [
                "prowler_scan_imports",
                "prowler_scan_findings",
                "prowler_scan_scope_assessments",
                "prowler_framework_tag_suggestions",
                "checks",
                "observations",
                "connector_check_records",
                "access_events",
            ] {
                let sql = format!("SELECT count(*) FROM {table} WHERE workspace_id = $1");
                let n: i64 = sqlx::query_scalar(&sql)
                    .bind(&workspace)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                counts.insert(table, n);
            }
            counts
        }
    };

    // Scan T1 (FAIL at now - 2h).
    let mut t1_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        now - TimeDelta::hours(2),
    );
    t1_spec.status_code = "FAIL";
    t1_spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let bytes_t1 = encode_findings(&[t1_spec]);

    let (status, first) = upload_report(&f.app, &f.operator, None, bytes_t1.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["deduplicated"], false);
    let scan_t1_id = first["import"]["id"].as_str().unwrap().to_owned();

    let counts_after_t1 = snapshot_counts().await;

    // Byte-identical re-import returns 200 OK deduplicated=true and creates ZERO rows in ANY table!
    let (status, second) = upload_report(&f.app, &f.operator, None, bytes_t1).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["deduplicated"], true);
    assert_eq!(second["import"]["id"], scan_t1_id);
    assert_eq!(snapshot_counts().await, counts_after_t1);

    // Concurrent duplicate upload of newer scan T2 (PASS at now - 30m): exactly one 201 and one 200 deduplicated.
    let t2_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        now - TimeDelta::minutes(30),
    );
    let bytes_t2 = encode_findings(&[t2_spec]);
    let (left, right) = tokio::join!(
        upload_report(&f.app, &f.operator, None, bytes_t2.clone()),
        upload_report(&f.app, &f.operator, None, bytes_t2),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    let created_t2 = if left.0 == StatusCode::CREATED {
        &left.1
    } else {
        &right.1
    };
    let dedup_t2 = if left.0 == StatusCode::OK {
        &left.1
    } else {
        &right.1
    };
    assert_eq!(created_t2["deduplicated"], false);
    assert_eq!(dedup_t2["deduplicated"], true);
    let scan_t2_id = created_t2["import"]["id"].as_str().unwrap().to_owned();
    assert_eq!(dedup_t2["import"]["id"], scan_t2_id);

    // T2 supersedes T1 without deleting T1 history.
    let (status, list_after_t2) = send_json(&f.app, Method::GET, IMPORTS, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{list_after_t2}");
    let scans = list_after_t2["imports"].as_array().unwrap();
    assert_eq!(scans.len(), 2);
    assert_eq!(scans[0]["id"], scan_t2_id);
    assert_eq!(scans[0]["isLatestByObservationTime"], true);
    assert!(scans[0]["supersededByScanId"].is_null());
    assert_eq!(scans[1]["id"], scan_t1_id);
    assert_eq!(scans[1]["isLatestByObservationTime"], false);
    assert_eq!(scans[1]["supersededByScanId"], scan_t2_id);

    // Control view defaults to current non-superseded finding (T2 PASS); includeSuperseded=true keeps T1 FAIL.
    let (_, current_ctrl) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(current_ctrl["findings"].as_array().unwrap().len(), 1);
    assert_eq!(current_ctrl["findings"][0]["scanId"], scan_t2_id);
    assert_eq!(current_ctrl["findings"][0]["reportedVerdict"], "pass");
    assert_eq!(current_ctrl["findings"][0]["superseded"], false);
    assert_eq!(current_ctrl["summary"]["hasPassingEvidence"], true);

    let (_, history_ctrl) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings?includeSuperseded=true"),
        &f.operator,
        None,
    )
    .await;
    let history_rows = history_ctrl["findings"].as_array().unwrap();
    assert_eq!(history_rows.len(), 2);
    assert_eq!(history_rows[0]["scanId"], scan_t2_id);
    assert_eq!(history_rows[1]["scanId"], scan_t1_id);
    assert_eq!(history_rows[1]["superseded"], true);
    assert_eq!(history_rows[1]["supersededByScanId"], scan_t2_id);

    // Older backfill scan T0 (FAIL at now - 5h) is preserved in history and does NOT supersede T2 or T1!
    let mut t0_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        now - TimeDelta::hours(5),
    );
    t0_spec.status_code = "FAIL";
    let (status, backfill) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t0_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{backfill}");
    let scan_t0_id = backfill["import"]["id"].as_str().unwrap().to_owned();
    assert_eq!(backfill["import"]["isLatestByObservationTime"], false);
    assert_eq!(backfill["import"]["supersededByScanId"], scan_t2_id);

    let (_, ctrl_after_backfill) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(ctrl_after_backfill["findings"].as_array().unwrap().len(), 1);
    assert_eq!(ctrl_after_backfill["findings"][0]["scanId"], scan_t2_id);
    assert_eq!(ctrl_after_backfill["summary"]["hasPassingEvidence"], true);

    let (_, list_all) = send_json(&f.app, Method::GET, IMPORTS, &f.operator, None).await;
    let ordered_ids: Vec<&str> = list_all["imports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ordered_ids, vec![scan_t2_id, scan_t1_id, scan_t0_id]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn keeps_native_aws_test_catalog_overview_and_remediation_disconnect_isolated() {
    let f = Fixture::new(Some(ACCOUNT_A)).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    // Import multiple Prowler findings mapped to native AWS rules (including a failed IAM root access key finding).
    let mut failed_iam = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        observed,
    );
    failed_iam.status_code = "FAIL";
    let pass_ebs = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_default_encryption",
        "ec2",
        "eu-west-1",
        observed,
    );
    let pass_rds = FindingSpec::new(
        ACCOUNT_A,
        "rds_instance_storage_encrypted",
        "rds",
        "ap-southeast-2",
        observed,
    );
    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[failed_iam, pass_ebs, pass_rds]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    // 1. Native AWS test_catalog stays unrun (`never_run`) and shows zero `prowler:` targets.
    let (status, catalog_list) =
        send_json(&f.app, Method::GET, "/api/test-catalog", &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{catalog_list}");
    let iam_rule = catalog_list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == "aws-root-no-access-keys")
        .unwrap();
    assert_eq!(iam_rule["state"], "never_run", "{iam_rule}");
    assert!(
        !catalog_list.to_string().contains("prowler:"),
        "native catalog must not leak prowler targets"
    );

    let (status, rule_detail) = send_json(
        &f.app,
        Method::GET,
        "/api/test-catalog/aws-root-no-access-keys",
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rule_detail}");
    assert_eq!(rule_detail["entry"]["state"], "never_run", "{rule_detail}");
    assert_eq!(rule_detail["runs"].as_array().unwrap().len(), 0);

    // 2. Workspace overview counts Prowler checks in total/passed/failed, but repositoryCount stays 0!
    let (status, overview) =
        send_json(&f.app, Method::GET, "/api/overview", &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["total"], 3);
    assert_eq!(overview["passed"], 2);
    assert_eq!(overview["failed"], 1);
    assert_eq!(overview["repositoryCount"], 0);

    // 3. Open a remediation task on the failed Prowler check, disconnect live AWS connector,
    //    and confirm the Prowler remediation task is NOT marked disconnected and CANNOT close without proof.
    let (_, findings_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings?verdict=fail"),
        &f.operator,
        None,
    )
    .await;
    let failed_check_id = findings_page["findings"][0]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, task) = send_json(
        &f.app,
        Method::POST,
        "/api/remediations",
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "rem-prowler-1",
            "sourceKind": "connector_check",
            "sourceId": failed_check_id,
            "ownerMemberId": "operator",
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let task_id = task["id"].as_str().unwrap().to_owned();

    let (status, _) = send_json(
        &f.app,
        Method::POST,
        "/api/connectors/inventory/aws/disconnect",
        &f.operator,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, read_task) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/remediations/{task_id}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read_task}");
    assert_eq!(read_task["connectorDisconnected"], false);
    assert!(read_task["connectorDisconnectedAt"].is_null());

    let (status, close_refused) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/remediations/{task_id}/close"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "note": "Attempting close without proof after live AWS disconnect.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{close_refused}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn enforces_role_and_cross_workspace_boundaries() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    // Sign in a Reviewer, a ControlOwner, and an operator in a completely separate workspace.
    let reviewer = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "reviewer",
        Role::Reviewer,
        &[],
    )
    .await;
    let control_owner = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let other_workspace = access::random_token().unwrap();
    let foreign = sign_in_as(
        &f.pool,
        &f.app,
        &other_workspace,
        "operator",
        Role::Operator,
        &[],
    )
    .await;

    // Seed workspace A with settings, a control owned by `owner`, and an imported scan with a suggestion.
    let ctrl_id = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-role",
        "Role test control",
        "owner",
        Some("aws-root-no-access-keys@1"),
    )
    .await;
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        observed,
    );
    spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let report = encode_findings(&[spec]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let (_, findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let finding_id = findings["findings"][0]["id"].as_str().unwrap().to_owned();
    let (_, suggestions) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    let suggestion_id = suggestions["suggestions"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Reviewer is refused (403 role_not_allowed) on import, settings, decision, and reads.
    let (status, rev_upload) = upload_report(&f.app, &reviewer, None, report.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{rev_upload}");
    assert_eq!(rev_upload["error"], "role_not_allowed");
    for (method, path, body) in [
        (Method::GET, SETTINGS.to_owned(), None),
        (
            Method::PUT,
            SETTINGS.to_owned(),
            Some(json!({ "awsAccountId": ACCOUNT_A })),
        ),
        (Method::GET, IMPORTS.to_owned(), None),
        (Method::GET, format!("{IMPORTS}/{scan_id}"), None),
        (Method::GET, format!("{IMPORTS}/{scan_id}/findings"), None),
        (
            Method::POST,
            format!("{IMPORTS}/{scan_id}/framework-suggestions/{suggestion_id}/decision"),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "reviewer",
                "requestId": "rev-dec",
                "decision": "dismiss",
            })),
        ),
        (
            Method::GET,
            format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            None,
        ),
    ] {
        let (status, body) = send_json(&f.app, method, &path, &reviewer, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{path}: {body}");
    }

    // 2. ControlOwner cannot import or change settings (403), CAN read control findings, receipt, and source (200).
    let (status, owner_upload) = upload_report(&f.app, &control_owner, None, report.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{owner_upload}");
    assert_eq!(owner_upload["error"], "role_not_allowed");
    let (status, owner_put) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &control_owner,
        Some(json!({ "expectedRegions": ["us-east-1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{owner_put}");
    assert_eq!(owner_put["error"], "role_not_allowed");

    let (status, owner_ctrl) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
        &control_owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_ctrl}");
    assert_eq!(owner_ctrl["findings"].as_array().unwrap().len(), 1);

    let (status, owner_receipt) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings/{finding_id}/verification"),
        &control_owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_receipt}");

    let (status, _, owner_source) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/source"),
        &control_owner,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner_source, report);

    // 3. Cross-workspace operator sees nothing on list and byte-identical 404 on every direct read/write.
    let (status, foreign_list) = send_json(&f.app, Method::GET, IMPORTS, &foreign, None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_list}");
    assert_eq!(foreign_list["imports"], json!([]));

    let (missing_status, _, missing_bytes) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/999999999"),
        &foreign,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);

    for (method, path, body) in [
        (Method::GET, format!("{IMPORTS}/{scan_id}"), Vec::new()),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/findings"),
            Vec::new(),
        ),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/findings/{finding_id}/verification"),
            Vec::new(),
        ),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/source"),
            Vec::new(),
        ),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/framework-suggestions"),
            Vec::new(),
        ),
        (
            Method::POST,
            format!("{IMPORTS}/{scan_id}/framework-suggestions/{suggestion_id}/decision"),
            serde_json::to_vec(&json!({
                "workspaceId": other_workspace,
                "memberId": "operator",
                "requestId": "foreign-dec",
                "decision": "dismiss",
            }))
            .unwrap(),
        ),
        (
            Method::GET,
            format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            Vec::new(),
        ),
    ] {
        let ct = if body.is_empty() {
            None
        } else {
            Some("application/json")
        };
        let (status, _, bytes) = send_raw(&f.app, method, &path, &foreign, ct, &[], body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(
            bytes, missing_bytes,
            "{path} must return byte-identical 404 body to missing record"
        );
    }

    // 4. Legacy IAN-53 control prowler-evidence endpoint remains unaffected.
    let legacy_app = f.app.clone().layer(Extension(ImportScope {
        workspace: f.workspace.clone(),
        account_id: ACCOUNT_A.into(),
    }));
    let (status, legacy_list) = send_json(
        &legacy_app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_id}/prowler-evidence"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_list}");
    assert_eq!(legacy_list["configuredAccountId"], ACCOUNT_A);
    assert_eq!(legacy_list["evidence"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn keeps_expected_regions_and_post_scan_scope_updates_blocking_control_pass() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    let ctrl_ebs = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f2-ebs",
        "EBS encryption across expected regions",
        "operator",
        Some("aws-ec2-ebs-default-encryption@1"),
    )
    .await;
    let ctrl_rds = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f2-rds",
        "RDS encryption across expected regions",
        "operator",
        Some("aws-rds-encrypted@1"),
    )
    .await;

    // F4: Synthetic non-AWS region shape like `aa-a-0` is refused on settings update.
    let (status, bad_region) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedRegions": ["aa-a-0"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_region}");
    assert_eq!(bad_region["error"], "invalid_request");

    // F2A: expectedRegions configured WITHOUT expectedChecks; scan only covers us-east-1.
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": [],
            "expectedRegions": ["us-east-1", "eu-west-1"],
            "expectedServices": ["ec2"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let scan1_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_default_encryption",
        "ec2",
        "us-east-1",
        observed,
    )]);
    let (status, scan1) = upload_report(&f.app, &f.operator, None, scan1_bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{scan1}");

    let (status, ebs_f2a) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_ebs}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ebs_f2a}");
    assert!(
        ebs_f2a["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
        "{ebs_f2a}"
    );
    assert_eq!(ebs_f2a["summary"]["hasPassingEvidence"], false, "{ebs_f2a}");

    // F2B: Expanding expectedChecks and expectedRegions AFTER Scan 1 immediately blocks pass
    // on both already-scanned and newly-expected controls before Scan 2 is uploaded.
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "expectedChecks": [
                "ec2_ebs_default_encryption",
                "rds_instance_storage_encrypted",
            ],
            "expectedRegions": ["us-east-1", "eu-west-1", "ap-southeast-2"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for ctrl_id in [&ctrl_ebs, &ctrl_rds] {
        let (status, view) = send_json(
            &f.app,
            Method::GET,
            &format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert!(
            view["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
            "{view}"
        );
        assert_eq!(view["summary"]["hasPassingEvidence"], false, "{view}");
    }

    // F5: Importing with aws_connector::Config, then removing aws_connector::Config allows
    // declaring the SAME account ID while refusing any different account ID.
    let f_conn = Fixture::new(Some(ACCOUNT_B)).await;
    let observed_b = f_conn.db_now().await - TimeDelta::minutes(10);
    let (status, imported_b) = upload_report(
        &f_conn.app,
        &f_conn.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_b,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported_b}");
    assert_eq!(imported_b["import"]["accountSource"], "aws_connector");

    let app_without_aws = crate::app(
        AppState {
            pool: f_conn.pool.clone(),
            evidence_store: Some(EvidenceStore::open(f_conn._root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let (status, wrong_decl) = send_json(
        &app_without_aws,
        Method::PUT,
        SETTINGS,
        &f_conn.operator,
        Some(json!({ "awsAccountId": OTHER_ACCOUNT })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{wrong_decl}");
    assert_eq!(wrong_decl["error"], "prowler_account_locked");

    let (status, same_decl) = send_json(
        &app_without_aws,
        Method::PUT,
        SETTINGS,
        &f_conn.operator,
        Some(json!({ "awsAccountId": ACCOUNT_B })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{same_decl}");
    assert_eq!(same_decl["settings"]["expectedAccountId"], ACCOUNT_B);
    assert_eq!(same_decl["settings"]["accountSource"], "prowler_settings");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handles_two_scan_pass_then_not_assessed_and_multi_check_catalog_rule() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;

    let ctrl_gd = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f3-gd",
        "GuardDuty monitoring",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;
    let ctrl_mfa = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f3-mfa",
        "Root MFA enforcement",
        "operator",
        Some("aws-root-mfa@1"),
    )
    .await;
    let ctrl_lock = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f3-lock",
        "Backup vault lock immutability",
        "operator",
        Some("aws-backup-vault-lock-immutability@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["guardduty_is_enabled", "backup_vaults_lock_enabled"],
            "catalogRuleIds": ["aws-root-mfa"],
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Scan T1 (5.53.0 at now - 2h): GuardDuty PASS in us-east-1.
    let t1_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        now - TimeDelta::hours(2),
    )]);
    let (status, t1) = upload_report(&f.app, &f.operator, None, t1_bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{t1}");
    let t1_id = t1["import"]["id"].as_str().unwrap().to_owned();

    // Scan T2 (5.51.0 at now - 10m):
    // - 0 findings for guardduty_is_enabled (now not_assessed!)
    // - Only iam_root_mfa_enabled PASS (omits iam_root_hardware_mfa_enabled from aws-root-mfa)
    // - 5.51.0 omits version-gated backup_vaults_lock_enabled (min 5.52.0)
    let mut root_mfa_551 = FindingSpec::new(
        ACCOUNT_A,
        "iam_root_mfa_enabled",
        "iam",
        "us-east-1",
        now - TimeDelta::minutes(10),
    );
    root_mfa_551.version = "5.51.0";
    let (status, t2) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[root_mfa_551])).await;
    assert_eq!(status, StatusCode::CREATED, "{t2}");

    // F3: GuardDuty default control view has passingCount == 0, notAssessedCount >= 1,
    // hasPassingEvidence == false, while T1's finding stays preserved under includeSuperseded=true.
    let (status, gd_current) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_gd}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gd_current}");
    assert_eq!(gd_current["summary"]["passingCount"], 0, "{gd_current}");
    assert!(
        gd_current["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
        "{gd_current}"
    );
    assert_eq!(
        gd_current["summary"]["hasPassingEvidence"], false,
        "{gd_current}"
    );
    assert_eq!(
        gd_current["findings"].as_array().unwrap().len(),
        0,
        "{gd_current}"
    );

    let (status, gd_history) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_gd}/prowler-findings?includeSuperseded=true"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gd_history}");
    let history_rows = gd_history["findings"].as_array().unwrap();
    assert_eq!(history_rows.len(), 1, "{gd_history}");
    assert_eq!(history_rows[0]["scanId"], t1_id);

    // Multi-check catalog rule (`aws-root-mfa`): hardware MFA check is not_assessed -> no pass!
    let (status, mfa_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_mfa}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mfa_view}");
    assert!(
        mfa_view["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
        "{mfa_view}"
    );
    assert_eq!(
        mfa_view["summary"]["hasPassingEvidence"], false,
        "{mfa_view}"
    );
    assert!(
        mfa_view["scopeAssessments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["itemKind"] == "check"
                    && row["itemKey"] == "iam_root_hardware_mfa_enabled"
                    && row["assessmentState"] == "not_assessed"
            }),
        "{mfa_view}"
    );

    // Version-gated check (`backup_vaults_lock_enabled` with 5.51.0 scan) -> not_assessed on the scan,
    // while `ctrl_lock` (`aws-backup-vault-lock-immutability@1`) stays unlinked from the weaker check.
    assert!(
        t2["scopeAssessments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["itemKind"] == "check"
                    && row["itemKey"] == "backup_vaults_lock_enabled"
                    && row["catalogRuleId"].is_null()
                    && row["assessmentState"] == "not_assessed"
            }),
        "{t2}"
    );
    let (status, lock_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_lock}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{lock_view}");
    assert_eq!(lock_view["findings"].as_array().unwrap().len(), 0);
    assert_eq!(
        lock_view["summary"]["hasPassingEvidence"], false,
        "{lock_view}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn resets_exception_coverage_after_unmuted_pass_and_enforces_muted_variants() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let approver = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "approver",
        Role::Operator,
        &[],
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let resource_arn = format!("arn:aws:ec2:eu-west-1:{ACCOUNT_A}:volume/vol-reset");

    // T1 (now - 3h): muted FAIL -> propose & approve exception, then backdate approval to now - 2h.
    let mut t1_spec = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::hours(3),
    );
    t1_spec.resource_uid = resource_arn.clone();
    t1_spec.finding_uid = "prowler-reset-t1".to_owned();
    t1_spec.muted = true;
    t1_spec.status_code = "FAIL";
    let (status, scan1) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t1_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{scan1}");
    let scan1_id = scan1["import"]["id"].as_str().unwrap().to_owned();

    let (_, s1_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan1_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let check1 = s1_findings["findings"][0]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, rev) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check1}/review"),
        &f.operator,
        None,
    )
    .await;
    let digest = rev["evidenceRevisionDigest"].as_str().unwrap().to_owned();

    let (status, proposed) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check1}/exceptions"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "exc-reset-1",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Exception before remediation pass.",
            "expiresAt": (now + TimeDelta::days(30)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exc_id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, approved) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check1}/exceptions/{exc_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "approver",
            "requestId": "dec-reset-1",
            "evidenceRevisionDigest": digest,
            "decision": "approved",
            "reason": "Approved prior to fix.",
            "singleOperator": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    let exc_i64 = exc_id.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '150 minutes'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE check_exception_decisions
         SET decided_at = statement_timestamp() - interval '120 minutes'
         WHERE workspace_id = $1 AND exception_id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // T2 (now - 60m): unmuted PASS clears the exception coverage chain.
    let mut t2_spec = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(60),
    );
    t2_spec.resource_uid = resource_arn.clone();
    t2_spec.finding_uid = "prowler-reset-t2".to_owned();
    t2_spec.muted = false;
    t2_spec.status_code = "PASS";
    let (status, scan2) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t2_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{scan2}");

    // T3 (now - 15m): recurring muted FAIL MUST NOT be auto-covered after the T2 PASS!
    let mut t3_spec = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(15),
    );
    t3_spec.resource_uid = resource_arn;
    t3_spec.finding_uid = "prowler-reset-t3".to_owned();
    t3_spec.muted = true;
    t3_spec.status_code = "FAIL";
    let (status, scan3) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t3_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{scan3}");
    let scan3_id = scan3["import"]["id"].as_str().unwrap().to_owned();

    let (_, s3_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan3_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let f3 = &s3_findings["findings"][0];
    assert_eq!(f3["scannerSuppressed"], true, "{f3}");
    assert_eq!(f3["exceptionActive"], false, "{f3}");
    assert_eq!(f3["effectiveVerdict"], "failed", "{f3}");
    assert_eq!(f3["countsAsFailure"], true, "{f3}");

    // Muted PASS, MANUAL, FAIL, and MUTED (`status_id == 3`) persist with their underlying
    // verdicts (migration 0166) and deterministic suppression notes.
    let mut variants = Vec::new();
    for (idx, code) in ["PASS", "MANUAL", "FAIL", "MUTED"].into_iter().enumerate() {
        let mut spec = FindingSpec::new(
            ACCOUNT_A,
            "guardduty_is_enabled",
            "guardduty",
            "us-east-1",
            now - TimeDelta::minutes(5),
        );
        spec.version = "5.54.0";
        spec.resource_uid = format!("arn:aws:guardduty:us-east-1:{ACCOUNT_A}:detector/muted-{idx}");
        spec.finding_uid = format!("prowler-muted-variant-{code}");
        spec.muted = true;
        spec.status_code = code;
        variants.push(spec);
    }
    let variant_bytes = encode_findings(&variants);
    let (status, variant_scan) =
        upload_report(&f.app, &f.operator, None, variant_bytes.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{variant_scan}");
    assert_eq!(variant_scan["import"]["findingCount"], 4);
    assert_eq!(variant_scan["import"]["passedCount"], 1);
    assert_eq!(variant_scan["import"]["failedCount"], 2);
    assert_eq!(variant_scan["import"]["insufficientEvidenceCount"], 1);
    assert_eq!(variant_scan["import"]["mutedCount"], 4);
    let variant_scan_id = variant_scan["import"]["id"].as_str().unwrap().to_owned();

    let (_, variant_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{variant_scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let rows = variant_page["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 4);

    let expected_variants = [
        ("PASS", "pass", "passed", false, "passed"),
        (
            "MANUAL",
            "insufficient_evidence",
            "insufficient_evidence",
            false,
            "insufficient_evidence",
        ),
        ("FAIL", "fail", "failed", true, "failed"),
        ("MUTED", "fail", "failed", true, "failed"),
    ];
    for (raw_code, reported, effective, counts_as_failure, check_status) in expected_variants {
        let row = rows
            .iter()
            .find(|item| item["rawStatusCode"] == raw_code)
            .unwrap_or_else(|| panic!("missing muted variant {raw_code}: {rows:?}"));
        assert_eq!(row["reportedVerdict"], reported, "{row}");
        assert_eq!(row["effectiveVerdict"], effective, "{row}");
        assert_eq!(row["countsAsFailure"], counts_as_failure, "{row}");
        assert_eq!(row["scannerSuppressed"], true, "{row}");
        assert!(
            row["suppressionNote"]
                .as_str()
                .is_some_and(|note| note.contains(raw_code)),
            "{row}"
        );

        let check_id = row["checkId"].as_str().unwrap();
        let (status, check_detail) = send_json(
            &f.app,
            Method::GET,
            &format!("/api/checks/{check_id}"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check_detail}");
        assert_eq!(
            check_detail["check"]["status"], check_status,
            "{check_detail}"
        );

        let finding_id = row["id"].as_str().unwrap();
        let (status, receipt) = send_json(
            &f.app,
            Method::GET,
            &format!("{IMPORTS}/{variant_scan_id}/findings/{finding_id}/verification"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{receipt}");
        let receipt_bytes = serde_json::to_vec(&receipt).unwrap();
        let verified = legacy_offline::verify_json(
            Cursor::new(receipt_bytes.as_slice()),
            Cursor::new(variant_bytes.as_slice()),
        )
        .unwrap();
        assert_eq!(verified["sourceVerified"], true);
        assert_eq!(verified["rawStatusCode"], raw_code);
        assert_eq!(verified["scannerSuppressed"], true);
        assert_eq!(verified["reportedVerdict"], reported);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn allows_cross_workspace_identical_report_imports_and_hardens_boundaries() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    let ctrl_id = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-bounds",
        "Boundary check control",
        "operator",
        None,
    )
    .await;
    activate_pack(&f.app, &f.workspace, &f.operator, SOC2_PACK, "act-soc2-b").await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Exact MAX_OBJECT_BYTES (8,388,608 bytes) upload succeeds with 201 Created.
    let mut exact_spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    exact_spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let mut exact_bytes = encode_findings(&[exact_spec]);
    assert!(exact_bytes.len() < MAX_OBJECT_BYTES);
    exact_bytes.resize(MAX_OBJECT_BYTES, b' ');
    assert_eq!(exact_bytes.len(), MAX_OBJECT_BYTES);

    let (status, exact_imported) = upload_report(&f.app, &f.operator, None, exact_bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{exact_imported}");
    assert_eq!(
        exact_imported["import"]["sourceSizeBytes"],
        MAX_OBJECT_BYTES
    );
    let exact_scan_id = exact_imported["import"]["id"].as_str().unwrap().to_owned();

    // 2. Spoofed small Content-Length with MAX_OBJECT_BYTES + 1 streamed body returns 413.
    let chunk_size = 64 * 1024;
    let full_chunks = MAX_OBJECT_BYTES / chunk_size;
    let mut chunks: Vec<Result<Bytes, std::io::Error>> = Vec::with_capacity(full_chunks + 2);
    chunks.push(Ok(Bytes::from_static(br#"[{"pad":""#)));
    let pad = Bytes::from(vec![b'a'; chunk_size]);
    for _ in 0..full_chunks {
        chunks.push(Ok(pad.clone()));
    }
    let spoofed = Request::builder()
        .method(Method::POST)
        .uri(IMPORTS)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &f.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "100")
        .body(Body::from_stream(stream::iter(chunks)))
        .unwrap();
    let spoofed_resp = f.app.clone().oneshot(spoofed).await.unwrap();
    assert_eq!(spoofed_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let spoofed_body: Value = serde_json::from_slice(
        &to_bytes(spoofed_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(spoofed_body["error"], "prowler_report_too_large");
    assert_eq!(spoofed_body["maxBytes"], MAX_OBJECT_BYTES);

    // 3. Cross-workspace upload of identical bytes succeeds in BOTH workspaces sharing EvidenceStore.
    let workspace_b = access::random_token().unwrap();
    let operator_b = sign_in_as(
        &f.pool,
        &f.app,
        &workspace_b,
        "operator",
        Role::Operator,
        &[],
    )
    .await;
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &operator_b,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let shared_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "kms_key_not_publicly_accessible",
        "kms",
        "us-east-1",
        observed - TimeDelta::minutes(1),
    )]);
    let (status_a, scan_a) = upload_report(&f.app, &f.operator, None, shared_bytes.clone()).await;
    let (status_b, scan_b) = upload_report(&f.app, &operator_b, None, shared_bytes.clone()).await;
    assert_eq!(status_a, StatusCode::CREATED, "{scan_a}");
    assert_eq!(status_b, StatusCode::CREATED, "{scan_b}");
    assert_eq!(scan_a["deduplicated"], false);
    assert_eq!(scan_b["deduplicated"], false);

    let scan_a_id = scan_a["import"]["id"].as_str().unwrap();
    let scan_b_id = scan_b["import"]["id"].as_str().unwrap();
    let (st_a, _, dl_a) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_a_id}/source"),
        &f.operator,
        None,
        &[],
        Vec::new(),
    )
    .await;
    let (st_b, _, dl_b) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_b_id}/source"),
        &operator_b,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(dl_a, shared_bytes);
    assert_eq!(dl_b, shared_bytes);

    // 4. F6: Whitespace-only override strings on suggestion confirmation return 400 invalid_request.
    let (_, suggs) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{exact_scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    let sugg_id = suggs["suggestions"][0]["id"].as_str().unwrap();
    let dec_path = format!("{IMPORTS}/{exact_scan_id}/framework-suggestions/{sugg_id}/decision");
    for (req_id, extra_key) in [
        ("ws-framework", "packFramework"),
        ("ws-edition", "packEdition"),
        ("ws-req", "requirementIdentifier"),
    ] {
        let mut payload = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "decision": "confirm",
            "controlId": ctrl_id,
            "expectedRevision": 1,
        });
        payload[extra_key] = json!("   ");
        let (status, err) =
            send_json(&f.app, Method::POST, &dec_path, &f.operator, Some(payload)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{extra_key}: {err}");
        assert_eq!(err["error"], "invalid_request", "{extra_key}: {err}");
    }

    // 5. POST /api/checks/{prowler_check_id}/connector-record returns 422 connector_export_unavailable.
    let (_, findings_a) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_a_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let prowler_check_id = findings_a["findings"][0]["checkId"].as_str().unwrap();
    let (status, export_err) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{prowler_check_id}/connector-record"),
        &f.operator,
        Some(json!({ "workspaceId": f.workspace })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{export_err}");
    assert_eq!(export_err["error"], "connector_export_unavailable");
}

#[test]
fn openapi_contract_describes_prowler_upload_and_source_download_wire_payloads() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();

    // POST /api/prowler-imports accepts a raw JSON array (not a JSON string).
    let upload_body = &contract["paths"]["/api/prowler-imports"]["post"]["requestBody"];
    assert_eq!(upload_body["required"], true, "{upload_body}");
    let upload_schema = &upload_body["content"]["application/json"]["schema"];
    assert_eq!(upload_schema["type"], "array", "{upload_schema}");
    assert_eq!(upload_schema["items"], json!({}), "{upload_schema}");

    // GET /api/prowler-imports/{id}/source returns a raw JSON array (not a byte integer array)
    // and declares X-Content-SHA256 and Content-Disposition response headers.
    let source_ok =
        &contract["paths"]["/api/prowler-imports/{id}/source"]["get"]["responses"]["200"];
    let source_schema = &source_ok["content"]["application/json"]["schema"];
    assert_eq!(source_schema["type"], "array", "{source_schema}");
    assert_eq!(source_schema["items"], json!({}), "{source_schema}");
    assert_eq!(
        source_ok["headers"]["X-Content-SHA256"]["schema"]["type"], "string",
        "{source_ok}"
    );
    assert_eq!(
        source_ok["headers"]["Content-Disposition"]["schema"]["type"], "string",
        "{source_ok}"
    );
}

#[test]
fn openapi_contract_drops_suggestion_target_required_and_exposes_prowler_check_ids() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();

    let error_codes = contract["components"]["schemas"]["ErrorCode"]["enum"]
        .as_array()
        .expect("ErrorCode enum");
    assert!(
        !error_codes
            .iter()
            .any(|code| code == "suggestion_target_required"),
        "dead ErrorCode suggestion_target_required must not appear in OpenAPI"
    );

    let suggestion_schema = &contract["components"]["schemas"]["ProwlerFrameworkSuggestionView"];
    let properties = suggestion_schema["properties"]
        .as_object()
        .expect("ProwlerFrameworkSuggestionView properties");
    assert!(
        !properties.contains_key("prowlerCheckId"),
        "singular prowlerCheckId must be replaced by prowlerCheckIds"
    );
    assert_eq!(properties["prowlerCheckIds"]["type"], "array");
    assert_eq!(properties["prowlerCheckIds"]["items"]["type"], "string");
    for field in [
        "suggestedPackFramework",
        "suggestedPackEdition",
        "suggestedRequirementIdentifier",
    ] {
        assert_eq!(
            properties[field]["type"], "string",
            "{field} must be a non-nullable string: {suggestion_schema}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handles_declined_starter_controls_and_imported_controls_without_error() {
    let library_version = crate::control_register::starter_controls::library::require_valid()
        .unwrap()
        .version;

    // Part 1: Workspace with a declined starter control (`control_id IS NULL`).
    let f_declined = Fixture::new(None).await;
    activate_pack(
        &f_declined.app,
        &f_declined.workspace,
        &f_declined.operator,
        SOC2_PACK,
        "act-soc2-declined",
    )
    .await;

    let (status, adopted) = send_json(
        &f_declined.app,
        Method::POST,
        "/api/starter-controls/adoptions",
        &f_declined.operator,
        Some(json!({
            "workspaceId": f_declined.workspace,
            "memberId": "operator",
            "requestId": "adopt-with-decline-330-1",
            "libraryVersion": library_version,
            "packs": [{ "framework": "aicpa-soc2-security", "edition": "2017" }],
            "entryIds": ["logging-and-monitoring"],
            "shownEntryIds": ["logging-and-monitoring", "logging-and-monitoring-policy"],
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    assert_eq!(
        adopted["adoption"]["notAdopted"].as_array().unwrap().len(),
        1,
        "{adopted}"
    );
    let adopted_ctrl_id = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();

    let declined_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_adoption_entries
         WHERE workspace_id = $1 AND control_id IS NULL",
    )
    .bind(&f_declined.workspace)
    .fetch_one(&f_declined.pool)
    .await
    .unwrap();
    assert_eq!(declined_rows, 1);

    let (status, catalog_after_decline) = send_json(
        &f_declined.app,
        Method::GET,
        CATALOG,
        &f_declined.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_after_decline}");
    let guardduty_entry = catalog_after_decline["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["prowlerCheckId"] == "guardduty_is_enabled")
        .unwrap();
    assert!(
        guardduty_entry["matchedControls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ctrl| ctrl["controlId"] == adopted_ctrl_id),
        "{guardduty_entry}"
    );

    // Part 2: Workspace with an imported control (`library_entry_id IS NULL`).
    let f_imported = Fixture::new(None).await;
    let observed = f_imported.db_now().await - TimeDelta::minutes(10);
    activate_pack(
        &f_imported.app,
        &f_imported.workspace,
        &f_imported.operator,
        SOC2_PACK,
        "act-soc2-imported",
    )
    .await;

    let control_list = json!({
        "formatVersion": 1,
        "controls": [{
            "title": "Imported S3 public access control",
            "objective": "Block public access on AWS S3 accounts.",
            "scope": "Production AWS account",
            "reviewInterval": "quarterly",
            "requirements": ["CC6.1"],
        }],
    })
    .to_string();
    let (status, imported_resp) = send_json(
        &f_imported.app,
        Method::POST,
        "/api/starter-controls/imports",
        &f_imported.operator,
        Some(json!({
            "workspaceId": f_imported.workspace,
            "memberId": "operator",
            "requestId": "import-ctrl-330-1",
            "ownerMemberId": "operator",
            "format": "json",
            "content": control_list,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported_resp}");
    let imported_ctrl_id = imported_resp["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let imported_ctrl_i64 = imported_ctrl_id.parse::<i64>().unwrap();

    let null_entry_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_adoption_entries
         WHERE workspace_id = $1 AND control_id = $2 AND library_entry_id IS NULL",
    )
    .bind(&f_imported.workspace)
    .bind(imported_ctrl_i64)
    .fetch_one(&f_imported.pool)
    .await
    .unwrap();
    assert_eq!(null_entry_rows, 1);

    // Link the imported control via an active evidence item rule so we also verify live resolution.
    let (status, item_resp) = send_json(
        &f_imported.app,
        Method::POST,
        &format!("{CONTROLS}/{imported_ctrl_id}/evidence-items"),
        &f_imported.operator,
        Some(json!({
            "workspaceId": f_imported.workspace,
            "memberId": "operator",
            "requestId": "item-iam-imported-330-1",
            "name": "IAM root access keys absent",
            "description": "Checks that the AWS root account has no access keys.",
            "type": "automated",
            "cadence": "continuous",
            "interval": null,
            "providingRole": "Security",
            "need": "suggested",
            "requiredWhen": null,
            "rule": "aws-root-no-access-keys@1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");

    let (status, _) = send_json(
        &f_imported.app,
        Method::PUT,
        SETTINGS,
        &f_imported.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, scan) = upload_report(
        &f_imported.app,
        &f_imported.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "iam_no_root_access_key",
            "iam",
            "us-east-1",
            observed,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan}");
    let scan_id = scan["import"]["id"].as_str().unwrap().to_owned();

    // All three catalog/control query paths must succeed (200 OK) with the imported control.
    let (status, catalog_imported) = send_json(
        &f_imported.app,
        Method::GET,
        CATALOG,
        &f_imported.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_imported}");
    let iam_entry = catalog_imported["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["prowlerCheckId"] == "iam_no_root_access_key")
        .unwrap();
    assert!(
        iam_entry["matchedControls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ctrl| ctrl["controlId"] == imported_ctrl_id),
        "{iam_entry}"
    );

    let (status, ctrl_findings) = send_json(
        &f_imported.app,
        Method::GET,
        &format!("{CONTROLS}/{imported_ctrl_id}/prowler-findings"),
        &f_imported.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_findings}");
    assert_eq!(
        ctrl_findings["catalogRuleIds"],
        json!(["aws-root-no-access-keys"])
    );
    assert_eq!(ctrl_findings["findings"].as_array().unwrap().len(), 1);

    let (status, filtered_scan_findings) = send_json(
        &f_imported.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings?controlId={imported_ctrl_id}"),
        &f_imported.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered_scan_findings}");
    assert_eq!(
        filtered_scan_findings["findings"].as_array().unwrap().len(),
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn marks_cloudtrail_multi_region_enabled_not_assessed_in_unscanned_expected_region() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let ctrl_ct = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-ct-regional",
        "CloudTrail multi-region logging",
        "operator",
        Some("aws-cloudtrail-all-regions@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["cloudtrail_multi_region_enabled"],
            "expectedRegions": ["us-east-1", "eu-west-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Import a scan that audited cloudtrail_multi_region_enabled in us-east-1 only; eu-west-1 is unscanned.
    let report = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        observed,
    )]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");

    let assessments = imported["scopeAssessments"].as_array().unwrap();
    let find_scope = |kind: &str, key: &str| -> Value {
        assessments
            .iter()
            .find(|item| item["itemKind"] == kind && item["itemKey"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("missing scope assessment ({kind}, {key}): {assessments:?}"))
    };

    assert_eq!(
        find_scope("check_region", "cloudtrail_multi_region_enabled@us-east-1")["verdict"],
        "passed"
    );
    let eu_pair = find_scope("check_region", "cloudtrail_multi_region_enabled@eu-west-1");
    assert_eq!(eu_pair["assessmentState"], "not_assessed", "{eu_pair}");
    assert!(eu_pair["verdict"].is_null(), "{eu_pair}");
    assert!(eu_pair["catalogRuleId"].is_null(), "{eu_pair}");
    assert_eq!(eu_pair["findingCount"], 0, "{eu_pair}");

    let parent_check = find_scope("check", "cloudtrail_multi_region_enabled");
    assert_eq!(
        parent_check["assessmentState"], "assessed",
        "{parent_check}"
    );
    assert!(parent_check["catalogRuleId"].is_null(), "{parent_check}");
    assert_eq!(
        parent_check["verdict"], "insufficient_evidence",
        "{parent_check}"
    );
    assert_eq!(
        parent_check["effectiveVerdict"], "insufficient_evidence",
        "{parent_check}"
    );

    // Control linked to stricter `aws-cloudtrail-all-regions@1` does not receive passing evidence
    // from the weaker `cloudtrail_multi_region_enabled` Prowler check.
    let (status, ctrl_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_ct}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_view}");
    assert_eq!(ctrl_view["findings"].as_array().unwrap().len(), 0);
    assert_eq!(
        ctrl_view["summary"]["hasPassingEvidence"], false,
        "{ctrl_view}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn imports_aws_organizations_member_account_scan_with_management_account_arns() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Member account ACCOUNT_A scan whose organization and organization-trail findings carry the
    // management account (OTHER_ACCOUNT) in their resource ARNs.
    let mut org_finding = FindingSpec::new(
        ACCOUNT_A,
        "organizations_account_part_of_organizations",
        "organizations",
        "us-east-1",
        observed,
    );
    org_finding.resource_uid =
        format!("arn:aws:organizations::{OTHER_ACCOUNT}:organization/o-abc1234567");
    org_finding.finding_uid = format!("prowler-aws-org-{ACCOUNT_A}");

    let mut org_trail = FindingSpec::new(
        ACCOUNT_A,
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        observed,
    );
    org_trail.resource_uid =
        format!("arn:aws:cloudtrail:us-east-1:{OTHER_ACCOUNT}:trail/org-trail");
    org_trail.finding_uid = format!("prowler-aws-org-trail-{ACCOUNT_A}");

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        Some("member-account-org.ocsf.json"),
        encode_findings(&[org_finding, org_trail]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["import"]["accountId"], ACCOUNT_A);
    assert_eq!(imported["import"]["findingCount"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn keeps_imported_scan_account_authoritative_across_stale_settings_and_connector_changes() {
    // Scenario A: stale awsAccountId (ACCOUNT_A) declared before connector, scan imported under
    // connector account (ACCOUNT_B), then connector removed.
    let f_a = Fixture::new(None).await;
    let observed_a = f_a.db_now().await - TimeDelta::minutes(15);

    let (status, initial_decl) = send_json(
        &f_a.app,
        Method::PUT,
        SETTINGS,
        &f_a.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_decl}");

    let app_with_conn_b = f_a.router(Some(ACCOUNT_B));
    let (status, scan_b1) = upload_report(
        &app_with_conn_b,
        &f_a.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_a,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_b1}");
    assert_eq!(scan_b1["import"]["accountId"], ACCOUNT_B);
    assert_eq!(scan_b1["import"]["accountSource"], "aws_connector");

    // Connector removed (`f_a.app` has no AWS connector): GET returns locked scan account ACCOUNT_B.
    let (status, settings_after_removal) =
        send_json(&f_a.app, Method::GET, SETTINGS, &f_a.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{settings_after_removal}");
    assert_eq!(
        settings_after_removal["settings"]["expectedAccountId"],
        ACCOUNT_B
    );
    assert_eq!(settings_after_removal["settings"]["accountLocked"], true);
    assert_eq!(
        settings_after_removal["settings"]["accountSource"],
        "prowler_settings"
    );
    assert!(
        settings_after_removal["settings"]["configuredAwsConnectorAccountId"].is_null(),
        "{settings_after_removal}"
    );
    assert_eq!(
        settings_after_removal["settings"]["declaredAccountId"],
        ACCOUNT_A
    );

    // POST rejects stale declared ACCOUNT_A naming expectedAccountId = ACCOUNT_B.
    let (status, stale_post_err) = upload_report(
        &f_a.app,
        &f_a.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_a + TimeDelta::minutes(1),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{stale_post_err}");
    assert_eq!(stale_post_err["error"], "prowler_account_mismatch");
    assert_eq!(stale_post_err["reportAccountId"], ACCOUNT_A);
    assert_eq!(stale_post_err["expectedAccountId"], ACCOUNT_B);

    // PUT refuses keeping stale ACCOUNT_A and accepts reconciling to scan account ACCOUNT_B.
    let (status, stale_put_err) = send_json(
        &f_a.app,
        Method::PUT,
        SETTINGS,
        &f_a.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale_put_err}");
    assert_eq!(stale_put_err["error"], "prowler_account_locked");

    let (status, reconciled) = send_json(
        &f_a.app,
        Method::PUT,
        SETTINGS,
        &f_a.operator,
        Some(json!({ "awsAccountId": ACCOUNT_B })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconciled}");
    assert_eq!(reconciled["settings"]["expectedAccountId"], ACCOUNT_B);
    assert_eq!(reconciled["settings"]["declaredAccountId"], ACCOUNT_B);
    assert_eq!(reconciled["settings"]["accountSource"], "prowler_settings");

    let (status, scan_b2) = upload_report(
        &f_a.app,
        &f_a.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "ec2_ebs_default_encryption",
            "ec2",
            "us-east-1",
            observed_a + TimeDelta::minutes(2),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_b2}");
    assert_eq!(scan_b2["import"]["accountId"], ACCOUNT_B);
    assert_eq!(scan_b2["import"]["accountSource"], "prowler_settings");

    // Scenario B: scan imported via settings for ACCOUNT_A, then aws_connector enabled/switched
    // to ACCOUNT_B -> POST rejects ACCOUNT_B scan and existing scan account ACCOUNT_A stays locked.
    let f_b = Fixture::new(None).await;
    let observed_b = f_b.db_now().await - TimeDelta::minutes(15);

    let (status, _) = send_json(
        &f_b.app,
        Method::PUT,
        SETTINGS,
        &f_b.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, scan_a1) = upload_report(
        &f_b.app,
        &f_b.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_b,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_a1}");

    let app_switched_to_b = f_b.router(Some(ACCOUNT_B));

    let (status, switched_settings) = send_json(
        &app_switched_to_b,
        Method::GET,
        SETTINGS,
        &f_b.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched_settings}");
    assert_eq!(
        switched_settings["settings"]["expectedAccountId"],
        ACCOUNT_A
    );
    assert_eq!(switched_settings["settings"]["accountLocked"], true);
    assert_eq!(
        switched_settings["settings"]["configuredAwsConnectorAccountId"],
        ACCOUNT_B
    );
    assert_eq!(
        switched_settings["settings"]["accountSource"],
        "prowler_settings"
    );

    let (status, switched_post_err) = upload_report(
        &app_switched_to_b,
        &f_b.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_b + TimeDelta::minutes(1),
        )]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{switched_post_err}"
    );
    assert_eq!(switched_post_err["error"], "prowler_account_mismatch");
    assert_eq!(switched_post_err["reportAccountId"], ACCOUNT_B);
    assert_eq!(switched_post_err["expectedAccountId"], ACCOUNT_A);

    let (status, switched_put_err) = send_json(
        &app_switched_to_b,
        Method::PUT,
        SETTINGS,
        &f_b.operator,
        Some(json!({ "awsAccountId": ACCOUNT_B })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{switched_put_err}");
    assert_eq!(switched_put_err["error"], "prowler_account_locked");

    let (status, scan_a2) = upload_report(
        &app_switched_to_b,
        &f_b.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "ec2_ebs_default_encryption",
            "ec2",
            "us-east-1",
            observed_b + TimeDelta::minutes(2),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_a2}");
    assert_eq!(scan_a2["import"]["accountId"], ACCOUNT_A);

    let accounts_in_workspace: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT account_id FROM prowler_scan_imports WHERE workspace_id = $1",
    )
    .bind(&f_b.workspace)
    .fetch_all(&f_b.pool)
    .await
    .unwrap();
    assert_eq!(accounts_in_workspace, vec![ACCOUNT_A.to_owned()]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn confirms_framework_suggestion_locking_pack_before_control_without_deadlock() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    activate_pack(
        &f.app,
        &f.workspace,
        &f.operator,
        SOC2_PACK,
        "act-soc2-lock",
    )
    .await;
    let ctrl_id = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-lock-order",
        "Lock order verification control",
        "operator",
        None,
    )
    .await;
    let control_id_i64 = ctrl_id.parse::<i64>().unwrap();

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let (status, imported) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let (_, suggs) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    let suggestion_id = suggs["suggestions"][0]["id"].as_str().unwrap().to_owned();
    let decision_path =
        format!("{IMPORTS}/{scan_id}/framework-suggestions/{suggestion_id}/decision");

    let pack_id: i64 = sqlx::query_scalar(
        "SELECT id FROM framework_packs
         WHERE workspace_id = $1 AND origin = 'shipped'
           AND framework = 'aicpa-soc2-security' AND edition = '2017'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    // Tx A holds `FOR UPDATE OF p` on the active framework pack (same first lock as `gaps::map`).
    let mut tx_a = f.pool.begin().await.unwrap();
    let tx_a_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
    let locked_pack: i64 = sqlx::query_scalar(
        "SELECT p.id FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.id = $2
         FOR UPDATE OF p",
    )
    .bind(&f.workspace)
    .bind(pack_id)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(locked_pack, pack_id);

    // Launch Tx B (`confirm` decision) concurrently.
    let app_b = f.app.clone();
    let cookie_b = f.operator.clone();
    let payload_b = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "lock-order-confirm-330-6",
        "decision": "confirm",
        "controlId": ctrl_id,
        "expectedRevision": 1,
    });
    let tx_b = tokio::spawn(async move {
        send_json(
            &app_b,
            Method::POST,
            &decision_path,
            &cookie_b,
            Some(payload_b),
        )
        .await
    });

    // Wait deterministically until Tx B is blocked on Tx A's `framework_packs` lock.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1
                 FROM pg_stat_activity a
                 WHERE a.pid <> $1
                   AND $1 = ANY(pg_blocking_pids(a.pid))
             )",
        )
        .bind(tx_a_pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        if blocked {
            break;
        }
        assert!(
            !tx_b.is_finished(),
            "confirm request finished before blocking on framework_packs lock"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for confirm request to block on framework_packs lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Because Tx B locks `framework_packs` BEFORE `program_controls`, Tx A can now acquire
    // `program_controls FOR UPDATE` with zero AB/BA deadlock (`40P01`).
    let locked_control: i64 = sqlx::query_scalar(
        "SELECT id FROM program_controls
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&f.workspace)
    .bind(control_id_i64)
    .fetch_one(&mut *tx_a)
    .await
    .expect("Tx A must acquire program_controls FOR UPDATE without deadlocking");
    assert_eq!(locked_control, control_id_i64);
    tx_a.commit().await.unwrap();

    // Once Tx A commits, Tx B finishes cleanly and confirms the suggestion.
    let (status, confirmed) = tx_b.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["suggestion"]["status"], "confirmed");
    assert_eq!(confirmed["suggestion"]["confirmedControlId"], ctrl_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn marks_scan_findings_superseded_by_scope_when_latest_scan_not_assessed() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;

    let ctrl_gd = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-330-15-gd",
        "GuardDuty supersession consistency",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["guardduty_is_enabled"],
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Scan T1: guardduty_is_enabled PASS in us-east-1.
    let (status, t1) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "guardduty_is_enabled",
            "guardduty",
            "us-east-1",
            now - TimeDelta::hours(2),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{t1}");
    let t1_id = t1["import"]["id"].as_str().unwrap().to_owned();

    // Scan T2 (latest): guardduty_is_enabled omitted -> not_assessed.
    let (status, t2) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "iam_root_mfa_enabled",
            "iam",
            "us-east-1",
            now - TimeDelta::minutes(10),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{t2}");
    let t2_id = t2["import"]["id"].as_str().unwrap().to_owned();

    // Control view reports T1 finding as superseded by T2.
    let (status, ctrl_history) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_gd}/prowler-findings?includeSuperseded=true"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_history}");
    let ctrl_row = &ctrl_history["findings"][0];
    assert_eq!(ctrl_row["scanId"], t1_id);
    assert_eq!(ctrl_row["superseded"], true, "{ctrl_row}");
    assert_eq!(ctrl_row["supersededByScanId"], t2_id, "{ctrl_row}");

    // Scan findings view for T1 must report the exact same supersession status.
    let (status, t1_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{t1_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t1_findings}");
    let scan_row = &t1_findings["findings"][0];
    assert_eq!(scan_row["scanId"], t1_id);
    assert_eq!(scan_row["superseded"], true, "{scan_row}");
    assert_eq!(scan_row["supersededByScanId"], t2_id, "{scan_row}");

    // Latest scan T2's own finding is not superseded.
    let (status, t2_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{t2_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t2_findings}");
    let t2_row = &t2_findings["findings"][0];
    assert_eq!(t2_row["superseded"], false, "{t2_row}");
    assert!(t2_row["supersededByScanId"].is_null(), "{t2_row}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn records_access_event_on_prowler_source_download() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let report_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report_bytes.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'prowler_scan_source_downloaded'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(before, 0);

    let (status, _, downloaded) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/source"),
        &f.operator,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(downloaded, report_bytes);

    let after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1
           AND member_id = 'operator'
           AND kind = 'prowler_scan_source_downloaded'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(after, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn groups_framework_suggestions_per_requirement_with_ordered_check_ids_and_confirms_once() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    activate_pack(&f.app, &f.workspace, &f.operator, SOC2_PACK, "act-soc2-g").await;
    activate_pack(&f.app, &f.workspace, &f.operator, ISO_PACK, "act-iso-g").await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let ctrl_target = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-map-once",
        "Access Control Mapped Once",
        "operator",
        None,
    )
    .await;

    let mut s3_first = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    s3_first.finding_uid = "prowler-grp-1".to_owned();
    s3_first.compliance = Some(json!({
        "SOC2": ["cc_6_1"],
        "ISO27001-2022": ["A.8.24"],
    }));

    let mut ct_second = FindingSpec::new(
        ACCOUNT_A,
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        observed,
    );
    ct_second.finding_uid = "prowler-grp-2".to_owned();
    ct_second.compliance = Some(json!({
        "SOC2": ["CC6.1"],
    }));

    // Repeat the first check ID on another resource to verify deduplication and stable order.
    let mut s3_repeat = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "eu-west-1",
        observed,
    );
    s3_repeat.finding_uid = "prowler-grp-3".to_owned();
    s3_repeat.resource_uid = format!("arn:aws:s3:eu-west-1:{ACCOUNT_A}:account-repeat");
    s3_repeat.compliance = Some(json!({
        "SOC2": ["cc_6_1"],
    }));

    let mut kms_third = FindingSpec::new(
        ACCOUNT_A,
        "kms_key_not_publicly_accessible",
        "kms",
        "eu-west-1",
        observed,
    );
    kms_third.finding_uid = "prowler-grp-4".to_owned();
    kms_third.compliance = Some(json!({
        "SOC2-2017": ["CC_6_1"],
        "ISO27001-2022": ["A.8.24"],
    }));

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[s3_first, ct_second, s3_repeat, kms_third]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();
    let scan_id_i64: i64 = scan_id.parse().unwrap();

    // Four findings across three checks tagged two distinct shipped requirements:
    // exactly two suggestion rows must exist for the scan.
    assert_eq!(imported["frameworkSuggestions"]["total"], 2);
    assert_eq!(imported["frameworkSuggestions"]["pending"], 2);

    let stored_rows: Vec<(String, String, Vec<String>)> = sqlx::query_as(
        "SELECT framework, suggested_requirement_identifier, prowler_check_ids
         FROM prowler_framework_tag_suggestions
         WHERE workspace_id = $1 AND scan_id = $2
         ORDER BY id ASC",
    )
    .bind(&f.workspace)
    .bind(scan_id_i64)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(stored_rows.len(), 2, "{stored_rows:?}");
    let stored_soc2 = stored_rows
        .iter()
        .find(|(framework, _, _)| framework == "soc2")
        .expect("stored soc2 suggestion");
    let stored_iso = stored_rows
        .iter()
        .find(|(framework, _, _)| framework == "iso27001")
        .expect("stored iso27001 suggestion");
    assert_eq!(
        *stored_soc2,
        (
            "soc2".to_owned(),
            "CC6.1".to_owned(),
            vec![
                "s3_account_level_public_access_blocks".to_owned(),
                "cloudtrail_multi_region_enabled".to_owned(),
                "kms_key_not_publicly_accessible".to_owned(),
            ],
        )
    );
    assert_eq!(
        *stored_iso,
        (
            "iso27001".to_owned(),
            "A.8.24".to_owned(),
            vec![
                "s3_account_level_public_access_blocks".to_owned(),
                "kms_key_not_publicly_accessible".to_owned(),
            ],
        )
    );

    // Database UNIQUE (workspace_id, scan_id, framework, suggested_requirement_identifier) rejects a
    // second row for the same scan requirement even under a different check list or source key.
    let dup_insert = sqlx::query(
        "INSERT INTO prowler_framework_tag_suggestions (
             workspace_id, scan_id, prowler_check_ids, framework, source_framework_key,
             source_requirement_code, suggested_pack_framework, suggested_pack_edition,
             suggested_requirement_identifier
         ) VALUES ($1, $2, ARRAY['other_check'], 'soc2', 'SOC2-2017', 'CC6.1',
                   'aicpa-soc2-security', '2017', 'CC6.1')",
    )
    .bind(&f.workspace)
    .bind(scan_id_i64)
    .execute(&f.pool)
    .await;
    let dup_err = dup_insert.expect_err("duplicate (scan, framework, requirement) must fail");
    assert_eq!(
        dup_err
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("23505"),
        "expected unique violation, got {dup_err}"
    );

    let (status, page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let suggestions = page["suggestions"].as_array().unwrap();
    assert_eq!(suggestions.len(), 2, "{suggestions:?}");

    let soc2 = suggestions
        .iter()
        .find(|row| row["framework"] == "soc2")
        .expect("soc2 suggestion in page");
    assert_eq!(soc2["suggestedPackFramework"], "aicpa-soc2-security");
    assert_eq!(soc2["suggestedPackEdition"], "2017");
    assert_eq!(soc2["suggestedRequirementIdentifier"], "CC6.1");
    assert!(soc2.get("prowlerCheckId").is_none());
    let expected_soc2_checks = json!([
        "s3_account_level_public_access_blocks",
        "cloudtrail_multi_region_enabled",
        "kms_key_not_publicly_accessible",
    ]);
    assert_eq!(soc2["prowlerCheckIds"], expected_soc2_checks);

    let iso = suggestions
        .iter()
        .find(|row| row["framework"] == "iso27001")
        .expect("iso27001 suggestion in page");
    assert_eq!(iso["suggestedRequirementIdentifier"], "A.8.24");
    let expected_iso_checks = json!([
        "s3_account_level_public_access_blocks",
        "kms_key_not_publicly_accessible",
    ]);
    assert_eq!(iso["prowlerCheckIds"], expected_iso_checks);

    // Confirm SOC 2 CC6.1 once for the scan; decision response and idempotent retry both return
    // the ordered list of check IDs.
    let soc2_id = soc2["id"].as_str().unwrap();
    let soc2_decision_path =
        format!("{IMPORTS}/{scan_id}/framework-suggestions/{soc2_id}/decision");
    let confirm_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "confirm-grouped-soc2",
        "decision": "confirm",
        "controlId": ctrl_target,
        "expectedRevision": 1,
    });
    let (status, confirmed) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["suggestion"]["status"], "confirmed");
    assert_eq!(confirmed["suggestion"]["confirmedControlId"], ctrl_target);
    assert_eq!(
        confirmed["suggestion"]["prowlerCheckIds"],
        expected_soc2_checks
    );

    let (status, retry) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    assert_eq!(retry["suggestion"]["prowlerCheckIds"], expected_soc2_checks);

    // Dismiss ISO 27001 A.8.24; decision response carries its ordered check IDs.
    let iso_id = iso["id"].as_str().unwrap();
    let iso_decision_path = format!("{IMPORTS}/{scan_id}/framework-suggestions/{iso_id}/decision");
    let (status, dismissed) = send_json(
        &f.app,
        Method::POST,
        &iso_decision_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "dismiss-grouped-iso",
            "decision": "dismiss",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dismissed}");
    assert_eq!(dismissed["suggestion"]["status"], "dismissed");
    assert_eq!(
        dismissed["suggestion"]["prowlerCheckIds"],
        expected_iso_checks
    );
}

#[test]
fn openapi_contract_marks_catalog_rule_fields_nullable_and_required() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let check_schema = &contract["components"]["schemas"]["ProwlerCatalogCheckView"];
    let required = check_schema["required"]
        .as_array()
        .expect("ProwlerCatalogCheckView required");
    for field in ["catalogRuleId", "catalogRuleVersion"] {
        assert!(
            required.iter().any(|item| item == field),
            "{field} must remain required: {check_schema}"
        );
        assert_eq!(
            check_schema["properties"][field]["type"],
            json!(["string", "null"]),
            "{field} must be nullable string: {check_schema}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unmapped_overclaiming_prowler_checks_never_auto_link_to_stricter_aws_controls() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let stricter_controls = [
        (
            "s3_account_level_public_access_blocks",
            "s3",
            "global",
            "5.51.0",
            "aws-s3-account-public-access-block",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-s3-bpa",
                "S3 all four BPA settings",
                "operator",
                Some("aws-s3-account-public-access-block@1"),
            )
            .await,
        ),
        (
            "s3_bucket_object_lock",
            "s3",
            "regional",
            "5.51.0",
            "aws-s3-object-lock-compliance",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-s3-lock",
                "S3 Object Lock compliance mode",
                "operator",
                Some("aws-s3-object-lock-compliance@1"),
            )
            .await,
        ),
        (
            "backup_vaults_lock_enabled",
            "backup",
            "regional",
            "5.52.0",
            "aws-backup-vault-lock-immutability",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-backup-lock",
                "Backup Vault Lock immutability",
                "operator",
                Some("aws-backup-vault-lock-immutability@1"),
            )
            .await,
        ),
        (
            "cloudtrail_multi_region_enabled",
            "cloudtrail",
            "regional",
            "5.51.0",
            "aws-cloudtrail-all-regions",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-ct-all",
                "CloudTrail all regions management events",
                "operator",
                Some("aws-cloudtrail-all-regions@1"),
            )
            .await,
        ),
    ];

    let mapped_control = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-gd-mapped",
        "GuardDuty enabled",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;

    // Catalog keeps all 4 checks with scope/minVersion metadata, null catalogRuleId/Version, and empty matchedControls.
    let (status, cat) = send_json(
        &f.app,
        Method::GET,
        &format!("{CATALOG}?version=5.54.0"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat}");
    let checks = cat["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 51);
    for (check_id, service, scope_kind, min_ver, _, _) in &stricter_controls {
        let entry = checks
            .iter()
            .find(|row| row["prowlerCheckId"] == *check_id)
            .unwrap_or_else(|| panic!("missing catalog check {check_id}"));
        assert_eq!(entry["service"], *service, "{entry}");
        assert_eq!(entry["scopeKind"], *scope_kind, "{entry}");
        assert_eq!(entry["minProwlerVersion"], *min_ver, "{entry}");
        assert!(entry["catalogRuleId"].is_null(), "{entry}");
        assert!(entry["catalogRuleVersion"].is_null(), "{entry}");
        assert_eq!(entry["matchedControls"], json!([]), "{entry}");
    }
    let gd_entry = checks
        .iter()
        .find(|row| row["prowlerCheckId"] == "guardduty_is_enabled")
        .unwrap();
    assert_eq!(gd_entry["catalogRuleId"], "aws-guardduty-enabled");
    assert_eq!(gd_entry["catalogRuleVersion"], "aws-guardduty-enabled@1");
    assert!(
        gd_entry["matchedControls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ctrl| ctrl["controlId"] == mapped_control),
        "{gd_entry}"
    );

    // Expanding any of the 4 stricter AWS catalog rules in settings is rejected (no Prowler check maps to them).
    for (_, _, _, _, rule_id, _) in &stricter_controls {
        let (status, err) = send_json(
            &f.app,
            Method::PUT,
            SETTINGS,
            &f.operator,
            Some(json!({
                "awsAccountId": ACCOUNT_A,
                "catalogRuleIds": [rule_id],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rule_id}: {err}");
    }

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Import passing findings for all 4 unmapped checks plus the validly mapped GuardDuty check.
    let mut specs: Vec<FindingSpec<'_>> = stricter_controls
        .iter()
        .enumerate()
        .map(|(idx, (check_id, service, _, _, _, _))| {
            let mut spec = FindingSpec::new(
                ACCOUNT_A,
                check_id,
                service,
                "us-east-1",
                observed + TimeDelta::seconds(idx as i64),
            );
            spec.version = "5.54.0";
            spec
        })
        .collect();
    let mut gd_spec = FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        observed + TimeDelta::seconds(10),
    );
    gd_spec.version = "5.54.0";
    specs.push(gd_spec);

    let (status, imported) =
        upload_report(&f.app, &f.operator, None, encode_findings(&specs)).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let (status, findings_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{findings_page}");
    let finding_rows = findings_page["findings"].as_array().unwrap();
    assert_eq!(finding_rows.len(), 5);

    for (check_id, _, _, _, _, ctrl_id) in &stricter_controls {
        let row = finding_rows
            .iter()
            .find(|item| item["prowlerCheckId"] == *check_id)
            .unwrap();
        assert!(row["catalogRuleId"].is_null(), "{row}");
        assert!(row["catalogRuleVersion"].is_null(), "{row}");

        let check_record_id = row["checkId"].as_str().unwrap();
        let (stored_rule_id, stored_rule_version): (String, String) = sqlx::query_as(
            "SELECT rule_id, rule_version FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&f.workspace)
        .bind(check_record_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(stored_rule_id, format!("prowler.{check_id}"));
        assert_eq!(stored_rule_version, format!("prowler.{check_id}@1"));

        let (status, ctrl_view) = send_json(
            &f.app,
            Method::GET,
            &format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ctrl_view}");
        assert_eq!(ctrl_view["findings"], json!([]), "{check_id}: {ctrl_view}");
        assert_eq!(ctrl_view["summary"]["passingCount"], 0);
        assert_eq!(ctrl_view["summary"]["hasPassingEvidence"], false);
    }

    // Validly mapped GuardDuty check still links to its AWS control and adds passing evidence.
    let (status, gd_ctrl_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{mapped_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gd_ctrl_view}");
    assert_eq!(gd_ctrl_view["findings"].as_array().unwrap().len(), 1);
    assert_eq!(gd_ctrl_view["summary"]["passingCount"], 1);
    assert_eq!(gd_ctrl_view["summary"]["hasPassingEvidence"], true);
}
