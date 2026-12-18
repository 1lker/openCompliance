//! The approval example's Prowler scans: two synthetic scan reports of the example's synthetic
//! AWS account, a week apart, imported through the product's own routes, so Prowler's page shows
//! imported scans with findings instead of its set-up state. No account is scanned; every
//! resource in the reports is named as example data.

use std::error::Error;

use axum::{Router, http::Method};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, request, upload},
};
use crate::connector_contract::Provider;
use crate::connector_inventory::example;

/// The Prowler release the example's reports say they come from; one the importer supports.
const PROWLER_VERSION: &str = "5.54.0";
/// The OCSF schema version that release writes.
const OCSF_VERSION: &str = "1.5.0";

/// How many reports the example imports: the earlier one, then the later one.
const REPORTS: i64 = 2;

async fn imported(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM prowler_scan_imports WHERE workspace_id = $1")
        .bind(WORKSPACE)
        .fetch_one(pool)
        .await
}

/// The part is complete once the example holds both reports, so a start that stopped between the
/// two imports adds the missing one on the next start.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    Ok(imported(pool).await? >= REPORTS)
}

/// One check of a report: its Prowler check, the AWS service, the example resource it looked at,
/// and whether it passed in the earlier and in the later scan.
struct Check {
    id: &'static str,
    title: &'static str,
    service: &'static str,
    resource: &'static str,
    earlier_passed: bool,
    later_passed: bool,
}

/// Most checks pass; two that failed a week ago pass now, and two still fail.
const CHECKS: [Check; 8] = [
    Check {
        id: "iam_root_mfa_enabled",
        title: "The root account has MFA enabled",
        service: "iam",
        resource: "root",
        earlier_passed: true,
        later_passed: true,
    },
    Check {
        id: "iam_no_root_access_key",
        title: "The root account has no access key",
        service: "iam",
        resource: "root",
        earlier_passed: true,
        later_passed: true,
    },
    Check {
        id: "iam_user_mfa_enabled_console_access",
        title: "Users with console access have MFA enabled",
        service: "iam",
        resource: "user/example-build-engineer",
        earlier_passed: false,
        later_passed: true,
    },
    Check {
        id: "s3_account_level_public_access_blocks",
        title: "Public access is blocked for the whole account",
        service: "s3",
        resource: "account",
        earlier_passed: true,
        later_passed: true,
    },
    Check {
        id: "cloudtrail_multi_region_enabled",
        title: "CloudTrail records every Region",
        service: "cloudtrail",
        resource: "trail/example-organization-trail",
        earlier_passed: true,
        later_passed: true,
    },
    Check {
        id: "ec2_ebs_default_encryption",
        title: "New EBS volumes are encrypted by default",
        service: "ec2",
        resource: "ebs-default-encryption",
        earlier_passed: false,
        later_passed: true,
    },
    Check {
        id: "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
        title: "No security group opens SSH to the internet",
        service: "ec2",
        resource: "security-group/sg-0example0bastion",
        earlier_passed: false,
        later_passed: false,
    },
    Check {
        id: "rds_instance_storage_encrypted",
        title: "RDS instances encrypt their storage",
        service: "rds",
        resource: "db:example-reporting-replica",
        earlier_passed: false,
        later_passed: false,
    },
];

fn finding(check: &Check, passed: bool, account: &str, region: &str, at: DateTime<Utc>) -> Value {
    let time = at.timestamp();
    json!({
        "class_uid": 2004,
        "type_uid": 200401,
        "category_uid": 2,
        "activity_id": 1,
        "status": "New",
        "status_id": 1,
        "status_code": if passed { "PASS" } else { "FAIL" },
        "time": time,
        "cloud": {
            "provider": "aws",
            "region": region,
            "account": { "uid": account },
        },
        "metadata": {
            "version": OCSF_VERSION,
            "profiles": ["cloud", "datetime"],
            "event_code": check.id,
            "product": { "uid": "prowler", "version": PROWLER_VERSION },
        },
        "finding_info": {
            "uid": format!("prowler-aws-{}-{account}-{region}-{time}", check.id),
            "title": format!("{} (example data)", check.title),
        },
        "resources": [{
            "uid": format!("arn:aws:{}:{region}:{account}:{}", check.service, check.resource),
            "region": region,
            "type": "AwsResource",
            "group": { "name": check.service },
        }],
    })
}

fn report(later: bool, account: &str, region: &str, at: DateTime<Utc>) -> Vec<u8> {
    let rows: Vec<Value> = CHECKS
        .iter()
        .map(|check| {
            let passed = if later {
                check.later_passed
            } else {
                check.earlier_passed
            };
            finding(check, passed, account, region, at)
        })
        .collect();
    Value::Array(rows).to_string().into_bytes()
}

/// Names the example's AWS account for imports, then imports the earlier and the later report.
/// Needs private document storage, which keeps each report's bytes. A report's bytes hold the time
/// of the start that wrote them, so a later start cannot recognise an earlier start's report by
/// its digest: it counts what is there and imports only what is missing, in order.
pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    let resources = example::resources(Provider::Aws);
    let [account, region] = resources.as_slice() else {
        return Ok(());
    };
    let already = imported(pool).await?;
    // The first import locks the account, so only a start with no report names it.
    if already == 0 {
        request(
            app,
            operator,
            Method::PUT,
            "/api/prowler-imports/settings",
            Some(json!({ "awsAccountId": account })),
        )
        .await?;
    }
    let now = Utc::now();
    let reports = [
        (false, now - Duration::days(8)),
        (true, now - Duration::days(1)),
    ];
    let skip = usize::try_from(already).unwrap_or(0);
    for (later, at) in reports.into_iter().skip(skip) {
        let name = format!("example-prowler-scan-{}.ocsf.json", at.format("%Y-%m-%d"));
        upload(
            app,
            operator,
            &format!("/api/prowler-imports?fileName={name}"),
            "application/json",
            report(later, account, region, at),
        )
        .await?;
    }
    Ok(())
}
