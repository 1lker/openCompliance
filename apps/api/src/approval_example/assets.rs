//! The approval example's asset inventory: the project's repositories, Google Workspace
//! accounts and maintainer laptops as the example connectors would list them, reconciled the way
//! a real sync is, plus two systems recorded by hand. Every name is synthetic.

use std::error::Error;

use chrono::{Days, Duration, Utc};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};

use super::{WORKSPACE, roster};
use crate::connector_contract::Provider;
use crate::connector_inventory::example;
use open_compliance_connectors::asset_inventory::{
    self, Kind, Observed, Source,
    systems::{Account, System, SystemListing, reconcile_systems},
};

/// The example's assets are complete once any asset is recorded.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM assets WHERE workspace_id = $1)")
        .bind(WORKSPACE)
        .fetch_one(pool)
        .await
}

fn observed(id: &str, name: &str, details: Value) -> Observed {
    Observed {
        provider_id: id.into(),
        name: name.into(),
        details: details.as_object().cloned().unwrap_or_else(Map::new),
    }
}

async fn reconcile(
    connection: &mut PgConnection,
    provider: Provider,
    source: &str,
    kind: Kind,
    days_ago: i64,
    listing: &[Observed],
) -> Result<(), sqlx::Error> {
    asset_inventory::reconcile(
        connection,
        WORKSPACE,
        Source {
            provider,
            source,
            kind,
        },
        Utc::now() - Duration::days(days_ago),
        Some(listing),
    )
    .await?;
    Ok(())
}

/// The scope entry the example program recorded under `request_id`.
async fn scope_entry(
    connection: &mut PgConnection,
    request_id: &str,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM program_scope_entries WHERE workspace_id = $1 AND request_id = $2
         ORDER BY id LIMIT 1",
    )
    .bind(WORKSPACE)
    .bind(request_id)
    .fetch_optional(connection)
    .await
}

/// The operator's decision on the asset `provider_id` lists: its owner and scope entry, with the
/// history entries a member's decision records.
async fn decide(
    connection: &mut PgConnection,
    provider_id: &str,
    scope: Option<i64>,
    classification: &[&str],
) -> Result<(), sqlx::Error> {
    let Some(asset) = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM assets WHERE workspace_id = $1 AND provider_id = $2",
    )
    .bind(WORKSPACE)
    .bind(provider_id)
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok(());
    };
    let classification: Vec<String> = classification.iter().map(|tag| (*tag).into()).collect();
    sqlx::query(
        "UPDATE assets SET owner_member_id = $3, scope_entry_id = $4, classification = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(WORKSPACE)
    .bind(asset)
    .bind(roster::OPERATOR)
    .bind(scope)
    .bind(&classification)
    .execute(&mut *connection)
    .await?;
    let mut events = vec![(
        "owner_assigned",
        json!({ "ownerMemberId": null }),
        json!({ "ownerMemberId": roster::OPERATOR }),
    )];
    if let Some(scope) = scope {
        events.push((
            "scope_assigned",
            json!({ "scopeEntryId": null }),
            json!({ "scopeEntryId": scope.to_string() }),
        ));
    }
    if !classification.is_empty() {
        events.push((
            "classified",
            json!({ "classification": [] }),
            json!({ "classification": classification }),
        ));
    }
    for (event, before, after) in events {
        sqlx::query(
            "INSERT INTO asset_events (workspace_id, asset_id, at, event, before, after, member_id)
             VALUES ($1, $2, statement_timestamp(), $3, $4, $5, $6)",
        )
        .bind(WORKSPACE)
        .bind(asset)
        .bind(event)
        .bind(before)
        .bind(after)
        .bind(roster::OPERATOR)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// A system recorded by hand, reviewed again `review_in_days` from today (negative: overdue).
async fn manual(
    connection: &mut PgConnection,
    request_id: &str,
    name: &str,
    description: &str,
    review_in_days: i64,
    scope: Option<i64>,
) -> Result<(), sqlx::Error> {
    let today = Utc::now().date_naive();
    let due = if review_in_days >= 0 {
        today.checked_add_days(Days::new(review_in_days.unsigned_abs()))
    } else {
        today.checked_sub_days(Days::new(review_in_days.unsigned_abs()))
    }
    .unwrap_or(today);
    let asset = sqlx::query_scalar::<_, i64>(
        "INSERT INTO assets
             (workspace_id, kind, name, state, owner_member_id, scope_entry_id, description,
              review_due_on, first_seen_at, last_seen_at, changed_at, created_by_member_id,
              request_id)
         VALUES ($1, 'system', $2, 'active', $3, $4, $5, $6, statement_timestamp(),
                 statement_timestamp(), statement_timestamp(), $3, $7)
         RETURNING id",
    )
    .bind(WORKSPACE)
    .bind(name)
    .bind(roster::OPERATOR)
    .bind(scope)
    .bind(description)
    .bind(due)
    .bind(request_id)
    .fetch_one(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO asset_events (workspace_id, asset_id, at, event, after, member_id)
         VALUES ($1, $2, statement_timestamp(), 'recorded', $3, $4)",
    )
    .bind(WORKSPACE)
    .bind(asset)
    .bind(json!({ "name": name, "reviewDueOn": due }))
    .bind(roster::OPERATOR)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

fn account(email: &str, full_name: &str, administrator: bool, enrolled: bool) -> Value {
    json!({
        "accountType": if administrator { "administrator" } else { "user" },
        "suspended": false,
        "twoStepEnrolled": enrolled,
        "twoStepEnforced": true,
        "fullName": full_name,
        "orgUnit": "/Maintainers",
        "email": email,
    })
}

/// Seeds the inventory in one transaction, after the program, so assets can name its scope
/// entries.
pub(super) async fn seed(pool: &PgPool) -> Result<(), Box<dyn Error>> {
    let mut tx = pool.begin().await?;
    let installation = example::GITHUB_INSTALLATION.to_string();
    // A week ago the installation listed the project's repository and an old sandbox; the
    // sandbox was archived, and today's listing adds a new repository no one has scoped yet.
    reconcile(
        &mut tx,
        Provider::Github,
        &installation,
        Kind::Repository,
        7,
        &[
            observed(
                "700000001",
                "1lker/opencompliance",
                json!({ "archived": false, "visibility": "public" }),
            ),
            observed(
                "700000003",
                "1lker/oc-sandbox",
                json!({ "archived": false, "visibility": "private" }),
            ),
        ],
    )
    .await?;
    reconcile(
        &mut tx,
        Provider::Github,
        &installation,
        Kind::Repository,
        0,
        &[
            observed(
                "700000001",
                "1lker/opencompliance",
                json!({ "archived": false, "visibility": "public" }),
            ),
            observed(
                "700000002",
                "1lker/opencompliance-examples",
                json!({ "archived": false, "visibility": "public" }),
            ),
            observed(
                "700000003",
                "1lker/oc-sandbox",
                json!({ "archived": true, "visibility": "private" }),
            ),
        ],
    )
    .await?;

    let accounts = [
        observed(
            "100000000000000000001",
            "ilker@opencompliance.example",
            account("ilker@opencompliance.example", "ilker", true, true),
        ),
        observed(
            "100000000000000000002",
            "caner@opencompliance.example",
            account("caner@opencompliance.example", "Caner", false, true),
        ),
        observed(
            "100000000000000000003",
            "release-bot@opencompliance.example",
            account(
                "release-bot@opencompliance.example",
                "Release bot",
                false,
                false,
            ),
        ),
    ];
    reconcile(
        &mut tx,
        Provider::GoogleWorkspace,
        "C0example",
        Kind::Account,
        0,
        &accounts,
    )
    .await?;

    // The build Mac left Fleet three days ago, so it is listed as not seen.
    let laptops = [
        observed(
            "101",
            "ilker-macbook",
            json!({ "platform": "macos", "serialNumber": "EXAMPLE0001" }),
        ),
        observed(
            "102",
            "caner-thinkpad",
            json!({ "platform": "linux", "serialNumber": "EXAMPLE0002" }),
        ),
    ];
    let mut earlier = laptops.to_vec();
    earlier.push(observed(
        "103",
        "build-mac-mini",
        json!({ "platform": "macos", "serialNumber": "EXAMPLE0003" }),
    ));
    reconcile(&mut tx, Provider::Fleet, "", Kind::Device, 3, &earlier).await?;
    reconcile(&mut tx, Provider::Fleet, "", Kind::Device, 0, &laptops).await?;

    let service = scope_entry(&mut tx, "example-scope-service").await?;
    let entity = scope_entry(&mut tx, "example-scope-entity").await?;
    let production = scope_entry(&mut tx, "example-scope-production").await?;
    // A repository's scope entry is chosen on the GitHub repositories screen, so the operator
    // only owns and classifies it here.
    decide(&mut tx, "700000001", None, &["production", "public"]).await?;
    decide(&mut tx, "100000000000000000001", entity, &["privileged"]).await?;
    decide(&mut tx, "100000000000000000002", entity, &[]).await?;
    decide(&mut tx, "101", entity, &[]).await?;

    manual(
        &mut tx,
        "example-asset-demo-vm",
        "Public demo VM",
        "The Oracle Cloud Always Free VM that serves the public demo with demo data only.",
        60,
        production,
    )
    .await?;
    manual(
        &mut tx,
        "example-asset-image-registry",
        "Container image registry",
        "Where release images are published with signed build provenance.",
        -5,
        service,
    )
    .await?;
    for (service, id, name, owner) in [
        (
            "EC2",
            "ec2:eu-central-1:210987654321:instance/i-0123456789abcdef0",
            "API worker",
            "Platform",
        ),
        (
            "RDS",
            "rds:eu-central-1:210987654321:db:billing",
            "Billing database",
            "Finance",
        ),
        (
            "RDS cluster",
            "rds:eu-central-1:210987654321:cluster:orders",
            "Orders",
            "Platform",
        ),
        (
            "S3",
            "s3:::archive-example",
            "archive-example",
            "Operations",
        ),
        (
            "Lambda",
            "lambda:eu-central-1:210987654321:function:billing-export",
            "billing-export",
            "Finance",
        ),
        (
            "EKS",
            "eks:eu-central-1:210987654321:cluster/checkout-preview",
            "checkout-preview",
            "Platform",
        ),
    ] {
        let source = format!("210987654321/eu-central-1/{service}");
        let asset = observed(
            &format!("arn:aws:{id}"),
            name,
            json!({
                "service": service, "region": "eu-central-1", "ownerTag": owner,
                "tags": ["Environment=production", format!("Owner={owner}")],
            }),
        );
        let missing = service == "EKS";
        reconcile(
            &mut tx,
            Provider::Aws,
            &source,
            Kind::System,
            if missing { 3 } else { 0 },
            &[asset],
        )
        .await?;
        if missing {
            reconcile(&mut tx, Provider::Aws, &source, Kind::System, 0, &[]).await?;
        }
    }
    // The other clouds, one account each.
    for (provider, account, listings) in [
        (
            Provider::Azure,
            Account {
                id: "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11",
                name: "Open Compliance production",
            },
            vec![
                systems(
                    "Azure Virtual Machines",
                    "westeurope",
                    &["reporting-worker"],
                ),
                systems("Azure SQL Database", "westeurope", &["reporting"]),
                systems("Azure Key Vault", "westeurope", &["oc-production-keys"]),
                systems("Azure Storage", "westeurope", &["ocproductionexports"]),
            ],
        ),
        (
            Provider::GoogleCloud,
            Account {
                id: "opencompliance-example",
                name: "Open Compliance example",
            },
            vec![
                systems("Cloud SQL", "europe-west1", &["registry"]),
                systems("Cloud Storage", "europe-west1", &["oc-release-artifacts"]),
                systems("Cloud Run", "europe-west1", &["status-page"]),
            ],
        ),
        (
            Provider::Digitalocean,
            Account {
                id: "example-digitalocean-team",
                name: "Open Compliance",
            },
            vec![
                systems("DigitalOcean Droplets", "fra1", &["staging-web"]),
                systems("DigitalOcean Managed Databases", "fra1", &["staging-db"]),
            ],
        ),
    ] {
        reconcile_systems(&mut tx, WORKSPACE, provider, account, Utc::now(), &listings).await?;
    }
    tx.commit().await?;
    Ok(())
}

fn systems(service: &'static str, region: &str, names: &[&str]) -> SystemListing {
    SystemListing {
        service,
        systems: Some(
            names
                .iter()
                .map(|name| System {
                    id: format!("example/{name}"),
                    name: (*name).to_owned(),
                    region: Some(region.to_owned()),
                })
                .collect(),
        ),
    }
}
