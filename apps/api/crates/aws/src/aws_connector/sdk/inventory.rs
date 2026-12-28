//! Independent, complete listings per account, region and resource type. Tag reads
//! enrich a resource but never determine whether it exists.
use std::collections::HashSet;

use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    asset_inventory::{self, Kind, Observed, Source},
    connector_contract::Provider,
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgConnection;
use tokio::time::{Instant, timeout_at};
use url::Url;

use super::{
    Session, db_clusters_page, db_instances_page, named, next_page, posture, sigv4, storage, xml,
};
use crate::aws_connector::{
    collect::{critical::all_regional_service_pages, policy_match::aws_partition},
    source::{CallError, RegionalService},
};

type Result<T> = std::result::Result<T, CallError>;
const INVALID: CallError = CallError::Unavailable;

/// The kinds of resource listed in every Region, by the name `asset_inventory::SERVICES` gives them.
/// The name is the last part of the listing's source, so changing one starts a new listing.
const LISTED: [&str; 10] = [
    "EC2",
    "RDS",
    "RDS cluster",
    "S3",
    "Lambda",
    "EKS",
    "EFS",
    "ElastiCache",
    "OpenSearch",
    "Redshift",
];

/// The service whose distributions are listed once for the whole account, and what stands in the
/// place of their Region.
pub(crate) const CLOUDFRONT: &str = "CloudFront";
pub(crate) const GLOBAL: &str = "global";

pub(crate) struct Listing {
    pub(in crate::aws_connector) region: String,
    pub(in crate::aws_connector) service: &'static str,
    pub(in crate::aws_connector) rows: Option<Vec<Observed>>,
}

impl Listing {
    pub(crate) async fn store(
        self,
        connection: &mut PgConnection,
        workspace: &str,
        account: &str,
        at: DateTime<Utc>,
    ) -> std::result::Result<bool, sqlx::Error> {
        let source = format!("{account}/{}/{}", self.region, self.service);
        // Preserve the row and its member decisions when upgrading a pre-ARN listing.
        if let Some(rows) = &self.rows {
            let (legacy, arns): (Vec<_>, Vec<_>) = rows
                .iter()
                .filter_map(|row| {
                    Some((
                        row.details.get("resourceId")?.as_str()?,
                        row.provider_id.as_str(),
                    ))
                })
                .unzip();
            if !legacy.is_empty() {
                sqlx::query(
                    "UPDATE assets a SET provider_id = ids.arn
                     FROM unnest($3::text[], $4::text[]) AS ids(old_id, arn)
                     WHERE a.workspace_id = $1 AND a.provider = 'aws' AND a.source = $2
                       AND a.kind = 'system' AND a.provider_id = ids.old_id",
                )
                .bind(workspace)
                .bind(&source)
                .bind(legacy)
                .bind(arns)
                .execute(&mut *connection)
                .await?;
            }
        }
        let reconciled = asset_inventory::reconcile(
            connection,
            workspace,
            Source {
                provider: Provider::Aws,
                source: &source,
                kind: Kind::System,
            },
            at,
            self.rows.as_deref(),
        )
        .await?;
        Ok(reconciled.is_some())
    }
}

pub(crate) async fn read(session: &Session, regions: &[String], deadline: Instant) -> Vec<Listing> {
    let mut listings = Vec::new();
    if let Some(rows) = timeout_at(deadline, distributions(session))
        .await
        .unwrap_or(Err(INVALID))
        .transpose()
    {
        listings.push(Listing {
            region: GLOBAL.to_owned(),
            service: CLOUDFRONT,
            rows: rows.ok(),
        });
    }
    for region in regions {
        for service in LISTED {
            let rows = if Instant::now() < deadline {
                timeout_at(deadline, list(session, region, service))
                    .await
                    .ok()
                    .and_then(Result::ok)
            } else {
                None
            };
            listings.push(Listing {
                region: region.clone(),
                service,
                rows,
            });
        }
    }
    listings
}

type Tags = std::collections::BTreeMap<String, String>;

fn display(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(limit)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn tags<'a>(pairs: impl Iterator<Item = (Option<&'a str>, Option<&'a str>)>) -> Result<Tags> {
    let mut result = Tags::new();
    for (key, value) in pairs {
        let key = display(key.ok_or(INVALID)?, 128);
        if key.is_empty()
            || result.len() >= 100
            || result
                .insert(key, display(value.unwrap_or_default(), 256))
                .is_some()
        {
            return Err(INVALID);
        }
    }
    Ok(result)
}

fn resource(id: String, name: String, tags: Result<Tags>) -> Result<Observed> {
    if id.is_empty()
        || id.len() > 256
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err(INVALID);
    }
    let mut details = serde_json::Map::new();
    match tags {
        Ok(tags) => {
            if let Some(owner) = tags.get("Owner") {
                details.insert("ownerTag".into(), owner.clone().into());
            }
            let labels: Vec<_> = tags
                .into_iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            details.insert("tags".into(), labels.into());
        }
        Err(_) => {
            details.insert("ownerTagUnreadable".into(), Value::Bool(true));
        }
    }
    Ok(Observed {
        provider_id: id,
        name: display(&name, 300),
        details,
    })
}

/// A name AWS allows only letters, digits and hyphens in, safe to build an ARN from.
fn plain_name(name: String) -> Result<String> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(INVALID);
    }
    Ok(name)
}

async fn list(session: &Session, region: &str, service: &str) -> Result<Vec<Observed>> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(INVALID);
    }
    let partition = aws_partition(region);
    let account = &session.account;
    let config = session.regional(region);
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let mut token = None;
    loop {
        token = match service {
            "EC2" => {
                let page = aws_sdk_ec2::Client::new(&config)
                    .describe_instances()
                    .max_results(1000)
                    .set_next_token(token)
                    .send()
                    .await
                    .map_err(|_| INVALID)?;
                for instance in page.reservations().iter().flat_map(|r| r.instances()) {
                    let id = named(instance.instance_id())?;
                    if instance
                        .state()
                        .and_then(|s| s.name())
                        .ok_or(INVALID)?
                        .as_str()
                        == "terminated"
                    {
                        continue;
                    }
                    let labels = tags(instance.tags().iter().map(|t| (t.key(), t.value())));
                    let name = labels
                        .as_ref()
                        .ok()
                        .and_then(|t| t.get("Name"))
                        .filter(|v| !v.is_empty())
                        .unwrap_or(&id)
                        .clone();
                    rows.push(resource(id, name, labels)?);
                }
                page.next_token
            }
            "RDS" => {
                let page = db_instances_page(&aws_sdk_rds::Client::new(&config), token)
                    .send()
                    .await
                    .map_err(|_| INVALID)?;
                for db in page.db_instances() {
                    let name = named(db.db_instance_identifier())?;
                    let expected = format!("arn:{partition}:rds:{region}:{account}:db:{name}");
                    if db.db_instance_arn() != Some(expected.as_str())
                        || display(&name, 300) != name
                    {
                        return Err(INVALID);
                    }
                    rows.push(resource(
                        named(db.dbi_resource_id())?,
                        name,
                        tags(db.tag_list().iter().map(|t| (t.key(), t.value()))),
                    )?);
                }
                page.marker
            }
            "RDS cluster" => {
                let page = db_clusters_page(&aws_sdk_rds::Client::new(&config), None, token)
                    .send()
                    .await
                    .map_err(|_| INVALID)?;
                for db in page.db_clusters() {
                    let name = named(db.db_cluster_identifier())?;
                    let expected = format!("arn:{partition}:rds:{region}:{account}:cluster:{name}");
                    if db.db_cluster_arn() != Some(expected.as_str()) || display(&name, 300) != name
                    {
                        return Err(INVALID);
                    }
                    rows.push(resource(
                        named(db.db_cluster_resource_id())?,
                        name,
                        tags(db.tag_list().iter().map(|t| (t.key(), t.value()))),
                    )?);
                }
                page.marker
            }
            "Lambda" => {
                let client = aws_sdk_lambda::Client::new(&config);
                let page = client
                    .list_functions()
                    .set_marker(token)
                    .send()
                    .await
                    .map_err(|_| INVALID)?;
                for function in page.functions() {
                    let arn = named(function.function_arn())?;
                    let name = named(function.function_name())?;
                    if arn != format!("arn:{partition}:lambda:{region}:{account}:function:{name}") {
                        return Err(INVALID);
                    }
                    let labels = client
                        .list_tags()
                        .resource(&arn)
                        .send()
                        .await
                        .map_err(|_| INVALID)
                        .and_then(|output| {
                            tags(
                                output
                                    .tags()
                                    .into_iter()
                                    .flatten()
                                    .map(|(k, v)| (Some(k.as_str()), Some(v.as_str()))),
                            )
                        });
                    rows.push(resource(arn, name, labels)?);
                }
                page.next_marker
            }
            "S3" => {
                let mut url = endpoint(region, "s3", "/")?;
                url.query_pairs_mut()
                    .append_pair("bucket-region", region)
                    .append_pair("max-buckets", "1000");
                if let Some(cursor) = token {
                    url.query_pairs_mut()
                        .append_pair("continuation-token", &cursor);
                }
                let body = get(session, region, "s3", &url).await?;
                let root = xml::single_direct_child(&body, "ListAllMyBucketsResult")
                    .map_err(|_| INVALID)?
                    .ok_or(INVALID)?;
                if xml::direct_children(root, "Buckets")
                    .map_err(|_| INVALID)?
                    .len()
                    != 1
                {
                    return Err(INVALID);
                }
                let page = sigv4::parse_s3_buckets_xml(&body)?;
                for bucket in page.items {
                    if bucket.region.as_deref().is_some_and(|r| r != region) {
                        return Err(INVALID);
                    }
                    let labels = bucket_tags(session, region, &bucket.name).await;
                    rows.push(resource(bucket.name.clone(), bucket.name, labels)?);
                }
                page.next
            }
            "EKS" => {
                let mut url = endpoint(region, "eks", "/clusters")?;
                if let Some(cursor) = token {
                    url.query_pairs_mut().append_pair("nextToken", &cursor);
                }
                let page: Clusters =
                    serde_json::from_str(&get(session, region, "eks", &url).await?)
                        .map_err(|_| INVALID)?;
                for name in page.clusters {
                    if name.is_empty()
                        || name.len() > 100
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                        || !name.as_bytes()[0].is_ascii_alphanumeric()
                    {
                        return Err(INVALID);
                    }
                    let url = endpoint(region, "eks", &format!("/clusters/{name}"))?;
                    let labels = get(session, region, "eks", &url).await.and_then(|body| {
                        let data: Value = serde_json::from_str(&body).map_err(|_| INVALID)?;
                        let map = data
                            .pointer("/cluster/tags")
                            .and_then(Value::as_object)
                            .ok_or(INVALID)?;
                        tags(map.iter().map(|(k, v)| (Some(k.as_str()), v.as_str())))
                    });
                    rows.push(resource(name.clone(), name, labels)?);
                }
                page.next_token
            }
            "EFS" => {
                let page = storage::file_systems_page(&aws_sdk_efs::Client::new(&config), token)
                    .send()
                    .await
                    .map_err(|_| INVALID)?;
                for file_system in page.file_systems() {
                    let id = named(Some(file_system.file_system_id()))?;
                    let expected = format!(
                        "arn:{partition}:elasticfilesystem:{region}:{account}:file-system/{id}"
                    );
                    if file_system.file_system_arn() != Some(expected.as_str()) {
                        return Err(INVALID);
                    }
                    if file_system.life_cycle_state().as_str() == "deleted" {
                        continue;
                    }
                    let name = file_system
                        .name()
                        .filter(|name| !name.is_empty())
                        .unwrap_or(&id)
                        .to_owned();
                    rows.push(resource(
                        id,
                        name,
                        tags(
                            file_system
                                .tags()
                                .iter()
                                .map(|t| (Some(t.key()), Some(t.value()))),
                        ),
                    )?);
                }
                next_page(page.next_marker())
            }
            "ElastiCache" => {
                let page = storage::replication_groups_page(
                    &aws_sdk_elasticache::Client::new(&config),
                    token,
                )
                .send()
                .await
                .map_err(|_| INVALID)?;
                for group in page.replication_groups() {
                    let id = named(group.replication_group_id())?;
                    let expected = format!(
                        "arn:{partition}:elasticache:{region}:{account}:replicationgroup:{id}"
                    );
                    if group.arn() != Some(expected.as_str()) {
                        return Err(INVALID);
                    }
                    // The listing carries no tags, and no action the role documents reads them.
                    rows.push(resource(id.clone(), id, Err(INVALID))?);
                }
                next_page(page.marker())
            }
            "OpenSearch" => {
                for domain in storage::domains(&config).await? {
                    let name = plain_name(domain.name)?;
                    // The listing carries no tags, and no action the role documents reads them.
                    rows.push(resource(name.clone(), name, Err(INVALID))?);
                }
                None
            }
            "Redshift" => {
                let page =
                    storage::redshift_clusters_page(&aws_sdk_redshift::Client::new(&config), token)
                        .send()
                        .await
                        .map_err(|_| INVALID)?;
                for cluster in page.clusters() {
                    let name = plain_name(named(cluster.cluster_identifier())?)?;
                    // A cluster made again under the name has another namespace.
                    let namespace = cluster
                        .cluster_namespace_arn()
                        .and_then(|arn| arn.rsplit_once(":namespace:"))
                        .map_or(name.as_str(), |(_, id)| id);
                    rows.push(resource(
                        namespace.to_owned(),
                        name,
                        tags(cluster.tags().iter().map(|t| (t.key(), t.value()))),
                    )?);
                }
                next_page(page.marker())
            }
            _ => return Err(INVALID),
        };
        let Some(cursor) = &token else { break };
        if cursor.is_empty() || !seen.insert(cursor.clone()) {
            return Err(INVALID);
        }
    }
    let mut identities = HashSet::new();
    for row in &mut rows {
        let id = &row.provider_id;
        let arn = match service {
            "EC2" => format!("arn:{partition}:ec2:{region}:{account}:instance/{id}"),
            "RDS" => format!("arn:{partition}:rds:{region}:{account}:db:{}", row.name),
            "RDS cluster" => format!(
                "arn:{partition}:rds:{region}:{account}:cluster:{}",
                row.name
            ),
            "S3" => format!("arn:{partition}:s3:::{id}"),
            "EKS" => format!("arn:{partition}:eks:{region}:{account}:cluster/{id}"),
            "Lambda" => id.clone(),
            "EFS" => {
                format!("arn:{partition}:elasticfilesystem:{region}:{account}:file-system/{id}")
            }
            "ElastiCache" => {
                format!("arn:{partition}:elasticache:{region}:{account}:replicationgroup:{id}")
            }
            "OpenSearch" => format!("arn:{partition}:es:{region}:{account}:domain/{id}"),
            "Redshift" => format!(
                "arn:{partition}:redshift:{region}:{account}:cluster:{}",
                row.name
            ),
            _ => return Err(INVALID),
        };
        if arn.len() > 256
            || !identities.insert(arn.clone())
            || !arn
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
        {
            return Err(INVALID);
        }
        if arn != *id {
            row.details.insert("resourceId".into(), id.clone().into());
            row.provider_id = arn;
        }
        row.details.insert("region".into(), region.into());
        row.details.insert("service".into(), service.into());
    }
    Ok(rows)
}

/// Every CloudFront distribution of the account; None where CloudFront is not offered.
async fn distributions(session: &Session) -> Result<Option<Vec<Observed>>> {
    let listed = all_regional_service_pages(|token| posture::distributions(session, token)).await?;
    let RegionalService::Available(listed) = listed else {
        return Ok(None);
    };
    let partition = aws_partition(session.home_region());
    let mut identities = HashSet::new();
    let mut rows = Vec::with_capacity(listed.len());
    for distribution in listed {
        let id = plain_name(distribution.id)?;
        if !identities.insert(id.clone()) {
            return Err(INVALID);
        }
        let name = distribution.alias.unwrap_or(distribution.domain);
        // The listing carries no tags, and no action the role documents reads them.
        let mut row = resource(id.clone(), name, Err(INVALID))?;
        row.provider_id = format!(
            "arn:{partition}:cloudfront::{}:distribution/{id}",
            session.account
        );
        row.details.insert("resourceId".into(), id.into());
        row.details.insert("region".into(), GLOBAL.into());
        row.details.insert("service".into(), CLOUDFRONT.into());
        rows.push(row);
    }
    Ok(Some(rows))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Clusters {
    clusters: Vec<String>,
    next_token: Option<String>,
}

fn endpoint(region: &str, service: &str, path: &str) -> Result<Url> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(INVALID);
    }
    let suffix = sigv4::dns_suffix(region);
    Url::parse(&format!("https://{service}.{region}.{suffix}{path}")).map_err(|_| INVALID)
}

async fn get(session: &Session, region: &str, service: &str, url: &Url) -> Result<String> {
    let credentials = session.signing_credentials().await?;
    sigv4::execute_with_retry(
        || sigv4::get_text(session.http(), url, region, service, &credentials),
        tokio::time::sleep,
    )
    .await
    .map_err(|err| err.classify())
}

async fn bucket_tags(session: &Session, region: &str, bucket: &str) -> Result<Tags> {
    let body = match sigv4::s3_get_subresource(session, bucket, Some(region), "tagging").await {
        Ok(body) => body,
        Err(err) if err.code.as_deref() == Some("NoSuchTagSet") => return Ok(Tags::new()),
        Err(_) => return Err(INVALID),
    };
    let root = xml::single_direct_child(&body, "Tagging")
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    let set = xml::single_direct_child(root, "TagSet")
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    let mut pairs = Vec::new();
    for tag in xml::direct_children(set, "Tag")
        .map_err(|_| INVALID)?
        .into_iter()
        .flatten()
    {
        pairs.push((
            xml::direct_text(tag, "Key").map_err(|_| INVALID)?,
            xml::direct_text(tag, "Value").map_err(|_| INVALID)?,
        ));
    }
    tags(pairs.iter().map(|(k, v)| (k.as_deref(), v.as_deref())))
}
