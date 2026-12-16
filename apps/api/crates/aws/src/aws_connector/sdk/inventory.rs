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

use super::{Session, db_clusters_page, db_instances_page, named, sigv4, xml};
use crate::aws_connector::source::CallError;

type Result<T> = std::result::Result<T, CallError>;
const INVALID: CallError = CallError::Unavailable;

pub(crate) struct Listing {
    region: String,
    service: &'static str,
    rows: Option<Vec<Observed>>,
}

impl Listing {
    pub(crate) async fn store(
        self,
        connection: &mut PgConnection,
        workspace: &str,
        account: &str,
        at: DateTime<Utc>,
    ) -> std::result::Result<(), sqlx::Error> {
        let source = format!("{account}/{}/{}", self.region, self.service);
        asset_inventory::reconcile(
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
        Ok(())
    }
}

pub(crate) async fn read(session: &Session, regions: &[String], deadline: Instant) -> Vec<Listing> {
    let mut listings = Vec::new();
    for region in regions {
        for service in ["EC2", "RDS", "RDS cluster", "S3", "Lambda", "EKS"] {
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

fn resource(id: String, name: String, owner: Result<Option<String>>) -> Result<Observed> {
    if id.trim().is_empty() || id.len() > 256 || id.contains('\0') || name.contains('\0') {
        return Err(INVALID);
    }
    let mut details = serde_json::Map::new();
    match owner {
        Ok(Some(tag)) if !tag.contains('\0') => {
            details.insert("ownerTag".into(), Value::String(tag));
        }
        Ok(None) => {}
        _ => {
            details.insert("ownerTagUnreadable".into(), Value::Bool(true));
        }
    }
    Ok(Observed {
        provider_id: id,
        name,
        details,
    })
}

async fn list(session: &Session, region: &str, service: &str) -> Result<Vec<Observed>> {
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
                    let tag = |key: &str| {
                        instance
                            .tags()
                            .iter()
                            .find(|t| t.key() == Some(key))
                            .and_then(|t| t.value())
                            .map(str::to_owned)
                    };
                    rows.push(resource(
                        id.clone(),
                        tag("Name").unwrap_or(id),
                        Ok(tag("Owner")),
                    )?);
                }
                page.next_token
            }
            "RDS" => {
                let page = db_instances_page(&aws_sdk_rds::Client::new(&config), token)
                    .send()
                    .await
                    .map_err(|_| INVALID)?;
                for db in page.db_instances() {
                    rows.push(resource(
                        named(db.dbi_resource_id())?,
                        named(db.db_instance_identifier())?,
                        Ok(rds_owner(db.tag_list())),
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
                    rows.push(resource(
                        named(db.db_cluster_resource_id())?,
                        named(db.db_cluster_identifier())?,
                        Ok(rds_owner(db.tag_list())),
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
                    let owner = client
                        .list_tags()
                        .resource(&arn)
                        .send()
                        .await
                        .map(|output| output.tags().and_then(|tags| tags.get("Owner")).cloned())
                        .map_err(|_| INVALID);
                    rows.push(resource(arn, named(function.function_name())?, owner)?);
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
                    let owner = bucket_owner(session, region, &bucket.name).await;
                    rows.push(resource(bucket.name.clone(), bucket.name, owner)?);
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
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                        || !name.as_bytes()[0].is_ascii_alphanumeric()
                    {
                        return Err(INVALID);
                    }
                    let url = endpoint(region, "eks", &format!("/clusters/{name}"))?;
                    let owner = get(session, region, "eks", &url).await.and_then(|body| {
                        let data: Value = serde_json::from_str(&body).map_err(|_| INVALID)?;
                        let tags = data
                            .pointer("/cluster/tags")
                            .and_then(Value::as_object)
                            .ok_or(INVALID)?;
                        Ok(tags.get("Owner").and_then(Value::as_str).map(str::to_owned))
                    });
                    rows.push(resource(name.clone(), name, owner)?);
                }
                page.next_token
            }
            _ => return Err(INVALID),
        };
        let Some(cursor) = &token else { break };
        if cursor.is_empty() || !seen.insert(cursor.clone()) {
            return Err(INVALID);
        }
    }
    for row in &mut rows {
        row.details.insert("region".into(), region.into());
        row.details.insert("service".into(), service.into());
    }
    Ok(rows)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Clusters {
    clusters: Vec<String>,
    next_token: Option<String>,
}

fn rds_owner(tags: &[aws_sdk_rds::types::Tag]) -> Option<String> {
    tags.iter()
        .find(|tag| tag.key() == Some("Owner"))
        .and_then(|tag| tag.value())
        .map(str::to_owned)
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

async fn bucket_owner(session: &Session, region: &str, bucket: &str) -> Result<Option<String>> {
    let body = match sigv4::s3_get_subresource(session, bucket, Some(region), "tagging").await {
        Ok(body) => body,
        Err(err) if err.code.as_deref() == Some("NoSuchTagSet") => return Ok(None),
        Err(_) => return Err(INVALID),
    };
    let root = xml::single_direct_child(&body, "Tagging")
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    let set = xml::single_direct_child(root, "TagSet")
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    for tag in xml::direct_children(set, "Tag")
        .map_err(|_| INVALID)?
        .into_iter()
        .flatten()
    {
        if xml::direct_text(tag, "Key")
            .map_err(|_| INVALID)?
            .as_deref()
            == Some("Owner")
        {
            return xml::direct_text(tag, "Value").map_err(|_| INVALID);
        }
    }
    Ok(None)
}
