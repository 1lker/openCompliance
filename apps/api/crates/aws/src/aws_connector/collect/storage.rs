//! The tests that find data stored without encryption at rest, per selected Region. Each reads
//! its listings of a Region to their last page by the run's deadline, and judges every resource
//! a listing returns. A resource whose encryption the service did not report, or reported with a
//! value its API reference does not document, is a gap that names the call and the resource,
//! never a pass.

use super::Failure;
use tokio::time::Instant;

use super::{Evaluation, Gap, RegionVerdict, all_pages, by, rds::counted, redshift, regional};
use crate::aws_connector::{
    rules,
    source::{
        CallError, DaxCluster, Domain, DomainDetails, FileSystem, RecoveryPoint, RedshiftCluster,
        ReplicationGroup, Source,
    },
};

const FILE_SYSTEMS_CALL: &str = "EFS DescribeFileSystems";
const REPLICATION_GROUPS_CALL: &str = "ElastiCache DescribeReplicationGroups";
pub(super) const DOMAINS_CALL: &str = "OpenSearch ListDomainNames";
pub(super) const DOMAIN_CALL: &str = "OpenSearch DescribeDomain";
const DAX_CLUSTERS_CALL: &str = "DAX DescribeClusters";
const BACKUP_VAULTS_CALL: &str = "Backup ListBackupVaults";
const RECOVERY_POINTS_CALL: &str = "Backup ListRecoveryPointsByBackupVault";

/// Every selected Region's OpenSearch/Elasticsearch domains and their `DescribeDomain` details,
/// read once and shared by `aws-opensearch-encrypted-at-rest` and `aws-opensearch-in-vpc`.
pub(crate) type RegionalDomains = Vec<(
    String,
    Result<Vec<(Domain, Result<DomainDetails, CallError>)>, CallError>,
)>;

/// What one Region's reads found for one test: one sentence for each resource that fails, the
/// reads that left a gap, and whether any read answered.
#[derive(Default)]
struct Found {
    failures: Vec<Failure>,
    gaps: Vec<Gap>,
    read: bool,
}

impl Found {
    /// The items of a listing read to its last page; a listing that failed is a gap that names
    /// the call.
    fn listed<T>(&mut self, call: &str, listing: Result<Vec<T>, CallError>) -> Vec<T> {
        match listing {
            Ok(items) => {
                self.read = true;
                items
            }
            Err(error) => {
                self.gaps.push(Gap::call(call, error));
                Vec::new()
            }
        }
    }

    /// A resource the call said nothing about, or something the test cannot read.
    fn unread(&mut self, call: &str, detail: String) {
        self.gaps.push(Gap::unreadable_for(call, detail));
    }

    /// The Region's verdict: each failure stands next to any gap, and a gap is never a pass.
    fn verdict(self, passes: String) -> RegionVerdict {
        if self.failures.is_empty() && self.gaps.is_empty() {
            RegionVerdict::Pass(passes)
        } else {
            RegionVerdict::Findings {
                failures: self.failures,
                unproven: Vec::new(),
                read: self.read,
                gaps: self.gaps,
            }
        }
    }
}

/// What a Region that passes says: how many resources were read and that each is encrypted.
fn all_encrypted(count: usize, noun: &str) -> String {
    if count == 0 {
        format!("No {noun}.")
    } else {
        format!("{} read; each is encrypted at rest.", counted(count, noun))
    }
}

/// A file system in evidence text: its ID, and its name when it has one.
fn file_system(listed: &FileSystem) -> String {
    match listed.name.as_deref().filter(|name| !name.is_empty()) {
        Some(name) => format!("file system {} ({name})", listed.id),
        None => format!("file system {}", listed.id),
    }
}

/// `aws-efs-encrypted`: the `Encrypted` flag of every EFS file system the account owns, in
/// every selected Region (Security Hub CSPM EFS.1 and EFS.8).
/// https://docs.aws.amazon.com/efs/latest/ug/API_DescribeFileSystems.html
pub(crate) async fn file_systems_encrypted<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut found = Found::default();
        let listing = by(
            deadline,
            all_pages(|token| source.file_systems(region, token)),
        )
        .await
        .map(|listed| {
            source.left_out().keep(
                &[rules::EFS_ENCRYPTED],
                ("EFS", region),
                listed,
                |file_system| &file_system.id,
            )
        });
        let file_systems = found.listed(FILE_SYSTEMS_CALL, listing);
        for listed in &file_systems {
            let name = file_system(listed);
            match listed.encrypted {
                Some(true) => {}
                Some(false) => found.failures.push(Failure::of(
                    format!("efs-file-system/{region}/{}", listed.id),
                    format!("EFS {name} ({region})"),
                    format!("The {name} is not encrypted at rest."),
                )),
                None => found.unread(
                    FILE_SYSTEMS_CALL,
                    format!(
                        "{FILE_SYSTEMS_CALL} did not say whether the {name} is encrypted at rest."
                    ),
                ),
            }
        }
        let passes = all_encrypted(file_systems.len(), "file system");
        verdicts.push((
            region.clone(),
            super::empty_or(found.verdict(passes), file_systems.is_empty()),
        ));
    }
    regional(
        "EFS file systems",
        "Amazon EFS DescribeFileSystems",
        verdicts,
    )
}

/// A resource in evidence text with its engine, when the service named one.
fn with_engine(name: String, engine: Option<&str>) -> String {
    match engine.filter(|engine| !engine.is_empty()) {
        Some(engine) => format!("{name} ({engine})"),
        None => name,
    }
}

/// Whether ElastiCache says a replication group is encrypted at rest. `StorageEncryptionType`
/// is read first: the ReplicationGroup reference names it the effective encryption state and
/// says encryption at rest may be on while `AtRestEncryptionEnabled` is false. Without the type,
/// only `AtRestEncryptionEnabled` true settles it; false, or neither field, is unknown, and the
/// error says why.
/// https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_ReplicationGroup.html
fn group_encrypted(group: &ReplicationGroup) -> Result<bool, String> {
    match group.encryption_type.as_deref() {
        Some("sse-elasticache" | "sse-kms") => Ok(true),
        Some("none") => Ok(false),
        Some(other) => Err(format!(
            "it reports an encryption type ElastiCache does not document: {other}"
        )),
        None => match group.at_rest_enabled {
            Some(true) => Ok(true),
            Some(false) => Err(
                "it reports AtRestEncryptionEnabled false and no StorageEncryptionType, which alone does not rule encryption at rest out"
                    .to_owned(),
            ),
            None => Err("it reports no encryption state".to_owned()),
        },
    }
}

/// `aws-elasticache-replication-group-encrypted-at-rest`: every Valkey and Redis OSS
/// replication group of the account, in every selected Region (Security Hub CSPM
/// ElastiCache.4).
/// https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_DescribeReplicationGroups.html
pub(crate) async fn replication_groups_encrypted<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut found = Found::default();
        let listing = by(
            deadline,
            all_pages(|token| source.replication_groups(region, token)),
        )
        .await
        .map(|listed| {
            source.left_out().keep(
                &[rules::ELASTICACHE_ENCRYPTED],
                ("ElastiCache", region),
                listed,
                |group| &group.id,
            )
        });
        let groups = found.listed(REPLICATION_GROUPS_CALL, listing);
        for group in &groups {
            let name = with_engine(
                format!("replication group {}", group.id),
                group.engine.as_deref(),
            );
            match group_encrypted(group) {
                Ok(true) => {}
                Ok(false) => found
                    .failures
                    .push(Failure::of(format!("elasticache-replication-group/{region}/{}", group.id), format!("ElastiCache {name} ({region})"), format!("The {name} is not encrypted at rest."))),
                Err(why) => found.unread(
                    REPLICATION_GROUPS_CALL,
                    format!(
                        "{REPLICATION_GROUPS_CALL} did not say whether the {name} is encrypted at rest: {why}."
                    ),
                ),
            }
        }
        let passes = all_encrypted(groups.len(), "replication group");
        verdicts.push((
            region.clone(),
            super::empty_or(found.verdict(passes), groups.is_empty()),
        ));
    }
    regional(
        "ElastiCache replication groups",
        "Amazon ElastiCache DescribeReplicationGroups",
        verdicts,
    )
}

/// A domain in evidence text with its engine, when the service named one.
pub(super) fn domain_label(listed: &Domain) -> String {
    with_engine(format!("domain {}", listed.name), listed.engine.as_deref())
}

/// Reads every selected Region's OpenSearch/Elasticsearch domain list and `DescribeDomain`
/// details once for reuse across `aws-opensearch-encrypted-at-rest` and `aws-opensearch-in-vpc`.
/// https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_ListDomainNames.html
/// https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DescribeDomain.html
pub(crate) async fn read_domains<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalDomains {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let listing = by(deadline, source.domains(region)).await.map(|listed| {
            source.left_out().keep(
                &[rules::OPENSEARCH_ENCRYPTED, rules::OPENSEARCH_IN_VPC],
                ("OpenSearch", region),
                listed,
                |domain| &domain.name,
            )
        });
        let region_read = match listing {
            Err(error) => Err(error),
            Ok(domains) => {
                let mut described = Vec::with_capacity(domains.len());
                for listed in domains {
                    let details = by(deadline, source.domain_details(region, &listed.name)).await;
                    described.push((listed, details));
                }
                Ok(described)
            }
        };
        out.push((region.clone(), region_read));
    }
    out
}

/// `aws-opensearch-encrypted-at-rest`: `EncryptionAtRestOptions.Enabled` of every OpenSearch
/// and Elasticsearch domain of the account, in every selected Region (Security Hub CSPM
/// Opensearch.1 and ES.1).
pub(crate) fn domains_encrypted_from_reads(domains: &RegionalDomains) -> Evaluation {
    let mut verdicts = Vec::with_capacity(domains.len());
    for (region, region_read) in domains {
        let mut found = Found::default();
        let entries = match region_read {
            Ok(entries) => {
                found.read = true;
                entries.as_slice()
            }
            Err(error) => {
                found.gaps.push(Gap::call(DOMAINS_CALL, *error));
                &[]
            }
        };
        for (listed, details_res) in entries {
            let name = domain_label(listed);
            match details_res {
                Ok(details) => match details.encrypted_at_rest {
                    Some(true) => {}
                    Some(false) => found.failures.push(Failure::of(
                        format!("opensearch-domain/{region}/{}", listed.name),
                        format!("OpenSearch {name} ({region})"),
                        format!("The {name} is not encrypted at rest."),
                    )),
                    None => found.unread(
                        DOMAIN_CALL,
                        format!(
                            "{DOMAIN_CALL} did not say whether the {name} is encrypted at rest."
                        ),
                    ),
                },
                Err(error) => found.gaps.push(Gap::call_for(DOMAIN_CALL, &name, *error)),
            }
        }
        let passes = all_encrypted(entries.len(), "domain");
        verdicts.push((
            region.clone(),
            super::empty_or(found.verdict(passes), entries.is_empty()),
        ));
    }
    regional(
        "OpenSearch domains",
        "Amazon OpenSearch Service ListDomainNames and DescribeDomain",
        verdicts,
    )
}

/// `aws-redshift-encrypted-at-rest`: the `Encrypted` flag of every provisioned Redshift cluster
/// of the account, in every selected Region (Security Hub CSPM Redshift.10).
/// https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeClusters.html
pub(crate) fn redshift_clusters_encrypted(clusters: &redshift::Clusters) -> Evaluation {
    let mut verdicts = Vec::new();
    for (region, listing) in clusters {
        let mut found = Found::default();
        let clusters: Vec<RedshiftCluster> = found.listed(redshift::CLUSTERS_CALL, listing.clone());
        for cluster in &clusters {
            let name = format!("cluster {}", cluster.id);
            match cluster.encrypted {
                Some(true) => {}
                Some(false) => found.failures.push(Failure::of(
                    format!("redshift-cluster/{region}/{}", cluster.id),
                    format!("Redshift {name} ({region})"),
                    format!("The {name} is not encrypted at rest."),
                )),
                None => found.unread(
                    redshift::CLUSTERS_CALL,
                    format!(
                        "{} did not say whether the {name} is encrypted at rest.",
                        redshift::CLUSTERS_CALL
                    ),
                ),
            }
        }
        let passes = all_encrypted(clusters.len(), "cluster");
        verdicts.push((
            region.clone(),
            super::empty_or(found.verdict(passes), clusters.is_empty()),
        ));
    }
    regional(
        "Redshift clusters",
        "Amazon Redshift DescribeClusters",
        verdicts,
    )
}

/// What a DAX cluster's encryption at rest says, by `SSEDescription.Status`: only `ENABLED`
/// encrypts; `ENABLING`, `DISABLING` and `DISABLED` are documented states that do not, and any
/// other value is unknown.
/// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_SSEDescription.html
fn dax_at_rest(status: &str) -> Option<bool> {
    match status {
        "ENABLED" => Some(true),
        "ENABLING" | "DISABLING" | "DISABLED" => Some(false),
        _ => None,
    }
}

/// What a DAX cluster's endpoint encryption says: `TLS` encrypts in transit, `NONE` does not,
/// and any other value is unknown.
/// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_Cluster.html
fn dax_endpoint(kind: &str) -> Option<bool> {
    match kind {
        "TLS" => Some(true),
        "NONE" => Some(false),
        _ => None,
    }
}

/// `aws-dax-encryption`: the encryption at rest and the endpoint encryption of every DAX
/// cluster of the account, in every selected Region (Security Hub CSPM DynamoDB.3 and
/// DynamoDB.7). Each setting is judged on its own; a value DAX did not report, or one its
/// reference does not document, is a gap that names the cluster and the field.
/// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_DescribeClusters.html
pub(crate) async fn dax_clusters_encrypted<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut found = Found::default();
        let listing = by(
            deadline,
            all_pages(|token| source.dax_clusters(region, token)),
        )
        .await;
        let clusters: Vec<DaxCluster> = found.listed(DAX_CLUSTERS_CALL, listing);
        for cluster in &clusters {
            let name = format!("DAX cluster {}", cluster.name);
            match cluster.at_rest.as_deref().map(|status| (status, dax_at_rest(status))) {
                Some((_, Some(true))) => {}
                Some((status, Some(false))) => found.failures.push(Failure::of(format!("dax-cluster/{region}/{}", cluster.name), format!("DAX cluster {} ({region})", cluster.name), format!(
                    "The {name} is not encrypted at rest: its SSEDescription status is {status}."
                ))),
                Some((status, None)) => found.unread(
                    DAX_CLUSTERS_CALL,
                    format!(
                        "{DAX_CLUSTERS_CALL} reported an SSEDescription status DAX does not document for the {name}: {status}."
                    ),
                ),
                None => found.unread(
                    DAX_CLUSTERS_CALL,
                    format!(
                        "{DAX_CLUSTERS_CALL} did not say whether the {name} is encrypted at rest."
                    ),
                ),
            }
            match cluster.endpoint.as_deref().map(|kind| (kind, dax_endpoint(kind))) {
                Some((_, Some(true))) => {}
                Some((_, Some(false))) => found.failures.push(Failure::of(format!("dax-cluster/{region}/{}", cluster.name), format!("DAX cluster {} ({region})", cluster.name), format!(
                    "The {name} endpoint does not use TLS: its ClusterEndpointEncryptionType is NONE."
                ))),
                Some((kind, None)) => found.unread(
                    DAX_CLUSTERS_CALL,
                    format!(
                        "{DAX_CLUSTERS_CALL} reported an endpoint encryption type DAX does not document for the {name}: {kind}."
                    ),
                ),
                None => found.unread(
                    DAX_CLUSTERS_CALL,
                    format!(
                        "{DAX_CLUSTERS_CALL} did not say whether the {name} endpoint uses TLS."
                    ),
                ),
            }
        }
        let passes = if clusters.is_empty() {
            "No DAX cluster.".to_owned()
        } else {
            format!(
                "{} read; each is encrypted at rest and its endpoint uses TLS.",
                counted(clusters.len(), "DAX cluster")
            )
        };
        verdicts.push((
            region.clone(),
            super::empty_or(found.verdict(passes), clusters.is_empty()),
        ));
    }
    regional("DAX clusters", "Amazon DAX DescribeClusters", verdicts)
}

/// A recovery point in evidence text: its ID, its resource type when Backup named one, and
/// its vault.
fn recovery_point(point: &RecoveryPoint, vault: &str) -> String {
    let id = with_engine(
        format!("recovery point {}", point.id),
        point.resource_type.as_deref(),
    );
    format!("{id} in vault {vault}")
}

/// `aws-backup-recovery-points-encrypted`: `IsEncrypted` of every recovery point in every
/// backup vault of the account, in every selected Region (Security Hub CSPM Backup.1). The
/// vaults are listed first, because ListRecoveryPointsByBackupVault reads one vault; a vault
/// whose recovery points could not be read is a gap that names it.
/// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListBackupVaults.html
/// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListRecoveryPointsByBackupVault.html
pub(crate) async fn recovery_points_encrypted<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut found = Found::default();
        let listing = by(
            deadline,
            all_pages(|token| source.backup_vaults(region, token)),
        )
        .await;
        let vaults = found.listed(BACKUP_VAULTS_CALL, listing);
        let mut points = 0;
        for vault in &vaults {
            let listing = by(
                deadline,
                all_pages(|token| source.recovery_points(region, vault, token)),
            )
            .await;
            match listing {
                Ok(listed) => {
                    points += listed.len();
                    for point in listed.iter().filter(|point| !point.encrypted) {
                        found.failures.push(Failure::of(
                            format!("backup-recovery-point/{region}/{}", point.id),
                            format!("Backup recovery point {} ({region})", point.id),
                            format!("The {} is not encrypted.", recovery_point(point, vault)),
                        ));
                    }
                }
                Err(error) => {
                    found.gaps.push(Gap::call_for(
                        RECOVERY_POINTS_CALL,
                        &format!("vault {vault}"),
                        error,
                    ));
                }
            }
        }
        let passes = if vaults.is_empty() {
            "No backup vault.".to_owned()
        } else if points == 0 {
            format!(
                "No recovery point in {}.",
                counted(vaults.len(), "backup vault")
            )
        } else {
            format!(
                "{} in {} read; each is encrypted.",
                counted(points, "recovery point"),
                counted(vaults.len(), "backup vault")
            )
        };
        verdicts.push((
            region.clone(),
            super::empty_or(found.verdict(passes), points == 0),
        ));
    }
    regional(
        "AWS Backup recovery points",
        "AWS Backup ListBackupVaults and ListRecoveryPointsByBackupVault",
        verdicts,
    )
}
