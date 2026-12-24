//! The live reads of the data at rest tests and the Redshift exposure tests, and the
//! permission probes of those calls.

use aws_config::SdkConfig;
use aws_sdk_backup::operation::{
    list_backup_vaults::{ListBackupVaultsOutput, builders::ListBackupVaultsFluentBuilder},
    list_recovery_points_by_backup_vault::{
        ListRecoveryPointsByBackupVaultOutput,
        builders::ListRecoveryPointsByBackupVaultFluentBuilder,
    },
};
use aws_sdk_dax::operation::describe_clusters::{
    DescribeClustersOutput as DaxClustersOutput,
    builders::DescribeClustersFluentBuilder as DaxClustersFluentBuilder,
};
use aws_sdk_efs::operation::describe_file_systems::{
    DescribeFileSystemsOutput, builders::DescribeFileSystemsFluentBuilder,
};
use aws_sdk_elasticache::operation::describe_replication_groups::{
    DescribeReplicationGroupsOutput, builders::DescribeReplicationGroupsFluentBuilder,
};
use aws_sdk_opensearch::operation::{
    describe_domain::{DescribeDomainOutput, builders::DescribeDomainFluentBuilder},
    list_domain_names::ListDomainNamesOutput,
};
use aws_sdk_redshift::operation::describe_clusters::{
    DescribeClustersOutput, builders::DescribeClustersFluentBuilder,
};
use aws_sdk_redshiftserverless::operation::list_workgroups::{
    ListWorkgroupsOutput, builders::ListWorkgroupsFluentBuilder,
};

use super::{
    PROBE_NAME, Session, classify, named, next_page,
    resources::{PROBE_PAGE, granted_or_not_found},
};
use crate::aws_connector::source::{
    CallError, DaxCluster, Domain, DomainDetails, FileSystem, Page, RecoveryPoint, RedshiftCluster,
    ReplicationGroup, Workgroup,
};

/// The name a probe gives the one resource it asks for where [`PROBE_NAME`] is too long:
/// OpenSearch domain names take 3 to 28 characters, and DAX cluster names at most 20.
/// https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DescribeDomain.html
/// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_CreateCluster.html
const SHORT_PROBE_NAME: &str = "oc-permission-probe";

/// The largest page DescribeReplicationGroups documents for MaxRecords ("minimum 20; maximum
/// 100").
/// https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_DescribeReplicationGroups.html
const REPLICATION_GROUPS_PAGE: i32 = 100;

/// The largest page DescribeClusters documents for MaxRecords ("minimum 20, maximum 100").
/// https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeClusters.html
const REDSHIFT_CLUSTERS_PAGE: i32 = 100;

/// The largest page DAX DescribeClusters documents for MaxResults ("between 20 and 100").
/// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_DescribeClusters.html
const DAX_CLUSTERS_PAGE: i32 = 100;

/// The largest page the Backup listings document for MaxResults, 1 to 1000 on both
/// ListBackupVaults and ListRecoveryPointsByBackupVault.
/// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListBackupVaults.html
/// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListRecoveryPointsByBackupVault.html
const BACKUP_PAGE: i32 = 1000;
/// The largest page ListWorkgroups documents for maxResults, 1 to 100.
/// https://docs.aws.amazon.com/redshift-serverless/latest/APIReference/API_ListWorkgroups.html
const WORKGROUPS_PAGE: i32 = 100;

/// The answers that tell a probe of a named resource the read is allowed and the resource does
/// not exist.
mod missing {
    /// DescribeReplicationGroups: ReplicationGroupNotFoundFault.
    /// https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_DescribeReplicationGroups.html
    pub(super) const REPLICATION_GROUP: &[&str] = &["ReplicationGroupNotFoundFault"];
    /// DescribeDomain: ResourceNotFoundException.
    /// https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DescribeDomain.html
    pub(super) const DOMAIN: &[&str] = &["ResourceNotFoundException"];
    /// DescribeClusters: ClusterNotFound, the code of ClusterNotFoundFault.
    /// https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeClusters.html
    pub(super) const REDSHIFT_CLUSTER: &[&str] = &["ClusterNotFound"];
    /// DAX DescribeClusters: ClusterNotFoundFault.
    /// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_dax_DescribeClusters.html
    pub(super) const DAX_CLUSTER: &[&str] = &["ClusterNotFoundFault"];
    /// ListRecoveryPointsByBackupVault: ResourceNotFoundException, for a vault that does not
    /// exist.
    /// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListRecoveryPointsByBackupVault.html
    pub(super) const BACKUP_VAULT: &[&str] = &["ResourceNotFoundException"];
}

/// The harmless read that probes one action of the data at rest tests and the Redshift
/// exposure tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StorageProbe {
    FileSystems,
    ReplicationGroups,
    DomainNames,
    Domain,
    RedshiftClusters,
    DaxClusters,
    BackupVaults,
    RecoveryPoints,
    Workgroups,
}

impl StorageProbe {
    pub(super) fn of(action: &str) -> Option<Self> {
        Some(match action {
            "elasticfilesystem:DescribeFileSystems" => Self::FileSystems,
            "elasticache:DescribeReplicationGroups" => Self::ReplicationGroups,
            "es:ListDomainNames" => Self::DomainNames,
            "es:DescribeDomain" => Self::Domain,
            "redshift:DescribeClusters" => Self::RedshiftClusters,
            "dax:DescribeClusters" => Self::DaxClusters,
            "backup:ListBackupVaults" => Self::BackupVaults,
            "backup:ListRecoveryPointsByBackupVault" => Self::RecoveryPoints,
            "redshift-serverless:ListWorkgroups" => Self::Workgroups,
            _ => return None,
        })
    }
}

/// One page of DescribeFileSystems. EFS sets its own page size, 100 file systems, and answers
/// NextMarker while more remain, so no page size is set.
/// https://docs.aws.amazon.com/efs/latest/ug/API_DescribeFileSystems.html
pub(super) fn file_systems_page(
    client: &aws_sdk_efs::Client,
    token: Option<String>,
) -> DescribeFileSystemsFluentBuilder {
    client.describe_file_systems().set_marker(token)
}

/// The DescribeFileSystems probe: only a file system whose creation token is the probe name,
/// which no file system of the account is expected to carry, so a probe that is allowed lists
/// nothing.
fn file_systems_probe(client: &aws_sdk_efs::Client) -> DescribeFileSystemsFluentBuilder {
    client.describe_file_systems().creation_token(PROBE_NAME)
}

/// A file system as the listing gives it; one without its ID is unreadable.
fn listed_file_system(
    file_system: &aws_sdk_efs::types::FileSystemDescription,
) -> Result<FileSystem, CallError> {
    Ok(FileSystem {
        id: named(Some(file_system.file_system_id()))?,
        name: file_system
            .name()
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        encrypted: file_system.encrypted(),
    })
}

/// The file systems of one page of DescribeFileSystems.
fn file_systems_listing(output: &DescribeFileSystemsOutput) -> Result<Page<FileSystem>, CallError> {
    Ok(Page {
        items: output
            .file_systems()
            .iter()
            .map(listed_file_system)
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_marker()),
    })
}

/// One page of the file systems in the Region of `config`.
pub(super) async fn file_systems(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<FileSystem>, CallError> {
    let output = file_systems_page(&aws_sdk_efs::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    file_systems_listing(&output)
}

/// One page of DescribeReplicationGroups.
pub(super) fn replication_groups_page(
    client: &aws_sdk_elasticache::Client,
    token: Option<String>,
) -> DescribeReplicationGroupsFluentBuilder {
    client
        .describe_replication_groups()
        .max_records(REPLICATION_GROUPS_PAGE)
        .set_marker(token)
}

/// The DescribeReplicationGroups probe names one replication group by [`PROBE_NAME`], so a
/// probe that is allowed reads nothing: ElastiCache answers that no such group exists.
fn replication_groups_probe(
    client: &aws_sdk_elasticache::Client,
) -> DescribeReplicationGroupsFluentBuilder {
    client
        .describe_replication_groups()
        .replication_group_id(PROBE_NAME)
}

/// A replication group as the listing gives it; one without its ID is unreadable.
fn listed_replication_group(
    group: &aws_sdk_elasticache::types::ReplicationGroup,
) -> Result<ReplicationGroup, CallError> {
    Ok(ReplicationGroup {
        id: named(group.replication_group_id())?,
        engine: group
            .engine()
            .filter(|engine| !engine.is_empty())
            .map(str::to_owned),
        encryption_type: group
            .storage_encryption_type()
            .map(|kind| kind.as_str().to_owned()),
        at_rest_enabled: group.at_rest_encryption_enabled(),
    })
}

/// The replication groups of one page of DescribeReplicationGroups.
fn replication_groups_listing(
    output: &DescribeReplicationGroupsOutput,
) -> Result<Page<ReplicationGroup>, CallError> {
    Ok(Page {
        items: output
            .replication_groups()
            .iter()
            .map(listed_replication_group)
            .collect::<Result<_, _>>()?,
        next: next_page(output.marker()),
    })
}

/// One page of the replication groups in the Region of `config`.
pub(super) async fn replication_groups(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<ReplicationGroup>, CallError> {
    let output = replication_groups_page(&aws_sdk_elasticache::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    replication_groups_listing(&output)
}

/// The domains of ListDomainNames; one without its name leaves the listing unreadable.
fn domains_listing(output: &ListDomainNamesOutput) -> Result<Vec<Domain>, CallError> {
    output
        .domain_names()
        .iter()
        .map(|domain| {
            Ok(Domain {
                name: named(domain.domain_name())?,
                engine: domain
                    .engine_type()
                    .map(|engine| engine.as_str().to_owned()),
            })
        })
        .collect()
}

/// The domains of both engines in the Region of `config`. ListDomainNames sets no engine
/// type, so it answers OpenSearch and Elasticsearch domains alike, and it does not page.
/// https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_ListDomainNames.html
pub(super) async fn domains(config: &SdkConfig) -> Result<Vec<Domain>, CallError> {
    let output = aws_sdk_opensearch::Client::new(config)
        .list_domain_names()
        .send()
        .await
        .map_err(|error| classify(&error))?;
    domains_listing(&output)
}

/// The DescribeDomain read of one domain.
fn domain_read(client: &aws_sdk_opensearch::Client, domain: &str) -> DescribeDomainFluentBuilder {
    client.describe_domain().domain_name(domain)
}

/// `EncryptionAtRestOptions.Enabled` and `VPCOptions` as DescribeDomain gives them.
fn domain_status_details(output: &DescribeDomainOutput) -> DomainDetails {
    let Some(status) = output.domain_status() else {
        return DomainDetails {
            has_status: false,
            encrypted_at_rest: None,
            has_vpc_options: false,
            vpc_id: None,
        };
    };
    let encrypted_at_rest = status
        .encryption_at_rest_options()
        .and_then(|options| options.enabled());
    let (has_vpc_options, vpc_id) = match status.vpc_options() {
        Some(vpc) => (
            true,
            vpc.vpc_id()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_owned),
        ),
        None => (false, None),
    };
    DomainDetails {
        has_status: true,
        encrypted_at_rest,
        has_vpc_options,
        vpc_id,
    }
}

/// Encryption at rest and VPC placement details of one domain in the Region of `config`.
pub(super) async fn domain_details(
    config: &SdkConfig,
    domain: &str,
) -> Result<DomainDetails, CallError> {
    let output = domain_read(&aws_sdk_opensearch::Client::new(config), domain)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(domain_status_details(&output))
}

/// One page of DescribeClusters.
pub(super) fn redshift_clusters_page(
    client: &aws_sdk_redshift::Client,
    token: Option<String>,
) -> DescribeClustersFluentBuilder {
    client
        .describe_clusters()
        .max_records(REDSHIFT_CLUSTERS_PAGE)
        .set_marker(token)
}

/// The DescribeClusters probe names one cluster by [`PROBE_NAME`], so a probe that is allowed
/// reads nothing: Redshift answers that no such cluster exists.
fn redshift_clusters_probe(client: &aws_sdk_redshift::Client) -> DescribeClustersFluentBuilder {
    client.describe_clusters().cluster_identifier(PROBE_NAME)
}

/// The clusters of one page of DescribeClusters, with the settings the Redshift tests judge;
/// one without its identifier leaves the page unreadable. A VPC security group membership
/// without its group ID leaves that cluster's security groups unknown, never one fewer.
fn redshift_clusters_listing(
    output: &DescribeClustersOutput,
) -> Result<Page<RedshiftCluster>, CallError> {
    Ok(Page {
        items: output
            .clusters()
            .iter()
            .map(|cluster| {
                Ok(RedshiftCluster {
                    id: named(cluster.cluster_identifier())?,
                    encrypted: cluster.encrypted(),
                    public: cluster.publicly_accessible(),
                    port: cluster.endpoint().and_then(|endpoint| endpoint.port()),
                    security_groups: cluster
                        .vpc_security_groups()
                        .iter()
                        .map(|group| {
                            group
                                .vpc_security_group_id()
                                .filter(|group| !group.is_empty())
                                .map(str::to_owned)
                        })
                        .collect(),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.marker()),
    })
}

/// One page of the provisioned clusters in the Region of `config`.
pub(super) async fn redshift_clusters(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<RedshiftCluster>, CallError> {
    let output = redshift_clusters_page(&aws_sdk_redshift::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    redshift_clusters_listing(&output)
}

/// One page of DAX DescribeClusters.
fn dax_clusters_page(
    client: &aws_sdk_dax::Client,
    token: Option<String>,
) -> DaxClustersFluentBuilder {
    client
        .describe_clusters()
        .max_results(DAX_CLUSTERS_PAGE)
        .set_next_token(token)
}

/// The DAX DescribeClusters probe names one cluster by the short probe name, so a probe that
/// is allowed reads nothing: DAX answers that no such cluster exists.
fn dax_clusters_probe(client: &aws_sdk_dax::Client) -> DaxClustersFluentBuilder {
    client.describe_clusters().cluster_names(SHORT_PROBE_NAME)
}

/// The clusters of one page of DAX DescribeClusters, each setting as DAX spelled it; one
/// without its name leaves the page unreadable.
fn dax_clusters_listing(output: &DaxClustersOutput) -> Result<Page<DaxCluster>, CallError> {
    Ok(Page {
        items: output
            .clusters()
            .iter()
            .map(|cluster| {
                Ok(DaxCluster {
                    name: named(cluster.cluster_name())?,
                    at_rest: cluster
                        .sse_description()
                        .and_then(|sse| sse.status())
                        .map(|status| status.as_str().to_owned()),
                    endpoint: cluster
                        .cluster_endpoint_encryption_type()
                        .map(|kind| kind.as_str().to_owned()),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// One page of the DAX clusters in the Region of `config`.
pub(super) async fn dax_clusters(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<DaxCluster>, CallError> {
    let output = dax_clusters_page(&aws_sdk_dax::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    dax_clusters_listing(&output)
}

/// One page of ListBackupVaults.
fn backup_vaults_page(
    client: &aws_sdk_backup::Client,
    token: Option<String>,
) -> ListBackupVaultsFluentBuilder {
    client
        .list_backup_vaults()
        .max_results(BACKUP_PAGE)
        .set_next_token(token)
}

/// The ListBackupVaults probe reads at most one vault.
fn backup_vaults_probe(client: &aws_sdk_backup::Client) -> ListBackupVaultsFluentBuilder {
    client.list_backup_vaults().max_results(PROBE_PAGE)
}

/// The vault names of one page of ListBackupVaults; a vault without its name leaves the page
/// unreadable.
fn backup_vaults_listing(output: &ListBackupVaultsOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .backup_vault_list()
            .iter()
            .map(|vault| named(vault.backup_vault_name()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// One page of the backup vault names in the Region of `config`.
pub(super) async fn backup_vaults(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = backup_vaults_page(&aws_sdk_backup::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    backup_vaults_listing(&output)
}

/// One page of ListRecoveryPointsByBackupVault for one vault.
fn recovery_points_page(
    client: &aws_sdk_backup::Client,
    vault: &str,
    token: Option<String>,
) -> ListRecoveryPointsByBackupVaultFluentBuilder {
    client
        .list_recovery_points_by_backup_vault()
        .backup_vault_name(vault)
        .max_results(BACKUP_PAGE)
        .set_next_token(token)
}

/// The ListRecoveryPointsByBackupVault probe names one vault by [`PROBE_NAME`], which no vault
/// of the account is expected to carry, and reads at most one recovery point, so a probe that
/// is allowed reads nothing: AWS Backup answers that no such vault exists.
fn recovery_points_probe(
    client: &aws_sdk_backup::Client,
) -> ListRecoveryPointsByBackupVaultFluentBuilder {
    recovery_points_page(client, PROBE_NAME, None).max_results(PROBE_PAGE)
}

/// A recovery point as the listing gives it, named by the last segment of its ARN's resource,
/// the part after the account ID, so the name never holds the account; one without an ARN,
/// whose ARN has no resource part, or whose resource ends empty, is unreadable.
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
fn listed_recovery_point(
    point: &aws_sdk_backup::types::RecoveryPointByBackupVault,
) -> Result<RecoveryPoint, CallError> {
    let arn = named(point.recovery_point_arn())?;
    let resource = named(arn.splitn(6, ':').nth(5))?;
    Ok(RecoveryPoint {
        id: named(resource.rsplit([':', '/']).next())?,
        resource_type: point
            .resource_type()
            .filter(|kind| !kind.is_empty())
            .map(str::to_owned),
        encrypted: point.is_encrypted(),
    })
}

/// The recovery points of one page of ListRecoveryPointsByBackupVault.
fn recovery_points_listing(
    output: &ListRecoveryPointsByBackupVaultOutput,
) -> Result<Page<RecoveryPoint>, CallError> {
    Ok(Page {
        items: output
            .recovery_points()
            .iter()
            .map(listed_recovery_point)
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// One page of the recovery points in one vault in the Region of `config`.
pub(super) async fn recovery_points(
    config: &SdkConfig,
    vault: &str,
    token: Option<String>,
) -> Result<Page<RecoveryPoint>, CallError> {
    let output = recovery_points_page(&aws_sdk_backup::Client::new(config), vault, token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    recovery_points_listing(&output)
}

/// One page of ListWorkgroups.
fn workgroups_page(
    client: &aws_sdk_redshiftserverless::Client,
    token: Option<String>,
) -> ListWorkgroupsFluentBuilder {
    client
        .list_workgroups()
        .max_results(WORKGROUPS_PAGE)
        .set_next_token(token)
}

/// The ListWorkgroups probe reads at most one workgroup.
fn workgroups_probe(client: &aws_sdk_redshiftserverless::Client) -> ListWorkgroupsFluentBuilder {
    client.list_workgroups().max_results(PROBE_PAGE)
}

/// The workgroups of one page of ListWorkgroups; one without its name leaves the page
/// unreadable.
fn workgroups_listing(output: &ListWorkgroupsOutput) -> Result<Page<Workgroup>, CallError> {
    Ok(Page {
        items: output
            .workgroups()
            .iter()
            .map(|workgroup| {
                Ok(Workgroup {
                    name: named(workgroup.workgroup_name())?,
                    public: workgroup.publicly_accessible(),
                })
            })
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// One page of the Redshift Serverless workgroups in the Region of `config`.
pub(super) async fn workgroups(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<Workgroup>, CallError> {
    let output = workgroups_page(&aws_sdk_redshiftserverless::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    workgroups_listing(&output)
}

/// Probes one action. A listing reads only the probe name where the API takes one, and is
/// granted only by a success or by the documented answer that the named resource does not
/// exist; a refusal means the permission is missing, and any other answer proves nothing.
pub(super) async fn probe(
    session: &Session,
    probe: StorageProbe,
    region: &str,
) -> Result<(), CallError> {
    let config = session.regional(region);
    match probe {
        StorageProbe::FileSystems => file_systems_probe(&aws_sdk_efs::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        StorageProbe::ReplicationGroups => {
            replication_groups_probe(&aws_sdk_elasticache::Client::new(&config))
                .send()
                .await
                .map(drop)
                .or_else(|error| granted_or_not_found(&error, missing::REPLICATION_GROUP))
        }
        StorageProbe::DomainNames => aws_sdk_opensearch::Client::new(&config)
            .list_domain_names()
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        StorageProbe::Domain => {
            domain_read(&aws_sdk_opensearch::Client::new(&config), SHORT_PROBE_NAME)
                .send()
                .await
                .map(drop)
                .or_else(|error| granted_or_not_found(&error, missing::DOMAIN))
        }
        StorageProbe::RedshiftClusters => {
            redshift_clusters_probe(&aws_sdk_redshift::Client::new(&config))
                .send()
                .await
                .map(drop)
                .or_else(|error| granted_or_not_found(&error, missing::REDSHIFT_CLUSTER))
        }
        StorageProbe::DaxClusters => dax_clusters_probe(&aws_sdk_dax::Client::new(&config))
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::DAX_CLUSTER)),
        StorageProbe::BackupVaults => backup_vaults_probe(&aws_sdk_backup::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        StorageProbe::RecoveryPoints => {
            recovery_points_probe(&aws_sdk_backup::Client::new(&config))
                .send()
                .await
                .map(drop)
                .or_else(|error| granted_or_not_found(&error, missing::BACKUP_VAULT))
        }
        StorageProbe::Workgroups => {
            workgroups_probe(&aws_sdk_redshiftserverless::Client::new(&config))
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error))
        }
    }
}
