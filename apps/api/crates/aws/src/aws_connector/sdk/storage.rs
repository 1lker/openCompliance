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
fn file_systems_page(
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
fn replication_groups_page(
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
            subnet_ids: Vec::new(),
            security_group_ids: Vec::new(),
        };
    };
    let encrypted_at_rest = status
        .encryption_at_rest_options()
        .and_then(|options| options.enabled());
    let (has_vpc_options, vpc_id, subnet_ids, security_group_ids) = match status.vpc_options() {
        Some(vpc) => (
            true,
            vpc.vpc_id()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_owned),
            vpc.subnet_ids()
                .iter()
                .map(|id| id.trim())
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .collect(),
            vpc.security_group_ids()
                .iter()
                .map(|id| id.trim())
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .collect(),
        ),
        None => (false, None, Vec::new(), Vec::new()),
    };
    DomainDetails {
        has_status: true,
        encrypted_at_rest,
        has_vpc_options,
        vpc_id,
        subnet_ids,
        security_group_ids,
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
fn redshift_clusters_page(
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

#[cfg(test)]
mod tests {
    use aws_sdk_efs::types::{
        FileSystemDescription, FileSystemSize, LifeCycleState, PerformanceMode,
    };

    use aws_sdk_elasticache::types::StorageEncryptionType;
    use aws_sdk_opensearch::types::{
        DomainInfo, DomainStatus, EncryptionAtRestOptions, EngineType, VpcDerivedInfo,
    };

    use super::{
        CallError, DAX_CLUSTERS_PAGE, DaxCluster, DaxClustersOutput, DescribeClustersOutput,
        DescribeDomainOutput, DescribeFileSystemsOutput, DescribeReplicationGroupsOutput, Domain,
        DomainDetails, FileSystem, ListDomainNamesOutput, PROBE_NAME, REDSHIFT_CLUSTERS_PAGE,
        REPLICATION_GROUPS_PAGE, RedshiftCluster, ReplicationGroup, SHORT_PROBE_NAME, StorageProbe,
        dax_clusters_listing, dax_clusters_page, dax_clusters_probe, domain_read,
        domain_status_details, domains_listing, file_systems_listing, file_systems_page,
        file_systems_probe, redshift_clusters_listing, redshift_clusters_page,
        redshift_clusters_probe, replication_groups_listing, replication_groups_page,
        replication_groups_probe,
    };
    use aws_sdk_dax::types::{ClusterEndpointEncryptionType, SseDescription, SseStatus};

    use super::{
        BACKUP_PAGE, ListBackupVaultsOutput, ListRecoveryPointsByBackupVaultOutput, PROBE_PAGE,
        RecoveryPoint, backup_vaults_listing, backup_vaults_page, backup_vaults_probe,
        recovery_points_listing, recovery_points_page, recovery_points_probe,
    };
    use super::{
        ListWorkgroupsOutput, WORKGROUPS_PAGE, Workgroup, granted_or_not_found, missing,
        workgroups_listing, workgroups_page, workgroups_probe,
    };

    fn elasticache_client() -> aws_sdk_elasticache::Client {
        aws_sdk_elasticache::Client::from_conf(
            aws_sdk_elasticache::Config::builder()
                .behavior_version(aws_sdk_elasticache::config::BehaviorVersion::latest())
                .region(aws_sdk_elasticache::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn efs_client() -> aws_sdk_efs::Client {
        aws_sdk_efs::Client::from_conf(
            aws_sdk_efs::Config::builder()
                .behavior_version(aws_sdk_efs::config::BehaviorVersion::latest())
                .region(aws_sdk_efs::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn file_system(id: &str, name: Option<&str>, encrypted: Option<bool>) -> FileSystemDescription {
        FileSystemDescription::builder()
            .owner_id("111122223333")
            .creation_token("console-1")
            .file_system_id(id)
            .creation_time(aws_sdk_efs::primitives::DateTime::from_secs(0))
            .life_cycle_state(LifeCycleState::Available)
            .number_of_mount_targets(1)
            .size_in_bytes(FileSystemSize::builder().value(6144).build())
            .performance_mode(PerformanceMode::GeneralPurpose)
            .set_name(name.map(str::to_owned))
            .set_encrypted(encrypted)
            .set_tags(Some(Vec::new()))
            .build()
            .unwrap()
    }

    /// The listing passes the marker on and sets no page size; the probe asks only for the
    /// probe name's creation token.
    #[test]
    fn the_file_system_listing_pages_by_marker_and_the_probe_names_one_token() {
        let client = efs_client();
        let first = file_systems_page(&client, None);
        assert!(first.as_input().get_marker().is_none());
        assert!(first.as_input().get_max_items().is_none());
        let next = file_systems_page(&client, Some("page-2".to_owned()));
        assert_eq!(next.as_input().get_marker().as_deref(), Some("page-2"));
        let probe = file_systems_probe(&client);
        assert_eq!(
            probe.as_input().get_creation_token().as_deref(),
            Some(PROBE_NAME)
        );
        assert!(probe.as_input().get_file_system_id().is_none());
        assert_eq!(
            StorageProbe::of("elasticfilesystem:DescribeFileSystems"),
            Some(StorageProbe::FileSystems)
        );
    }

    /// A file system carries its ID, name and flag into the listing; a missing flag stays
    /// unknown, and a file system without its ID leaves the page unreadable.
    #[test]
    fn a_file_system_keeps_its_encryption_unknown_when_efs_did_not_say() {
        let output = DescribeFileSystemsOutput::builder()
            .file_systems(file_system(
                "fs-0123456789abcdef0",
                Some("uploads"),
                Some(true),
            ))
            .file_systems(file_system("fs-0fedcba9876543210", None, Some(false)))
            .file_systems(file_system("fs-00000000000000001", Some(""), None))
            .next_marker("page-2")
            .build();
        let page = file_systems_listing(&output).unwrap();
        assert_eq!(
            page.items,
            vec![
                FileSystem {
                    id: "fs-0123456789abcdef0".to_owned(),
                    name: Some("uploads".to_owned()),
                    encrypted: Some(true),
                },
                FileSystem {
                    id: "fs-0fedcba9876543210".to_owned(),
                    name: None,
                    encrypted: Some(false),
                },
                FileSystem {
                    id: "fs-00000000000000001".to_owned(),
                    name: None,
                    encrypted: None,
                },
            ]
        );
        assert_eq!(page.next.as_deref(), Some("page-2"));
        let last = DescribeFileSystemsOutput::builder().next_marker("").build();
        assert_eq!(file_systems_listing(&last).unwrap().next, None);
        let unnamed = DescribeFileSystemsOutput::builder()
            .file_systems(file_system("", None, Some(true)))
            .build();
        assert_eq!(file_systems_listing(&unnamed), Err(CallError::Unavailable));
    }

    /// The replication group listing asks for the largest documented page and passes the
    /// marker on; the probe names one group by the probe name.
    #[test]
    fn the_replication_group_listing_pages_by_marker_and_the_probe_names_one_group() {
        let client = elasticache_client();
        let next = replication_groups_page(&client, Some("marker-2".to_owned()));
        assert_eq!(
            *next.as_input().get_max_records(),
            Some(REPLICATION_GROUPS_PAGE)
        );
        assert_eq!(next.as_input().get_marker().as_deref(), Some("marker-2"));
        assert!(next.as_input().get_replication_group_id().is_none());
        let probe = replication_groups_probe(&client);
        assert_eq!(
            probe.as_input().get_replication_group_id().as_deref(),
            Some(PROBE_NAME)
        );
        assert_eq!(
            StorageProbe::of("elasticache:DescribeReplicationGroups"),
            Some(StorageProbe::ReplicationGroups)
        );
    }

    /// A replication group carries its encryption type, as ElastiCache spelled it, and its
    /// flag into the listing; a missing field stays unknown, and a group without its ID leaves
    /// the page unreadable.
    #[test]
    fn a_replication_group_keeps_what_elasticache_said_about_encryption() {
        let output = DescribeReplicationGroupsOutput::builder()
            .replication_groups(
                aws_sdk_elasticache::types::ReplicationGroup::builder()
                    .replication_group_id("sessions")
                    .engine("valkey")
                    .storage_encryption_type(StorageEncryptionType::SseKms)
                    .at_rest_encryption_enabled(false)
                    .build(),
            )
            .replication_groups(
                aws_sdk_elasticache::types::ReplicationGroup::builder()
                    .replication_group_id("legacy-cache")
                    .engine("")
                    .storage_encryption_type(StorageEncryptionType::from("sse-other"))
                    .build(),
            )
            .replication_groups(
                aws_sdk_elasticache::types::ReplicationGroup::builder()
                    .replication_group_id("plain")
                    .build(),
            )
            .marker("marker-2")
            .build();
        let page = replication_groups_listing(&output).unwrap();
        assert_eq!(
            page.items,
            vec![
                ReplicationGroup {
                    id: "sessions".to_owned(),
                    engine: Some("valkey".to_owned()),
                    encryption_type: Some("sse-kms".to_owned()),
                    at_rest_enabled: Some(false),
                },
                ReplicationGroup {
                    id: "legacy-cache".to_owned(),
                    engine: None,
                    encryption_type: Some("sse-other".to_owned()),
                    at_rest_enabled: None,
                },
                ReplicationGroup {
                    id: "plain".to_owned(),
                    engine: None,
                    encryption_type: None,
                    at_rest_enabled: None,
                },
            ]
        );
        assert_eq!(page.next.as_deref(), Some("marker-2"));
        let unnamed = DescribeReplicationGroupsOutput::builder()
            .replication_groups(aws_sdk_elasticache::types::ReplicationGroup::builder().build())
            .build();
        assert_eq!(
            replication_groups_listing(&unnamed),
            Err(CallError::Unavailable)
        );
    }

    fn opensearch_client() -> aws_sdk_opensearch::Client {
        aws_sdk_opensearch::Client::from_conf(
            aws_sdk_opensearch::Config::builder()
                .behavior_version(aws_sdk_opensearch::config::BehaviorVersion::latest())
                .region(aws_sdk_opensearch::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn described(options: Option<EncryptionAtRestOptions>) -> DescribeDomainOutput {
        DescribeDomainOutput::builder()
            .domain_status(
                DomainStatus::builder()
                    .domain_id("111122223333/search")
                    .domain_name("search")
                    .arn("arn:aws:es:us-east-1:111122223333:domain/search")
                    .set_encryption_at_rest_options(options)
                    .build()
                    .unwrap(),
            )
            .build()
    }

    /// The listing keeps each domain's engine as the service spelled it, and a domain
    /// without its name leaves the listing unreadable; the DescribeDomain read names one
    /// domain, and its probe names the short probe name, which fits a domain name.
    #[test]
    fn domains_are_listed_with_their_engine_and_read_one_by_one() {
        let output = ListDomainNamesOutput::builder()
            .domain_names(
                DomainInfo::builder()
                    .domain_name("search")
                    .engine_type(EngineType::OpenSearch)
                    .build(),
            )
            .domain_names(DomainInfo::builder().domain_name("legacy-logs").build())
            .build();
        assert_eq!(
            domains_listing(&output).unwrap(),
            vec![
                Domain {
                    name: "search".to_owned(),
                    engine: Some("OpenSearch".to_owned()),
                },
                Domain {
                    name: "legacy-logs".to_owned(),
                    engine: None,
                },
            ]
        );
        let unnamed = ListDomainNamesOutput::builder()
            .domain_names(
                DomainInfo::builder()
                    .engine_type(EngineType::Elasticsearch)
                    .build(),
            )
            .build();
        assert_eq!(domains_listing(&unnamed), Err(CallError::Unavailable));
        let client = opensearch_client();
        assert_eq!(
            domain_read(&client, "search")
                .as_input()
                .get_domain_name()
                .as_deref(),
            Some("search")
        );
        assert!((3..=28).contains(&SHORT_PROBE_NAME.len()));
        assert_eq!(
            StorageProbe::of("es:ListDomainNames"),
            Some(StorageProbe::DomainNames)
        );
        assert_eq!(
            StorageProbe::of("es:DescribeDomain"),
            Some(StorageProbe::Domain)
        );
    }

    /// DescribeDomain's encryption flag and VPC options are read as given; missing status,
    /// missing options, or a missing flag stay unknown.
    #[test]
    fn a_domain_keeps_its_encryption_unknown_when_the_service_did_not_say() {
        assert_eq!(
            domain_status_details(&described(Some(
                EncryptionAtRestOptions::builder().enabled(true).build()
            ))),
            DomainDetails {
                has_status: true,
                encrypted_at_rest: Some(true),
                has_vpc_options: false,
                vpc_id: None,
                subnet_ids: Vec::new(),
                security_group_ids: Vec::new(),
            }
        );
        assert_eq!(
            domain_status_details(&described(Some(
                EncryptionAtRestOptions::builder().enabled(false).build()
            )))
            .encrypted_at_rest,
            Some(false)
        );
        assert_eq!(
            domain_status_details(&described(Some(EncryptionAtRestOptions::builder().build())))
                .encrypted_at_rest,
            None
        );
        assert_eq!(
            domain_status_details(&described(None)).encrypted_at_rest,
            None
        );
        assert_eq!(
            domain_status_details(&DescribeDomainOutput::builder().build()),
            DomainDetails {
                has_status: false,
                encrypted_at_rest: None,
                has_vpc_options: false,
                vpc_id: None,
                subnet_ids: Vec::new(),
                security_group_ids: Vec::new(),
            }
        );
        let in_vpc = DescribeDomainOutput::builder()
            .domain_status(
                DomainStatus::builder()
                    .domain_id("111122223333/search")
                    .domain_name("search")
                    .arn("arn:aws:es:us-east-1:111122223333:domain/search")
                    .encryption_at_rest_options(
                        EncryptionAtRestOptions::builder().enabled(true).build(),
                    )
                    .vpc_options(
                        VpcDerivedInfo::builder()
                            .vpc_id("vpc-12345678")
                            .subnet_ids("subnet-aaa")
                            .security_group_ids("sg-bbb")
                            .build(),
                    )
                    .build()
                    .unwrap(),
            )
            .build();
        assert_eq!(
            domain_status_details(&in_vpc),
            DomainDetails {
                has_status: true,
                encrypted_at_rest: Some(true),
                has_vpc_options: true,
                vpc_id: Some("vpc-12345678".to_owned()),
                subnet_ids: vec!["subnet-aaa".to_owned()],
                security_group_ids: vec!["sg-bbb".to_owned()],
            }
        );
    }

    fn redshift_client() -> aws_sdk_redshift::Client {
        aws_sdk_redshift::Client::from_conf(
            aws_sdk_redshift::Config::builder()
                .behavior_version(aws_sdk_redshift::config::BehaviorVersion::latest())
                .region(aws_sdk_redshift::config::Region::new("us-east-1"))
                .build(),
        )
    }

    /// The cluster listing asks for the largest documented page and passes the marker on;
    /// the probe names one cluster by the probe name.
    #[test]
    fn the_redshift_listing_pages_by_marker_and_the_probe_names_one_cluster() {
        let client = redshift_client();
        let next = redshift_clusters_page(&client, Some("marker-2".to_owned()));
        assert_eq!(
            *next.as_input().get_max_records(),
            Some(REDSHIFT_CLUSTERS_PAGE)
        );
        assert_eq!(next.as_input().get_marker().as_deref(), Some("marker-2"));
        assert!(next.as_input().get_cluster_identifier().is_none());
        let probe = redshift_clusters_probe(&client);
        assert_eq!(
            probe.as_input().get_cluster_identifier().as_deref(),
            Some(PROBE_NAME)
        );
        assert_eq!(
            StorageProbe::of("redshift:DescribeClusters"),
            Some(StorageProbe::RedshiftClusters)
        );
    }

    /// A cluster carries its identifier, encryption, public access, port and security groups
    /// into the listing; a missing setting stays unknown, a security group membership without
    /// its group ID leaves the cluster's groups unknown rather than one fewer, and a cluster
    /// without its identifier leaves the page unreadable.
    #[test]
    fn a_redshift_cluster_keeps_its_settings_unknown_when_redshift_did_not_say() {
        let membership = |id: Option<&str>| {
            aws_sdk_redshift::types::VpcSecurityGroupMembership::builder()
                .set_vpc_security_group_id(id.map(str::to_owned))
                .status("active")
                .build()
        };
        let output = DescribeClustersOutput::builder()
            .clusters(
                aws_sdk_redshift::types::Cluster::builder()
                    .cluster_identifier("warehouse")
                    .encrypted(true)
                    .publicly_accessible(false)
                    .endpoint(
                        aws_sdk_redshift::types::Endpoint::builder()
                            .port(5439)
                            .build(),
                    )
                    .vpc_security_groups(membership(Some("sg-0123456789abcdef0")))
                    .build(),
            )
            .clusters(
                aws_sdk_redshift::types::Cluster::builder()
                    .cluster_identifier("staging")
                    .encrypted(false)
                    .publicly_accessible(true)
                    .build(),
            )
            .clusters(
                aws_sdk_redshift::types::Cluster::builder()
                    .cluster_identifier("reports")
                    .build(),
            )
            .clusters(
                aws_sdk_redshift::types::Cluster::builder()
                    .cluster_identifier("archive")
                    .vpc_security_groups(membership(Some("sg-0123456789abcdef0")))
                    .vpc_security_groups(membership(None))
                    .build(),
            )
            .clusters(
                aws_sdk_redshift::types::Cluster::builder()
                    .cluster_identifier("events")
                    .vpc_security_groups(membership(Some("")))
                    .build(),
            )
            .marker("marker-2")
            .build();
        let page = redshift_clusters_listing(&output).unwrap();
        assert_eq!(
            page.items,
            vec![
                RedshiftCluster {
                    id: "warehouse".to_owned(),
                    encrypted: Some(true),
                    public: Some(false),
                    port: Some(5439),
                    security_groups: Some(vec!["sg-0123456789abcdef0".to_owned()]),
                },
                RedshiftCluster {
                    id: "staging".to_owned(),
                    encrypted: Some(false),
                    public: Some(true),
                    port: None,
                    security_groups: Some(Vec::new()),
                },
                RedshiftCluster {
                    id: "reports".to_owned(),
                    encrypted: None,
                    public: None,
                    port: None,
                    security_groups: Some(Vec::new()),
                },
                RedshiftCluster {
                    id: "archive".to_owned(),
                    encrypted: None,
                    public: None,
                    port: None,
                    security_groups: None,
                },
                RedshiftCluster {
                    id: "events".to_owned(),
                    encrypted: None,
                    public: None,
                    port: None,
                    security_groups: None,
                },
            ]
        );
        assert_eq!(page.next.as_deref(), Some("marker-2"));
        let unnamed = DescribeClustersOutput::builder()
            .clusters(
                aws_sdk_redshift::types::Cluster::builder()
                    .encrypted(true)
                    .build(),
            )
            .build();
        assert_eq!(
            redshift_clusters_listing(&unnamed),
            Err(CallError::Unavailable)
        );
    }

    fn dax_client() -> aws_sdk_dax::Client {
        aws_sdk_dax::Client::from_conf(
            aws_sdk_dax::Config::builder()
                .behavior_version(aws_sdk_dax::config::BehaviorVersion::latest())
                .region(aws_sdk_dax::config::Region::new("us-east-1"))
                .build(),
        )
    }

    /// The DAX listing asks for the largest documented page and passes the token on; the
    /// probe names one cluster by the short probe name, which fits a DAX cluster name.
    #[test]
    fn the_dax_listing_pages_by_token_and_the_probe_names_one_cluster() {
        let client = dax_client();
        let next = dax_clusters_page(&client, Some("token-2".to_owned()));
        assert_eq!(*next.as_input().get_max_results(), Some(DAX_CLUSTERS_PAGE));
        assert_eq!(next.as_input().get_next_token().as_deref(), Some("token-2"));
        assert!(next.as_input().get_cluster_names().is_none());
        let probe = dax_clusters_probe(&client);
        assert_eq!(
            probe.as_input().get_cluster_names().as_deref(),
            Some(&[SHORT_PROBE_NAME.to_owned()][..])
        );
        assert!(SHORT_PROBE_NAME.len() <= 20);
        assert_eq!(
            StorageProbe::of("dax:DescribeClusters"),
            Some(StorageProbe::DaxClusters)
        );
    }

    /// A DAX cluster carries both settings into the listing as DAX spelled them; a missing
    /// setting stays unknown, and a cluster without its name leaves the page unreadable.
    #[test]
    fn a_dax_cluster_keeps_both_settings_as_dax_reported_them() {
        let output = DaxClustersOutput::builder()
            .clusters(
                aws_sdk_dax::types::Cluster::builder()
                    .cluster_name("cache")
                    .sse_description(SseDescription::builder().status(SseStatus::Enabled).build())
                    .cluster_endpoint_encryption_type(ClusterEndpointEncryptionType::Tls)
                    .build(),
            )
            .clusters(
                aws_sdk_dax::types::Cluster::builder()
                    .cluster_name("legacy")
                    .sse_description(SseDescription::builder().build())
                    .build(),
            )
            .next_token("token-2")
            .build();
        let page = dax_clusters_listing(&output).unwrap();
        assert_eq!(
            page.items,
            vec![
                DaxCluster {
                    name: "cache".to_owned(),
                    at_rest: Some("ENABLED".to_owned()),
                    endpoint: Some("TLS".to_owned()),
                },
                DaxCluster {
                    name: "legacy".to_owned(),
                    at_rest: None,
                    endpoint: None,
                },
            ]
        );
        assert_eq!(page.next.as_deref(), Some("token-2"));
        let unnamed = DaxClustersOutput::builder()
            .clusters(aws_sdk_dax::types::Cluster::builder().build())
            .build();
        assert_eq!(dax_clusters_listing(&unnamed), Err(CallError::Unavailable));
    }

    fn redshift_serverless_client() -> aws_sdk_redshiftserverless::Client {
        aws_sdk_redshiftserverless::Client::from_conf(
            aws_sdk_redshiftserverless::Config::builder()
                .behavior_version(aws_sdk_redshiftserverless::config::BehaviorVersion::latest())
                .region(aws_sdk_redshiftserverless::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn backup_client() -> aws_sdk_backup::Client {
        aws_sdk_backup::Client::from_conf(
            aws_sdk_backup::Config::builder()
                .behavior_version(aws_sdk_backup::config::BehaviorVersion::latest())
                .region(aws_sdk_backup::config::Region::new("us-east-1"))
                .build(),
        )
    }

    /// Both Backup listings ask for the largest documented page and pass the token on; the
    /// recovery point listing names its vault.
    #[test]
    fn the_backup_listings_page_by_token_and_name_their_vault() {
        let client = backup_client();
        let vaults = backup_vaults_page(&client, Some("token-2".to_owned()));
        assert_eq!(*vaults.as_input().get_max_results(), Some(BACKUP_PAGE));
        assert_eq!(
            vaults.as_input().get_next_token().as_deref(),
            Some("token-2")
        );
        let points = recovery_points_page(&client, "Default", Some("token-3".to_owned()));
        assert_eq!(*points.as_input().get_max_results(), Some(BACKUP_PAGE));
        assert_eq!(
            points.as_input().get_next_token().as_deref(),
            Some("token-3")
        );
        assert_eq!(
            points.as_input().get_backup_vault_name().as_deref(),
            Some("Default")
        );
        assert_eq!(
            StorageProbe::of("backup:ListBackupVaults"),
            Some(StorageProbe::BackupVaults)
        );
        assert_eq!(
            StorageProbe::of("backup:ListRecoveryPointsByBackupVault"),
            Some(StorageProbe::RecoveryPoints)
        );
    }

    /// The vault name ListRecoveryPointsByBackupVault takes: 2 to 50 letters, digits, hyphens
    /// and underscores.
    /// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListRecoveryPointsByBackupVault.html
    const VAULT_NAME_LENGTH: std::ops::RangeInclusive<usize> = 2..=50;

    /// The Backup and Redshift Serverless probes read at most one item, and the recovery point
    /// probe names one vault by the probe name, which is a vault name the API takes.
    #[test]
    fn the_backup_and_workgroup_probes_read_at_most_one_item() {
        let client = backup_client();
        let vaults = backup_vaults_probe(&client);
        assert_eq!(*vaults.as_input().get_max_results(), Some(PROBE_PAGE));
        assert!(vaults.as_input().get_next_token().is_none());
        let points = recovery_points_probe(&client);
        assert_eq!(*points.as_input().get_max_results(), Some(PROBE_PAGE));
        assert!(points.as_input().get_next_token().is_none());
        assert_eq!(
            points.as_input().get_backup_vault_name().as_deref(),
            Some(PROBE_NAME)
        );
        assert!(VAULT_NAME_LENGTH.contains(&PROBE_NAME.len()));
        assert!(
            PROBE_NAME
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        let workgroups = workgroups_probe(&redshift_serverless_client());
        assert_eq!(*workgroups.as_input().get_max_results(), Some(PROBE_PAGE));
        assert!(workgroups.as_input().get_next_token().is_none());
    }

    /// Vaults are listed by name; a recovery point is named by the last segment of its ARN,
    /// so no account ID reaches the evidence, and keeps its resource type and flag. A vault
    /// or recovery point without its name or ARN leaves the page unreadable.
    #[test]
    fn a_recovery_point_is_named_without_the_account() {
        let vaults = ListBackupVaultsOutput::builder()
            .backup_vault_list(
                aws_sdk_backup::types::BackupVaultListMember::builder()
                    .backup_vault_name("Default")
                    .build(),
            )
            .next_token("token-2")
            .build();
        let page = backup_vaults_listing(&vaults).unwrap();
        assert_eq!(page.items, vec!["Default".to_owned()]);
        assert_eq!(page.next.as_deref(), Some("token-2"));
        let unnamed = ListBackupVaultsOutput::builder()
            .backup_vault_list(aws_sdk_backup::types::BackupVaultListMember::builder().build())
            .build();
        assert_eq!(backup_vaults_listing(&unnamed), Err(CallError::Unavailable));

        let point = |arn: &str, kind: Option<&str>, encrypted: bool| {
            aws_sdk_backup::types::RecoveryPointByBackupVault::builder()
                .recovery_point_arn(arn)
                .set_resource_type(kind.map(str::to_owned))
                .is_encrypted(encrypted)
                .build()
        };
        let output = ListRecoveryPointsByBackupVaultOutput::builder()
            .recovery_points(point(
                "arn:aws:backup:us-east-1:111122223333:recovery-point:1EB3B5E7-9EB0-435A-A80B-108B488B0D45",
                Some("EFS"),
                true,
            ))
            .recovery_points(point(
                "arn:aws:ec2:us-east-1::snapshot/snap-0123456789abcdef0",
                Some("EBS"),
                false,
            ))
            .recovery_points(point(
                "arn:aws:rds:us-east-1:111122223333:snapshot:awsbackup:job-be59cf2a",
                None,
                true,
            ))
            .build();
        let page = recovery_points_listing(&output).unwrap();
        assert_eq!(
            page.items,
            vec![
                RecoveryPoint {
                    id: "1EB3B5E7-9EB0-435A-A80B-108B488B0D45".to_owned(),
                    resource_type: Some("EFS".to_owned()),
                    encrypted: true,
                },
                RecoveryPoint {
                    id: "snap-0123456789abcdef0".to_owned(),
                    resource_type: Some("EBS".to_owned()),
                    encrypted: false,
                },
                RecoveryPoint {
                    id: "job-be59cf2a".to_owned(),
                    resource_type: None,
                    encrypted: true,
                },
            ]
        );
        assert!(
            page.items
                .iter()
                .all(|point| !point.id.contains("111122223333"))
        );
        assert_eq!(page.next, None);
        for broken in [
            ListRecoveryPointsByBackupVaultOutput::builder()
                .recovery_points(
                    aws_sdk_backup::types::RecoveryPointByBackupVault::builder().build(),
                )
                .build(),
            ListRecoveryPointsByBackupVaultOutput::builder()
                .recovery_points(point("arn:aws:backup:us-east-1:111122223333:", None, true))
                .build(),
            ListRecoveryPointsByBackupVaultOutput::builder()
                .recovery_points(point("arn:aws:backup:us-east-1:111122223333", None, true))
                .build(),
            ListRecoveryPointsByBackupVaultOutput::builder()
                .recovery_points(point("111122223333", None, true))
                .build(),
        ] {
            assert_eq!(
                recovery_points_listing(&broken),
                Err(CallError::Unavailable)
            );
        }
    }

    /// The workgroup listing asks for the largest documented page and passes the token on; a
    /// workgroup keeps its public access setting, a missing one stays unknown, and one without
    /// its name leaves the page unreadable.
    #[test]
    fn a_workgroup_keeps_its_public_access_unknown_when_the_service_did_not_say() {
        let client = redshift_serverless_client();
        let next = workgroups_page(&client, Some("token-2".to_owned()));
        assert_eq!(*next.as_input().get_max_results(), Some(WORKGROUPS_PAGE));
        assert_eq!(next.as_input().get_next_token().as_deref(), Some("token-2"));
        assert_eq!(
            StorageProbe::of("redshift-serverless:ListWorkgroups"),
            Some(StorageProbe::Workgroups)
        );
        let output = ListWorkgroupsOutput::builder()
            .workgroups(
                aws_sdk_redshiftserverless::types::Workgroup::builder()
                    .workgroup_name("analytics")
                    .publicly_accessible(true)
                    .build(),
            )
            .workgroups(
                aws_sdk_redshiftserverless::types::Workgroup::builder()
                    .workgroup_name("reports")
                    .build(),
            )
            .next_token("token-2")
            .build()
            .unwrap();
        let page = workgroups_listing(&output).unwrap();
        assert_eq!(
            page.items,
            vec![
                Workgroup {
                    name: "analytics".to_owned(),
                    public: Some(true),
                },
                Workgroup {
                    name: "reports".to_owned(),
                    public: None,
                },
            ]
        );
        assert_eq!(page.next.as_deref(), Some("token-2"));
        let unnamed = ListWorkgroupsOutput::builder()
            .workgroups(aws_sdk_redshiftserverless::types::Workgroup::builder().build())
            .build()
            .unwrap();
        assert_eq!(workgroups_listing(&unnamed), Err(CallError::Unavailable));
    }

    fn coded_error(
        code: &str,
    ) -> aws_sdk_efs::operation::describe_file_systems::DescribeFileSystemsError {
        aws_sdk_efs::operation::describe_file_systems::DescribeFileSystemsError::generic(
            aws_sdk_efs::error::ErrorMetadata::builder()
                .code(code)
                .build(),
        )
    }

    /// A probe of one named resource is granted by the error its API documents for a resource
    /// that is not there, and by nothing else: the not-found code of another of these services,
    /// a service or validation error, or an expired session is not a grant, and a refusal or a
    /// limit keeps its own meaning.
    #[test]
    fn a_storage_probe_is_granted_only_by_its_documented_not_found_error() {
        let probes: [(&str, &[&str], &[&str]); 5] = [
            (
                "elasticache:DescribeReplicationGroups",
                missing::REPLICATION_GROUP,
                &["ReplicationGroupNotFoundFault"],
            ),
            (
                "es:DescribeDomain",
                missing::DOMAIN,
                &["ResourceNotFoundException"],
            ),
            (
                "redshift:DescribeClusters",
                missing::REDSHIFT_CLUSTER,
                &["ClusterNotFound"],
            ),
            (
                "dax:DescribeClusters",
                missing::DAX_CLUSTER,
                &["ClusterNotFoundFault"],
            ),
            (
                "backup:ListRecoveryPointsByBackupVault",
                missing::BACKUP_VAULT,
                &["ResourceNotFoundException"],
            ),
        ];
        for (action, not_found, documented) in probes {
            assert_eq!(not_found, documented, "{action}");
            for code in documented {
                assert_eq!(
                    granted_or_not_found(&coded_error(code), not_found),
                    Ok(()),
                    "{action}: {code}"
                );
            }
            for (_, _, others) in probes {
                for code in others.iter().filter(|code| !documented.contains(code)) {
                    assert_eq!(
                        granted_or_not_found(&coded_error(code), not_found),
                        Err(CallError::Unavailable),
                        "{action}: {code}"
                    );
                }
            }
            for code in [
                "ClusterNotFoundFault",
                "ReplicationGroupNotFoundFault",
                "InternalServerException",
                "InvalidParameterValueException",
                "ValidationException",
                "ServiceUnavailableException",
                "ExpiredToken",
                "ExpiredTokenException",
            ]
            .iter()
            .filter(|code| !documented.contains(code))
            {
                assert_eq!(
                    granted_or_not_found(&coded_error(code), not_found),
                    Err(CallError::Unavailable),
                    "{action}: {code}"
                );
            }
            assert_eq!(
                granted_or_not_found(&coded_error("AccessDeniedException"), not_found),
                Err(CallError::Denied),
                "{action}"
            );
            assert_eq!(
                granted_or_not_found(&coded_error("ThrottlingException"), not_found),
                Err(CallError::Throttled),
                "{action}"
            );
        }
    }
}
