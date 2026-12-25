//! The RDS family tests, per selected Region, all read through the RDS API: publicly
//! accessible DB instances, encryption at rest of instances, clusters and snapshots, and
//! manual snapshots that every AWS account may restore. The same API lists DocumentDB and
//! Neptune clusters and their snapshots: clusters are asked for with its engine filter, and
//! snapshots are kept by engine from the listing of every engine. A run reads each listing of a
//! Region once, for every test that needs it, so the tests of one run judge the same answers.
//! https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusters.html

use super::Failure;
use std::collections::HashMap;

use tokio::time::Instant;

use super::{Evaluation, Gap, RegionVerdict, all_pages, by, regional};
use crate::{
    aws_connector::{
        essential_eight_settings::to_judged_value,
        posture_settings::{RdsBackups, min_retention},
        rules,
        source::{AtRest, CallError, DbInstance, DbResource, Snapshots, Source},
    },
    connector_contract::CoverageState,
    test_settings::Settings,
};

const INSTANCES_CALL: &str = "RDS DescribeDBInstances";
const CLUSTERS_CALL: &str = "RDS DescribeDBClusters";
const SNAPSHOTS_CALL: &str = "RDS DescribeDBSnapshots";
const CLUSTER_SNAPSHOTS_CALL: &str = "RDS DescribeDBClusterSnapshots";
/// The restore attribute value that lets every AWS account copy or restore a manual snapshot.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBSnapshotAttributes.html
const EVERY_ACCOUNT: &str = "all";
/// The engine of Amazon DocumentDB clusters and their snapshots, as the engine filter takes
/// it and as the RDS API reports it.
/// https://docs.aws.amazon.com/documentdb/latest/developerguide/API_DescribeDBClusters.html
pub(crate) const DOCUMENTDB: &str = "docdb";
/// The engine of Amazon Neptune clusters and their snapshots.
/// https://docs.aws.amazon.com/neptune/latest/apiref/API_DescribeDBClusters.html
pub(crate) const NEPTUNE: &str = "neptune";
/// The start of every Amazon Aurora engine the RDS API reports: aurora-mysql, aurora-postgresql
/// and the first aurora.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html
const AURORA: &str = "aurora";

/// DB instances and DB clusters as the asset inventory names them.
const INSTANCES: &str = "RDS";
const CLUSTERS: &str = "RDS cluster";

type Read<T> = Result<T, CallError>;

/// What the tests read in one Region.
struct RegionReads {
    region: String,
    instances: Read<Vec<DbInstance>>,
    /// DescribeDBClusters of every engine.
    clusters: Read<Vec<DbResource>>,
    /// The instances whose encryption and backups are judged: those of `instances` without the ones of a
    /// cluster that a member left out of the tests.
    tested_instances: Read<Vec<DbInstance>>,
    /// DescribeDBClusters with the engine filter, by engine.
    engine_clusters: Vec<(&'static str, Read<Vec<DbResource>>)>,
    /// The account's automated and manual DB snapshots.
    snapshots: Read<Vec<DbResource>>,
    manual_snapshots: Read<Vec<DbResource>>,
    /// The account's automated and manual DB cluster snapshots, of every engine.
    cluster_snapshots: Read<Vec<DbResource>>,
    manual_cluster_snapshots: Read<Vec<DbResource>>,
    /// The restore attribute of each manual snapshot the listings returned.
    restores: HashMap<(SnapshotKind, String), Read<Option<Vec<String>>>>,
}

impl RegionReads {
    fn engine_clusters(&self, engine: &str) -> Read<Vec<DbResource>> {
        self.engine_clusters
            .iter()
            .find(|(candidate, _)| *candidate == engine)
            .map_or(Err(CallError::Unavailable), |(_, listing)| listing.clone())
    }

    fn restore(&self, kind: SnapshotKind, snapshot: &str) -> Read<Option<Vec<String>>> {
        self.restores
            .get(&(kind, snapshot.to_owned()))
            .cloned()
            .unwrap_or(Err(CallError::Unavailable))
    }
}

/// Every selected Region's RDS reads, in the order of the Regions.
pub(crate) struct Reads(Vec<RegionReads>);

/// Reads, once per Region, every listing the RDS tests share, and then the restore attribute of
/// each manual snapshot. The listings of every Region come first, so the tests that need only
/// them are not held back by the restore attribute reads, one per snapshot. A read that fails or
/// ends after the deadline is kept as the gap it is, and each test names it.
pub(crate) async fn read<S: Source>(source: &S, regions: &[String], deadline: Instant) -> Reads {
    let left_out = source.left_out();
    let mut read = Vec::new();
    for region in regions {
        let instances = by(
            deadline,
            all_pages(|token| source.db_instances(region, token)),
        )
        .await
        .map(|listed| {
            left_out.keep(
                &[
                    rules::RDS_NOT_PUBLIC,
                    rules::RDS_ENCRYPTED,
                    rules::RDS_BACKUPS,
                ],
                (INSTANCES, region),
                listed,
                |instance| &instance.id,
            )
        });
        let clusters = by(
            deadline,
            all_pages(|token| source.db_clusters(region, None, token)),
        )
        .await;
        // Only a cluster that AWS lists takes its instances with it: one that is missing from the
        // listing stays a gap.
        let skipped: Vec<String> = clusters
            .iter()
            .flatten()
            .filter(|cluster| left_out.holds(CLUSTERS, region, &cluster.id))
            .map(|cluster| cluster.id.clone())
            .collect();
        let tested_instances = instances.clone().map(|mut listed| {
            listed.retain(|instance| {
                let Some(cluster) = instance
                    .cluster
                    .as_ref()
                    .filter(|cluster| skipped.contains(cluster))
                else {
                    return true;
                };
                let name = instance_name(instance);
                for name in [name_in_cluster(&name, cluster), name] {
                    left_out.belongs(
                        &[rules::RDS_ENCRYPTED, rules::RDS_BACKUPS],
                        (CLUSTERS, region),
                        cluster,
                        &format!("rds/{region}/{name}"),
                    );
                }
                false
            });
            listed
        });
        let clusters = clusters.map(|listed| {
            left_out.keep(
                &[rules::RDS_ENCRYPTED, rules::RDS_BACKUPS],
                (CLUSTERS, region),
                listed,
                |cluster| &cluster.id,
            )
        });
        let mut engine_clusters = Vec::new();
        for (engine, rule) in [
            (DOCUMENTDB, rules::DOCUMENTDB_ENCRYPTED),
            (NEPTUNE, rules::NEPTUNE_ENCRYPTED),
        ] {
            let listing = by(
                deadline,
                all_pages(|token| source.db_clusters(region, Some(engine), token)),
            )
            .await
            .map(|listed| {
                left_out.keep(&[rule], (CLUSTERS, region), listed, |cluster| &cluster.id)
            });
            engine_clusters.push((engine, listing));
        }
        let snapshots = by(
            deadline,
            all_pages(|token| source.db_snapshots(region, Snapshots::AutomatedAndManual, token)),
        )
        .await;
        let manual_snapshots = by(
            deadline,
            all_pages(|token| source.db_snapshots(region, Snapshots::Manual, token)),
        )
        .await;
        let cluster_snapshots = by(
            deadline,
            all_pages(|token| {
                source.db_cluster_snapshots(region, Snapshots::AutomatedAndManual, token)
            }),
        )
        .await;
        let manual_cluster_snapshots = by(
            deadline,
            all_pages(|token| source.db_cluster_snapshots(region, Snapshots::Manual, token)),
        )
        .await;
        read.push(RegionReads {
            region: region.clone(),
            instances,
            tested_instances,
            clusters,
            engine_clusters,
            snapshots,
            manual_snapshots,
            cluster_snapshots,
            manual_cluster_snapshots,
            restores: HashMap::new(),
        });
    }
    for reads in &mut read {
        let mut restores = HashMap::new();
        for snapshot in reads.manual_snapshots.iter().flatten() {
            let key = (SnapshotKind::Db, snapshot.id.clone());
            if restores.contains_key(&key) {
                continue;
            }
            let answer = by(
                deadline,
                source.db_snapshot_restore(&reads.region, &snapshot.id),
            )
            .await;
            restores.insert(key, answer);
        }
        for snapshot in reads.manual_cluster_snapshots.iter().flatten() {
            let key = (SnapshotKind::Cluster, snapshot.id.clone());
            if restores.contains_key(&key) {
                continue;
            }
            let answer = by(
                deadline,
                source.db_cluster_snapshot_restore(&reads.region, &snapshot.id),
            )
            .await;
            restores.insert(key, answer);
        }
        reads.restores = restores;
    }
    Reads(read)
}

/// What one Region's reads found for one test: its failures, the reads that left a gap, and
/// whether any read answered.
#[derive(Default)]
struct Findings {
    failures: Vec<Failure>,
    gaps: Vec<Gap>,
    read: bool,
    region: String,
}

impl Findings {
    fn in_region(region: &str) -> Self {
        Self {
            region: region.to_owned(),
            ..Self::default()
        }
    }

    /// A failure of the resource called `name` (its kind, identifier and engine).
    fn fail(&mut self, name: &str, text: String) {
        let region = &self.region;
        self.failures.push(Failure::of(
            format!("rds/{region}/{name}"),
            format!("{name}, {region}"),
            text,
        ));
    }

    /// The items of a listing read to its last page; a listing that failed is a gap that
    /// names the call.
    fn listed<T: Clone>(&mut self, call: &str, listing: &Read<Vec<T>>) -> Vec<T> {
        match listing {
            Ok(items) => {
                self.read = true;
                items.clone()
            }
            Err(error) => {
                self.gaps.push(Gap::call(call, *error));
                Vec::new()
            }
        }
    }

    /// The Region's verdict: a failure stands next to any gap, and a gap is never a pass.
    fn verdict(self, passes: String) -> RegionVerdict {
        if self.gaps.is_empty() && self.failures.is_empty() {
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

pub(super) fn counted(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// A resource in evidence text: its kind, identifier and engine. An empty engine is not
/// reported either.
fn named(kind: &str, id: &str, engine: Option<&str>) -> String {
    let engine = engine
        .filter(|engine| !engine.is_empty())
        .unwrap_or("engine not reported");
    format!("{kind} {id} ({engine})")
}

fn instance_name(instance: &DbInstance) -> String {
    named("DB instance", &instance.id, instance.engine.as_deref())
}

/// Whether RDS says a resource is encrypted at rest. `StorageEncryptionType` is read first:
/// a resource encrypted with an AWS owned key reports `StorageEncrypted` false and
/// `StorageEncryptionType` sse-rds, and its data at rest is still encrypted. Without the type,
/// `StorageEncrypted` (`Encrypted` for a DB snapshot) decides. A type RDS does not document,
/// or neither field, is unknown: the error says why.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html
fn encrypted(state: &AtRest) -> Result<bool, String> {
    match state.encryption_type.as_deref() {
        Some("sse-kms" | "sse-rds") => Ok(true),
        Some("none") => Ok(false),
        Some(other) => Err(format!("an encryption type RDS does not document: {other}")),
        None => state
            .encrypted
            .ok_or_else(|| "no encryption state".to_owned()),
    }
}

/// Sorts resources by their encryption at rest into the Region's findings: each one not
/// encrypted fails, and each one RDS did not say about, or whose state could not be found, is a
/// gap that names the call.
fn at_rest(findings: &mut Findings, call: &str, resources: Vec<(String, Result<&AtRest, String>)>) {
    let mut plain = Vec::new();
    let mut unknown = Vec::new();
    for (name, state) in resources {
        match state.and_then(encrypted) {
            Ok(true) => {}
            Ok(false) => plain.push(name),
            Err(why) => unknown.push(format!("{name}, {why}")),
        }
    }
    for name in plain {
        findings.fail(&name, format!("Not encrypted at rest: {name}."));
    }
    if !unknown.is_empty() {
        findings.gaps.push(Gap::unreadable(format!(
            "{call} did not say whether these are encrypted at rest: {}.",
            unknown.join("; ")
        )));
    }
}

/// Whether AWS makes the DB cluster the owner of the encryption of the DB instances in it.
/// Aurora says each DB instance of the cluster shares its storage and its KMS key; DocumentDB
/// says storage encryption is enabled cluster-wide and applied to every instance; Neptune
/// documents `StorageEncrypted` of a DB instance as not supported because the DB cluster
/// manages it.
/// https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Overview.Encryption.html
/// https://docs.aws.amazon.com/documentdb/latest/developerguide/encryption-at-rest.html
/// https://docs.aws.amazon.com/neptune/latest/apiref/API_DBInstance.html
fn cluster_managed(engine: Option<&str>) -> bool {
    engine.is_some_and(|engine| {
        engine == DOCUMENTDB || engine == NEPTUNE || engine.starts_with(AURORA)
    })
}

/// The DB cluster whose encryption an instance has, when it has one.
fn cluster_of(instance: &DbInstance) -> Option<&str> {
    instance
        .cluster
        .as_deref()
        .filter(|cluster| !cluster.is_empty() && cluster_managed(instance.engine.as_deref()))
}

/// How the encryption of one DB instance is judged.
enum Judged<'a> {
    /// By its own fields, which the instance listing answered.
    Own(String, &'a AtRest),
    /// By the fields of its DB cluster, which the cluster listing answered.
    Cluster(String, &'a AtRest),
    /// Its DB cluster is not among those the cluster listing returned.
    Unplaced(String, String),
    /// Its DB cluster listing failed: that listing's gap names the call and the reason, and
    /// the instance is not judged again under another call.
    Deferred,
}

/// What a failure calls an instance that is judged by its DB cluster.
fn name_in_cluster(instance: &str, cluster: &str) -> String {
    format!("{instance} of DB cluster {cluster}")
}

/// Decides how a DB instance is judged. An instance of an Aurora, DocumentDB or Neptune
/// cluster is judged by its DB cluster's state, read from the cluster listing of the same test,
/// and its own field is never read in its place. Any other instance, or one with no cluster
/// identifier, an empty one included, is judged by its own.
fn judged<'a>(instance: &'a DbInstance, clusters: &'a Read<Vec<DbResource>>) -> Judged<'a> {
    let name = instance_name(instance);
    let Some(cluster) = cluster_of(instance) else {
        return Judged::Own(name, &instance.at_rest);
    };
    let Ok(listed) = clusters else {
        return Judged::Deferred;
    };
    match listed.iter().find(|candidate| candidate.id == cluster) {
        Some(found) => Judged::Cluster(name_in_cluster(&name, cluster), &found.at_rest),
        None => Judged::Unplaced(
            name,
            format!("its DB cluster {cluster} was not among the DB clusters read"),
        ),
    }
}

/// Keeps the resources of `engine`: one of another engine is dropped, and one with no engine,
/// an empty one included, is a gap, never kept or dropped unseen.
fn of_engine(
    findings: &mut Findings,
    call: &str,
    engine: &str,
    resources: Vec<DbResource>,
) -> Vec<DbResource> {
    let unnamed: Vec<String> = resources
        .iter()
        .filter(|resource| resource.engine.as_deref().is_none_or(str::is_empty))
        .map(|resource| resource.id.clone())
        .collect();
    if !unnamed.is_empty() {
        findings.gaps.push(Gap::unreadable(format!(
            "{call} did not name the engine of: {}.",
            unnamed.join(", ")
        )));
    }
    resources
        .into_iter()
        .filter(|resource| resource.engine.as_deref() == Some(engine))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SnapshotKind {
    Db,
    Cluster,
}

impl SnapshotKind {
    fn noun(self) -> &'static str {
        match self {
            Self::Db => "DB snapshot",
            Self::Cluster => "DB cluster snapshot",
        }
    }

    fn attributes_call(self) -> &'static str {
        match self {
            Self::Db => "RDS DescribeDBSnapshotAttributes",
            Self::Cluster => "RDS DescribeDBClusterSnapshotAttributes",
        }
    }
}

/// Judges the restore attribute of each manual snapshot. A snapshot whose values hold `all`
/// is public and fails. A read that failed, or an answer without the restore attribute, is
/// a gap that names the call and the snapshots, never a private snapshot.
fn exposure(
    region: &RegionReads,
    kind: SnapshotKind,
    snapshots: &[DbResource],
    findings: &mut Findings,
) {
    let call = kind.attributes_call();
    let mut public = Vec::new();
    let mut missing = Vec::new();
    let mut failed: Vec<(CallError, Vec<String>)> = Vec::new();
    for snapshot in snapshots {
        match region.restore(kind, &snapshot.id) {
            Ok(Some(values)) => {
                if values.iter().any(|value| value == EVERY_ACCOUNT) {
                    public.push(named(kind.noun(), &snapshot.id, snapshot.engine.as_deref()));
                }
            }
            Ok(None) => missing.push(snapshot.id.clone()),
            Err(error) => match failed.iter_mut().find(|(seen, _)| *seen == error) {
                Some((_, ids)) => ids.push(snapshot.id.clone()),
                None => failed.push((error, vec![snapshot.id.clone()])),
            },
        }
    }
    for name in public {
        findings.fail(&name, format!("Restorable by every AWS account: {name}."));
    }
    for (error, ids) in failed {
        findings.gaps.push(Gap {
            reason: error.reason(),
            call: call.to_owned(),
            detail: format!("{call} {} for {}.", error.describe(), ids.join(", ")),
        });
    }
    if !missing.is_empty() {
        findings.gaps.push(Gap::unreadable(format!(
            "{call} returned no restore attribute for {}.",
            missing.join(", ")
        )));
    }
}

/// `aws-rds-not-public`: every DB instance the RDS API lists, of any engine.
pub(crate) fn instances_not_public(reads: &Reads) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in &reads.0 {
        let mut findings = Findings::in_region(&region.region);
        let instances = findings.listed(INSTANCES_CALL, &region.instances);
        let describe = instance_name;
        let public: Vec<String> = instances
            .iter()
            .filter(|instance| instance.publicly_accessible == Some(true))
            .map(describe)
            .collect();
        let unknown: Vec<String> = instances
            .iter()
            .filter(|instance| instance.publicly_accessible.is_none())
            .map(describe)
            .collect();
        for name in public {
            findings.fail(&name, format!("Publicly accessible: {name}."));
        }
        if !unknown.is_empty() {
            findings.gaps.push(Gap::unreadable(format!(
                "{INSTANCES_CALL} did not say whether these are publicly accessible: {}.",
                unknown.join("; ")
            )));
        }
        let passes = format!(
            "{} read; none is publicly accessible.",
            counted(instances.len(), "DB instance")
        );
        verdicts.push((
            region.region.clone(),
            super::empty_as(
                findings.verdict(passes),
                instances.is_empty(),
                "No DB instance.".to_owned(),
            ),
        ));
    }
    regional(
        "Publicly accessible DB instances",
        "Amazon RDS DescribeDBInstances",
        verdicts,
    )
}

/// `aws-rds-encrypted`: every DB instance and DB cluster the RDS API lists, of any engine. An
/// instance of an Aurora, DocumentDB or Neptune cluster is judged by its cluster, and what the
/// cluster's state leaves unsaid is a gap of `DescribeDBClusters`, the call that returned it.
/// When that call failed, its gap is the only one: the instances of those clusters are not
/// judged again under `DescribeDBInstances`.
pub(crate) fn instances_and_clusters_encrypted(reads: &Reads) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in &reads.0 {
        let mut findings = Findings::in_region(&region.region);
        let instances = findings.listed(INSTANCES_CALL, &region.tested_instances);
        let clusters = findings.listed(CLUSTERS_CALL, &region.clusters);
        let mut by_instance = Vec::new();
        let mut by_cluster = Vec::new();
        for instance in &instances {
            match judged(instance, &region.clusters) {
                Judged::Own(name, state) => by_instance.push((name, Ok(state))),
                Judged::Unplaced(name, why) => by_instance.push((name, Err(why))),
                Judged::Cluster(name, state) => by_cluster.push((name, Ok(state))),
                Judged::Deferred => {}
            }
        }
        by_cluster.extend(clusters.iter().map(|cluster| {
            (
                named("DB cluster", &cluster.id, cluster.engine.as_deref()),
                Ok(&cluster.at_rest),
            )
        }));
        at_rest(&mut findings, INSTANCES_CALL, by_instance);
        at_rest(&mut findings, CLUSTERS_CALL, by_cluster);
        let passes = format!(
            "{} and {} read; all are encrypted at rest.",
            counted(instances.len(), "DB instance"),
            counted(clusters.len(), "DB cluster")
        );
        verdicts.push((
            region.region.clone(),
            super::empty_as(
                findings.verdict(passes),
                instances.is_empty() && clusters.is_empty(),
                "No DB instance or DB cluster.".to_owned(),
            ),
        ));
    }
    regional(
        "Encryption at rest of DB instances and clusters",
        "Amazon RDS DescribeDBInstances and DescribeDBClusters",
        verdicts,
    )
}

/// `aws-rds-backups-enabled`: the automated backup retention of every DB cluster and of every DB
/// instance outside a cluster, of any engine. A DB instance of a cluster is judged by its cluster,
/// which holds the backups; a read replica is counted and left out.
pub(crate) fn backups_enabled(reads: &Reads, settings: &Settings) -> Evaluation {
    // The setting has a default, so it is never unset; without it nothing could pass.
    let least = min_retention(settings).unwrap_or(u32::MAX);
    let mut facts = RdsBackups::default();
    let mut verdicts = Vec::new();
    for region in &reads.0 {
        let mut findings = Findings::in_region(&region.region);
        let instances = findings.listed(INSTANCES_CALL, &region.tested_instances);
        let clusters = findings.listed(CLUSTERS_CALL, &region.clusters);
        let mut replicas = 0;
        let mut unplaced = Vec::new();
        let mut databases = Vec::new();
        for instance in &instances {
            let name = instance_name(instance);
            if let Some(cluster) = instance.cluster.as_deref() {
                // A cluster listing that failed is already a gap.
                if region.clusters.is_ok() && !clusters.iter().any(|found| found.id == cluster) {
                    unplaced.push(format!("{name}, of DB cluster {cluster}"));
                }
            } else if instance.read_replica {
                replicas += 1;
            } else {
                databases.push((INSTANCES_CALL, name, instance.backup_days));
            }
        }
        databases.extend(clusters.iter().map(|cluster| {
            (
                CLUSTERS_CALL,
                named("DB cluster", &cluster.id, cluster.engine.as_deref()),
                cluster.backup_days,
            )
        }));
        let judged = databases.len();
        for (call, name, days) in databases {
            let Some(days) = days else {
                findings.gaps.push(Gap::unreadable_for(
                    call,
                    format!("{call} did not say how long backups are kept: {name}."),
                ));
                continue;
            };
            facts.databases += 1;
            facts.shortest_days = Some(facts.shortest_days.map_or(days, |least| least.min(days)));
            if days == 0 {
                findings.fail(&name, format!("Automated backups are off: {name}."));
            } else if days < least {
                findings.fail(
                    &name,
                    format!(
                        "Automated backups kept for {}, fewer than {least}: {name}.",
                        counted(days as usize, "day")
                    ),
                );
            }
        }
        if !unplaced.is_empty() {
            findings.gaps.push(Gap::unreadable_for(
                CLUSTERS_CALL,
                format!(
                    "{CLUSTERS_CALL} did not list the DB cluster of: {}.",
                    unplaced.join("; ")
                ),
            ));
        }
        let left_out = if replicas == 0 {
            String::new()
        } else {
            format!(" {} left out.", counted(replicas, "read replica"))
        };
        verdicts.push((
            region.region.clone(),
            super::empty_as(
                findings.verdict(format!(
                    "{} read; each keeps automated backups for at least {}.{left_out}",
                    counted(judged, "database"),
                    counted(least as usize, "day")
                )),
                judged == 0,
                format!("No database to judge.{left_out}"),
            ),
        ));
    }
    let evaluation = regional(
        "Automated backups of DB instances and clusters",
        "Amazon RDS DescribeDBInstances and DescribeDBClusters",
        verdicts,
    );
    // Without a selected Region nothing was read, which is no proof that there is no database.
    facts.read_incomplete =
        reads.0.is_empty() || evaluation.coverage.state() != CoverageState::Complete;
    evaluation.with_judging(settings.clone(), to_judged_value(facts))
}

/// `aws-rds-snapshots-not-public`: the account's manual DB snapshots and DB cluster
/// snapshots, of any engine, and the restore attribute of each.
pub(crate) fn snapshots_not_public(reads: &Reads) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in &reads.0 {
        let mut findings = Findings::in_region(&region.region);
        let snapshots = findings.listed(SNAPSHOTS_CALL, &region.manual_snapshots);
        let cluster_snapshots =
            findings.listed(CLUSTER_SNAPSHOTS_CALL, &region.manual_cluster_snapshots);
        exposure(region, SnapshotKind::Db, &snapshots, &mut findings);
        exposure(
            region,
            SnapshotKind::Cluster,
            &cluster_snapshots,
            &mut findings,
        );
        let passes = format!(
            "{} and {} read; none is restorable by every AWS account.",
            counted(snapshots.len(), "manual DB snapshot"),
            counted(cluster_snapshots.len(), "manual DB cluster snapshot")
        );
        verdicts.push((
            region.region.clone(),
            super::empty_as(
                findings.verdict(passes),
                snapshots.is_empty() && cluster_snapshots.is_empty(),
                "No manual DB snapshot or DB cluster snapshot.".to_owned(),
            ),
        ));
    }
    regional(
        "Public RDS snapshots",
        "Amazon RDS DescribeDBSnapshots, DescribeDBSnapshotAttributes, DescribeDBClusterSnapshots and DescribeDBClusterSnapshotAttributes",
        verdicts,
    )
}

/// `aws-rds-snapshots-encrypted`: the account's automated and manual DB snapshots and DB
/// cluster snapshots, of any engine.
pub(crate) fn snapshots_encrypted(reads: &Reads) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in &reads.0 {
        let mut findings = Findings::in_region(&region.region);
        let snapshots = findings.listed(SNAPSHOTS_CALL, &region.snapshots);
        let cluster_snapshots = findings.listed(CLUSTER_SNAPSHOTS_CALL, &region.cluster_snapshots);
        for (call, kind, listed) in [
            (SNAPSHOTS_CALL, SnapshotKind::Db, &snapshots),
            (
                CLUSTER_SNAPSHOTS_CALL,
                SnapshotKind::Cluster,
                &cluster_snapshots,
            ),
        ] {
            at_rest(
                &mut findings,
                call,
                listed
                    .iter()
                    .map(|snapshot| {
                        (
                            named(kind.noun(), &snapshot.id, snapshot.engine.as_deref()),
                            Ok(&snapshot.at_rest),
                        )
                    })
                    .collect(),
            );
        }
        let passes = format!(
            "{} and {} read; all are encrypted at rest.",
            counted(snapshots.len(), "DB snapshot"),
            counted(cluster_snapshots.len(), "DB cluster snapshot")
        );
        verdicts.push((
            region.region.clone(),
            super::empty_as(
                findings.verdict(passes),
                snapshots.is_empty() && cluster_snapshots.is_empty(),
                "No DB snapshot or DB cluster snapshot.".to_owned(),
            ),
        ));
    }
    regional(
        "Encryption at rest of RDS snapshots",
        "Amazon RDS DescribeDBSnapshots and DescribeDBClusterSnapshots",
        verdicts,
    )
}

/// `aws-documentdb-cluster-encrypted-at-rest` and `aws-neptune-encrypted-at-rest`: every DB
/// cluster of one engine the RDS API lists, asked for with the engine filter. `product` names
/// the engine in evidence text.
pub(crate) fn clusters_encrypted(reads: &Reads, engine: &'static str, product: &str) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in &reads.0 {
        let mut findings = Findings::in_region(&region.region);
        let listed = findings.listed(CLUSTERS_CALL, &region.engine_clusters(engine));
        let clusters = of_engine(&mut findings, CLUSTERS_CALL, engine, listed);
        at_rest(
            &mut findings,
            CLUSTERS_CALL,
            clusters
                .iter()
                .map(|cluster| {
                    (
                        named("DB cluster", &cluster.id, cluster.engine.as_deref()),
                        Ok(&cluster.at_rest),
                    )
                })
                .collect(),
        );
        let passes = format!(
            "{} read; all are encrypted at rest.",
            counted(clusters.len(), &format!("{product} cluster"))
        );
        verdicts.push((
            region.region.clone(),
            super::empty_as(
                findings.verdict(passes),
                clusters.is_empty(),
                format!("No {product} cluster."),
            ),
        ));
    }
    regional(
        &format!("Encryption at rest of {product} clusters"),
        &format!("Amazon RDS DescribeDBClusters, engine {engine}"),
        verdicts,
    )
}

/// `aws-documentdb-manual-snapshot-not-public` and `aws-neptune-snapshots-not-public`: the
/// account's manual DB cluster snapshots of one engine, kept from the listing of every
/// engine, and the restore attribute of each.
pub(crate) fn cluster_snapshots_not_public(
    reads: &Reads,
    engine: &'static str,
    product: &str,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in &reads.0 {
        let mut findings = Findings::in_region(&region.region);
        let listed = findings.listed(CLUSTER_SNAPSHOTS_CALL, &region.manual_cluster_snapshots);
        let snapshots = of_engine(&mut findings, CLUSTER_SNAPSHOTS_CALL, engine, listed);
        exposure(region, SnapshotKind::Cluster, &snapshots, &mut findings);
        let passes = format!(
            "{} read; none is restorable by every AWS account.",
            counted(
                snapshots.len(),
                &format!("manual {product} cluster snapshot")
            )
        );
        verdicts.push((
            region.region.clone(),
            super::empty_as(
                findings.verdict(passes),
                snapshots.is_empty(),
                format!("No manual {product} cluster snapshot."),
            ),
        ));
    }
    regional(
        &format!("Public {product} cluster snapshots"),
        &format!(
            "Amazon RDS DescribeDBClusterSnapshots and DescribeDBClusterSnapshotAttributes, engine {engine}"
        ),
        verdicts,
    )
}
