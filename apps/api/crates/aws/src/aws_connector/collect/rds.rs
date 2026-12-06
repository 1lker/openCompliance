//! The RDS family tests, per selected Region, all read through the RDS API: publicly
//! accessible DB instances, encryption at rest of instances, clusters and snapshots, and
//! manual snapshots that every AWS account may restore. The same API lists DocumentDB and
//! Neptune clusters and their snapshots: clusters are asked for with its engine filter, and
//! snapshots are kept by engine from the listing of every engine.
//! https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusters.html

use super::{Evaluation, Gap, RegionVerdict, all_pages, regional};
use crate::aws_connector::source::{AtRest, CallError, DbInstance, DbResource, Snapshots, Source};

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

/// What one Region's reads found for one test: its failures, the reads that left a gap, and
/// whether any read answered.
#[derive(Default)]
struct Findings {
    failures: Vec<String>,
    gaps: Vec<Gap>,
    read: bool,
}

impl Findings {
    /// The items of a listing read to its last page; a listing that failed is a gap that
    /// names the call.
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

    /// The Region's verdict: a failure stands next to any gap, and a gap is never a pass.
    fn verdict(self, passes: String) -> RegionVerdict {
        let failure = (!self.failures.is_empty()).then(|| self.failures.join(" "));
        if !self.gaps.is_empty() {
            RegionVerdict::Gaps {
                failure,
                read: self.read,
                gaps: self.gaps,
            }
        } else if let Some(failure) = failure {
            RegionVerdict::Fail(failure)
        } else {
            RegionVerdict::Pass(passes)
        }
    }
}

fn counted(count: usize, noun: &str) -> String {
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
/// encrypted fails, and each one RDS did not say about is a gap that names the call.
fn at_rest(findings: &mut Findings, call: &str, resources: Vec<(String, &AtRest)>) {
    let mut plain = Vec::new();
    let mut unknown = Vec::new();
    for (name, state) in resources {
        match encrypted(state) {
            Ok(true) => {}
            Ok(false) => plain.push(name),
            Err(why) => unknown.push(format!("{name}, {why}")),
        }
    }
    if !plain.is_empty() {
        findings
            .failures
            .push(format!("Not encrypted at rest: {}.", plain.join("; ")));
    }
    if !unknown.is_empty() {
        findings.gaps.push(Gap::unreadable(format!(
            "{call} did not say whether these are encrypted at rest: {}.",
            unknown.join("; ")
        )));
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// Reads the restore attribute of each manual snapshot. A snapshot whose values hold `all`
/// is public and fails. A read that failed, or an answer without the restore attribute, is
/// a gap that names the call and the snapshots, never a private snapshot.
async fn exposure<S: Source>(
    source: &S,
    region: &str,
    kind: SnapshotKind,
    snapshots: &[DbResource],
    findings: &mut Findings,
) {
    let call = kind.attributes_call();
    let mut public = Vec::new();
    let mut missing = Vec::new();
    let mut failed: Vec<(CallError, Vec<String>)> = Vec::new();
    for snapshot in snapshots {
        let answer = match kind {
            SnapshotKind::Db => source.db_snapshot_restore(region, &snapshot.id).await,
            SnapshotKind::Cluster => {
                source
                    .db_cluster_snapshot_restore(region, &snapshot.id)
                    .await
            }
        };
        match answer {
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
    if !public.is_empty() {
        findings.failures.push(format!(
            "Restorable by every AWS account: {}.",
            public.join("; ")
        ));
    }
    for (error, ids) in failed {
        findings.gaps.push(Gap {
            reason: error.reason(),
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
pub(crate) async fn instances_not_public<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut findings = Findings::default();
        let instances = findings.listed(
            INSTANCES_CALL,
            all_pages(|token| source.db_instances(region, token)).await,
        );
        let describe =
            |instance: &DbInstance| named("DB instance", &instance.id, instance.engine.as_deref());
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
        if !public.is_empty() {
            findings
                .failures
                .push(format!("Publicly accessible: {}.", public.join("; ")));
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
        verdicts.push((region.clone(), findings.verdict(passes)));
    }
    regional(
        "Publicly accessible DB instances",
        "Amazon RDS DescribeDBInstances",
        verdicts,
    )
}

/// `aws-rds-encrypted`: every DB instance and DB cluster the RDS API lists, of any engine.
pub(crate) async fn instances_and_clusters_encrypted<S: Source>(
    source: &S,
    regions: &[String],
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut findings = Findings::default();
        let instances = findings.listed(
            INSTANCES_CALL,
            all_pages(|token| source.db_instances(region, token)).await,
        );
        let clusters = findings.listed(
            CLUSTERS_CALL,
            all_pages(|token| source.db_clusters(region, None, token)).await,
        );
        at_rest(
            &mut findings,
            INSTANCES_CALL,
            instances
                .iter()
                .map(|instance| {
                    (
                        named("DB instance", &instance.id, instance.engine.as_deref()),
                        &instance.at_rest,
                    )
                })
                .collect(),
        );
        at_rest(
            &mut findings,
            CLUSTERS_CALL,
            clusters
                .iter()
                .map(|cluster| {
                    (
                        named("DB cluster", &cluster.id, cluster.engine.as_deref()),
                        &cluster.at_rest,
                    )
                })
                .collect(),
        );
        let passes = format!(
            "{} and {} read; all are encrypted at rest.",
            counted(instances.len(), "DB instance"),
            counted(clusters.len(), "DB cluster")
        );
        verdicts.push((region.clone(), findings.verdict(passes)));
    }
    regional(
        "Encryption at rest of DB instances and clusters",
        "Amazon RDS DescribeDBInstances and DescribeDBClusters",
        verdicts,
    )
}

/// `aws-rds-snapshots-not-public`: the account's manual DB snapshots and DB cluster
/// snapshots, of any engine, and the restore attribute of each.
pub(crate) async fn snapshots_not_public<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut findings = Findings::default();
        let snapshots = findings.listed(
            SNAPSHOTS_CALL,
            all_pages(|token| source.db_snapshots(region, Snapshots::Manual, token)).await,
        );
        let cluster_snapshots = findings.listed(
            CLUSTER_SNAPSHOTS_CALL,
            all_pages(|token| source.db_cluster_snapshots(region, Snapshots::Manual, token)).await,
        );
        exposure(source, region, SnapshotKind::Db, &snapshots, &mut findings).await;
        exposure(
            source,
            region,
            SnapshotKind::Cluster,
            &cluster_snapshots,
            &mut findings,
        )
        .await;
        let passes = format!(
            "{} and {} read; none is restorable by every AWS account.",
            counted(snapshots.len(), "manual DB snapshot"),
            counted(cluster_snapshots.len(), "manual DB cluster snapshot")
        );
        verdicts.push((region.clone(), findings.verdict(passes)));
    }
    regional(
        "Public RDS snapshots",
        "Amazon RDS DescribeDBSnapshots, DescribeDBSnapshotAttributes, DescribeDBClusterSnapshots and DescribeDBClusterSnapshotAttributes",
        verdicts,
    )
}

/// `aws-rds-snapshots-encrypted`: the account's automated and manual DB snapshots and DB
/// cluster snapshots, of any engine.
pub(crate) async fn snapshots_encrypted<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut findings = Findings::default();
        let snapshots = findings.listed(
            SNAPSHOTS_CALL,
            all_pages(|token| source.db_snapshots(region, Snapshots::AutomatedAndManual, token))
                .await,
        );
        let cluster_snapshots = findings.listed(
            CLUSTER_SNAPSHOTS_CALL,
            all_pages(|token| {
                source.db_cluster_snapshots(region, Snapshots::AutomatedAndManual, token)
            })
            .await,
        );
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
                            &snapshot.at_rest,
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
        verdicts.push((region.clone(), findings.verdict(passes)));
    }
    regional(
        "Encryption at rest of RDS snapshots",
        "Amazon RDS DescribeDBSnapshots and DescribeDBClusterSnapshots",
        verdicts,
    )
}

/// `aws-documentdb-cluster-encrypted-at-rest` and `aws-neptune-encrypted-at-rest`: every DB
/// cluster of one engine the RDS API lists, asked for with the engine filter. `product` names the engine in evidence text.
pub(crate) async fn clusters_encrypted<S: Source>(
    source: &S,
    regions: &[String],
    engine: &'static str,
    product: &str,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut findings = Findings::default();
        let listed = findings.listed(
            CLUSTERS_CALL,
            all_pages(|token| source.db_clusters(region, Some(engine), token)).await,
        );
        let clusters = of_engine(&mut findings, CLUSTERS_CALL, engine, listed);
        at_rest(
            &mut findings,
            CLUSTERS_CALL,
            clusters
                .iter()
                .map(|cluster| {
                    (
                        named("DB cluster", &cluster.id, cluster.engine.as_deref()),
                        &cluster.at_rest,
                    )
                })
                .collect(),
        );
        let passes = format!(
            "{} read; all are encrypted at rest.",
            counted(clusters.len(), &format!("{product} cluster"))
        );
        verdicts.push((region.clone(), findings.verdict(passes)));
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
pub(crate) async fn cluster_snapshots_not_public<S: Source>(
    source: &S,
    regions: &[String],
    engine: &'static str,
    product: &str,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut findings = Findings::default();
        let listed = findings.listed(
            CLUSTER_SNAPSHOTS_CALL,
            all_pages(|token| source.db_cluster_snapshots(region, Snapshots::Manual, token)).await,
        );
        let snapshots = of_engine(&mut findings, CLUSTER_SNAPSHOTS_CALL, engine, listed);
        exposure(
            source,
            region,
            SnapshotKind::Cluster,
            &snapshots,
            &mut findings,
        )
        .await;
        let passes = format!(
            "{} read; none is restorable by every AWS account.",
            counted(
                snapshots.len(),
                &format!("manual {product} cluster snapshot")
            )
        );
        verdicts.push((region.clone(), findings.verdict(passes)));
    }
    regional(
        &format!("Public {product} cluster snapshots"),
        &format!(
            "Amazon RDS DescribeDBClusterSnapshots and DescribeDBClusterSnapshotAttributes, engine {engine}"
        ),
        verdicts,
    )
}
