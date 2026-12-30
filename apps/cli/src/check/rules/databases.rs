//! Whether the code makes a managed database public, leaves it unencrypted, or keeps its
//! automated backups for too short a time. The RDS API holds Neptune and DocumentDB clusters
//! too, so their resources are judged like those of RDS.

use open_compliance_posture::database::{
    Backups, backups, encrypted_at_rest, encrypted_by_cluster,
};
use serde_json::Value;

use super::{Answers, DATABASES_BACKED_UP, DATABASES_ENCRYPTED, DATABASES_NOT_PUBLIC, unknown};
use crate::check::{
    plan::{Resource, Setting},
    verdict::{Reason, Seen},
};

const INSTANCE: &str = "aws_db_instance";
const RDS_CLUSTER: &str = "aws_rds_cluster";
const CLUSTERS: [&str; 3] = [RDS_CLUSTER, "aws_neptune_cluster", "aws_docdb_cluster"];
/// The instances of a cluster. Their encryption and backups are the cluster's.
const MEMBERS: [&str; 2] = ["aws_rds_cluster_instance", "aws_neptune_cluster_instance"];
/// Settings that make a database from another one, which then decides the encryption.
const COPIED_FROM: [&str; 6] = [
    "snapshot_identifier",
    "replicate_source_db",
    "replication_source_identifier",
    "restore_to_point_in_time",
    "global_cluster_identifier",
    "s3_import",
];

/// Those of them that make AWS copy the storage as it is: the provider does not send
/// `storage_encrypted` with them.
/// https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/service/rds/instance.go
const RESTORED_FROM: [&str; 3] = [
    "snapshot_identifier",
    "replicate_source_db",
    "restore_to_point_in_time",
];
/// How many days AWS keeps the backups of a new cluster when nobody says it.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBCluster.html
const UNSET_CLUSTER_DAYS: u64 = 1;

pub fn judge(answers: &mut Answers) {
    let plan = answers.plan;
    for resource in plan.each() {
        let instance = resource.kind == INSTANCE;
        if instance || MEMBERS.contains(&resource.kind) {
            answers.add(DATABASES_NOT_PUBLIC, resource, public(resource));
        }
        if instance || CLUSTERS.contains(&resource.kind) {
            answers.add(DATABASES_ENCRYPTED, resource, encryption(resource));
            // A read replica is left out, as in the test of the account.
            if resource.setting("replicate_source_db").is_empty() {
                answers.add(
                    DATABASES_BACKED_UP,
                    resource,
                    retention(resource, answers.limits.backup_days()),
                );
            }
        }
    }
}

fn copied(resource: &Resource, sources: &[&str]) -> bool {
    sources
        .iter()
        .any(|source| !resource.setting(source).is_empty())
}

fn public(resource: &Resource) -> Seen {
    const SETTING: &str = "publicly_accessible";
    let mut seen = Seen::default();
    match resource.setting(SETTING) {
        Setting::Known(Value::Bool(true)) => seen.breaks("whyDatabasePublic"),
        Setting::Known(Value::Bool(false)) => {}
        setting => seen.unclear(not_judged(setting, SETTING)),
    }
    seen
}

fn encryption(resource: &Resource) -> Seen {
    const SETTING: &str = "storage_encrypted";
    let mut seen = Seen::default();
    let setting = resource.setting(SETTING);
    let stated = match setting {
        Setting::Known(value) => value.as_bool(),
        // AWS leaves the storage unencrypted when nobody asks for encryption.
        Setting::Unset => Some(false),
        Setting::AtApply | Setting::Sensitive => None,
    };
    match encrypted_at_rest(None, stated) {
        Ok(true) if resource.created && copied(resource, &RESTORED_FROM) => {
            seen.unclear("whyCopied");
        }
        Ok(true) => {}
        Ok(false) if copied(resource, &COPIED_FROM) => {
            seen.unclear("whyCopied");
        }
        // AWS encrypts every new Aurora cluster, also when the code says not to.
        // https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Overview.Encryption.html
        Ok(false) if resource.created && aurora(resource) == Some(true) => {}
        // AWS encrypts a new Aurora cluster by itself, and says so only on the running cluster.
        Ok(false)
            if resource.kind == RDS_CLUSTER
                && (setting.is_unset() || aurora(resource) != Some(false)) =>
        {
            seen.unclear("whyClusterDefault");
        }
        Ok(false) if setting.is_unset() => seen.breaks("whyEncryptionUnset"),
        Ok(false) => seen.breaks("whyNotEncrypted"),
        Err(_) => seen.unclear(not_judged(setting, SETTING)),
    }
    seen
}

/// Whether the cluster is an Aurora cluster, None when its engine is not known.
fn aurora(resource: &Resource) -> Option<bool> {
    match (resource.kind, resource.setting("engine")) {
        (RDS_CLUSTER, Setting::Known(engine)) => Some(encrypted_by_cluster(engine.as_str())),
        (RDS_CLUSTER, _) => None,
        _ => Some(false),
    }
}

fn retention(resource: &Resource, least: u16) -> Seen {
    const SETTING: &str = "backup_retention_period";
    let mut seen = Seen::default();
    let least = u32::from(least);
    let setting = resource.setting(SETTING);
    let days = match setting {
        Setting::Known(value) => value.as_u64(),
        // One made from another database may take over how long that one keeps them.
        Setting::Unset if resource.created && !copied(resource, &COPIED_FROM) => {
            if resource.kind == INSTANCE {
                // The provider sends 0.
                seen.breaks("whyBackupsUnset");
                return seen;
            }
            Some(UNSET_CLUSTER_DAYS)
        }
        _ => None,
    }
    .and_then(|days| u32::try_from(days).ok());
    match days.map(|days| (days, backups(days, least))) {
        Some((_, Backups::LongEnough)) => {}
        Some((_, Backups::Off)) => seen.breaks("whyBackupsOff"),
        Some((days, Backups::TooShort)) => seen.breaks(
            Reason::from("whyBackupsShort")
                .with("days", days.to_string())
                .with("least", least.to_string()),
        ),
        None => seen.unclear(not_judged(setting, SETTING)),
    }
    seen
}

/// Why a setting is not judged: it is not known, or it holds something that is not expected.
fn not_judged(setting: Setting, name: &'static str) -> Reason {
    unknown(setting, name).unwrap_or_else(|| Reason::from("whyUnreadable").with("setting", name))
}
