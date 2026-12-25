//! Encryption at rest and automated backups of managed databases.

/// The engine of Amazon DocumentDB clusters and their snapshots, as the engine filter takes
/// it and as the RDS API reports it.
/// https://docs.aws.amazon.com/documentdb/latest/developerguide/API_DescribeDBClusters.html
pub const DOCUMENTDB: &str = "docdb";
/// The engine of Amazon Neptune clusters and their snapshots.
/// https://docs.aws.amazon.com/neptune/latest/apiref/API_DescribeDBClusters.html
pub const NEPTUNE: &str = "neptune";
/// The start of every Amazon Aurora engine the RDS API reports: aurora-mysql, aurora-postgresql
/// and the first aurora.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html
const AURORA: &str = "aurora";

/// The fewest days automated backups are kept unless a workspace sets another number:
/// `backupRetentionMinimum` of Security Hub CSPM RDS.11.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-11
pub const DEFAULT_RETENTION_DAYS: u16 = 7;

/// Whether RDS says a resource is encrypted at rest. `StorageEncryptionType` is read first:
/// a resource encrypted with an AWS owned key reports `StorageEncrypted` false and
/// `StorageEncryptionType` sse-rds, and its data at rest is still encrypted. Without the type,
/// `StorageEncrypted` (`Encrypted` for a DB snapshot) decides. A type RDS does not document,
/// or neither field, is unknown: the error says why.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html
pub fn encrypted_at_rest(
    encryption_type: Option<&str>,
    encrypted: Option<bool>,
) -> Result<bool, String> {
    match encryption_type {
        Some("sse-kms" | "sse-rds") => Ok(true),
        Some("none") => Ok(false),
        Some(other) => Err(format!("an encryption type RDS does not document: {other}")),
        None => encrypted.ok_or_else(|| "no encryption state".to_owned()),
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
pub fn encrypted_by_cluster(engine: Option<&str>) -> bool {
    engine.is_some_and(|engine| {
        engine == DOCUMENTDB || engine == NEPTUNE || engine.starts_with(AURORA)
    })
}

/// How the automated backup retention of a database stands against the shortest one allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backups {
    /// A retention of 0 days switches automated backups off.
    Off,
    TooShort,
    LongEnough,
}

/// Judges a retention of `days` against `least`, the fewest days allowed.
pub fn backups(days: u32, least: u32) -> Backups {
    if days == 0 {
        Backups::Off
    } else if days < least {
        Backups::TooShort
    } else {
        Backups::LongEnough
    }
}
