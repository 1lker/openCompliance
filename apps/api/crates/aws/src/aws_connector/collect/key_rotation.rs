//! `aws-kms-key-rotation-enabled`: automatic rotation of the customer managed KMS keys that can
//! rotate by themselves, per selected Region.

use futures_util::future::join_all;
use tokio::time::Instant;

use super::{
    Evaluation, Failure, Gap, RegionVerdict, all_pages, by, empty_as, rds::counted, regional,
};
use crate::aws_connector::source::{CallError, KmsKey, PolicyResource, Source};

const DESCRIBE_CALL: &str = "KMS DescribeKey";
const ROTATION_CALL: &str = "KMS GetKeyRotationStatus";
/// How many keys are read at once, so that an account with hundreds of them is read in time.
const KEYS_AT_ONCE: usize = 8;

/// What the test does with a key.
enum Scope {
    Judged,
    /// AWS manages it, or it is disabled or being deleted.
    Skipped,
    /// KMS cannot rotate it automatically.
    Manual,
    Unread(String),
}

/// KMS rotates only symmetric encryption keys whose material it made itself. It suspends the
/// rotation of a key that is disabled or waits for its deletion.
/// https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html
/// https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html
fn scope(key: &KmsKey) -> Scope {
    let unread = |field: &str, value: &Option<String>| {
        Scope::Unread(match value {
            Some(value) => format!("reported a {field} this test does not know: {value}"),
            None => format!("did not report the {field}"),
        })
    };
    match key.manager.as_deref() {
        Some("AWS") => return Scope::Skipped,
        Some("CUSTOMER") => {}
        _ => return unread("key manager", &key.manager),
    }
    match key.state.as_deref() {
        Some("Enabled" | "Creating" | "Updating" | "Unavailable") => {}
        Some("Disabled" | "PendingDeletion" | "PendingReplicaDeletion" | "PendingImport") => {
            return Scope::Skipped;
        }
        _ => return unread("key state", &key.state),
    }
    match key.origin.as_deref() {
        Some("AWS_KMS") => {}
        Some("EXTERNAL" | "AWS_CLOUDHSM" | "EXTERNAL_KEY_STORE") => return Scope::Manual,
        _ => return unread("key origin", &key.origin),
    }
    match key.spec.as_deref() {
        Some("SYMMETRIC_DEFAULT") => Scope::Judged,
        Some(spec)
            if ["RSA_", "ECC_", "HMAC_", "ML_"]
                .iter()
                .any(|family| spec.starts_with(family))
                || spec == "SM2" =>
        {
            Scope::Manual
        }
        _ => unread("key spec", &key.spec),
    }
}

pub(crate) async fn enabled<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        verdicts.push((
            region.clone(),
            region_verdict(source, region, deadline).await,
        ));
    }
    regional(
        "Automatic rotation of customer managed KMS keys",
        "AWS KMS ListKeys, DescribeKey and GetKeyRotationStatus",
        verdicts,
    )
}

/// What KMS says about one key, and whether it rotates when the test judges it.
async fn read_key<S: Source>(
    source: &S,
    region: &str,
    id: &str,
    deadline: Instant,
) -> Result<(Scope, Option<Result<bool, CallError>>), CallError> {
    let scope = scope(&by(deadline, source.kms_key(region, id)).await?);
    let rotates = match scope {
        Scope::Judged => Some(by(deadline, source.kms_key_rotation(region, id)).await),
        _ => None,
    };
    Ok((scope, rotates))
}

async fn region_verdict<S: Source>(source: &S, region: &str, deadline: Instant) -> RegionVerdict {
    let kind = PolicyResource::Key;
    let keys = match by(
        deadline,
        all_pages(|token| source.policy_resources(kind, region, token)),
    )
    .await
    {
        Ok(keys) => keys,
        Err(error) => return RegionVerdict::Unread(error, kind.list_call().to_owned()),
    };
    let (mut judged, mut manual) = (0, 0);
    let mut failures = Vec::new();
    let mut gaps = Vec::new();
    let mut reads = Vec::with_capacity(keys.len());
    for some in keys.chunks(KEYS_AT_ONCE) {
        reads.extend(join_all(some.iter().map(|id| read_key(source, region, id, deadline))).await);
    }
    for (id, read) in keys.iter().zip(reads) {
        let subject = format!("KMS key {id}");
        let (scope, rotates) = match read {
            Ok(read) => read,
            Err(error) => {
                gaps.push(Gap::call_for(DESCRIBE_CALL, &subject, error));
                continue;
            }
        };
        match scope {
            Scope::Skipped => continue,
            Scope::Manual => {
                manual += 1;
                continue;
            }
            Scope::Unread(why) => {
                gaps.push(Gap::unreadable_for(
                    DESCRIBE_CALL,
                    format!("{DESCRIBE_CALL} {why}: {subject}."),
                ));
                continue;
            }
            Scope::Judged => judged += 1,
        }
        match rotates {
            None | Some(Ok(true)) => {}
            Some(Ok(false)) => failures.push(Failure::regional(
                "kms-key",
                region,
                id,
                format!("Automatic rotation is off: {subject}."),
            )),
            Some(Err(error)) => gaps.push(Gap::call_for(ROTATION_CALL, &subject, error)),
        }
    }
    let left_out = if manual == 0 {
        String::new()
    } else {
        format!(
            " {} that KMS cannot rotate automatically left out.",
            counted(manual, "key")
        )
    };
    empty_as(
        super::critical::findings_verdict(
            failures,
            Vec::new(),
            gaps,
            true,
            format!(
                "{} read; each rotates automatically.{left_out}",
                counted(judged, "customer managed key")
            ),
        ),
        judged == 0,
        format!("No customer managed key to judge.{left_out}"),
    )
}
