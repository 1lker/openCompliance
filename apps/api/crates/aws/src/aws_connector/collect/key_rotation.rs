//! `aws-kms-key-rotation-enabled`: automatic rotation of the customer managed KMS keys that can
//! rotate by themselves, per selected Region.

use tokio::time::Instant;

use super::{
    Evaluation, Failure, Gap, RegionVerdict, all_pages, by, empty_as, rds::counted, regional,
};
use crate::aws_connector::source::{KmsKey, PolicyResource, Source};

const DESCRIBE_CALL: &str = "KMS DescribeKey";
const ROTATION_CALL: &str = "KMS GetKeyRotationStatus";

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
    for id in &keys {
        let subject = format!("KMS key {id}");
        let key = match by(deadline, source.kms_key(region, id)).await {
            Ok(key) => key,
            Err(error) => {
                gaps.push(Gap::call_for(DESCRIBE_CALL, &subject, error));
                continue;
            }
        };
        match scope(&key) {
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
        match by(deadline, source.kms_key_rotation(region, id)).await {
            Ok(true) => {}
            Ok(false) => failures.push(Failure::regional(
                "kms-key",
                region,
                id,
                format!("Automatic rotation is off: {subject}."),
            )),
            Err(error) => gaps.push(Gap::call_for(ROTATION_CALL, &subject, error)),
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
