//! Automatic rotation of KMS keys.

/// Whether KMS can rotate a key of this spec by itself: it rotates only symmetric encryption
/// keys. None for a spec that is not known here.
/// https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html
pub fn can_rotate(spec: &str) -> Option<bool> {
    match spec {
        "SYMMETRIC_DEFAULT" => Some(true),
        "SM2" => Some(false),
        _ if ["RSA_", "ECC_", "HMAC_", "ML_"]
            .iter()
            .any(|family| spec.starts_with(family)) =>
        {
            Some(false)
        }
        _ => None,
    }
}
