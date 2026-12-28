//! Tests that one or two settings of a resource answer: file systems, encryption keys, CloudFront
//! distributions and Lambda function URLs.

use open_compliance_posture::{
    encryption_keys::can_rotate,
    web::{answers_plain_http, function_url_is_open},
};
use serde_json::Value;

use super::{
    Answers, DISTRIBUTIONS_HTTPS, FILE_SYSTEMS_ENCRYPTED, FUNCTION_URLS_SIGNED_IN, KEYS_ROTATE,
    unknown,
};
use crate::check::{
    plan::{Resource, Setting, marked},
    verdict::{Reason, Seen},
};

const FILE_SYSTEM: &str = "aws_efs_file_system";
const KEY: &str = "aws_kms_key";
const DISTRIBUTION: &str = "aws_cloudfront_distribution";
const FUNCTION_URL: &str = "aws_lambda_function_url";
const BEHAVIORS: [&str; 2] = ["default_cache_behavior", "ordered_cache_behavior"];

pub fn judge(answers: &mut Answers) {
    let plan = answers.plan;
    for resource in plan.each() {
        let (rule, seen) = match resource.kind {
            FILE_SYSTEM => (FILE_SYSTEMS_ENCRYPTED, Some(file_system(resource))),
            KEY => (KEYS_ROTATE, key(resource)),
            DISTRIBUTION => (DISTRIBUTIONS_HTTPS, distribution(resource)),
            FUNCTION_URL => (FUNCTION_URLS_SIGNED_IN, Some(function_url(resource))),
            _ => continue,
        };
        if let Some(seen) = seen {
            answers.add(rule, resource, seen);
        }
    }
}

/// AWS encrypts every new file system "starting in December 2026", without naming a day or the
/// Regions, so a new one the code does not ask to encrypt is left to a person.
/// https://docs.aws.amazon.com/efs/latest/ug/creating-using-create-fs.html
fn file_system(resource: &Resource) -> Seen {
    const SETTING: &str = "encrypted";
    let mut seen = Seen::default();
    match resource.setting(SETTING) {
        Setting::Known(Value::Bool(true)) => {}
        Setting::Known(Value::Bool(false)) | Setting::Unset if resource.created => {
            seen.unclear("whyFileSystemDefault");
        }
        Setting::Known(Value::Bool(false)) => seen.breaks("whyFileSystemNotEncrypted"),
        setting => seen.unclear.extend(unknown(setting, SETTING)),
    }
    seen
}

/// None for a key the test of the account leaves out: one that is disabled, or that KMS cannot
/// rotate by itself.
fn key(resource: &Resource) -> Option<Seen> {
    const SETTING: &str = "enable_key_rotation";
    const KEY_STORE: &str = "custom_key_store_id";
    let store = resource.setting(KEY_STORE);
    if matches!(resource.setting("is_enabled"), Setting::Known(enabled) if *enabled == false)
        || matches!(store, Setting::Known(_)) && !store.is_empty()
    {
        return None;
    }
    let mut seen = Seen::default();
    let spec = resource.setting("customer_master_key_spec");
    let rotates = match spec {
        Setting::Known(spec) => spec.as_str().and_then(can_rotate),
        // The provider makes a symmetric key.
        Setting::Unset => Some(true),
        _ => None,
    };
    if rotates == Some(false) {
        return None;
    }
    match resource.setting(SETTING) {
        Setting::Known(Value::Bool(true)) => {}
        // A key whose spec is not known may be one KMS cannot rotate.
        Setting::Known(_) | Setting::Unset if rotates.is_none() => seen.unclear.push(
            unknown(spec, "customer_master_key_spec").unwrap_or_else(|| {
                Reason::from("whyUnreadable").with("setting", "customer_master_key_spec")
            }),
        ),
        // KMS does not rotate a key of a store of its own either.
        Setting::Known(_) | Setting::Unset => match unknown(store, KEY_STORE) {
            Some(reason) if !store.is_unset() => seen.unclear(reason),
            _ => seen.breaks("whyNoRotation"),
        },
        setting => seen.unclear.extend(unknown(setting, SETTING)),
    }
    Some(seen)
}

/// None for a distribution that is switched off: it serves nobody.
fn distribution(resource: &Resource) -> Option<Seen> {
    const SETTING: &str = "viewer_protocol_policy";
    if matches!(resource.setting("enabled"), Setting::Known(enabled) if *enabled == false) {
        return None;
    }
    let mut seen = Seen::default();
    for name in BEHAVIORS {
        let behaviors = match resource.setting(name) {
            Setting::Known(Value::Array(behaviors)) if !marked(resource.sensitive(name)) => {
                behaviors
            }
            Setting::Unset if name != BEHAVIORS[0] => continue,
            Setting::Known(_) => {
                seen.unclear.extend(unknown(Setting::Sensitive, name));
                continue;
            }
            setting => {
                seen.unclear.extend(unknown(setting, name));
                continue;
            }
        };
        for (at, behavior) in behaviors.iter().enumerate() {
            let policy = behavior[SETTING]
                .as_str()
                .filter(|_| resource.unknown(name)[at][SETTING] != true);
            match policy.map(answers_plain_http) {
                Some(Some(false)) => {}
                Some(Some(true)) => {
                    let mut reason = Reason::from("whyPlainHttp").with("block", name);
                    if let Some(path) = behavior["path_pattern"].as_str() {
                        reason = reason.with("path", path);
                    }
                    seen.breaks(reason);
                }
                Some(None) => {
                    seen.unclear(Reason::from("whyUnreadable").with("setting", SETTING));
                }
                None => seen.unclear.extend(unknown(Setting::AtApply, SETTING)),
            }
        }
    }
    Some(seen)
}

fn function_url(resource: &Resource) -> Seen {
    const SETTING: &str = "authorization_type";
    let mut seen = Seen::default();
    match resource.setting(SETTING) {
        Setting::Known(auth) => match auth.as_str().and_then(function_url_is_open) {
            Some(false) => {}
            Some(true) => seen.breaks("whyFunctionUrlOpen"),
            None => seen.unclear(Reason::from("whyUnreadable").with("setting", SETTING)),
        },
        setting => seen.unclear.extend(unknown(setting, SETTING)),
    }
    seen
}
