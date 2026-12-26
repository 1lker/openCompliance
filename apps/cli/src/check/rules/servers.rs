//! Servers and their disks: the metadata service of EC2 instances and the encryption of EBS
//! volumes.

use open_compliance_posture::servers::{MetadataAccess, metadata_access};
use serde_json::Value;

use super::{Answers, METADATA_TOKENS, VOLUMES_ENCRYPTED, same_region, unknown};
use crate::check::{
    plan::{Plan, Resource, Setting, marked},
    verdict::{Reason, Seen, Verdict},
};

const INSTANCE: &str = "aws_instance";
const LAUNCH_TEMPLATE: &str = "aws_launch_template";
const VOLUME: &str = "aws_ebs_volume";
/// The disks an instance describes itself.
const OWN_DISKS: [&str; 2] = ["root_block_device", "ebs_block_device"];
/// The block of an instance that names its template.
const LAUNCH_TEMPLATE_BLOCK: &str = "launch_template";
/// The disks a launch template describes.
const MAPPINGS: &str = "block_device_mappings";
const DEFAULT_ENCRYPTION: &str = "aws_ebs_encryption_by_default";
const METADATA: &str = "metadata_options";

pub fn judge(answers: &mut Answers) {
    let plan = answers.plan;
    for resource in plan.resources.iter().filter(|resource| !resource.data) {
        match resource.kind {
            INSTANCE => {
                answers.add(METADATA_TOKENS, resource, metadata(resource));
                answers.add(VOLUMES_ENCRYPTED, resource, disks(plan, resource));
            }
            LAUNCH_TEMPLATE => {
                let earlier = resource
                    .earlier_self()
                    .filter(|_| resource.changes && !resource.created);
                let mut tokens = metadata(resource);
                older_version(&mut tokens, earlier.as_ref().map(metadata));
                answers.add(METADATA_TOKENS, resource, tokens);
                let mut disks = template_disks(plan, resource);
                let before = earlier
                    .as_ref()
                    .map(|earlier| template_disks(plan, earlier));
                older_version(&mut disks, before);
                if !resource.setting(MAPPINGS).is_empty() || disks.verdict() != Verdict::InOrder {
                    answers.add(VOLUMES_ENCRYPTED, resource, disks);
                }
            }
            VOLUME => {
                let mut seen = Seen::default();
                let copied = !resource.setting("snapshot_id").is_empty();
                encrypted(
                    plan,
                    resource,
                    resource.setting("encrypted"),
                    copied,
                    resource.created,
                    &mut seen,
                );
                answers.add(VOLUMES_ENCRYPTED, resource, seen);
            }
            _ => {}
        }
    }
}

fn metadata(resource: &Resource) -> Seen {
    let mut seen = Seen::default();
    let options = match resource.setting(METADATA) {
        Setting::Known(options) => &options[0],
        Setting::Unset => &Value::Null,
        setting => {
            seen.unclear.extend(unknown(setting, METADATA));
            return seen;
        }
    };
    let hidden = |name: &str| {
        resource.unknown(METADATA)[0][name] == true || marked(resource.sensitive(METADATA))
    };
    // The provider fills in what the block in the code leaves out.
    let written = |name: &str| {
        resource
            .code
            .map(|code| &code["expressions"][METADATA][0])
            .is_none_or(|block| block.is_null() || !block[name].is_null())
    };
    let read = |name: &str| options[name].as_str().filter(|_| !hidden(name));
    let endpoint = match read("http_endpoint") {
        // The metadata service is on unless the code turns it off.
        None if !hidden("http_endpoint") || !written("http_endpoint") => Some("enabled"),
        endpoint => endpoint,
    };
    let tokens = read("http_tokens");
    match metadata_access(endpoint, tokens) {
        Some(MetadataAccess::Off | MetadataAccess::TokensRequired) => {}
        Some(MetadataAccess::TokensOptional) => seen.breaks("whyTokensOptional"),
        // Whatever the endpoint turns out to be, a required token is enough.
        None if tokens == Some("required") => {}
        None => seen.unclear("whyTokensUnset"),
    }
    seen
}

fn disks(plan: &Plan, instance: &Resource) -> Seen {
    let mut seen = Seen::default();
    for name in OWN_DISKS {
        match instance.setting(name) {
            _ if marked(instance.sensitive(name)) => {
                seen.unclear.extend(unknown(Setting::Sensitive, name));
            }
            Setting::Known(Value::Array(disks)) => {
                for (at, disk) in disks.iter().enumerate() {
                    // Whether the code leaves it out or a later value sets it reads the same here,
                    // and neither is judged.
                    let setting = match &disk["encrypted"] {
                        Value::Null => Setting::Unset,
                        _ if hidden(&instance.unknown(name)[at], "encrypted") => Setting::AtApply,
                        value => Setting::Known(value),
                    };
                    encrypted(plan, instance, setting, false, instance.created, &mut seen);
                }
            }
            // Every instance has a root disk, described or not.
            setting if name == OWN_DISKS[0] => {
                encrypted(plan, instance, setting, false, instance.created, &mut seen);
            }
            Setting::Unset => {}
            setting => seen.unclear.extend(unknown(setting, name)),
        }
    }
    // The template may add disks that the instance does not describe.
    let covered = instance.created && matches!(default_encryption(plan, instance), Default::On);
    if !covered && !instance.setting(LAUNCH_TEMPLATE_BLOCK).is_empty() {
        seen.unclear("whyTemplateDisks");
    }
    seen
}

/// A change of a launch template makes a new version of it, and what names an older one, or
/// `$Default`, goes on with that. So a repaired template clears nothing that was wrong before.
fn older_version(now: &mut Seen, before: Option<Seen>) {
    let repaired = now.verdict() == Verdict::InOrder;
    if repaired && before.is_some_and(|before| before.verdict() != Verdict::InOrder) {
        now.unclear("whyOlderVersion");
    }
}

/// The disks of the servers that start from a template later, so each of them is a new one.
fn template_disks(plan: &Plan, template: &Resource) -> Seen {
    let mut seen = Seen::default();
    let mappings = match template.setting(MAPPINGS) {
        _ if marked(template.sensitive(MAPPINGS)) => {
            seen.unclear.extend(unknown(Setting::Sensitive, MAPPINGS));
            return seen;
        }
        Setting::Known(Value::Array(mappings)) => mappings,
        Setting::Unset => return seen,
        setting => {
            seen.unclear.extend(unknown(setting, MAPPINGS));
            return seen;
        }
    };
    for (at, mapping) in mappings.iter().enumerate() {
        let marks = &template.unknown(MAPPINGS)[at];
        if hidden(marks, "ebs") {
            seen.unclear.extend(unknown(Setting::AtApply, MAPPINGS));
            continue;
        }
        // A mapping without this block takes a disk away or names one of the server itself.
        for (at, disk) in mapping["ebs"].as_array().into_iter().flatten().enumerate() {
            let marks = &marks["ebs"][at];
            let copied = hidden(marks, "snapshot_id")
                || disk["snapshot_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty());
            // The provider writes this setting of a template as text.
            let stated = disk["encrypted"]
                .as_str()
                .and_then(|text| text.parse().ok());
            let stated = stated.or(disk["encrypted"].as_bool()).map(Value::Bool);
            let setting = match &stated {
                _ if hidden(marks, "encrypted") => Setting::AtApply,
                Some(stated) => Setting::Known(stated),
                None => Setting::Unset,
            };
            encrypted(plan, template, setting, copied, true, &mut seen);
        }
    }
    seen
}

/// Whether the plan marks a value inside a block as unknown, alone or with the whole block.
fn hidden(marks: &Value, name: &str) -> bool {
    *marks == true || marks[name] == true
}

/// Judges one disk. `encrypted = false` does not switch off the encryption the account turns on
/// by default, but that default only counts for a disk that is made while it is on.
fn encrypted(
    plan: &Plan,
    resource: &Resource,
    setting: Setting,
    copied: bool,
    new: bool,
    seen: &mut Seen,
) {
    let stated = match setting {
        Setting::Known(value) => value.as_bool(),
        _ => None,
    };
    if stated == Some(true) {
        return;
    }
    let default = if new {
        default_encryption(plan, resource)
    } else {
        Default::NotInPlan
    };
    match (default, setting) {
        (Default::On, _) => {}
        // Terraform may make the disk before it turns the default on.
        (Default::TurnedOn, _) => seen.unclear("whyDiskOrder"),
        (Default::Unclear, _) => seen.unclear("whyDiskDefaultUnclear"),
        // A copy of an encrypted snapshot is encrypted.
        _ if copied => seen.unclear("whyCopiedDisk"),
        _ if stated == Some(false) => {
            seen.breaks("whyDiskNotEncrypted");
            if new {
                seen.breaks("whyDiskDefault");
            }
        }
        (_, Setting::Unset) => seen.unclear("whyDiskUnset"),
        (_, setting) => seen.unclear.extend(
            unknown(setting, "encrypted")
                .or_else(|| Some(Reason::from("whyUnreadable").with("setting", "encrypted"))),
        ),
    }
}

/// What the plan says about the encryption of new disks where a disk is made.
enum Default {
    /// On before the plan and after it.
    On,
    /// This plan turns it on.
    TurnedOn,
    /// Several resources of this plan write it, or one that is destroyed switches it off.
    Unclear,
    NotInPlan,
}

fn default_encryption(plan: &Plan, resource: &Resource) -> Default {
    let gone = plan
        .earlier
        .iter()
        .any(|gone| gone.kind == DEFAULT_ENCRYPTION && gone.destroyed);
    let mut found = Default::NotInPlan;
    for default in plan
        .of(&[DEFAULT_ENCRYPTION])
        .filter(|default| same_region(plan, default, resource))
    {
        let on = match default.setting("enabled") {
            Setting::Known(enabled) => *enabled == true,
            // The provider turns it on.
            Setting::Unset => true,
            _ => false,
        };
        found = match found {
            _ if !on => return Default::NotInPlan,
            _ if gone => Default::Unclear,
            Default::NotInPlan if !default.created && *default.earlier("enabled") == true => {
                Default::On
            }
            Default::On => Default::On,
            _ => Default::TurnedOn,
        };
    }
    found
}
