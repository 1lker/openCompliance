//! Whether the code lets the public into an S3 bucket: its ACL and its policy, against Block
//! Public Access of the bucket and of the account.

use open_compliance_posture::{
    object_storage::{canned_acl_group, effective_block, lets_public_in, public_acl_group},
    resource_policy::{Exposure, global_exposure, statements},
};
use serde_json::{Map, Value, json};

use super::{Answers, BUCKETS_NOT_PUBLIC, unknown};
use crate::check::{
    links::{Link, document, parent},
    plan::{Plan, Resource, Setting, marked},
    verdict::{Reason, Seen},
};

const BUCKET: &str = "aws_s3_bucket";
const BUCKET_ACL: &str = "aws_s3_bucket_acl";
const BUCKET_POLICY: &str = "aws_s3_bucket_policy";
const BUCKET_BLOCK: &str = "aws_s3_bucket_public_access_block";
const ACCOUNT_BLOCK: &str = "aws_s3_account_public_access_block";
const POLICY_DOCUMENT: &str = "aws_iam_policy_document";
/// The settings of a policy document that hold its text.
const POLICY_TEXTS: [&str; 2] = ["json", "minified_json"];

/// The Block Public Access settings that override an ACL and a policy that are already there.
const IGNORES_ACLS: &str = "ignore_public_acls";
const RESTRICTS_POLICIES: &str = "restrict_public_buckets";

/// What one ACL or policy says about the public.
enum Grant {
    Private,
    Public(Reason),
    Unclear(Reason),
}

pub fn judge(answers: &mut Answers) {
    let plan = answers.plan;
    let blocks: Vec<_> = attached(plan, BUCKET_BLOCK).collect();
    let mut grants: Vec<_> = Vec::new();
    for (acl, link) in attached(plan, BUCKET_ACL) {
        grants.push((acl, link, IGNORES_ACLS, acl_grant(acl, "acl", None)));
        grants.push((acl, link, IGNORES_ACLS, control_policy_grant(acl)));
    }
    for (policy, link) in attached(plan, BUCKET_POLICY) {
        grants.push((policy, link, RESTRICTS_POLICIES, policy_grant(plan, policy)));
    }
    for bucket in plan.of(&[BUCKET]) {
        grants.push((
            bucket,
            Link::To(bucket),
            IGNORES_ACLS,
            own_grant(plan, bucket, acl_grant(bucket, "acl", Some("grant"))),
        ));
        grants.push((
            bucket,
            Link::To(bucket),
            RESTRICTS_POLICIES,
            own_policy(plan, bucket, policy_grant(plan, bucket)),
        ));
    }

    for bucket in plan.of(&[BUCKET]) {
        let mut seen = Seen::default();
        for (resource, link, block, grant) in &grants {
            let own = match link {
                Link::To(target) if std::ptr::eq(*target, bucket) => {
                    // A bucket has one ACL and one policy: the one the code keeps replaces it.
                    if resource.left_running && keeps(plan, bucket, resource.kind) {
                        continue;
                    }
                    true
                }
                // One that may belong to this bucket counts against it, but proves nothing.
                Link::Unclear => false,
                _ => continue,
            };
            let (public, reason) = match grant {
                Grant::Private => continue,
                Grant::Public(reason) => (Some(true), reason),
                Grant::Unclear(reason) => (None, reason),
            };
            let by_bucket = bucket_block(plan, bucket, &blocks, block);
            let by_account = account_block(plan, bucket, block);
            let blocked = effective_block(by_account.unwrap_or(None), by_bucket);
            if lets_public_in(public, blocked) == Some(false) {
                continue;
            }
            if !own {
                seen.unclear("whyLinkUnclear");
            } else if resource.left_running && !bucket.left_running {
                seen.unclear(reason.clone());
                seen.unclear(Reason::from("whyLeftOn").with("address", resource.address));
            } else if public.is_none() {
                seen.unclear(reason.clone());
            } else if by_bucket == Some(false) && by_account != Some(None) {
                // The code itself opens the bucket. The account may still block it, from outside
                // the code: the reason says so, and the requirement is broken all the same.
                seen.breaks(reason.clone());
                seen.breaks("whyNotBlocked");
                if by_account.is_none() {
                    seen.breaks("whyAccountBlock");
                }
            } else {
                seen.unclear(reason.clone());
                seen.unclear("whyBlockUnclear");
            }
        }
        answers.add(BUCKETS_NOT_PUBLIC, bucket, seen);
    }

    // An ACL or a policy of a bucket this plan does not hold is judged by itself: whether the
    // bucket blocks it is not in the plan.
    for (resource, link, _, grant) in &grants {
        if !matches!(link, Link::Elsewhere) {
            continue;
        }
        let mut seen = Seen::default();
        match grant {
            Grant::Private => {}
            Grant::Public(reason) => {
                seen.unclear(reason.clone());
                seen.unclear("whyBucketElsewhere");
            }
            Grant::Unclear(reason) => seen.unclear(reason.clone()),
        }
        if !seen.unclear.is_empty() || resource.kind == BUCKET_POLICY {
            answers.add(BUCKETS_NOT_PUBLIC, resource, seen);
        }
    }
}

/// Whether this plan writes a resource of `kind` for the bucket, over what the bucket had.
fn keeps(plan: &Plan, bucket: &Resource, kind: &str) -> bool {
    attached(plan, kind).any(|(resource, link)| {
        !resource.left_running
            && resource.changes
            && matches!(link, Link::To(target) if std::ptr::eq(target, bucket))
    })
}

/// The resources of `kind` with the bucket each belongs to.
fn attached<'p, 'a>(
    plan: &'p Plan<'a>,
    kind: &'p str,
) -> impl Iterator<Item = (&'p Resource<'a>, Link<'p, 'a>)> {
    plan.resources
        .iter()
        .filter(move |resource| !resource.data && resource.kind == kind)
        .map(move |resource| (resource, parent(plan, resource, "bucket", BUCKET)))
}

fn block_setting(block: &Resource, setting: &str) -> Option<bool> {
    match block.setting(setting) {
        // One the code lets go of may be changed by anybody.
        Setting::Known(value) if block.left_running => value.as_bool().filter(|on| !on),
        Setting::Known(value) => value.as_bool(),
        // The provider leaves it off.
        Setting::Unset => Some(false),
        Setting::AtApply | Setting::Sensitive => None,
    }
}

/// Whether the code turns one Block Public Access setting on for a bucket, None when the plan
/// does not say.
fn bucket_block(
    plan: &Plan,
    bucket: &Resource,
    blocks: &[(&Resource, Link)],
    setting: &str,
) -> Option<bool> {
    let of_bucket = |link: &Link| matches!(link, Link::To(target) if std::ptr::eq(*target, bucket));
    let own = blocks
        .iter()
        .filter(|(_, link)| of_bucket(link))
        .map(|(block, _)| block_setting(block, setting))
        .collect();
    let gone = plan.earlier.iter().any(|gone| {
        let made_again = gone.made_again
            && blocks.iter().any(|(block, link)| {
                !block.left_running && block.address == gone.address && of_bucket(link)
            });
        gone.kind == BUCKET_BLOCK
            && gone.destroyed
            && !made_again
            && matches!(bucket.setting("bucket"), Setting::Known(name) if gone.before["bucket"] == *name)
    });
    let maybe = blocks.iter().any(|(block, link)| {
        matches!(link, Link::Unclear) && block_setting(block, setting) != Some(false)
    });
    match agreed(own, gone) {
        Some(false) if maybe => None,
        agreed => agreed,
    }
}

/// What several resources that write the same setting make of it. The last one written counts,
/// and nobody knows which one that is. Neither is it known whether a destroy comes after them.
fn agreed(written: Vec<Option<bool>>, gone: bool) -> Option<bool> {
    let first = *written.first().unwrap_or(&Some(false));
    let same = written.iter().all(|one| *one == first);
    first.filter(|on| same && !(*on && gone))
}

/// The same setting of the account. None when the code does not hold the account's settings,
/// `Some(None)` when it does and the value is not known.
fn account_block(plan: &Plan, bucket: &Resource, setting: &str) -> Option<Option<bool>> {
    let written: Vec<_> = plan
        .of(&[ACCOUNT_BLOCK])
        // Another provider block may be another account.
        .filter(|block| block.provider() == bucket.provider())
        .map(|block| {
            let key = block.provider().and_then(Value::as_str);
            if !key.is_some_and(|key| plan.sources.is_one_account(key)) {
                return None;
            }
            // One that names its account may be about another one.
            let elsewhere = !block.setting("account_id").is_empty() && !block.repeats("account_id");
            block_setting(block, setting).filter(|on| !(*on && elsewhere))
        })
        .collect();
    let gone = plan
        .earlier
        .iter()
        .any(|gone| gone.kind == ACCOUNT_BLOCK && gone.destroyed && !gone.made_again);
    (!written.is_empty()).then(|| agreed(written, gone))
}

/// Whether another resource of the code gave the running bucket what it has: one whose settings
/// before the plan name the bucket and pass `gave`.
fn given(plan: &Plan, bucket: &Resource, kind: &str, gave: impl Fn(&Value) -> bool) -> bool {
    let Setting::Known(name) = bucket.setting("bucket") else {
        return false;
    };
    plan.earlier
        .iter()
        .any(|other| other.kind == kind && other.before["bucket"] == *name && gave(other.before))
}

/// A policy that the bucket's own code does not set is the one the running bucket has. Its
/// `aws_s3_bucket_policy` answers for it, also when this plan changes or removes that one. What
/// is left was set outside the code, and the plan does not take it away.
fn own_policy(plan: &Plan, bucket: &Resource, grant: Grant) -> Grant {
    const SETTING: &str = "policy";
    if !bucket.repeats(SETTING) || matches!(grant, Grant::Private) {
        return grant;
    }
    let read = |value: &Value| {
        value
            .as_str()
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
    };
    let running = match bucket.setting(SETTING) {
        Setting::Known(policy) => read(policy),
        _ => None,
    };
    if running.is_some()
        && given(plan, bucket, BUCKET_POLICY, |before| {
            read(&before[SETTING]) == running
        })
    {
        return Grant::Private;
    }
    outside(grant, SETTING)
}

/// The same for the grants of the running bucket and its `aws_s3_bucket_acl`, but only while the
/// plan keeps one: the provider does nothing when it is destroyed, and the bucket keeps the ACL.
/// https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/service/s3/bucket_acl.go
fn own_grant(plan: &Plan, bucket: &Resource, grant: Grant) -> Grant {
    const SETTING: &str = "grant";
    if !bucket.repeats(SETTING) || !bucket.repeats("acl") || matches!(grant, Grant::Private) {
        return grant;
    }
    let running = match bucket.setting(SETTING) {
        Setting::Known(grants) => public_groups(grants),
        _ => Vec::new(),
    };
    if keeps(plan, bucket, BUCKET_ACL)
        && !running.is_empty()
        && given(plan, bucket, BUCKET_ACL, |before| {
            let mut gave = public_groups(&before["access_control_policy"][0]["grant"]);
            gave.extend(before["acl"].as_str().and_then(canned_acl_group).flatten());
            running.iter().all(|group| gave.contains(group))
        })
    {
        return Grant::Private;
    }
    outside(grant, SETTING)
}

fn outside(grant: Grant, setting: &'static str) -> Grant {
    match grant {
        Grant::Public(_) => Grant::Unclear(Reason::from("whySetOutside").with("setting", setting)),
        grant => grant,
    }
}

fn acl_grant(resource: &Resource, canned: &'static str, listed: Option<&'static str>) -> Grant {
    match resource.setting(canned) {
        Setting::Known(value) => {
            let acl = value.as_str().unwrap_or_default();
            match canned_acl_group(acl) {
                Some(Some(group)) => {
                    return Grant::Public(
                        Reason::from("whyPublicAcl")
                            .with("acl", acl)
                            .with("group", group),
                    );
                }
                Some(None) => {}
                None => {
                    return Grant::Unclear(Reason::from("whyUnreadable").with("setting", canned));
                }
            }
        }
        Setting::Unset => {}
        setting => return unclear(setting, canned),
    }
    listed.map_or(Grant::Private, |name| {
        listed_grant(resource, name, |value| value)
    })
}

fn control_policy_grant(resource: &Resource) -> Grant {
    listed_grant(
        resource,
        "access_control_policy",
        |value| &value[0]["grant"],
    )
}

/// The public groups of a list of grants. The group stands in `uri` of a bucket's own grant and
/// in the `grantee` of an ACL resource.
fn public_groups(grants: &Value) -> Vec<&'static str> {
    grants
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|grant| [&grant["uri"], &grant["grantee"][0]["uri"]])
        .filter_map(Value::as_str)
        .filter_map(public_acl_group)
        .collect()
}

/// A list of ACL grants, each to a user or to a group named by its URI.
fn listed_grant(resource: &Resource, name: &'static str, grants: fn(&Value) -> &Value) -> Grant {
    let value = match resource.setting(name) {
        Setting::Known(value) => value,
        Setting::Unset => return Grant::Private,
        setting => return unclear(setting, name),
    };
    let public = public_groups(grants(value)).first().copied();
    if marked(resource.sensitive(name)) {
        unclear(Setting::Sensitive, name)
    } else if let Some(group) = public {
        Grant::Public(Reason::from("whyPublicGrant").with("group", group))
    } else if marked(grants(resource.unknown(name))) {
        unclear(Setting::AtApply, name)
    } else {
        Grant::Private
    }
}

fn policy_grant(plan: &Plan, resource: &Resource) -> Grant {
    let document = match resource.setting("policy") {
        // A running bucket without a policy has an empty one.
        Setting::Known(Value::String(text)) if text.is_empty() => return Grant::Private,
        Setting::Known(value) => value.as_str().map(str::to_owned),
        Setting::Unset => return Grant::Private,
        setting => {
            let Link::To(document) =
                document(plan, resource, "policy", POLICY_DOCUMENT, &POLICY_TEXTS)
            else {
                return unclear(setting, "policy");
            };
            match written(document) {
                Some(document) => Some(document),
                None => return unclear(setting, "policy"),
            }
        }
    };
    let Some(read) = document.as_deref().and_then(statements) else {
        return Grant::Unclear(Reason::from("whyUnreadable").with("setting", "policy"));
    };
    let Exposure { public, unjudged } = global_exposure(&read);
    if !public.is_empty() {
        Grant::Public("whyPublicPolicy".into())
    } else if !unjudged.is_empty() {
        Grant::Unclear("whyPolicyCondition".into())
    } else {
        Grant::Private
    }
}

/// The policy an `aws_iam_policy_document` writes, as far as it says who is let in. The document
/// itself exists only at apply when it names a resource that does not exist yet, but its
/// statements are in the plan. None when a part that matters is not known, or when it takes in
/// other documents.
fn written(document: &Resource) -> Option<String> {
    const OTHER_DOCUMENTS: [&str; 4] = [
        "source_policy_documents",
        "override_policy_documents",
        "source_json",
        "override_json",
    ];
    if OTHER_DOCUMENTS
        .iter()
        .any(|name| match document.setting(name) {
            Setting::Unset => false,
            Setting::Known(value) => value.as_array().is_none_or(|list| !list.is_empty()),
            Setting::AtApply | Setting::Sensitive => true,
        })
    {
        return None;
    }
    let Setting::Known(Value::Array(blocks)) = document.setting("statement") else {
        return None;
    };
    if marked(document.sensitive("statement")) {
        return None;
    }
    let unknown = document.unknown("statement");
    let written = blocks
        .iter()
        .enumerate()
        .map(|(at, block)| {
            const WHO: [&str; 4] = ["effect", "principals", "not_principals", "condition"];
            if *unknown == true || WHO.iter().any(|part| marked(&unknown[at][part])) {
                return None;
            }
            statement(block)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(json!({ "Statement": written }).to_string())
}

fn statement(block: &Value) -> Option<Value> {
    let mut statement = Map::new();
    // The document's default.
    let effect = block["effect"].as_str().unwrap_or("Allow");
    statement.insert("Effect".into(), effect.into());
    for (from, to) in [
        ("principals", "Principal"),
        ("not_principals", "NotPrincipal"),
    ] {
        let mut kinds: Map<String, Value> = Map::new();
        for principal in block[from].as_array().into_iter().flatten() {
            let named = kinds
                .entry(principal["type"].as_str()?)
                .or_insert_with(|| json!([]));
            named
                .as_array_mut()?
                .extend(principal["identifiers"].as_array()?.iter().cloned());
        }
        if !kinds.is_empty() {
            statement.insert(to.into(), kinds.into());
        }
    }
    let mut operators: Map<String, Value> = Map::new();
    for condition in block["condition"].as_array().into_iter().flatten() {
        let keys = operators
            .entry(condition["test"].as_str()?)
            .or_insert_with(|| json!({}));
        let values = keys
            .as_object_mut()?
            .entry(condition["variable"].as_str()?)
            .or_insert_with(|| json!([]));
        values
            .as_array_mut()?
            .extend(condition["values"].as_array()?.iter().cloned());
    }
    if !operators.is_empty() {
        statement.insert("Condition".into(), operators.into());
    }
    Some(statement.into())
}

fn unclear(setting: Setting, name: &'static str) -> Grant {
    unknown(setting, name).map_or(Grant::Private, Grant::Unclear)
}
