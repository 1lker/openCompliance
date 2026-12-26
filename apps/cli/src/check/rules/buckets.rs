//! Whether the code lets the public into an S3 bucket: its ACL and its policy, against Block
//! Public Access of the bucket and of the account.

use open_compliance_posture::object_storage::{
    canned_acl_group, effective_block, lets_public_in, public_acl_group,
};
use serde_json::Value;

use super::{
    Answers, BUCKETS_NOT_PUBLIC, given,
    policies::{Openness, everyone},
    same_account, set_outside, unknown,
};
use crate::check::{
    links::{Link, parent},
    plan::{Earlier, Plan, Read, Resource, Setting, marked},
    verdict::{Reason, Seen},
};

const BUCKET: &str = "aws_s3_bucket";
const BUCKET_ACL: &str = "aws_s3_bucket_acl";
const BUCKET_POLICY: &str = "aws_s3_bucket_policy";
const BUCKET_BLOCK: &str = "aws_s3_bucket_public_access_block";
const REGION: &str = "region";
const BUCKET_OWNER: &str = "aws_s3_bucket_ownership_controls";
const ACCOUNT_BLOCK: &str = "aws_s3_account_public_access_block";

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
    let owners: Vec<_> = attached(plan, BUCKET_OWNER).collect();
    let mut grants: Vec<_> = Vec::new();
    for of in attached(plan, BUCKET_ACL) {
        let acl = of.resource;
        grants.push(granted(plan, &of, IGNORES_ACLS, || {
            acl_grant(acl, "acl", None)
        }));
        grants.push(granted(plan, &of, IGNORES_ACLS, || {
            control_policy_grant(acl)
        }));
    }
    for of in attached(plan, BUCKET_POLICY) {
        grants.push(granted(plan, &of, RESTRICTS_POLICIES, || {
            policy_grant(plan, of.resource)
        }));
    }
    for bucket in plan.of(&[BUCKET]) {
        let of = Attached {
            resource: bucket,
            link: Link::To(bucket),
            in_region: true,
            reads: Vec::new(),
        };
        grants.push(granted(plan, &of, IGNORES_ACLS, || {
            own_grant(plan, bucket, acl_grant(bucket, "acl", Some("grant")))
        }));
        grants.push(granted(plan, &of, RESTRICTS_POLICIES, || {
            policy_grant(plan, bucket)
        }));
    }

    for bucket in plan.each().filter(|resource| resource.kind == BUCKET) {
        let mut seen = Seen::default();
        for (of, block, grant) in &grants {
            let (resource, link) = (of.resource, &of.link);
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
            plan.reads.add(&of.reads);
            let (public, reason) = match grant {
                Grant::Private => continue,
                Grant::Public(reason) => (Some(true), reason),
                Grant::Unclear(reason) => (None, reason),
            };
            if *block == IGNORES_ACLS {
                // Object ownership can switch every ACL of a bucket off, which no answer rests on.
                for owner in owners.iter().filter(|owner| owner.may_be_of(bucket)) {
                    plan.reads.add(&owner.reads);
                    owner.resource.setting("rule");
                }
            }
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
                let elsewhere = |of: &Attached| of.names(bucket) && !of.in_region;
                seen.unclear(if blocks.iter().any(elsewhere) {
                    "whyBlockRegion"
                } else {
                    "whyBlockUnclear"
                });
            }
        }
        answers.add(BUCKETS_NOT_PUBLIC, bucket, seen);
    }

    // An ACL or a policy of a bucket this plan does not hold is judged by itself: whether the
    // bucket blocks it is not in the plan.
    for (of, block, grant) in &grants {
        if !matches!(of.link, Link::Elsewhere) {
            continue;
        }
        let resource = of.resource;
        plan.reads.take();
        plan.reads.add(&of.reads);
        read_blocks(plan, resource, &blocks, block);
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
    attached(plan, kind).any(|of| {
        let keeps = !of.resource.left_running && of.resource.changes && of.is_of(bucket);
        if keeps {
            plan.reads.add(&of.reads);
        }
        keeps
    })
}

/// A resource with the bucket it belongs to.
struct Attached<'p, 'a> {
    resource: &'p Resource<'a>,
    link: Link<'p, 'a>,
    /// Whether it is written for the Region the bucket is in. AWS finds a bucket in no other one,
    /// so what is written elsewhere clears nothing.
    in_region: bool,
    /// What was read to find that out.
    reads: Vec<Read>,
}

impl Attached<'_, '_> {
    fn names(&self, bucket: &Resource) -> bool {
        matches!(self.link, Link::To(target) if std::ptr::eq(target, bucket))
    }

    fn is_of(&self, bucket: &Resource) -> bool {
        self.in_region && self.names(bucket)
    }

    fn may_be_of(&self, bucket: &Resource) -> bool {
        self.names(bucket) || matches!(self.link, Link::Unclear)
    }
}

/// Whether `resource` is written for the Region of its `bucket`. False when the plan does not say.
fn in_region_of(plan: &Plan, resource: &Resource, bucket: &Resource) -> bool {
    match (resource.setting(REGION), bucket.setting(REGION)) {
        (Setting::Known(own), Setting::Known(of)) => own == of,
        // Before version 6 of the provider only a bucket has the setting, and the provider block
        // decides for the others.
        (Setting::Unset, _) => same_account(plan, resource, bucket),
        _ => false,
    }
}

/// The resources of `kind`, each with its bucket.
fn attached<'p, 'a>(plan: &'p Plan<'a>, kind: &'p str) -> impl Iterator<Item = Attached<'p, 'a>> {
    plan.resources
        .iter()
        .filter(move |resource| !resource.data && resource.kind == kind)
        .map(move |resource| {
            let link = || {
                let link = parent(plan, resource, "bucket", BUCKET);
                let in_region = match link {
                    Link::To(bucket) => in_region_of(plan, resource, bucket),
                    _ => false,
                };
                (link, in_region)
            };
            let ((link, in_region), reads) = plan.reads.during(link);
            Attached {
                resource,
                link,
                in_region,
                reads,
            }
        })
}

/// A grant of a resource, with all that was read to find it.
fn granted<'p, 'a>(
    plan: &'p Plan<'a>,
    of: &Attached<'p, 'a>,
    block: &'static str,
    read: impl FnOnce() -> Grant,
) -> (Attached<'p, 'a>, &'static str, Grant) {
    let (grant, reads) = plan.reads.during(read);
    let of = Attached {
        reads: [&*of.reads, &*reads].concat(),
        ..*of
    };
    (of, block, grant)
}

/// Reads the blocks that may stop the grant of a bucket this plan does not hold. The answer does
/// not rest on them, but the grant is not as it was when one of them changes.
fn read_blocks(plan: &Plan, resource: &Resource, blocks: &[Attached], setting: &str) {
    let bucket = resource.setting("bucket");
    let same = |name: &Value| matches!(bucket, Setting::Known(own) if own == name);
    for block in blocks {
        let elsewhere =
            matches!(block.resource.peek("bucket"), Setting::Known(name) if !same(name));
        if !elsewhere {
            block.resource.setting(setting);
        }
    }
    let gone = |gone: &&Earlier| gone.kind == BUCKET_BLOCK && same(gone.peek("bucket"));
    for gone in plan.earlier.iter().filter(gone) {
        gone.read(setting);
    }
    account_block(plan, resource, setting);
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
    blocks: &[Attached],
    setting: &str,
) -> Option<bool> {
    for block in blocks.iter().filter(|block| block.may_be_of(bucket)) {
        plan.reads.add(&block.reads);
    }
    let own = blocks
        .iter()
        .filter(|block| block.is_of(bucket))
        .map(|block| block_setting(block.resource, setting))
        .collect();
    let gone = plan.earlier.iter().any(|gone| {
        let made_again = gone.made_again
            && blocks.iter().any(|block| {
                let own = block.resource;
                !own.left_running && own.address == gone.address && block.is_of(bucket)
            });
        gone.kind == BUCKET_BLOCK
            && gone.destroyed
            && !made_again
            && matches!(bucket.peek("bucket"), Setting::Known(name) if gone.peek("bucket") == name)
            && {
                gone.read(setting);
                true
            }
    });
    let maybe = blocks.iter().any(|block| {
        block.may_be_of(bucket)
            && !block.is_of(bucket)
            && block_setting(block.resource, setting) != Some(false)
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
    // One of another provider block does not count, and may still be of this account.
    for block in plan.of(&[ACCOUNT_BLOCK]) {
        block.setting(setting);
    }
    let written: Vec<_> = plan
        .of(&[ACCOUNT_BLOCK])
        // Another provider block may be another account.
        .filter(|block| block.provider() == bucket.provider())
        .map(|block| {
            if !same_account(plan, block, bucket) {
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
        .filter(|gone| gone.kind == ACCOUNT_BLOCK && gone.destroyed)
        .fold(false, |found, gone| {
            gone.read(setting);
            found || !gone.made_again
        });
    (!written.is_empty()).then(|| agreed(written, gone))
}

/// Grants that the bucket's own code does not set are those of the running bucket. Its
/// `aws_s3_bucket_acl` answers for them, also when this plan changes it, but only while the plan
/// keeps one: the provider does nothing when it is destroyed, and the bucket keeps the ACL.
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
        && given(plan, bucket, (BUCKET_ACL, "bucket", "bucket"), |other| {
            let mut gave = public_groups(&other.read("access_control_policy")[0]["grant"]);
            gave.extend(
                other
                    .read("acl")
                    .as_str()
                    .and_then(canned_acl_group)
                    .flatten(),
            );
            running.iter().all(|group| gave.contains(group))
        })
    {
        return Grant::Private;
    }
    match grant {
        Grant::Public(_) => Grant::Unclear(set_outside(SETTING)),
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

fn policy_grant(plan: &Plan, bucket: &Resource) -> Grant {
    match everyone(
        plan,
        bucket,
        "policy",
        Some((BUCKET_POLICY, "bucket", "bucket")),
    ) {
        Openness::Closed => Grant::Private,
        Openness::Open => Grant::Public("whyPublicPolicy".into()),
        Openness::Unclear(reason) => Grant::Unclear(reason),
    }
}

fn unclear(setting: Setting, name: &'static str) -> Grant {
    unknown(setting, name).map_or(Grant::Private, Grant::Unclear)
}
