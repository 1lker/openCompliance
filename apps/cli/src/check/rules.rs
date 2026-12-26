//! The tests a plan is asked. Each one has the ID of the test the AWS connector runs on the
//! account, and judges with the same functions (`open_compliance_posture`).
//!
//! The rule all of them follow: a fact clears a resource only when it is known, applies to this
//! very resource, and holds at the moment it counts. A default of the account clears a new
//! resource only when it was on before the plan, and never one that exists already. A resource
//! that leaves the plan clears another one only when destroying it really takes away what it gave.
//! Everything else is undecided, or broken when the code itself says so.

mod buckets;
mod databases;
mod policies;
mod ports;
mod servers;
mod services;

use super::{
    plan::{Earlier, Plan, Resource, Setting},
    settings::Limits,
    verdict::{Finding, Reason, Seen, Verdict},
};

const BUCKETS_NOT_PUBLIC: &str = "aws-s3-buckets-not-public";
const NO_ADMIN_PORTS: &str = "aws-ec2-no-admin-ports-open";
const NO_HIGH_RISK_PORTS: &str = "aws-ec2-no-high-risk-ports-open";
const DATABASES_NOT_PUBLIC: &str = "aws-rds-not-public";
const DATABASES_ENCRYPTED: &str = "aws-rds-encrypted";
const DATABASES_BACKED_UP: &str = "aws-rds-backups-enabled";
const NO_FULL_ADMIN: &str = "aws-iam-no-full-admin-custom-policies";
const QUEUES_NOT_PUBLIC: &str = "aws-sqs-queue-policy-not-public";
const TOPICS_NOT_PUBLIC: &str = "aws-sns-topic-policy-not-public";
const METADATA_TOKENS: &str = "aws-ec2-imdsv2-required";
const VOLUMES_ENCRYPTED: &str = "aws-ec2-ebs-volumes-encrypted";
const FILE_SYSTEMS_ENCRYPTED: &str = "aws-efs-encrypted";
const KEYS_ROTATE: &str = "aws-kms-key-rotation-enabled";
const DISTRIBUTIONS_HTTPS: &str = "aws-cloudfront-https-only";
const FUNCTION_URLS_SIGNED_IN: &str = "aws-lambda-function-url-auth";

pub const RULES: [&str; 15] = [
    BUCKETS_NOT_PUBLIC,
    NO_ADMIN_PORTS,
    NO_HIGH_RISK_PORTS,
    DATABASES_NOT_PUBLIC,
    DATABASES_ENCRYPTED,
    DATABASES_BACKED_UP,
    NO_FULL_ADMIN,
    QUEUES_NOT_PUBLIC,
    TOPICS_NOT_PUBLIC,
    METADATA_TOKENS,
    VOLUMES_ENCRYPTED,
    FILE_SYSTEMS_ENCRYPTED,
    KEYS_ROTATE,
    DISTRIBUTIONS_HTTPS,
    FUNCTION_URLS_SIGNED_IN,
];

/// Every test's answer for every resource it applies to, in the order of the plan.
pub fn judge(plan: &Plan, limits: &Limits) -> Vec<Finding> {
    let mut answers = Answers {
        plan,
        limits,
        findings: Vec::new(),
    };
    buckets::judge(&mut answers);
    ports::judge(&mut answers);
    databases::judge(&mut answers);
    policies::judge(&mut answers);
    servers::judge(&mut answers);
    services::judge(&mut answers);
    answers
        .findings
        .into_iter()
        .filter_map(|mut finding| {
            if plan.resources[finding.resource].left_running {
                // The code no longer answers for it, and nobody closes what it left open.
                if finding.seen.verdict() == Verdict::InOrder {
                    return None;
                }
                finding.seen.unclear.append(&mut finding.seen.broken);
                finding.seen.unclear("whyLeftRunning");
            }
            Some(finding)
        })
        .collect()
}

struct Answers<'p, 'a> {
    plan: &'p Plan<'a>,
    limits: &'p Limits,
    findings: Vec<Finding>,
}

impl Answers<'_, '_> {
    fn add(&mut self, rule: &'static str, judged: &Resource, seen: Seen) {
        let resource = self
            .plan
            .resources
            .iter()
            .position(|resource| std::ptr::eq(resource, judged))
            .expect("a judged resource comes from the plan");
        self.findings.push(Finding {
            rule,
            resource,
            seen,
            reads: self.plan.reads.take(),
        });
    }
}

/// Why a setting that is not known is not judged. None for a known one.
fn unknown(setting: Setting, name: &'static str) -> Option<Reason> {
    let key = match setting {
        Setting::Known(_) => return None,
        Setting::AtApply => "whyAtApply",
        Setting::Sensitive => "whySensitive",
        Setting::Unset => "whyUnset",
    };
    Some(Reason::from(key).with("setting", name))
}

/// Whether two resources are known to be written for the same provider block. Another one may be
/// another account or Region, and so may one that stands for several.
fn same_account(plan: &Plan, one: &Resource, other: &Resource) -> bool {
    one.provider()
        .is_some_and(|key| other.provider() == Some(key) && plan.sources.is_one_account(key))
}

/// The same for a setting that each Region holds by itself: a resource may name its own Region.
fn same_region(plan: &Plan, one: &Resource, other: &Resource) -> bool {
    let region = match (one.setting("region"), other.setting("region")) {
        (Setting::Unset, Setting::Unset) => true,
        (Setting::Known(one), Setting::Known(other)) => one == other,
        _ => false,
    };
    region && same_account(plan, one, other)
}

/// Whether another resource of the code gave the running `resource` what it has. `by` names the
/// kind of that resource, its setting that names this one, and the setting of this one it names;
/// `gave` reads its settings from before the plan.
fn given(
    plan: &Plan,
    resource: &Resource,
    (kind, names, named): (&str, &str, &str),
    gave: impl Fn(&Earlier) -> bool,
) -> bool {
    let Setting::Known(name) = resource.setting(named) else {
        return false;
    };
    plan.earlier
        .iter()
        .any(|other| other.kind == kind && other.peek(names) == name && gave(other))
}

/// The running resource has something that neither its own code nor another resource of the code
/// sets, so the plan does not take it away.
fn set_outside(setting: &'static str) -> Reason {
    Reason::from("whySetOutside").with("setting", setting)
}
