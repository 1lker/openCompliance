//! The tests a plan is asked. Each one has the ID of the test the AWS connector runs on the
//! account, and judges with the same functions (`open_compliance_posture`).

mod buckets;
mod databases;
mod ports;

use super::{
    plan::{Plan, Resource, Setting},
    verdict::{Finding, Reason, Seen, Verdict},
};

pub const BUCKETS_NOT_PUBLIC: &str = "aws-s3-buckets-not-public";
pub const NO_ADMIN_PORTS: &str = "aws-ec2-no-admin-ports-open";
pub const DATABASES_NOT_PUBLIC: &str = "aws-rds-not-public";
pub const DATABASES_ENCRYPTED: &str = "aws-rds-encrypted";
pub const DATABASES_BACKED_UP: &str = "aws-rds-backups-enabled";

pub const RULES: [&str; 5] = [
    BUCKETS_NOT_PUBLIC,
    NO_ADMIN_PORTS,
    DATABASES_NOT_PUBLIC,
    DATABASES_ENCRYPTED,
    DATABASES_BACKED_UP,
];

/// Every test's answer for every resource it applies to, in the order of the plan.
pub fn judge(plan: &Plan) -> Vec<Finding> {
    let mut answers = Answers {
        plan,
        findings: Vec::new(),
    };
    buckets::judge(&mut answers);
    ports::judge(&mut answers);
    databases::judge(&mut answers);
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
