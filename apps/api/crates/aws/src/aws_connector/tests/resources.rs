//! The resource policy tests on hand-written provider responses.

use super::{ACCOUNT, Fake, PolicyRead, PolicyResource, page};
use crate::aws_connector::source::{FunctionUrl, UrlAuth};

/// A customer managed key with the default key policy, and an AWS managed key.
const OWN_KEY: &str = "1234abcd-12ab-34cd-56ef-1234567890ab";
const AWS_KEY: &str = "0aaaaaaa-1bbb-2ccc-3ddd-4eeeeeeeeeee";

fn queue(region: &str, name: &str) -> String {
    format!("https://sqs.{region}.amazonaws.com/{ACCOUNT}/{name}")
}

fn topic(region: &str, name: &str) -> String {
    format!("arn:aws:sns:{region}:{ACCOUNT}:{name}")
}

/// The policy SNS gives a new topic: everyone, limited to the owner's account.
fn default_topic_policy(region: &str, name: &str) -> String {
    format!(
        r#"{{"Version":"2008-10-17","Id":"__default_policy_ID","Statement":[{{"Sid":"__default_statement_ID","Effect":"Allow","Principal":{{"AWS":"*"}},"Action":["SNS:GetTopicAttributes","SNS:Publish","SNS:Subscribe"],"Resource":"arn:aws:sns:{region}:{ACCOUNT}:{name}","Condition":{{"StringEquals":{{"AWS:SourceOwner":"{ACCOUNT}"}}}}}}]}}"#
    )
}

/// The policy KMS gives a key by default: the account's own principals, through IAM.
fn default_key_policy() -> String {
    format!(
        r#"{{"Version":"2012-10-17","Id":"key-default-1","Statement":[{{"Sid":"Enable IAM User Permissions","Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{ACCOUNT}:root"}},"Action":"kms:*","Resource":"*"}}]}}"#
    )
}

fn shares(fake: &mut Fake, region: &str, document: &str, accounts: &[&str]) {
    fake.document_shares.insert(
        (region.to_owned(), document.to_owned(), None),
        page(
            accounts
                .iter()
                .map(|account| (*account).to_owned())
                .collect(),
        ),
    );
}

/// A function policy with one statement that lets Amazon S3 invoke the function under
/// `condition`.
fn from_s3(region: &str, condition: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"FromReportsBucket","Effect":"Allow","Principal":{{"Service":"s3.amazonaws.com"}},"Action":"lambda:InvokeFunction","Resource":"arn:aws:lambda:{region}:{ACCOUNT}:function:api","Condition":{{"ArnLike":{{"AWS:SourceArn":"arn:aws:s3:::northwind-reports"}}{condition}}}}}]}}"#
    )
}

fn urls(fake: &mut Fake, region: &str, function: &str, listed: Vec<FunctionUrl>) {
    fake.function_urls
        .insert((region.to_owned(), function.to_owned(), None), page(listed));
}

fn url(name: &str, auth: UrlAuth) -> FunctionUrl {
    FunctionUrl {
        name: name.to_owned(),
        auth,
    }
}

/// A policy with one statement that allows everyone every action, followed by `condition`.
fn open_to_everyone(sid: &str, condition: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"{sid}","Effect":"Allow","Principal":"*","Action":"*","Resource":"*"{condition}}}]}}"#
    )
}

fn listed(fake: &mut Fake, kind: PolicyResource, region: &str, resources: &[String]) {
    fake.resources
        .insert((kind, region.to_owned(), None), page(resources.to_vec()));
}

fn read(fake: &mut Fake, kind: PolicyResource, region: &str, resource: &str, read: PolicyRead) {
    fake.policies
        .insert((kind, region.to_owned(), resource.to_owned()), read);
}

/// Each Region of the healthy account: a queue without a policy, one that only an SNS topic
/// of the account may send to, and a topic with the default policy.
pub(super) fn healthy_region(fake: &mut Fake, region: &str) {
    let orders = queue(region, "orders");
    let events = queue(region, "events");
    listed(
        fake,
        PolicyResource::Queue,
        region,
        &[orders.clone(), events.clone()],
    );
    read(
        fake,
        PolicyResource::Queue,
        region,
        &orders,
        PolicyRead::NoPolicy,
    );
    read(
        fake,
        PolicyResource::Queue,
        region,
        &events,
        PolicyRead::Policy(open_to_everyone(
            "FromAlerts",
            &format!(
                r#","Condition":{{"ArnEquals":{{"aws:SourceArn":"arn:aws:sns:{region}:{ACCOUNT}:alerts"}}}}"#
            ),
        )),
    );
    listed(
        fake,
        PolicyResource::Topic,
        region,
        &[topic(region, "alerts")],
    );
    read(
        fake,
        PolicyResource::Topic,
        region,
        &topic(region, "alerts"),
        PolicyRead::Policy(default_topic_policy(region, "alerts")),
    );
    listed(
        fake,
        PolicyResource::Key,
        region,
        &[OWN_KEY.to_owned(), AWS_KEY.to_owned()],
    );
    read(
        fake,
        PolicyResource::Key,
        region,
        OWN_KEY,
        PolicyRead::Policy(default_key_policy()),
    );
    read(
        fake,
        PolicyResource::Key,
        region,
        AWS_KEY,
        PolicyRead::OutOfScope,
    );
    listed(
        fake,
        PolicyResource::Function,
        region,
        &["api".to_owned(), "worker".to_owned()],
    );
    read(
        fake,
        PolicyResource::Function,
        region,
        "api",
        PolicyRead::Policy(from_s3(
            region,
            &format!(r#","StringEquals":{{"AWS:SourceAccount":"{ACCOUNT}"}}"#),
        )),
    );
    read(
        fake,
        PolicyResource::Function,
        region,
        "worker",
        PolicyRead::NoPolicy,
    );
    urls(fake, region, "api", vec![url("api", UrlAuth::Iam)]);
    urls(fake, region, "worker", Vec::new());
    listed(
        fake,
        PolicyResource::Repository,
        region,
        &["web".to_owned(), "build-cache".to_owned()],
    );
    read(
        fake,
        PolicyResource::Repository,
        region,
        "web",
        PolicyRead::NoPolicy,
    );
    read(
        fake,
        PolicyResource::Repository,
        region,
        "build-cache",
        PolicyRead::Policy(
            r#"{"Version":"2012-10-17","Statement":[{"Sid":"OrganizationPulls","Effect":"Allow","Principal":{"AWS":"*"},"Action":["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"],"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}]}"#.to_owned(),
        ),
    );
    fake.document_sharing
        .insert(region.to_owned(), Ok(Some("Disable".to_owned())));
    fake.documents.insert(
        (region.to_owned(), None),
        page(vec!["patch-runbook".to_owned(), "deploy-app".to_owned()]),
    );
    shares(fake, region, "patch-runbook", &["444455556666"]);
    shares(fake, region, "deploy-app", &[]);
}
