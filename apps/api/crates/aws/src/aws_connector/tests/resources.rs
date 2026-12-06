//! The resource policy tests on hand-written provider responses.

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, EU, Fake, Outcome, Page, PolicyRead,
    PolicyResource, RuleIdentity, SecurityGroupRule, US, evaluated, evaluated_in, healthy, outcome,
    page, region_fact, rules, settled,
};
use crate::{
    aws_connector::{
        collect,
        source::{FunctionUrl, UrlAuth},
    },
    connector_contract::{CheckResult, portable},
};

/// The workspace whose export a recorded result has to fit.
const WORKSPACE: &str = "workspace-a";

/// Every kind of resource whose policy a test reads.
const KINDS: [PolicyResource; 5] = [
    PolicyResource::Queue,
    PolicyResource::Topic,
    PolicyResource::Key,
    PolicyResource::Function,
    PolicyResource::Repository,
];
/// A customer managed key with the default key policy, and an AWS managed key.
const OWN_KEY: &str = "1234abcd-12ab-34cd-56ef-1234567890ab";
const AWS_KEY: &str = "0aaaaaaa-1bbb-2ccc-3ddd-4eeeeeeeeeee";
const OPEN_KEY: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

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

/// The healthy account, with a queue, a key and a repository in us-east-1 and a topic, a
/// function and a Systems Manager document in eu-west-1 that everyone may use; the function's
/// URL needs no authentication.
pub(super) fn failing_account(fake: &mut Fake) {
    let intake = queue(US, "public-intake");
    listed(
        fake,
        PolicyResource::Queue,
        US,
        &[queue(US, "orders"), intake.clone()],
    );
    read(
        fake,
        PolicyResource::Queue,
        US,
        &intake,
        PolicyRead::Policy(open_to_everyone("PublicSend", "")),
    );
    let feed = topic(EU, "public-feed");
    listed(
        fake,
        PolicyResource::Topic,
        EU,
        &[topic(EU, "alerts"), feed.clone()],
    );
    read(
        fake,
        PolicyResource::Topic,
        EU,
        &feed,
        PolicyRead::Policy(
            r#"{"Statement":[{"Sid":"AnyoneSubscribes","Effect":"Allow","Principal":{"AWS":"*"},"Action":"SNS:Subscribe"}]}"#.to_owned(),
        ),
    );
    listed(
        fake,
        PolicyResource::Key,
        US,
        &[OWN_KEY.to_owned(), AWS_KEY.to_owned(), OPEN_KEY.to_owned()],
    );
    read(
        fake,
        PolicyResource::Key,
        US,
        OPEN_KEY,
        PolicyRead::Policy(
            r#"{"Statement":[{"Sid":"AnyoneDecrypts","Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt","Resource":"*"}]}"#.to_owned(),
        ),
    );
    listed(
        fake,
        PolicyResource::Function,
        EU,
        &[
            "api".to_owned(),
            "worker".to_owned(),
            "public-web".to_owned(),
        ],
    );
    read(
        fake,
        PolicyResource::Function,
        EU,
        "public-web",
        PolicyRead::Policy(
            r#"{"Statement":[{"Sid":"FunctionURLAllowPublicAccess","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}}]}"#.to_owned(),
        ),
    );
    urls(
        fake,
        EU,
        "public-web",
        vec![url("public-web", UrlAuth::Open)],
    );
    listed(
        fake,
        PolicyResource::Repository,
        US,
        &["web".to_owned(), "team/public-images".to_owned()],
    );
    read(
        fake,
        PolicyResource::Repository,
        US,
        "team/public-images",
        PolicyRead::Policy(
            r#"{"Version":"2012-10-17","Statement":[{"Sid":"AnyonePulls","Effect":"Allow","Principal":"*","Action":["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"]}]}"#.to_owned(),
        ),
    );
    fake.documents.insert(
        (EU.to_owned(), None),
        page(vec![
            "patch-runbook".to_owned(),
            "deploy-app".to_owned(),
            "public-runbook".to_owned(),
        ]),
    );
    shares(fake, EU, "public-runbook", &["444455556666", "all"]);
}

/// The healthy account, with every resource listing of the Region denied.
pub(super) fn denied_region(fake: &mut Fake, region: &str) {
    for kind in KINDS {
        fake.resources
            .insert((kind, region.to_owned(), None), Err(CallError::Denied));
    }
    fake.documents
        .insert((region.to_owned(), None), Err(CallError::Denied));
    fake.document_sharing
        .insert(region.to_owned(), Err(CallError::Denied));
}

/// A queue policy that allows everyone fails and names the queue and the statement, read from
/// the second page of the listing; the evidence holds no queue URL or account ID.
#[tokio::test]
async fn a_queue_policy_open_to_everyone_fails_and_names_the_queue_and_statement() {
    let mut fake = super::failing();
    let intake = queue(US, "public-intake");
    fake.resources.insert(
        (PolicyResource::Queue, US.to_owned(), None),
        Ok(Page {
            items: vec![queue(US, "orders")],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.resources.insert(
        (
            PolicyResource::Queue,
            US.to_owned(),
            Some("page-2".to_owned()),
        ),
        page(vec![intake]),
    );
    assert_eq!(
        settled(&fake, rules::QUEUE_POLICY).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::QUEUE_POLICY).await;
    let us = region_fact(&evaluation, US);
    assert!(us.contains("queue public-intake"), "{us}");
    assert!(us.contains("statement 1 (PublicSend)"), "{us}");
    for fact in &evaluation.facts {
        assert!(!fact.detail.contains(ACCOUNT), "{}", fact.detail);
        assert!(!fact.detail.contains("https://"), "{}", fact.detail);
    }
    assert!(region_fact(&evaluation, EU).contains("Read 2 queues"));
}

/// A statement that allows everyone under a condition the test cannot judge leaves the test
/// unproven and names the condition key, never a pass.
#[tokio::test]
async fn a_queue_condition_the_test_cannot_judge_is_insufficient_and_names_the_key() {
    let mut fake = healthy();
    let events = queue(EU, "events");
    read(
        &mut fake,
        PolicyResource::Queue,
        EU,
        &events,
        PolicyRead::Policy(open_to_everyone(
            "FromAnyTopic",
            r#","Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:sns:*"}}"#,
        )),
    );
    assert_eq!(
        settled(&fake, rules::QUEUE_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
    let eu = region_fact(&evaluated(&fake, rules::QUEUE_POLICY).await, EU).to_owned();
    assert!(eu.contains("queue events"), "{eu}");
    assert!(eu.contains("aws:SourceArn"), "{eu}");
}

/// A policy read that failed is a gap that names the call and the queue, reported next to a
/// public queue of the same Region; a policy that cannot be parsed is a gap too.
#[tokio::test]
async fn a_failed_or_unparsable_queue_policy_read_is_a_gap_next_to_a_failure() {
    let mut fake = super::failing();
    let orders = queue(US, "orders");
    read(
        &mut fake,
        PolicyResource::Queue,
        US,
        &orders,
        PolicyRead::Failed("SQS GetQueueAttributes", CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::QUEUE_POLICY).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::QUEUE_POLICY).await;
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
    let us = region_fact(&evaluation, US);
    assert!(us.contains("queue public-intake"), "{us}");
    assert!(
        us.contains("SQS GetQueueAttributes for queue orders was denied"),
        "{us}"
    );

    let mut fake = healthy();
    read(
        &mut fake,
        PolicyResource::Queue,
        EU,
        &queue(EU, "orders"),
        PolicyRead::Policy("{\"Statement\":".to_owned()),
    );
    assert_eq!(
        settled(&fake, rules::QUEUE_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert!(
        region_fact(&evaluated(&fake, rules::QUEUE_POLICY).await, EU)
            .contains("returned a policy for queue orders that cannot be read")
    );
}

/// A denied listing leaves the Region unread and names the call.
#[tokio::test]
async fn a_denied_queue_listing_names_the_call_and_the_region() {
    let mut fake = healthy();
    denied_region(&mut fake, EU);
    assert_eq!(
        settled(&fake, rules::QUEUE_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::QUEUE_POLICY).await;
    assert_eq!(evaluation.unread, vec![EU.to_owned()]);
    assert!(region_fact(&evaluation, EU).contains("SQS ListQueues was denied"));
    assert_eq!(
        outcome(&healthy(), rules::QUEUE_POLICY).await,
        Outcome::Passed
    );
}

/// A topic policy that allows everyone fails and names the topic by its name; the default
/// topic policy, limited to the owner's account, passes.
#[tokio::test]
async fn a_topic_policy_open_to_everyone_fails_and_the_default_policy_passes() {
    assert_eq!(
        outcome(&healthy(), rules::TOPIC_POLICY).await,
        Outcome::Passed
    );
    let fake = super::failing();
    assert_eq!(
        settled(&fake, rules::TOPIC_POLICY).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::TOPIC_POLICY).await;
    let eu = region_fact(&evaluation, EU);
    assert!(eu.contains("topic public-feed"), "{eu}");
    assert!(eu.contains("statement 1 (AnyoneSubscribes)"), "{eu}");
    assert!(!eu.contains("topic alerts"), "{eu}");
    assert!(!eu.contains("arn:"), "{eu}");
    assert!(region_fact(&evaluation, US).contains("Read 1 topic;"));
}

/// A key policy that allows everyone fails and names the key ID; `kms:CallerAccount` with a
/// fixed account limits such a statement; AWS managed keys are not judged or counted; a key
/// policy KMS refuses to return is a gap that names the error and the key.
#[tokio::test]
async fn a_key_policy_open_to_everyone_fails_and_caller_account_limits_it() {
    let healthy_account = healthy();
    assert_eq!(
        outcome(&healthy_account, rules::KEY_POLICY).await,
        Outcome::Passed
    );
    assert!(
        region_fact(&evaluated(&healthy_account, rules::KEY_POLICY).await, EU)
            .contains("Read 1 key;")
    );
    let mut fake = super::failing();
    assert_eq!(
        settled(&fake, rules::KEY_POLICY).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let us = region_fact(&evaluated(&fake, rules::KEY_POLICY).await, US).to_owned();
    assert!(us.contains(&format!("key {OPEN_KEY}")), "{us}");
    assert!(us.contains("statement 1 (AnyoneDecrypts)"), "{us}");

    read(
        &mut fake,
        PolicyResource::Key,
        US,
        OPEN_KEY,
        PolicyRead::Policy(format!(
            r#"{{"Statement":[{{"Effect":"Allow","Principal":{{"AWS":"*"}},"Action":"kms:Decrypt","Resource":"*","Condition":{{"StringEquals":{{"kms:CallerAccount":"{ACCOUNT}","kms:ViaService":"ec2.us-east-1.amazonaws.com"}}}}}}]}}"#
        )),
    );
    assert_eq!(outcome(&fake, rules::KEY_POLICY).await, Outcome::Passed);

    read(
        &mut fake,
        PolicyResource::Key,
        US,
        OPEN_KEY,
        PolicyRead::Unreadable(
            "KMS GetKeyPolicy",
            "the error KMSInvalidStateException".to_owned(),
        ),
    );
    assert_eq!(
        settled(&fake, rules::KEY_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let us = region_fact(&evaluated(&fake, rules::KEY_POLICY).await, US).to_owned();
    assert!(us.contains("KMSInvalidStateException"), "{us}");
    assert!(us.contains(OPEN_KEY), "{us}");
}

/// A function policy fails when it allows everyone, a function URL auth type condition
/// included, or lets Amazon S3 invoke the function without aws:SourceAccount or with a wildcard
/// or a policy variable as its value; an aws:SourceAccount condition the test cannot judge, such
/// as StringNotEquals, is insufficient evidence that names the key.
#[tokio::test]
async fn a_function_policy_open_to_everyone_or_to_any_s3_bucket_fails() {
    assert_eq!(
        outcome(&healthy(), rules::FUNCTION_POLICY).await,
        Outcome::Passed
    );
    let mut fake = super::failing();
    assert_eq!(
        settled(&fake, rules::FUNCTION_POLICY).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let eu = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, EU).to_owned();
    assert!(eu.contains("function public-web"), "{eu}");
    assert!(
        eu.contains("statement 1 (FunctionURLAllowPublicAccess)"),
        "{eu}"
    );

    let mut fake_s3 = healthy();
    read(
        &mut fake_s3,
        PolicyResource::Function,
        US,
        "api",
        PolicyRead::Policy(from_s3(US, "")),
    );
    assert_eq!(
        outcome(&fake_s3, rules::FUNCTION_POLICY).await,
        Outcome::Failed
    );
    let us = region_fact(&evaluated(&fake_s3, rules::FUNCTION_POLICY).await, US).to_owned();
    assert!(us.contains("function api"), "{us}");
    assert!(us.contains("no aws:SourceAccount condition"), "{us}");

    read(
        &mut fake,
        PolicyResource::Function,
        EU,
        "public-web",
        PolicyRead::NoPolicy,
    );
    read(
        &mut fake,
        PolicyResource::Function,
        US,
        "api",
        PolicyRead::Policy(from_s3(US, r#","StringLike":{"AWS:SourceAccount":"*"}"#)),
    );
    // A wildcard or a policy variable in aws:SourceAccount names no bucket owner: Security Hub
    // CSPM Lambda.1 fails it, and so does the test.
    assert_eq!(
        settled(&fake, rules::FUNCTION_POLICY).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
    assert!(us.contains("function api"), "{us}");
    assert!(us.contains("wildcard or a policy variable"), "{us}");

    // A condition the test cannot judge at all stays insufficient evidence and names the key.
    read(
        &mut fake,
        PolicyResource::Function,
        US,
        "api",
        PolicyRead::Policy(from_s3(
            US,
            r#","StringNotEquals":{"AWS:SourceAccount":"444455556666"}"#,
        )),
    );
    assert_eq!(
        settled(&fake, rules::FUNCTION_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
    let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
    assert!(us.contains("aws:SourceAccount"), "{us}");
}

/// A function URL whose auth type is NONE fails and names the function and its alias; a
/// function whose URLs could not be listed, or a URL with an auth type Lambda did not
/// document, is a gap that names the call and the function.
#[tokio::test]
async fn a_function_url_without_iam_auth_fails_and_an_unread_function_is_a_gap() {
    assert_eq!(
        outcome(&healthy(), rules::FUNCTION_URL_AUTH).await,
        Outcome::Passed
    );
    let mut fake = super::failing();
    urls(
        &mut fake,
        US,
        "api",
        vec![url("api", UrlAuth::Iam), url("api:live", UrlAuth::Open)],
    );
    assert_eq!(
        settled(&fake, rules::FUNCTION_URL_AUTH).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::FUNCTION_URL_AUTH).await;
    assert!(region_fact(&evaluation, EU).contains("function public-web"));
    assert!(region_fact(&evaluation, US).contains("function api:live"));

    let mut fake = healthy();
    fake.function_urls.insert(
        (US.to_owned(), "worker".to_owned(), None),
        Err(CallError::Denied),
    );
    urls(
        &mut fake,
        EU,
        "api",
        vec![url("api", UrlAuth::Unknown("AWS_SIGV4A".to_owned()))],
    );
    assert_eq!(
        settled(&fake, rules::FUNCTION_URL_AUTH).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![
                CoverageReason::MissingPermission,
                CoverageReason::SourceUnavailable
            ]
        )
    );
    let evaluation = evaluated(&fake, rules::FUNCTION_URL_AUTH).await;
    assert!(
        region_fact(&evaluation, US)
            .contains("Lambda ListFunctionUrlConfigs for function worker was denied")
    );
    assert!(region_fact(&evaluation, EU).contains("AWS_SIGV4A"));

    // An open URL and an unread function in the same Region: the failure stands, the
    // Region is unread, and its fact names both.
    let mut fake = super::failing();
    fake.function_urls.insert(
        (EU.to_owned(), "worker".to_owned(), None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::FUNCTION_URL_AUTH).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::FUNCTION_URL_AUTH).await;
    assert_eq!(evaluation.unread, vec![EU.to_owned()]);
    let eu = region_fact(&evaluation, EU);
    assert!(eu.contains("function public-web"), "{eu}");
    assert!(
        eu.contains("Lambda ListFunctionUrlConfigs for function worker was denied"),
        "{eu}"
    );
}

/// A repository policy that allows everyone fails and names the repository and statement;
/// one limited to the organization with aws:PrincipalOrgID passes; a repository without a
/// policy passes.
#[tokio::test]
async fn a_repository_policy_open_to_everyone_fails_and_one_limited_to_the_organization_passes() {
    let healthy_account = healthy();
    assert_eq!(
        outcome(&healthy_account, rules::REPOSITORY_POLICY).await,
        Outcome::Passed
    );
    assert!(
        region_fact(
            &evaluated(&healthy_account, rules::REPOSITORY_POLICY).await,
            EU
        )
        .contains("Read 2 repositories;")
    );
    let fake = super::failing();
    assert_eq!(
        settled(&fake, rules::REPOSITORY_POLICY).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let us = region_fact(&evaluated(&fake, rules::REPOSITORY_POLICY).await, US).to_owned();
    assert!(us.contains("repository team/public-images"), "{us}");
    assert!(us.contains("statement 1 (AnyonePulls)"), "{us}");
}

/// A document shared with every AWS account fails and names the document, never the accounts
/// it is shared with; block public sharing that is off fails on its own.
#[tokio::test]
async fn a_public_document_or_public_sharing_left_on_fails() {
    assert_eq!(
        outcome(&healthy(), rules::PUBLIC_DOCUMENTS).await,
        Outcome::Passed
    );
    let fake = super::failing();
    assert_eq!(
        settled(&fake, rules::PUBLIC_DOCUMENTS).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let eu = region_fact(&evaluated(&fake, rules::PUBLIC_DOCUMENTS).await, EU).to_owned();
    assert!(eu.contains("document public-runbook"), "{eu}");
    assert!(!eu.contains("patch-runbook"), "{eu}");
    assert!(!eu.contains("444455556666"), "{eu}");

    let mut fake = healthy();
    fake.document_sharing
        .insert(US.to_owned(), Ok(Some("Enable".to_owned())));
    assert_eq!(
        outcome(&fake, rules::PUBLIC_DOCUMENTS).await,
        Outcome::Failed
    );
    assert!(
        region_fact(&evaluated(&fake, rules::PUBLIC_DOCUMENTS).await, US)
            .contains("Block public sharing is off")
    );
}

/// A Region without the public sharing setting, or a document whose sharing cannot be read,
/// is a gap that names the call and the document, reported next to a public document.
#[tokio::test]
async fn an_unread_document_share_or_a_missing_setting_is_a_gap() {
    let mut fake = super::failing();
    fake.document_shares.insert(
        (EU.to_owned(), "deploy-app".to_owned(), None),
        Err(CallError::Denied),
    );
    fake.document_sharing.insert(US.to_owned(), Ok(None));
    assert_eq!(
        settled(&fake, rules::PUBLIC_DOCUMENTS).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![
                CoverageReason::MissingPermission,
                CoverageReason::SourceUnavailable
            ]
        )
    );
    let evaluation = evaluated(&fake, rules::PUBLIC_DOCUMENTS).await;
    assert_eq!(evaluation.unread, vec![EU.to_owned(), US.to_owned()]);
    let eu = region_fact(&evaluation, EU);
    assert!(eu.contains("document public-runbook"), "{eu}");
    assert!(
        eu.contains("SSM DescribeDocumentPermission for document deploy-app was denied"),
        "{eu}"
    );
    assert!(
        region_fact(&evaluation, US)
            .contains("SSM GetServiceSetting found no block public sharing")
    );

    let mut fake = healthy();
    denied_region(&mut fake, US);
    assert_eq!(
        settled(&fake, rules::PUBLIC_DOCUMENTS).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

/// A wildcard or a policy variable in a condition that would otherwise limit a statement that
/// allows everyone: the key and function tests fail it, as Security Hub CSPM KMS.5 and Lambda.1
/// do; the queue, topic and repository tests leave it insufficient evidence for review that
/// names the condition key, as the research says for SQS.3, SNS.4 and the ECR test.
#[tokio::test]
async fn a_wildcard_in_a_limiting_condition_fails_keys_and_functions_only() {
    for condition in [
        r#","Condition":{"StringLike":{"aws:SourceAccount":"*"}}"#,
        r#","Condition":{"StringEquals":{"aws:PrincipalOrgID":"${aws:PrincipalOrgID}"}}"#,
        r#","Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:sns:*:111122223333:*"}}"#,
    ] {
        for (kind, resource, rule, expected) in [
            (
                PolicyResource::Queue,
                queue(EU, "events"),
                rules::QUEUE_POLICY,
                Outcome::InsufficientEvidence,
            ),
            (
                PolicyResource::Topic,
                topic(EU, "alerts"),
                rules::TOPIC_POLICY,
                Outcome::InsufficientEvidence,
            ),
            (
                PolicyResource::Key,
                OWN_KEY.to_owned(),
                rules::KEY_POLICY,
                Outcome::Failed,
            ),
            (
                PolicyResource::Function,
                "api".to_owned(),
                rules::FUNCTION_POLICY,
                Outcome::Failed,
            ),
            (
                PolicyResource::Repository,
                "build-cache".to_owned(),
                rules::REPOSITORY_POLICY,
                Outcome::InsufficientEvidence,
            ),
        ] {
            let mut fake = healthy();
            read(
                &mut fake,
                kind,
                EU,
                &resource,
                PolicyRead::Policy(open_to_everyone("AnyAccount", condition)),
            );
            assert_eq!(
                settled(&fake, rule).await,
                (expected, CoverageState::Complete, Vec::new()),
                "{}: {condition}",
                rule.id
            );
            let eu = region_fact(&evaluated(&fake, rule).await, EU).to_owned();
            assert!(eu.contains("statement 1 (AnyAccount)"), "{}: {eu}", rule.id);
            if expected == Outcome::InsufficientEvidence {
                assert!(eu.contains("aws:"), "{}: {eu}", rule.id);
                assert!(eu.starts_with("Not judged:"), "{}: {eu}", rule.id);
            } else {
                assert!(eu.starts_with("Open to everyone:"), "{}: {eu}", rule.id);
            }
        }
    }
}

/// A topic or repository policy the test cannot judge, or cannot read, leaves its test
/// unproven and names the key or the call, never a pass.
#[tokio::test]
async fn a_topic_or_repository_policy_the_test_cannot_judge_is_insufficient() {
    let mut fake = healthy();
    read(
        &mut fake,
        PolicyResource::Topic,
        EU,
        &topic(EU, "alerts"),
        PolicyRead::Policy(open_to_everyone(
            "Anyone",
            r#","Condition":{"StringNotEquals":{"aws:SourceOwner":"444455556666"}}"#,
        )),
    );
    read(
        &mut fake,
        PolicyResource::Repository,
        EU,
        "build-cache",
        PolicyRead::Policy(open_to_everyone(
            "Anyone",
            r#","Condition":{"Bool":{"aws:SecureTransport":"true"}}"#,
        )),
    );
    for (rule, name, key) in [
        (rules::TOPIC_POLICY, "topic alerts", "aws:SourceOwner"),
        (
            rules::REPOSITORY_POLICY,
            "repository build-cache",
            "aws:SecureTransport",
        ),
    ] {
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Complete,
                Vec::new()
            ),
            "{}",
            rule.id
        );
        let eu = region_fact(&evaluated(&fake, rule).await, EU).to_owned();
        assert!(eu.contains(name), "{}: {eu}", rule.id);
        assert!(eu.contains(key), "{}: {eu}", rule.id);
    }

    // A policy that cannot be parsed is a gap that names the call of its kind.
    for (kind, resource, rule, call, name) in [
        (
            PolicyResource::Queue,
            queue(EU, "orders"),
            rules::QUEUE_POLICY,
            "SQS GetQueueAttributes",
            "queue orders".to_owned(),
        ),
        (
            PolicyResource::Topic,
            topic(EU, "alerts"),
            rules::TOPIC_POLICY,
            "SNS GetTopicAttributes",
            "topic alerts".to_owned(),
        ),
        (
            PolicyResource::Key,
            OWN_KEY.to_owned(),
            rules::KEY_POLICY,
            "KMS GetKeyPolicy",
            format!("key {OWN_KEY}"),
        ),
        (
            PolicyResource::Function,
            "api".to_owned(),
            rules::FUNCTION_POLICY,
            "Lambda GetPolicy",
            "function api".to_owned(),
        ),
        (
            PolicyResource::Repository,
            "web".to_owned(),
            rules::REPOSITORY_POLICY,
            "ECR GetRepositoryPolicy",
            "repository web".to_owned(),
        ),
    ] {
        let mut fake = healthy();
        read(
            &mut fake,
            kind,
            EU,
            &resource,
            PolicyRead::Policy("{\"Statement\":".to_owned()),
        );
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{}",
            rule.id
        );
        let eu = region_fact(&evaluated(&fake, rule).await, EU).to_owned();
        assert!(
            eu.contains(&format!("{call} returned a policy for {name}")),
            "{}: {eu}",
            rule.id
        );
    }
}

/// A function policy's `lambda:InvokedViaFunctionUrl` says how a caller reaches the function,
/// never who it is: with everyone allowed it stays open, and the test fails.
#[tokio::test]
async fn a_function_policy_open_through_its_url_fails() {
    for condition in [
        r#","Condition":{"Bool":{"lambda:InvokedViaFunctionUrl":"true"}}"#,
        r#","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}"#,
    ] {
        let mut fake = healthy();
        read(
            &mut fake,
            PolicyResource::Function,
            US,
            "worker",
            PolicyRead::Policy(open_to_everyone("ViaUrl", condition)),
        );
        assert_eq!(
            settled(&fake, rules::FUNCTION_POLICY).await,
            (Outcome::Failed, CoverageState::Complete, Vec::new()),
            "{condition}"
        );
        let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
        assert!(us.contains("function worker"), "{us}");
    }
}

/// A statement that names everyone and Amazon S3 is held to the S3 rule too: a bucket ARN
/// names no account, so a source ARN alone does not make the permission private. A statement
/// that both rules flag is reported once.
#[tokio::test]
async fn a_statement_for_everyone_and_amazon_s3_needs_a_source_account() {
    let policy = |condition: &str| {
        format!(
            r#"{{"Statement":[{{"Sid":"Both","Effect":"Allow","Principal":{{"AWS":"*","Service":"s3.amazonaws.com"}},"Action":"lambda:InvokeFunction","Condition":{{"ArnLike":{{"aws:SourceArn":"arn:aws:s3:::northwind-reports"}}{condition}}}}}]}}"#
        )
    };
    let with = |condition: &str| {
        let mut fake = healthy();
        read(
            &mut fake,
            PolicyResource::Function,
            US,
            "api",
            PolicyRead::Policy(policy(condition)),
        );
        fake
    };
    let fake = with("");
    assert_eq!(
        settled(&fake, rules::FUNCTION_POLICY).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
    assert!(us.contains("lets Amazon S3 invoke"), "{us}");
    assert!(us.contains("no aws:SourceAccount condition"), "{us}");

    let fake = with(&format!(
        r#","StringEquals":{{"aws:SourceAccount":"{ACCOUNT}"}}"#
    ));
    assert_eq!(
        outcome(&fake, rules::FUNCTION_POLICY).await,
        Outcome::Passed
    );

    let fake = with(r#","StringLike":{"aws:SourceAccount":"*"}"#);
    assert_eq!(
        outcome(&fake, rules::FUNCTION_POLICY).await,
        Outcome::Failed
    );
    let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
    assert!(us.contains("wildcard or a policy variable"), "{us}");

    // Flagged by both rules, the statement is reported once.
    for conditions in [
        "",
        r#","Condition":{"StringLike":{"aws:SourceAccount":"*"}}"#,
    ] {
        let mut fake = healthy();
        read(
            &mut fake,
            PolicyResource::Function,
            US,
            "api",
            PolicyRead::Policy(format!(
                r#"{{"Statement":[{{"Sid":"Both","Effect":"Allow","Principal":{{"AWS":"*","Service":"s3.amazonaws.com"}},"Action":"lambda:InvokeFunction"{conditions}}}]}}"#
            )),
        );
        assert_eq!(
            outcome(&fake, rules::FUNCTION_POLICY).await,
            Outcome::Failed,
            "{conditions}"
        );
        let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
        assert_eq!(us.matches("statement 1 (Both)").count(), 1, "{us}");
    }
}

/// A statement that names everyone and Amazon S3 under a condition the test cannot judge is
/// still held to the S3 rule: a missing or wildcard aws:SourceAccount fails it, as it fails the
/// same statement without that condition, and one the test cannot judge is named once.
#[tokio::test]
async fn an_s3_statement_under_a_condition_the_test_cannot_judge_still_needs_a_source_account() {
    let with = |condition: &str| {
        let mut fake = healthy();
        read(
            &mut fake,
            PolicyResource::Function,
            US,
            "api",
            PolicyRead::Policy(format!(
                r#"{{"Statement":[{{"Sid":"Both","Effect":"Allow","Principal":{{"AWS":"*","Service":"s3.amazonaws.com"}},"Action":"lambda:InvokeFunction","Condition":{{"Bool":{{"aws:SecureTransport":"true"}}{condition}}}}}]}}"#
            )),
        );
        fake
    };
    let fake = with("");
    assert_eq!(
        outcome(&fake, rules::FUNCTION_POLICY).await,
        Outcome::Failed
    );
    let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
    assert!(us.contains("no aws:SourceAccount condition"), "{us}");
    assert!(us.contains("aws:SecureTransport"), "{us}");

    let fake = with(r#","StringLike":{"aws:SourceAccount":"*"}"#);
    assert_eq!(
        outcome(&fake, rules::FUNCTION_POLICY).await,
        Outcome::Failed
    );

    // A fixed bucket owner limits the statement, whatever else it holds.
    let fake = with(&format!(
        r#","StringEquals":{{"aws:SourceAccount":"{ACCOUNT}"}}"#
    ));
    assert_eq!(
        outcome(&fake, rules::FUNCTION_POLICY).await,
        Outcome::Passed
    );

    // A source account the test cannot judge leaves the statement insufficient evidence,
    // named once with both keys.
    let fake = with(r#","StringNotEquals":{"aws:SourceAccount":"444455556666"}"#);
    assert_eq!(
        settled(&fake, rules::FUNCTION_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
    let us = region_fact(&evaluated(&fake, rules::FUNCTION_POLICY).await, US).to_owned();
    assert_eq!(us.matches("statement 1 (Both)").count(), 1, "{us}");
    assert!(us.contains("aws:SourceAccount"), "{us}");
}

/// Every new test names the call it could not read and the Region, for a refusal and for a
/// limit, and a limit is a rate limit and a refusal a missing permission.
#[tokio::test]
async fn every_resource_test_names_the_call_it_could_not_read() {
    for (error, reason, said) in [
        (
            CallError::Denied,
            CoverageReason::MissingPermission,
            "was denied",
        ),
        (
            CallError::Throttled,
            CoverageReason::RateLimit,
            "was rate limited",
        ),
    ] {
        for (rule, call) in [
            (rules::QUEUE_POLICY, "SQS ListQueues"),
            (rules::TOPIC_POLICY, "SNS ListTopics"),
            (rules::KEY_POLICY, "KMS ListKeys"),
            (rules::FUNCTION_POLICY, "Lambda ListFunctions"),
            (rules::FUNCTION_URL_AUTH, "Lambda ListFunctions"),
            (rules::REPOSITORY_POLICY, "ECR DescribeRepositories"),
            (rules::PUBLIC_DOCUMENTS, "SSM ListDocuments"),
        ] {
            let mut fake = healthy();
            for kind in KINDS {
                fake.resources
                    .insert((kind, EU.to_owned(), None), Err(error));
            }
            fake.documents.insert((EU.to_owned(), None), Err(error));
            assert_eq!(
                settled(&fake, rule).await,
                (
                    Outcome::InsufficientEvidence,
                    CoverageState::Partial,
                    vec![reason]
                ),
                "{}",
                rule.id
            );
            let evaluation = evaluated(&fake, rule).await;
            assert_eq!(evaluation.unread, vec![EU.to_owned()], "{}", rule.id);
            let eu = region_fact(&evaluation, EU);
            assert!(eu.contains(&format!("{call} {said}")), "{}: {eu}", rule.id);
        }

        // The block public sharing setting of a Region, on its own.
        let mut fake = healthy();
        fake.document_sharing.insert(EU.to_owned(), Err(error));
        assert_eq!(
            settled(&fake, rules::PUBLIC_DOCUMENTS).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![reason]
            )
        );
        let evaluation = evaluated(&fake, rules::PUBLIC_DOCUMENTS).await;
        assert!(
            region_fact(&evaluation, EU).contains(&format!("SSM GetServiceSetting {said}")),
            "{}",
            region_fact(&evaluation, EU)
        );

        // One document's sharing, on its own.
        let mut fake = healthy();
        fake.document_shares
            .insert((EU.to_owned(), "deploy-app".to_owned(), None), Err(error));
        assert_eq!(
            settled(&fake, rules::PUBLIC_DOCUMENTS).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![reason]
            )
        );

        // One policy read, on its own, for each kind.
        for (kind, resource, rule, call, name) in [
            (
                PolicyResource::Queue,
                queue(EU, "events"),
                rules::QUEUE_POLICY,
                "SQS GetQueueAttributes",
                "queue events",
            ),
            (
                PolicyResource::Topic,
                topic(EU, "alerts"),
                rules::TOPIC_POLICY,
                "SNS GetTopicAttributes",
                "topic alerts",
            ),
            (
                PolicyResource::Key,
                OWN_KEY.to_owned(),
                rules::KEY_POLICY,
                "KMS GetKeyPolicy",
                "key 1234abcd-12ab-34cd-56ef-1234567890ab",
            ),
            (
                PolicyResource::Function,
                "api".to_owned(),
                rules::FUNCTION_POLICY,
                "Lambda GetPolicy",
                "function api",
            ),
            (
                PolicyResource::Repository,
                "web".to_owned(),
                rules::REPOSITORY_POLICY,
                "ECR GetRepositoryPolicy",
                "repository web",
            ),
        ] {
            let mut fake = healthy();
            read(
                &mut fake,
                kind,
                EU,
                &resource,
                PolicyRead::Failed(call, error),
            );
            assert_eq!(
                settled(&fake, rule).await,
                (
                    Outcome::InsufficientEvidence,
                    CoverageState::Partial,
                    vec![reason]
                ),
                "{}",
                rule.id
            );
            let evaluation = evaluated(&fake, rule).await;
            assert_eq!(evaluation.unread, vec![EU.to_owned()], "{}", rule.id);
            let eu = region_fact(&evaluation, EU);
            assert!(
                eu.contains(&format!("{call} for {name} {said}")),
                "{}: {eu}",
                rule.id
            );
        }
    }
}

/// The two Lambda tests judge one list of functions, listed once for each Region.
#[tokio::test]
async fn the_lambda_tests_read_one_list_of_functions() {
    let fake = healthy();
    evaluated(&fake, rules::FUNCTION_POLICY).await;
    let listings = fake.resource_listings.lock().unwrap().clone();
    for region in [EU, US] {
        for kind in KINDS {
            assert_eq!(
                listings
                    .iter()
                    .filter(|(listed, in_region)| *listed == kind && in_region == region)
                    .count(),
                1,
                "{kind:?} in {region}"
            );
        }
    }

    // A listing that is denied leaves both Lambda tests unread in that Region.
    let mut fake = healthy();
    denied_region(&mut fake, US);
    for rule in [rules::FUNCTION_POLICY, rules::FUNCTION_URL_AUTH] {
        assert_eq!(evaluated(&fake, rule).await.unread, vec![US.to_owned()]);
    }
}

/// A result that lists thousands of resources is cut to what its export allows, failures
/// first, so it can be exported and replayed offline whatever the account holds; its outcome
/// and its coverage are those of the whole.
#[tokio::test]
async fn a_result_too_large_to_export_keeps_its_failures_and_counts_the_rest() {
    let rule = rules::QUEUE_POLICY;
    let regions = vec![EU.to_owned(), US.to_owned()];
    let now = chrono::Utc::now();
    // Queues whose policy read failed, until the whole result no longer fits; the last queue
    // of the listing is open to everyone.
    let mut count = 1;
    let (evaluation, whole) = loop {
        let mut fake = healthy();
        let mut queues: Vec<String> = (0..count)
            .map(|number| queue(US, &format!("queue-{number:05}")))
            .collect();
        queues.push(queue(US, "public-intake"));
        listed(&mut fake, PolicyResource::Queue, US, &queues);
        read(
            &mut fake,
            PolicyResource::Queue,
            US,
            &queue(US, "public-intake"),
            PolicyRead::Policy(open_to_everyone("PublicSend", "")),
        );
        let evaluation = evaluated(&fake, rule).await;
        let whole = collect::result(ACCOUNT, &regions, rule, evaluation.clone(), now, now);
        if !portable::fits(WORKSPACE, &whole) {
            break (evaluation, whole);
        }
        count *= 2;
    };
    let recorded = collect::recorded(
        WORKSPACE,
        ACCOUNT,
        &regions,
        rule,
        evaluation.clone(),
        now,
        now,
    );
    assert!(portable::fits(WORKSPACE, &recorded));
    assert_eq!(recorded.outcome(), Outcome::Failed);
    assert_eq!(recorded.outcome(), whole.outcome());
    assert_eq!(recorded.collection().coverage, whole.collection().coverage);
    let fact = recorded
        .observations()
        .iter()
        .find(|observation| observation.key == format!("region-{US}"))
        .unwrap();
    assert!(
        fact.detail.contains("queue public-intake"),
        "{}",
        fact.detail
    );
    assert!(
        fact.detail.contains("more not listed here"),
        "{}",
        fact.detail
    );
    assert!(fact.detail.len() < region_fact(&evaluation, US).len());
    assert_eq!(recorded.observations().len(), whole.observations().len());
    // A result that fits is recorded as it is.
    let small = collect::recorded(
        WORKSPACE,
        ACCOUNT,
        &regions,
        rule,
        evaluated(&healthy(), rule).await,
        now,
        now,
    );
    assert!(
        small
            .observations()
            .iter()
            .all(|observation| !observation.detail.contains("not listed"))
    );
}

/// A recorded result of a test whose whole result does not fit an export.
struct Crowd {
    evaluation: collect::Evaluation,
    whole: CheckResult,
    recorded: CheckResult,
    /// The number the fixture was asked for.
    many: usize,
}

/// `rule` run on the account `build` fills for `many` resources: its evaluation and its whole
/// result.
async fn run_test(
    rule: RuleIdentity,
    build: &impl Fn(&mut Fake, usize),
    many: usize,
) -> (collect::Evaluation, CheckResult) {
    let regions = vec![EU.to_owned(), US.to_owned()];
    let now = chrono::Utc::now();
    let mut fake = healthy();
    build(&mut fake, many);
    let evaluation = evaluated(&fake, rule).await;
    let whole = collect::result(ACCOUNT, &regions, rule, evaluation.clone(), now, now);
    (evaluation, whole)
}

/// Runs the queue policy test on the account `build` fills for `many` queues, and records it,
/// as [`too_large_for`] does.
async fn too_large(build: impl Fn(&mut Fake, usize)) -> Crowd {
    too_large_for(rules::QUEUE_POLICY, build).await
}

/// Runs `rule` on the account `build` fills for `many` resources, and records it. `many` is
/// the first of 1, 2, 4... that outgrows an export, doubled once more, so that the whole
/// result is far larger than the export and a recorded result keeps well under half of it.
async fn too_large_for(rule: RuleIdentity, build: impl Fn(&mut Fake, usize)) -> Crowd {
    let mut many = 1;
    for _ in 0..20 {
        let (_, whole) = run_test(rule, &build, many).await;
        many *= 2;
        if !portable::fits(WORKSPACE, &whole) {
            let (evaluation, whole) = run_test(rule, &build, many).await;
            let regions = vec![EU.to_owned(), US.to_owned()];
            let now = chrono::Utc::now();
            let recorded = collect::recorded(
                WORKSPACE,
                ACCOUNT,
                &regions,
                rule,
                evaluation.clone(),
                now,
                now,
            );
            return Crowd {
                evaluation,
                whole,
                recorded,
                many,
            };
        }
    }
    panic!("the fixture never outgrew an export");
}

/// What a queue's policy read gives, from the queue's URL.
type Reading = fn(&str) -> PolicyRead;

/// Lists `count` queues of `region` named `<prefix>-<number>`, each read as `reading` of its
/// URL gives it, and returns their URLs.
fn crowd_queues(
    fake: &mut Fake,
    region: &str,
    prefix: &str,
    count: usize,
    reading: Reading,
) -> Vec<String> {
    let urls: Vec<String> = (0..count)
        .map(|number| queue(region, &format!("{prefix}-{number:05}")))
        .collect();
    for url in &urls {
        read(fake, PolicyResource::Queue, region, url, reading(url));
    }
    urls
}

fn denied_read(_: &str) -> PolicyRead {
    PolicyRead::Failed("SQS GetQueueAttributes", CallError::Denied)
}

fn throttled_read(_: &str) -> PolicyRead {
    PolicyRead::Failed("SQS GetQueueAttributes", CallError::Throttled)
}

fn unparsable_policy(_: &str) -> PolicyRead {
    PolicyRead::Policy("{\"Statement\":".to_owned())
}

fn open_policy(_: &str) -> PolicyRead {
    PolicyRead::Policy(open_to_everyone("Anyone", ""))
}

fn unjudged_policy(_: &str) -> PolicyRead {
    PolicyRead::Policy(open_to_everyone(
        "Anyone",
        r#","Condition":{"Bool":{"aws:SecureTransport":"true"}}"#,
    ))
}

/// What a recorded result says about one Region.
fn recorded_fact<'a>(recorded: &'a CheckResult, region: &str) -> &'a str {
    recorded
        .observations()
        .iter()
        .find(|observation| observation.key == format!("region-{region}"))
        .map(|observation| observation.detail.as_str())
        .unwrap()
}

/// How many of the `count` queues named `<prefix>-<number>` a Region's detail names.
fn named_queues(detail: &str, prefix: &str, count: usize) -> usize {
    (0..count)
        .filter(|number| detail.contains(&format!("queue {prefix}-{number:05} ")))
        .count()
}

/// A recorded result fits an export and keeps the outcome and the coverage of the whole.
fn assert_recorded_as_the_whole(crowd: &Crowd) {
    assert!(portable::fits(WORKSPACE, &crowd.recorded));
    assert_eq!(crowd.recorded.outcome(), crowd.whole.outcome());
    assert_eq!(
        crowd.recorded.collection().coverage,
        crowd.whole.collection().coverage
    );
    assert_eq!(
        crowd.recorded.observations().len(),
        crowd.whole.observations().len()
    );
}

/// A Region's detail that lists `shown` of its `total` sentences ends with the count of the
/// rest, exactly; one that lists none is the count of all of them alone, never of "more"; and
/// a Region that left none out says nothing of the kind.
fn assert_counts_the_rest(detail: &str, shown: usize, total: usize) {
    assert!(shown <= total);
    if shown == total {
        assert!(!detail.ends_with(&collect::left_out(0)), "{detail}");
    } else if shown == 0 {
        assert_eq!(detail, collect::none_listed(total));
    } else {
        assert!(
            detail.ends_with(&collect::left_out(total - shown)),
            "{detail}"
        );
    }
}

/// A result too large to export names every call it could not read and why, whatever fills
/// it: a refusal, a limit and an answer that cannot be read stay named next to thousands of
/// queues that fail, cannot be judged or were refused too.
#[tokio::test]
async fn a_result_too_large_to_export_names_each_call_it_could_not_read() {
    let fillings: [(Reading, Outcome, bool); 3] = [
        (unjudged_policy, Outcome::InsufficientEvidence, false),
        (open_policy, Outcome::Failed, false),
        (denied_read, Outcome::InsufficientEvidence, true),
    ];
    for (filling, outcome, refused) in fillings {
        let crowd = too_large(|fake, many| {
            let mut urls = crowd_queues(fake, US, "filling", many, filling);
            let tails: [(&str, Reading); 3] = [
                ("tail-denied", denied_read),
                ("tail-throttled", throttled_read),
                ("tail-unreadable", unparsable_policy),
            ];
            for (name, reading) in tails {
                let url = queue(US, name);
                read(fake, PolicyResource::Queue, US, &url, reading(&url));
                urls.push(url);
            }
            listed(fake, PolicyResource::Queue, US, &urls);
        })
        .await;
        assert_recorded_as_the_whole(&crowd);
        assert_eq!(crowd.recorded.outcome(), outcome);
        assert_eq!(crowd.evaluation.unread, vec![US.to_owned()]);
        let us = recorded_fact(&crowd.recorded, US);
        assert!(us.contains("SQS GetQueueAttributes"), "{us}");
        assert!(us.contains("queue tail-throttled "), "{us}");
        assert!(us.contains("queue tail-unreadable "), "{us}");
        // A refusal among thousands of the same is named by the first of them.
        assert!(refused || us.contains("queue tail-denied "), "{us}");
        assert!(us.contains("more not listed"), "{us}");
    }
}

/// A Region that lists many resources leaves no other Region without its own: the Region with
/// few keeps all of them, and the crowded one lists what fits and counts exactly the rest.
#[tokio::test]
async fn a_crowded_region_leaves_no_other_region_without_its_own_findings() {
    let regions: [(Reading, usize); 3] =
        [(denied_read, 20), (open_policy, 5), (unjudged_policy, 5)];
    for (reading, few) in regions {
        let crowd = too_large(|fake, many| {
            let urls = crowd_queues(fake, EU, "eu", many, reading);
            listed(fake, PolicyResource::Queue, EU, &urls);
            let urls = crowd_queues(fake, US, "us", few, reading);
            listed(fake, PolicyResource::Queue, US, &urls);
        })
        .await;
        assert_recorded_as_the_whole(&crowd);
        let us = recorded_fact(&crowd.recorded, US);
        assert_eq!(us, region_fact(&crowd.evaluation, US));
        assert_eq!(named_queues(us, "us", few), few);
        let eu = recorded_fact(&crowd.recorded, EU);
        let shown = named_queues(eu, "eu", crowd.many);
        assert!(0 < shown && shown < crowd.many, "{shown} of {}", crowd.many);
        assert_counts_the_rest(eu, shown, crowd.many);
    }
}

/// A Region whose own findings weigh less than a crowded Region's keeps its most important
/// sentence of each kind: a resource the test could not judge, and a call that was refused.
#[tokio::test]
async fn a_region_keeps_its_own_most_important_sentences_next_to_heavier_ones() {
    const UNJUDGED: usize = 3;
    const REFUSED: usize = 2;
    let crowd = too_large(|fake, many| {
        let urls = crowd_queues(fake, EU, "eu", many, open_policy);
        listed(fake, PolicyResource::Queue, EU, &urls);
        let mut urls = crowd_queues(fake, US, "unjudged", UNJUDGED, unjudged_policy);
        urls.extend(crowd_queues(fake, US, "refused", REFUSED, denied_read));
        listed(fake, PolicyResource::Queue, US, &urls);
    })
    .await;
    assert_recorded_as_the_whole(&crowd);
    assert_eq!(crowd.recorded.outcome(), Outcome::Failed);
    let us = recorded_fact(&crowd.recorded, US);
    assert!(us.contains("queue unjudged-00000 "), "{us}");
    assert!(us.contains("SQS GetQueueAttributes"), "{us}");
    assert!(us.contains("queue refused-00000 "), "{us}");
    let shown = named_queues(us, "unjudged", UNJUDGED) + named_queues(us, "refused", REFUSED);
    assert_counts_the_rest(us, shown, UNJUDGED + REFUSED);
    let eu = recorded_fact(&crowd.recorded, EU);
    let shown = named_queues(eu, "eu", crowd.many);
    assert!(0 < shown && shown < crowd.many, "{shown} of {}", crowd.many);
    assert_counts_the_rest(eu, shown, crowd.many);
}

/// The Regions an AWS account has enabled by default.
/// https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html
const DEFAULT_REGIONS: [&str; 17] = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "ca-central-1",
    "sa-east-1",
    "eu-central-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-north-1",
    "ap-south-1",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-southeast-1",
    "ap-southeast-2",
];

/// A function policy of `count` statements, each letting Amazon S3 invoke the function for a
/// bucket of any account: none names the bucket owner in `aws:SourceAccount`.
fn open_to_any_bucket(region: &str, count: usize) -> String {
    let statements: Vec<String> = (0..count)
        .map(|number| {
            format!(
                r#"{{"Sid":"FromReportsBucket{number:02}","Effect":"Allow","Principal":{{"Service":"s3.amazonaws.com"}},"Action":"lambda:InvokeFunction","Resource":"arn:aws:lambda:{region}:{ACCOUNT}:function:api","Condition":{{"ArnLike":{{"AWS:SourceArn":"arn:aws:s3:::reports-{number:02}"}}}}}}"#
            )
        })
        .collect();
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{}]}}"#,
        statements.join(",")
    )
}

/// The function policy test in every Region an account has enabled by default, each Region
/// holding the function `api`, whose policy lets Amazon S3 invoke it for thirty buckets of any
/// account, and each function of `others`, read as it gives: its evaluation, its whole result
/// and its recorded result.
async fn every_default_region(
    others: &[(&str, PolicyRead)],
) -> (collect::Evaluation, CheckResult, CheckResult) {
    // Thirty statements stay well inside the 20 KB a function policy may hold, and make each
    // Region's failure about 4 KB, so that the failures of all Regions outgrow an export.
    const STATEMENTS: usize = 30;
    let rule = rules::FUNCTION_POLICY;
    let regions: Vec<String> = DEFAULT_REGIONS
        .iter()
        .map(|region| (*region).to_owned())
        .collect();
    let mut fake = healthy();
    for region in DEFAULT_REGIONS {
        let mut functions = vec!["api".to_owned()];
        read(
            &mut fake,
            PolicyResource::Function,
            region,
            "api",
            PolicyRead::Policy(open_to_any_bucket(region, STATEMENTS)),
        );
        for (function, policy) in others {
            functions.push((*function).to_owned());
            read(
                &mut fake,
                PolicyResource::Function,
                region,
                function,
                policy.clone(),
            );
        }
        listed(&mut fake, PolicyResource::Function, region, &functions);
    }
    let evaluation = evaluated_in(&fake, rule, &regions).await;
    let now = chrono::Utc::now();
    let whole = collect::result(ACCOUNT, &regions, rule, evaluation.clone(), now, now);
    let recorded = collect::recorded(
        WORKSPACE,
        ACCOUNT,
        &regions,
        rule,
        evaluation.clone(),
        now,
        now,
    );
    (evaluation, whole, recorded)
}

/// Failures too large together for an export leave every Region naming each call it could not
/// read: in each Region an account has enabled by default, next to a function policy open to
/// the buckets of any account, a refused policy read stays named, and so do a refused, a
/// limited and an unreadable one whose sentences together take more than the room one failure
/// leaves. A Region that leaves its failure out counts exactly that one.
#[tokio::test]
async fn every_region_names_the_calls_it_could_not_read_next_to_failures_too_large_to_export() {
    // Function names as long as Lambda allows.
    const REFUSED: &str = "refused-ledger-reconciliation-worker-for-the-eu-billing-account";
    const LIMITED: &str = "limited-ledger-reconciliation-worker-for-the-eu-billing-account";
    const UNREADABLE: &str = "unreadable-ledger-reconciliation-worker-for-the-eu-billing-acct";
    let one_refusal = [(
        "worker",
        PolicyRead::Failed("Lambda GetPolicy", CallError::Denied),
    )];
    let three_calls = [
        (
            REFUSED,
            PolicyRead::Failed("Lambda GetPolicy", CallError::Denied),
        ),
        (
            LIMITED,
            PolicyRead::Failed("Lambda GetPolicy", CallError::Throttled),
        ),
        (UNREADABLE, PolicyRead::Policy("{\"Statement\":".to_owned())),
    ];
    for others in [&one_refusal[..], &three_calls[..]] {
        let (evaluation, whole, recorded) = every_default_region(others).await;
        assert!(!portable::fits(WORKSPACE, &whole));
        assert!(portable::fits(WORKSPACE, &recorded));
        assert_eq!(recorded.outcome(), Outcome::Failed);
        assert_eq!(recorded.outcome(), whole.outcome());
        assert_eq!(recorded.collection().coverage, whole.collection().coverage);
        let mut cut = 0;
        for region in DEFAULT_REGIONS {
            let detail = recorded_fact(&recorded, region);
            assert!(detail.contains("Lambda GetPolicy"), "{detail}");
            for (function, _) in others {
                assert!(
                    detail.contains(&format!("function {function} ")),
                    "{detail}"
                );
            }
            if detail != region_fact(&evaluation, region) {
                cut += 1;
                assert!(!detail.contains("function api "), "{detail}");
                assert_counts_the_rest(detail, others.len(), others.len() + 1);
            }
        }
        assert!(cut > 0);
    }
}

/// A Region that lists none of its findings counts them without saying "more": in each Region
/// an account has enabled by default, a function policy open to the buckets of any account is
/// listed whole or counted alone.
#[tokio::test]
async fn a_region_that_lists_none_of_its_findings_counts_them_alone() {
    let (evaluation, whole, recorded) = every_default_region(&[]).await;
    assert!(!portable::fits(WORKSPACE, &whole));
    assert!(portable::fits(WORKSPACE, &recorded));
    assert_eq!(recorded.outcome(), Outcome::Failed);
    let (mut kept, mut counted) = (0, 0);
    for region in DEFAULT_REGIONS {
        let detail = recorded_fact(&recorded, region);
        if detail == region_fact(&evaluation, region) {
            kept += 1;
        } else {
            counted += 1;
            assert_counts_the_rest(detail, 0, 1);
        }
    }
    assert!(kept > 0 && counted > 0, "{kept} kept, {counted} counted");
}

/// Lets the whole internet reach port 22 through `count` security groups of `region`, named
/// `sg-<number>`, whose network interfaces could not be read because the call was refused.
fn open_groups_with_refused_interfaces(fake: &mut Fake, region: &str, count: usize) {
    let group = |number: usize| format!("sg-{number:017x}");
    let rules: Vec<SecurityGroupRule> = (0..count)
        .map(|number| SecurityGroupRule {
            group_id: group(number),
            rule_id: format!("sgr-{number:017x}"),
            egress: false,
            protocol: "tcp".to_owned(),
            from_port: Some(22),
            to_port: Some(22),
            cidr_ipv4: Some("0.0.0.0/0".to_owned()),
            cidr_ipv6: None,
        })
        .collect();
    fake.group_rules
        .insert((region.to_owned(), None), page(rules));
    for number in 0..count {
        fake.interfaces
            .insert((region.to_owned(), group(number)), Err(CallError::Denied));
    }
}

/// A failure larger than an export can hold is left out and the call that could not be read
/// stays named: a Region where many security groups open port 22 to the whole internet, and
/// where reading their network interfaces was refused, keeps the refusal and counts the
/// failure.
#[tokio::test]
async fn a_failure_too_large_to_export_leaves_the_call_it_could_not_read_named() {
    let crowd = too_large_for(rules::ADMIN_PORTS, |fake, many| {
        open_groups_with_refused_interfaces(fake, US, many);
    })
    .await;
    assert_recorded_as_the_whole(&crowd);
    assert_eq!(crowd.recorded.outcome(), Outcome::Failed);
    let us = recorded_fact(&crowd.recorded, US);
    assert!(us.contains("EC2 DescribeNetworkInterfaces"), "{us}");
    assert!(!us.contains("sg-"), "{us}");
    assert_counts_the_rest(us, 1, 2);
}

/// A sentence too large for an export is left out and the ones after it that fit are still
/// kept: next to a Region whose failure alone outgrows an export, a Region with one security
/// group open to the whole internet lists it whole.
#[tokio::test]
async fn a_sentence_too_large_to_export_leaves_the_ones_after_it_listed() {
    let crowd = too_large_for(rules::ADMIN_PORTS, |fake, many| {
        open_groups_with_refused_interfaces(fake, EU, many);
        open_groups_with_refused_interfaces(fake, US, 1);
    })
    .await;
    assert_recorded_as_the_whole(&crowd);
    assert_eq!(crowd.recorded.outcome(), Outcome::Failed);
    let us = recorded_fact(&crowd.recorded, US);
    assert_eq!(us, region_fact(&crowd.evaluation, US));
    assert!(us.contains("sg-00000000000000000"), "{us}");
    let eu = recorded_fact(&crowd.recorded, EU);
    assert!(eu.contains("EC2 DescribeNetworkInterfaces"), "{eu}");
    assert!(!eu.contains("sg-"), "{eu}");
    assert_counts_the_rest(eu, 1, 2);
}
