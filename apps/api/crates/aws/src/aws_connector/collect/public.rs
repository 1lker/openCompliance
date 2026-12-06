//! The tests of resources that a resource policy or a share can open to everyone, per
//! selected Region.

use tokio::time::Instant;

use super::{
    Evaluation, Gap, RegionVerdict, all_pages, by,
    policy::{
        Exposure, Listings, Narrowing, PolicyTest, ServiceKeys, Statement, Wildcards, exposure,
        global_exposure, limited_by, read_policies, resource_policies,
    },
    regional,
};
use crate::aws_connector::source::{PolicyResource, Source, UrlAuth};

/// What evidence calls a resource whose identifier has no name to give.
const UNNAMED: &str = "(unnamed)";

/// ListQueues lists queue URLs, `https://sqs.<region>.<DNS suffix>/<account ID>/<name>`; evidence
/// names the queue by its name and never by the URL, which holds the account ID.
fn queue_name(url: &str) -> String {
    url.splitn(5, '/')
        .nth(4)
        .map(|name| name.trim_end_matches('/'))
        .filter(|name| !name.is_empty())
        .unwrap_or(UNNAMED)
        .to_owned()
}

const QUEUES: PolicyTest = PolicyTest {
    kind: PolicyResource::Queue,
    label: "SQS queue policies",
    source: "Amazon SQS ListQueues and GetQueueAttributes",
    noun: ("queue", "queues"),
    name: queue_name,
    judge: global_exposure,
};

pub(crate) async fn queues<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    resource_policies(source, &QUEUES, regions).await
}

/// ListTopics lists topic ARNs, `arn:<partition>:sns:<region>:<account ID>:<name>`; evidence
/// names the topic by its name and never by the ARN, which holds the account ID.
fn topic_name(arn: &str) -> String {
    arn.splitn(6, ':')
        .nth(5)
        .filter(|name| !name.is_empty())
        .unwrap_or(UNNAMED)
        .to_owned()
}

const TOPICS: PolicyTest = PolicyTest {
    kind: PolicyResource::Topic,
    label: "SNS topic policies",
    source: "Amazon SNS ListTopics and GetTopicAttributes",
    noun: ("topic", "topics"),
    name: topic_name,
    judge: global_exposure,
};

pub(crate) async fn topics<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    resource_policies(source, &TOPICS, regions).await
}

/// `kms:CallerAccount` with a fixed account limits a statement that allows everyone to the
/// identities of that account, as KMS documents for its own key policies. A wildcard or a
/// policy variable in a condition that would limit the statement leaves it open: the control
/// behind the test, Security Hub CSPM KMS.5, does not evaluate such conditions, and the
/// research fails a key policy that relies on one (aws-kms-keys-not-public).
/// https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-caller-account
/// https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html#kms-5
const KMS_KEYS: ServiceKeys = ServiceKeys {
    narrowing: &["kms:calleraccount"],
    open: &[],
    wildcards: Wildcards::Open,
};

fn key_exposure(statements: &[Statement]) -> Exposure {
    exposure(statements, &KMS_KEYS)
}

/// ListKeys lists key IDs, which hold no account ID.
fn key_name(id: &str) -> String {
    id.to_owned()
}

const KEYS: PolicyTest = PolicyTest {
    kind: PolicyResource::Key,
    label: "KMS key policies",
    source: "AWS KMS ListKeys, DescribeKey and GetKeyPolicy",
    noun: ("key", "keys"),
    name: key_name,
    judge: key_exposure,
};

pub(crate) async fn keys<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    resource_policies(source, &KEYS, regions).await
}

/// The Lambda condition keys that say how a caller reaches a function, never who the caller
/// is: a statement that allows everyone stays open whatever they say.
/// https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html
/// A wildcard or a policy variable in a condition that would limit the statement leaves it
/// open, as Security Hub CSPM Lambda.1 and the research fail a function policy that relies on
/// one (aws-lambda-not-public).
const LAMBDA_KEYS: ServiceKeys = ServiceKeys {
    narrowing: &[],
    open: &["lambda:functionurlauthtype", "lambda:invokedviafunctionurl"],
    wildcards: Wildcards::Open,
};
/// The service principal of Amazon S3, which may invoke a function for a bucket of any account
/// unless `aws:SourceAccount` names the bucket owner (Security Hub CSPM Lambda.1).
/// https://docs.aws.amazon.com/securityhub/latest/userguide/lambda-controls.html#lambda-1
const S3_SERVICE: &str = "s3.amazonaws.com";
const SOURCE_ACCOUNT: &str = "aws:sourceaccount";

/// A function policy is open when a statement allows everyone without a condition that limits
/// it, or lets Amazon S3 invoke the function without a fixed `aws:SourceAccount`. A statement
/// that names both everyone and Amazon S3 is held to both rules, and what the first rule
/// found stands next to what the second finds: a statement is reported once for each way it is
/// open, and once for a condition the test cannot judge.
fn function_exposure(statements: &[Statement]) -> Exposure {
    let mut found = exposure(statements, &LAMBDA_KEYS);
    let from_s3 = statements.iter().filter(|statement| {
        statement.allows
            && statement
                .services
                .iter()
                .any(|service| service == S3_SERVICE)
    });
    for statement in from_s3 {
        let flagged = exposure(std::slice::from_ref(statement), &LAMBDA_KEYS);
        if !flagged.public.is_empty() {
            continue;
        }
        match limited_by(statement, SOURCE_ACCOUNT, &LAMBDA_KEYS) {
            Some(Narrowing::Narrows) => {}
            // The statement is already named as one the test cannot judge.
            Some(Narrowing::Unjudged) if !flagged.unjudged.is_empty() => {}
            Some(Narrowing::Unjudged) => found.unjudged.push(format!(
                "statement {} lets Amazon S3 invoke the function under condition key aws:SourceAccount, which this test cannot judge",
                statement.name
            )),
            Some(Narrowing::Open) => found.public.push(format!(
                "statement {} lets Amazon S3 invoke the function for a bucket of any account, with an aws:SourceAccount condition that holds a wildcard or a policy variable",
                statement.name
            )),
            None => found.public.push(format!(
                "statement {} lets Amazon S3 invoke the function for a bucket of any account, with no aws:SourceAccount condition",
                statement.name
            )),
        }
    }
    found
}

/// ListFunctions lists function names.
fn function_name(name: &str) -> String {
    name.to_owned()
}

const FUNCTIONS: PolicyTest = PolicyTest {
    kind: PolicyResource::Function,
    label: "Lambda function policies",
    source: "AWS Lambda ListFunctions and GetPolicy",
    noun: ("function", "functions"),
    name: function_name,
    judge: function_exposure,
};

/// Every selected Region's Lambda functions, listed once for the two tests that read them, so
/// that both judge the same list of functions.
pub(crate) async fn list_functions<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> Listings {
    let mut listings = Vec::new();
    for region in regions {
        let listed = by(
            deadline,
            all_pages(|token| source.policy_resources(PolicyResource::Function, region, token)),
        )
        .await;
        listings.push((region.clone(), listed));
    }
    listings
}

pub(crate) async fn functions<S: Source>(source: &S, listings: &Listings) -> Evaluation {
    read_policies(source, &FUNCTIONS, listings).await
}

/// DescribeRepositories lists repository names.
fn repository_name(name: &str) -> String {
    name.to_owned()
}

const REPOSITORIES: PolicyTest = PolicyTest {
    kind: PolicyResource::Repository,
    label: "ECR repository policies",
    source: "Amazon ECR DescribeRepositories and GetRepositoryPolicy",
    noun: ("repository", "repositories"),
    name: repository_name,
    judge: global_exposure,
};

pub(crate) async fn repositories<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    resource_policies(source, &REPOSITORIES, regions).await
}

const FUNCTION_URLS_CALL: &str = "Lambda ListFunctionUrlConfigs";

/// Every URL of every Lambda function of the listings, for one whose auth type is NONE.
pub(crate) async fn function_urls<S: Source>(source: &S, listings: &Listings) -> Evaluation {
    let mut verdicts = Vec::new();
    for (region, listed) in listings {
        let verdict = match listed {
            Err(error) => {
                RegionVerdict::Unread(*error, PolicyResource::Function.list_call().to_owned())
            }
            Ok(functions) => {
                let mut open = Vec::new();
                let mut gaps = Vec::new();
                let mut read = 0;
                for function in functions {
                    match all_pages(|token| source.function_urls(region, function, token)).await {
                        Err(error) => gaps.push(Gap::call_for(
                            FUNCTION_URLS_CALL,
                            &format!("function {function}"),
                            error,
                        )),
                        Ok(urls) => {
                            for url in urls {
                                match url.auth {
                                    UrlAuth::Iam => read += 1,
                                    UrlAuth::Open => open.push(format!(
                                        "Auth type NONE, open to anyone with the URL: function {}.",
                                        url.name
                                    )),
                                    UrlAuth::Unknown(auth) => gaps.push(Gap::unreadable_for(
                                        FUNCTION_URLS_CALL,
                                        format!(
                                            "{FUNCTION_URLS_CALL} gave the URL of function {} the auth type {auth}, which this test does not know.",
                                            url.name
                                        ),
                                    )),
                                }
                            }
                        }
                    }
                }
                if open.is_empty() && gaps.is_empty() {
                    RegionVerdict::Pass(match read {
                        0 => "No function URL in this Region.".to_owned(),
                        1 => "Read 1 function URL; it requires IAM authentication.".to_owned(),
                        _ => {
                            format!("Read {read} function URLs; each requires IAM authentication.")
                        }
                    })
                } else {
                    RegionVerdict::Findings {
                        failures: open,
                        unproven: Vec::new(),
                        read: true,
                        gaps,
                    }
                }
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Lambda function URLs",
        "AWS Lambda ListFunctions and ListFunctionUrlConfigs",
        verdicts,
    )
}

const DOCUMENTS_CALL: &str = "SSM ListDocuments";
const DOCUMENT_SHARES_CALL: &str = "SSM DescribeDocumentPermission";
const PUBLIC_SHARING_CALL: &str = "SSM GetServiceSetting";
/// The account ID DescribeDocumentPermission lists for a document shared with every AWS
/// account.
/// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeDocumentPermission.html
const EVERY_ACCOUNT: &str = "all";
/// The value of the public sharing setting that blocks public sharing (Security Hub CSPM
/// SSM.7).
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ssm-controls.html#ssm-7
const SHARING_BLOCKED: &str = "Disable";

/// The Systems Manager documents the account owns that every AWS account may use, and the
/// Region's block public sharing setting, in each selected Region.
pub(crate) async fn documents<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let mut failures = Vec::new();
        let mut gaps = Vec::new();
        let mut read = false;
        match source.document_public_sharing(region).await {
            Err(error) => gaps.push(Gap::call(PUBLIC_SHARING_CALL, error)),
            Ok(None) => {
                read = true;
                gaps.push(Gap::unreadable(format!(
                    "{PUBLIC_SHARING_CALL} found no block public sharing setting in this Region."
                )));
            }
            Ok(Some(value)) => {
                read = true;
                if value != SHARING_BLOCKED {
                    failures.push(format!(
                        "Block public sharing is off: the public sharing setting is {value}."
                    ));
                }
            }
        }
        let mut owned = 0;
        match all_pages(|token| source.documents(region, token)).await {
            Err(error) => gaps.push(Gap::call(DOCUMENTS_CALL, error)),
            Ok(documents) => {
                read = true;
                for document in documents {
                    match all_pages(|token| source.document_shares(region, &document, token)).await
                    {
                        Err(error) => gaps.push(Gap::call_for(
                            DOCUMENT_SHARES_CALL,
                            &format!("document {document}"),
                            error,
                        )),
                        Ok(accounts) => {
                            owned += 1;
                            if accounts
                                .iter()
                                .any(|account| account.eq_ignore_ascii_case(EVERY_ACCOUNT))
                            {
                                failures.push(format!(
                                    "Shared with every AWS account: document {document}."
                                ));
                            }
                        }
                    }
                }
            }
        }
        let verdict = if failures.is_empty() && gaps.is_empty() {
            RegionVerdict::Pass(match owned {
                0 => "Block public sharing is on; the account owns no document here.".to_owned(),
                1 => "Block public sharing is on; the account's 1 document is not shared with every AWS account.".to_owned(),
                _ => format!(
                    "Block public sharing is on; none of the account's {owned} documents is shared with every AWS account."
                ),
            })
        } else {
            RegionVerdict::Findings {
                failures,
                unproven: Vec::new(),
                read,
                gaps,
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Systems Manager document sharing",
        "AWS Systems Manager GetServiceSetting, ListDocuments and DescribeDocumentPermission",
        verdicts,
    )
}

#[cfg(test)]
mod tests {
    use super::{UNNAMED, queue_name, topic_name};

    /// Evidence names a queue by its name and a topic by its name, and never repeats the URL or
    /// the ARN, whatever shape the identifier has: the account ID is in both.
    #[test]
    fn a_queue_or_topic_is_named_without_its_account_id() {
        assert_eq!(
            queue_name("https://sqs.us-east-1.amazonaws.com/111122223333/orders"),
            "orders"
        );
        assert_eq!(
            queue_name("https://sqs.us-east-1.amazonaws.com/111122223333/orders.fifo"),
            "orders.fifo"
        );
        assert_eq!(
            queue_name("https://sqs.us-east-1.amazonaws.com/111122223333/orders/"),
            "orders"
        );
        assert_eq!(
            topic_name("arn:aws:sns:us-east-1:111122223333:alerts"),
            "alerts"
        );
        assert_eq!(
            topic_name("arn:aws:sns:us-east-1:111122223333:alerts.fifo"),
            "alerts.fifo"
        );
        for identifier in [
            "",
            "orders",
            "https://sqs.us-east-1.amazonaws.com/111122223333/",
            "https://sqs.us-east-1.amazonaws.com/111122223333",
            "///",
        ] {
            assert_eq!(queue_name(identifier), UNNAMED, "{identifier}");
        }
        for identifier in [
            "",
            "alerts",
            "arn:aws:sns:us-east-1:111122223333:",
            "arn:aws:sns:us-east-1:111122223333",
            ":::::",
        ] {
            assert_eq!(topic_name(identifier), UNNAMED, "{identifier}");
        }
    }
}
