//! The tests of resources that a resource policy or a share can open to everyone, per
//! selected Region.

use super::{
    Evaluation, Gap, RegionVerdict, all_pages,
    policy::{
        Exposure, PolicyTest, ServiceKeys, Statement, exposure, global_exposure, last_part,
        limited_by, resource_policies,
    },
    regional,
};
use crate::aws_connector::source::{PolicyResource, Source, UrlAuth};

/// ListQueues lists queue URLs, which hold the account ID; evidence names the queue by the
/// last path segment.
fn queue_name(url: &str) -> String {
    last_part(url, '/')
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

/// ListTopics lists topic ARNs, which hold the account ID; evidence names the topic by its
/// name, the last part of the ARN.
fn topic_name(arn: &str) -> String {
    last_part(arn, ':')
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
/// identities of that account, as KMS documents for its own key policies.
/// https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-caller-account
const KMS_KEYS: ServiceKeys = ServiceKeys {
    narrowing: &["kms:calleraccount"],
    open: &[],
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
const LAMBDA_KEYS: ServiceKeys = ServiceKeys {
    narrowing: &[],
    open: &["lambda:functionurlauthtype", "lambda:invokedviafunctionurl"],
};
/// The service principal of Amazon S3, which may invoke a function for a bucket of any account
/// unless `aws:SourceAccount` names the bucket owner (Security Hub CSPM Lambda.1).
/// https://docs.aws.amazon.com/securityhub/latest/userguide/lambda-controls.html#lambda-1
const S3_SERVICE: &str = "s3.amazonaws.com";
const SOURCE_ACCOUNT: &str = "aws:sourceaccount";

/// A function policy is open when a statement allows everyone without a condition that limits
/// it, or lets Amazon S3 invoke the function without a fixed `aws:SourceAccount`.
fn function_exposure(statements: &[Statement]) -> Exposure {
    let mut found = exposure(statements, &LAMBDA_KEYS);
    let from_s3 = statements.iter().filter(|statement| {
        statement.allows
            && !statement.everyone
            && statement
                .services
                .iter()
                .any(|service| service == S3_SERVICE)
    });
    for statement in from_s3 {
        match limited_by(statement, SOURCE_ACCOUNT, &LAMBDA_KEYS) {
            Some(true) => {}
            Some(false) => found.unjudged.push(format!(
                "statement {} lets Amazon S3 invoke the function under condition key aws:SourceAccount, which this test cannot judge",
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

pub(crate) async fn functions<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    resource_policies(source, &FUNCTIONS, regions).await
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

/// Every URL of every Lambda function in each selected Region, for one whose auth type is
/// NONE.
pub(crate) async fn function_urls<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let listed =
            all_pages(|token| source.policy_resources(PolicyResource::Function, region, token))
                .await;
        let verdict = match listed {
            Err(error) => {
                RegionVerdict::Unread(error, PolicyResource::Function.list_call().to_owned())
            }
            Ok(functions) => {
                let mut open = Vec::new();
                let mut gaps = Vec::new();
                let mut read = 0;
                for function in functions {
                    match all_pages(|token| source.function_urls(region, &function, token)).await {
                        Err(error) => gaps.push(Gap::call(
                            &format!("{FUNCTION_URLS_CALL} for function {function}"),
                            error,
                        )),
                        Ok(urls) => {
                            for url in urls {
                                match url.auth {
                                    UrlAuth::Iam => read += 1,
                                    UrlAuth::Open => open.push(url.name),
                                    UrlAuth::Unknown(auth) => gaps.push(Gap::unreadable(format!(
                                        "{FUNCTION_URLS_CALL} gave the URL of function {} the auth type {auth}, which this test does not know.",
                                        url.name
                                    ))),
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
                        failure: (!open.is_empty()).then(|| {
                            format!(
                                "Auth type NONE, open to anyone with the URL: function {}.",
                                open.join(", function ")
                            )
                        }),
                        unproven: None,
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
                let mut public = Vec::new();
                for document in documents {
                    match all_pages(|token| source.document_shares(region, &document, token)).await
                    {
                        Err(error) => gaps.push(Gap::call(
                            &format!("{DOCUMENT_SHARES_CALL} for document {document}"),
                            error,
                        )),
                        Ok(accounts) => {
                            owned += 1;
                            if accounts
                                .iter()
                                .any(|account| account.eq_ignore_ascii_case(EVERY_ACCOUNT))
                            {
                                public.push(document);
                            }
                        }
                    }
                }
                if !public.is_empty() {
                    failures.push(format!(
                        "Shared with every AWS account: document {}.",
                        public.join(", document ")
                    ));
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
                failure: (!failures.is_empty()).then(|| failures.join(" ")),
                unproven: None,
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
