//! The live reads of the resource policy tests: one listing and one policy read per kind of
//! resource, and the permission probes of those calls.

use aws_config::SdkConfig;
use aws_sdk_ecr::operation::describe_repositories::builders::DescribeRepositoriesFluentBuilder;
use aws_sdk_kms::{operation::list_keys::builders::ListKeysFluentBuilder, types::KeyManagerType};
use aws_sdk_lambda::{
    operation::{
        list_function_url_configs::builders::ListFunctionUrlConfigsFluentBuilder,
        list_functions::builders::ListFunctionsFluentBuilder,
    },
    types::FunctionUrlAuthType,
};
use aws_sdk_sqs::{
    operation::list_queues::builders::ListQueuesFluentBuilder, types::QueueAttributeName,
};
use aws_sdk_ssm::{
    operation::{
        describe_document_permission::builders::DescribeDocumentPermissionFluentBuilder,
        list_documents::builders::ListDocumentsFluentBuilder,
    },
    types::{DocumentKeyValuesFilter, DocumentPermissionType},
};
use aws_sdk_sts::error::ProvideErrorMetadata;

use super::{PROBE_NAME, Session, allowed_unless_denied, classify, next_page};
use crate::aws_connector::source::{
    CallError, FunctionUrl, Page, PolicyRead, PolicyResource, UrlAuth,
};

/// The largest page ListQueues documents for MaxResults ("Valid range 1 to 1000"). Without
/// MaxResults SQS returns at most 1,000 queues and no NextToken, so a larger Region would end
/// early.
/// https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ListQueues.html
const QUEUES_PAGE: i32 = 1000;
/// The smallest page a listing probe asks for, inside every documented range it uses.
const PROBE_PAGE: i32 = 1;
/// The largest page ListKeys documents for Limit ("between 1 and 1000").
/// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListKeys.html
const KEYS_PAGE: i32 = 1000;
/// The only name a key policy has.
/// https://docs.aws.amazon.com/kms/latest/APIReference/API_GetKeyPolicy.html
const KEY_POLICY_NAME: &str = "default";
/// A key ID in the KMS format that no key carries, for the probes of reads of one key.
const PROBE_KEY: &str = "00000000-0000-0000-0000-000000000000";
const DESCRIBE_KEY: &str = "KMS DescribeKey";
/// The largest page ListFunctionUrlConfigs documents for MaxItems ("Minimum value of 1.
/// Maximum value of 50").
/// https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctionUrlConfigs.html
const FUNCTION_URLS_PAGE: i32 = 50;
/// What GetPolicy answers for a function that has no resource-based policy.
/// https://docs.aws.amazon.com/lambda/latest/api/API_GetPolicy.html
const NO_FUNCTION_POLICY: &str = "ResourceNotFoundException";
/// The largest page DescribeRepositories documents for maxResults ("Valid Range: Minimum
/// value of 1. Maximum value of 1000").
/// https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeRepositories.html
const REPOSITORIES_PAGE: i32 = 1000;
/// What GetRepositoryPolicy answers for a repository that has no policy.
/// https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetRepositoryPolicy.html
const NO_REPOSITORY_POLICY: &str = "RepositoryPolicyNotFoundException";
/// The largest page ListDocuments documents for MaxResults ("Minimum value of 1. Maximum value
/// of 50").
/// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_ListDocuments.html
const DOCUMENTS_PAGE: i32 = 50;
/// The largest page DescribeDocumentPermission documents for MaxResults ("Minimum value of 1.
/// Maximum value of 200").
/// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeDocumentPermission.html
const DOCUMENT_SHARES_PAGE: i32 = 200;
/// The service setting that blocks public sharing of Systems Manager documents in a Region.
/// https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-ssm-sharing.html
const PUBLIC_SHARING_SETTING: &str = "/ssm/documents/console/public-sharing-permission";
/// What GetServiceSetting answers for a setting that is not there.
/// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetServiceSetting.html
const NO_SERVICE_SETTING: &str = "ServiceSettingNotFound";
/// The topic attribute that holds its access policy.
/// https://docs.aws.amazon.com/sns/latest/api/API_GetTopicAttributes.html
const TOPIC_POLICY: &str = "Policy";

/// The harmless read that probes one action of the resource policy tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResourceProbe {
    Queues,
    QueueAttributes,
    Topics,
    TopicAttributes,
    Keys,
    Key,
    KeyPolicy,
    Functions,
    FunctionPolicy,
    FunctionUrls,
    Repositories,
    RepositoryPolicy,
    Documents,
    DocumentShares,
    PublicSharingSetting,
}

impl ResourceProbe {
    pub(super) fn of(action: &str) -> Option<Self> {
        Some(match action {
            "sqs:ListQueues" => Self::Queues,
            "sqs:GetQueueAttributes" => Self::QueueAttributes,
            "sns:ListTopics" => Self::Topics,
            "sns:GetTopicAttributes" => Self::TopicAttributes,
            "kms:ListKeys" => Self::Keys,
            "kms:DescribeKey" => Self::Key,
            "kms:GetKeyPolicy" => Self::KeyPolicy,
            "lambda:ListFunctions" => Self::Functions,
            "lambda:GetPolicy" => Self::FunctionPolicy,
            "lambda:ListFunctionUrlConfigs" => Self::FunctionUrls,
            "ecr:DescribeRepositories" => Self::Repositories,
            "ecr:GetRepositoryPolicy" => Self::RepositoryPolicy,
            "ssm:ListDocuments" => Self::Documents,
            "ssm:DescribeDocumentPermission" => Self::DocumentShares,
            "ssm:GetServiceSetting" => Self::PublicSharingSetting,
            _ => return None,
        })
    }
}

/// One page of ListQueues.
fn queues_page(client: &aws_sdk_sqs::Client, token: Option<String>) -> ListQueuesFluentBuilder {
    client
        .list_queues()
        .max_results(QUEUES_PAGE)
        .set_next_token(token)
}

/// The ListQueues probe: one queue at most, and only one whose name starts with the probe
/// name.
fn queues_probe(client: &aws_sdk_sqs::Client) -> ListQueuesFluentBuilder {
    client
        .list_queues()
        .queue_name_prefix(PROBE_NAME)
        .max_results(PROBE_PAGE)
}

/// One page of ListKeys.
fn keys_page(client: &aws_sdk_kms::Client, token: Option<String>) -> ListKeysFluentBuilder {
    client.list_keys().limit(KEYS_PAGE).set_marker(token)
}

/// The ListKeys probe: one key ID at most.
fn keys_probe(client: &aws_sdk_kms::Client) -> ListKeysFluentBuilder {
    client.list_keys().limit(PROBE_PAGE)
}

/// Who manages a key, as DescribeKey says: only a customer managed key is judged, and a key
/// whose manager is missing or unknown is unreadable.
fn key_scope(manager: Option<&KeyManagerType>) -> Option<PolicyRead> {
    match manager {
        Some(KeyManagerType::Customer) => None,
        Some(KeyManagerType::Aws) => Some(PolicyRead::OutOfScope),
        _ => Some(PolicyRead::Unreadable(
            DESCRIBE_KEY,
            "a key manager other than AWS or CUSTOMER".to_owned(),
        )),
    }
}

/// One page of ListFunctions. Lambda returns at most 50 functions per call, so no page size is
/// set.
/// https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctions.html
fn functions_page(
    client: &aws_sdk_lambda::Client,
    token: Option<String>,
) -> ListFunctionsFluentBuilder {
    client.list_functions().set_marker(token)
}

/// The ListFunctions probe: one function at most (MaxItems "Minimum value of 1").
fn functions_probe(client: &aws_sdk_lambda::Client) -> ListFunctionsFluentBuilder {
    client.list_functions().max_items(PROBE_PAGE)
}

/// One page of the URLs of one function.
fn function_urls_page(
    client: &aws_sdk_lambda::Client,
    function: &str,
    token: Option<String>,
) -> ListFunctionUrlConfigsFluentBuilder {
    client
        .list_function_url_configs()
        .function_name(function)
        .max_items(FUNCTION_URLS_PAGE)
        .set_marker(token)
}

/// The ListFunctionUrlConfigs probe: the URLs of the probe name, one at most.
fn function_urls_probe(client: &aws_sdk_lambda::Client) -> ListFunctionUrlConfigsFluentBuilder {
    client
        .list_function_url_configs()
        .function_name(PROBE_NAME)
        .max_items(PROBE_PAGE)
}

/// A URL of `function`, named by the function and, for a URL of an alias, the alias from the
/// end of its ARN; never by the ARN, which holds the account ID.
fn function_url(function: &str, arn: &str, auth: &FunctionUrlAuthType) -> FunctionUrl {
    let name = match arn.split(':').nth(7) {
        Some(alias) if !alias.is_empty() => format!("{function}:{alias}"),
        _ => function.to_owned(),
    };
    let auth = match auth {
        FunctionUrlAuthType::AwsIam => UrlAuth::Iam,
        FunctionUrlAuthType::None => UrlAuth::Open,
        other => UrlAuth::Unknown(other.as_str().to_owned()),
    };
    FunctionUrl { name, auth }
}

/// A policy read whose service answers the error `no_policy` for a resource without a policy.
fn policy_error_unless(
    no_policy: &str,
    call: &'static str,
    error: &impl ProvideErrorMetadata,
) -> PolicyRead {
    if error.code() == Some(no_policy) {
        PolicyRead::NoPolicy
    } else {
        policy_error(call, error)
    }
}

/// One page of DescribeRepositories.
fn repositories_page(
    client: &aws_sdk_ecr::Client,
    token: Option<String>,
) -> DescribeRepositoriesFluentBuilder {
    client
        .describe_repositories()
        .max_results(REPOSITORIES_PAGE)
        .set_next_token(token)
}

/// The DescribeRepositories probe: the probe name only. ECR takes no page size together with
/// repository names.
fn repositories_probe(client: &aws_sdk_ecr::Client) -> DescribeRepositoriesFluentBuilder {
    client.describe_repositories().repository_names(PROBE_NAME)
}

/// One page of the URLs of one function in the Region of `config`.
pub(super) async fn function_urls(
    config: &SdkConfig,
    function: &str,
    token: Option<String>,
) -> Result<Page<FunctionUrl>, CallError> {
    let output = function_urls_page(&aws_sdk_lambda::Client::new(config), function, token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(Page {
        items: output
            .function_url_configs()
            .iter()
            .map(|url| function_url(function, url.function_arn(), url.auth_type()))
            .collect(),
        next: next_page(output.next_marker()),
    })
}

/// A ListDocuments filter on one key and value.
fn document_filter(key: &str, value: &str) -> DocumentKeyValuesFilter {
    DocumentKeyValuesFilter::builder()
        .key(key)
        .values(value)
        .build()
}

/// One page of the documents the account owns.
fn documents_page(
    client: &aws_sdk_ssm::Client,
    token: Option<String>,
) -> ListDocumentsFluentBuilder {
    client
        .list_documents()
        .filters(document_filter("Owner", "Self"))
        .max_results(DOCUMENTS_PAGE)
        .set_next_token(token)
}

/// The ListDocuments probe: one document at most, of the account's own whose name starts with
/// the probe name.
fn documents_probe(client: &aws_sdk_ssm::Client) -> ListDocumentsFluentBuilder {
    client
        .list_documents()
        .filters(document_filter("Owner", "Self"))
        .filters(document_filter("Name", PROBE_NAME))
        .max_results(PROBE_PAGE)
}

/// One page of the accounts one document is shared with.
fn document_shares_page(
    client: &aws_sdk_ssm::Client,
    document: &str,
    token: Option<String>,
) -> DescribeDocumentPermissionFluentBuilder {
    client
        .describe_document_permission()
        .name(document)
        .permission_type(DocumentPermissionType::Share)
        .max_results(DOCUMENT_SHARES_PAGE)
        .set_next_token(token)
}

/// One page of the documents the account owns in the Region of `config`.
pub(super) async fn documents(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = documents_page(&aws_sdk_ssm::Client::new(config), token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(Page {
        items: output
            .document_identifiers()
            .iter()
            .map(|document| identifier(document.name()))
            .collect::<Result<_, _>>()?,
        // The last page answers an empty NextToken.
        next: next_page(output.next_token()),
    })
}

/// One page of the accounts a document is shared with in the Region of `config`.
pub(super) async fn document_shares(
    config: &SdkConfig,
    document: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = document_shares_page(&aws_sdk_ssm::Client::new(config), document, token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(Page {
        items: output.account_ids().to_vec(),
        next: next_page(output.next_token()),
    })
}

/// The block public sharing setting of the Region of `config`: None when Systems Manager says
/// it is not there; a setting without a value is unreadable.
pub(super) async fn document_public_sharing(
    config: &SdkConfig,
) -> Result<Option<String>, CallError> {
    match aws_sdk_ssm::Client::new(config)
        .get_service_setting()
        .setting_id(PUBLIC_SHARING_SETTING)
        .send()
        .await
    {
        Err(error) if error.code() == Some(NO_SERVICE_SETTING) => Ok(None),
        Err(error) => Err(classify(&error)),
        Ok(output) => output
            .service_setting()
            .and_then(|setting| setting.setting_value())
            .map(|value| Some(value.to_owned()))
            .ok_or(CallError::Unavailable),
    }
}

/// The partition of the ARNs in a Region: `aws`, `aws-cn` or `aws-us-gov`.
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
fn partition(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else {
        "aws"
    }
}

/// An identifier a listing must give for every item; an item without it is unreadable.
fn identifier(value: Option<&str>) -> Result<String, CallError> {
    value.map(str::to_owned).ok_or(CallError::Unavailable)
}

/// A policy read that returned an error: a refusal, a limit or no answer is a failed call; any
/// other error the service names is an answer the test cannot read, named by its code.
fn policy_error(call: &'static str, error: &impl ProvideErrorMetadata) -> PolicyRead {
    match (classify(error), error.code()) {
        (CallError::Unavailable, Some(code)) => {
            PolicyRead::Unreadable(call, format!("the error {code}"))
        }
        (failure, _) => PolicyRead::Failed(call, failure),
    }
}

/// A policy attribute: absent or empty means the resource has no policy.
fn policy_text(policy: Option<&str>) -> PolicyRead {
    match policy {
        Some(policy) if !policy.is_empty() => PolicyRead::Policy(policy.to_owned()),
        _ => PolicyRead::NoPolicy,
    }
}

/// One page of the resources of `kind` in the Region of `config`.
pub(super) async fn listed(
    config: &SdkConfig,
    kind: PolicyResource,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    match kind {
        PolicyResource::Queue => {
            let output = queues_page(&aws_sdk_sqs::Client::new(config), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            Ok(Page {
                items: output.queue_urls().to_vec(),
                next: next_page(output.next_token()),
            })
        }
        // ListTopics returns up to 100 topics per call and takes no page size.
        // https://docs.aws.amazon.com/sns/latest/api/API_ListTopics.html
        PolicyResource::Topic => {
            let output = aws_sdk_sns::Client::new(config)
                .list_topics()
                .set_next_token(token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            Ok(Page {
                items: output
                    .topics()
                    .iter()
                    .map(|topic| identifier(topic.topic_arn()))
                    .collect::<Result<_, _>>()?,
                next: next_page(output.next_token()),
            })
        }
        PolicyResource::Key => {
            let output = keys_page(&aws_sdk_kms::Client::new(config), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            Ok(Page {
                items: output
                    .keys()
                    .iter()
                    .map(|key| identifier(key.key_id()))
                    .collect::<Result<_, _>>()?,
                // NextMarker is present only while Truncated is true.
                next: next_page(output.next_marker()),
            })
        }
        PolicyResource::Function => {
            let output = functions_page(&aws_sdk_lambda::Client::new(config), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            Ok(Page {
                items: output
                    .functions()
                    .iter()
                    .map(|function| identifier(function.function_name()))
                    .collect::<Result<_, _>>()?,
                next: next_page(output.next_marker()),
            })
        }
        PolicyResource::Repository => {
            let output = repositories_page(&aws_sdk_ecr::Client::new(config), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            Ok(Page {
                items: output
                    .repositories()
                    .iter()
                    .map(|repository| identifier(repository.repository_name()))
                    .collect::<Result<_, _>>()?,
                next: next_page(output.next_token()),
            })
        }
    }
}

/// The policy of one listed resource in the Region of `config`.
pub(super) async fn policy(config: &SdkConfig, kind: PolicyResource, resource: &str) -> PolicyRead {
    let call = kind.policy_call();
    match kind {
        PolicyResource::Queue => {
            match aws_sdk_sqs::Client::new(config)
                .get_queue_attributes()
                .queue_url(resource)
                .attribute_names(QueueAttributeName::Policy)
                .send()
                .await
            {
                Err(error) => policy_error(call, &error),
                Ok(output) => policy_text(
                    output
                        .attributes()
                        .and_then(|attributes| attributes.get(&QueueAttributeName::Policy))
                        .map(String::as_str),
                ),
            }
        }
        PolicyResource::Topic => {
            match aws_sdk_sns::Client::new(config)
                .get_topic_attributes()
                .topic_arn(resource)
                .send()
                .await
            {
                Err(error) => policy_error(call, &error),
                Ok(output) => policy_text(
                    output
                        .attributes()
                        .and_then(|attributes| attributes.get(TOPIC_POLICY))
                        .map(String::as_str),
                ),
            }
        }
        PolicyResource::Key => {
            let client = aws_sdk_kms::Client::new(config);
            let manager = match client.describe_key().key_id(resource).send().await {
                Err(error) => return policy_error(DESCRIBE_KEY, &error),
                Ok(output) => output
                    .key_metadata()
                    .and_then(|metadata| metadata.key_manager())
                    .cloned(),
            };
            if let Some(read) = key_scope(manager.as_ref()) {
                return read;
            }
            match client
                .get_key_policy()
                .key_id(resource)
                .policy_name(KEY_POLICY_NAME)
                .send()
                .await
            {
                Err(error) => policy_error(call, &error),
                // Every key has a policy: one that is missing is unreadable, never none.
                Ok(output) => match output.policy() {
                    Some(policy) if !policy.is_empty() => PolicyRead::Policy(policy.to_owned()),
                    _ => PolicyRead::Unreadable(call, "no key policy".to_owned()),
                },
            }
        }
        PolicyResource::Function => {
            match aws_sdk_lambda::Client::new(config)
                .get_policy()
                .function_name(resource)
                .send()
                .await
            {
                Err(error) => policy_error_unless(NO_FUNCTION_POLICY, call, &error),
                Ok(output) => policy_text(output.policy()),
            }
        }
        PolicyResource::Repository => {
            match aws_sdk_ecr::Client::new(config)
                .get_repository_policy()
                .repository_name(resource)
                .send()
                .await
            {
                Err(error) => policy_error_unless(NO_REPOSITORY_POLICY, call, &error),
                Ok(output) => policy_text(output.policy_text()),
            }
        }
    }
}

/// Probes one action: a listing reads at most one item and, where the API takes a name, only
/// the probe name; a read of one resource asks for the probe name, so only a refusal means
/// the permission is missing.
pub(super) async fn probe(
    session: &Session,
    probe: ResourceProbe,
    region: &str,
) -> Result<(), CallError> {
    let config = session.regional(region);
    match probe {
        ResourceProbe::Queues => queues_probe(&aws_sdk_sqs::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        ResourceProbe::QueueAttributes => aws_sdk_sqs::Client::new(&config)
            .get_queue_attributes()
            .queue_url(format!(
                "https://sqs.{region}.amazonaws.com/{}/{PROBE_NAME}",
                session.account
            ))
            .attribute_names(QueueAttributeName::Policy)
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        // ListTopics takes no filter and no page size: the probe reads its first page.
        ResourceProbe::Topics => aws_sdk_sns::Client::new(&config)
            .list_topics()
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        ResourceProbe::TopicAttributes => aws_sdk_sns::Client::new(&config)
            .get_topic_attributes()
            .topic_arn(format!(
                "arn:{}:sns:{region}:{}:{PROBE_NAME}",
                partition(region),
                session.account
            ))
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        ResourceProbe::Keys => keys_probe(&aws_sdk_kms::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        ResourceProbe::Key => aws_sdk_kms::Client::new(&config)
            .describe_key()
            .key_id(PROBE_KEY)
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        ResourceProbe::KeyPolicy => aws_sdk_kms::Client::new(&config)
            .get_key_policy()
            .key_id(PROBE_KEY)
            .policy_name(KEY_POLICY_NAME)
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        ResourceProbe::Functions => functions_probe(&aws_sdk_lambda::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        ResourceProbe::FunctionPolicy => aws_sdk_lambda::Client::new(&config)
            .get_policy()
            .function_name(PROBE_NAME)
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        ResourceProbe::FunctionUrls => function_urls_probe(&aws_sdk_lambda::Client::new(&config))
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        ResourceProbe::Repositories => repositories_probe(&aws_sdk_ecr::Client::new(&config))
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        ResourceProbe::RepositoryPolicy => aws_sdk_ecr::Client::new(&config)
            .get_repository_policy()
            .repository_name(PROBE_NAME)
            .send()
            .await
            .map(drop)
            .or_else(|error| allowed_unless_denied(&error)),
        ResourceProbe::Documents => documents_probe(&aws_sdk_ssm::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        ResourceProbe::DocumentShares => {
            document_shares_page(&aws_sdk_ssm::Client::new(&config), PROBE_NAME, None)
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error))
        }
        // The setting is one value per Region; the probe reads it.
        ResourceProbe::PublicSharingSetting => document_public_sharing(&config).await.map(drop),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CallError, FUNCTION_URLS_PAGE, FunctionUrlAuthType, KEYS_PAGE, KeyManagerType,
        NO_FUNCTION_POLICY, NO_REPOSITORY_POLICY, PROBE_NAME, PROBE_PAGE, PolicyRead, QUEUES_PAGE,
        REPOSITORIES_PAGE, UrlAuth, function_url, function_urls_page, function_urls_probe,
        functions_page, functions_probe, identifier, key_scope, keys_page, keys_probe, partition,
        policy_error, policy_error_unless, policy_text, queues_page, queues_probe,
        repositories_page, repositories_probe,
    };
    use super::{
        DOCUMENT_SHARES_PAGE, DOCUMENTS_PAGE, DocumentKeyValuesFilter, DocumentPermissionType,
        document_shares_page, documents_page, documents_probe,
    };

    fn kms_client() -> aws_sdk_kms::Client {
        aws_sdk_kms::Client::from_conf(
            aws_sdk_kms::Config::builder()
                .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
                .region(aws_sdk_kms::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn ssm_client() -> aws_sdk_ssm::Client {
        aws_sdk_ssm::Client::from_conf(
            aws_sdk_ssm::Config::builder()
                .behavior_version(aws_sdk_ssm::config::BehaviorVersion::latest())
                .region(aws_sdk_ssm::config::Region::new("us-east-1"))
                .build(),
        )
    }

    /// The key and values of each ListDocuments filter.
    fn filters(filters: &Option<Vec<DocumentKeyValuesFilter>>) -> Vec<(String, Vec<String>)> {
        filters
            .iter()
            .flatten()
            .map(|filter| {
                (
                    filter.key().unwrap_or_default().to_owned(),
                    filter.values().to_vec(),
                )
            })
            .collect()
    }

    fn ecr_client() -> aws_sdk_ecr::Client {
        aws_sdk_ecr::Client::from_conf(
            aws_sdk_ecr::Config::builder()
                .behavior_version(aws_sdk_ecr::config::BehaviorVersion::latest())
                .region(aws_sdk_ecr::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn lambda_client() -> aws_sdk_lambda::Client {
        aws_sdk_lambda::Client::from_conf(
            aws_sdk_lambda::Config::builder()
                .behavior_version(aws_sdk_lambda::config::BehaviorVersion::latest())
                .region(aws_sdk_lambda::config::Region::new("us-east-1"))
                .build(),
        )
    }

    fn sqs_client() -> aws_sdk_sqs::Client {
        aws_sdk_sqs::Client::from_conf(
            aws_sdk_sqs::Config::builder()
                .behavior_version(aws_sdk_sqs::config::BehaviorVersion::latest())
                .region(aws_sdk_sqs::config::Region::new("us-east-1"))
                .build(),
        )
    }

    /// Each listing asks for the largest page its API reference documents, so a large Region
    /// is read page by page and to its end.
    #[test]
    fn resource_listings_ask_for_the_documented_page_size() {
        let queues = queues_page(&sqs_client(), Some("page-2".to_owned()));
        assert_eq!(*queues.as_input().get_max_results(), Some(QUEUES_PAGE));
        assert_eq!(
            queues.as_input().get_next_token().as_deref(),
            Some("page-2")
        );
        let keys = keys_page(&kms_client(), Some("marker-2".to_owned()));
        assert_eq!(*keys.as_input().get_limit(), Some(KEYS_PAGE));
        assert_eq!(keys.as_input().get_marker().as_deref(), Some("marker-2"));
        let urls = function_urls_page(&lambda_client(), "api", Some("marker-3".to_owned()));
        assert_eq!(*urls.as_input().get_max_items(), Some(FUNCTION_URLS_PAGE));
        assert_eq!(urls.as_input().get_marker().as_deref(), Some("marker-3"));
        assert_eq!(urls.as_input().get_function_name().as_deref(), Some("api"));
        // ListFunctions returns at most 50 functions a call whatever MaxItems says.
        let functions = functions_page(&lambda_client(), Some("marker-4".to_owned()));
        assert_eq!(*functions.as_input().get_max_items(), None);
        assert_eq!(
            functions.as_input().get_marker().as_deref(),
            Some("marker-4")
        );
        let repositories = repositories_page(&ecr_client(), Some("token-5".to_owned()));
        assert_eq!(
            *repositories.as_input().get_max_results(),
            Some(REPOSITORIES_PAGE)
        );
        assert_eq!(
            repositories.as_input().get_next_token().as_deref(),
            Some("token-5")
        );
        let documents = documents_page(&ssm_client(), Some("token-6".to_owned()));
        assert_eq!(
            *documents.as_input().get_max_results(),
            Some(DOCUMENTS_PAGE)
        );
        assert_eq!(
            filters(documents.as_input().get_filters()),
            vec![("Owner".to_owned(), vec!["Self".to_owned()])]
        );
        let shares = document_shares_page(&ssm_client(), "deploy-app", Some("token-7".to_owned()));
        assert_eq!(
            *shares.as_input().get_max_results(),
            Some(DOCUMENT_SHARES_PAGE)
        );
        assert_eq!(
            *shares.as_input().get_permission_type(),
            Some(DocumentPermissionType::Share)
        );
        assert_eq!(
            shares.as_input().get_next_token().as_deref(),
            Some("token-7")
        );
    }

    /// A listing probe reads at most one item, and only one named like the probe where the
    /// API takes a name.
    #[test]
    fn resource_listing_probes_read_at_most_the_probe_name() {
        let queues = queues_probe(&sqs_client());
        assert_eq!(*queues.as_input().get_max_results(), Some(PROBE_PAGE));
        assert_eq!(
            queues.as_input().get_queue_name_prefix().as_deref(),
            Some(PROBE_NAME)
        );
        assert_eq!(
            *keys_probe(&kms_client()).as_input().get_limit(),
            Some(PROBE_PAGE)
        );
        assert_eq!(
            *functions_probe(&lambda_client()).as_input().get_max_items(),
            Some(PROBE_PAGE)
        );
        let urls = function_urls_probe(&lambda_client());
        assert_eq!(*urls.as_input().get_max_items(), Some(PROBE_PAGE));
        assert_eq!(
            urls.as_input().get_function_name().as_deref(),
            Some(PROBE_NAME)
        );
        let repositories = repositories_probe(&ecr_client());
        assert_eq!(
            repositories.as_input().get_repository_names().as_deref(),
            Some(&[PROBE_NAME.to_owned()][..])
        );
        assert_eq!(*repositories.as_input().get_max_results(), None);
        let documents = documents_probe(&ssm_client());
        assert_eq!(*documents.as_input().get_max_results(), Some(PROBE_PAGE));
        assert_eq!(
            filters(documents.as_input().get_filters()),
            vec![
                ("Owner".to_owned(), vec!["Self".to_owned()]),
                ("Name".to_owned(), vec![PROBE_NAME.to_owned()]),
            ]
        );
    }

    /// A refused, limited or unanswered policy read is a failed call; another error the
    /// service names is unreadable and named by its code, never a resource without a policy.
    #[test]
    fn a_policy_read_error_is_a_failed_call_or_an_unreadable_answer() {
        use aws_sdk_sqs::{
            error::ErrorMetadata, operation::get_queue_attributes::GetQueueAttributesError,
        };
        let error = |code: Option<&str>| {
            let mut metadata = ErrorMetadata::builder();
            if let Some(code) = code {
                metadata = metadata.code(code);
            }
            GetQueueAttributesError::generic(metadata.build())
        };
        const CALL: &str = "SQS GetQueueAttributes";
        assert_eq!(
            policy_error(CALL, &error(Some("AccessDenied"))),
            PolicyRead::Failed(CALL, CallError::Denied)
        );
        assert_eq!(
            policy_error(CALL, &error(Some("ThrottlingException"))),
            PolicyRead::Failed(CALL, CallError::Throttled)
        );
        assert_eq!(
            policy_error(CALL, &error(None)),
            PolicyRead::Failed(CALL, CallError::Unavailable)
        );
        assert_eq!(
            policy_error(
                CALL,
                &error(Some("AWS.SimpleQueueService.NonExistentQueue"))
            ),
            PolicyRead::Unreadable(
                CALL,
                "the error AWS.SimpleQueueService.NonExistentQueue".to_owned()
            )
        );
        assert_eq!(policy_text(None), PolicyRead::NoPolicy);
        assert_eq!(policy_text(Some("")), PolicyRead::NoPolicy);
        assert_eq!(policy_text(Some("{}")), PolicyRead::Policy("{}".to_owned()));
    }

    /// A probe ARN names the partition of its Region, so it reaches the permission check.
    #[test]
    fn a_probe_arn_names_the_partition_of_its_region() {
        assert_eq!(partition("eu-west-1"), "aws");
        assert_eq!(partition("cn-north-1"), "aws-cn");
        assert_eq!(partition("us-gov-west-1"), "aws-us-gov");
    }

    /// A listed item without its identifier is unreadable, never left out of the listing.
    #[test]
    fn a_listed_item_without_its_identifier_is_unreadable() {
        assert_eq!(identifier(None), Err(CallError::Unavailable));
        assert_eq!(identifier(Some("alerts")), Ok("alerts".to_owned()));
    }

    /// Only a customer managed key is judged; an AWS managed key is left out, and a key whose
    /// manager is missing or unknown is unreadable, never left out.
    #[test]
    fn only_customer_managed_keys_are_judged() {
        assert_eq!(key_scope(Some(&KeyManagerType::Customer)), None);
        assert_eq!(
            key_scope(Some(&KeyManagerType::Aws)),
            Some(PolicyRead::OutOfScope)
        );
        for unknown in [None, Some(&KeyManagerType::from("PARTNER"))] {
            assert!(
                matches!(key_scope(unknown), Some(PolicyRead::Unreadable(..))),
                "{unknown:?}"
            );
        }
    }

    /// The error a service answers for a resource without a policy means no policy; any other
    /// error is still a failed or unreadable read.
    #[test]
    fn a_resource_without_a_policy_is_read_as_no_policy() {
        use aws_sdk_ecr::operation::get_repository_policy::GetRepositoryPolicyError;
        use aws_sdk_lambda::{error::ErrorMetadata, operation::get_policy::GetPolicyError};
        let lambda =
            |code: &str| GetPolicyError::generic(ErrorMetadata::builder().code(code).build());
        let ecr = |code: &str| {
            GetRepositoryPolicyError::generic(
                aws_sdk_ecr::error::ErrorMetadata::builder()
                    .code(code)
                    .build(),
            )
        };
        const CALL: &str = "Lambda GetPolicy";
        assert_eq!(
            policy_error_unless(
                NO_FUNCTION_POLICY,
                CALL,
                &lambda("ResourceNotFoundException")
            ),
            PolicyRead::NoPolicy
        );
        assert_eq!(
            policy_error_unless(NO_FUNCTION_POLICY, CALL, &lambda("AccessDeniedException")),
            PolicyRead::Failed(CALL, CallError::Denied)
        );
        assert_eq!(
            policy_error_unless(
                NO_REPOSITORY_POLICY,
                CALL,
                &ecr("RepositoryPolicyNotFoundException")
            ),
            PolicyRead::NoPolicy
        );
        assert!(matches!(
            policy_error_unless(
                NO_REPOSITORY_POLICY,
                CALL,
                &ecr("RepositoryNotFoundException")
            ),
            PolicyRead::Unreadable(..)
        ));
    }

    /// A function URL is named by the function and its alias, never by its ARN, and an auth
    /// type Lambda did not document is unknown, never IAM.
    #[test]
    fn a_function_url_is_named_without_its_arn() {
        let url = function_url(
            "api",
            "arn:aws:lambda:us-east-1:111122223333:function:api",
            &FunctionUrlAuthType::AwsIam,
        );
        assert_eq!((url.name.as_str(), url.auth), ("api", UrlAuth::Iam));
        let url = function_url(
            "api",
            "arn:aws:lambda:us-east-1:111122223333:function:api:live",
            &FunctionUrlAuthType::None,
        );
        assert_eq!((url.name.as_str(), url.auth), ("api:live", UrlAuth::Open));
        let url = function_url("api", "", &FunctionUrlAuthType::from("AWS_SIGV4A"));
        assert_eq!(
            (url.name.as_str(), url.auth),
            ("api", UrlAuth::Unknown("AWS_SIGV4A".to_owned()))
        );
    }
}
