//! The live reads of the resource policy tests: one listing and one policy read per kind of
//! resource, and the permission probes of those calls.

use aws_config::SdkConfig;
use aws_sdk_ecr::operation::describe_repositories::{
    DescribeRepositoriesOutput, builders::DescribeRepositoriesFluentBuilder,
};
use aws_sdk_kms::{
    operation::list_keys::{ListKeysOutput, builders::ListKeysFluentBuilder},
    types::KeyManagerType,
};
use aws_sdk_lambda::{
    operation::{
        list_function_url_configs::builders::ListFunctionUrlConfigsFluentBuilder,
        list_functions::{ListFunctionsOutput, builders::ListFunctionsFluentBuilder},
    },
    types::FunctionUrlAuthType,
};
use aws_sdk_sns::operation::list_topics::ListTopicsOutput;
use aws_sdk_sqs::{
    operation::list_queues::{ListQueuesOutput, builders::ListQueuesFluentBuilder},
    types::QueueAttributeName,
};
use aws_sdk_ssm::{
    operation::{
        describe_document_permission::{
            DescribeDocumentPermissionOutput, builders::DescribeDocumentPermissionFluentBuilder,
        },
        get_service_setting::GetServiceSettingOutput,
        list_documents::{ListDocumentsOutput, builders::ListDocumentsFluentBuilder},
    },
    types::{DocumentKeyValuesFilter, DocumentPermissionType},
};
use aws_sdk_sts::error::ProvideErrorMetadata;
use open_compliance_posture::web::function_url_is_open;

use super::{PROBE_NAME, Session, classify, named, next_page, posture::described_key, sigv4};
use crate::aws_connector::{
    collect::policy_match::aws_partition,
    source::{CallError, FunctionUrl, Page, PolicyRead, PolicyResource, UrlAuth},
};

/// The largest page ListQueues documents for MaxResults ("Valid range 1 to 1000"). Without
/// MaxResults SQS returns at most 1,000 queues and no NextToken, so a larger Region would end
/// early.
/// https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ListQueues.html
const QUEUES_PAGE: i32 = 1000;
/// The smallest page a listing probe asks for, inside every documented range it uses.
pub(super) const PROBE_PAGE: i32 = 1;
/// The largest page ListKeys documents for Limit ("between 1 and 1000").
/// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListKeys.html
const KEYS_PAGE: i32 = 1000;
/// The name of the key policy the key's owner manages. A key shared through AWS RAM also has an
/// `AWS_RAM` policy, which belongs to AWS RAM and is not read.
/// https://docs.aws.amazon.com/kms/latest/APIReference/API_GetKeyPolicy.html
const KEY_POLICY_NAME: &str = "default";
/// A key ID in the KMS format that no key carries, for the probes of reads of one key.
pub(super) const PROBE_KEY: &str = "00000000-0000-0000-0000-000000000000";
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

/// What each probe of one resource the account is not expected to have is answered when the
/// permission is granted and the resource is not there: the error its API reference documents.
/// A permission probe is granted by nothing else but a success.
pub(super) mod missing {
    /// GetQueueAttributes: QueueDoesNotExist, or AWS.SimpleQueueService.NonExistentQueue in the
    /// Query protocol.
    /// https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueAttributes.html
    pub(super) const QUEUE: &[&str] = &[
        "QueueDoesNotExist",
        "AWS.SimpleQueueService.NonExistentQueue",
    ];
    /// GetTopicAttributes: NotFound.
    /// https://docs.aws.amazon.com/sns/latest/api/API_GetTopicAttributes.html
    pub(super) const TOPIC: &[&str] = &["NotFound", "NotFoundException"];
    /// DescribeKey and GetKeyPolicy: NotFoundException.
    /// https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html
    pub(in super::super) const KEY: &[&str] = &["NotFoundException"];
    /// GetPolicy and ListFunctionUrlConfigs: ResourceNotFoundException.
    /// https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctionUrlConfigs.html
    pub(super) const FUNCTION: &[&str] = &["ResourceNotFoundException"];
    /// DescribeRepositories: RepositoryNotFoundException.
    /// https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeRepositories.html
    pub(super) const REPOSITORY: &[&str] = &["RepositoryNotFoundException"];
    /// GetRepositoryPolicy: RepositoryNotFoundException, or RepositoryPolicyNotFoundException
    /// for a repository without a policy.
    /// https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetRepositoryPolicy.html
    pub(super) const REPOSITORY_POLICY: &[&str] = &[
        "RepositoryNotFoundException",
        "RepositoryPolicyNotFoundException",
    ];
    /// DescribeDocumentPermission: InvalidDocument.
    /// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeDocumentPermission.html
    pub(super) const DOCUMENT: &[&str] = &["InvalidDocument"];
}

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
    let auth = match function_url_is_open(auth.as_str()) {
        Some(false) => UrlAuth::Iam,
        Some(true) => UrlAuth::Open,
        None => UrlAuth::Unknown(auth.as_str().to_owned()),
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

/// The DescribeDocumentPermission probe: the probe name, one share at most.
fn document_shares_probe(client: &aws_sdk_ssm::Client) -> DescribeDocumentPermissionFluentBuilder {
    client
        .describe_document_permission()
        .name(PROBE_NAME)
        .permission_type(DocumentPermissionType::Share)
        .max_results(PROBE_PAGE)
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
    documents_listing(&output)
}

/// The documents of one page of ListDocuments. The last page answers an empty NextToken.
fn documents_listing(output: &ListDocumentsOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .document_identifiers()
            .iter()
            .map(|document| named(document.name()))
            .collect::<Result<_, _>>()?,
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
        items: shared_accounts(&output)?,
        next: next_page(output.next_token()),
    })
}

/// The accounts one page of DescribeDocumentPermission lists. The response names them in
/// `AccountIds` and again, with the version shared, in `AccountSharingInfoList`. The test
/// judges the union of both, so that an account either list names is never missed, and each
/// account once. An entry of either list without an account ID, or with an empty one, leaves
/// the page unreadable, as in every other listing.
/// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeDocumentPermission.html
fn shared_accounts(output: &DescribeDocumentPermissionOutput) -> Result<Vec<String>, CallError> {
    let ids = output
        .account_ids()
        .iter()
        .map(|id| named(Some(id.as_str())));
    let listed = output
        .account_sharing_info_list()
        .iter()
        .map(|info| named(info.account_id()));
    let mut accounts: Vec<String> = Vec::new();
    for account in ids.chain(listed) {
        let account = account?;
        if !accounts.contains(&account) {
            accounts.push(account);
        }
    }
    Ok(accounts)
}

/// The block public sharing setting of the Region of `config`: None when Systems Manager says
/// it is not there; a setting without a value, or with an empty one, is unreadable.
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
        Ok(output) => sharing_setting(&output).map(Some),
    }
}

/// The value of the setting; one without a value, or with an empty one, is unreadable.
fn sharing_setting(output: &GetServiceSettingOutput) -> Result<String, CallError> {
    named(
        output
            .service_setting()
            .and_then(|setting| setting.setting_value()),
    )
}

/// The partition of a Region: the name its ARNs carry, and the DNS suffix of its endpoints and
/// queue URLs.
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Partition {
    name: &'static str,
    dns_suffix: &'static str,
}

/// The partition of a Region, by the prefix its name carries.
fn partition(region: &str) -> Partition {
    Partition {
        name: aws_partition(region),
        dns_suffix: sigv4::dns_suffix(region),
    }
}

/// The URL of a queue in a Region, as SQS documents it.
/// https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-message-identifiers.html
fn queue_url(region: &str, account: &str, queue: &str) -> String {
    format!(
        "https://sqs.{region}.{}/{account}/{queue}",
        partition(region).dns_suffix
    )
}

/// The ARN of a topic in a Region.
fn topic_arn(region: &str, account: &str, topic: &str) -> String {
    format!(
        "arn:{}:sns:{region}:{account}:{topic}",
        partition(region).name
    )
}

/// The marker of the next page of ListKeys. KMS answers `NextMarker` only while `Truncated` is
/// true, so a truncated page without one is a listing that stops early, never the last page.
/// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListKeys.html
fn next_keys(truncated: bool, marker: Option<&str>) -> Result<Option<String>, CallError> {
    match (truncated, next_page(marker)) {
        (false, _) => Ok(None),
        (true, None) => Err(CallError::Unavailable),
        (true, next) => Ok(next),
    }
}

/// Granted by a success, or by the error `not_found` names, which the service answers to a
/// read of a resource that is not there once the caller may read it. A refusal is a missing
/// permission and a limit is a rate limit; any other answer, an error with a code or without
/// one, a 5xx or a validation error included, proves nothing about the permission.
pub(super) fn granted_or_not_found(
    error: &impl ProvideErrorMetadata,
    not_found: &[&str],
) -> Result<(), CallError> {
    match classify(error) {
        CallError::Unavailable if error.code().is_some_and(|code| not_found.contains(&code)) => {
            Ok(())
        }
        other => Err(other),
    }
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

/// The queue URLs of one page of ListQueues.
fn queues_listing(output: &ListQueuesOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .queue_urls()
            .iter()
            .map(|url| named(Some(url.as_str())))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// The topic ARNs of one page of ListTopics.
fn topics_listing(output: &ListTopicsOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .topics()
            .iter()
            .map(|topic| named(topic.topic_arn()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// The key IDs of one page of ListKeys.
fn keys_listing(output: &ListKeysOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .keys()
            .iter()
            .map(|key| named(key.key_id()))
            .collect::<Result<_, _>>()?,
        next: next_keys(output.truncated(), output.next_marker())?,
    })
}

/// The function names of one page of ListFunctions.
fn functions_listing(output: &ListFunctionsOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .functions()
            .iter()
            .map(|function| named(function.function_name()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_marker()),
    })
}

/// The repository names of one page of DescribeRepositories.
fn repositories_listing(output: &DescribeRepositoriesOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .repositories()
            .iter()
            .map(|repository| named(repository.repository_name()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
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
            queues_listing(&output)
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
            topics_listing(&output)
        }
        PolicyResource::Key => {
            let output = keys_page(&aws_sdk_kms::Client::new(config), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            keys_listing(&output)
        }
        PolicyResource::Function => {
            let output = functions_page(&aws_sdk_lambda::Client::new(config), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            functions_listing(&output)
        }
        PolicyResource::Repository => {
            let output = repositories_page(&aws_sdk_ecr::Client::new(config), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            repositories_listing(&output)
        }
    }
}

/// The policy of one listed resource of a Region.
pub(super) async fn policy(
    session: &Session,
    kind: PolicyResource,
    region: &str,
    resource: &str,
) -> PolicyRead {
    let config = &session.regional(region);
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
                // Every topic has attributes, its ARN among them: an answer with none is
                // unreadable, never a topic without a policy.
                Ok(output) => match output.attributes() {
                    None => PolicyRead::Unreadable(call, "no topic attributes".to_owned()),
                    Some(attributes) => {
                        policy_text(attributes.get(TOPIC_POLICY).map(String::as_str))
                    }
                },
            }
        }
        PolicyResource::Key => {
            let client = aws_sdk_kms::Client::new(config);
            let manager = match client.describe_key().key_id(resource).send().await {
                Err(error) => return policy_error(DESCRIBE_KEY, &error),
                Ok(output) => output.key_metadata().and_then(|metadata| {
                    session
                        .described_keys
                        .insert(region, resource, described_key(metadata));
                    metadata.key_manager().cloned()
                }),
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
/// the probe name. A read of one resource asks for the probe name and is granted by a success
/// or by the error its API documents for a resource that is not there; a refusal means the
/// permission is missing, and any other answer proves nothing.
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
            .queue_url(queue_url(region, &session.account, PROBE_NAME))
            .attribute_names(QueueAttributeName::Policy)
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::QUEUE)),
        // ListTopics takes no filter and no page size: the probe reads its first page.
        ResourceProbe::Topics => aws_sdk_sns::Client::new(&config)
            .list_topics()
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        ResourceProbe::TopicAttributes => aws_sdk_sns::Client::new(&config)
            .get_topic_attributes()
            .topic_arn(topic_arn(region, &session.account, PROBE_NAME))
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::TOPIC)),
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
            .or_else(|error| granted_or_not_found(&error, missing::KEY)),
        ResourceProbe::KeyPolicy => aws_sdk_kms::Client::new(&config)
            .get_key_policy()
            .key_id(PROBE_KEY)
            .policy_name(KEY_POLICY_NAME)
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::KEY)),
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
            .or_else(|error| granted_or_not_found(&error, missing::FUNCTION)),
        ResourceProbe::FunctionUrls => function_urls_probe(&aws_sdk_lambda::Client::new(&config))
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::FUNCTION)),
        ResourceProbe::Repositories => repositories_probe(&aws_sdk_ecr::Client::new(&config))
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::REPOSITORY)),
        ResourceProbe::RepositoryPolicy => aws_sdk_ecr::Client::new(&config)
            .get_repository_policy()
            .repository_name(PROBE_NAME)
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::REPOSITORY_POLICY)),
        ResourceProbe::Documents => documents_probe(&aws_sdk_ssm::Client::new(&config))
            .send()
            .await
            .map(drop)
            .map_err(|error| classify(&error)),
        ResourceProbe::DocumentShares => document_shares_probe(&aws_sdk_ssm::Client::new(&config))
            .send()
            .await
            .map(drop)
            .or_else(|error| granted_or_not_found(&error, missing::DOCUMENT)),
        // The setting is one value per Region; the probe reads it.
        ResourceProbe::PublicSharingSetting => document_public_sharing(&config).await.map(drop),
    }
}
