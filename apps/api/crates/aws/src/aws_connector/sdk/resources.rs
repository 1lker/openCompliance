//! The live reads of the resource policy tests: one listing and one policy read per kind of
//! resource, and the permission probes of those calls.

use aws_config::SdkConfig;
use aws_sdk_kms::{operation::list_keys::builders::ListKeysFluentBuilder, types::KeyManagerType};
use aws_sdk_sqs::{
    operation::list_queues::builders::ListQueuesFluentBuilder, types::QueueAttributeName,
};
use aws_sdk_sts::error::ProvideErrorMetadata;

use super::{PROBE_NAME, Session, allowed_unless_denied, classify, next_page};
use crate::aws_connector::source::{CallError, Page, PolicyRead, PolicyResource};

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
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CallError, KEYS_PAGE, KeyManagerType, PROBE_NAME, PROBE_PAGE, PolicyRead, QUEUES_PAGE,
        identifier, key_scope, keys_page, keys_probe, partition, policy_error, policy_text,
        queues_page, queues_probe,
    };

    fn kms_client() -> aws_sdk_kms::Client {
        aws_sdk_kms::Client::from_conf(
            aws_sdk_kms::Config::builder()
                .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
                .region(aws_sdk_kms::config::Region::new("us-east-1"))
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
}
