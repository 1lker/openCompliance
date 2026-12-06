//! The tests of resources that a resource policy or a share can open to everyone, per
//! selected Region.

use super::{
    Evaluation,
    policy::{PolicyTest, global_exposure, last_part, resource_policies},
};
use crate::aws_connector::source::{PolicyResource, Source};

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
