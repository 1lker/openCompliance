//! `aws-s3-buckets-https-only`: whether the policy of each general purpose S3 bucket refuses
//! requests over plain HTTP.

use futures_util::future::join_all;
use serde_json::{Map, Value};
use tokio::time::Instant;

use super::{
    Evaluation, Failure, Gap, account_findings, by, cached_s3_buckets, fact,
    policy_match::{
        PatToken, StatementEffect, aws_partition, compile_resource_pattern,
        deny_principal_is_wildcard, json_string_list, parse_policy_statements,
        parse_statement_effect, tokens_match_all_with_prefix, tokens_match_any_with_prefix,
        tokens_match_exact, wildcard_matches_all_with_prefix,
    },
    rds::counted,
};
use crate::{
    aws_connector::{
        rules,
        source::{CallError, S3Bucket, S3BucketPolicyRead, Source},
    },
    connector_contract::Outcome,
};

const LIST_CALL: &str = "S3 ListAllMyBuckets";
const POLICY_CALL: &str = "S3 GetBucketPolicy";
const EVIDENCE_SOURCE: &str = "S3 ListAllMyBuckets and GetBucketPolicy";
const FACT: &str = "s3-buckets-https-only";
const LABEL: &str = "S3 bucket transport";
/// True for a request over HTTPS, false for one over plain HTTP. Every request carries it.
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
const SECURE_TRANSPORT: &str = "aws:SecureTransport";
/// The TLS version of a request. A request over plain HTTP carries none.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html
const TLS_VERSION: &str = "s3:TlsVersion";
/// The prefix of every S3 action, in lower case.
const S3_ACTIONS: &str = "s3:";
/// How many bucket policies are read at the same time.
const POLICIES_AT_ONCE: usize = 8;

/// What a bucket policy does with requests over plain HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainHttp {
    /// Refused for the bucket and every object in it.
    Refused,
    /// Refused for some requests only.
    Partly,
    Allowed,
    /// A statement about it has a form this test cannot judge.
    Unjudged,
    /// Not a policy that can be read.
    Unreadable,
}

/// What the condition of a Deny statement asks about the transport.
enum Transport {
    /// It denies every request over plain HTTP that the rest of the statement matches.
    Plain,
    /// It also asks for something else, so it denies only some of them.
    PlainAndMore,
    /// It asks in a way this test cannot judge.
    Unjudged,
    /// It is not about plain HTTP.
    Other,
}

fn transport(statement: &Map<String, Value>) -> Option<Transport> {
    let Some(condition) = statement.get("Condition") else {
        return Some(Transport::Plain);
    };
    let (mut plain, mut unjudged, mut others) = (false, false, false);
    for (operator, keys) in condition.as_object()? {
        for (key, values) in keys.as_object()? {
            if !key.eq_ignore_ascii_case(SECURE_TRANSPORT) {
                // Both forms also match a request that carries no TLS version.
                if key.eq_ignore_ascii_case(TLS_VERSION)
                    && (operator.ends_with("IfExists") || operator == "Null")
                {
                    unjudged = true;
                }
                others = true;
                continue;
            }
            let values = match values {
                Value::Bool(flag) => vec![flag.to_string()],
                other => json_string_list(Some(other))?,
            };
            match operator.as_str() {
                "Bool" | "BoolIfExists" => {
                    if values
                        .iter()
                        .any(|value| value.eq_ignore_ascii_case("false"))
                    {
                        plain = true;
                    } else {
                        // It denies HTTPS, so none of its denials is about plain HTTP.
                        return Some(Transport::Other);
                    }
                }
                _ => unjudged = true,
            }
        }
    }
    Some(match (unjudged, plain, others) {
        (true, ..) => Transport::Unjudged,
        (false, true, false) => Transport::Plain,
        (false, true, true) => Transport::PlainAndMore,
        // An empty condition asks for nothing.
        (false, false, false) => Transport::Plain,
        (false, false, true) => Transport::Other,
    })
}

/// Reads what a bucket policy does with plain HTTP. Only a Deny counts: an Allow that asks for
/// HTTPS does not stop anyone another policy lets in.
fn plain_http(document: &str, bucket: &str, partition: &str) -> PlainHttp {
    let Ok(policy) = serde_json::from_str::<Value>(document) else {
        return PlainHttp::Unreadable;
    };
    let Some(statements) = parse_policy_statements(&policy, false) else {
        return PlainHttp::Unreadable;
    };
    let bucket_arn = format!("arn:{partition}:s3:::{bucket}");
    let objects = format!("{bucket_arn}/");
    let (mut bucket_refused, mut objects_refused) = (false, false);
    let (mut partly, mut unjudged) = (false, false);
    for statement in statements {
        match parse_statement_effect(statement) {
            Some(StatementEffect::Deny) => {}
            Some(StatementEffect::Allow) => continue,
            None => return PlainHttp::Unreadable,
        }
        match transport(statement) {
            None => return PlainHttp::Unreadable,
            Some(Transport::Other) => continue,
            Some(Transport::Unjudged) => {
                unjudged = true;
                continue;
            }
            Some(Transport::PlainAndMore) => {
                partly = true;
                continue;
            }
            Some(Transport::Plain) => {}
        }
        let Some(actions) = json_string_list(statement.get("Action")) else {
            return PlainHttp::Unreadable;
        };
        let every_action = actions.iter().any(|action| {
            wildcard_matches_all_with_prefix(&action.trim().to_ascii_lowercase(), S3_ACTIONS)
        });
        if !every_action || !deny_principal_is_wildcard(statement, true) {
            partly = true;
            continue;
        }
        let Some(resources) = json_string_list(statement.get("Resource")) else {
            return PlainHttp::Unreadable;
        };
        if resources.is_empty() {
            // NotResource: everything but what it lists.
            unjudged = true;
            continue;
        }
        for resource in resources {
            let pattern = compile_resource_pattern(&resource, None, Some(partition));
            if pattern.has_unresolved_var {
                unjudged = true;
                continue;
            }
            let tokens: &[PatToken] = &pattern.tokens;
            let whole_bucket = tokens_match_exact(tokens, &bucket_arn);
            let every_object = tokens_match_all_with_prefix(tokens, &objects);
            bucket_refused |= whole_bucket;
            objects_refused |= every_object;
            partly |= whole_bucket || tokens_match_any_with_prefix(tokens, &objects);
        }
    }
    if bucket_refused && objects_refused {
        PlainHttp::Refused
    } else if unjudged {
        PlainHttp::Unjudged
    } else if partly {
        PlainHttp::Partly
    } else {
        PlainHttp::Allowed
    }
}

fn region_of(bucket: &S3Bucket) -> Option<&str> {
    bucket
        .region
        .as_deref()
        .map(str::trim)
        .filter(|region| !region.is_empty())
}

pub(crate) async fn https_only<S: Source>(
    source: &S,
    regions: &[String],
    s3_buckets_cache: &mut Option<Result<Vec<S3Bucket>, CallError>>,
    deadline: Instant,
) -> Evaluation {
    let buckets = match cached_s3_buckets(source, s3_buckets_cache, deadline).await {
        Ok(buckets) => source.left_out().keep(
            &[rules::S3_HTTPS_ONLY],
            ("S3", ""),
            buckets.clone(),
            |bucket| &bucket.name,
        ),
        Err(error) => return Evaluation::unreadable(LIST_CALL, *error),
    };
    if buckets.is_empty() {
        return Evaluation::account(
            Outcome::NotApplicable,
            vec![fact(FACT, LABEL, "No S3 bucket.", EVIDENCE_SOURCE)],
        );
    }
    let (mut failures, mut unproven, mut gaps) = (Vec::new(), Vec::new(), Vec::new());
    let mut read_any = false;
    for some in buckets.chunks(POLICIES_AT_ONCE) {
        let policies = join_all(some.iter().map(|bucket| {
            by(
                deadline,
                source.s3_bucket_policy(&bucket.name, region_of(bucket)),
            )
        }))
        .await;
        for (bucket, policy) in some.iter().zip(policies) {
            let region = region_of(bucket);
            let name = match region {
                Some(region) => format!("S3 bucket {} ({region})", bucket.name),
                None => format!("S3 bucket {}", bucket.name),
            };
            // Every Region of an account is in one partition.
            let partition = region
                .or(regions.first().map(String::as_str))
                .map_or("aws", aws_partition);
            let found = match policy {
                Err(error) => {
                    gaps.push(Gap::call_for(POLICY_CALL, &name, error));
                    continue;
                }
                Ok(S3BucketPolicyRead::BucketNotFound) => {
                    unproven.push(format!(
                        "{name} returned NoSuchBucket when reading its policy."
                    ));
                    continue;
                }
                Ok(S3BucketPolicyRead::NoPolicy) => PlainHttp::Allowed,
                Ok(S3BucketPolicyRead::Policy(document)) => {
                    plain_http(&document, &bucket.name, partition)
                }
            };
            read_any = true;
            let why = match found {
                PlainHttp::Refused => continue,
                PlainHttp::Unreadable => {
                    gaps.push(Gap::unreadable_for(
                        POLICY_CALL,
                        format!("{POLICY_CALL} returned a policy of {name} that cannot be read."),
                    ));
                    continue;
                }
                PlainHttp::Unjudged => {
                    unproven.push(format!(
                        "The policy of {name} limits requests over plain HTTP in a way this test cannot judge."
                    ));
                    continue;
                }
                PlainHttp::Partly => "refuses only some requests over plain HTTP",
                PlainHttp::Allowed => "does not refuse requests over plain HTTP",
            };
            failures.push(Failure::of(
                format!("s3-bucket/{}", bucket.name),
                name.clone(),
                format!("{name} {why}."),
            ));
        }
    }
    account_findings(
        FACT,
        LABEL,
        EVIDENCE_SOURCE,
        read_any,
        failures,
        unproven,
        gaps,
        format!(
            "{} read; each refuses requests over plain HTTP.",
            counted(buckets.len(), "S3 bucket")
        ),
    )
}
