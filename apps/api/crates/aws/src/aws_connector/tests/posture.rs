//! The key rotation, flow log, certificate and CloudFront tests on provider responses.

use std::{collections::HashMap, sync::Arc};

use serde_json::{Value, json};

use super::{
    ACCOUNT, Answer, Authorization, CallError, Certificate, CertificateRoots, Distribution, EU,
    Fake, FlowLog, KmsKey, LeftOut, MetadataService, Outcome, Page, PolicyResource,
    RedshiftCluster, RegionalService, RuleIdentity, S3Bucket, S3BucketPolicyRead,
    SecurityGroupRule, US, Vpc, WEB_GROUP, evaluated, evaluated_in, healthy,
    identity_center::{UNJUDGED_HOLDERS, hold_managed_policies, hold_unjudged_permission_set},
    ingress, inline, left_out, page, principal, region_fact, regions, replay_eval, rules, settled,
};
use crate::aws_connector::sdk::posture::{certificates_page, distributions_page};

const KEY: &str = "0a1b2c3d-1111-4222-8333-444455556666";
const NETWORK: &str = "vpc-0123456789abcdef0";
const SITE: &str = "E2QWRUHAPOMQZL";
const CERTIFICATE: &str =
    "arn:aws:acm:us-east-1:111122223333:certificate/12345678-1234-1234-1234-123456789012";
const DAY: i64 = 86_400;

fn kms_key(spec: &str, origin: &str, state: &str) -> KmsKey {
    KmsKey {
        manager: Some("CUSTOMER".to_owned()),
        spec: Some(spec.to_owned()),
        origin: Some(origin.to_owned()),
        state: Some(state.to_owned()),
    }
}

fn flow_log(traffic: &str, delivery: Option<&str>) -> FlowLog {
    FlowLog {
        id: "fl-0123456789abcdef0".to_owned(),
        resource: Some(NETWORK.to_owned()),
        status: Some("ACTIVE".to_owned()),
        traffic: Some(traffic.to_owned()),
        delivery: delivery.map(str::to_owned),
        delivery_error: None,
    }
}

/// An answer of ListCertificates with one certificate.
fn certificate(expires: i64, change: Value) -> Vec<Certificate> {
    let mut entry = json!({
        "CertificateArn": CERTIFICATE,
        "DomainName": "www.example.com",
        "Status": "ISSUED",
        "InUse": true,
        "NotAfter": expires as f64 + 0.5,
    });
    for (key, value) in change.as_object().unwrap() {
        entry[key] = value.clone();
    }
    certificates_page(&json!({ "CertificateSummaryList": [entry] }))
        .unwrap()
        .items
}

/// An answer of ListDistributions with one distribution.
fn distribution_xml(enabled: bool, policies: [&str; 2], web_acl: &str, mode: &str) -> String {
    let [default, api] = policies;
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<DistributionList xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><Marker></Marker><MaxItems>100</MaxItems><IsTruncated>false</IsTruncated><Quantity>1</Quantity><Items><DistributionSummary><Id>{SITE}</Id><ARN>arn:aws:cloudfront::{ACCOUNT}:distribution/{SITE}</ARN><Status>Deployed</Status><DomainName>d111111abcdef8.cloudfront.net</DomainName><Aliases><Quantity>1</Quantity><Items><CNAME>www.example.com</CNAME></Items></Aliases><Origins><Quantity>1</Quantity><Items><Origin><Id>site</Id><DomainName>site.example.com</DomainName></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>site</TargetOriginId><ViewerProtocolPolicy>{default}</ViewerProtocolPolicy></DefaultCacheBehavior><CacheBehaviors><Quantity>1</Quantity><Items><CacheBehavior><PathPattern>/api/*</PathPattern><ViewerProtocolPolicy>{api}</ViewerProtocolPolicy></CacheBehavior></Items></CacheBehaviors><Enabled>{enabled}</Enabled><WebACLId>{web_acl}</WebACLId><Staging>false</Staging><ConnectionMode>{mode}</ConnectionMode></DistributionSummary></Items></DistributionList>"#
    )
}

fn distributions(body: &str) -> Answer<RegionalService<Page<Distribution>>> {
    distributions_page(body)
        .map(RegionalService::Available)
        .map_err(|()| CallError::Unavailable)
}

const REDIRECT: &str = "redirect-to-https";
const WEB_ACL: &str = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/site/0a1b2c3d";

pub(super) fn healthy_region(fake: &mut Fake, region: &str) {
    let r = region.to_owned();
    // The healthy account lists its KMS keys for the key policy test.
    let keys: Vec<String> = fake
        .resources
        .get(&(PolicyResource::Key, r.clone(), None))
        .and_then(|listed| listed.as_ref().ok())
        .map(|page| page.items.clone())
        .unwrap_or_default();
    for key in keys {
        set_key(
            fake,
            region,
            &key,
            kms_key("SYMMETRIC_DEFAULT", "AWS_KMS", "Enabled"),
            Ok(true),
        );
    }
    let buckets: Vec<String> = fake
        .s3_buckets
        .values()
        .flatten()
        .flat_map(|page| &page.items)
        .map(|bucket| bucket.name.clone())
        .collect();
    for bucket in buckets {
        set_policy(fake, &bucket, HTTPS_POLICY);
    }
    fake.vpcs.insert(
        (r.clone(), None),
        page(vec![Vpc {
            id: NETWORK.to_owned(),
            owner: Some(ACCOUNT.to_owned()),
        }]),
    );
    fake.flow_logs.insert(
        (r.clone(), None),
        page(vec![flow_log("ALL", Some("SUCCESS"))]),
    );
    fake.vpc_interfaces.insert(
        (r.clone(), NETWORK.to_owned(), None),
        page(vec!["eni-0123456789abcdef0".to_owned()]),
    );
    fake.certificates.insert(
        (r.clone(), CertificateRoots::Default, None),
        page(certificate(
            (fake.now_utc.timestamp()) + 200 * DAY,
            json!({}),
        )),
    );
    fake.certificates
        .insert((r, CertificateRoots::AmazonN2, None), page(Vec::new()));
    fake.distributions.insert(
        None,
        distributions(&distribution_xml(
            true,
            [REDIRECT, "https-only"],
            WEB_ACL,
            "direct",
        )),
    );
}

const FILES: &str = "example-files";
/// The policy AWS documents for S3.5, with places a test changes.
const HTTPS_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Sid":"AllowSSLRequestsOnly","Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::BUCKET","arn:aws:s3:::BUCKET/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}"#;

fn set_policy(fake: &mut Fake, bucket: &str, policy: &str) {
    fake.s3_bucket_policy.insert(
        bucket.to_owned(),
        Ok(S3BucketPolicyRead::Policy(policy.replace("BUCKET", bucket))),
    );
}

fn set_key(fake: &mut Fake, region: &str, key: &str, facts: KmsKey, rotates: Answer<bool>) {
    let id = (region.to_owned(), key.to_owned());
    fake.kms_key.insert(id.clone(), Ok(facts));
    fake.kms_key_rotation.insert(id, rotates);
}

async fn assert_outcome(fake: &Fake, rule: RuleIdentity, expected: Outcome, label: &str) {
    assert_eq!(
        settled(fake, rule).await.0,
        expected,
        "{}: {label}",
        rule.id
    );
}

/// What was not read, or not understood, never passes, and what fails is named.
pub(super) async fn nothing_unread_passes() {
    use Outcome::{Failed, InsufficientEvidence, NotApplicable, Passed};

    // Whoever may do all but a few things is an administrator as long as the policy leaves IAM
    // open. What one statement leaves out another one can give back, and a `Deny` can close it.
    let everywhere = |left_out| json!({ "NotAction": left_out, "Resource": "*" });
    let everything = |left_out| json!({ "Action": "*", "NotResource": left_out });
    let allow = |action, resource| json!({ "Action": action, "Resource": resource });
    let deny =
        |action, resource| json!({ "Effect": "Deny", "Action": action, "Resource": resource });
    let with_mfa = |mut statement: Value| {
        statement["Condition"] = json!({ "Bool": { "aws:MultiFactorAuthPresent": "true" } });
        statement
    };
    let no_iam = || everywhere(json!(["IAM:*", "account:*"]));
    let no_ec2 = || everywhere(json!("ec2:*"));
    let granting = json!(["iam:Attach*", "iam:Put*", "iam:CreatePolicyVersion"]);
    for (statements, expected) in [
        (vec![no_ec2()], Failed),
        (vec![everywhere(json!(["ec2:*", "iam:Attach*"]))], Failed),
        (vec![everywhere(granting)], InsufficientEvidence),
        (vec![with_mfa(no_ec2())], InsufficientEvidence),
        (vec![no_iam()], Passed),
        (
            vec![no_iam(), allow("iam:CreateServiceLinkedRole", "*")],
            Passed,
        ),
        (vec![no_iam(), allow("iam:PutUserPolicy", "*")], Failed),
        (vec![no_iam(), allow("iam:*", "arn:aws:iam::*:*")], Failed),
        (
            vec![no_iam(), with_mfa(allow("iam:*", "*"))],
            InsufficientEvidence,
        ),
        (vec![no_ec2(), deny("iam:*", "*")], Passed),
        (vec![no_ec2(), deny("iam:*", "arn:aws:iam::*:*")], Passed),
        (
            vec![no_ec2(), deny("iam:*", "arn:aws:iam::111122223333:*")],
            InsufficientEvidence,
        ),
        (
            vec![
                no_ec2(),
                deny("iam:*", "arn:aws:iam::${aws:PrincipalAccount}:*"),
            ],
            Passed,
        ),
        (
            vec![
                no_ec2(),
                deny("iam:*", "arn:aws:iam::${aws:ResourceAccount}:*"),
            ],
            InsufficientEvidence,
        ),
        (
            vec![
                no_iam(),
                allow(
                    "iam:UpdateAssumeRolePolicy",
                    "arn:aws:iam::*:role/${aws:username}",
                ),
            ],
            InsufficientEvidence,
        ),
        // No account, but any text can stand in its place.
        (
            vec![
                no_iam(),
                allow("iam:Attach*", "arn:aws:iam::\u{fffd}é:role/*"),
            ],
            Failed,
        ),
        (
            vec![no_iam(), allow("iam:CreateAccessKey", "*")],
            InsufficientEvidence,
        ),
        (
            vec![
                no_iam(),
                allow("iam:CreateAccessKey", "arn:aws:iam::*:user/${aws:username}"),
            ],
            Passed,
        ),
        (
            vec![no_ec2(), deny("iam:*", "arn:aws:iam::*:role/admin")],
            Failed,
        ),
        (vec![no_ec2(), with_mfa(deny("iam:*", "*"))], Failed),
        (vec![everything("arn:aws:s3:::payroll/*")], Failed),
        (vec![everything("arn:aws:iam::*")], Passed),
        (
            vec![everything("arn:aws:iam::*:role/admin")],
            InsufficientEvidence,
        ),
        (vec![allow("**", "arn:aws:*")], Failed),
        (vec![allow("*", "arn:aws:s3:::*")], Passed),
        // Only the AWS service itself can change its service-linked role.
        (
            vec![
                no_iam(),
                allow(
                    "iam:PutRolePolicy",
                    "arn:aws:iam::*:role/aws-service-role/connect.amazonaws.com/*",
                ),
            ],
            Passed,
        ),
    ] {
        let statements: Vec<Value> = statements
            .into_iter()
            .map(|mut statement| {
                if statement["Effect"].is_null() {
                    statement["Effect"] = json!("Allow");
                }
                statement
            })
            .collect();
        let document = json!({ "Version": "2012-10-17", "Statement": statements }).to_string();
        let mut fake = healthy();
        fake.authorization = HashMap::from([(
            None,
            page(vec![Authorization::User(principal(
                "arjun",
                &[],
                vec![inline("nearly-everything", &document)],
            ))]),
        )]);
        for user in &mut fake.report.as_mut().unwrap().users {
            user.mfa_active &= user.name != "arjun";
        }
        for rule in [rules::FULL_ADMIN_POLICIES, rules::ADMIN_USERS_MFA] {
            assert_outcome(&fake, rule, expected, &document).await;
        }
    }

    // The same holds for two policies of one user, here one of a group and one of their own. The
    // test of policies judges each by itself.
    for (of_group, own, administrator, policy) in [
        (no_iam(), allow("iam:*", "*"), Failed, Passed),
        (allow("iam:AttachUserPolicy", "*"), no_iam(), Failed, Passed),
        (no_iam(), allow("iam:Get*", "*"), Passed, Passed),
        (no_iam(), no_iam(), Passed, Passed),
        (allow("iam:*", "*"), allow("ec2:*", "*"), Passed, Passed),
        (
            no_iam(),
            with_mfa(allow("iam:*", "*")),
            InsufficientEvidence,
            Passed,
        ),
        (
            no_iam(),
            json!("unreadable"),
            InsufficientEvidence,
            InsufficientEvidence,
        ),
        (no_ec2(), deny("iam:*", "*"), Passed, Failed),
        (no_ec2(), with_mfa(deny("iam:*", "*")), Failed, Failed),
        (allow("*", "*"), deny("*", "*"), Failed, Failed),
    ] {
        let label = format!("{of_group} and {own}");
        let document = |mut statement: Value| {
            if statement.is_object() && statement["Effect"].is_null() {
                statement["Effect"] = json!("Allow");
            }
            json!({ "Version": "2012-10-17", "Statement": statement }).to_string()
        };
        let mut user = principal("arjun", &[], vec![inline("own", &document(own))]);
        user.groups = vec!["builders".to_owned()];
        let group = principal("builders", &[], vec![inline("shared", &document(of_group))]);
        let mut fake = healthy();
        fake.authorization = HashMap::from([(
            None,
            page(vec![Authorization::User(user), Authorization::Group(group)]),
        )]);
        for user in &mut fake.report.as_mut().unwrap().users {
            user.mfa_active &= user.name != "arjun";
        }
        assert_outcome(&fake, rules::ADMIN_USERS_MFA, administrator, &label).await;
        assert_outcome(&fake, rules::FULL_ADMIN_POLICIES, policy, &label).await;
    }

    // And for the policies of one permission set. The account lists what some of them say.
    for (policies, listed, expected) in [
        (["PowerUserAccess", "IAMFullAccess"], None, Failed),
        (["AWSMcpServiceActionsFullAccess", "Other"], None, Failed),
        (
            ["AWSCODAPermissionsBoundary", "IAMFullAccess"],
            None,
            Failed,
        ),
        (["PowerUserAccess", "Other"], None, InsufficientEvidence),
        (["PowerUserAccess", "Other"], Some("iam:Put*"), Failed),
        (["PowerUserAccess", "Other"], Some("iam:Get*"), Passed),
        (["IAMFullAccess", "Other"], None, Passed),
    ] {
        let mut fake = healthy();
        hold_managed_policies(&mut fake, &policies, listed);
        let rule = rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED;
        assert_outcome(&fake, rule, expected, &format!("{policies:?} {listed:?}")).await;
    }

    for (holder, passes) in UNJUDGED_HOLDERS {
        let mut fake = healthy();
        hold_unjudged_permission_set(&mut fake, holder);
        let expected = if passes { Passed } else { InsufficientEvidence };
        let rule = rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED;
        assert_outcome(&fake, rule, expected, holder.unwrap_or("nobody")).await;
    }

    for (key, rotates, expected) in [
        (
            ("SYMMETRIC_DEFAULT", "AWS_KMS", "Enabled"),
            Ok(true),
            Passed,
        ),
        (
            ("SYMMETRIC_DEFAULT", "AWS_KMS", "Enabled"),
            Ok(false),
            Failed,
        ),
        (
            ("SYMMETRIC_DEFAULT", "AWS_KMS", "Enabled"),
            Err(CallError::Denied),
            InsufficientEvidence,
        ),
        (
            ("SYMMETRIC_DEFAULT", "AWS_KMS", "Disabled"),
            Ok(false),
            NotApplicable,
        ),
        (("RSA_4096", "AWS_KMS", "Enabled"), Ok(false), NotApplicable),
        (
            ("SYMMETRIC_DEFAULT", "EXTERNAL", "Enabled"),
            Ok(false),
            NotApplicable,
        ),
        (
            ("NEW_SPEC", "AWS_KMS", "Enabled"),
            Ok(true),
            InsufficientEvidence,
        ),
        (
            ("SYMMETRIC_DEFAULT", "AWS_KMS", "Paused"),
            Ok(true),
            InsufficientEvidence,
        ),
    ] {
        let mut fake = healthy();
        for region in [EU, US] {
            fake.resources.insert(
                (PolicyResource::Key, region.to_owned(), None),
                page(vec![KEY.to_owned()]),
            );
            set_key(
                &mut fake,
                region,
                KEY,
                kms_key(key.0, key.1, key.2),
                rotates,
            );
        }
        assert_outcome(
            &fake,
            rules::KMS_KEY_ROTATION,
            expected,
            &format!("{key:?}"),
        )
        .await;
    }

    let owned = |owner: &str| Vpc {
        id: NETWORK.to_owned(),
        owner: Some(owner.to_owned()),
    };
    let interface = || page(vec!["eni-0123456789abcdef0".to_owned()]);
    let subnet_log = FlowLog {
        resource: Some("subnet-0123456789abcdef0".to_owned()),
        ..flow_log("ALL", Some("SUCCESS"))
    };
    let nameless = FlowLog {
        resource: None,
        ..flow_log("ALL", Some("SUCCESS"))
    };
    for (owner, logs, interfaces, expected) in [
        (
            ACCOUNT,
            page(vec![flow_log("REJECT", Some("SUCCESS"))]),
            interface(),
            Passed,
        ),
        (
            ACCOUNT,
            page(vec![flow_log("ACCEPT", Some("SUCCESS"))]),
            interface(),
            Failed,
        ),
        (
            ACCOUNT,
            page(vec![flow_log("ALL", Some("FAILED"))]),
            interface(),
            Failed,
        ),
        (
            ACCOUNT,
            page(vec![flow_log("ALL", None)]),
            interface(),
            InsufficientEvidence,
        ),
        (ACCOUNT, page(vec![subnet_log]), interface(), Failed),
        (
            ACCOUNT,
            page(vec![nameless]),
            interface(),
            InsufficientEvidence,
        ),
        (ACCOUNT, page(Vec::new()), interface(), Failed),
        (ACCOUNT, page(Vec::new()), page(Vec::new()), Passed),
        (
            ACCOUNT,
            page(Vec::new()),
            Err(CallError::Denied),
            InsufficientEvidence,
        ),
        (
            ACCOUNT,
            Err(CallError::Denied),
            interface(),
            InsufficientEvidence,
        ),
        ("444455556666", page(Vec::new()), interface(), Passed),
    ] {
        // The other Region keeps its working flow log.
        let mut fake = healthy();
        let label = format!("{owner}, {logs:?}, {interfaces:?}");
        fake.vpcs
            .insert((US.to_owned(), None), page(vec![owned(owner)]));
        fake.flow_logs.insert((US.to_owned(), None), logs);
        fake.vpc_interfaces
            .insert((US.to_owned(), NETWORK.to_owned(), None), interfaces);
        assert_outcome(&fake, rules::VPC_FLOW_LOGS, expected, &label).await;
    }

    let now = healthy().now_utc.timestamp();
    for (days, change, expected) in [
        (31, json!({}), Passed),
        (29, json!({}), Failed),
        (-1, json!({ "Status": "EXPIRED" }), Failed),
        (-1, json!({ "Status": "EXPIRED", "InUse": false }), Passed),
        (
            29,
            json!({ "InUse": false, "ExportOption": "ENABLED" }),
            Failed,
        ),
        (200, json!({ "Status": "REVOKED" }), Failed),
        (200, json!({ "Status": "NEW_STATUS" }), InsufficientEvidence),
        (200, json!({ "InUse": null }), InsufficientEvidence),
        (200, json!({ "NotAfter": null }), InsufficientEvidence),
    ] {
        // A certificate that only the listing of the Amazon N2 roots holds counts too.
        for roots in [CertificateRoots::Default, CertificateRoots::AmazonN2] {
            let mut fake = healthy();
            fake.certificates.insert(
                (US.to_owned(), CertificateRoots::Default, None),
                page(Vec::new()),
            );
            fake.certificates.insert(
                (US.to_owned(), roots, None),
                page(certificate(now + days * DAY, change.clone())),
            );
            let rule = rules::ACM_CERTIFICATES;
            assert_outcome(&fake, rule, expected, &format!("{days}, {change}")).await;
            let evaluation = evaluated(&fake, rule).await;
            assert_eq!(
                replay_eval(&fake, rule, evaluation, fake.now_utc).unwrap(),
                expected,
                "{days}, {change}"
            );
        }
    }

    // Without us-east-1 the result says that CloudFront's certificates were not read.
    for (regions, said) in [(vec![EU.to_owned()], true), (regions(), false)] {
        let evaluation = evaluated_in(&healthy(), rules::ACM_CERTIFICATES, &regions).await;
        let names_cloudfront = evaluation
            .facts
            .iter()
            .any(|fact| fact.detail.contains("CloudFront"));
        assert_eq!(names_cloudfront, said, "{regions:?}");
    }

    let whole = distribution_xml(true, [REDIRECT, "https-only"], WEB_ACL, "direct");
    for (body, https, waf) in [
        (
            distribution_xml(true, [REDIRECT, "allow-all"], "", "direct"),
            Failed,
            Failed,
        ),
        (
            distribution_xml(true, ["tls-only", "https-only"], WEB_ACL, "tenant-only"),
            InsufficientEvidence,
            InsufficientEvidence,
        ),
        (
            distribution_xml(false, ["allow-all", "allow-all"], "", "direct"),
            NotApplicable,
            NotApplicable,
        ),
        // A page that says there is more without saying where, or holds less than it says.
        (
            whole.replace("<IsTruncated>false", "<IsTruncated>true"),
            InsufficientEvidence,
            InsufficientEvidence,
        ),
        (
            whole.replacen("<Quantity>1", "<Quantity>2", 1),
            InsufficientEvidence,
            InsufficientEvidence,
        ),
        (
            whole.replace(&format!("<WebACLId>{WEB_ACL}</WebACLId>"), ""),
            Passed,
            InsufficientEvidence,
        ),
    ] {
        let mut fake = healthy();
        fake.distributions.insert(None, distributions(&body));
        assert_outcome(&fake, rules::CLOUDFRONT_HTTPS, https, &body).await;
        assert_outcome(&fake, rules::CLOUDFRONT_WAF, waf, &body).await;
    }

    for (metadata, expected) in [
        (MetadataService::Off, Passed),
        (MetadataService::TokensOptional, Failed),
        (MetadataService::Unread, InsufficientEvidence),
        (MetadataService::Terminated, NotApplicable),
    ] {
        let mut fake = healthy();
        for server in fake
            .ec2_instances
            .values_mut()
            .flatten()
            .flat_map(|page| &mut page.items)
        {
            // A stopped server counts like a running one.
            server.running = false;
            server.metadata = metadata;
        }
        assert_outcome(&fake, rules::EC2_IMDSV2, expected, &format!("{metadata:?}")).await;
    }

    let changed = |from: &str, to: &str| {
        assert!(HTTPS_POLICY.contains(from), "{from}");
        HTTPS_POLICY.replace(from, to)
    };
    for (policy, expected) in [
        (HTTPS_POLICY.to_owned(), Passed),
        (changed(r#""false""#, r#"["false"]"#), Passed),
        (
            changed(r#""*","Action""#, r#"{"AWS":"*"},"Action""#),
            Passed,
        ),
        (
            changed(
                r#"["arn:aws:s3:::BUCKET","arn:aws:s3:::BUCKET/*"]"#,
                r#""arn:aws:s3:::BUCKET*""#,
            ),
            Passed,
        ),
        (changed(r#""false""#, r#""true""#), Failed),
        (changed("Deny", "Allow"), Failed),
        (changed("s3:*", "s3:GetObject"), Failed),
        (changed(r#""arn:aws:s3:::BUCKET","#, ""), Failed),
        (changed("BUCKET/*", "BUCKET/private/*"), Failed),
        (changed("BUCKET", "another-bucket"), Failed),
        (
            changed(r#""*","Action""#, r#"{"AWS":"111122223333"},"Action""#),
            Failed,
        ),
        (
            changed(
                r#""Condition":{"#,
                r#""Condition":{"StringEquals":{"aws:PrincipalAccount":"111122223333"},"#,
            ),
            Failed,
        ),
        (
            changed(r#""Bool""#, r#""StringEquals""#),
            InsufficientEvidence,
        ),
        (
            changed(r#""Resource""#, r#""NotResource""#),
            InsufficientEvidence,
        ),
        // Plain HTTP carries no TLS version: only IfExists lets this condition match it.
        (
            changed(
                r#""Bool":{"aws:SecureTransport":"false"}"#,
                r#""NumericLessThanIfExists":{"s3:TlsVersion":"1.2"}"#,
            ),
            InsufficientEvidence,
        ),
        (
            changed(
                r#""Bool":{"aws:SecureTransport":"false"}"#,
                r#""NumericLessThan":{"s3:TlsVersion":"1.2"}"#,
            ),
            Failed,
        ),
        ("{}".to_owned(), InsufficientEvidence),
    ] {
        let mut fake = healthy();
        fake.s3_buckets.insert(
            None,
            page(vec![S3Bucket {
                name: FILES.to_owned(),
                region: Some(EU.to_owned()),
            }]),
        );
        set_policy(&mut fake, FILES, &policy);
        assert_outcome(&fake, rules::S3_HTTPS_ONLY, expected, &policy).await;
    }
    let mut fake = healthy();
    for policy in fake.s3_bucket_policy.values_mut() {
        *policy = Err(CallError::Denied);
    }
    let rule = rules::S3_HTTPS_ONLY;
    assert_outcome(&fake, rule, InsufficientEvidence, "denied").await;

    // A member leaves the one distribution out: the test has nothing left to judge, and the record
    // of the earlier failure names it as that distribution.
    let mut fake = healthy();
    fake.distributions.insert(
        None,
        distributions(&distribution_xml(true, [REDIRECT; 2], "", "direct")),
    );
    fake.left_out = Arc::new(LeftOut::new(vec![left_out::Resource {
        asset_id: 1,
        event_id: 1,
        account: ACCOUNT.to_owned(),
        service: "CloudFront".to_owned(),
        region: "global".to_owned(),
        id: SITE.to_owned(),
        name: "www.example.com".to_owned(),
    }]));
    let rule = rules::CLOUDFRONT_WAF;
    assert_outcome(&fake, rule, NotApplicable, "left out").await;
    let failed = [format!("cloudfront-distribution/global/{SITE}")];
    assert_eq!(fake.left_out.recorded(rule.id, &failed)[0].failed, failed);
}

/// A security group rule on a port with a prefix list as its source.
fn from_list(rule: &str, port: i32, list: &str) -> SecurityGroupRule {
    SecurityGroupRule {
        cidr_ipv4: None,
        prefix_list: Some(list.to_owned()),
        ..ingress(rule, port, port, "")
    }
}

/// Ranges that let everyone in, alone, together or through a prefix list, fail, and a list
/// nobody could read is named instead of passing.
pub(super) async fn open_ports_are_judged_by_every_range() {
    use Outcome::{Failed, InsufficientEvidence, Passed};

    const LIST: &str = "pl-0123456789abcdef0";
    let v6 = |rule: &str, port: i32, range: &str| SecurityGroupRule {
        cidr_ipv4: None,
        cidr_ipv6: Some(range.to_owned()),
        ..ingress(rule, port, port, "")
    };
    let v4 = |rule: &str, range: &str| ingress(rule, 22, 22, range);
    let denied = || Err(CallError::Denied);
    let entries = |ranges: &[&str]| page(ranges.iter().map(ToString::to_string).collect());
    let udp = SecurityGroupRule {
        protocol: "udp".to_owned(),
        ..v4("sgr-b", "128.0.0.0/1")
    };
    for (label, rules, list, expected, names) in [
        (
            "one",
            vec![v4("sgr-a", "0.0.0.0/0")],
            denied(),
            Failed,
            "sgr-a",
        ),
        (
            "halves",
            vec![v4("sgr-a", "0.0.0.0/1"), v4("sgr-b", "128.0.0.0/1")],
            denied(),
            Failed,
            "sgr-a, sgr-b",
        ),
        (
            "IPv6 halves",
            vec![v6("sgr-a", 22, "2000::/5"), v6("sgr-b", 22, "2800::/5")],
            denied(),
            Failed,
            "sgr-a, sgr-b",
        ),
        ("half", vec![v4("sgr-a", "0.0.0.0/1")], denied(), Passed, ""),
        (
            "TCP and UDP halves",
            vec![v4("sgr-a", "0.0.0.0/1"), udp],
            denied(),
            Passed,
            "",
        ),
        (
            "two families",
            vec![v4("sgr-a", "0.0.0.0/1"), v6("sgr-b", 22, "8000::/1")],
            denied(),
            Passed,
            "",
        ),
        (
            "all but one address",
            vec![
                v4("sgr-a", "0.0.0.0/1"),
                v4("sgr-b", "128.0.0.0/2"),
                v4("sgr-c", "192.0.0.1/32"),
            ],
            denied(),
            Passed,
            "",
        ),
        (
            "open list",
            vec![from_list("sgr-a", 22, LIST)],
            entries(&["10.0.0.0/8", "0.0.0.0/0"]),
            Failed,
            LIST,
        ),
        (
            "list and range",
            vec![from_list("sgr-a", 22, LIST), v4("sgr-b", "128.0.0.0/1")],
            entries(&["0.0.0.0/1"]),
            Failed,
            "sgr-a, sgr-b",
        ),
        (
            "every public IPv6 address",
            vec![v6("sgr-a", 22, "2000::/3")],
            denied(),
            Failed,
            "sgr-a",
        ),
        (
            "list without the private 10.0.0.0/8",
            vec![from_list("sgr-a", 22, LIST)],
            entries(&[
                "0.0.0.0/5",
                "8.0.0.0/7",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/1",
            ]),
            Failed,
            LIST,
        ),
        (
            "list without the public 8.0.0.0/8",
            vec![from_list("sgr-a", 22, LIST)],
            entries(&[
                "0.0.0.0/5",
                "9.0.0.0/8",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/1",
            ]),
            Passed,
            "",
        ),
        (
            "narrow list",
            vec![from_list("sgr-a", 22, LIST)],
            entries(&["203.0.113.0/24"]),
            Passed,
            "",
        ),
        (
            "refused list",
            vec![from_list("sgr-a", 22, LIST)],
            denied(),
            InsufficientEvidence,
            LIST,
        ),
        (
            "refused list beside an open rule",
            vec![from_list("sgr-a", 22, LIST), v4("sgr-b", "0.0.0.0/0")],
            denied(),
            Failed,
            LIST,
        ),
        (
            "refused list on another port",
            vec![from_list("sgr-a", 443, LIST)],
            denied(),
            Passed,
            "",
        ),
        (
            "unreadable entry",
            vec![from_list("sgr-a", 22, LIST)],
            entries(&["0.0.0.0"]),
            InsufficientEvidence,
            LIST,
        ),
    ] {
        let mut fake = healthy();
        fake.group_rules
            .insert((EU.to_owned(), None), page(rules.clone()));
        fake.prefix_lists
            .insert((LIST.to_owned(), None, None), list);
        fake.redshift_clusters.insert(
            (EU.to_owned(), None),
            page(vec![RedshiftCluster {
                port: Some(22),
                security_groups: Some(vec![WEB_GROUP.to_owned()]),
                ..super::storage::redshift_cluster("warehouse", Some(true))
            }]),
        );
        for rule in [
            rules::ADMIN_PORTS,
            rules::HIGH_RISK_PORTS,
            rules::REDSHIFT_PORT_NOT_OPEN,
        ] {
            assert_outcome(&fake, rule, expected, label).await;
            let evaluation = evaluated(&fake, rule).await;
            assert!(
                region_fact(&evaluation, EU).contains(names),
                "{}: {label}: {}",
                rule.id,
                region_fact(&evaluation, EU)
            );
        }
    }

    // A list is read to its last page, and the rules of all groups of a cluster apply together.
    let mut fake = healthy();
    let next = Some("next".to_owned());
    let other = "sg-0fedcba9876543210";
    let half = SecurityGroupRule {
        group_id: other.to_owned(),
        ..v4("sgr-b", "128.0.0.0/1")
    };
    fake.group_rules.insert(
        (EU.to_owned(), None),
        page(vec![from_list("sgr-a", 22, LIST), half]),
    );
    // Its entries change between the pages: only those of one version count.
    let first = Ok(Page {
        items: vec!["10.0.0.0/8".to_owned()],
        next: next.clone(),
    });
    for (version, token, answer) in [
        (None, None, first.clone()),
        (None, next.clone(), entries(&["10.0.0.0/8"])),
        (Some(3), None, first),
        (Some(3), next, entries(&["0.0.0.0/1"])),
    ] {
        fake.prefix_lists
            .insert((LIST.to_owned(), version, token), answer);
    }
    fake.redshift_clusters.insert(
        (EU.to_owned(), None),
        page(vec![RedshiftCluster {
            port: Some(22),
            security_groups: Some(vec![WEB_GROUP.to_owned(), other.to_owned()]),
            ..super::storage::redshift_cluster("warehouse", Some(true))
        }]),
    );
    let unread = InsufficientEvidence;
    assert_outcome(&fake, rules::ADMIN_PORTS, unread, "no version").await;
    fake.prefix_list_version = Ok(Some(3));
    assert_outcome(&fake, rules::ADMIN_PORTS, Passed, "two groups").await;
    let rule = rules::REDSHIFT_PORT_NOT_OPEN;
    assert_outcome(&fake, rule, Failed, "two groups").await;

    // What version 1 of the three tests recorded still verifies.
    let fake = healthy();
    let historical: Vec<RuleIdentity> = rules::permission_history()
        .filter(|rule| rule.id.contains("port") && rule.version.ends_with("@1"))
        .collect();
    assert_eq!(historical.len(), 3);
    for rule in historical {
        let evaluation = evaluated(&fake, rule).await;
        let expected = evaluation.outcome;
        assert_eq!(
            replay_eval(&fake, rule, evaluation, fake.now_utc).unwrap(),
            expected
        );
    }
}
