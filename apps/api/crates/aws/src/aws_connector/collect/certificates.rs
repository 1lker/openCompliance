//! `aws-acm-certificates-not-expiring`: how long the ACM certificates in use stay valid, per
//! selected Region.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use tokio::time::Instant;

use super::{
    Evaluation, Failure, Gap, RegionVerdict, all_pages, by, empty_as, fact,
    policy_match::{COMMERCIAL_PARTITION, aws_partition},
    rds::counted,
    regional,
};
use crate::{
    aws_connector::{
        essential_eight_settings::to_judged_value,
        posture_settings::{Certificates, expires_too_soon, min_certificate_days},
        source::{CallError, Certificate, CertificateRoots, Source},
    },
    connector_contract::CoverageState,
    test_settings::Settings,
};

const CERTIFICATES_CALL: &str = "ACM ListCertificates";
/// The Region CloudFront takes its ACM certificates from.
/// https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html
const CLOUDFRONT_REGION: &str = "us-east-1";

/// The certificates of every selected Region, in the order of the Regions.
pub(crate) struct Reads(Vec<(String, Result<Vec<Certificate>, CallError>)>);

pub(crate) async fn read<S: Source>(source: &S, regions: &[String], deadline: Instant) -> Reads {
    let mut read = Vec::with_capacity(regions.len());
    for region in regions {
        read.push((region.clone(), by(deadline, listed(source, region)).await));
    }
    Reads(read)
}

async fn listed<S: Source>(source: &S, region: &str) -> Result<Vec<Certificate>, CallError> {
    let mut found: Vec<Certificate> = Vec::new();
    let mut seen = HashSet::new();
    for roots in [CertificateRoots::Default, CertificateRoots::AmazonN2] {
        let page = all_pages(|token| source.certificates(region, roots, token)).await?;
        found.extend(
            page.into_iter()
                .filter(|certificate| seen.insert(certificate.arn.clone())),
        );
    }
    Ok(found)
}

pub(crate) fn not_expiring(reads: &Reads, settings: &Settings, now: DateTime<Utc>) -> Evaluation {
    // The setting has a default, so it is never unset; without it nothing could pass.
    let least = min_certificate_days(settings).unwrap_or(i64::from(u16::MAX));
    let mut facts = Certificates::default();
    let mut verdicts = Vec::with_capacity(reads.0.len());
    for (region, certificates) in &reads.0 {
        let verdict = match certificates {
            Err(error) => RegionVerdict::Unread(*error, CERTIFICATES_CALL.to_owned()),
            Ok(certificates) => region_verdict(region, certificates, least, now, &mut facts),
        };
        verdicts.push((region.clone(), verdict));
    }
    let mut evaluation = regional(
        "ACM certificates in use",
        "AWS Certificate Manager ListCertificates",
        verdicts,
    );
    if let Some((first, _)) = reads.0.first()
        && aws_partition(first) == COMMERCIAL_PARTITION
        && !reads
            .0
            .iter()
            .any(|(region, _)| region == CLOUDFRONT_REGION)
    {
        evaluation.facts.push(fact(
            "cloudfront-certificates",
            "Certificates of CloudFront",
            format!("Not read: CloudFront takes its certificates from {CLOUDFRONT_REGION}, which is not a selected Region."),
            "Selected Regions",
        ));
    }
    // Without a selected Region nothing was read, which is no proof that there is no certificate.
    facts.read_incomplete =
        reads.0.is_empty() || evaluation.coverage.state() != CoverageState::Complete;
    evaluation.with_judging(settings.clone(), to_judged_value(facts))
}

fn region_verdict(
    region: &str,
    certificates: &[Certificate],
    least: i64,
    now: DateTime<Utc>,
    facts: &mut Certificates,
) -> RegionVerdict {
    let (mut judged, mut unused) = (0, 0);
    let mut failures = Vec::new();
    let mut gaps = Vec::new();
    for certificate in certificates {
        // The last part of the ARN is the certificate's ID.
        let id = certificate
            .arn
            .rsplit('/')
            .next()
            .unwrap_or(&certificate.arn);
        let name = format!(
            "{} ({id})",
            certificate.domain.as_deref().unwrap_or("no domain name")
        );
        let mut unread = |what: String| {
            gaps.push(Gap::unreadable_for(
                CERTIFICATES_CALL,
                format!("{CERTIFICATES_CALL} {what}: {name}."),
            ));
        };
        match certificate.in_use {
            _ if certificate.exportable => {}
            Some(true) => {}
            Some(false) => {
                unused += 1;
                continue;
            }
            None => {
                unread("did not say whether a certificate is in use".to_owned());
                continue;
            }
        }
        let fail = |text: String| {
            Failure::of(
                &certificate.arn,
                format!("Certificate {name}, {region}"),
                text,
            )
        };
        match certificate.status.as_deref() {
            Some("ISSUED" | "EXPIRED") => {}
            Some("REVOKED") => {
                judged += 1;
                facts.revoked += 1;
                failures.push(fail(format!("Revoked: {name}.")));
                continue;
            }
            // Never issued, so nothing presents it.
            Some("PENDING_VALIDATION" | "VALIDATION_TIMED_OUT" | "FAILED")
                if certificate.in_use != Some(true) =>
            {
                unused += 1;
                continue;
            }
            Some(status) => {
                unread(format!(
                    "reported a status this test cannot judge, {status}"
                ));
                continue;
            }
            None => {
                unread("did not report the status of a certificate".to_owned());
                continue;
            }
        }
        let Some(not_after) = certificate.not_after else {
            unread("did not say when a certificate expires".to_owned());
            continue;
        };
        judged += 1;
        facts.dated += 1;
        facts.earliest_expiry = Some(
            facts
                .earliest_expiry
                .map_or(not_after, |earliest| earliest.min(not_after)),
        );
        if expires_too_soon(not_after, least, now) {
            let verb = if not_after <= now {
                "Expired"
            } else {
                "Expires"
            };
            failures.push(fail(format!(
                "{verb} on {}: {name}.",
                not_after.format("%-d %B %Y")
            )));
        }
    }
    let left_out = if unused == 0 {
        String::new()
    } else {
        format!(" {} not in use left out.", counted(unused, "certificate"))
    };
    empty_as(
        super::critical::findings_verdict(
            failures,
            Vec::new(),
            gaps,
            true,
            format!(
                "{} read; each stays valid for at least {}.{left_out}",
                counted(judged, "certificate"),
                counted(usize::try_from(least).unwrap_or_default(), "day")
            ),
        ),
        judged == 0,
        format!("No certificate in use.{left_out}"),
    )
}
