//! `aws-cloudfront-https-only` and `aws-cloudfront-waf-enabled`: the enabled CloudFront
//! distributions of the account. CloudFront is global, so the selected Regions do not matter.

use open_compliance_posture::web::answers_plain_http;
use tokio::time::Instant;

use super::{Evaluation, Failure, Gap, account_findings, by, fact, rds::counted};
use crate::{
    aws_connector::{
        rules,
        sdk::inventory::{CLOUDFRONT, GLOBAL},
        source::{CallError, Distribution, RegionalService, Source},
    },
    connector_contract::Outcome,
};

const DISTRIBUTIONS_CALL: &str = "CloudFront ListDistributions";

type Read = Result<RegionalService<Vec<Distribution>>, CallError>;

/// Reads every distribution once, for both tests, without the ones a member left out.
pub(crate) async fn read<S: Source>(source: &S, deadline: Instant) -> Read {
    let listed = by(
        deadline,
        super::critical::all_regional_service_pages(|token| source.distributions(token)),
    )
    .await?;
    Ok(match listed {
        RegionalService::NotAvailableInRegion => RegionalService::NotAvailableInRegion,
        RegionalService::Available(distributions) => {
            RegionalService::Available(source.left_out().keep(
                &[rules::CLOUDFRONT_HTTPS, rules::CLOUDFRONT_WAF],
                (CLOUDFRONT, GLOBAL),
                distributions,
                |distribution| &distribution.id,
            ))
        }
    })
}

/// What a test found out about one enabled distribution.
enum Found {
    Meets,
    Falls(String),
    Unproven(String),
    Unread(String),
}

/// Judges every enabled distribution. One that is disabled serves nobody.
fn judge(
    read: &Read,
    key: &str,
    label: &str,
    passes: &str,
    judge: impl Fn(&Distribution) -> Found,
) -> Evaluation {
    let none = |text: String| {
        Evaluation::account(
            Outcome::NotApplicable,
            vec![fact(key, label, text, DISTRIBUTIONS_CALL)],
        )
    };
    let distributions = match read {
        Err(error) => return Evaluation::unreadable(DISTRIBUTIONS_CALL, *error),
        Ok(RegionalService::NotAvailableInRegion) => {
            return none("CloudFront is not offered where this account is.".to_owned());
        }
        Ok(RegionalService::Available(distributions)) => distributions,
    };
    let (mut judged, mut disabled) = (0, 0);
    let (mut failures, mut unproven, mut gaps) = (Vec::new(), Vec::new(), Vec::new());
    for distribution in distributions {
        let name = format!(
            "{} ({})",
            distribution.id,
            distribution.alias.as_ref().unwrap_or(&distribution.domain)
        );
        let found = match distribution.enabled {
            Some(true) => judge(distribution),
            Some(false) => {
                disabled += 1;
                continue;
            }
            None => Found::Unread("whether it is enabled".to_owned()),
        };
        judged += 1;
        match found {
            Found::Meets => {}
            Found::Falls(why) => failures.push(Failure::of(
                format!("cloudfront-distribution/{GLOBAL}/{}", distribution.id),
                format!("CloudFront distribution {name}"),
                format!("{name}: {why}."),
            )),
            Found::Unproven(why) => unproven.push(format!("{name}: {why}.")),
            Found::Unread(what) => gaps.push(Gap::unreadable_for(
                DISTRIBUTIONS_CALL,
                format!("{DISTRIBUTIONS_CALL} did not report {what} for {name}."),
            )),
        }
    }
    let left_out = if disabled == 0 {
        String::new()
    } else {
        format!(" {} left out.", counted(disabled, "disabled distribution"))
    };
    if judged == 0 {
        return none(format!("No enabled distribution.{left_out}"));
    }
    account_findings(
        key,
        label,
        DISTRIBUTIONS_CALL,
        true,
        failures,
        unproven,
        gaps,
        format!(
            "{} read; each {passes}.{left_out}",
            counted(judged, "enabled distribution")
        ),
    )
}

pub(crate) fn https_only(read: &Read) -> Evaluation {
    judge(
        read,
        "cloudfront-https",
        "HTTPS on CloudFront distributions",
        "redirects or refuses plain HTTP",
        |distribution| {
            let mut open = Vec::new();
            let mut unread = Vec::new();
            for (path, policy) in &distribution.viewer_policies {
                match policy.as_deref().and_then(answers_plain_http) {
                    Some(false) => {}
                    Some(true) => open.push(path.as_str()),
                    None => unread.push(path.as_str()),
                }
            }
            if !open.is_empty() {
                Found::Falls(format!("answers over plain HTTP for {}", open.join(", ")))
            } else if !unread.is_empty() {
                Found::Unread(format!(
                    "a viewer protocol policy this test knows on {}",
                    unread.join(", ")
                ))
            } else {
                Found::Meets
            }
        },
    )
}

pub(crate) fn waf_enabled(read: &Read) -> Evaluation {
    judge(
        read,
        "cloudfront-waf",
        "Web application firewall on CloudFront distributions",
        "has an AWS WAF web ACL",
        |distribution| {
            match distribution.web_acl.as_deref() {
            None => Found::Unread("the web ACL".to_owned()),
            Some("") => Found::Falls("has no AWS WAF web ACL".to_owned()),
            Some(_) if distribution.multi_tenant => Found::Unproven(
                "has a web ACL, but serves tenants that may each turn it off, which this test does not read"
                    .to_owned(),
            ),
            Some(_) => Found::Meets,
        }
        },
    )
}
