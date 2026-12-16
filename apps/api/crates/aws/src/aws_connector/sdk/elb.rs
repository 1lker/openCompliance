//! Live AWS SigV4 Query XML reads and permission probes for Elastic Load Balancing v2 (ALB / NLB,
//! API version `2015-12-01`) and Classic Load Balancers (API version `2012-06-01`):
//! - `elasticloadbalancing:DescribeLoadBalancers` (v2 and Classic v1)
//! - `elasticloadbalancing:DescribeTargetGroups` (v2)
//! - `elasticloadbalancing:DescribeTargetHealth` (v2)
//!
//! Uses only AWS documented pagination bounds (`PageSize` 1..=400) and standard retry mode
//! (3 attempts total with full jitter exponential backoff); throttling or unavailable responses
//! beyond the retry budget fail closed so callers emit `insufficient_evidence`, never pass.

use url::Url;

use super::{
    PROBE_NAME, Session,
    sigv4::{self, AwsHttpError},
    xml,
};
use crate::aws_connector::{
    collect::policy_match::aws_partition,
    source::{
        CallError, ClassicLoadBalancer, ElbTarget, ElbV2LoadBalancer, ElbV2TargetGroup, Page,
    },
};

/// Largest page size Elastic Load Balancing v2 (`DescribeLoadBalancers`, `DescribeTargetGroups`)
/// and Classic Load Balancer (`DescribeLoadBalancers`) document for `PageSize` (1 to 400).
///
/// Sources:
/// - https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeLoadBalancers.html
/// - https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeTargetGroups.html
/// - https://docs.aws.amazon.com/elasticloadbalancing/2012-06-01/APIReference/API_DescribeLoadBalancers.html
const ELB_PAGE_SIZE: u32 = 400;

/// Elastic Load Balancing v2 (ALB / NLB / GWLB) Query API version.
///
/// Source: https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/Welcome.html
const ELB_V2_API_VERSION: &str = "2015-12-01";

/// Elastic Load Balancing Classic (v1) Query API version.
///
/// Source: https://docs.aws.amazon.com/elasticloadbalancing/2012-06-01/APIReference/Welcome.html
const ELB_CLASSIC_API_VERSION: &str = "2012-06-01";

/// SigV4 service signing name shared by Elastic Load Balancing v1 and v2 endpoints.
const ELB_SERVICE: &str = "elasticloadbalancing";

/// Documented not-found error codes returned by ELB v2 permission probes when the synthetic probe
/// resource does not exist but the caller holds the permission.
///
/// Sources:
/// - https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeLoadBalancers.html
/// - https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeTargetGroups.html
/// - https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeTargetHealth.html
const LOAD_BALANCER_NOT_FOUND: &[&str] = &["LoadBalancerNotFound"];
const TARGET_GROUP_NOT_FOUND: &[&str] = &["TargetGroupNotFound"];

fn elb_url(region: &str) -> Result<Url, CallError> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://elasticloadbalancing.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn build_describe_v2_load_balancers_form(
    page_size: u32,
    names: Option<&[&str]>,
    marker: Option<&str>,
) -> String {
    let mut parts = vec![
        "Action=DescribeLoadBalancers".to_owned(),
        format!("Version={ELB_V2_API_VERSION}"),
    ];
    if let Some(names) = names {
        for (idx, name) in names.iter().enumerate() {
            parts.push(format!(
                "Names.member.{}={}",
                idx + 1,
                sigv4::aws_uri_encode(name, true)
            ));
        }
    } else {
        parts.push(format!("PageSize={page_size}"));
    }
    if let Some(token) = marker {
        parts.push(format!("Marker={}", sigv4::aws_uri_encode(token, true)));
    }
    parts.join("&")
}

fn build_describe_target_groups_form(
    load_balancer_arn: Option<&str>,
    names: Option<&[&str]>,
    page_size: u32,
    marker: Option<&str>,
) -> String {
    let mut parts = vec![
        "Action=DescribeTargetGroups".to_owned(),
        format!("Version={ELB_V2_API_VERSION}"),
    ];
    if let Some(arn) = load_balancer_arn {
        parts.push(format!(
            "LoadBalancerArn={}",
            sigv4::aws_uri_encode(arn, true)
        ));
    }
    if let Some(names) = names {
        for (idx, name) in names.iter().enumerate() {
            parts.push(format!(
                "Names.member.{}={}",
                idx + 1,
                sigv4::aws_uri_encode(name, true)
            ));
        }
    } else {
        parts.push(format!("PageSize={page_size}"));
    }
    if let Some(token) = marker {
        parts.push(format!("Marker={}", sigv4::aws_uri_encode(token, true)));
    }
    parts.join("&")
}

fn build_describe_target_health_form(target_group_arn: &str) -> String {
    format!(
        "Action=DescribeTargetHealth&Version={ELB_V2_API_VERSION}&TargetGroupArn={}",
        sigv4::aws_uri_encode(target_group_arn, true)
    )
}

fn build_describe_classic_load_balancers_form(page_size: u32, marker: Option<&str>) -> String {
    let mut parts = vec![
        "Action=DescribeLoadBalancers".to_owned(),
        format!("Version={ELB_CLASSIC_API_VERSION}"),
        format!("PageSize={page_size}"),
    ];
    if let Some(token) = marker {
        parts.push(format!("Marker={}", sigv4::aws_uri_encode(token, true)));
    }
    parts.join("&")
}

fn parse_describe_v2_load_balancers_xml(
    xml_body: &str,
) -> Result<Page<ElbV2LoadBalancer>, CallError> {
    let Some(response_inner) = xml::single_direct_child(xml_body, "DescribeLoadBalancersResponse")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let Some(result_inner) =
        xml::single_direct_child(response_inner, "DescribeLoadBalancersResult")
            .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };

    let next =
        xml::direct_raw_token(result_inner, "NextMarker").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::new();
    for list_xml in xml::direct_children(result_inner, "LoadBalancers")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(list_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(member_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            let arn = xml::direct_text(member_xml, "LoadBalancerArn")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            let name = xml::direct_text(member_xml, "LoadBalancerName")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            let scheme =
                xml::direct_text(member_xml, "Scheme").map_err(|()| CallError::Unavailable)?;
            let lb_type =
                xml::direct_text(member_xml, "Type").map_err(|()| CallError::Unavailable)?;
            items.push(ElbV2LoadBalancer {
                arn,
                name,
                scheme,
                lb_type,
            });
        }
    }

    Ok(Page { items, next })
}

fn parse_describe_target_groups_xml(xml_body: &str) -> Result<Page<ElbV2TargetGroup>, CallError> {
    let Some(response_inner) = xml::single_direct_child(xml_body, "DescribeTargetGroupsResponse")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let Some(result_inner) = xml::single_direct_child(response_inner, "DescribeTargetGroupsResult")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };

    let next =
        xml::direct_raw_token(result_inner, "NextMarker").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::new();
    for list_xml in xml::direct_children(result_inner, "TargetGroups")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(list_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(member_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            let arn = xml::direct_text(member_xml, "TargetGroupArn")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            let target_type =
                xml::direct_text(member_xml, "TargetType").map_err(|()| CallError::Unavailable)?;
            items.push(ElbV2TargetGroup { arn, target_type });
        }
    }

    Ok(Page { items, next })
}

fn parse_describe_target_health_xml(xml_body: &str) -> Result<Vec<ElbTarget>, CallError> {
    let Some(response_inner) = xml::single_direct_child(xml_body, "DescribeTargetHealthResponse")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let Some(result_inner) = xml::single_direct_child(response_inner, "DescribeTargetHealthResult")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Vec::new());
    };

    let mut targets = Vec::new();
    for list_xml in xml::direct_children(result_inner, "TargetHealthDescriptions")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(list_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(member_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            let Some(target_xml) = xml::single_direct_child(member_xml, "Target")
                .map_err(|()| CallError::Unavailable)?
            else {
                return Err(CallError::Unavailable);
            };
            let id = xml::direct_text(target_xml, "Id")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            targets.push(ElbTarget { id });
        }
    }

    Ok(targets)
}

fn parse_describe_classic_load_balancers_xml(
    xml_body: &str,
) -> Result<Page<ClassicLoadBalancer>, CallError> {
    let Some(response_inner) = xml::single_direct_child(xml_body, "DescribeLoadBalancersResponse")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let Some(result_inner) =
        xml::single_direct_child(response_inner, "DescribeLoadBalancersResult")
            .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };

    let next =
        xml::direct_raw_token(result_inner, "NextMarker").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::new();
    for list_xml in xml::direct_children(result_inner, "LoadBalancerDescriptions")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for member_opt in
            xml::direct_children(list_xml, "member").map_err(|()| CallError::Unavailable)?
        {
            let Some(member_xml) = member_opt else {
                return Err(CallError::Unavailable);
            };
            let name = xml::direct_text(member_xml, "LoadBalancerName")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            let scheme =
                xml::direct_text(member_xml, "Scheme").map_err(|()| CallError::Unavailable)?;
            let mut instance_ids = Vec::new();
            for instances_xml in xml::direct_children(member_xml, "Instances")
                .map_err(|()| CallError::Unavailable)?
                .into_iter()
                .flatten()
            {
                for inst_opt in xml::direct_children(instances_xml, "member")
                    .map_err(|()| CallError::Unavailable)?
                {
                    let Some(inst_xml) = inst_opt else {
                        return Err(CallError::Unavailable);
                    };
                    let id = xml::direct_text(inst_xml, "InstanceId")
                        .map_err(|()| CallError::Unavailable)?
                        .ok_or(CallError::Unavailable)?;
                    instance_ids.push(id);
                }
            }
            items.push(ClassicLoadBalancer {
                name,
                scheme,
                instance_ids,
            });
        }
    }

    Ok(Page { items, next })
}

/// Lists one page of ELBv2 load balancers (`elasticloadbalancing:DescribeLoadBalancers`,
/// `Version=2015-12-01`).
pub(super) async fn elb_v2_load_balancers(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<ElbV2LoadBalancer>, CallError> {
    let url = elb_url(region)?;
    let form = build_describe_v2_load_balancers_form(ELB_PAGE_SIZE, None, token.as_deref());
    let xml_body = sigv4::post_form_with_retry(session, &url, region, ELB_SERVICE, &form)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_v2_load_balancers_xml(&xml_body)
}

/// Lists one page of ELBv2 target groups attached to `load_balancer_arn`
/// (`elasticloadbalancing:DescribeTargetGroups`, `Version=2015-12-01`).
pub(super) async fn elb_v2_target_groups(
    session: &Session,
    region: &str,
    load_balancer_arn: &str,
    token: Option<String>,
) -> Result<Page<ElbV2TargetGroup>, CallError> {
    let url = elb_url(region)?;
    let form = build_describe_target_groups_form(
        Some(load_balancer_arn),
        None,
        ELB_PAGE_SIZE,
        token.as_deref(),
    );
    let xml_body = sigv4::post_form_with_retry(session, &url, region, ELB_SERVICE, &form)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_target_groups_xml(&xml_body)
}

/// Lists registered targets and health entries of `target_group_arn`
/// (`elasticloadbalancing:DescribeTargetHealth`, `Version=2015-12-01`).
pub(super) async fn elb_v2_target_health(
    session: &Session,
    region: &str,
    target_group_arn: &str,
) -> Result<Vec<ElbTarget>, CallError> {
    let url = elb_url(region)?;
    let form = build_describe_target_health_form(target_group_arn);
    let xml_body = sigv4::post_form_with_retry(session, &url, region, ELB_SERVICE, &form)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_target_health_xml(&xml_body)
}

/// Lists one page of Classic Load Balancers (`elasticloadbalancing:DescribeLoadBalancers`,
/// `Version=2012-06-01`).
pub(super) async fn classic_load_balancers(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<ClassicLoadBalancer>, CallError> {
    let url = elb_url(region)?;
    let form = build_describe_classic_load_balancers_form(ELB_PAGE_SIZE, token.as_deref());
    let xml_body = sigv4::post_form_with_retry(session, &url, region, ELB_SERVICE, &form)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_classic_load_balancers_xml(&xml_body)
}

fn classify_probe_result(
    answer: Result<String, AwsHttpError>,
    not_found: &[&str],
) -> Result<(), CallError> {
    match answer {
        Ok(_) => Ok(()),
        Err(err) => sigv4::http_granted_or_not_found(&err, not_found),
    }
}

/// Harmless permission probe for `elasticloadbalancing:DescribeLoadBalancers`.
pub(super) async fn probe_elb_load_balancers(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    let url = elb_url(region)?;
    let form = build_describe_v2_load_balancers_form(1, Some(&[PROBE_NAME]), None);
    let answer = sigv4::post_form_with_retry(session, &url, region, ELB_SERVICE, &form).await;
    classify_probe_result(answer, LOAD_BALANCER_NOT_FOUND)
}

/// Harmless permission probe for `elasticloadbalancing:DescribeTargetGroups`.
pub(super) async fn probe_elb_target_groups(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    let url = elb_url(region)?;
    let form = build_describe_target_groups_form(None, Some(&[PROBE_NAME]), 1, None);
    let answer = sigv4::post_form_with_retry(session, &url, region, ELB_SERVICE, &form).await;
    classify_probe_result(answer, TARGET_GROUP_NOT_FOUND)
}

fn probe_target_group_arn(region: &str, account: &str) -> String {
    let partition = aws_partition(region);
    format!(
        "arn:{partition}:elasticloadbalancing:{region}:{account}:targetgroup/{PROBE_NAME}/0000000000000000"
    )
}

/// Harmless permission probe for `elasticloadbalancing:DescribeTargetHealth`.
pub(super) async fn probe_elb_target_health(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    let url = elb_url(region)?;
    let probe_arn = probe_target_group_arn(region, session.account());
    let form = build_describe_target_health_form(&probe_arn);
    let answer = sigv4::post_form_with_retry(session, &url, region, ELB_SERVICE, &form).await;
    classify_probe_result(answer, TARGET_GROUP_NOT_FOUND)
}

#[cfg(test)]
mod tests {}
