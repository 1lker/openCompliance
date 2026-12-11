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
mod tests {
    use super::*;

    #[test]
    fn elb_url_and_form_builders_encode_versions_bounds_and_markers() {
        assert_eq!(
            elb_url("ap-southeast-2").unwrap().as_str(),
            "https://elasticloadbalancing.ap-southeast-2.amazonaws.com/"
        );
        assert_eq!(
            elb_url("cn-north-1").unwrap().as_str(),
            "https://elasticloadbalancing.cn-north-1.amazonaws.com.cn/"
        );
        assert_eq!(elb_url("bad region"), Err(CallError::Unavailable));

        assert_eq!(
            build_describe_v2_load_balancers_form(ELB_PAGE_SIZE, None, Some("m+1/2==")),
            "Action=DescribeLoadBalancers&Version=2015-12-01&PageSize=400&Marker=m%2B1%2F2%3D%3D"
        );
        assert_eq!(
            build_describe_target_groups_form(
                Some(
                    "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/123"
                ),
                None,
                ELB_PAGE_SIZE,
                None
            ),
            "Action=DescribeTargetGroups&Version=2015-12-01&LoadBalancerArn=arn%3Aaws%3Aelasticloadbalancing%3Aus-east-1%3A111122223333%3Aloadbalancer%2Fapp%2Fweb%2F123&PageSize=400"
        );
        assert_eq!(
            build_describe_classic_load_balancers_form(ELB_PAGE_SIZE, Some("tok")),
            "Action=DescribeLoadBalancers&Version=2012-06-01&PageSize=400&Marker=tok"
        );
        for (region, partition) in [
            ("us-east-1", "aws"),
            ("cn-north-1", "aws-cn"),
            ("us-gov-west-1", "aws-us-gov"),
            ("us-iso-east-1", "aws-iso"),
            ("eusc-de-east-1", "aws-eusc"),
        ] {
            assert_eq!(
                probe_target_group_arn(region, "111122223333"),
                format!(
                    "arn:{partition}:elasticloadbalancing:{region}:111122223333:targetgroup/{PROBE_NAME}/0000000000000000"
                ),
                "{region}"
            );
        }
    }

    #[test]
    fn parse_v2_load_balancers_target_groups_and_target_health_xml() {
        let lbs_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<DescribeLoadBalancersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/">
  <DescribeLoadBalancersResult>
    <LoadBalancers>
      <member>
        <LoadBalancerArn>arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/public-alb/aaa</LoadBalancerArn>
        <LoadBalancerName>public-alb</LoadBalancerName>
        <Scheme>internet-facing</Scheme>
        <Type>application</Type>
        <AvailabilityZones>
          <member><ZoneName>us-east-1a</ZoneName></member>
        </AvailabilityZones>
      </member>
      <member>
        <LoadBalancerArn>arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/net/edge-nlb/bbb</LoadBalancerArn>
        <LoadBalancerName>edge-nlb</LoadBalancerName>
        <Scheme>internet-facing</Scheme>
        <Type>network</Type>
      </member>
      <member>
        <LoadBalancerArn>arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/private-alb/ccc</LoadBalancerArn>
        <LoadBalancerName>private-alb</LoadBalancerName>
        <Scheme>internal</Scheme>
        <Type>application</Type>
      </member>
    </LoadBalancers>
    <NextMarker>next-lb-page</NextMarker>
  </DescribeLoadBalancersResult>
</DescribeLoadBalancersResponse>"#;

        let lbs = parse_describe_v2_load_balancers_xml(lbs_xml).unwrap();
        assert_eq!(lbs.next.as_deref(), Some("next-lb-page"));
        assert_eq!(lbs.items.len(), 3);
        assert_eq!(lbs.items[0].name, "public-alb");
        assert_eq!(lbs.items[0].scheme.as_deref(), Some("internet-facing"));
        assert_eq!(lbs.items[0].lb_type.as_deref(), Some("application"));
        assert_eq!(lbs.items[1].lb_type.as_deref(), Some("network"));
        assert_eq!(lbs.items[2].scheme.as_deref(), Some("internal"));

        let tgs_xml = r#"<DescribeTargetGroupsResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/">
  <DescribeTargetGroupsResult>
    <TargetGroups>
      <member>
        <TargetGroupArn>arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/web-tg/111</TargetGroupArn>
        <TargetType>instance</TargetType>
        <LoadBalancerArns>
          <member>arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/public-alb/aaa</member>
        </LoadBalancerArns>
      </member>
      <member>
        <TargetGroupArn>arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/ip-tg/222</TargetGroupArn>
        <TargetType>ip</TargetType>
      </member>
    </TargetGroups>
  </DescribeTargetGroupsResult>
</DescribeTargetGroupsResponse>"#;
        let tgs = parse_describe_target_groups_xml(tgs_xml).unwrap();
        assert_eq!(tgs.next, None);
        assert_eq!(tgs.items.len(), 2);
        assert_eq!(tgs.items[0].target_type.as_deref(), Some("instance"));
        assert_eq!(tgs.items[1].target_type.as_deref(), Some("ip"));

        let health_xml = r#"<DescribeTargetHealthResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/">
  <DescribeTargetHealthResult>
    <TargetHealthDescriptions>
      <member>
        <Target><Id>i-0win123456789abcd</Id><Port>443</Port></Target>
        <TargetHealth><State>healthy</State></TargetHealth>
      </member>
      <member>
        <Target><Id>10.0.1.25</Id><Port>8080</Port></Target>
        <TargetHealth><State>unhealthy</State></TargetHealth>
      </member>
    </TargetHealthDescriptions>
  </DescribeTargetHealthResult>
</DescribeTargetHealthResponse>"#;
        let targets = parse_describe_target_health_xml(health_xml).unwrap();
        assert_eq!(
            targets,
            vec![
                ElbTarget {
                    id: "i-0win123456789abcd".to_owned(),
                },
                ElbTarget {
                    id: "10.0.1.25".to_owned(),
                },
            ]
        );

        for empty_xml in [
            r#"<DescribeTargetHealthResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"><DescribeTargetHealthResult><TargetHealthDescriptions/></DescribeTargetHealthResult></DescribeTargetHealthResponse>"#,
            r#"<DescribeTargetHealthResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"><DescribeTargetHealthResult><TargetHealthDescriptions></TargetHealthDescriptions></DescribeTargetHealthResult></DescribeTargetHealthResponse>"#,
        ] {
            assert_eq!(
                parse_describe_target_health_xml(empty_xml),
                Ok(Vec::new()),
                "empty target group must parse cleanly with zero targets"
            );
        }
    }

    #[test]
    fn parse_classic_load_balancers_xml_and_reject_malformed_payloads() {
        let clb_xml = r#"<DescribeLoadBalancersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2012-06-01/">
  <DescribeLoadBalancersResult>
    <LoadBalancerDescriptions>
      <member>
        <LoadBalancerName>legacy-web</LoadBalancerName>
        <Scheme>internet-facing</Scheme>
        <Instances>
          <member><InstanceId>i-0win123456789abcd</InstanceId></member>
          <member><InstanceId>i-0legacy0000000001</InstanceId></member>
        </Instances>
        <AvailabilityZones>
          <member>us-east-1a</member>
        </AvailabilityZones>
      </member>
      <member>
        <LoadBalancerName>legacy-internal</LoadBalancerName>
        <Scheme>internal</Scheme>
        <Instances/>
      </member>
    </LoadBalancerDescriptions>
    <NextMarker>clb-page-2</NextMarker>
  </DescribeLoadBalancersResult>
</DescribeLoadBalancersResponse>"#;
        let page = parse_describe_classic_load_balancers_xml(clb_xml).unwrap();
        assert_eq!(page.next.as_deref(), Some("clb-page-2"));
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].name, "legacy-web");
        assert_eq!(page.items[0].scheme.as_deref(), Some("internet-facing"));
        assert_eq!(
            page.items[0].instance_ids,
            vec![
                "i-0win123456789abcd".to_owned(),
                "i-0legacy0000000001".to_owned(),
            ]
        );
        assert_eq!(page.items[1].scheme.as_deref(), Some("internal"));
        assert!(page.items[1].instance_ids.is_empty());

        // Malformed / wrong root / truncated XML fails closed.
        assert_eq!(
            parse_describe_v2_load_balancers_xml("<Other/>"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_describe_target_groups_xml("<DescribeTargetGroupsResponse><unclosed"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_describe_target_health_xml(
                "<DescribeTargetHealthResponse><DescribeTargetHealthResult><TargetHealthDescriptions><member><Target/></member></TargetHealthDescriptions></DescribeTargetHealthResult></DescribeTargetHealthResponse>"
            ),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_describe_classic_load_balancers_xml(
                "<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancerDescriptions><member><Instances><member/></Instances></member></LoadBalancerDescriptions></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>"
            ),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn elb_probe_classification_accepts_only_documented_not_found_codes() {
        assert_eq!(
            classify_probe_result(
                Err(AwsHttpError {
                    status: 400,
                    code: Some("LoadBalancerNotFound".to_owned()),
                }),
                LOAD_BALANCER_NOT_FOUND
            ),
            Ok(())
        );
        assert_eq!(
            classify_probe_result(
                Err(AwsHttpError {
                    status: 400,
                    code: Some("TargetGroupNotFound".to_owned()),
                }),
                TARGET_GROUP_NOT_FOUND
            ),
            Ok(())
        );
        assert_eq!(
            classify_probe_result(
                Err(AwsHttpError {
                    status: 403,
                    code: Some("AccessDenied".to_owned()),
                }),
                LOAD_BALANCER_NOT_FOUND
            ),
            Err(CallError::Denied)
        );
        assert_eq!(
            classify_probe_result(
                Err(AwsHttpError {
                    status: 400,
                    code: Some("ExpiredToken".to_owned()),
                }),
                TARGET_GROUP_NOT_FOUND
            ),
            Err(CallError::Unavailable)
        );
    }
}
