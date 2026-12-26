//! The per-resource policy tests: every resource of one kind is listed, its policy is read, and
//! the shared reader ([`open_compliance_posture::resource_policy`]) says who it lets in.

use super::Failure;

use super::{Evaluation, Gap, RegionVerdict, all_pages, regional};
use crate::aws_connector::source::{CallError, PolicyRead, PolicyResource, Source};
pub(crate) use open_compliance_posture::resource_policy::{
    Exposure, Narrowing, ServiceKeys, Statement, Wildcards, exposure, global_exposure, limited_by,
    statements,
};

/// How one per-resource policy test names and judges what it reads.
pub(crate) struct PolicyTest {
    pub(crate) kind: PolicyResource,
    /// Names the test in each Region's evidence label.
    pub(crate) label: &'static str,
    /// The calls the evidence comes from.
    pub(crate) source: &'static str,
    /// The resource kind, singular and plural.
    pub(crate) noun: (&'static str, &'static str),
    /// How a listed identifier is named in evidence.
    pub(crate) name: fn(&str) -> String,
    /// What a readable policy shows.
    pub(crate) judge: fn(&[Statement]) -> Exposure,
}

fn plural(count: usize, noun: (&str, &str)) -> String {
    format!("{count} {}", if count == 1 { noun.0 } else { noun.1 })
}

/// Settles one Region from what each listed resource's policy shows, one sentence for each
/// resource that is open to everyone, that the test cannot judge, or that could not be read. A
/// failure stands next to a gap; a statement the test cannot judge is insufficient evidence
/// that names its condition keys; a read that failed is a gap that names the call and the
/// resource.
pub(crate) fn region_verdict(
    test: &PolicyTest,
    region: &str,
    reads: Vec<(String, PolicyRead)>,
) -> RegionVerdict {
    let noun = test.noun.0;
    let mut failures = Vec::new();
    let mut unproven = Vec::new();
    let mut gaps = Vec::new();
    let mut judged = 0;
    for (resource, read) in reads {
        let name = (test.name)(&resource);
        let document = match read {
            PolicyRead::OutOfScope => continue,
            PolicyRead::NoPolicy => {
                judged += 1;
                continue;
            }
            PolicyRead::Failed(call, error) => {
                gaps.push(Gap::call_for(call, &format!("{noun} {name}"), error));
                continue;
            }
            PolicyRead::Unreadable(call, what) => {
                gaps.push(Gap::unreadable_for(
                    call,
                    format!(
                        "{call} for {noun} {name} answered {what}, which this test cannot read."
                    ),
                ));
                continue;
            }
            PolicyRead::Policy(document) => document,
        };
        let Some(read) = statements(&document) else {
            gaps.push(Gap::unreadable_for(
                test.kind.policy_call(),
                format!(
                    "{} returned a policy for {noun} {name} that cannot be read.",
                    test.kind.policy_call()
                ),
            ));
            continue;
        };
        judged += 1;
        let found = (test.judge)(&read);
        if !found.public.is_empty() {
            failures.push(Failure::of(
                format!("{noun}/{region}/{resource}"),
                format!("{} ({region})", capitalized(&name)),
                format!(
                    "Open to everyone: {noun} {name} ({}).",
                    found.public.join("; ")
                ),
            ));
        }
        if !found.unjudged.is_empty() {
            unproven.push(format!(
                "Not judged: {noun} {name} ({}).",
                found.unjudged.join("; ")
            ));
        }
    }
    if failures.is_empty() && unproven.is_empty() && gaps.is_empty() && judged == 0 {
        return RegionVerdict::Empty(format!("No {} to judge in this Region.", test.noun.1));
    }
    if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
        return RegionVerdict::Pass(if judged == 0 {
            format!("No {} to judge in this Region.", test.noun.1)
        } else {
            format!(
                "Read {}; no policy allows everyone.",
                plural(judged, test.noun)
            )
        });
    }
    RegionVerdict::Findings {
        failures,
        unproven,
        read: true,
        gaps,
    }
}

/// Every selected Region's resources of one kind, listed to the last page.
pub(crate) type Listings = Vec<(String, Result<Vec<String>, CallError>)>;

/// Runs one per-resource policy test in every selected Region: lists the resources to the
/// last page, then reads each one's policy.
pub(crate) async fn resource_policies<S: Source>(
    source: &S,
    test: &PolicyTest,
    regions: &[String],
) -> Evaluation {
    let mut listings = Vec::new();
    for region in regions {
        let listed = all_pages(|token| source.policy_resources(test.kind, region, token)).await;
        listings.push((region.clone(), listed));
    }
    read_policies(source, test, &listings).await
}

/// Reads the policy of each resource of a listing already read, and settles each Region.
pub(crate) async fn read_policies<S: Source>(
    source: &S,
    test: &PolicyTest,
    listings: &Listings,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for (region, listed) in listings {
        let verdict = match listed {
            Err(error) => RegionVerdict::Unread(*error, test.kind.list_call().to_owned()),
            Ok(resources) => {
                let mut reads = Vec::new();
                for resource in resources {
                    let read = source.resource_policy(test.kind, region, resource).await;
                    reads.push((resource.clone(), read));
                }
                region_verdict(test, region, reads)
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(test.label, test.source, verdicts)
}

/// `text` with its first letter in capitals, for a name that starts a label.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}
