//! `oc check plan`: which framework requirements an infrastructure change would break, read from
//! the JSON of its plan. It needs no server and no token, sends nothing, and never runs
//! Terraform. An answer about code is no evidence about the running account.

mod hcl;
mod links;
mod plan;
mod report;
mod requirements;
mod rules;
mod source;
mod verdict;

use std::{collections::HashSet, path::Path, process::ExitCode};

use serde_json::Value;

use plan::Plan;
use report::{Line, Report};
use source::Sources;
use verdict::Verdict;

/// The largest plan read. A plan of a few thousand resources stays below it.
const MAX_PLAN_BYTES: u64 = 256 * 1024 * 1024;
/// The exit status when a requirement is broken, or when `--strict` was given and something
/// could not be decided.
const EXIT_BROKEN: u8 = 1;
/// The exit status when nothing could be checked: a job must not take that for a clean plan.
pub const EXIT_NOT_CHECKED: u8 = 2;

const TITLES_EN: &str = include_str!("../../web/src/i18n/en/test-titles.json");
const TITLES_TR: &str = include_str!("../../web/src/i18n/tr/test-titles.json");

struct Options<'a> {
    file: &'a str,
    source: &'a Path,
    frameworks: Vec<&'a str>,
    strict: bool,
}

fn options<'a>(args: &[&'a str]) -> super::Result<Options<'a>> {
    let mut file = None;
    let mut options = Options {
        file: "",
        source: Path::new("."),
        frameworks: Vec::new(),
        strict: false,
    };
    let mut rest = args
        .strip_prefix(&["plan"])
        .ok_or("checkUsage")?
        .iter()
        .copied();
    while let Some(arg) = rest.next() {
        match arg {
            "--strict" => options.strict = true,
            "--source" => options.source = Path::new(rest.next().ok_or("checkUsage")?),
            "--framework" => {
                let key = rest.next().ok_or("checkUsage")?;
                if !requirements::FRAMEWORKS
                    .iter()
                    .any(|(known, _)| *known == key)
                {
                    return Err("checkFramework");
                }
                if !requirements::supported(&rules::RULES, key) {
                    return Err("checkNoTest");
                }
                options.frameworks.push(key);
            }
            name if file.is_none() && (name == "-" || !name.starts_with('-')) => file = Some(name),
            _ => return Err("checkUsage"),
        }
    }
    options.file = file.ok_or("checkUsage")?;
    Ok(options)
}

/// Checks the plan the arguments name. Gives the text to print and the exit status.
pub fn run(
    args: &[&str],
    as_json: bool,
    turkish: bool,
    messages: &Value,
) -> super::Result<(String, ExitCode)> {
    let options = options(args)?;
    let document = super::input(options.file, MAX_PLAN_BYTES).map_err(|_| "checkNotPlan")?;
    let sources = Sources::new(options.source);
    let plan = Plan::read(&document, &sources)?;
    let requirements = requirements::of(&rules::RULES, &options.frameworks);
    let titles: Value = serde_json::from_str(if turkish { TITLES_TR } else { TITLES_EN })
        .expect("the test titles are JSON");
    let findings = rules::judge(&plan);
    let read: HashSet<usize> = findings
        .iter()
        .filter(|finding| !requirements[finding.rule].is_empty())
        .map(|finding| finding.resource)
        .collect();
    let mut lines: Vec<Line> = findings
        .into_iter()
        .filter(|finding| !requirements[finding.rule].is_empty())
        .map(|finding| {
            let resource = &plan.resources[finding.resource];
            Line {
                rule: finding.rule,
                title: titles[finding.rule]
                    .as_str()
                    .unwrap_or(finding.rule)
                    .to_owned(),
                address: resource.address.to_owned(),
                place: sources.place(plan.root, resource),
                changes: resource.changes,
                verdict: finding.seen.verdict(),
                requirements: requirements[finding.rule].clone(),
                reasons: match finding.seen.verdict() {
                    Verdict::Broken => finding.seen.broken,
                    _ => finding.seen.unclear,
                },
            }
        })
        .collect();
    lines.sort_by(|a, b| a.address.cmp(&b.address));
    let report = Report {
        left_out: requirements
            .values()
            .filter(|found| found.is_empty())
            .count(),
        resources: plan
            .resources
            .iter()
            .enumerate()
            // One that leaves the code counts only when a test has something to say about it.
            .filter(|(at, one)| !one.data && (!one.left_running || read.contains(at)))
            .count(),
        read: read.len(),
        states_complete: plan.states_complete,
        other_code: plan.other_code,
        every_framework: options.frameworks.is_empty(),
        lines,
    };
    let failed =
        report.count(Verdict::Broken) > 0 || options.strict && report.count(Verdict::Undecided) > 0;
    let text = if as_json {
        report.json(messages).to_string()
    } else {
        report.text(messages)
    };
    Ok((
        text,
        if failed {
            ExitCode::from(EXIT_BROKEN)
        } else {
            ExitCode::SUCCESS
        },
    ))
}
