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

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    process::ExitCode,
};

use serde_json::Value;

use plan::Plan;
use report::{Line, Repaired, Report};
use source::Sources;
use verdict::{Finding, Since, Verdict};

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
    /// Whether only what this change brings makes the command fail.
    only_new: bool,
}

fn options<'a>(args: &[&'a str]) -> super::Result<Options<'a>> {
    let mut file = None;
    let mut options = Options {
        file: "",
        source: Path::new("."),
        frameworks: Vec::new(),
        strict: false,
        only_new: false,
    };
    let mut rest = args
        .strip_prefix(&["plan"])
        .ok_or("checkUsage")?
        .iter()
        .copied();
    while let Some(arg) = rest.next() {
        match arg {
            "--strict" => options.strict = true,
            "--only-new" => options.only_new = true,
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
    let asked = |finding: &Finding| !requirements[finding.rule].is_empty();
    let title = |rule: &str| titles[rule].as_str().unwrap_or(rule).to_owned();
    let findings: Vec<Finding> = rules::judge(&plan).into_iter().filter(asked).collect();
    let read: HashSet<usize> = findings.iter().map(|finding| finding.resource).collect();

    // The same tests on what runs before the change.
    let running = plan.before();
    let before: Vec<Finding> = rules::judge(&running).into_iter().filter(asked).collect();
    let before: HashMap<(&str, &str), &Finding> = before
        .iter()
        .map(|finding| {
            let address = running.resources[finding.resource].address;
            ((finding.rule, address), finding)
        })
        .collect();
    let mut lines: Vec<Line> = findings
        .into_iter()
        .map(|finding| {
            let resource = &plan.resources[finding.resource];
            let earlier = before
                .get(&(finding.rule, resource.address))
                .filter(|_| !resource.created);
            let mut changed = plan.changed(&finding.reads, resource);
            if let Some(earlier) = earlier {
                let before = plan.changed(&earlier.reads, resource);
                changed.own.extend(before.own);
                changed.others |= before.others;
            }
            let since = Since::of(&finding.seen, earlier.map(|one| &one.seen), &changed);
            let verdict = finding.seen.verdict();
            Line {
                rule: finding.rule,
                title: title(finding.rule),
                address: resource.address.to_owned(),
                place: sources.place(plan.root, resource),
                changes: resource.changes,
                verdict,
                since,
                // An open question beside a fault is as old as the fault, unless something changed.
                besides: if verdict == Verdict::Broken
                    && (since == Since::New || !changed.own.is_empty())
                {
                    finding.seen.unclear.clone()
                } else {
                    Vec::new()
                },
                requirements: requirements[finding.rule].clone(),
                reasons: match verdict {
                    Verdict::Broken => finding.seen.broken,
                    _ => finding.seen.unclear,
                },
            }
        })
        .collect();
    let mut repaired: Vec<Repaired> = before
        .iter()
        .filter(|((rule, address), finding)| {
            let mut here = lines
                .iter()
                .filter(|line| line.rule == *rule && line.address == *address)
                .peekable();
            let repaired = if here.peek().is_some() {
                here.all(|line| line.verdict == Verdict::InOrder)
            } else {
                // A test that no longer asks about a resource says nothing of a repair. And one
                // that is gone may only have got another address.
                !plan.resources.iter().any(|one| one.address == *address)
                    && !lines.iter().any(|line| {
                        line.rule == *rule
                            && line.since == Since::New
                            && line.verdict != Verdict::InOrder
                    })
            };
            finding.seen.verdict() == Verdict::Broken && repaired
        })
        .map(|((rule, address), _)| Repaired {
            rule: (*rule).to_owned(),
            title: title(rule),
            address: (*address).to_owned(),
        })
        .collect();
    repaired.sort_by(|a, b| (&a.address, &a.rule).cmp(&(&b.address, &b.rule)));
    lines.sort_by(|a, b| a.address.cmp(&b.address));
    let report = Report {
        only_new: options.only_new,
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
        repaired,
    };
    let failed = report.lines.iter().any(|line| {
        let counts = line.since == Since::New || !options.only_new;
        match line.verdict {
            Verdict::Broken => counts || options.strict && !line.besides.is_empty(),
            Verdict::Undecided => counts && options.strict,
            Verdict::InOrder => false,
        }
    });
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
