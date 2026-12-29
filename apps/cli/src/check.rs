//! `oc check plan`: which framework requirements an infrastructure change would break, read from
//! the JSON of its plan. It needs no server and no token, sends nothing unless `--report` asks for
//! it, and never runs Terraform. An answer about code is no evidence about the running account.

mod fix;
mod github;
mod hcl;
mod identity;
mod links;
mod plan;
mod report;
mod requirements;
mod rules;
mod server;
mod settings;
mod source;
mod verdict;
mod written_policy;

use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write as _,
    path::Path,
    process::ExitCode,
};

use serde_json::Value;

use fix::Fix;
use identity::Identity;
use plan::Plan;
use report::{Excepted, Idle, Line, Repaired, Report};
use server::{Approved, PullRequest};
use settings::{Exception, Settings};
use source::Sources;
use verdict::{Finding, Since, Verdict};

/// The largest plan read. A plan of a few thousand resources stays below it.
const MAX_PLAN_BYTES: u64 = 256 * 1024 * 1024;
/// Longest name of a plan with `--report`, as the server takes it.
const PLAN_NAME_CHARS: usize = 64;
/// The exit status when a requirement is broken, or when `--strict` was given and something
/// could not be decided.
const EXIT_BROKEN: u8 = 1;
/// The exit status when nothing could be checked, or when the answer did not reach the server that
/// `--report` asks for: a job must not take that for a clean plan.
pub const EXIT_NOT_CHECKED: u8 = 2;

const TITLES_EN: &str = include_str!("../../web/src/i18n/en/test-titles.json");
const TITLES_TR: &str = include_str!("../../web/src/i18n/tr/test-titles.json");

/// Why nothing was checked: the key of its message, and what it is about.
pub struct Refused {
    key: &'static str,
    detail: String,
}

impl Refused {
    fn with(key: &'static str, detail: impl Into<String>) -> Self {
        Self {
            key,
            detail: detail.into(),
        }
    }

    pub fn text(&self, messages: &Value) -> String {
        let text = messages[self.key].as_str().unwrap_or(self.key);
        if self.detail.is_empty() {
            return text.to_owned();
        }
        report::printed(&format!("{text}\n{}", report::plain(&self.detail)))
    }
}

impl From<&'static str> for Refused {
    fn from(key: &'static str) -> Self {
        Self::with(key, "")
    }
}

struct Options<'a> {
    file: &'a str,
    source: &'a Path,
    settings: Option<&'a Path>,
    frameworks: Vec<&'a str>,
    strict: bool,
    /// Whether only what this change brings makes the command fail.
    only_new: bool,
    /// The file to add the summary of the job to, in Markdown.
    summary: Option<&'a Path>,
    sarif: Option<&'a Path>,
    /// Whether to print the workflow commands that annotate the code of a pull request.
    annotations: bool,
    /// Whether to read the limits and approved exceptions of a workspace.
    server: bool,
    /// Under which name to send the answer to that workspace, for the page of each test.
    report: Option<&'a str>,
}

fn options<'a>(args: &[&'a str]) -> Result<Options<'a>, Refused> {
    let mut file = None;
    let mut options = Options {
        file: "",
        source: Path::new("."),
        settings: None,
        frameworks: Vec::new(),
        strict: false,
        only_new: false,
        summary: None,
        sarif: None,
        annotations: false,
        server: false,
        report: None,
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
            "--settings" => options.settings = Some(Path::new(rest.next().ok_or("checkUsage")?)),
            "--summary" => options.summary = Some(Path::new(rest.next().ok_or("checkUsage")?)),
            "--sarif" => options.sarif = Some(Path::new(rest.next().ok_or("checkUsage")?)),
            "--annotations" => options.annotations = true,
            "--server" => options.server = true,
            "--report" => {
                let plan = rest.next().ok_or("checkUsage")?;
                let is_name = plan.trim() == plan
                    && (1..=PLAN_NAME_CHARS).contains(&plan.chars().count())
                    && !plan.chars().any(char::is_control);
                options.report = Some(plan).filter(|_| is_name);
                options.report.ok_or("checkPlanName")?;
            }
            "--framework" => {
                let key = rest.next().ok_or("checkUsage")?;
                settings::framework(key)?;
                options.frameworks.push(key);
            }
            name if file.is_none() && (name == "-" || !name.starts_with('-')) => file = Some(name),
            _ => return Err("checkUsage".into()),
        }
    }
    options.file = file.ok_or("checkUsage")?;
    Ok(options)
}

/// Checks the plan the arguments name. Gives the text to print and the exit status.
pub async fn run(
    args: &[&str],
    as_json: bool,
    turkish: bool,
    messages: &Value,
) -> Result<(String, ExitCode), Refused> {
    let options = options(args)?;
    if as_json && options.annotations {
        return Err("checkUsage".into());
    }
    let input =
        super::open_input(options.file).map_err(|_| Refused::with("checkNoPlan", options.file))?;
    let document = super::read_json(input, MAX_PLAN_BYTES).map_err(|_| "checkNotPlan")?;
    let sources = Sources::new(options.source);
    let plan = Plan::read(&document, &sources)?;
    let mut found = sources.named(settings::FILE_NAME);
    let file = match options.settings {
        Some(named) => Some(named.to_owned()),
        None => found.next(),
    };
    let mut settings = match &file {
        Some(file) if options.settings.is_none() && !sources.hold(file) => {
            return Err(Refused::with("checkSettings", sources.inside(file)));
        }
        Some(file) => Settings::read(file)?,
        None => Settings::default(),
    };
    // A new file near the plan must not switch off the one of the whole repository unnoticed.
    let unused = found.next().filter(|_| options.settings.is_none());
    if let (Some(file), Some(unused), false) = (&file, &unused, settings.root) {
        let files = format!("{}, {}", sources.inside(file), sources.inside(unused));
        return Err(Refused::with("checkTwoSettings", files));
    }
    let workspace = if options.server {
        Some(server::read().await?)
    } else {
        None
    };
    if let Some(workspace) = &workspace {
        settings.limits.meet(workspace.backup_days);
    }
    let approved = workspace.as_ref().map(|one| &one.exceptions[..]);
    let frameworks = if options.frameworks.is_empty() {
        settings.frameworks.iter().map(String::as_str).collect()
    } else {
        options.frameworks
    };
    let (strict, only_new) = (
        options.strict || settings.strict,
        options.only_new || settings.only_new,
    );
    let today = settings::today();
    let requirements = requirements::of(&rules::RULES, &frameworks);
    let titles: Value = serde_json::from_str(if turkish { TITLES_TR } else { TITLES_EN })
        .expect("the test titles are JSON");
    let asked = |finding: &Finding| !requirements[finding.rule].is_empty();
    let title = |rule: &str| titles[rule].as_str().unwrap_or(rule).to_owned();
    let findings: Vec<Finding> = rules::judge(&plan, &settings.limits)
        .into_iter()
        .filter(asked)
        .collect();
    let read: HashSet<usize> = findings.iter().map(|finding| finding.resource).collect();

    // The same tests on what runs before the change.
    let running = plan.before();
    let before: Vec<Finding> = rules::judge(&running, &settings.limits)
        .into_iter()
        .filter(asked)
        .collect();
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
            // Of several, the one that runs longest.
            let covers = |one: &&Exception| {
                verdict != Verdict::InOrder
                    && one.test == finding.rule
                    && one.resource == resource.address
            };
            let exception = settings.exceptions.iter().filter(covers);
            let in_file = exception.max_by_key(|one| one.ends());
            let running = approved.and_then(|_| Identity::of(resource, finding.rule));
            let covers = |one: &&Approved| {
                verdict != Verdict::InOrder
                    && one.test == finding.rule
                    && running.as_ref().is_some_and(|running| one.covers(running))
            };
            let on_server = approved.unwrap_or_default().iter().filter(covers);
            let on_server = on_server.max_by_key(|one| one.ends());
            // One that has ended in the file does not end what the workspace approved.
            let exception = match (in_file, on_server) {
                (Some(one), None) => Some(Excepted::new(one, today)),
                (Some(one), _) if !one.ended(today) => Some(Excepted::new(one, today)),
                (_, one) => one.map(Excepted::from),
            };
            Line {
                rule: finding.rule,
                title: title(finding.rule),
                address: resource.address.to_owned(),
                place: sources.place(plan.root, resource),
                changes: resource.changes,
                verdict,
                since,
                exception,
                // An open question beside a fault is as old as the fault, unless something changed.
                besides: if verdict == Verdict::Broken
                    && (since == Since::New || !changed.own.is_empty())
                {
                    finding.seen.unclear.clone()
                } else {
                    Vec::new()
                },
                requirements: requirements[finding.rule].clone(),
                fix: Fix::of(
                    resource,
                    &finding.seen.broken,
                    settings.limits.backup_days(),
                ),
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
    let idle = |one: &&Exception| {
        !requirements[&*one.test].is_empty()
            && !lines.iter().any(|line| {
                line.verdict != Verdict::InOrder
                    && line.rule == one.test
                    && line.address == one.resource
            })
    };
    let report = Report {
        only_new,
        strict,
        backup_days: settings.limits.backup_days(),
        server_exceptions: approved.map(<[_]>::len),
        frameworks: frameworks.iter().map(|key| (*key).to_owned()).collect(),
        idle_exceptions: settings
            .exceptions
            .iter()
            .filter(idle)
            .map(|one| Idle {
                test: one.test.clone(),
                address: one.resource.clone(),
                in_plan: plan.resources.iter().any(|it| it.address == one.resource),
            })
            .collect(),
        settings: file.map(|file| sources.inside(&file)),
        unused_settings: unused.map(|file| sources.inside(&file)),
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
        lines,
        repaired,
    };
    let texts = report::Texts::plain(messages);
    let failed = report.lines.iter().any(|line| report.fails(line));
    if let Some(file) = options.summary {
        // GitHub adds up what the steps of a job write there.
        let opened = OpenOptions::new().append(true).create(true).open(file);
        let summary = report.markdown(messages);
        opened
            .and_then(|mut opened| opened.write_all(summary.as_bytes()))
            .map_err(|_| Refused::with("checkOutput", file.display().to_string()))?;
    }
    if let Some(file) = options.sarif {
        fs::write(file, report.sarif(&texts).to_string())
            .map_err(|_| Refused::with("checkOutput", file.display().to_string()))?;
    }
    let pull_request = options.report.and_then(|_| PullRequest::of_job());
    let sent = match (options.report, &pull_request) {
        (Some(plan), Some(pull_request)) => {
            Some(server::send(pull_request, plan, &report.lines).await)
        }
        _ => None,
    };
    let note = match &sent {
        Some(Ok(true)) => Some(texts.text("checkSent")),
        Some(Ok(false)) => Some(texts.text("checkSentLater")),
        Some(Err(problem)) => Some(problem.text(messages)),
        // A job after the merge has nothing to say about a pull request.
        None => options.report.map(|_| texts.text("checkNoPullRequest")),
    };
    let mut text = if as_json {
        let mut answer = report.json(&texts);
        if options.report.is_some() {
            answer["sent"] = matches!(sent, Some(Ok(true))).into();
            answer["sendingNote"] = note.as_deref().into();
        }
        // The same text in JSON. A log would take the plain one for a command.
        answer.to_string().replace("##[", "##\\u005b")
    } else {
        report::printed(&report.text(&texts))
    };
    if let Some(note) = note.filter(|_| !as_json) {
        text = text + "\n" + &note;
    }
    if options.annotations {
        text = text + "\n" + &report.annotations(&texts);
    }
    Ok((
        text,
        if failed {
            ExitCode::from(EXIT_BROKEN)
        } else if matches!(sent, Some(Err(_))) {
            // The workspace would go on showing the answer about an earlier commit.
            ExitCode::from(EXIT_NOT_CHECKED)
        } else {
            ExitCode::SUCCESS
        },
    ))
}
