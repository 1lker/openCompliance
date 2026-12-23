//! The Trends report as a PDF: every figure of the screen as tables, in the layout policies print
//! in.

use std::fmt::Write as _;

use axum::response::Response;
use chrono::NaiveDate;
use open_compliance_core::workspace_logo::StoredLogo;

use super::{FrameworkTrend, Span, Step, TestCounts, Trends};
use crate::{
    AppError,
    connector_contract::health::provider_display_name,
    control_register::policies::pdf::{Report, report_response},
};

/// What a cell says where nothing was collected, and where a framework was not active or results
/// that counted then have been deleted.
const NOT_COLLECTED: &str = "Not collected";
const NOT_RECORDED: &str = "Not recorded";
/// The name of the row of the workspace's custom tests.
const CUSTOM_TESTS: &str = "Custom tests";
const TITLE: &str = "Trends report";

fn day(date: NaiveDate) -> String {
    date.format("%-d %b %Y").to_string()
}

fn span(step: Step, span: &Span) -> String {
    match step {
        Step::Day => day(span.to),
        Step::Week | Step::Month if span.from == span.to => day(span.to),
        Step::Week | Step::Month => format!("{} to {}", day(span.from), day(span.to)),
    }
}

/// A name as plain text in a Markdown table cell: every punctuation mark is escaped, so a
/// framework an operator named cannot add markup or cells.
fn cell(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            plain.push(' ');
            continue;
        }
        if character.is_ascii_punctuation() {
            plain.push('\\');
        }
        plain.push(character);
    }
    plain
}

fn counts(counts: &TestCounts) -> String {
    if counts.collected {
        format!(
            "{} | {} | {} | {}",
            counts.failed, counts.insufficient_evidence, counts.passed, counts.no_result
        )
    } else {
        format!("{NOT_COLLECTED} | | | {}", counts.no_result)
    }
}

/// The failed tests of the first and the last whole step something was collected in; of any step
/// while no whole one has results.
fn failed_change(steps: &[Span], tests: &[TestCounts]) -> (String, String) {
    let is_whole = steps
        .iter()
        .zip(tests)
        .any(|(step, counts)| step.whole && counts.collected);
    let mut collected = steps
        .iter()
        .zip(tests)
        .filter(|(step, counts)| counts.collected && (step.whole || !is_whole))
        .map(|(_, counts)| counts);
    let first = collected.next();
    let last = collected.next_back().or(first);
    let failed = |counts: Option<&TestCounts>| {
        counts.map_or_else(
            || NOT_COLLECTED.to_owned(),
            |counts| {
                let ran = counts.failed + counts.insufficient_evidence + counts.passed;
                format!("{} of {ran}", counts.failed)
            },
        )
    };
    (failed(first), failed(last))
}

fn requirements(framework: &FrameworkTrend, index: usize) -> String {
    framework
        .requirements
        .get(index)
        .copied()
        .flatten()
        .map_or_else(
            || NOT_RECORDED.to_owned(),
            |figure| format!("{} of {}", figure.met, figure.applicable),
        )
}

fn content(trends: &Trends) -> String {
    let mut text = String::new();
    // Writing to a string never fails.
    let _ = write!(
        text,
        "## Tests\n\nA test that ran in a step counts once, by the worst of the latest results on \
         everything it checks. \"No result\" is a test that ran before and not in that step, or \
         whose pass no longer counted at its end: the source was disconnected or turned off, or \
         the pass was older than 8 days. It is never counted as passed.\n\n\
         | Period | Failed | Insufficient evidence | Passed | No result |\n|---|---|---|---|---|\n"
    );
    for (step, tests) in trends.steps.iter().zip(&trends.tests) {
        let _ = writeln!(text, "| {} | {} |", span(trends.step, step), counts(tests));
    }
    if !trends.connectors.is_empty() {
        let _ = write!(
            text,
            "\n## Failed tests by connector\n\nThe first and the last complete step each connector \
             was read in, out of the tests that ran.\n\n| Connector | First | Last |\n|---|---|---|\n"
        );
        for connector in &trends.connectors {
            let (first, last) = failed_change(&trends.steps, &connector.tests);
            let name = connector
                .provider
                .map_or(CUSTOM_TESTS, provider_display_name);
            let _ = writeln!(text, "| {} | {first} | {last} |", cell(name));
        }
    }
    let tested: Vec<&FrameworkTrend> = trends
        .frameworks
        .iter()
        .filter(|framework| !framework.tests.is_empty())
        .collect();
    if !tested.is_empty() {
        let _ = write!(
            text,
            "\n## Failed tests by framework\n\nOne test can support several frameworks.\n\n\
             | Framework | First | Last |\n|---|---|---|\n"
        );
        for framework in tested {
            let (first, last) = failed_change(&trends.steps, &framework.tests);
            let _ = writeln!(text, "| {} | {first} | {last} |", cell(&framework.name));
        }
    }
    for framework in &trends.frameworks {
        let _ = write!(
            text,
            "\n## Requirements met: {}\n\nEdition {}. Active since {}. Each figure is judged on the \
             last day of its step.\n\n| Period | Requirements met |\n|---|---|\n",
            cell(&framework.name),
            cell(&framework.edition),
            day(framework.active_since),
        );
        for (index, step) in trends.steps.iter().enumerate() {
            let _ = writeln!(
                text,
                "| {} | {} |",
                span(trends.step, step),
                requirements(framework, index)
            );
        }
    }
    text
}

pub(super) async fn respond(
    trends: &Trends,
    logo: Option<StoredLogo>,
) -> Result<Response, AppError> {
    let mut facts = vec![(
        "Period",
        format!("{} to {} (UTC)", day(trends.from), day(trends.to)),
    )];
    if let Some(first) = trends.first_result_on {
        facts.push(("First recorded result", day(first)));
    }
    facts.push((
        "Limits",
        "A period has no requirements met on record where a result it counted has been deleted \
         under your retention rules. Deleted evidence documents and attached results count in no \
         period, so earlier figures can be lower than they were. If an old disconnection is \
         not on record, its days count as if the connector had stayed connected. Every period \
         counts the tests you follow today."
            .to_owned(),
    ));
    facts.push((
        "Source",
        "Results and records as they were recorded. This report gives no audit opinion.".to_owned(),
    ));
    report_response(
        Report {
            title: TITLE.to_owned(),
            facts,
            content: content(trends),
            footer: format!("{TITLE}, {} to {}", day(trends.from), day(trends.to)),
        },
        &format!("trends-{}-{}.pdf", trends.from, trends.to),
        logo,
    )
    .await
}
