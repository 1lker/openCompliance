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

/// What a cell says where nothing was collected or a framework was not active.
const NOT_COLLECTED: &str = "Not collected";
const NOT_ACTIVE: &str = "Not active";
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

/// The failed tests of the first and the last step something was collected in.
fn failed_change(tests: &[TestCounts]) -> (String, String) {
    let mut collected = tests.iter().filter(|counts| counts.collected);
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
            || NOT_ACTIVE.to_owned(),
            |figure| format!("{} of {}", figure.met, figure.applicable),
        )
}

fn content(trends: &Trends) -> String {
    let mut text = String::new();
    // Writing to a string never fails.
    let _ = write!(
        text,
        "## Tests\n\nA test counts by the worst result of its runs in each step. \"No result\" is a \
         test that ran before and not in that step. It is never counted as passed.\n\n\
         | Period | Failed | Insufficient evidence | Passed | No result |\n|---|---|---|---|---|\n"
    );
    for (step, tests) in trends.steps.iter().zip(&trends.tests) {
        let _ = writeln!(text, "| {} | {} |", span(trends.step, step), counts(tests));
    }
    if !trends.connectors.is_empty() {
        let _ = write!(
            text,
            "\n## Failed tests by connector\n\nThe first and the last step each connector was read \
             in, out of the tests that ran.\n\n| Connector | First | Last |\n|---|---|---|\n"
        );
        for connector in &trends.connectors {
            let (first, last) = failed_change(&connector.tests);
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
            let (first, last) = failed_change(&framework.tests);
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
