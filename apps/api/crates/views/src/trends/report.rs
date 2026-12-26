//! The Trends report as a PDF: every figure of the screen as tables, in the layout policies print
//! in.

use std::fmt::Write as _;

use axum::response::Response;
use chrono::NaiveDate;
use open_compliance_core::workspace_logo::StoredLogo;

use super::{FrameworkTrend, Span, Step, TestCounts, Trends, compared};
use crate::{
    AppError,
    connector_contract::health::provider_display_name,
    control_register::policies::pdf::{Report, report_response},
};

/// What a cell says where nothing was collected, and where a framework was not active or results
/// that counted then have been deleted.
const NOT_COLLECTED: &str = "Not collected";
const NOT_RECORDED: &str = "Not recorded";
const NO_RESULT: &str = "No result";
/// The note beside counts that miss a result deleted since.
const SOME_DELETED: &str = "Some results deleted";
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
    let note = if counts.results_deleted {
        SOME_DELETED
    } else {
        ""
    };
    if counts.collected {
        format!(
            "{} | {} | {} | {} | {note}",
            counts.failed, counts.insufficient_evidence, counts.passed, counts.no_result
        )
    } else {
        format!("{NOT_COLLECTED} | | | | {note}")
    }
}

/// The failed tests of a source at the first and the last of the steps the report compares: from
/// the first of them on in which one of its tests had run.
fn failed_change(compared: Option<(usize, usize)>, tests: &[TestCounts]) -> (String, String) {
    let failed = |counts: Option<&TestCounts>| match counts.map(TestCounts::with_result) {
        Some(tested) if tested > 0 => {
            format!("{} of {tested}", counts.map_or(0, |counts| counts.failed))
        }
        _ => NO_RESULT.to_owned(),
    };
    let Some((first, last)) = compared else {
        return (NOT_COLLECTED.to_owned(), NOT_COLLECTED.to_owned());
    };
    let start = tests
        .iter()
        .take(last + 1)
        .skip(first)
        .find(|counts| counts.with_result() > 0 && !counts.results_deleted);
    (failed(start), failed(tests.get(last)))
}

fn requirements(framework: &FrameworkTrend, index: usize) -> String {
    framework
        .requirements
        .get(index)
        .copied()
        .flatten()
        .map_or_else(
            || NOT_RECORDED.to_owned(),
            |figure| {
                let mut text = format!("{} of {}", figure.met, figure.applicable);
                for (count, words) in [
                    (figure.not_applicable, "not applicable"),
                    (figure.outside_level, "outside the level"),
                ] {
                    if count > 0 {
                        let _ = write!(text, ", {count} {words}");
                    }
                }
                text
            },
        )
}

fn content(trends: &Trends) -> String {
    let mut text = String::new();
    // Writing to a string never fails.
    let _ = write!(
        text,
        "## Tests\n\nEach test counts once in every period, by the worst of the latest results on \
         everything it checks, as they stood at the period's end. A failed or insufficient result \
         counts until a later run replaces it. A pass counts for 8 days, a custom test's for its \
         own reporting interval, and only while its source is connected and turned on. A test left \
         without either has no result, which is never counted as passed.\n\n\
         | Period | Failed | Insufficient evidence | Passed | No result | Note |\n|---|---|---|---|---|---|\n"
    );
    for (step, tests) in trends.steps.iter().zip(&trends.tests) {
        let _ = writeln!(text, "| {} | {} |", span(trends.step, step), counts(tests));
    }
    let compared = compared(&trends.tests);
    if !trends.connectors.is_empty() {
        let _ = write!(
            text,
            "\n## Failed tests by connector\n\nAt the end of the first and of the last period \
             with results, out of the tests that had one.\n\n| Connector | First | Last |\n|---|---|---|\n"
        );
        for connector in &trends.connectors {
            let (first, last) = failed_change(compared, &connector.tests);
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
            "\n## Failed tests by framework\n\nAt the end of the first and of the last period \
             with results, out of the tests that had one. One test can support several frameworks.\n\n\
             | Framework | First | Last |\n|---|---|---|\n"
        );
        for framework in tested {
            let (first, last) = failed_change(compared, &framework.tests);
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
    allow_missing_characters: bool,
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
         not on record, its days count as if the connector had stayed connected. The test \
         counts show the tests you follow today, and your choice of which tests count holds for past \
         days as it is set today."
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
        allow_missing_characters,
    )
    .await
}
