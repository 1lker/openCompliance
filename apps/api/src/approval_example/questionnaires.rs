//! The approval example's security questionnaire: an Excel file from an invented customer, part way
//! through being answered. Some answers are approved, one is a draft, two are suggested from the
//! answer library, and the rest are open, so the page shows every state and the file
//! can be given back with what is approved. Uploaded and answered through the product's own
//! routes. Needs private document storage, which keeps the customer's file.

use std::{collections::HashMap, error::Error, io};

use axum::{Router, http::Method};
use base64::Engine;
use chrono::{Days, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, request, send, string},
    roster,
};

/// The customer's file: an instructions sheet, and fourteen questions with an answer and a comment
/// column. Ten of them take their answer from a list.
const FILE: &[u8] = include_bytes!("../../approval-example-questionnaire.xlsx");
const REQUEST: &str = "example-security-questionnaire";
/// The customer asks for the file back three weeks after the example gains it.
const DUE_IN_DAYS: u64 = 21;

/// Entries of the answer library: the key of the request that adds each, its question and answer.
const LIBRARY: [(&str, &str, &str); 6] = [
    (
        "change-review",
        "Is every change reviewed by a second person before it reaches production?",
        "Every change reaches the main branch through a pull request with automated checks. The \
         rules ask for a maintainer's approval, but the repository administrator can merge without \
         one, so not every change gets a second review.",
    ),
    (
        "code-scanning",
        "Do you scan code and dependencies for known vulnerabilities?",
        "Every pull request runs a secret scan and a dependency review. Code is scanned when it \
         reaches the main branch, and earlier for changes from outside contributors. Dependencies \
         and the published image are checked every day.",
    ),
    (
        "vulnerability-reports",
        "How can someone report a security vulnerability?",
        "Report it privately through the Security tab of the GitHub repository. We acknowledge a \
         report within three working days.",
    ),
    (
        "subprocessors",
        "Do you keep a list of subprocessors?",
        "The vendor register lists the providers we use and what each one is used for.",
    ),
    (
        "security-policy",
        "Do you have an information security policy that management has approved?",
        "Partially. The security policy for vulnerability reports and the code review policy are \
         published. The wider information security policy is still a draft.",
    ),
    (
        "incident-plan",
        "Do you have an incident response plan?",
        "Yes. The incident response policy is in force. It sets the roles, the severities and who \
         to tell.",
    ),
];

enum Text {
    Own(&'static str),
    /// The library entry with this key.
    Library(&'static str),
}

/// The questions the operator has worked on, by their place in the file: the choice, the text and
/// whether it is approved.
const ANSWERS: [(i64, Option<&str>, Text, bool); 8] = [
    (
        2,
        None,
        Text::Own(
            "The project's two maintainers share this role. One of them owns the compliance \
             program.",
        ),
        true,
    ),
    (
        5,
        Some("Partially"),
        Text::Own("The review is planned every quarter. The current one is overdue."),
        false,
    ),
    (
        6,
        None,
        Text::Own(
            "We have no written deadline yet: the access control policy is still a draft. Access \
             reviews check who still has access.",
        ),
        true,
    ),
    (7, Some("Partially"), Text::Library("change-review"), true),
    (8, Some("Yes"), Text::Library("code-scanning"), true),
    (10, None, Text::Library("vulnerability-reports"), true),
    (12, Some("Yes"), Text::Library("subprocessors"), true),
    (
        13,
        Some("Yes"),
        Text::Own(
            "Every week an automated test restores a backup onto a new server and checks that the \
             records and documents are there.",
        ),
        true,
    ),
];

/// The questionnaire is complete once a person has worked on its last answer. A later change to
/// that answer, or clearing it, keeps the mark.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM security_questionnaires questionnaire
             JOIN security_questionnaire_questions question
               ON (question.workspace_id, question.questionnaire_id)
                = (questionnaire.workspace_id, questionnaire.id)
             WHERE questionnaire.workspace_id = $1 AND questionnaire.created_by_member_id = $2
               AND questionnaire.request_id = $3 AND question.position = $4
               AND question.updated_by_member_id IS NOT NULL)",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(REQUEST)
    .bind(ANSWERS[ANSWERS.len() - 1].0)
    .fetch_one(pool)
    .await
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    let mut entries = HashMap::new();
    for (key, question, answer) in LIBRARY {
        let added = send(
            app,
            operator,
            "/api/questionnaire-answers",
            body(json!({
                "requestId": format!("{REQUEST}-{key}"), "question": question, "answer": answer,
            })),
        )
        .await?;
        entries.insert(key, string(&added["answer"], "id")?.to_owned());
    }

    let questionnaire = upload(app, pool, operator).await?;
    let path = format!("/api/security-questionnaires/{questionnaire}");
    let mut detail = send(
        app,
        operator,
        &format!("{path}/suggestions"),
        body(json!({})),
    )
    .await?;
    for (position, choice, text, approved) in ANSWERS {
        let question = detail["questions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|question| question["position"] == position)
            .ok_or_else(|| io::Error::other("the example questionnaire lacks a question"))?;
        // An answer from an interrupted start.
        if question["state"] == "approved" || question["state"] == "drafted" {
            continue;
        }
        let mut answer = body(json!({
            "revision": question["revision"], "choice": choice, "approved": approved,
        }));
        match text {
            Text::Own(text) => {
                answer["answer"] = json!(text);
                answer["clearSource"] = json!(true);
            }
            Text::Library(key) => answer["libraryAnswerId"] = json!(entries[key]),
        }
        detail = request(
            app,
            operator,
            Method::PUT,
            &format!("{path}/questions/{position}"),
            Some(answer),
        )
        .await?;
    }
    Ok(())
}

/// The questionnaire's ID, uploading the file unless an interrupted start already did: a repeated
/// upload on a later day would name another due date.
async fn upload(app: &Router, pool: &PgPool, operator: &Actor) -> Result<String, Box<dyn Error>> {
    let earlier: Option<String> = sqlx::query_scalar(
        "SELECT id::text FROM security_questionnaires
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(WORKSPACE)
    .bind(operator.member_id)
    .bind(REQUEST)
    .fetch_optional(pool)
    .await?;
    if let Some(id) = earlier {
        return Ok(id);
    }
    let uploaded = send(
        app,
        operator,
        "/api/security-questionnaires",
        body(json!({
            "requestId": REQUEST,
            "title": "Supplier security review",
            "requester": "Fernhollow Insurance (example)",
            "dueOn": Utc::now().date_naive().checked_add_days(Days::new(DUE_IN_DAYS)),
            "file": base64::engine::general_purpose::STANDARD.encode(FILE),
            "fileName": "fernhollow-supplier-security-review.xlsx",
        })),
    )
    .await?;
    Ok(string(&uploaded["questionnaire"], "id")?.to_owned())
}

/// `fields` with the workspace and the operator every write names.
fn body(mut fields: Value) -> Value {
    fields["workspaceId"] = json!(WORKSPACE);
    fields["memberId"] = json!(roster::OPERATOR);
    fields
}
