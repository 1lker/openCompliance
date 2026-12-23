//! The approval example's audit request list: what the external auditor asked for and the
//! operator's answers, so the engagement's Requests tab shows every state. One answer was
//! accepted, one returned with a reason, one waits for the audit team's decision, one answer
//! waits to be sent, one request is past the auditor's date, and two came in from the auditor's
//! own list. Everything goes through the product's own routes, after the
//! populations, so two requests can point at sampled rows.

use std::error::Error;

use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, send, string},
};

/// The requests are complete once the engagement has one.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        // A draw opens the requests of its samples; the seed adds the ones about no sample.
        "SELECT EXISTS (SELECT 1 FROM audit_engagement_requests
                        WHERE workspace_id = $1 AND population_id IS NULL)",
    )
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
}

/// The first sampled row of the engagement's population of this kind.
async fn first_sample(
    pool: &PgPool,
    engagement: &str,
    kind: &str,
) -> Result<Option<(String, i32)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.id::text, s.ordinal
         FROM audit_engagement_population_samples s
         JOIN audit_engagement_populations p
           ON (p.workspace_id, p.id) = (s.workspace_id, s.population_id)
         WHERE p.workspace_id = $1 AND p.engagement_id = $2 AND p.kind = $3
         ORDER BY p.version DESC, s.ordinal
         LIMIT 1",
    )
    .bind(WORKSPACE)
    .bind(engagement)
    .bind(kind)
    .fetch_optional(pool)
    .await
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
    reviewer: &Actor,
) -> Result<(), Box<dyn Error>> {
    let Some(engagement) = sqlx::query_scalar::<_, String>(
        "SELECT id FROM audit_engagements WHERE workspace_id = $1 ORDER BY created_at, id LIMIT 1",
    )
    .bind(WORKSPACE)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(());
    };
    let today = Utc::now().date_naive();
    let by = |actor: &Actor| json!({"workspaceId": WORKSPACE, "memberId": actor.member_id});
    let with = |actor: &Actor, extra: Value| {
        let mut body = by(actor);
        if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            body.extend(extra.clone());
        }
        body
    };
    let requests = format!("/api/audit-engagements/{engagement}/requests");
    let ask = |extra: Value| send(app, reviewer, &requests, with(reviewer, extra));
    let id = |detail: &Value| string(&detail["request"], "id").map(str::to_owned);
    // The operator prepares the answer, then sends it as the only one who can.
    let answer = |request: String, note: &'static str, reference: &'static str| {
        let path = format!("{requests}/{request}");
        async move {
            let detail = send(
                app,
                operator,
                &format!("{path}/answers"),
                with(
                    operator,
                    json!({"note": note, "sourceReference": reference}),
                ),
            )
            .await?;
            let answers = detail["answers"].as_array().cloned().unwrap_or_default();
            let Some(prepared) = answers.iter().find(|answer| answer["sentAt"].is_null()) else {
                return Ok::<Option<String>, Box<dyn Error>>(None);
            };
            // Somebody else who can send it does; the answer waits for them.
            if detail["anotherSender"] == true {
                return Ok(None);
            }
            let answer = string(prepared, "id")?.to_owned();
            send(
                app,
                operator,
                &format!("{path}/answers/{answer}/send"),
                with(operator, json!({"singleOperator": true})),
            )
            .await?;
            Ok(Some(format!("{path}/answers/{answer}/decision")))
        }
    };

    let pull_request = first_sample(pool, &engagement, "github_merged_pull_requests").await?;
    let accepted = ask(json!({
        "title": "Approval evidence for the sampled pull request",
        "detail": "Show who approved the change before it merged, and that the approval was \
                   not the author's own.",
        "populationId": pull_request.as_ref().map(|(population, _)| population),
        "sampleOrdinal": pull_request.as_ref().map(|(_, ordinal)| ordinal),
        "auditorDueOn": today + Duration::days(5),
    }))
    .await?;
    if let Some(decision) = answer(
        id(&accepted)?,
        "The pull request was approved by a second maintainer before merge; the review and \
         the merge are in the GitHub capture.",
        "GitHub approval capture",
    )
    .await?
    {
        send(
            app,
            reviewer,
            &decision,
            with(reviewer, json!({"decision": "accepted"})),
        )
        .await?;
    }

    let joiner = first_sample(pool, &engagement, "people_joined").await?;
    // The draw already opened the request for this sample: the operator answers that one.
    let opened = match &joiner {
        Some((population, ordinal)) => {
            sqlx::query_scalar::<_, String>(
                "SELECT id::text FROM audit_engagement_requests
                 WHERE workspace_id = $1 AND population_id = $2::bigint AND sample_ordinal = $3
                 ORDER BY number LIMIT 1",
            )
            .bind(WORKSPACE)
            .bind(population)
            .bind(ordinal)
            .fetch_optional(pool)
            .await?
        }
        None => None,
    };
    let returned = match opened {
        Some(request) => request,
        None => id(&ask(json!({
            "title": "Onboarding record for the sampled joiner",
            "detail": "Signed confidentiality agreement and the access request approved before \
                       the first day.",
            "auditorDueOn": today + Duration::days(3),
        }))
        .await?)?,
    };
    if let Some(decision) = answer(
        returned,
        "Confidentiality agreement signed on the first day; access was granted by the team \
         lead.",
        "People register",
    )
    .await?
    {
        send(
            app,
            reviewer,
            &decision,
            with(
                reviewer,
                json!({"decision": "returned",
                       "reason": "The access approval is missing. Please add the approved \
                                  access request."}),
            ),
        )
        .await?;
    }

    // The audit team can only ask by a date to come, so the operator records this one, asked for
    // outside the app.
    let overdue = send(
        app,
        operator,
        &requests,
        with(
            operator,
            json!({
                "title": "Quarterly access review for production systems",
                "detail": "The latest completed review, with who approved each removal.",
                "auditorDueOn": today - Duration::days(2),
            }),
        ),
    )
    .await?;
    let overdue = id(&overdue)?;
    send(
        app,
        operator,
        &format!("{requests}/{overdue}/assign"),
        with(
            operator,
            json!({"ownerMemberId": operator.member_id,
                   "internalDueOn": today + Duration::days(1)}),
        ),
    )
    .await?;
    send(
        app,
        reviewer,
        &format!("{requests}/{overdue}/messages"),
        with(
            reviewer,
            json!({"thread": "shared",
                   "body": "A screenshot of the review tool is enough if the export is not ready."}),
        ),
    )
    .await?;

    // An answer with the audit team, waiting for its decision.
    let sent = ask(json!({
        "title": "Change management procedure in force during the period",
        "auditorDueOn": today + Duration::days(7),
    }))
    .await?;
    answer(
        id(&sent)?,
        "The change management procedure, version approved in October, applied all period.",
        "Policies: Change management",
    )
    .await?;

    // An answer prepared but not sent yet: the second operator's step.
    let ready = ask(json!({
        "title": "Backup restore test results",
        "detail": "The latest restore test and who reviewed it.",
        "auditorDueOn": today + Duration::days(4),
    }))
    .await?;
    send(
        app,
        operator,
        &format!("{requests}/{}/answers", id(&ready)?),
        with(
            operator,
            json!({"note": "The November restore test passed; the report is attached in the \
                            evidence library.",
                   "sourceReference": "Restore test, November"}),
        ),
    )
    .await?;

    // Two lines of the auditor's own request list, recorded by the operator.
    send(
        app,
        operator,
        &format!("{requests}/import"),
        with(
            operator,
            json!({"rows": [
                {"key": "PBC-07", "title": "Information security policy, approved version",
                 "auditorDueOn": today + Duration::days(10)},
                {"key": "PBC-08", "title": "Incident log for the period"},
            ]}),
        ),
    )
    .await?;
    Ok(())
}
