use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    errors::invalid,
    validation::{multiline_text, positive_id, single_line_text},
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitEvidenceForm {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    pub(super) evidence: FormEvidence,
}

// Only these fields go into the private document. Including the targets binds
// a retry to the same set of revisions even if someone adds more pins later.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormEvidence {
    pub(super) evidence_on: NaiveDate,
    controls: Vec<FormControl>,
    answers: FormAnswers,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct FormControl {
    id: String,
    revision: i32,
}

#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum EvidenceFormKind {
    BoardMinutes,
    IncidentTabletop,
    AccessRequest,
    AccessReview,
}

impl EvidenceFormKind {
    pub(super) fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::BoardMinutes => ("board_minutes", "Board meeting minutes"),
            Self::IncidentTabletop => ("incident_tabletop", "Incident response tabletop exercise"),
            Self::AccessRequest => ("access_request", "Access request"),
            Self::AccessReview => ("access_review", "RBAC / access review matrix"),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum FormAnswers {
    BoardMinutes {
        attendees: String,
        agenda: String,
        decisions: String,
        actions: String,
    },
    IncidentTabletop {
        scenario: String,
        participants: String,
        response: String,
        findings: String,
        actions: String,
    },
    AccessRequest {
        requester: String,
        system: String,
        role: String,
        justification: String,
        approver: String,
        decision: FormAccessDecision,
    },
    AccessReview {
        reviewer: String,
        rows: Vec<AccessReviewEntry>,
    },
    NotApplicable {
        form: EvidenceFormKind,
        reason: String,
    },
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum FormAccessDecision {
    Approved,
    Denied,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct AccessReviewEntry {
    account: String,
    system: String,
    role: String,
    permissions: String,
    decision: AccessReviewDisposition,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum AccessReviewDisposition {
    Keep,
    Change,
    Revoke,
}

fn required(fields: &[&str], max: usize) -> Result<(), AppError> {
    for field in fields {
        // Validation helpers trim their input, but the original bytes go into the file.
        if field.chars().any(|c| {
            crate::evidence_documents::unsafe_file_name_char(c)
                && !(max == 4000 && matches!(c, '\n' | '\r' | '\t'))
        }) {
            return Err(invalid());
        }
        if max == 200 {
            single_line_text(field, max).ok_or_else(invalid)?;
        } else {
            multiline_text(field, max, ErrorCode::InvalidRequest)?;
        }
    }
    Ok(())
}

impl FormEvidence {
    pub(super) fn validate(&mut self) -> Result<(EvidenceFormKind, bool), AppError> {
        if !(1..=9999).contains(&self.evidence_on.year())
            || !(1..=50).contains(&self.controls.len())
        {
            return Err(invalid());
        }
        for target in &self.controls {
            positive_id(&target.id)?;
            if target.revision < 1 {
                return Err(invalid());
            }
        }
        // Acquire overlapping control locks in a consistent order.
        self.controls
            .sort_by_key(|c| c.id.parse::<i64>().unwrap_or_default());
        if self
            .controls
            .windows(2)
            .any(|pair| pair[0].id == pair[1].id)
        {
            return Err(invalid());
        }

        use FormAnswers::*;
        let kind = match &self.answers {
            BoardMinutes {
                attendees,
                agenda,
                decisions,
                actions,
            } => {
                required(&[attendees, agenda, decisions, actions], 4000)?;
                EvidenceFormKind::BoardMinutes
            }
            IncidentTabletop {
                scenario,
                participants,
                response,
                findings,
                actions,
            } => {
                required(&[scenario, participants, response, findings, actions], 4000)?;
                EvidenceFormKind::IncidentTabletop
            }
            AccessRequest {
                requester,
                system,
                role,
                justification,
                approver,
                ..
            } => {
                required(&[requester, system, role, approver], 200)?;
                required(&[justification], 4000)?;
                EvidenceFormKind::AccessRequest
            }
            AccessReview { reviewer, rows } => {
                required(&[reviewer], 200)?;
                if !(1..=50).contains(&rows.len()) {
                    return Err(invalid());
                }
                for row in rows {
                    required(
                        &[&row.account, &row.system, &row.role, &row.permissions],
                        200,
                    )?;
                }
                EvidenceFormKind::AccessReview
            }
            NotApplicable { form, reason } => {
                required(&[reason], 4000)?;
                return Ok((*form, true));
            }
        };
        Ok((kind, false))
    }

    pub(super) fn targets(&self) -> Result<Vec<(i64, i32)>, AppError> {
        self.controls
            .iter()
            .map(|c| Ok((positive_id(&c.id)?, c.revision)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn evidence(answers: Value) -> Value {
        json!({
            "evidenceOn": "2026-02-10",
            "controls": [{"id":"22","revision":2}, {"id":"3","revision":1}],
            "answers": answers
        })
    }

    fn validated(input: Value) -> Option<FormEvidence> {
        let mut form: FormEvidence = serde_json::from_value(input).ok()?;
        form.validate().ok()?;
        Some(form)
    }

    #[test]
    fn every_form_requires_a_reason_for_non_applicability() {
        for kind in [
            "board_minutes",
            "incident_tabletop",
            "access_request",
            "access_review",
        ] {
            let mut input = evidence(json!({"kind":"not_applicable","form":kind}));
            assert!(validated(input.clone()).is_none());
            input["answers"]["reason"] = json!("  \n ");
            assert!(validated(input.clone()).is_none());
            input["answers"]["reason"] = json!("Outside this example period");
            let mut form = validated(input.clone()).unwrap();
            let (saved, na) = form.validate().unwrap();
            assert!(na);
            assert_eq!(saved.labels().0, kind);
            assert_eq!(
                serde_json::to_value(form).unwrap()["answers"],
                input["answers"]
            );
            input["answers"]["attendees"] = json!("Hidden answer");
            assert!(validated(input).is_none());
        }
    }

    #[test]
    fn completed_forms_require_each_field_and_reject_unrelated_fields() {
        for answers in [
            json!({"kind":"board_minutes","attendees":"Example board","agenda":"Budget","decisions":"Approved","actions":"Publish"}),
            json!({"kind":"incident_tabletop","participants":"Example team","scenario":"Outage","response":"Failover","findings":"Delay","actions":"Rehearse"}),
            json!({"kind":"access_request","requester":"Example user","system":"Demo","role":"Reader","justification":"Review","approver":"Example owner","decision":"approved"}),
            json!({"kind":"access_review","reviewer":"Example reviewer","rows":[{"account":"Demo team","system":"Demo","role":"Reader","permissions":"Read","decision":"keep"}]}),
        ] {
            let input = evidence(answers.clone());
            let mut form = validated(input.clone()).unwrap();
            assert!(!form.validate().unwrap().1);
            for field in answers.as_object().unwrap().keys() {
                let mut incomplete = input.clone();
                incomplete["answers"][field] = json!(" ");
                assert!(validated(incomplete).is_none());
            }
            let mut mixed = input;
            mixed["answers"]["reason"] = json!("Unrelated");
            assert!(validated(mixed).is_none());
        }
    }

    #[test]
    fn answers_reject_control_and_direction_overrides_and_unresolved_decisions() {
        for value in ["x\nx", "x\t", "\u{0085}x", "x\u{202e}y"] {
            assert!(required(&[value], 200).is_err());
        }
        assert!(required(&["one\ntwo\tthree"], 4000).is_ok());
        assert!(required(&["x\u{2066}"], 4000).is_err());
        assert!(required(&["x\u{007f}"], 4000).is_err());
        assert!(
            validated(evidence(
                json!({"kind":"access_request","requester":"Example user",
            "system":"Demo","role":"Reader","justification":"Review",
            "approver":"Example owner","decision":"pending"})
            ))
            .is_none()
        );
    }

    #[test]
    fn review_needs_nonempty_complete_rows() {
        let mut input =
            evidence(json!({"kind":"access_review","reviewer":"Example reviewer","rows":[]}));
        assert!(validated(input.clone()).is_none());
        let row = json!({"account":"Demo team","system":"Demo","role":"Reader","permissions":"Read","decision":"revoke"});
        input["answers"]["rows"] = json!([row, row]);
        assert!(validated(input.clone()).is_some());
        input["answers"]["rows"][1]["permissions"] = json!(" ");
        assert!(validated(input).is_none());
    }

    #[test]
    fn retries_bind_to_unique_control_revisions_independent_of_selection_order() {
        let mut input =
            evidence(json!({"kind":"not_applicable","form":"board_minutes","reason":"No board"}));
        let bytes = |input| serde_json::to_vec_pretty(&validated(input).unwrap()).unwrap();
        let original = bytes(input.clone());
        input["controls"].as_array_mut().unwrap().reverse();
        assert_eq!(original, bytes(input.clone()));
        input["controls"][0]["revision"] = json!(3);
        assert_ne!(original, bytes(input.clone()));
        input["controls"][0]["id"] = json!("22");
        assert!(validated(input.clone()).is_none());
        input["controls"] = json!([]);
        assert!(validated(input).is_none());
    }
}
