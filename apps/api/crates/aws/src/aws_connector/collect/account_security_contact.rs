//! Collector and evaluator for `aws-account-security-contact` (IAN-495).
//!
//! Verifies that AWS Account Management has a populated `SECURITY` alternate contact
//! (`EmailAddress`, `Name`, `PhoneNumber`, `Title`) and, when `approved_security_contacts` is
//! configured on the test's Settings page, that `EmailAddress` matches an approved CISO or
//! security-delegate address or `@domain.tld` pattern.
//!
//! Raw `Name` and `PhoneNumber` values are never retained or emitted into facts, logs, errors,
//! or receipts.

use tokio::time::Instant;

use super::{Evaluation, by, fact};
use crate::{
    aws_connector::{
        essential_eight_settings::{
            APPROVED_SECURITY_CONTACTS, AccountSecurityContactInputs,
            account_security_contact_outcome, email_matches_security_contact_allowlist,
            to_judged_value, unreadable_judged, valid_aws_security_contact_entry,
        },
        rules,
        source::{CallError, Source},
    },
    connector_contract::{Coverage, Outcome},
    test_settings::{Settings, State, Value as SettingValue},
};

const CALL: &str = "AWS Account Management GetAlternateContact";
const SCOPE_NOTE: &str = "Evidences inbound AWS-to-customer security notification routing only, not internal CISO incident reporting under ISM-0123.";

fn is_valid_contact_email(email: &str) -> bool {
    !email.starts_with('@') && valid_aws_security_contact_entry(email)
}

fn with_unreadable_judged(mut eval: Evaluation, settings: &Settings) -> Evaluation {
    if let Some(judged) = unreadable_judged(rules::ACCOUNT_SECURITY_CONTACT.id, CALL) {
        eval = eval.with_judging(settings.clone(), judged);
    }
    eval
}

/// Evaluates `aws-account-security-contact@1` against the connected AWS account.
pub(crate) async fn account_security_contact<S: Source>(
    source: &S,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let contact = match by(deadline, source.security_alternate_contact()).await {
        Err(error) => {
            return with_unreadable_judged(Evaluation::unreadable(CALL, error), settings);
        }
        Ok(None) => {
            let inputs = AccountSecurityContactInputs {
                present: false,
                populated: false,
                email_address: None,
            };
            let outcome = account_security_contact_outcome(&inputs, settings);
            return Evaluation::account(
                outcome,
                vec![fact(
                    "security-alternate-contact",
                    "SECURITY alternate contact",
                    format!(
                        "No SECURITY alternate contact is configured (HTTP 404 ResourceNotFoundException). {SCOPE_NOTE}"
                    ),
                    CALL,
                )],
            )
            .with_judging(settings.clone(), to_judged_value(inputs));
        }
        Ok(Some(contact)) => contact,
    };

    let contact_type = contact
        .contact_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(kind) = contact_type
        && !kind.eq_ignore_ascii_case("SECURITY")
    {
        let eval = Evaluation {
            outcome: Outcome::InsufficientEvidence,
            coverage: Coverage::interrupted(false, CallError::Unavailable.reason()),
            facts: vec![fact(
                "security-alternate-contact",
                "SECURITY alternate contact",
                format!(
                    "{CALL} returned unexpected AlternateContactType {kind} instead of SECURITY. {SCOPE_NOTE}"
                ),
                CALL,
            )],
            unread: Vec::new(),
            settings: None,
            blocking_settings: Vec::new(),
            judged: None,
        };
        return with_unreadable_judged(eval, settings);
    }

    let email_norm = contact
        .email_address
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase);
    let title = contact
        .title
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let mut missing_fields = Vec::new();
    if contact_type.is_none() {
        missing_fields.push("AlternateContactType");
    }
    if email_norm.is_none() {
        missing_fields.push("EmailAddress");
    }
    if !contact.name_present {
        missing_fields.push("Name");
    }
    if !contact.phone_number_present {
        missing_fields.push("PhoneNumber");
    }
    if title.is_none() {
        missing_fields.push("Title");
    }

    let email_valid = email_norm.as_deref().is_some_and(is_valid_contact_email);
    let populated = missing_fields.is_empty() && email_valid;

    let inputs = AccountSecurityContactInputs {
        present: true,
        populated,
        email_address: email_norm.clone(),
    };
    let outcome = account_security_contact_outcome(&inputs, settings);

    let allowlist = match settings
        .get(APPROVED_SECURITY_CONTACTS.key)
        .map(|setting| &setting.state)
    {
        Some(State::Operator {
            value: SettingValue::Names { names },
        }) if !names.is_empty() => Some(names.as_slice()),
        _ => None,
    };
    let allowlist_sentence = match allowlist {
        None => "Allowlist: not configured (any populated SECURITY alternate contact accepted).",
        Some(names) => match email_norm.as_deref() {
            Some(email)
                if email_valid && email_matches_security_contact_allowlist(email, names) =>
            {
                "Allowlist: EmailAddress matched approved_security_contacts."
            }
            Some(_) if email_valid => {
                "Allowlist: EmailAddress did not match approved_security_contacts."
            }
            _ => "Allowlist: not evaluated because EmailAddress is missing or invalid.",
        },
    };

    let mut parts = vec![format!(
        "AlternateContactType: {}. Title: {}. EmailAddress: {}. Name: {}. PhoneNumber: {}.",
        if contact_type.is_some() {
            "SECURITY"
        } else {
            "not set"
        },
        title.unwrap_or("not set"),
        email_norm.as_deref().unwrap_or("not set"),
        if contact.name_present {
            "populated"
        } else {
            "missing"
        },
        if contact.phone_number_present {
            "populated"
        } else {
            "missing"
        },
    )];
    if !missing_fields.is_empty() {
        parts.push(format!(
            "Missing required fields: {}.",
            missing_fields.join(", ")
        ));
    }
    if email_norm.is_some() && !email_valid {
        parts.push("EmailAddress is not a valid email address.".to_owned());
    }
    parts.push(allowlist_sentence.to_owned());
    parts.push(SCOPE_NOTE.to_owned());

    Evaluation::account(
        outcome,
        vec![fact(
            "security-alternate-contact",
            "SECURITY alternate contact",
            parts.join(" "),
            CALL,
        )],
    )
    .with_judging(settings.clone(), to_judged_value(inputs))
}
