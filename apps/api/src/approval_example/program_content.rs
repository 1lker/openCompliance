//! Synthetic content of the approval example's compliance program. Every name and text says
//! it is synthetic, like the rest of the example.

use serde_json::{Value, json};

/// The framework pack the example program activates, by its shipped identifier and edition.
pub(super) const FRAMEWORK: &str = "aicpa-soc2-security";
pub(super) const EDITION: &str = "2017";

/// Request IDs of the example's writes; fixed so a repeated seed returns the original records.
pub(super) const ENGAGEMENT_REQUEST: &str = "example-engagement";
pub(super) const FOLLOW_UP_REQUEST: &str = "example-follow-up";
pub(super) const FINDING_REQUEST: &str = "example-finding";
pub(super) const ACTIVATION_REQUEST: &str = "example-framework-activation";
pub(super) const ADOPTION_REQUEST: &str = "example-starter-adoption";
pub(super) const DISPOSITION_REQUEST: &str = "example-disposition";
pub(super) const FOLLOW_UP_ANSWER_REQUEST: &str = "example-follow-up-answer";
pub(super) const REPORT_REQUEST: &str = "example-finding-report";
pub(super) const OVERDUE_REVIEW_REQUEST: &str = "example-overdue-access-review";
pub(super) const EVIDENCE_REQUEST: &str = "example-evidence-request";
pub(super) const DOCUMENT_REQUEST: &str = "example-access-review-register";
pub(super) const DOCUMENT_PIN_REQUEST: &str = "example-access-review-register-pin";
pub(super) const APPLICABILITY_REQUEST: &str = "example-applicability-statement";
pub(super) const EXCEPTION_DISPOSITION_REQUEST: &str = "example-disposition-exception-noted";
pub(super) const COMPLETED_AUDIT_REQUEST: &str = "example-internal-audit-completed";
pub(super) const COMPLETED_AUDIT_FINDING_REQUEST: &str = "example-internal-audit-finding";
pub(super) const PLANNED_AUDIT_REQUEST: &str = "example-internal-audit-planned";
pub(super) const OVERDUE_NONCONFORMITY_REQUEST: &str = "example-nonconformity-overdue";
pub(super) const COMPLETED_REVIEW_REQUEST: &str = "example-management-review-completed";
pub(super) const COMPLETED_REVIEW_ACTION_REQUEST: &str = "example-management-review-action";
pub(super) const COMPLETED_REVIEW_COMPLETE_REQUEST: &str = "example-management-review-complete";
pub(super) const OVERDUE_REVIEW_DRAFT_REQUEST: &str = "example-management-review-overdue";

/// The fields of a control definition that a revision repeats.
pub(super) const DEFINITION_FIELDS: [&str; 6] = [
    "title",
    "objective",
    "scope",
    "ownerMemberId",
    "applicability",
    "applicabilityRationale",
];

/// Starter library entries the example uses beyond adopting the whole set.
pub(super) const CHANGE_APPROVAL_ENTRY: &str = "change-approval";
pub(super) const ACCESS_REVIEW_ENTRY: &str = "access-review";

/// Days before the program's first day that the example access review was due, so the
/// operator starts with an overdue review.
pub(super) const REVIEW_OVERDUE_DAYS: u64 = 7;
/// Days before the program's first day that the example penetration test was assessed.
pub(super) const REPORT_ASSESSED_DAYS: u64 = 14;

pub(super) const APPLICABILITY_TITLE: &str = "SOC 2 Security applicability (synthetic)";

/// One control of the applicability statement: the starter entry, why it applies and where it
/// stands.
pub(super) struct ApplicabilityEntry {
    pub(super) entry: &'static str,
    pub(super) rationale: &'static str,
    pub(super) status: &'static str,
}

pub(super) const APPLICABILITY_ENTRIES: [ApplicabilityEntry; 3] = [
    ApplicabilityEntry {
        entry: CHANGE_APPROVAL_ENTRY,
        rationale: "Synthetic rationale: every change to the example service reaches production through a pull request.",
        status: "implemented",
    },
    ApplicabilityEntry {
        entry: ACCESS_REVIEW_ENTRY,
        rationale: "Synthetic rationale: accounts on the example service need a periodic review; the current review is overdue.",
        status: "in_progress",
    },
    ApplicabilityEntry {
        entry: "security-policy",
        rationale: "Synthetic rationale: the change approval policy is published, the wider security policy is still being drafted.",
        status: "not_implemented",
    },
];

pub(super) struct ScopeEntry {
    pub(super) request_id: &'static str,
    pub(super) kind: &'static str,
    pub(super) name: &'static str,
    pub(super) description: &'static str,
}

pub(super) const SERVICE: ScopeEntry = ScopeEntry {
    request_id: "example-scope-service",
    kind: "system",
    name: "Example change approval service (synthetic)",
    description: "Synthetic system: the service whose merged pull requests the example checks.",
};
pub(super) const PRODUCTION: ScopeEntry = ScopeEntry {
    request_id: "example-scope-production",
    kind: "environment",
    name: "Example production (synthetic)",
    description: "Synthetic environment: where approved changes to the example service run.",
};
pub(super) const ENTITY: ScopeEntry = ScopeEntry {
    request_id: "example-scope-entity",
    kind: "entity",
    name: "Example Ltd (synthetic)",
    description: "Synthetic organizational entity that runs the example program.",
};

pub(super) struct Risk {
    pub(super) request_id: &'static str,
    pub(super) title: &'static str,
    pub(super) statement: &'static str,
    pub(super) likelihood: &'static str,
    pub(super) impact: &'static str,
    pub(super) rationale: &'static str,
}

pub(super) const UNAPPROVED_CHANGE: Risk = Risk {
    request_id: "example-risk-unapproved-change",
    title: "Unapproved change reaches production (synthetic)",
    statement: "Synthetic risk: a change merged without an independent approval of its final commit reaches production.",
    likelihood: "medium",
    impact: "high",
    rationale: "Synthetic plan: every production change needs an independent approval of its final commit.",
};
pub(super) const DEPARTED_ACCESS: Risk = Risk {
    request_id: "example-risk-departed-access",
    title: "Former staff keep access (synthetic)",
    statement: "Synthetic risk: an account of someone who left the company still reaches the example service.",
    likelihood: "low",
    impact: "medium",
    rationale: "Synthetic plan: a periodic access review removes accounts that are no longer needed.",
};

pub(super) const EVIDENCE_REQUEST_PROMPT: &str =
    "Synthetic request: export the approval history of the example service's merged pull requests.";

pub(super) const FOLLOW_UP_ANSWER: &str = "Synthetic answer: the approval history shows an independent reviewer approved the final commit before the merge.";

pub(super) const ACCEPTED_RATIONALE: &str =
    "Synthetic disposition: the recorded evidence supports the check result.";
pub(super) const FOLLOW_UP_RATIONALE: &str =
    "Synthetic disposition: the source coverage is incomplete, so the result needs a follow-up.";
pub(super) const EXCEPTION_RATIONALE: &str =
    "Synthetic disposition: the failed result is noted as an exception for this period.";

/// The synthetic document pinned to the access review control.
pub(super) const DOCUMENT_TITLE: &str = "Access review register (synthetic)";
pub(super) const DOCUMENT_CLASSIFICATION: &str = "internal";
pub(super) const DOCUMENT_FILE_NAME: &str = "access-review-register.csv";
pub(super) const DOCUMENT_CONTENT_TYPE: &str = "text/csv";
pub(super) const DOCUMENT_CONTENT: &str = "account,system,decision,note
synthetic-account-1,Example change approval service (synthetic),keep,Synthetic example row
synthetic-account-2,Example change approval service (synthetic),remove,Synthetic example row
";
/// Only the path and query of this address are sent; the seed calls the router directly.
pub(super) const DOCUMENT_UPLOAD_URL: &str = "http://localhost/api/documents";

pub(super) const REPORT_REFERENCE: &str = "example-penetration-test-report.pdf";
/// Hashed to stand in for the report file's digest; the example stores no report file.
pub(super) const REPORT_DIGEST_SOURCE: &str =
    "Synthetic penetration test report for the example workspace.";
pub(super) const REPORT_SUMMARY: &str =
    "Synthetic report: the example service accepted a session token after sign-out.";

/// The risk's request body without the workspace binding and scope entries.
pub(super) fn risk_body(risk: &Risk) -> Value {
    json!({
        "requestId": risk.request_id,
        "title": risk.title,
        "riskStatement": risk.statement,
        "likelihood": risk.likelihood,
        "impact": risk.impact,
        "treatment": { "strategy": "mitigate", "rationale": risk.rationale },
    })
}
