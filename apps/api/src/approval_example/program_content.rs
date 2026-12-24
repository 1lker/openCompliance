//! Content of the approval example's compliance program. The example workspace is the Open
//! Compliance project itself: its repository, its public demo and its maintainers. Facts come
//! from the public repository (CONTRIBUTING.md, SECURITY.md, CODEOWNERS, the workflows); the
//! records built on them (audits, reviews, requests, findings) are example records, and nothing
//! here holds a secret or a private person's data.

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

/// Further packs the example activates beside SOC 2, with the starter entries they map to.
pub(super) const MORE_FRAMEWORKS: [(&str, &str, &str); 2] = [
    (
        "iso-iec-27001",
        "2022",
        "example-framework-activation-iso27001",
    ),
    ("eu-gdpr", "2016-679", "example-framework-activation-gdpr"),
];

/// Starter library entries the example uses beyond adopting the whole set.
pub(super) const CHANGE_APPROVAL_ENTRY: &str = "change-approval";
pub(super) const ACCESS_REVIEW_ENTRY: &str = "access-review";

/// Days before the program's first day that the example access review was due, so the
/// operator starts with an overdue review.
pub(super) const REVIEW_OVERDUE_DAYS: u64 = 7;
/// Days before the program's first day that the example penetration test was assessed.
pub(super) const REPORT_ASSESSED_DAYS: u64 = 14;

pub(super) const APPLICABILITY_TITLE: &str = "SOC 2 Security applicability for Open Compliance";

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
        rationale: "Every change reaches main through a pull request that a code owner (CODEOWNERS: 1lker, canerkosem) approves at its latest commit, and the change approval check records each merge.",
        status: "implemented",
    },
    ApplicabilityEntry {
        entry: ACCESS_REVIEW_ENTRY,
        rationale: "Write access to the repository, the GHCR package and the Oracle Cloud compartment needs a quarterly review; the current review is overdue.",
        status: "in_progress",
    },
    ApplicabilityEntry {
        entry: "security-policy",
        rationale: "SECURITY.md and the code review policy are published; the wider information security policy is still a draft.",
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
    name: "Open Compliance API and web app",
    description: "The Rust API and React web app in 1lker/opencompliance, built by GitHub Actions and shipped as the ghcr.io/1lker/opencompliance image with signed build provenance.",
};
pub(super) const PRODUCTION: ScopeEntry = ScopeEntry {
    request_id: "example-scope-production",
    kind: "environment",
    name: "Public demo (compliance.secoa.ai)",
    description: "The public demo on an Oracle Cloud Always Free VM. It runs with demo data only and is kept apart from the maintainers' own workspace.",
};
pub(super) const ENTITY: ScopeEntry = ScopeEntry {
    request_id: "example-scope-entity",
    kind: "entity",
    name: "Open Compliance project",
    description: "The open-source project and its maintainers, who run this compliance program for the code, the releases and the public demo.",
};
pub(super) const REPOSITORY: ScopeEntry = ScopeEntry {
    request_id: "example-scope-repository",
    kind: "system",
    name: "GitHub repository 1lker/opencompliance",
    description: "Source code, pull requests and reviews, Actions CI and the security scans (CodeQL, secret scan, dependency review, OSV, Trivy, Scorecard). Changes reach main only through pull requests.",
};

pub(super) struct Risk {
    pub(super) request_id: &'static str,
    pub(super) title: &'static str,
    pub(super) statement: &'static str,
    pub(super) likelihood: &'static str,
    pub(super) impact: &'static str,
    /// Likelihood and impact from 1 to 5 once the treatment is in place.
    pub(super) residual: (i16, i16),
    /// Days from today until the risk is reviewed next.
    pub(super) review_in_days: u64,
    pub(super) rationale: &'static str,
}

pub(super) const UNAPPROVED_CHANGE: Risk = Risk {
    request_id: "example-risk-unapproved-change",
    title: "A change reaches main without an independent review",
    statement: "A pull request, a Dependabot bump included, is merged before a code owner other than its author approves its latest commit. Until the repository went public, nothing enforced the review on main.",
    likelihood: "medium",
    impact: "high",
    residual: (2, 4),
    review_in_days: 12,
    rationale: "The main branch ruleset in .github/rulesets now requires a code owner approval of the latest commit and the required checks. The change approval check flags any merge without an independent approval.",
};
pub(super) const DEPARTED_ACCESS: Risk = Risk {
    request_id: "example-risk-departed-access",
    title: "A former maintainer keeps write access",
    statement: "Someone who stops contributing keeps write access to the repository, the GHCR package or the Oracle Cloud compartment.",
    likelihood: "low",
    impact: "high",
    residual: (1, 4),
    review_in_days: 28,
    rationale: "Review repository collaborators, the OpenComplianceAdmins group and deploy keys every quarter, and remove access that is no longer needed.",
};
pub(super) const SUPPLY_CHAIN: Risk = Risk {
    request_id: "example-risk-supply-chain",
    title: "A compromised dependency or GitHub Action reaches a release",
    statement: "A malicious crate, npm package, base image or Action ends up in the image that self-hosters pull from ghcr.io.",
    likelihood: "medium",
    impact: "high",
    residual: (2, 5),
    review_in_days: 75,
    rationale: "Lockfiles, Actions pinned by commit SHA, grouped Dependabot updates, daily OSV and Trivy scans, and a signed build provenance attestation on every release image.",
};
pub(super) const KEY_PERSON: Risk = Risk {
    request_id: "example-risk-key-person",
    title: "The project depends on two maintainers",
    statement: "Only two code owners can approve and release changes, so an absence stalls security fixes and releases.",
    likelihood: "medium",
    impact: "medium",
    residual: (2, 3),
    review_in_days: 160,
    rationale: "Document release and recovery steps in docs/maintainers.md, keep break-glass access for both maintainers, and grow the list of code owners as contributors join.",
};
pub(super) const DEMO_EXPOSURE: Risk = Risk {
    request_id: "example-risk-demo-exposure",
    title: "Real data reaches the public demo",
    statement: "A visitor or a maintainer enters real evidence or personal data into the public demo, where anyone can read it.",
    likelihood: "low",
    impact: "medium",
    residual: (1, 2),
    review_in_days: 240,
    rationale: "The public demo runs read-only with demo data on its own VM, separate from the maintainers' own workspace, and resets with every rebuild.",
};

pub(super) const EVIDENCE_REQUEST_PROMPT: &str = "Export the review history of every pull request merged into main this quarter, Dependabot bumps included.";

pub(super) const FOLLOW_UP_ANSWER: &str = "1lker approved the latest commit of the pull request before the merge; the review history on GitHub lists the earlier review that a new push dismissed.";

pub(super) const ACCEPTED_RATIONALE: &str = "The recorded review approves the latest commit before the merge, by a code owner who did not write the change.";
pub(super) const FOLLOW_UP_RATIONALE: &str =
    "The dismissal history was not part of the snapshot, so the approval cannot be confirmed yet.";
pub(super) const EXCEPTION_RATIONALE: &str = "The Dependabot bump merged without a review before the main branch ruleset was enforced; noted as an exception for this period. The ruleset now prevents it.";

/// The document pinned to the access review control: who has write access, and the decision.
pub(super) const DOCUMENT_TITLE: &str = "Repository access review, Q4 2026";
pub(super) const DOCUMENT_CLASSIFICATION: &str = "internal";
pub(super) const DOCUMENT_FILE_NAME: &str = "repository-access-review-2026-q4.csv";
pub(super) const DOCUMENT_CONTENT_TYPE: &str = "text/csv";
pub(super) const DOCUMENT_CONTENT: &str = "account,system,access,decision,note
1lker,GitHub 1lker/opencompliance,admin,keep,Code owner and release manager
canerkosem,GitHub 1lker/opencompliance,write,keep,Code owner
dependabot[bot],GitHub 1lker/opencompliance,pull requests only,keep,Dependency updates; merges need a code owner review
OpenComplianceAdmins,Oracle Cloud compartment opencompliance,manage,keep,Two members; hosts the public demo
";
/// Only the path and query of this address are sent; the seed calls the router directly.
pub(super) const DOCUMENT_UPLOAD_URL: &str = "http://localhost/api/documents";

pub(super) const REPORT_REFERENCE: &str = "open-compliance-pentest-2026-q4.pdf";
/// Hashed to stand in for the report file's digest; the example stores no report file.
pub(super) const REPORT_DIGEST_SOURCE: &str =
    "Example penetration test report for the Open Compliance public demo.";
pub(super) const REPORT_SUMMARY: &str = "Example report: the public demo's plain HTTP address answered without redirecting to HTTPS, so its first response carried no Strict-Transport-Security header.";

/// A vendor the project relies on, from the starter vendor catalog.
pub(super) struct Vendor {
    pub(super) request_id: &'static str,
    pub(super) catalog_id: &'static str,
    pub(super) name: &'static str,
    pub(super) service: &'static str,
    pub(super) data_shared: &'static str,
    pub(super) processing_role: &'static str,
    pub(super) website: &'static str,
    /// The data processing agreement, for a vendor that receives personal data.
    pub(super) dpa_url: Option<&'static str>,
    /// Tiering answers: the vendor reaches the project's systems, and an outage stops a service
    /// in scope.
    pub(super) system_access: bool,
    pub(super) service_dependency: bool,
}

pub(super) const VENDORS: [Vendor; 4] = [
    Vendor {
        request_id: "example-vendor-github",
        catalog_id: "github",
        name: "GitHub",
        service: "Source code, pull requests and reviews, Actions CI, security scans and the GHCR image registry.",
        data_shared: "personal",
        processing_role: "processor",
        website: "https://github.com",
        dpa_url: Some("https://github.com/customer-terms/github-data-protection-agreement"),
        system_access: true,
        service_dependency: true,
    },
    Vendor {
        request_id: "example-vendor-oracle",
        catalog_id: "oracle-cloud-infrastructure",
        name: "Oracle Cloud Infrastructure",
        service: "Always Free VM that hosts the public demo at compliance.secoa.ai.",
        data_shared: "internal",
        processing_role: "none",
        website: "https://www.oracle.com/cloud/",
        dpa_url: None,
        system_access: true,
        service_dependency: true,
    },
    Vendor {
        request_id: "example-vendor-vercel",
        catalog_id: "vercel",
        name: "Vercel",
        service: "DNS for secoa.ai, including the public demo's domain.",
        data_shared: "none",
        processing_role: "none",
        website: "https://vercel.com",
        dpa_url: None,
        system_access: false,
        service_dependency: true,
    },
    Vendor {
        request_id: "example-vendor-linear",
        catalog_id: "linear",
        name: "Linear",
        service: "Issue tracking and planning for the maintainers.",
        data_shared: "internal",
        processing_role: "none",
        website: "https://linear.app/",
        dpa_url: None,
        system_access: false,
        service_dependency: false,
    },
];

/// The project's published policies besides the code review policy the participant
/// acknowledges: title, text and request ID prefix.
pub(super) const DISCLOSURE_POLICY: (&str, &str, &str) = (
    "Vulnerability disclosure policy",
    "Report a security problem privately through the repository's Security tab (Report a vulnerability), never in a public issue or pull request.
We acknowledge a report within 3 working days and confirm the problem, or explain why it is not a vulnerability, within 10 working days.
We fix confirmed problems in main first, publish a release and a GitHub security advisory, and credit the reporter unless they ask us not to.
We ask reporters to keep details private until the advisory is published, or for 90 days after the report, whichever comes first.
In scope: this repository's code, the container image published from it, and its Compose and deployment files.",
    "example-policy-disclosure",
);

/// The risk's request body without the workspace binding and scope entries.
pub(super) fn risk_body(risk: &Risk) -> Value {
    json!({
        "requestId": risk.request_id,
        "title": risk.title,
        "riskStatement": risk.statement,
        "likelihood": risk.likelihood,
        "impact": risk.impact,
        "residualLikelihoodScore": risk.residual.0,
        "residualImpactScore": risk.residual.1,
        "treatment": { "strategy": "mitigate", "rationale": risk.rationale },
    })
}
