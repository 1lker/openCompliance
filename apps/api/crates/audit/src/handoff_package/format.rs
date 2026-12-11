//! Names and fixed values of the signed audit handoff package, shared by the exporter and the
//! offline verifier.

/// Identifies the package format inside its manifest.
pub(crate) const FORMAT: &str = "open-compliance.audit-handoff-package";
/// The only package format version this build writes and reads.
pub(crate) const FORMAT_VERSION: u32 = 1;
/// The signature algorithm named in the manifest.
pub(crate) const ALGORITHM: &str = "Ed25519";

/// The signed manifest at the root of the archive.
pub const MANIFEST_FILE: &str = "manifest.json";
/// The detached Ed25519 signature over the exact bytes of [`MANIFEST_FILE`].
pub(crate) const SIGNATURE_FILE: &str = "manifest.sig";
/// The engagement record, selections with their frozen evidence, dispositions and follow-ups.
pub const HANDOFF_FILE: &str = "handoff.json";
/// Folder holding the exact bytes of each selected document version.
pub(crate) const DOCUMENTS_FOLDER: &str = "documents";
/// Folder holding approved policy documents pinned to the engagement.
pub(crate) const POLICIES_FOLDER: &str = "policies";
/// Folder holding frozen dated policy acknowledgement rosters (CSV and JSON).
pub(crate) const POLICY_ROSTERS_FOLDER: &str = "policy-rosters";
/// Folder holding canonical control revision records pinned to the engagement.
pub(crate) const CONTROLS_FOLDER: &str = "controls";
/// The file name used when a document's own name has no usable character left.
pub(crate) const FALLBACK_DOCUMENT_NAME: &str = "content";

/// Hexadecimal characters per group when a fingerprint is shown for reading aloud.
pub(crate) const FINGERPRINT_GROUP: usize = 4;

/// What the package is not, stated in every manifest.
pub(crate) const STATEMENT: &str = "This package records what the audit team was shown in this engagement. It contains no certification decision and no audit opinion.";

/// Every section a version 1 manifest accounts for, in order. A section is included, not
/// selected for this engagement, or not available because the product cannot provide it yet.
pub(crate) const SECTIONS: [&str; 11] = [
    "engagement",
    "auditTeam",
    "selectedEvidence",
    "documentVersions",
    "dispositionsAndFollowUps",
    "statementOfApplicability",
    "engagementTypeAndScopeStatement",
    "policyRosters",
    "populationsAndSampling",
    "requestList",
    "redaction",
];

/// Note attached to the `"redaction"` manifest section when redacted derivatives are included.
pub(crate) const REDACTION_INCLUDED_NOTE: &str = "This package contains redacted derivatives. Each redacted record in handoff.json names its redacted fields, its own SHA-256 digest and the original record's SHA-256 digest.";

/// Sections the product cannot provide yet, with the words the manifest uses for each.
pub(crate) const NOT_AVAILABLE: [(&str, &str); 3] = [
    (
        "engagementTypeAndScopeStatement",
        "The product does not record an engagement type or a scope statement yet. The engagement title and period are in handoff.json.",
    ),
    (
        "populationsAndSampling",
        "The product does not record populations or samples yet, apart from a pinned GitHub date window.",
    ),
    (
        "requestList",
        "The product does not keep an audit request list yet.",
    ),
];
