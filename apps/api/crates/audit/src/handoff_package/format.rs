//! Names and fixed values of the signed audit handoff package, shared by the exporter and the
//! offline verifier.

/// Identifies the package format inside its manifest.
pub(crate) const FORMAT: &str = "open-compliance.audit-handoff-package";
/// New exports use both signatures. Version 1 is read-only.
pub(crate) const FORMAT_VERSION: u32 = 2;
pub(crate) const ML_ALGORITHM: &str = "ML-DSA-65";
pub(crate) const ML_SIGNATURE_FILE: &str = "manifest.ml-dsa-65.sig";
/// The signature algorithm named in the manifest.
pub(crate) const ALGORITHM: &str = "Ed25519";

/// The signed manifest at the root of the archive.
pub const MANIFEST_FILE: &str = "manifest.json";
/// The detached Ed25519 signature over the exact bytes of [`MANIFEST_FILE`].
pub(crate) const SIGNATURE_FILE: &str = "manifest.sig";
/// The engagement record, selections with their frozen evidence, dispositions and follow-ups.
pub const HANDOFF_FILE: &str = "handoff.json";
/// What the package holds, for a person who opens it.
pub(crate) const SUMMARY_FILE: &str = "summary.pdf";
/// Folder holding the exact bytes of each selected document version.
pub(crate) const DOCUMENTS_FOLDER: &str = "documents";
/// Folder holding approved policy documents pinned to the engagement.
pub(crate) const POLICIES_FOLDER: &str = "policies";
/// Folder holding frozen dated policy acknowledgement rosters (CSV and JSON).
pub(crate) const POLICY_ROSTERS_FOLDER: &str = "policy-rosters";
/// Folder holding each released population as canonical JSON (its digest) and CSV.
pub(crate) const POPULATIONS_FOLDER: &str = "populations";
/// Folder holding canonical control revision records pinned to the engagement.
pub(crate) const CONTROLS_FOLDER: &str = "controls";
/// Folder holding one JSON file for each selected vendor, incident, change record and
/// vulnerability.
pub(crate) const RECORDS_FOLDER: &str = "records";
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
pub(crate) const NOT_AVAILABLE: [(&str, &str); 1] = [(
    "engagementTypeAndScopeStatement",
    "The product does not record a scope statement yet. The engagement title, type and period are in handoff.json.",
)];
