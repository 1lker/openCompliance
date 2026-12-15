import { workspaceHref } from "../routes/paths";
import { formatDate } from "../ui/format";
import type {
  MigrationCounts,
  MigrationFindingCategory,
  MigrationImportSummary,
  ObservationPeriod,
  SourcePlatform,
} from "./transport";

export type MigrationLimitSettings = {
  documentStorageAvailable: boolean;
  maxArchiveBytes: number;
  maxChunkBytes: number;
  maxStagedArchiveBytes: number | null;
  maxEvidenceFileBytes: number;
  allowedEvidenceTypes: string[];
};

const KB = 1024;
const MB = KB * KB;

/** Formats byte limits in plain KB/MB without binary MiB/KiB notation. */
export function formatMegabytes(bytes: number): string {
  if (bytes < KB) return `${bytes} B`;
  if (bytes < MB) return `${Math.round(bytes / KB)} KB`;
  const mb = bytes / MB;
  return `${Number.isInteger(mb) ? mb : mb.toFixed(1)} MB`;
}

export const MIGRATIONS_DESCRIPTION =
  "Preview and run imports from another compliance platform, and review past reports.";

export const PROVENANCE_BOUNDARY_NOTE =
  "Source passed tests, compliant assessments, and ready flags are recorded as provenance only. They never create passing checks or linked check evidence.";

export const sourcePlatformLabels: Record<SourcePlatform, string> = {
  ciso_assistant: "CISO Assistant",
  drata: "Drata",
};

export const sourcePlatformFileAccept: Record<SourcePlatform, string> = {
  ciso_assistant: ".tar.gz,.tgz,application/gzip,application/x-gzip",
  drata: ".tar.gz,.tgz,.json,application/gzip,application/x-gzip,application/json",
};

export const sourcePlatformFileLabel: Record<SourcePlatform, string> = {
  ciso_assistant: "Backup archive",
  drata: "Drata snapshot",
};

export function sourcePlatformMissingFileMessage(sourcePlatform: SourcePlatform): string {
  return sourcePlatform === "drata"
    ? "Choose a Drata (.tar.gz or .json) snapshot."
    : "Choose a CISO Assistant (.tar.gz) archive.";
}

/** Builds plain-language file-input guidance from live server settings without hardcoding byte limits. */
export function fileInputDescription(
  sourcePlatform: SourcePlatform,
  settings?: MigrationLimitSettings,
): string {
  const extensions = sourcePlatform === "drata" ? ".tar.gz or .json" : ".tar.gz";
  if (!settings) {
    return `Accepted: ${extensions}. Evidence files in PDF, PNG, JPEG, TXT, or CSV carry over.`;
  }
  const archiveLimit = settings.maxStagedArchiveBytes !== null
    ? ` up to ${formatMegabytes(settings.maxStagedArchiveBytes)}`
    : "";
  return `Accepted: ${extensions}${archiveLimit}. Evidence files up to ${formatMegabytes(settings.maxEvidenceFileBytes)} in PDF, PNG, JPEG, TXT, or CSV carry over.`;
}

const entityTypeLabels: Record<string, string> = {
  applied_control: "Control",
  control: "Control",
  program_control: "Control",
  evidence: "Evidence",
  evidence_artifact: "Evidence artifact",
  evidence_document: "Evidence document",
  evidence_revision: "Evidence file",
  evidence_version: "Evidence file",
  evidence_document_version: "Evidence file version",
  control_document_pin: "Control evidence link",
  control_evidence_link: "Control evidence link",
  document_container: "Policy container",
  managed_document: "Policy",
  document_revision: "Policy revision",
  policy: "Policy",
  program_policy: "Policy",
  policy_revision: "Policy revision",
  policy_version: "Policy version",
  policy_control_link: "Policy-control link",
  program_policy_control_link: "Policy-control link",
  requirement_mapping: "Requirement mapping",
  framework_requirement_mapping: "Requirement mapping",
  requirement_node: "Framework requirement",
  requirement_assessment: "Requirement assessment",
  compliance_assessment: "Compliance assessment",
  framework: "Framework",
  framework_readiness: "Framework readiness",
  control_readiness: "Control readiness",
  monitoring_test: "Monitoring test",
  audit: "Audit",
  audit_request: "Audit request",
  access_review: "Access review",
  task: "Task",
  task_node: "Task",
  task_template: "Task template",
  vendor: "Vendor",
  risk: "Risk",
  asset: "Asset",
  personnel: "Personnel",
  device: "Device",
  user: "User",
  folder: "Folder",
  "core.riskscenario": "Risk scenario",
  "core.riskassessment": "Risk assessment",
  "core.riskmatrix": "Risk matrix",
  "core.riskacceptance": "Risk acceptance",
  "core.asset": "Asset",
  "core.threat": "Threat",
  "core.perimeter": "Perimeter",
  "core.project": "Project",
  "core.incident": "Incident",
  "core.securityexception": "Security exception",
  "core.finding": "Finding",
  "core.findingsassessment": "Findings assessment",
  "core.referencecontrol": "Reference control",
  "ebios_rm.ebiosrmstudy": "EBIOS RM study",
  "privacy.processing": "Processing activity",
  "tprm.entity": "Third-party entity",
  "tprm.entityassessment": "Third-party assessment",
  "tprm.solution": "Third-party solution",
};

const reasonCodeLabels: Record<string, string> = {
  unmapped_framework: "Framework not matched to an active or shipped pack",
  unmapped_requirement_code: "Requirement code not found in matched framework",
  requirement_is_section: "Requirement is a section heading, not a mappable requirement",
  dangling_source_reference: "Referenced source record is missing from the archive",
  missing_attachment_file: "Attachment file referenced by revision is missing from the archive",
  attachment_digest_mismatch: "Attachment file digest does not match the archive manifest",
  attachment_size_mismatch: "Attachment file size does not match the archive manifest",
  unresolved_owner_email: "Owner email does not match an active operator; assigned to importing operator",
  multiple_owners_not_supported: "Additional control owners were not imported",
  policy_not_imported_for_link: "Policy could not be imported, so its control link was skipped",
  evidence_without_revision: "Evidence record has no file revision to import",
  evidence_not_imported_for_link: "Evidence could not be imported, so its control link was skipped",
  duplicate_source_record: "Duplicate source record in archive; first entry kept",
  unsupported_file_type: "File type is outside the allowed evidence formats (PDF, PNG, JPEG, TXT, CSV)",
  file_too_large: "File exceeds the evidence size limit",
  empty_file: "File is empty (0 bytes)",
  unsafe_file_name: "File name contains disallowed characters or an extension mismatch",
  missing_collection_date: "Evidence revision has no valid collection date",
  unsupported_evidence_link: "External URL evidence links are not imported as stored files",
  empty_control_title: "Control has no title and could not be imported",
  invalid_external_code: "External code does not meet Open Compliance validation rules",
  field_truncated: "Field text exceeded the maximum length and was truncated",
  policy_exceeds_char_limit: "Converted plain-text policy exceeds the 16,000-character limit",
  binary_only_policy: "Policy has only a binary file attachment and no extractable text",
  empty_policy_content: "Policy has no extractable plain text",
  policy_disallowed_characters: "Policy text contains disallowed control characters",
  policy_unsupported_markup: "Policy text contains unsupported Markdown formatting",
  policy_embedded_images_stripped: "Embedded images were removed when converting HTML policy to plain text",
  unsupported_field: "Source field has no equivalent field in Open Compliance",
  unsupported_source_model: "Source entity type is outside the supported migration scope",
  unsupported_source_entity: "Source entity type is outside the supported migration scope",
  unsupported_artifact_type: "Evidence artifact is not a downloadable file",
  external_policy_not_supported: "External policy link has no plain-text content to import",
  discarded_policy_version: "Discarded policy version was skipped",
  expand_truncation_detected: "Source subcollection hit the 10-item expansion cap without companion pagination",
  missing_policy_control_expand: "Policy was exported without expanded control links",
  unmigrated_monitoring_test_link: "Control references a source monitoring test; no live check link was created",
  outside_observation_period: "Evidence date falls outside the selected observation period",
  source_assessment_status_not_imported: "Source compliance assessment status kept as provenance only; never creates a passing check",
  source_assessment_verdict_not_imported: "Source assessment verdict kept as provenance only; never creates a passing check",
  source_task_result_not_imported: "Source task completion kept as provenance only; never creates a passing check",
  source_monitoring_test_not_imported: "Source monitoring test verdict kept as provenance only; never creates a passing check",
  source_readiness_flag_not_imported: "Source readiness flag kept as provenance only; never creates a passing check",
  source_audit_status_not_imported: "Source audit status kept as provenance only; never creates a passing check",
};

const categoryLabels: Record<MigrationFindingCategory, string> = {
  missing_link: "Missing link",
  unsupported_field: "Unsupported",
  unsupported_entity: "Unsupported item",
  outside_period: "Outside observation period",
  validation_rejected: "Validation rejected",
  no_inferred_pass: "Provenance only",
};

const FRAMEWORK_SLUGS: ReadonlyArray<[RegExp, string]> = [
  [/\baicpa-soc2-security\/2017\b/gi, "SOC 2 (2017)"],
  [/\baicpa-soc2-availability\/2017\b/gi, "SOC 2 Availability (2017)"],
  [/\baicpa-soc2-confidentiality\/2017\b/gi, "SOC 2 Confidentiality (2017)"],
  [/\baicpa-soc2-processing-integrity\/2017\b/gi, "SOC 2 Processing Integrity (2017)"],
  [/\baicpa-soc2-privacy\/2017\b/gi, "SOC 2 Privacy (2017)"],
  [/\biso-iec-27001\/2022\b/gi, "ISO/IEC 27001 (2022)"],
  [/\buk-gdpr\/2016-679-uk-2026-09-30\b/gi, "UK GDPR"],
  [/\beu-gdpr\/2016-679\b/gi, "GDPR (2016/679)"],
  [/\beu-nis2\/2022-2555-2024-2690\b/gi, "NIS2"],
  [/\beu-dora\/2022-2554-l2-2024-2025\b/gi, "DORA"],
  [/\beu-ai-act\/2024-1689-2026-07-27\b/gi, "EU AI Act"],
  [/\beu-cra\/2024-2847\b/gi, "CRA"],
  [/\buk-cyber-essentials\/v3\.3\b/gi, "Cyber Essentials"],
  [/\btr-kvkk\/6698-2024\b/gi, "KVKK (6698)"],
  [/\btr-big-rehberi\/1\.1-2026-03\b/gi, "BİG Rehberi (1.1)"],
  [/\bau-essential-eight\/2023-11-ism-2026\.09\.4\b/gi, "Essential Eight (2023)"],
  [/\bnist-csf\/2\.0\b/gi, "NIST CSF 2.0"],
  [/\bnist-sp-800-53\/r5-5\.2\.0\b/gi, "NIST SP 800-53 Rev. 5"],
  [/\bnist-sp-800-171\/r3\b/gi, "NIST SP 800-171 Rev. 3"],
  [/\bcmmc\/2\.0-32cfr170\b/gi, "CMMC 2.0"],
  [/\bfedramp\/cr26-v33\b/gi, "FedRAMP"],
  [/\bnist-ai-rmf\/1\.0\b/gi, "NIST AI RMF 1.0"],
  [/\bhipaa-security-rule\/45cfr164c-2020\b/gi, "HIPAA Security Rule"],
  [/\bccpa-cpra\/2026\b/gi, "CCPA and CPRA"],
  [/\bnydfs-500\/23nycrr500-2023\b/gi, "NYDFS Part 500"],
  [/\bca-pipeda\/2025-03-04\b/gi, "PIPEDA"],
  [/\bftc-safeguards\/16cfr314-2024\b/gi, "FTC Safeguards Rule"],
  [/\bpci-dss\/4\.0\.1\b/gi, "PCI DSS 4.0.1"],
  [/\baicpa-soc2-security\b/gi, "SOC 2"],
  [/\baicpa-soc2-availability\b/gi, "SOC 2 Availability"],
  [/\baicpa-soc2-confidentiality\b/gi, "SOC 2 Confidentiality"],
  [/\baicpa-soc2-processing-integrity\b/gi, "SOC 2 Processing Integrity"],
  [/\baicpa-soc2-privacy\b/gi, "SOC 2 Privacy"],
  [/\biso-iec-27001\b/gi, "ISO/IEC 27001"],
  [/\buk-gdpr\b/gi, "UK GDPR"],
  [/\beu-gdpr\b/gi, "GDPR"],
  [/\beu-nis2\b/gi, "NIS2"],
  [/\beu-dora\b/gi, "DORA"],
  [/\beu-ai-act\b/gi, "EU AI Act"],
  [/\beu-cra\b/gi, "CRA"],
  [/\buk-cyber-essentials\b/gi, "Cyber Essentials"],
  [/\btr-kvkk\b/gi, "KVKK"],
  [/\btr-big-rehberi\b/gi, "BİG Rehberi"],
  [/\bau-essential-eight\b/gi, "Essential Eight"],
  [/\bnist-csf\b/gi, "NIST CSF"],
  [/\bnist-sp-800-53\b/gi, "NIST SP 800-53"],
  [/\bnist-sp-800-171\b/gi, "NIST SP 800-171"],
  [/\bcmmc\b/gi, "CMMC"],
  [/\bfedramp\b/gi, "FedRAMP"],
  [/\bnist-ai-rmf\b/gi, "NIST AI RMF"],
  [/\bhipaa-security-rule\b/gi, "HIPAA Security Rule"],
  [/\bccpa-cpra\b/gi, "CCPA and CPRA"],
  [/\bnydfs-500\b/gi, "NYDFS Part 500"],
  [/\bca-pipeda\b/gi, "PIPEDA"],
  [/\bftc-safeguards\b/gi, "FTC Safeguards Rule"],
  [/\bpci-dss\b/gi, "PCI DSS"],
];

const FRAMEWORK_ENTITY_TYPES: ReadonlySet<string> = new Set([
  "framework",
  "framework_readiness",
  "requirement_mapping",
  "framework_requirement_mapping",
  "requirement_node",
  "compliance_assessment",
  "requirement_assessment",
  "audit",
]);

const FILE_ENTITY_TYPES: ReadonlySet<string> = new Set([
  "evidence_artifact",
  "evidence_document",
  "evidence_document_version",
  "evidence_version",
  "evidence_revision",
  "control_document_pin",
  "control_evidence_link",
]);

/**
 * Resolves a framework mark ID strictly from the API's `frameworkKey`, never by parsing names.
 * Unmatched framework, requirement-mapping, framework-assessment, and audit rows receive the neutral fallback mark.
 */
export function frameworkMarkId(entityType: string, frameworkKey: string | null | undefined): string | undefined {
  const key = frameworkKey?.trim();
  if (key) return key;
  return FRAMEWORK_ENTITY_TYPES.has(entityType) ? "unknown-framework" : undefined;
}

/** Whether a migrated link's content digest belongs to a stored file rather than plain-text content. */
export function isFileContentLink(targetEntityType: string, sourceEntityType: string): boolean {
  return FILE_ENTITY_TYPES.has(targetEntityType) || FILE_ENTITY_TYPES.has(sourceEntityType);
}

/** Replaces raw Open Compliance framework pack slugs with readable names. */
export function formatFrameworkText(text: string): string {
  let formatted = text;
  for (const [pattern, name] of FRAMEWORK_SLUGS) {
    formatted = formatted.replace(pattern, name);
  }
  return formatted;
}

export function entityTypeLabel(kind: string): string {
  if (Object.hasOwn(entityTypeLabels, kind)) return entityTypeLabels[kind]!;
  const bare = kind.includes(".") ? kind.slice(kind.lastIndexOf(".") + 1) : kind;
  const spaced = bare.replaceAll("_", " ").trim();
  return spaced ? `${spaced[0]!.toUpperCase()}${spaced.slice(1)}` : kind;
}

export function reasonCodeLabel(code: string): string {
  return reasonCodeLabels[code] ?? code.replaceAll("_", " ");
}

export function categoryLabel(category: MigrationFindingCategory): string {
  return categoryLabels[category];
}

export function formatObservationPeriod(period: ObservationPeriod | null): string {
  if (!period) return "All dates";
  if (period.kind === "as_of") return `On or before ${formatDate(period.asOfOn)}`;
  return `${formatDate(period.periodFrom)} – ${formatDate(period.periodUntil)}`;
}

/** Formats an import record's display title from its archive filename or source workspace. */
export function importDisplayTitle(summary: Pick<MigrationImportSummary, "archiveFileName" | "sourceWorkspaceName" | "sourcePlatform">): string {
  if (summary.archiveFileName?.trim()) return summary.archiveFileName.trim();
  if (summary.sourceWorkspaceName?.trim()) return `${sourcePlatformLabels[summary.sourcePlatform]} · ${summary.sourceWorkspaceName.trim()}`;
  return `${sourcePlatformLabels[summary.sourcePlatform]} import`;
}

/** Counts every preserved record (created + reused) in a preview or completed import. */
export function totalPreserved(counts: MigrationCounts): number {
  return (
    counts.controlsCreated + counts.controlsReused
    + counts.evidenceDocumentsCreated + counts.evidenceDocumentsReused
    + counts.evidenceVersionsCreated + counts.evidenceVersionsReused
    + counts.controlDocumentPinsCreated + counts.controlDocumentPinsReused
    + counts.policiesCreated + counts.policiesReused
    + counts.requirementMappingsCreated + counts.requirementMappingsReused
    + counts.policyControlLinksCreated + counts.policyControlLinksReused
  );
}

/** Counts all unresolved items (missing links, unsupported, outside period, provenance-only). */
export function totalUnresolved(counts: MigrationCounts): number {
  return counts.missingLinks + counts.unsupportedItems + counts.outsidePeriodEvidence + counts.provenanceOnlyItems;
}

/** Compact summary sentence for one import row's preserved counts. */
export function preservedSummary(counts: MigrationCounts): string {
  const controls = counts.controlsCreated + counts.controlsReused;
  const documents = counts.evidenceDocumentsCreated + counts.evidenceDocumentsReused;
  const policies = counts.policiesCreated + counts.policiesReused;
  const parts: string[] = [];
  if (controls > 0) parts.push(`${controls} ${controls === 1 ? "control" : "controls"}`);
  if (documents > 0) parts.push(`${documents} ${documents === 1 ? "evidence document" : "evidence documents"}`);
  if (policies > 0) parts.push(`${policies} ${policies === 1 ? "policy" : "policies"}`);
  return parts.length > 0 ? parts.join(", ") : "No records migrated";
}

/** Links a migrated Open Compliance target record to its native screen when one exists. */
export function targetRecordHref(targetEntityType: string, targetId: string): string | undefined {
  if (targetEntityType === "control" || targetEntityType === "program_control") {
    return workspaceHref("controls", { control: targetId });
  }
  if (targetEntityType === "evidence_document") {
    return workspaceHref("evidence", { section: "documents", document: targetId });
  }
  if (targetEntityType === "policy" || targetEntityType === "program_policy") {
    return workspaceHref("policies");
  }
  return undefined;
}

const ISO_DATE_IN_TEXT = /\b\d{4}-\d{2}-\d{2}\b/g;

/** Replaces standalone ISO dates and raw framework slugs in server detail sentences with readable formats. */
export function formatDetailText(text: string): string {
  return formatFrameworkText(text.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso)));
}

/** Maps a migration API error into a clear operator-facing message. */
export function migrationErrorMessage(
  code: string | undefined,
  action: "preview" | "import",
  sourcePlatform: SourcePlatform = "ciso_assistant",
): string {
  switch (code) {
    case "archive_empty":
      return sourcePlatform === "drata"
        ? "The uploaded snapshot is empty. Choose a Drata (.tar.gz or .json) snapshot."
        : "The uploaded archive is empty. Choose a CISO Assistant (.tar.gz) archive.";
    case "archive_too_large":
      return "The file exceeds the server size limit.";
    case "archive_invalid":
      return sourcePlatform === "drata"
        ? "The file could not be read as a valid Drata (.tar.gz or .json) snapshot."
        : "The archive could not be read as a valid CISO Assistant (.tar.gz) export.";
    case "archive_digest_mismatch":
      return "The file changed after the preview was generated. Preview again before confirming.";
    case "upload_offset_mismatch":
      return "The upload fell out of order. Try uploading the file again.";
    case "not_found":
      return "The upload session expired or could not be found. Try uploading the file again.";
    case "document_storage_unavailable":
      return "Private document storage is not set up on this server, so evidence files from this export cannot be stored yet.";
    case "request_id_reused":
      return "This import request conflicted with a previous request. Preview again and retry.";
    case "invalid_request":
      return "Check the source platform, observation period, and default review date, then try again.";
    default:
      return action === "preview"
        ? "Could not preview the export. Try again."
        : "Could not run the migration. Try again.";
  }
}
