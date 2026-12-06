import { workspaceHref } from "../routes/paths";
import { formatDate } from "../ui/format";
import type {
  MigrationCounts,
  MigrationFindingCategory,
  MigrationImportSummary,
  ObservationPeriod,
  SourcePlatform,
} from "./transport";

export const MIGRATIONS_DESCRIPTION =
  "Rehearse and run imports from another compliance platform, and review past reports.";

export const PROVENANCE_BOUNDARY_NOTE =
  "Source passed tests, compliant assessments, and ready flags are recorded as provenance only. They never create passing checks or linked check evidence.";

export const sourcePlatformLabels: Record<SourcePlatform, string> = {
  ciso_assistant: "CISO Assistant",
};

const entityTypeLabels: Record<string, string> = {
  applied_control: "Control",
  control: "Control",
  program_control: "Control",
  evidence: "Evidence",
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
  policy_control_link: "Policy-control link",
  program_policy_control_link: "Policy-control link",
  requirement_mapping: "Requirement mapping",
  framework_requirement_mapping: "Requirement mapping",
  requirement_node: "Framework requirement",
  requirement_assessment: "Requirement assessment",
  compliance_assessment: "Compliance assessment",
  framework: "Framework",
  task_node: "Task",
  task_template: "Task template",
  user: "User",
  folder: "Folder",
};

const reasonCodeLabels: Record<string, string> = {
  unmapped_framework: "Framework not matched to an active or shipped pack",
  unmapped_requirement_code: "Requirement code not found in matched framework",
  requirement_is_section: "Requirement is a section heading, not a mappable requirement",
  dangling_source_reference: "Referenced source record is missing from the archive",
  missing_attachment: "Attachment file referenced by revision is missing from the archive",
  missing_attachment_file: "Attachment file referenced by revision is missing from the archive",
  attachment_hash_mismatch: "Attachment file digest does not match the archive manifest",
  attachment_digest_mismatch: "Attachment file digest does not match the archive manifest",
  attachment_size_mismatch: "Attachment file size does not match the archive manifest",
  unresolved_owner_email: "Owner email does not match an active operator; assigned to importing operator",
  multiple_owners_not_supported: "Additional control owners were not imported",
  policy_not_imported_for_link: "Policy could not be imported, so its control link was skipped",
  unsupported_file_type: "File type is outside the allowed evidence formats (PDF, PNG, JPEG, TXT, CSV)",
  file_too_large: "File exceeds the evidence size limit",
  empty_file: "File is empty (0 bytes)",
  invalid_file_name: "File name contains disallowed characters or extension mismatch",
  unsafe_file_name: "File name contains disallowed characters or extension mismatch",
  missing_collection_date: "Evidence revision has no valid collection date",
  unsupported_evidence_link: "External URL evidence links are not imported as stored files",
  empty_control_title: "Control has no title and could not be imported",
  invalid_external_code: "External code does not meet Open Compliance validation rules",
  field_truncated: "Field text exceeded the maximum length and was truncated",
  policy_too_long: "Converted plain-text policy exceeds the 16,000-character limit",
  policy_exceeds_char_limit: "Converted plain-text policy exceeds the 16,000-character limit",
  policy_binary_only: "Policy has only a binary file attachment and no extractable text",
  binary_only_policy: "Policy has only a binary file attachment and no extractable text",
  policy_empty: "Policy has no extractable plain text",
  empty_policy_content: "Policy has no extractable plain text",
  policy_disallowed_formatting: "Policy text contains disallowed formatting or control characters",
  policy_disallowed_characters: "Policy text contains disallowed control characters",
  policy_unsupported_markup: "Policy text contains unsupported Markdown formatting",
  policy_embedded_images_stripped: "Embedded images were removed when converting HTML policy to plain text",
  unsupported_field: "Source field has no equivalent field in Open Compliance",
  unsupported_control_fields: "Source control fields have no equivalent column in Open Compliance",
  unsupported_source_model: "Source entity type is outside the supported migration scope",
  outside_observation_period: "Evidence date falls outside the selected observation period",
  evidence_outside_observation_period: "Evidence date falls outside the selected observation period",
  source_assessment_status_not_imported: "Source compliance assessment status kept as provenance only; never creates a passing check",
  source_assessment_verdict_not_imported: "Source assessment verdict kept as provenance only; never creates a passing check",
  source_task_result_not_imported: "Source task completion kept as provenance only; never creates a passing check",
  no_inferred_pass: "Source pass or ready flag kept as provenance only; never creates a passing check",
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
  [/\biso-iec-27001\/2022\b/gi, "ISO/IEC 27001 (2022)"],
  [/\beu-gdpr\/2016-679\b/gi, "GDPR (2016/679)"],
  [/\btr-kvkk\/6698-2024\b/gi, "KVKK (6698)"],
  [/\btr-big-rehberi\/1\.1-2026-03\b/gi, "BİG Rehberi (1.1)"],
  [/\bau-essential-eight\/2023-11-ism-2026\.09\.4\b/gi, "Essential Eight (2023)"],
  [/\baicpa-soc2-security\b/gi, "SOC 2"],
  [/\biso-iec-27001\b/gi, "ISO/IEC 27001"],
  [/\beu-gdpr\b/gi, "GDPR"],
  [/\btr-kvkk\b/gi, "KVKK"],
  [/\btr-big-rehberi\b/gi, "BİG Rehberi"],
  [/\bau-essential-eight\b/gi, "Essential Eight"],
];

const FRAMEWORK_MARK_MATCHERS: ReadonlyArray<[RegExp, string]> = [
  [/aicpa-soc2-security|\bsoc\s*2\b/i, "aicpa-soc2-security"],
  [/iso-iec-27001|\biso(?:\/iec)?\s*27001\b/i, "iso-iec-27001"],
  [/iso-iec-27701|\biso(?:\/iec)?\s*27701\b/i, "iso-iec-27701"],
  [/iso-iec-42001|\biso(?:\/iec)?\s*42001\b/i, "iso-iec-42001"],
  [/iso-iec-27017|\biso(?:\/iec)?\s*27017\b/i, "iso-iec-27017"],
  [/iso-iec-27018|\biso(?:\/iec)?\s*27018\b/i, "iso-iec-27018"],
  [/eu-gdpr|\bgdpr\b/i, "eu-gdpr"],
  [/eu-nis2|\bnis2\b/i, "eu-nis2"],
  [/eu-dora|\bdora\b/i, "eu-dora"],
  [/eu-ai-act|\bai\s+act\b/i, "eu-ai-act"],
  [/eu-cra|\bcyber\s+resilience\s+act\b/i, "eu-cra"],
  [/nist-csf|\bnist\s+csf\b/i, "nist-csf"],
  [/nist-sp-800-53|\b800-53\b/i, "nist-sp-800-53"],
  [/cis-controls|\bcis\s+controls\b/i, "cis-controls"],
  [/csa-ccm|\bcsa\s+ccm\b/i, "csa-ccm"],
  [/pci-dss|\bpci\s+dss\b/i, "pci-dss"],
  [/hipaa-security-rule|\bhipaa\b/i, "hipaa-security-rule"],
  [/uk-cyber-essentials|\bcyber\s+essentials\b/i, "uk-cyber-essentials"],
  [/enx-tisax|\btisax\b/i, "enx-tisax"],
  [/tr-kvkk|\bkvkk\b/i, "tr-kvkk"],
  [/tr-big-rehberi|\bb[iİ]g\s+rehberi\b/i, "tr-big-rehberi"],
  [/au-essential-eight|\bessential\s+eight\b/i, "au-essential-eight"],
];

/** Resolves a framework mark ID from `ui/marks/manifest.ts` for framework and requirement-mapping rows. */
export function frameworkMarkId(entityType: string, label: string, detail?: string | null): string | undefined {
  const isFrameworkRow = entityType === "framework";
  const isMappingRow = entityType === "requirement_mapping" || entityType === "framework_requirement_mapping";
  if (!isFrameworkRow && !isMappingRow) return undefined;
  const hay = `${label} ${detail ?? ""}`;
  for (const [pattern, id] of FRAMEWORK_MARK_MATCHERS) {
    if (pattern.test(hay)) return id;
  }
  return isFrameworkRow ? "unknown-framework" : undefined;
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
  return entityTypeLabels[kind] ?? kind.replaceAll("_", " ");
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
export function migrationErrorMessage(code: string | undefined, action: "preview" | "import"): string {
  switch (code) {
    case "archive_empty":
      return "The uploaded archive is empty. Choose a CISO Assistant backup-full (.tar.gz) archive.";
    case "archive_too_large":
      return "The archive exceeds the server size limit.";
    case "archive_invalid":
      return "The archive could not be read as a valid CISO Assistant backup-full (.tar.gz) export.";
    case "archive_digest_mismatch":
      return "The archive changed after the preview was generated. Preview the archive again before confirming.";
    case "document_storage_unavailable":
      return "Private document storage is not set up on this server, so evidence files from this archive cannot be stored yet.";
    case "request_id_reused":
      return "This import request conflicted with a previous request. Preview again and retry.";
    case "invalid_request":
      return "Check the observation period and default review date, then try again.";
    default:
      return action === "preview"
        ? "Could not preview the archive. Try again."
        : "Could not run the migration. Try again.";
  }
}
