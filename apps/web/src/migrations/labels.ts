import { formatNumber, i18n } from "../i18n";
import english from "../i18n/en/workspace-admin.json";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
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
  if (bytes < KB) return translate("migrations.labels.size.bytes", { value: formatInlineCount(bytes) });
  if (bytes < MB) return translate("migrations.labels.size.kb", { value: formatInlineCount(Math.round(bytes / KB)) });
  const mb = bytes / MB;
  const digits = Number.isInteger(mb) ? 0 : 1;
  return translate("migrations.labels.size.mb", {
    value: formatNumber(mb, {
      useGrouping: i18n.language !== "en",
      minimumFractionDigits: digits,
      maximumFractionDigits: digits,
    }),
  });
}

export const sourcePlatformLabels: Record<SourcePlatform, string> = {
  get ciso_assistant() { return translate("migrations.labels.platform.ciso_assistant"); },
  get drata() { return translate("migrations.labels.platform.drata"); },
};

export const sourcePlatformFileAccept: Record<SourcePlatform, string> = {
  ciso_assistant: ".tar.gz,.tgz,application/gzip,application/x-gzip",
  drata: ".tar.gz,.tgz,.json,application/gzip,application/x-gzip,application/json",
};

export const sourcePlatformFileLabel: Record<SourcePlatform, string> = {
  get ciso_assistant() { return translate("migrations.labels.file.ciso_assistant"); },
  get drata() { return translate("migrations.labels.file.drata"); },
};

export function sourcePlatformMissingFileMessage(sourcePlatform: SourcePlatform): string {
  return translate(`migrations.labels.missingFile.${sourcePlatform}`);
}

/** Builds plain-language file-input guidance from live server settings without hardcoding byte limits. */
export function fileInputDescription(
  sourcePlatform: SourcePlatform,
  settings?: MigrationLimitSettings,
): string {
  const extensions = translate(`migrations.labels.extension.${sourcePlatform}`);
  if (!settings) return translate("migrations.labels.fileHint", { extensions });
  const fileLimit = formatMegabytes(settings.maxEvidenceFileBytes);
  return settings.maxStagedArchiveBytes === null
    ? translate("migrations.labels.fileLimit", { extensions, fileLimit })
    : translate("migrations.labels.archiveLimit", {
      extensions, fileLimit, archiveLimit: formatMegabytes(settings.maxStagedArchiveBytes),
    });
}

const entityTypeKeys: Record<string, string> = {
  applied_control: "migrations.labels.entity.control",
  control: "migrations.labels.entity.control",
  program_control: "migrations.labels.entity.control",
  evidence: "migrations.labels.entity.evidence",
  evidence_artifact: "migrations.labels.entity.evidence_artifact",
  evidence_document: "migrations.labels.entity.evidence_document",
  evidence_revision: "migrations.labels.entity.evidence_file",
  evidence_version: "migrations.labels.entity.evidence_file",
  evidence_document_version: "migrations.labels.entity.evidence_file_version",
  control_document_pin: "migrations.labels.entity.control_evidence_link",
  control_evidence_link: "migrations.labels.entity.control_evidence_link",
  document_container: "migrations.labels.entity.policy_container",
  managed_document: "migrations.labels.entity.policy",
  document_revision: "migrations.labels.entity.policy_revision",
  policy: "migrations.labels.entity.policy",
  program_policy: "migrations.labels.entity.policy",
  policy_revision: "migrations.labels.entity.policy_revision",
  policy_version: "migrations.labels.entity.policy_version",
  policy_control_link: "migrations.labels.entity.policy_control_link",
  program_policy_control_link: "migrations.labels.entity.policy_control_link",
  requirement_mapping: "migrations.labels.entity.requirement_mapping",
  framework_requirement_mapping: "migrations.labels.entity.requirement_mapping",
  requirement_node: "migrations.labels.entity.framework_requirement",
  requirement_assessment: "migrations.labels.entity.requirement_assessment",
  compliance_assessment: "migrations.labels.entity.compliance_assessment",
  framework: "migrations.labels.entity.framework",
  framework_readiness: "migrations.labels.entity.framework_readiness",
  control_readiness: "migrations.labels.entity.control_readiness",
  monitoring_test: "migrations.labels.entity.monitoring_test",
  audit: "migrations.labels.entity.audit",
  audit_request: "migrations.labels.entity.audit_request",
  access_review: "migrations.labels.entity.access_review",
  task: "migrations.labels.entity.task",
  task_node: "migrations.labels.entity.task",
  task_template: "migrations.labels.entity.task_template",
  vendor: "migrations.labels.entity.vendor",
  risk: "migrations.labels.entity.risk",
  asset: "migrations.labels.entity.asset",
  personnel: "migrations.labels.entity.personnel",
  device: "migrations.labels.entity.device",
  user: "migrations.labels.entity.user",
  folder: "migrations.labels.entity.folder",
  control_test_link: "migrations.labels.entity.control_test_link",
  "core.vulnerability": "migrations.labels.entity.vulnerability",
  "core.entity": "migrations.labels.entity.entity",
  "core.representative": "migrations.labels.entity.representative",
  "core.solution": "migrations.labels.entity.solution",
  "core.contract": "migrations.labels.entity.contract",
  "core.stakeholder": "migrations.labels.entity.stakeholder",
  "core.processing": "migrations.labels.entity.processing",
  "core.personaldata": "migrations.labels.entity.personaldata",
  "core.purpose": "migrations.labels.entity.purpose",
  "core.datasubject": "migrations.labels.entity.datasubject",
  "core.datarecipient": "migrations.labels.entity.datarecipient",
  "core.datatransfer": "migrations.labels.entity.datatransfer",
  "core.filteringlabel": "migrations.labels.entity.filteringlabel",
  "core.organisationobjective": "migrations.labels.entity.organisationobjective",
  "core.riskscenario": "migrations.labels.entity.risk_scenario",
  "core.riskassessment": "migrations.labels.entity.risk_assessment",
  "core.riskmatrix": "migrations.labels.entity.risk_matrix",
  "core.riskacceptance": "migrations.labels.entity.risk_acceptance",
  "core.asset": "migrations.labels.entity.asset",
  "core.threat": "migrations.labels.entity.threat",
  "core.perimeter": "migrations.labels.entity.perimeter",
  "core.project": "migrations.labels.entity.project",
  "core.incident": "migrations.labels.entity.incident",
  "core.securityexception": "migrations.labels.entity.security_exception",
  "core.finding": "migrations.labels.entity.finding",
  "core.findingsassessment": "migrations.labels.entity.findings_assessment",
  "core.referencecontrol": "migrations.labels.entity.reference_control",
  "ebios_rm.ebiosrmstudy": "migrations.labels.entity.ebios_rm_study",
  "privacy.processing": "migrations.labels.entity.processing_activity",
  "tprm.entity": "migrations.labels.entity.third_party_entity",
  "tprm.entityassessment": "migrations.labels.entity.third_party_assessment",
  "tprm.solution": "migrations.labels.entity.third_party_solution",
};

// Some API details repeat the finding summary. Match those before localizing so they still collapse.
const detailKeys = new Map<string, string>([
  ...Object.entries(english.migrations.labels.reason).map(([code, text]) => [text, `migrations.labels.reason.${code}`] as const),
  ...Object.entries(english.migrations.labels.detail).map(([code, text]) => [text, `migrations.labels.detail.${code}`] as const),
]);

const categoryKeys: Record<MigrationFindingCategory, string> = {
  missing_link: "migrations.labels.category.missing_link",
  unsupported_field: "migrations.labels.category.unsupported_field",
  unsupported_entity: "migrations.labels.category.unsupported_entity",
  outside_period: "migrations.labels.category.outside_period",
  validation_rejected: "migrations.labels.category.validation_rejected",
  no_inferred_pass: "migrations.labels.category.no_inferred_pass",
};

const FRAMEWORK_SLUGS: ReadonlyArray<[RegExp, string]> = [
  [/\baicpa-soc2-security\/2017\b/gi, "migrations.labels.framework.soc_2_2017"],
  [/\baicpa-soc2-availability\/2017\b/gi, "migrations.labels.framework.soc_2_availability_2017"],
  [/\baicpa-soc2-confidentiality\/2017\b/gi, "migrations.labels.framework.soc_2_confidentiality_2017"],
  [/\baicpa-soc2-processing-integrity\/2017\b/gi, "migrations.labels.framework.soc_2_processing_integrity_2017"],
  [/\baicpa-soc2-privacy\/2017\b/gi, "migrations.labels.framework.soc_2_privacy_2017"],
  [/\biso-iec-27001\/2022\b/gi, "migrations.labels.framework.iso_iec_27001_2022"],
  [/\buk-gdpr\/2016-679-uk-2026-09-30\b/gi, "migrations.labels.framework.uk_gdpr"],
  [/\beu-gdpr\/2016-679\b/gi, "migrations.labels.framework.gdpr_2016_679"],
  [/\beu-nis2\/2022-2555-2024-2690\b/gi, "migrations.labels.framework.nis2"],
  [/\beu-dora\/2022-2554-l2-2024-2025\b/gi, "migrations.labels.framework.dora"],
  [/\beu-ai-act\/2024-1689-2026-07-27\b/gi, "migrations.labels.framework.eu_ai_act"],
  [/\beu-cra\/2024-2847\b/gi, "migrations.labels.framework.cra"],
  [/\buk-cyber-essentials\/v3\.3\b/gi, "migrations.labels.framework.cyber_essentials"],
  [/\btr-kvkk\/6698-2024\b/gi, "migrations.labels.framework.kvkk_6698"],
  [/\btr-big-rehberi\/1\.1-2026-03\b/gi, "migrations.labels.framework.big_rehberi_1_1"],
  [/\bau-essential-eight\/2023-11-ism-2026\.09\.4\b/gi, "migrations.labels.framework.essential_eight_2023"],
  [/\bnist-csf\/2\.0\b/gi, "migrations.labels.framework.nist_csf_2_0"],
  [/\bnist-sp-800-53\/r5-5\.2\.0\b/gi, "migrations.labels.framework.nist_sp_800_53_rev_5"],
  [/\bnist-sp-800-171\/r3\b/gi, "migrations.labels.framework.nist_sp_800_171_rev_3"],
  [/\bcmmc\/2\.0-32cfr170\b/gi, "migrations.labels.framework.cmmc_2_0"],
  [/\bfedramp\/cr26-v33\b/gi, "migrations.labels.framework.fedramp"],
  [/\bnist-ai-rmf\/1\.0\b/gi, "migrations.labels.framework.nist_ai_rmf_1_0"],
  [/\bhipaa-security-rule\/45cfr164c-2020\b/gi, "migrations.labels.framework.hipaa_security_rule"],
  [/\bccpa-cpra\/2026\b/gi, "migrations.labels.framework.ccpa_and_cpra"],
  [/\bnydfs-500\/23nycrr500-2023\b/gi, "migrations.labels.framework.nydfs_part_500"],
  [/\bca-pipeda\/2025-03-04\b/gi, "migrations.labels.framework.pipeda"],
  [/\bftc-safeguards\/16cfr314-2024\b/gi, "migrations.labels.framework.ftc_safeguards_rule"],
  [/\bpci-dss\/4\.0\.1\b/gi, "migrations.labels.framework.pci_dss_4_0_1"],
  [/\baicpa-soc2-security\b/gi, "migrations.labels.framework.soc_2"],
  [/\baicpa-soc2-availability\b/gi, "migrations.labels.framework.soc_2_availability"],
  [/\baicpa-soc2-confidentiality\b/gi, "migrations.labels.framework.soc_2_confidentiality"],
  [/\baicpa-soc2-processing-integrity\b/gi, "migrations.labels.framework.soc_2_processing_integrity"],
  [/\baicpa-soc2-privacy\b/gi, "migrations.labels.framework.soc_2_privacy"],
  [/\biso-iec-27001\b/gi, "migrations.labels.framework.iso_iec_27001"],
  [/\buk-gdpr\b/gi, "migrations.labels.framework.uk_gdpr"],
  [/\beu-gdpr\b/gi, "migrations.labels.framework.gdpr"],
  [/\beu-nis2\b/gi, "migrations.labels.framework.nis2"],
  [/\beu-dora\b/gi, "migrations.labels.framework.dora"],
  [/\beu-ai-act\b/gi, "migrations.labels.framework.eu_ai_act"],
  [/\beu-cra\b/gi, "migrations.labels.framework.cra"],
  [/\buk-cyber-essentials\b/gi, "migrations.labels.framework.cyber_essentials"],
  [/\btr-kvkk\b/gi, "migrations.labels.framework.kvkk"],
  [/\btr-big-rehberi\b/gi, "migrations.labels.framework.big_rehberi"],
  [/\bau-essential-eight\b/gi, "migrations.labels.framework.essential_eight"],
  [/\bnist-csf\b/gi, "migrations.labels.framework.nist_csf"],
  [/\bnist-sp-800-53\b/gi, "migrations.labels.framework.nist_sp_800_53"],
  [/\bnist-sp-800-171\b/gi, "migrations.labels.framework.nist_sp_800_171"],
  [/\bcmmc\b/gi, "migrations.labels.framework.cmmc"],
  [/\bfedramp\b/gi, "migrations.labels.framework.fedramp"],
  [/\bnist-ai-rmf\b/gi, "migrations.labels.framework.nist_ai_rmf"],
  [/\bhipaa-security-rule\b/gi, "migrations.labels.framework.hipaa_security_rule"],
  [/\bccpa-cpra\b/gi, "migrations.labels.framework.ccpa_and_cpra"],
  [/\bnydfs-500\b/gi, "migrations.labels.framework.nydfs_part_500"],
  [/\bca-pipeda\b/gi, "migrations.labels.framework.pipeda"],
  [/\bftc-safeguards\b/gi, "migrations.labels.framework.ftc_safeguards_rule"],
  [/\bpci-dss\b/gi, "migrations.labels.framework.pci_dss"],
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
  for (const [pattern, key] of FRAMEWORK_SLUGS) {
    formatted = formatted.replace(pattern, () => translate(key));
  }
  return formatted;
}

export function entityTypeLabel(kind: string): string {
  if (Object.hasOwn(entityTypeKeys, kind)) return translate(entityTypeKeys[kind]!);
  const bare = kind.includes(".") ? kind.slice(kind.lastIndexOf(".") + 1) : kind;
  const spaced = bare.replaceAll("_", " ").trim();
  return spaced ? `${spaced[0]!.toUpperCase()}${spaced.slice(1)}` : kind;
}

export function reasonCodeLabel(code: string): string {
  return Object.hasOwn(english.migrations.labels.reason, code)
    ? translate(`migrations.labels.reason.${code}`)
    : code.replaceAll("_", " ");
}

export function categoryLabel(category: MigrationFindingCategory): string {
  return translate(categoryKeys[category]);
}

export function formatObservationPeriod(period: ObservationPeriod | null): string {
  if (!period) return translate("migrations.labels.period.all");
  if (period.kind === "as_of") {
    return translate("migrations.labels.period.asOf", { date: formatDate(period.asOfOn) });
  }
  return translate("migrations.labels.period.range", {
    start: formatDate(period.periodFrom), end: formatDate(period.periodUntil),
  });
}

/** Formats an import record's display title from its archive filename or source workspace. */
export function importDisplayTitle(summary: Pick<MigrationImportSummary, "archiveFileName" | "sourceWorkspaceName" | "sourcePlatform">): string {
  if (summary.archiveFileName?.trim()) return summary.archiveFileName.trim();
  const platform = sourcePlatformLabels[summary.sourcePlatform];
  const workspace = summary.sourceWorkspaceName?.trim();
  return workspace
    ? translate("migrations.labels.title.workspace", { platform, workspace })
    : translate("migrations.labels.title.fallback", { platform });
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
  if (controls > 0) parts.push(translate("migrations.labels.summary.controls", { count: controls, value: formatInlineCount(controls) }));
  if (documents > 0) parts.push(translate("migrations.labels.summary.documents", { count: documents, value: formatInlineCount(documents) }));
  if (policies > 0) parts.push(translate("migrations.labels.summary.policies", { count: policies, value: formatInlineCount(policies) }));
  return parts.length > 0 ? parts.join(", ") : translate("migrations.labels.summary.empty");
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
  const key = detailKeys.get(text);
  if (key) return translate(key);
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
      return translate(`migrations.labels.error.empty.${sourcePlatform}`);
    case "archive_too_large":
      return translate("migrations.labels.error.tooLarge");
    case "archive_invalid":
      return translate(`migrations.labels.error.invalid.${sourcePlatform}`);
    case "archive_digest_mismatch":
      return translate("migrations.labels.error.changed");
    case "upload_offset_mismatch":
      return translate("migrations.labels.error.offset");
    case "not_found":
      return translate("migrations.labels.error.expired");
    case "document_storage_unavailable":
      return translate("migrations.labels.error.storage");
    case "request_id_reused":
      return translate("migrations.labels.error.conflict");
    case "invalid_request":
      return translate("migrations.labels.error.invalidRequest");
    default:
      return translate(`migrations.labels.error.${action}`);
  }
}
