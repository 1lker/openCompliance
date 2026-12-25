import { workspaceHref } from "../routes/paths";
import type { BarSegment } from "../ui/SegmentedBar";
import type { MigrationCounts, MigrationFindingCategory, SourcePlatform } from "./transport";

export type MigrationLimitSettings = {
  documentStorageAvailable: boolean;
  maxArchiveBytes: number;
  maxChunkBytes: number;
  maxStagedArchiveBytes: number | null;
  maxEvidenceFileBytes: number;
  allowedEvidenceTypes: string[];
};

export const sourcePlatformFileAccept: Record<SourcePlatform, string> = {
  ciso_assistant: ".tar.gz,.tgz,application/gzip,application/x-gzip",
  drata: ".tar.gz,.tgz,.json,application/gzip,application/x-gzip,application/json",
};

export const entityTypeKeys: Readonly<Record<string, string>> = {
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

export const FRAMEWORK_SLUGS: ReadonlyArray<[RegExp, string]> = [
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

/** The groups of unresolved items, in the order of the preview, each with the count the import keeps for it. */
export const UNRESOLVED_GROUPS = [
  { key: "missingLinks", categories: ["missing_link"], label: "migrations.missingLinks", variant: "warning" },
  { key: "unsupportedItems", categories: ["unsupported_field", "unsupported_entity", "validation_rejected"], label: "migrations.unsupported", variant: "accent-soft" },
  { key: "outsidePeriodEvidence", categories: ["outside_period"], label: "migrations.outside", variant: "info" },
  { key: "provenanceOnlyItems", categories: ["no_inferred_pass"], label: "migrations.provenance", variant: "neutral" },
] as const satisfies readonly {
  key: keyof MigrationCounts;
  categories: readonly MigrationFindingCategory[];
  label: string;
  variant: BarSegment["variant"];
}[];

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
