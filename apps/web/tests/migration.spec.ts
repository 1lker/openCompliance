import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Download, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { formatDetailText, formatFrameworkText } from "../src/migrations/labels";
import type {
  MigrationCounts,
  MigrationFindingItem,
  MigrationImportSummary,
  MigrationPreviewPreservedItem,
  MigrationPreviewResponse,
  MigrationReportResponse,
  MigrationSourceLink,
  MigrationUnresolvedItem,
  MigrationUploadSession,
  ObservationPeriod,
  SourcePlatform,
} from "../src/migrations/transport";
import { frameworkMarks, markAssets } from "../src/ui/marks/manifest";
import { scanAccessibility } from "./support/accessibility";
import {
  buildLargeSyntheticCisoAssistantArchive,
  buildSyntheticCisoAssistantArchive,
  CISO_FIXTURE_IDS,
  CISO_FIXTURE_PERIOD,
} from "./support/cisoAssistantFixture";
import {
  buildSyntheticDrataArchive,
  buildSyntheticDrataJson,
  DRATA_FIXTURE_IDS,
  DRATA_FIXTURE_PERIOD,
} from "./support/drataFixture";
import { manifestForm } from "./support/marks";
import { person } from "./support/people";
import { expectOneToastOnly, notifications } from "./support/toast";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};
const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" };
const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "lena-fischer", role: "tester" };
const participant: WorkspaceAccess = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" };
const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const priya = person("priya-shah", "Priya Shah");
const ALLOWED_TYPES = ["application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv"];
const MAX_BYTES = 8 * 1024 * 1024;
const syntheticArchive = buildSyntheticCisoAssistantArchive();
const syntheticDrataArchive = buildSyntheticDrataArchive();
const syntheticDrataJson = buildSyntheticDrataJson();

function sha256Prefixed(bytes: Buffer): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

const sampleCounts: MigrationCounts = {
  controlsCreated: 2,
  controlsReused: 0,
  evidenceDocumentsCreated: 1,
  evidenceDocumentsReused: 0,
  evidenceVersionsCreated: 1,
  evidenceVersionsReused: 0,
  controlDocumentPinsCreated: 1,
  controlDocumentPinsReused: 0,
  policiesCreated: 1,
  policiesReused: 0,
  requirementMappingsCreated: 2,
  requirementMappingsReused: 0,
  policyControlLinksCreated: 1,
  policyControlLinksReused: 0,
  missingLinks: 5,
  unsupportedItems: 6,
  outsidePeriodEvidence: 2,
  provenanceOnlyItems: 2,
};

const preservedRecords: MigrationPreviewPreservedItem[] = [
  {
    sourceEntityType: "control",
    sourceId: CISO_FIXTURE_IDS.controls.accessReview,
    sourceVersion: null,
    sourceCode: "AC-01",
    label: "Quarterly production access review",
    targetEntityType: "program_control",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: null,
    contentDigest: null,
    detail: null,
  },
  {
    sourceEntityType: "control",
    sourceId: CISO_FIXTURE_IDS.controls.deprecatedVpn,
    sourceVersion: null,
    sourceCode: "LEG-09",
    label: "Legacy VPN concentrator audit",
    targetEntityType: "program_control",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: null,
    contentDigest: null,
    detail: "Deprecated status maps to excluded applicability.",
  },
  {
    sourceEntityType: "evidence_version",
    sourceId: CISO_FIXTURE_IDS.evidenceRevisions.validInPeriod,
    sourceVersion: "1",
    sourceCode: null,
    label: "Q3 production access review sign-off",
    targetEntityType: "evidence_document_version",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: "2026-08-15",
    contentDigest: syntheticArchive.validEvidencePdfDigest,
    detail: "q3-access-review.pdf",
  },
  {
    sourceEntityType: "policy",
    sourceId: CISO_FIXTURE_IDS.policies.validDocument,
    sourceVersion: "1",
    sourceCode: "POL-AC-01",
    label: "Access Control Policy",
    targetEntityType: "program_policy",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: null,
    contentDigest: null,
    detail: "Converted HTML to plain text within the 16,000-character limit.",
  },
  {
    sourceEntityType: "requirement_mapping",
    sourceId: `${CISO_FIXTURE_IDS.controls.accessReview}:${CISO_FIXTURE_IDS.requirements.soc2Cc61}`,
    sourceVersion: null,
    sourceCode: "CC6.1",
    label: "Quarterly production access review · CC6.1",
    targetEntityType: "framework_requirement_mapping",
    action: "create",
    existingTargetId: null,
    frameworkKey: "aicpa-soc2-security",
    governingDate: null,
    contentDigest: null,
    detail: "SOC 2 (2017)",
  },
];

const missingLinks: MigrationFindingItem[] = [
  {
    sourceEntityType: "framework",
    sourceId: CISO_FIXTURE_IDS.frameworks.unmappedNist,
    sourceLabel: "NIST CSF 2.0",
    category: "missing_link",
    reasonCode: "unmapped_framework",
    detail: "No matching framework pack is active in this workspace.",
    frameworkKey: null,
    governingDate: null,
  },
  {
    sourceEntityType: "requirement_mapping",
    sourceId: CISO_FIXTURE_IDS.requirements.soc2SectionCc6,
    sourceLabel: "SOC 2 section CC6",
    category: "missing_link",
    reasonCode: "requirement_is_section",
    detail: "Section headings cannot hold direct control mappings.",
    frameworkKey: "aicpa-soc2-security",
    governingDate: null,
  },
  {
    sourceEntityType: "evidence_revision",
    sourceId: CISO_FIXTURE_IDS.evidenceRevisions.missingAttachment,
    sourceLabel: "missing-firewall.png",
    category: "missing_link",
    reasonCode: "missing_attachment_file",
    detail: "Attachment file was absent from attachments/evidence-revisions/.",
    frameworkKey: null,
    governingDate: "2026-08-22",
  },
];

const unsupportedItems: MigrationFindingItem[] = [
  {
    sourceEntityType: "evidence_revision",
    sourceId: CISO_FIXTURE_IDS.evidenceRevisions.disallowedXlsx,
    sourceLabel: "access-matrix.xlsx",
    category: "validation_rejected",
    reasonCode: "unsupported_file_type",
    detail: "Only PDF, PNG, JPEG, TXT, and CSV files are accepted.",
    frameworkKey: null,
    governingDate: "2026-08-18",
  },
  {
    sourceEntityType: "evidence_revision",
    sourceId: CISO_FIXTURE_IDS.evidenceRevisions.oversizedPdf,
    sourceLabel: "oversized-audit.pdf",
    category: "validation_rejected",
    reasonCode: "file_too_large",
    detail: "8.0 MiB exceeds the 8.0 MiB evidence store limit.",
    frameworkKey: null,
    governingDate: "2026-08-20",
  },
  {
    sourceEntityType: "policy",
    sourceId: CISO_FIXTURE_IDS.policies.oversizedDocument,
    sourceLabel: "Enterprise Security Handbook",
    category: "validation_rejected",
    reasonCode: "policy_exceeds_char_limit",
    detail: "16,899 characters exceeds the 16,000-character limit.",
    frameworkKey: null,
    governingDate: null,
  },
  {
    sourceEntityType: "control",
    sourceId: CISO_FIXTURE_IDS.controls.accessReview,
    sourceLabel: "Quarterly production access review",
    category: "unsupported_field",
    reasonCode: "unsupported_field",
    detail: "Fields not imported: effort, priority.",
    frameworkKey: null,
    governingDate: null,
  },
  {
    sourceEntityType: "core.riskscenario",
    sourceId: CISO_FIXTURE_IDS.unsupportedRiskScenario,
    sourceLabel: "Cloud credential compromise",
    category: "unsupported_entity",
    reasonCode: "unsupported_source_model",
    detail: "Risk scenarios are not imported in v1.",
    frameworkKey: null,
    governingDate: null,
  },
];

const outsidePeriodEvidence: MigrationFindingItem[] = [
  {
    sourceEntityType: "evidence_revision",
    sourceId: CISO_FIXTURE_IDS.evidenceRevisions.outsideBeforePeriod,
    sourceLabel: "Q1 historical access review",
    category: "outside_period",
    reasonCode: "outside_observation_period",
    detail: "Collected 20 Mar 2026 (outside 1 Jul 2026 – 1 Oct 2026).",
    frameworkKey: null,
    governingDate: "2026-03-20",
  },
  {
    sourceEntityType: "evidence_revision",
    sourceId: CISO_FIXTURE_IDS.evidenceRevisions.outsideOnUntilBoundary,
    sourceLabel: "October boundary access export",
    category: "outside_period",
    reasonCode: "outside_observation_period",
    detail: "Collected 1 Oct 2026 (outside 1 Jul 2026 – 1 Oct 2026).",
    frameworkKey: null,
    governingDate: "2026-10-01",
  },
];

const provenanceOnlyItems: MigrationFindingItem[] = [
  {
    sourceEntityType: "compliance_assessment",
    sourceId: CISO_FIXTURE_IDS.assessments.isoAudit,
    sourceLabel: "2026 ISO 27001 Readiness Audit",
    category: "no_inferred_pass",
    reasonCode: "source_assessment_status_not_imported",
    detail: "Source compliance assessment status kept as provenance only; never creates a passing check",
    frameworkKey: "iso-iec-27001",
    governingDate: null,
  },
  {
    sourceEntityType: "requirement_assessment",
    sourceId: CISO_FIXTURE_IDS.assessments.raCc61,
    sourceLabel: "SOC 2 · CC6.1 (compliant)",
    category: "no_inferred_pass",
    reasonCode: "source_assessment_verdict_not_imported",
    detail: "Source assessment verdict kept as provenance only; never creates a passing check",
    frameworkKey: "aicpa-soc2-security",
    governingDate: null,
  },
  {
    sourceEntityType: "task_node",
    sourceId: CISO_FIXTURE_IDS.tasks.completedNode,
    sourceLabel: "Monthly MFA verification task",
    category: "no_inferred_pass",
    reasonCode: "source_task_result_not_imported",
    detail: "Source task completion kept as provenance only; never creates a passing check",
    frameworkKey: null,
    governingDate: "2026-08-30",
  },
];

const policyContentDigest = sha256Prefixed(Buffer.from("Access Control Policy plain text"));

const sampleSourceLinks: MigrationSourceLink[] = [
  {
    id: "101",
    sourceEntityType: "control",
    sourceId: CISO_FIXTURE_IDS.controls.accessReview,
    sourceVersion: null,
    sourceCode: "AC-01",
    sourceLabel: "Quarterly production access review",
    targetEntityType: "program_control",
    targetId: "41",
    targetVersionOrRevision: "1",
    contentDigest: null,
    frameworkKey: null,
    disposition: "created",
  },
  {
    id: "102",
    sourceEntityType: "evidence_version",
    sourceId: CISO_FIXTURE_IDS.evidenceRevisions.validInPeriod,
    sourceVersion: "1",
    sourceCode: null,
    sourceLabel: "Q3 production access review sign-off",
    targetEntityType: "evidence_document_version",
    targetId: "12",
    targetVersionOrRevision: "1",
    contentDigest: syntheticArchive.validEvidencePdfDigest,
    frameworkKey: null,
    disposition: "created",
  },
  {
    id: "103",
    sourceEntityType: "policy",
    sourceId: CISO_FIXTURE_IDS.policies.validDocument,
    sourceVersion: "1",
    sourceCode: "POL-AC-01",
    sourceLabel: "Access Control Policy",
    targetEntityType: "program_policy",
    targetId: "7",
    targetVersionOrRevision: "1",
    contentDigest: policyContentDigest,
    frameworkKey: null,
    disposition: "created",
  },
];

const sampleUnresolvedItems: MigrationUnresolvedItem[] = [
  ...missingLinks,
  ...unsupportedItems,
  ...outsidePeriodEvidence,
  ...provenanceOnlyItems,
].map((item, index) => ({ ...item, id: String(200 + index) }));

const drataCounts: MigrationCounts = {
  controlsCreated: 2,
  controlsReused: 0,
  evidenceDocumentsCreated: 1,
  evidenceDocumentsReused: 0,
  evidenceVersionsCreated: 1,
  evidenceVersionsReused: 0,
  controlDocumentPinsCreated: 1,
  controlDocumentPinsReused: 0,
  policiesCreated: 1,
  policiesReused: 0,
  requirementMappingsCreated: 2,
  requirementMappingsReused: 0,
  policyControlLinksCreated: 1,
  policyControlLinksReused: 0,
  missingLinks: 3,
  unsupportedItems: 4,
  outsidePeriodEvidence: 2,
  provenanceOnlyItems: 5,
};

const drataPreservedRecords: MigrationPreviewPreservedItem[] = [
  {
    sourceEntityType: "control",
    sourceId: String(DRATA_FIXTURE_IDS.controls.accessReview),
    sourceVersion: null,
    sourceCode: "DCF-1002",
    label: "Quarterly production access review",
    targetEntityType: "program_control",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: null,
    contentDigest: null,
    detail: null,
  },
  {
    sourceEntityType: "control",
    sourceId: String(DRATA_FIXTURE_IDS.controls.archivedVpn),
    sourceVersion: null,
    sourceCode: "DCF-1099",
    label: "Legacy VPN token rotation",
    targetEntityType: "program_control",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: null,
    contentDigest: null,
    detail: "Archived Drata control maps to excluded applicability.",
  },
  {
    sourceEntityType: "evidence_artifact",
    sourceId: String(DRATA_FIXTURE_IDS.artifacts.validInPeriod),
    sourceVersion: "1",
    sourceCode: null,
    label: "Q3 production access review sign-off",
    targetEntityType: "evidence_document_version",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: "2026-08-15",
    contentDigest: syntheticDrataArchive.validEvidencePdfDigest,
    detail: "q3-access-review.pdf",
  },
  {
    sourceEntityType: "policy",
    sourceId: String(DRATA_FIXTURE_IDS.policies.builderPolicy),
    sourceVersion: "1.0",
    sourceCode: null,
    label: "Access Control Policy",
    targetEntityType: "program_policy",
    action: "create",
    existingTargetId: null,
    frameworkKey: null,
    governingDate: null,
    contentDigest: null,
    detail: "Converted Drata BUILDER HTML to plain text within the 16,000-character limit.",
  },
  {
    sourceEntityType: "requirement_mapping",
    sourceId: `${DRATA_FIXTURE_IDS.controls.accessReview}:1001`,
    sourceVersion: null,
    sourceCode: "CC6.1",
    label: "Quarterly production access review · CC6.1",
    targetEntityType: "framework_requirement_mapping",
    action: "create",
    existingTargetId: null,
    frameworkKey: "aicpa-soc2-security",
    governingDate: null,
    contentDigest: null,
    detail: "SOC 2 (2017)",
  },
  {
    sourceEntityType: "requirement_mapping",
    sourceId: `${DRATA_FIXTURE_IDS.controls.accessReview}:1101`,
    sourceVersion: null,
    sourceCode: "A.5.15",
    label: "Quarterly production access review · A.5.15",
    targetEntityType: "framework_requirement_mapping",
    action: "create",
    existingTargetId: null,
    frameworkKey: "iso-iec-27001",
    governingDate: null,
    contentDigest: null,
    detail: "ISO/IEC 27001 (2022)",
  },
];

const drataMissingLinks: MigrationFindingItem[] = [
  {
    sourceEntityType: "framework",
    sourceId: "12",
    sourceLabel: "HIPAA",
    category: "missing_link",
    reasonCode: "unmapped_framework",
    detail: "No matching shipped pack for Drata tag HIPAA.",
    frameworkKey: null,
    governingDate: null,
  },
  {
    sourceEntityType: "requirement_mapping",
    sourceId: "1002",
    sourceLabel: "SOC 2 section CC6",
    category: "missing_link",
    reasonCode: "requirement_is_section",
    detail: "Section headings cannot hold direct control mappings.",
    frameworkKey: "aicpa-soc2-security",
    governingDate: null,
  },
  {
    sourceEntityType: "evidence_artifact",
    sourceId: String(DRATA_FIXTURE_IDS.artifacts.missingFile),
    sourceLabel: "missing-signoff.pdf",
    category: "missing_link",
    reasonCode: "missing_attachment_file",
    detail: "Bundled file files/evidence/706/8006_v1_missing-signoff.pdf is absent.",
    frameworkKey: null,
    governingDate: "2026-08-21",
  },
];

const drataUnsupportedItems: MigrationFindingItem[] = [
  {
    sourceEntityType: "evidence_artifact",
    sourceId: String(DRATA_FIXTURE_IDS.artifacts.externalUrlArtifact),
    sourceLabel: "jira-access-ticket",
    category: "unsupported_entity",
    reasonCode: "unsupported_artifact_type",
    detail: "Artifact type URL is not a downloadable file.",
    frameworkKey: null,
    governingDate: "2026-08-18",
  },
  {
    sourceEntityType: "evidence_artifact",
    sourceId: String(DRATA_FIXTURE_IDS.artifacts.disallowedXlsx),
    sourceLabel: "access-matrix.xlsx",
    category: "validation_rejected",
    reasonCode: "unsupported_file_type",
    detail: "Only PDF, PNG, JPEG, TXT, and CSV files are accepted.",
    frameworkKey: null,
    governingDate: "2026-08-19",
  },
  {
    sourceEntityType: "policy",
    sourceId: String(DRATA_FIXTURE_IDS.policies.uploadedPolicy),
    sourceLabel: "Uploaded Security Handbook",
    category: "validation_rejected",
    reasonCode: "binary_only_policy",
    detail: "UPLOADED binary policy security-handbook.pdf has no plain-text body.",
    frameworkKey: null,
    governingDate: null,
  },
  {
    sourceEntityType: "vendor",
    sourceId: DRATA_FIXTURE_IDS.vendor,
    sourceLabel: "Acme Cloud Infrastructure",
    category: "unsupported_entity",
    reasonCode: "unsupported_source_entity",
    detail: "Drata vendor register records are outside v1 migration scope.",
    frameworkKey: null,
    governingDate: null,
  },
];

const drataOutsidePeriodEvidence: MigrationFindingItem[] = [
  {
    sourceEntityType: "evidence_artifact",
    sourceId: String(DRATA_FIXTURE_IDS.artifacts.outsideBeforePeriod),
    sourceLabel: "Q1 historical access review",
    category: "outside_period",
    reasonCode: "outside_observation_period",
    detail: "Filed 10 Mar 2026 (outside 1 Jul 2026 – 1 Oct 2026).",
    frameworkKey: null,
    governingDate: "2026-03-10",
  },
  {
    sourceEntityType: "evidence_artifact",
    sourceId: String(DRATA_FIXTURE_IDS.artifacts.outsideOnUntilBoundary),
    sourceLabel: "Q4 access review boundary check",
    category: "outside_period",
    reasonCode: "outside_observation_period",
    detail: "Filed 1 Oct 2026 (outside 1 Jul 2026 – 1 Oct 2026).",
    frameworkKey: null,
    governingDate: "2026-10-01",
  },
];

const drataProvenanceOnlyItems: MigrationFindingItem[] = [
  {
    sourceEntityType: "monitoring_test",
    sourceId: String(DRATA_FIXTURE_IDS.monitoringTests.passedMfa),
    sourceLabel: "MFA enabled on production IdP accounts",
    category: "no_inferred_pass",
    reasonCode: "source_monitoring_test_not_imported",
    detail: "Drata PASSED monitoring test recorded as provenance only.",
    frameworkKey: null,
    governingDate: "2026-09-14",
  },
  {
    sourceEntityType: "monitoring_test",
    sourceId: String(DRATA_FIXTURE_IDS.monitoringTests.failedDbEncryption),
    sourceLabel: "Production database encryption at rest",
    category: "no_inferred_pass",
    reasonCode: "source_monitoring_test_not_imported",
    detail: "Drata FAILED monitoring test recorded as provenance only.",
    frameworkKey: null,
    governingDate: "2026-09-10",
  },
  {
    sourceEntityType: "framework_readiness",
    sourceId: "10",
    sourceLabel: "SOC 2",
    category: "no_inferred_pass",
    reasonCode: "source_readiness_flag_not_imported",
    detail: "Drata framework isReady flag kept as provenance only.",
    frameworkKey: "aicpa-soc2-security",
    governingDate: null,
  },
  {
    sourceEntityType: "audit",
    sourceId: DRATA_FIXTURE_IDS.audit,
    sourceLabel: "SOC 2 Type 2 Audit",
    category: "no_inferred_pass",
    reasonCode: "source_audit_status_not_imported",
    detail: "Drata ACTIVE audit status kept as provenance only.",
    frameworkKey: "aicpa-soc2-security",
    governingDate: null,
  },
  {
    sourceEntityType: "audit",
    sourceId: DRATA_FIXTURE_IDS.unmappedAudit,
    sourceLabel: "HIPAA Audit",
    category: "no_inferred_pass",
    reasonCode: "source_audit_status_not_imported",
    detail: "Drata ACTIVE audit status kept as provenance only.",
    frameworkKey: null,
    governingDate: null,
  },
];

const drataSourceLinks: MigrationSourceLink[] = [
  {
    id: "401",
    sourceEntityType: "control",
    sourceId: String(DRATA_FIXTURE_IDS.controls.accessReview),
    sourceVersion: null,
    sourceCode: "DCF-1002",
    sourceLabel: "Quarterly production access review",
    targetEntityType: "program_control",
    targetId: "51",
    targetVersionOrRevision: "1",
    contentDigest: null,
    frameworkKey: null,
    disposition: "created",
  },
  {
    id: "402",
    sourceEntityType: "evidence_artifact",
    sourceId: String(DRATA_FIXTURE_IDS.artifacts.validInPeriod),
    sourceVersion: "1",
    sourceCode: null,
    sourceLabel: "Q3 production access review sign-off",
    targetEntityType: "evidence_document_version",
    targetId: "22",
    targetVersionOrRevision: "1",
    contentDigest: syntheticDrataArchive.validEvidencePdfDigest,
    frameworkKey: null,
    disposition: "created",
  },
  {
    id: "403",
    sourceEntityType: "policy",
    sourceId: String(DRATA_FIXTURE_IDS.policies.builderPolicy),
    sourceVersion: "1.0",
    sourceCode: null,
    sourceLabel: "Access Control Policy",
    targetEntityType: "program_policy",
    targetId: "17",
    targetVersionOrRevision: "1",
    contentDigest: policyContentDigest,
    frameworkKey: null,
    disposition: "created",
  },
];

const drataUnresolvedItems: MigrationUnresolvedItem[] = [
  ...drataMissingLinks,
  ...drataUnsupportedItems,
  ...drataOutsidePeriodEvidence,
  ...drataProvenanceOnlyItems,
].map((item, index) => ({ ...item, id: String(500 + index) }));

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

function parsePeriod(params: URLSearchParams): ObservationPeriod | null {
  const from = params.get("periodFrom");
  const until = params.get("periodUntil");
  const asOfOn = params.get("asOfOn");
  if (from && until) return { kind: "period", periodFrom: from, periodUntil: until };
  if (asOfOn) return { kind: "as_of", asOfOn };
  return null;
}

type StagedMockUpload = {
  uploadId: string;
  sourcePlatform: SourcePlatform;
  fileName: string | null;
  chunks: Buffer[];
  uploadedBytes: number;
};

/** Stateful migration API mock that checks uploaded archive digests, chunked uploads, Drata snapshots, idempotency, and requestIds. */
function installStatefulMigrationApi(
  page: Page,
  options?: {
    documentStorageAvailable?: boolean;
    failFirstConfirm?: boolean;
    expireStagedUploadOnFirstConfirm?: boolean;
    maxChunkBytes?: number;
    maxStagedArchiveBytes?: number | null;
    failChunkNumberOnce?: number;
    forbidChunkNumber?: number;
    holdChunkNumber?: number;
    onChunkHeld?: () => void;
    releaseHeldChunk?: Promise<void>;
    holdConfirm?: boolean;
    onConfirmHeld?: () => void;
    releaseHeldConfirm?: Promise<void>;
  },
) {
  const documentStorageAvailable = options?.documentStorageAvailable ?? true;
  const maxChunkBytes = options?.maxChunkBytes ?? MAX_BYTES;
  const maxStagedArchiveBytes = options?.maxStagedArchiveBytes ?? null;
  let failNextConfirm = options?.failFirstConfirm ?? false;
  let expireNextConfirm = options?.expireStagedUploadOnFirstConfirm ?? false;
  let failChunkNumberOnce = options?.failChunkNumberOnce ?? null;
  let heldOnce = false;
  let confirmHeldOnce = false;
  let uploadCounter = 0;

  const imports: MigrationImportSummary[] = [];
  const reports = new Map<string, MigrationReportResponse>();
  const uploads = new Map<string, StagedMockUpload>();
  const uploadCreates: Array<{ uploadId: string; sourcePlatform: SourcePlatform; fileName: string | null }> = [];
  const chunkAppends: Array<{ uploadId: string; offset: number; byteLength: number }> = [];
  const deletedUploadIds: string[] = [];
  const previewCalls: Array<{
    params: URLSearchParams;
    digest: string;
    byteLength: number;
    uploadId: string | null;
    contentType: string | null;
    rawBodyLength: number;
  }> = [];
  const confirmCalls: Array<{
    params: URLSearchParams;
    digest: string;
    byteLength: number;
    uploadId: string | null;
    contentType: string | null;
    rawBodyLength: number;
  }> = [];

  function fixtureForPlatform(platform: SourcePlatform) {
    if (platform === "drata") {
      return {
        sourceWorkspaceId: String(DRATA_FIXTURE_IDS.workspace),
        sourceWorkspaceName: "Northwind Drata Program",
        counts: drataCounts,
        preservedRecords: drataPreservedRecords,
        missingLinks: drataMissingLinks,
        unsupportedItems: drataUnsupportedItems,
        outsidePeriodEvidence: drataOutsidePeriodEvidence,
        provenanceOnlyItems: drataProvenanceOnlyItems,
        sourceLinks: drataSourceLinks,
        unresolvedItems: drataUnresolvedItems,
      };
    }
    return {
      sourceWorkspaceId: CISO_FIXTURE_IDS.folder,
      sourceWorkspaceName: "Northwind Security Program",
      counts: sampleCounts,
      preservedRecords,
      missingLinks,
      unsupportedItems,
      outsidePeriodEvidence,
      provenanceOnlyItems,
      sourceLinks: sampleSourceLinks,
      unresolvedItems: sampleUnresolvedItems,
    };
  }

  return {
    imports,
    uploads,
    uploadCreates,
    chunkAppends,
    deletedUploadIds,
    previewCalls,
    confirmCalls,
    async install() {
      await page.route(/\/api\/migrations\/uploads\/([0-9a-f]{32})\/chunks(?:\?|$)/, async (route) => {
        const request = route.request();
        const url = new URL(request.url());
        const uploadId = /\/api\/migrations\/uploads\/([0-9a-f]{32})\/chunks/.exec(url.pathname)?.[1] ?? "";
        const staged = uploads.get(uploadId);
        if (!staged) return route.fulfill({ status: 404, json: { error: "not_found" } });
        const offset = Number(url.searchParams.get("offset"));
        const chunkBytes = request.postDataBuffer() ?? Buffer.alloc(0);
        const chunkNumber = chunkAppends.length + 1;
        chunkAppends.push({ uploadId, offset, byteLength: chunkBytes.length });

        if (options?.forbidChunkNumber === chunkNumber) {
          return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
        }
        if (options?.holdChunkNumber === chunkNumber && !heldOnce && options.releaseHeldChunk) {
          heldOnce = true;
          options.onChunkHeld?.();
          await options.releaseHeldChunk;
        }
        if (failChunkNumberOnce === chunkNumber) {
          failChunkNumberOnce = null;
          return route.fulfill({ status: 503, json: { error: "unavailable" } });
        }
        if (chunkBytes.length === 0) {
          return route.fulfill({ status: 400, json: { error: "archive_empty" } });
        }
        if (chunkBytes.length > maxChunkBytes) {
          return route.fulfill({ status: 413, json: { error: "archive_too_large" } });
        }
        if (offset !== staged.uploadedBytes) {
          return route.fulfill({ status: 409, json: { error: "upload_offset_mismatch" } });
        }
        if (maxStagedArchiveBytes !== null && staged.uploadedBytes + chunkBytes.length > maxStagedArchiveBytes) {
          return route.fulfill({ status: 413, json: { error: "archive_too_large" } });
        }
        staged.chunks.push(chunkBytes);
        staged.uploadedBytes += chunkBytes.length;
        const session: MigrationUploadSession = {
          access: operator,
          uploadId: staged.uploadId,
          sourcePlatform: staged.sourcePlatform,
          fileName: staged.fileName,
          uploadedBytes: staged.uploadedBytes,
          chunkCount: staged.chunks.length,
          maxChunkBytes,
          maxStagedArchiveBytes,
        };
        return route.fulfill({ status: 200, json: session });
      });

      await page.route(/\/api\/migrations\/uploads\/([0-9a-f]{32})(?:\?|$)/, (route) => {
        const uploadId = /\/api\/migrations\/uploads\/([0-9a-f]{32})/.exec(route.request().url())?.[1] ?? "";
        deletedUploadIds.push(uploadId);
        if (!uploads.delete(uploadId)) {
          return route.fulfill({ status: 404, json: { error: "not_found" } });
        }
        return route.fulfill({ status: 204 });
      });

      await page.route(/\/api\/migrations\/uploads(?:\?|$)/, (route) => {
        const body = route.request().postDataJSON() as { sourcePlatform?: SourcePlatform; fileName?: string | null };
        const sourcePlatform: SourcePlatform = body.sourcePlatform === "drata" ? "drata" : "ciso_assistant";
        uploadCounter += 1;
        const uploadId = uploadCounter.toString(16).padStart(32, "a");
        const fileName = body.fileName ?? null;
        uploads.set(uploadId, { uploadId, sourcePlatform, fileName, chunks: [], uploadedBytes: 0 });
        uploadCreates.push({ uploadId, sourcePlatform, fileName });
        const session: MigrationUploadSession = {
          access: operator,
          uploadId,
          sourcePlatform,
          fileName,
          uploadedBytes: 0,
          chunkCount: 0,
          maxChunkBytes,
          maxStagedArchiveBytes,
        };
        return route.fulfill({ status: 201, json: session });
      });

      await page.route(/\/api\/migrations\/preview(?:\?|$)/, (route) => {
        const request = route.request();
        const url = new URL(request.url());
        const sourcePlatform: SourcePlatform = url.searchParams.get("sourcePlatform") === "drata" ? "drata" : "ciso_assistant";
        const uploadId = url.searchParams.get("uploadId");
        const rawBody = request.postDataBuffer() ?? Buffer.alloc(0);
        let bytes = rawBody;
        let fileName = url.searchParams.get("fileName");
        if (uploadId) {
          if (rawBody.length > 0) return route.fulfill({ status: 400, json: { error: "invalid_request" } });
          const staged = uploads.get(uploadId);
          if (!staged) return route.fulfill({ status: 404, json: { error: "not_found" } });
          if (staged.sourcePlatform !== sourcePlatform) return route.fulfill({ status: 400, json: { error: "invalid_request" } });
          bytes = Buffer.concat(staged.chunks);
          fileName = fileName ?? staged.fileName;
        }
        const digest = sha256Prefixed(bytes);
        previewCalls.push({
          params: url.searchParams,
          digest,
          byteLength: bytes.length,
          uploadId,
          contentType: request.headers()["content-type"] ?? null,
          rawBodyLength: rawBody.length,
        });
        const fixture = fixtureForPlatform(sourcePlatform);
        const existing = imports.find((item) => item.archiveDigest === digest && item.sourcePlatform === sourcePlatform);
        const observationPeriod = parsePeriod(url.searchParams);
        const response: MigrationPreviewResponse = {
          access: operator,
          sourcePlatform,
          sourceWorkspaceId: fixture.sourceWorkspaceId,
          sourceWorkspaceName: fixture.sourceWorkspaceName,
          archiveFileName: fileName,
          archiveDigest: digest,
          alreadyImported: Boolean(existing),
          existingImportId: existing?.id ?? null,
          observationPeriod,
          includeOutsidePeriodEvidence: url.searchParams.get("includeOutsidePeriodEvidence") === "true",
          defaultClassification: (url.searchParams.get("defaultClassification") as "internal" | "confidential" | "restricted") || "confidential",
          defaultNextReviewOn: url.searchParams.get("defaultNextReviewOn") ?? "2027-03-01",
          counts: existing
            ? {
                ...fixture.counts,
                controlsCreated: 0,
                controlsReused: 2,
                evidenceDocumentsCreated: 0,
                evidenceDocumentsReused: 1,
                evidenceVersionsCreated: 0,
                evidenceVersionsReused: 1,
                controlDocumentPinsCreated: 0,
                controlDocumentPinsReused: 1,
                policiesCreated: 0,
                policiesReused: 1,
              }
            : fixture.counts,
          preservedRecords: fixture.preservedRecords.map((item) =>
            existing ? { ...item, action: "reuse", existingTargetId: "41" } : item,
          ),
          missingLinks: fixture.missingLinks,
          unsupportedItems: fixture.unsupportedItems,
          outsidePeriodEvidence: fixture.outsidePeriodEvidence,
          provenanceOnlyItems: fixture.provenanceOnlyItems,
        };
        return route.fulfill({ status: 200, json: response });
      });

      await page.route(/\/api\/migrations\/(\d+)(?:\?|$)/, (route) => {
        const id = /\/api\/migrations\/(\d+)/.exec(route.request().url())?.[1] ?? "";
        const report = reports.get(id);
        if (!report) return route.fulfill({ status: 404, json: { error: "not_found" } });
        return route.fulfill({ status: 200, json: report });
      });

      await page.route(/\/api\/migrations(?:\?|$)/, async (route) => {
        const request = route.request();
        if (request.method() === "GET") {
          return route.fulfill({
            status: 200,
            json: {
              access: operator,
              documentStorageAvailable,
              maxArchiveBytes: MAX_BYTES,
              maxChunkBytes,
              maxStagedArchiveBytes,
              maxEvidenceFileBytes: MAX_BYTES,
              allowedEvidenceTypes: ALLOWED_TYPES,
              imports,
              nextBefore: null,
            },
          });
        }
        const url = new URL(request.url());
        const sourcePlatform: SourcePlatform = url.searchParams.get("sourcePlatform") === "drata" ? "drata" : "ciso_assistant";
        const uploadId = url.searchParams.get("uploadId");
        const rawBody = request.postDataBuffer() ?? Buffer.alloc(0);
        let bytes = rawBody;
        let fileName = url.searchParams.get("fileName");
        if (uploadId) {
          if (rawBody.length > 0) return route.fulfill({ status: 400, json: { error: "invalid_request" } });
          if (expireNextConfirm) {
            expireNextConfirm = false;
            uploads.delete(uploadId);
            return route.fulfill({ status: 404, json: { error: "not_found" } });
          }
          const staged = uploads.get(uploadId);
          if (!staged) return route.fulfill({ status: 404, json: { error: "not_found" } });
          if (staged.sourcePlatform !== sourcePlatform) return route.fulfill({ status: 400, json: { error: "invalid_request" } });
          bytes = Buffer.concat(staged.chunks);
          fileName = fileName ?? staged.fileName;
        }
        const digest = sha256Prefixed(bytes);
        confirmCalls.push({
          params: url.searchParams,
          digest,
          byteLength: bytes.length,
          uploadId,
          contentType: request.headers()["content-type"] ?? null,
          rawBodyLength: rawBody.length,
        });
        if (options?.holdConfirm && !confirmHeldOnce && options.releaseHeldConfirm) {
          confirmHeldOnce = true;
          options.onConfirmHeld?.();
          await options.releaseHeldConfirm;
        }
        if (failNextConfirm) {
          failNextConfirm = false;
          return route.fulfill({ status: 503, json: { error: "unavailable" } });
        }
        const expectedDigest = url.searchParams.get("expectedArchiveDigest");
        if (expectedDigest && expectedDigest !== digest) {
          return route.fulfill({ status: 409, json: { error: "archive_digest_mismatch" } });
        }
        const existing = imports.find((item) => item.archiveDigest === digest && item.sourcePlatform === sourcePlatform);
        if (existing) {
          const existingReport = reports.get(existing.id)!;
          return route.fulfill({
            status: 200,
            json: { ...existingReport, alreadyImported: true },
          });
        }
        const fixture = fixtureForPlatform(sourcePlatform);
        const id = String(imports.length + 1);
        const summary: MigrationImportSummary = {
          id,
          sourcePlatform,
          sourceWorkspaceId: fixture.sourceWorkspaceId,
          sourceWorkspaceName: fixture.sourceWorkspaceName,
          archiveFileName: fileName,
          archiveDigest: digest,
          observationPeriod: parsePeriod(url.searchParams),
          includeOutsidePeriodEvidence: url.searchParams.get("includeOutsidePeriodEvidence") === "true",
          defaultClassification: (url.searchParams.get("defaultClassification") as "internal" | "confidential" | "restricted") || "confidential",
          defaultNextReviewOn: url.searchParams.get("defaultNextReviewOn") ?? "2027-03-01",
          status: "completed",
          importedAt: "2026-12-06T12:00:00Z",
          importedByMemberId: operator.memberId,
          importedBy: priya,
          counts: fixture.counts,
        };
        imports.unshift(summary);
        const report: MigrationReportResponse = {
          access: operator,
          alreadyImported: false,
          import: summary,
          sourceLinks: fixture.sourceLinks,
          nextAfterLinkId: null,
          unresolvedItems: fixture.unresolvedItems,
          nextAfterUnresolvedId: null,
        };
        reports.set(id, report);
        return route.fulfill({ status: 201, json: report });
      });
    },
  };
}

test("rehearses a CISO Assistant archive, shows all finding buckets, confirms import, displays report, and re-imports without duplicating evidence", async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page);
  await api.install();

  await page.goto("/migrations");
  await expect(page.getByRole("heading", { name: "Import", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No migrations yet" })).toBeVisible();

  // Step 1: Upload synthetic CISO Assistant backup-full archive with observation period.
  await page.getByRole("button", { name: "New migration", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?new=1$/);
  await expect(page.getByRole("heading", { name: "New migration", level: 1 })).toBeVisible();

  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticArchive.bytes,
  });
  await page.getByRole("radio", { name: "Date range (UTC)", exact: true }).check();
  await page.getByLabel("Period start (UTC)").fill(CISO_FIXTURE_PERIOD.periodFrom);
  await page.getByLabel("Period end (UTC)").fill(CISO_FIXTURE_PERIOD.periodUntil);
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();

  // Step 2: Dry-run preview renders all 4 mandatory finding buckets + provenance-only without writing.
  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  expect(api.previewCalls).toHaveLength(1);
  expect(api.confirmCalls).toHaveLength(0);
  expect(api.previewCalls[0]!.digest).toBe(syntheticArchive.archiveDigest);
  expect(api.previewCalls[0]!.params.get("sourcePlatform")).toBe("ciso_assistant");
  expect(api.previewCalls[0]!.params.get("periodFrom")).toBe(CISO_FIXTURE_PERIOD.periodFrom);
  expect(api.previewCalls[0]!.params.get("periodUntil")).toBe(CISO_FIXTURE_PERIOD.periodUntil);

  const preservedTable = page.getByRole("table", { name: "Preserved records" });
  await expect(preservedTable).toContainText("AC-01");
  await expect(preservedTable).toContainText("Quarterly production access review");
  await expect(preservedTable).toContainText("Q3 production access review sign-off");
  await expect(preservedTable).toContainText("Access Control Policy");
  await expect(preservedTable).toContainText("CC6.1");
  await expect(preservedTable.getByRole("button", { name: /Copy/i })).toHaveCount(0);

  const missingTable = page.getByRole("table", { name: "Missing links" });
  await expect(missingTable).toContainText("NIST CSF 2.0");
  await expect(missingTable).toContainText("CC6");
  await expect(missingTable).toContainText("missing-firewall.png");
  await expect(missingTable.getByRole("button", { name: /Copy/i })).toHaveCount(0);

  const unsupportedTable = page.getByRole("table", { name: "Unsupported fields and files" });
  await expect(unsupportedTable).toContainText("access-matrix.xlsx");
  await expect(unsupportedTable).toContainText("oversized-audit.pdf");
  await expect(unsupportedTable).toContainText("Enterprise Security Handbook");
  await expect(unsupportedTable).toContainText("Cloud credential compromise");
  await expect(unsupportedTable).toContainText("Risk scenario");
  await expect(unsupportedTable).not.toContainText("core.riskscenario");

  const outsideTable = page.getByRole("table", { name: "Evidence outside the observation period" });
  await expect(outsideTable).toContainText("Q1 historical access review");
  await expect(outsideTable).toContainText("October boundary access export");

  const provenanceTable = page.getByRole("table", { name: "Provenance only items" });
  await expect(provenanceTable).toContainText("2026 ISO 27001 Readiness Audit");
  await expect(provenanceTable).toContainText("CC6.1");
  await expect(provenanceTable).toContainText("Monthly MFA verification task");

  // Step 3: Confirm import -> persisted report links source IDs and explains unresolved items.
  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  await expectOneToastOnly(page);
  expect(api.confirmCalls).toHaveLength(1);
  expect(api.confirmCalls[0]!.params.get("expectedArchiveDigest")).toBe(syntheticArchive.archiveDigest);
  expect(api.confirmCalls[0]!.params.get("workspaceId")).toBe(operator.workspaceId);
  expect(api.confirmCalls[0]!.params.get("memberId")).toBe(operator.memberId);

  const migratedTable = page.getByRole("table", { name: "Migrated records" });
  await expect(migratedTable).toContainText("AC-01");
  await expect(migratedTable).toContainText("Quarterly production access review");
  await expect(migratedTable).toContainText("Q3 production access review sign-off");
  await expect(migratedTable).toContainText("Access Control Policy");
  await expect(migratedTable).toContainText("File fingerprint");
  await expect(migratedTable).toContainText("Content fingerprint");
  await expect(migratedTable).toContainText("Not applicable");
  await expect(migratedTable.getByRole("button", { name: /Copy/i })).toHaveCount(0);

  const unresolvedTable = page.getByRole("table", { name: "Unresolved items" });
  await expect(unresolvedTable).toContainText("NIST CSF 2.0");
  await expect(unresolvedTable).toContainText("oversized-audit.pdf");
  await expect(unresolvedTable).toContainText("Q1 historical access review");
  await expect(unresolvedTable).toContainText("Monthly MFA verification task");
  await expect(unresolvedTable.getByRole("button", { name: /Copy/i })).toHaveCount(0);

  // Copyable source IDs and fingerprints live in Report details (InfoDrawer), never inside list rows.
  await page.getByRole("button", { name: "Report details", exact: true }).click();
  const detailsDrawer = page.getByRole("dialog", { name: "Report details" });
  await expect(detailsDrawer).toBeVisible();
  await expect(detailsDrawer.getByRole("button", { name: "Copy source workspace ID" })).toHaveCount(1);
  await expect(detailsDrawer.getByRole("button", { name: "Copy archive fingerprint" })).toHaveCount(1);
  await expect(detailsDrawer.getByRole("button", { name: "Copy file fingerprint" })).toHaveCount(1);
  await expect(detailsDrawer.getByRole("button", { name: "Copy content fingerprint" })).toHaveCount(1);
  await expect(detailsDrawer.getByRole("button", { name: "Copy source ID" })).toHaveCount(
    sampleSourceLinks.length + sampleUnresolvedItems.length,
  );
  await page.keyboard.press("Escape");
  await expect(detailsDrawer).toHaveCount(0);

  // Re-importing the exact same archive reuses existing records and does not duplicate evidence or imports.
  await page.getByRole("button", { name: "New migration", exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("link", { name: "Open existing report" })).toHaveAttribute("href", "/settings/import?import=1");
  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  expect(api.imports).toHaveLength(1);

  await page.goto("/migrations");
  const historyRows = page.getByRole("table", { name: "Past migrations" }).getByRole("row");
  await expect(historyRows).toHaveCount(2); // header + 1 unique import
});

test("keeps a stable requestId when retrying a failed confirm", async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page, { failFirstConfirm: true });
  await api.install();

  await page.goto("/migrations?new=1");
  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  expect(api.confirmCalls).toHaveLength(1);

  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  expect(api.confirmCalls).toHaveLength(2);
  expect(api.confirmCalls[1]!.params.get("requestId")).toBe(api.confirmCalls[0]!.params.get("requestId"));
});

test("shows the unavailable state when a migration report returns 404", async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page);
  await api.install();

  await page.goto("/migrations?import=999");
  await expect(page.getByRole("heading", { name: "Migration report unavailable" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to Migrations" })).toHaveAttribute("href", "/settings/import");
});

test("does not automatically retry a migration report on 500 and recovers on manual Retry", async ({ page }) => {
  await mockSession(page, operator);
  let reportRequests = 0;
  let shouldSucceed = false;
  const summary: MigrationImportSummary = {
    id: "1",
    sourcePlatform: "ciso_assistant",
    sourceWorkspaceId: CISO_FIXTURE_IDS.folder,
    sourceWorkspaceName: "Northwind Security Program",
    archiveFileName: syntheticArchive.fileName,
    archiveDigest: syntheticArchive.archiveDigest,
    observationPeriod: null,
    includeOutsidePeriodEvidence: false,
    defaultClassification: "confidential",
    defaultNextReviewOn: "2027-03-01",
    status: "completed",
    importedAt: "2026-12-06T12:00:00Z",
    importedByMemberId: operator.memberId,
    importedBy: priya,
    counts: sampleCounts,
  };
  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [summary],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/migrations\/1(?:\?|$)/, (route) => {
    reportRequests += 1;
    if (!shouldSucceed) {
      return route.fulfill({ status: 500, json: { error: "database_unavailable" } });
    }
    const report: MigrationReportResponse = {
      access: operator,
      alreadyImported: false,
      import: summary,
      sourceLinks: sampleSourceLinks,
      nextAfterLinkId: null,
      unresolvedItems: sampleUnresolvedItems,
      nextAfterUnresolvedId: null,
    };
    return route.fulfill({ status: 200, json: report });
  });

  await page.goto("/migrations?import=1");
  const retry = page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  expect(reportRequests).toBe(1);

  shouldSucceed = true;
  await retry.click();
  await expect(page.getByRole("table", { name: "Migrated records" })).toBeVisible();
  expect(reportRequests).toBe(2);
});

test("does not automatically retry a migration report on 403", async ({ page }) => {
  await mockSession(page, operator);
  let reportRequests = 0;
  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/migrations\/1(?:\?|$)/, (route) => {
    reportRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/migrations?import=1");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(reportRequests).toBe(1);
});

test("shows a single error banner with Retry when loading older migrations fails and recovers on Retry", async ({ page }) => {
  await mockSession(page, operator);
  let failOlderPage = true;
  const pageRequests: Array<string | null> = [];
  const baseSummary = (id: string, archiveFileName: string, importedAt: string): MigrationImportSummary => ({
    id,
    sourcePlatform: "ciso_assistant",
    sourceWorkspaceId: CISO_FIXTURE_IDS.folder,
    sourceWorkspaceName: "Northwind Security Program",
    archiveFileName,
    archiveDigest: syntheticArchive.archiveDigest,
    observationPeriod: null,
    includeOutsidePeriodEvidence: false,
    defaultClassification: "confidential",
    defaultNextReviewOn: "2027-03-01",
    status: "completed",
    importedAt,
    importedByMemberId: operator.memberId,
    importedBy: priya,
    counts: sampleCounts,
  });
  const recentImport = baseSummary("11", "recent-backup.tar.gz", "2026-12-06T12:00:00Z");
  const olderImport = baseSummary("10", "older-backup.tar.gz", "2026-12-05T12:00:00Z");

  await page.route(/\/api\/migrations(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    pageRequests.push(before);
    if (before === "11") {
      if (failOlderPage) {
        return route.fulfill({ status: 500, json: { error: "database_unavailable" } });
      }
      return route.fulfill({
        status: 200,
        json: {
          access: operator,
          documentStorageAvailable: true,
          maxArchiveBytes: MAX_BYTES,
          maxEvidenceFileBytes: MAX_BYTES,
          allowedEvidenceTypes: ALLOWED_TYPES,
          imports: [olderImport],
          nextBefore: null,
        },
      });
    }
    return route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [recentImport],
        nextBefore: "11",
      },
    });
  });

  await page.goto("/migrations");
  const historyTable = page.getByRole("table", { name: "Past migrations" });
  await expect(historyTable).toContainText("recent-backup.tar.gz");

  await page.getByRole("button", { name: "Load older migrations", exact: true }).click();
  const main = page.getByRole("main");
  const retryButtons = main.getByRole("button", { name: "Retry", exact: true });
  await expect(main.getByRole("alert")).toHaveCount(1);
  await expect(retryButtons).toHaveCount(1);
  await expect(main.getByText(/Could not refresh/i)).toHaveCount(0);
  await expect(historyTable).toContainText("recent-backup.tar.gz");

  failOlderPage = false;
  await retryButtons.click();
  await expect(historyTable).toContainText("older-backup.tar.gz");
  await expect(retryButtons).toHaveCount(0);
  await expect(main.getByRole("alert")).toHaveCount(0);
  expect(pageRequests.filter((cursor) => cursor === "11")).toHaveLength(2);
});

test("resolves framework marks strictly from API frameworkKey and falls back cleanly on unmatched framework rows", async ({ page }) => {
  await mockSession(page, operator);
  const summary: MigrationImportSummary = {
    id: "7",
    sourcePlatform: "ciso_assistant",
    sourceWorkspaceId: CISO_FIXTURE_IDS.folder,
    sourceWorkspaceName: "Northwind Security Program",
    archiveFileName: syntheticArchive.fileName,
    archiveDigest: syntheticArchive.archiveDigest,
    observationPeriod: null,
    includeOutsidePeriodEvidence: false,
    defaultClassification: "confidential",
    defaultNextReviewOn: "2027-03-01",
    status: "completed",
    importedAt: "2026-12-06T12:00:00Z",
    importedByMemberId: operator.memberId,
    importedBy: priya,
    counts: sampleCounts,
  };
  const report: MigrationReportResponse = {
    access: operator,
    alreadyImported: false,
    import: summary,
    sourceLinks: [],
    nextAfterLinkId: null,
    unresolvedItems: [
      {
        id: "301",
        sourceEntityType: "requirement_mapping",
        sourceId: "31000000-0000-4000-8000-000000000101",
        sourceLabel: "GDPR Art. 32 · Access control",
        category: "missing_link",
        reasonCode: "unmapped_requirement_code",
        detail: "Requirement code not found in matched framework",
        frameworkKey: "uk-gdpr",
        governingDate: null,
      },
      {
        id: "302",
        sourceEntityType: "compliance_assessment",
        sourceId: "70000000-0000-4000-8000-000000000102",
        sourceLabel: "2026 Readiness Audit",
        category: "no_inferred_pass",
        reasonCode: "source_assessment_status_not_imported",
        detail: "Source compliance assessment status kept as provenance only; never creates a passing check",
        frameworkKey: "aicpa-soc2-security",
        governingDate: null,
      },
      {
        id: "303",
        sourceEntityType: "framework",
        sourceId: CISO_FIXTURE_IDS.frameworks.unmappedNist,
        sourceLabel: "NIST CSF 2.0",
        category: "missing_link",
        reasonCode: "unmapped_framework",
        detail: "No shipped pack matched.",
        frameworkKey: null,
        governingDate: null,
      },
      {
        id: "304",
        sourceEntityType: "control",
        sourceId: CISO_FIXTURE_IDS.controls.accessReview,
        sourceLabel: "SOC 2 Access Review",
        category: "validation_rejected",
        reasonCode: "duplicate_source_record",
        detail: "Later duplicate in archive ignored.",
        frameworkKey: null,
        governingDate: null,
      },
    ],
    nextAfterUnresolvedId: null,
  };

  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [summary],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/migrations\/7(?:\?|$)/, (route) =>
    route.fulfill({ status: 200, json: report }),
  );

  await page.goto("/migrations?import=7");
  const table = page.getByRole("table", { name: "Unresolved items" });

  const expectFrameworkMark = async (row: Locator, frameworkId: string) => {
    const form = manifestForm("framework", frameworkId);
    const mark = row.locator("[data-mark]");
    await expect(mark).toHaveAttribute("data-mark", form);
    if (form === "file") {
      const stems = markAssets
        .filter((asset) => asset.kind === "framework" && asset.id === frameworkId)
        .map((asset) => asset.file.replace(/\.[^.]+$/, ""));
      const src = await mark.locator("img:visible").getAttribute("src");
      expect(src).toBeTruthy();
      expect(stems.some((stem) => src!.includes(stem))).toBe(true);
    } else {
      await expect(mark).toContainText(frameworkMarks[frameworkId]!.text);
    }
  };

  // UK GDPR row uses frameworkKey ("uk-gdpr"), not name matching ("GDPR").
  const ukGdprRow = table.getByRole("row", { name: /GDPR Art\. 32/ });
  await expectFrameworkMark(ukGdprRow, "uk-gdpr");

  // Compliance assessment row carries SOC 2 mark strictly from frameworkKey.
  const assessmentRow = table.getByRole("row", { name: /2026 Readiness Audit/ });
  await expectFrameworkMark(assessmentRow, "aicpa-soc2-security");

  // Unmatched framework row with frameworkKey=null gets fallback mark, never name-guessed NIST CSF mark.
  const nistRow = table.getByRole("row", { name: /NIST CSF 2\.0/ });
  await expect(nistRow.locator('[data-mark="fallback"]')).toHaveCount(1);
  await expect(nistRow.locator('[data-mark="monogram"]')).toHaveCount(0);
  await expect(nistRow.locator('[data-mark="file"]')).toHaveCount(0);

  // Non-framework control row never gets a framework mark even when its title mentions SOC 2.
  const controlRow = table.getByRole("row", { name: /SOC 2 Access Review/ });
  await expect(controlRow.locator("[data-mark]")).toHaveCount(0);
});

test("blocks confirming an archive with evidence files when document storage is not set up", async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page, { documentStorageAvailable: false });
  await api.install();

  await page.goto("/migrations?new=1");
  await expect(page.getByRole("region", { name: "Document storage" })).toBeVisible();
  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm import", exact: true })).toBeDisabled();
  expect(api.confirmCalls).toHaveLength(0);
});

for (const deniedMember of [reviewer, tester, participant, controlOwner]) {
  const label = deniedMember.presets?.[0] ?? deniedMember.role;
  test(`refuses ${label} access to Migrations without calling migration endpoints`, async ({ page }) => {
    await mockSession(page, deniedMember);
    let migrationRequests = 0;
    await page.route("**/api/migrations*", (route) => {
      migrationRequests += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    for (const path of ["/migrations", "/migrations?new=1"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    }
    expect(migrationRequests).toBe(0);
  });
}

test("migrations upload, preview, and report screens meet WCAG AA accessibility across viewports", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page);
  await api.install();

  const checkA11y = async () => {
    const scan = await scanAccessibility(page, (axe) =>
      axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]),
    );
    expect(scan.violations.map(({ id }) => id)).toEqual([]);
  };

  await page.goto("/migrations");
  await expect(page.getByRole("heading", { name: "Import", level: 1 })).toBeVisible();
  await checkA11y();

  await page.getByRole("button", { name: "New migration", exact: true }).click();
  await expect(page.getByRole("heading", { name: "New migration", level: 1 })).toBeVisible();
  await checkA11y();

  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  await checkA11y();

  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  await expect(page.getByRole("table", { name: "Migrated records" })).toBeVisible();
  await checkA11y();

  await page.getByRole("button", { name: "Report details", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Report details" })).toBeVisible();
  await checkA11y();
});

function buildReportSummary(id: string): MigrationImportSummary {
  return {
    id,
    sourcePlatform: "ciso_assistant",
    sourceWorkspaceId: CISO_FIXTURE_IDS.folder,
    sourceWorkspaceName: "Northwind Security Program",
    archiveFileName: syntheticArchive.fileName,
    archiveDigest: syntheticArchive.archiveDigest,
    observationPeriod: null,
    includeOutsidePeriodEvidence: false,
    defaultClassification: "confidential",
    defaultNextReviewOn: "2027-03-01",
    status: "completed",
    importedAt: "2026-12-06T12:00:00Z",
    importedByMemberId: operator.memberId,
    importedBy: priya,
    counts: sampleCounts,
  };
}

function buildPagedSourceLinks(count: number): MigrationSourceLink[] {
  return Array.from({ length: count }, (_, index) => {
    const id = String(101 + index);
    return {
      id,
      sourceEntityType: "control",
      sourceId: `40000000-0000-4000-8000-0000000001${String(index).padStart(2, "0")}`,
      sourceVersion: null,
      sourceCode: `AC-${String(index + 1).padStart(2, "0")}`,
      sourceLabel: `Migrated control ${index + 1}`,
      targetEntityType: "program_control",
      targetId: String(41 + index),
      targetVersionOrRevision: "1",
      contentDigest: null,
      frameworkKey: null,
      disposition: "created",
    };
  });
}

function buildPagedUnresolvedItems(count: number): MigrationUnresolvedItem[] {
  return Array.from({ length: count }, (_, index) => {
    const id = String(201 + index);
    return {
      id,
      sourceEntityType: "control",
      sourceId: `40000000-0000-4000-8000-0000000002${String(index).padStart(2, "0")}`,
      sourceLabel: `Unresolved item ${index + 1}`,
      category: "unsupported_field",
      reasonCode: "unsupported_field",
      detail: `Unsupported field ${index + 1}`,
      frameworkKey: null,
      governingDate: null,
    };
  });
}

/** Mirrors backend cursor pagination (`execute.rs`): omitted cursor returns page 1 from the start. */
function sliceCursorPage<T extends { id: string }>(
  items: readonly T[],
  afterId: string | null,
  pageSize: number,
): { items: T[]; nextAfterId: string | null } {
  const afterNum = afterId ? Number(afterId) : null;
  const matching = afterNum === null ? [...items] : items.filter((item) => Number(item.id) > afterNum);
  if (matching.length > pageSize) {
    const page = matching.slice(0, pageSize);
    return { items: page, nextAfterId: page[page.length - 1]!.id };
  }
  return { items: matching, nextAfterId: null };
}

async function readDownloadedReportJson(download: Download): Promise<{
  import: MigrationImportSummary;
  sourceLinks: MigrationSourceLink[];
  unresolvedItems: MigrationUnresolvedItem[];
}> {
  const filePath = await download.path();
  expect(filePath).toBeTruthy();
  return JSON.parse(await readFile(filePath!, "utf8")) as {
    import: MigrationImportSummary;
    sourceLinks: MigrationSourceLink[];
    unresolvedItems: MigrationUnresolvedItem[];
  };
}

test("exports complete JSON for a one-page migration report without extra pagination requests", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page, operator);
  const summary = buildReportSummary("1");
  const onePageUnresolved = sampleUnresolvedItems.slice(0, 4);
  const reportRequests: string[] = [];

  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [summary],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/migrations\/1(?:\?|$)/, (route) => {
    reportRequests.push(route.request().url());
    const report: MigrationReportResponse = {
      access: operator,
      alreadyImported: false,
      import: summary,
      sourceLinks: sampleSourceLinks,
      nextAfterLinkId: null,
      unresolvedItems: onePageUnresolved,
      nextAfterUnresolvedId: null,
    };
    return route.fulfill({ status: 200, json: report });
  });

  await page.goto("/migrations?import=1");
  await expect(page.getByRole("table", { name: "Migrated records" })).toBeVisible();
  expect(reportRequests).toHaveLength(1);

  await page.getByRole("button", { name: "Report details", exact: true }).click();
  const detailsDrawer = page.getByRole("dialog", { name: "Report details" });
  await expect(detailsDrawer).toBeVisible();

  const linksRegion = detailsDrawer.getByRole("region", { name: "Migrated record identifiers" });
  const unresolvedRegion = detailsDrawer.getByRole("region", { name: "Unresolved item identifiers" });
  await expect(linksRegion).not.toContainText("shown");
  await expect(unresolvedRegion).not.toContainText("shown");

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    detailsDrawer.getByRole("button", { name: "Export JSON", exact: true }).click(),
  ]);
  expect(download.suggestedFilename()).toBe("migration-report-1.json");
  const exported = await readDownloadedReportJson(download);
  expect(exported.import.id).toBe("1");
  expect(exported.sourceLinks.map((item) => item.id)).toEqual(sampleSourceLinks.map((item) => item.id));
  expect(exported.unresolvedItems.map((item) => item.id)).toEqual(onePageUnresolved.map((item) => item.id));
  expect(reportRequests).toHaveLength(1);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
});

test("loads every remaining page before exporting JSON for a paged migration report", async ({ page }) => {
  await mockSession(page, operator);
  const summary = buildReportSummary("2");
  const allLinks = buildPagedSourceLinks(5);
  const allUnresolved = buildPagedUnresolvedItems(3);
  const pageSize = 2;
  const reportRequests: Array<{ afterLinkId: string | null; afterUnresolvedId: string | null }> = [];
  let markPage2Started = () => {};
  const page2Started = new Promise<void>((resolve) => { markPage2Started = resolve; });
  let releasePage2 = () => {};
  const heldPage2 = new Promise<void>((resolve) => { releasePage2 = resolve; });
  let heldFirstPagedFetch = false;
  let downloads = 0;
  page.on("download", () => { downloads += 1; });

  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [summary],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/migrations\/2(?:\?|$)/, async (route) => {
    const params = new URL(route.request().url()).searchParams;
    const afterLinkId = params.get("afterLinkId");
    const afterUnresolvedId = params.get("afterUnresolvedId");
    reportRequests.push({ afterLinkId, afterUnresolvedId });
    if ((afterLinkId || afterUnresolvedId) && !heldFirstPagedFetch) {
      heldFirstPagedFetch = true;
      markPage2Started();
      await heldPage2;
    }
    const linkPage = sliceCursorPage(allLinks, afterLinkId, pageSize);
    const unresolvedPage = sliceCursorPage(allUnresolved, afterUnresolvedId, pageSize);
    const report: MigrationReportResponse = {
      access: operator,
      alreadyImported: false,
      import: summary,
      sourceLinks: linkPage.items,
      nextAfterLinkId: linkPage.nextAfterId,
      unresolvedItems: unresolvedPage.items,
      nextAfterUnresolvedId: unresolvedPage.nextAfterId,
    };
    return route.fulfill({ status: 200, json: report });
  });

  await page.goto("/migrations?import=2");
  await expect(page.getByRole("table", { name: "Migrated records" })).toBeVisible();

  await page.getByRole("button", { name: "Report details", exact: true }).click();
  const detailsDrawer = page.getByRole("dialog", { name: "Report details" });
  await expect(detailsDrawer).toBeVisible();

  const linksRegion = detailsDrawer.getByRole("region", { name: "Migrated record identifiers" });
  const unresolvedRegion = detailsDrawer.getByRole("region", { name: "Unresolved item identifiers" });
  await expect(linksRegion).toContainText("2 shown");
  await expect(unresolvedRegion).toContainText("2 shown");

  const exportButton = detailsDrawer.getByRole("button", { name: "Export JSON", exact: true });
  let download: Download;
  try {
    await exportButton.click();
    await expect(exportButton).toBeDisabled();
    await expect(exportButton).toHaveAttribute("aria-busy", "true");
    await page2Started;
    expect(downloads).toBe(0);

    const downloadPromise = page.waitForEvent("download");
    releasePage2();
    download = await downloadPromise;
  } finally {
    releasePage2();
  }

  expect(download.suggestedFilename()).toBe("migration-report-2.json");
  const exported = await readDownloadedReportJson(download);
  expect(exported.import.id).toBe("2");
  expect(exported.sourceLinks.map((item) => item.id)).toEqual(allLinks.map((item) => item.id));
  expect(exported.unresolvedItems.map((item) => item.id)).toEqual(allUnresolved.map((item) => item.id));
  expect(reportRequests).toEqual([
    { afterLinkId: null, afterUnresolvedId: null },
    { afterLinkId: "102", afterUnresolvedId: "202" },
    { afterLinkId: "104", afterUnresolvedId: null },
  ]);
  await expect(exportButton).toBeEnabled();
  await expect(exportButton).not.toHaveAttribute("aria-busy", "true");
  await expect(linksRegion).not.toContainText("shown");
  await expect(unresolvedRegion).not.toContainText("shown");
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
});

test("shows an error banner with Retry without downloading when an export page fails, and recovers on Retry", async ({ page }) => {
  await mockSession(page, operator);
  const summary = buildReportSummary("3");
  const allLinks = buildPagedSourceLinks(4);
  const allUnresolved = buildPagedUnresolvedItems(4);
  const pageSize = 2;
  let failPagedRequest = true;
  let downloads = 0;
  page.on("download", () => { downloads += 1; });

  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [summary],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/migrations\/3(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const afterLinkId = params.get("afterLinkId");
    const afterUnresolvedId = params.get("afterUnresolvedId");
    if ((afterLinkId || afterUnresolvedId) && failPagedRequest) {
      return route.fulfill({ status: 500, json: { error: "database_unavailable" } });
    }
    const linkPage = sliceCursorPage(allLinks, afterLinkId, pageSize);
    const unresolvedPage = sliceCursorPage(allUnresolved, afterUnresolvedId, pageSize);
    const report: MigrationReportResponse = {
      access: operator,
      alreadyImported: false,
      import: summary,
      sourceLinks: linkPage.items,
      nextAfterLinkId: linkPage.nextAfterId,
      unresolvedItems: unresolvedPage.items,
      nextAfterUnresolvedId: unresolvedPage.nextAfterId,
    };
    return route.fulfill({ status: 200, json: report });
  });

  await page.goto("/migrations?import=3");
  await expect(page.getByRole("table", { name: "Migrated records" })).toBeVisible();

  await page.getByRole("button", { name: "Report details", exact: true }).click();
  const detailsDrawer = page.getByRole("dialog", { name: "Report details" });
  await expect(detailsDrawer).toBeVisible();

  const exportButton = detailsDrawer.getByRole("button", { name: "Export JSON", exact: true });
  await exportButton.click();

  const alert = detailsDrawer.getByRole("alert");
  await expect(alert).toBeVisible();
  const retryButton = detailsDrawer.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  expect(downloads).toBe(0);
  await expect(exportButton).toBeEnabled();

  failPagedRequest = false;
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    retryButton.click(),
  ]);
  expect(download.suggestedFilename()).toBe("migration-report-3.json");
  const exported = await readDownloadedReportJson(download);
  expect(exported.import.id).toBe("3");
  expect(exported.sourceLinks.map((item) => item.id)).toEqual(allLinks.map((item) => item.id));
  expect(exported.unresolvedItems.map((item) => item.id)).toEqual(allUnresolved.map((item) => item.id));
  await expect(detailsDrawer.getByRole("alert")).toHaveCount(0);
  await expect(retryButton).toHaveCount(0);
  expect(downloads).toBe(1);
});

test("rehearses and imports a > 8 MiB CISO Assistant archive via chunked upload with progress, uploadId reuse, cleanup, and idempotent re-import", async ({ page }) => {
  await mockSession(page, operator);
  const largeArchive = buildLargeSyntheticCisoAssistantArchive();
  expect(largeArchive.bytes.length).toBeGreaterThan(MAX_BYTES);

  let markChunk2Held = () => {};
  const chunk2Held = new Promise<void>((resolve) => { markChunk2Held = resolve; });
  let releaseChunk2 = () => {};
  const chunk2Released = new Promise<void>((resolve) => { releaseChunk2 = resolve; });

  const api = installStatefulMigrationApi(page, {
    maxChunkBytes: MAX_BYTES,
    holdChunkNumber: 2,
    onChunkHeld: markChunk2Held,
    releaseHeldChunk: chunk2Released,
  });
  await api.install();

  await page.goto("/migrations?new=1");
  await expect(page.getByRole("heading", { name: "New migration", level: 1 })).toBeVisible();

  await page.locator('input[type="file"]').setInputFiles({
    name: largeArchive.fileName,
    mimeType: "application/gzip",
    buffer: largeArchive.bytes,
  });

  try {
    await page.getByRole("button", { name: "Preview migration", exact: true }).click();
    await chunk2Held;
    const progressStatus = page.getByRole("status").filter({ hasText: /1 of 2/i });
    await expect(progressStatus).toBeVisible();
    await expect(page.getByRole("button", { name: "Cancel upload", exact: true })).toBeVisible();
  } finally {
    releaseChunk2();
  }

  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  expect(api.uploadCreates).toHaveLength(1);
  expect(api.uploadCreates[0]!.sourcePlatform).toBe("ciso_assistant");
  expect(api.chunkAppends).toHaveLength(2);
  expect(api.chunkAppends[0]!.offset).toBe(0);
  expect(api.chunkAppends[0]!.byteLength).toBe(MAX_BYTES);
  expect(api.chunkAppends[1]!.offset).toBe(MAX_BYTES);
  expect(api.chunkAppends[1]!.byteLength).toBe(largeArchive.bytes.length - MAX_BYTES);
  expect(api.previewCalls).toHaveLength(1);
  expect(api.previewCalls[0]!.uploadId).toBe(api.uploadCreates[0]!.uploadId);
  expect(api.previewCalls[0]!.rawBodyLength).toBe(0);
  expect(api.previewCalls[0]!.digest).toBe(largeArchive.archiveDigest);
  expect(api.confirmCalls).toHaveLength(0);

  // Confirm reuses the staged uploadId without re-uploading chunks, then deletes the staged upload.
  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  await expectOneToastOnly(page);
  expect(api.uploadCreates).toHaveLength(1);
  expect(api.chunkAppends).toHaveLength(2);
  expect(api.confirmCalls).toHaveLength(1);
  expect(api.confirmCalls[0]!.uploadId).toBe(api.uploadCreates[0]!.uploadId);
  expect(api.confirmCalls[0]!.rawBodyLength).toBe(0);
  expect(api.confirmCalls[0]!.params.get("expectedArchiveDigest")).toBe(largeArchive.archiveDigest);
  await expect.poll(() => api.deletedUploadIds).toContain(api.uploadCreates[0]!.uploadId);

  // Re-importing the exact same > 8 MiB archive reuses existing records with zero duplicates.
  await page.getByRole("button", { name: "New migration", exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({
    name: largeArchive.fileName,
    mimeType: "application/gzip",
    buffer: largeArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("link", { name: "Open existing report" })).toHaveAttribute("href", "/settings/import?import=1");
  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  expect(api.imports).toHaveLength(1);
});

test("cancels an in-flight chunked upload, cleans up the staged session, and allows retrying without losing form state", async ({ page }) => {
  await mockSession(page, operator);
  const largeArchive = buildLargeSyntheticCisoAssistantArchive();

  let markChunk2Held = () => {};
  const chunk2Held = new Promise<void>((resolve) => { markChunk2Held = resolve; });
  let releaseChunk2 = () => {};
  const chunk2Released = new Promise<void>((resolve) => { releaseChunk2 = resolve; });

  const api = installStatefulMigrationApi(page, {
    maxChunkBytes: MAX_BYTES,
    holdChunkNumber: 2,
    onChunkHeld: markChunk2Held,
    releaseHeldChunk: chunk2Released,
  });
  await api.install();

  await page.goto("/migrations?new=1");
  await page.locator('input[type="file"]').setInputFiles({
    name: largeArchive.fileName,
    mimeType: "application/gzip",
    buffer: largeArchive.bytes,
  });

  try {
    await page.getByRole("button", { name: "Preview migration", exact: true }).click();
    await chunk2Held;
    const cancelUpload = page.getByRole("button", { name: "Cancel upload", exact: true });
    await expect(cancelUpload).toBeVisible();
    await cancelUpload.click();
    await expect(cancelUpload).toHaveCount(0);
    await expect.poll(() => api.deletedUploadIds).toContain(api.uploadCreates[0]!.uploadId);
  } finally {
    releaseChunk2();
  }

  const main = page.getByRole("main");
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Preview migration", exact: true })).toBeEnabled();

  // Retrying with the already selected file starts a new staged upload and succeeds.
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  expect(api.uploadCreates).toHaveLength(2);
  expect(api.previewCalls).toHaveLength(1);
  expect(api.previewCalls[0]!.uploadId).toBe(api.uploadCreates[1]!.uploadId);
});

test("retries a failed chunked upload after cleaning up the partial session", async ({ page }) => {
  await mockSession(page, operator);
  const largeArchive = buildLargeSyntheticCisoAssistantArchive();
  const api = installStatefulMigrationApi(page, {
    maxChunkBytes: MAX_BYTES,
    failChunkNumberOnce: 2,
  });
  await api.install();

  await page.goto("/migrations?new=1");
  await page.locator('input[type="file"]').setInputFiles({
    name: largeArchive.fileName,
    mimeType: "application/gzip",
    buffer: largeArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();

  const main = page.getByRole("main");
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);
  await expect.poll(() => api.deletedUploadIds).toContain(api.uploadCreates[0]!.uploadId);

  const retryButton = main.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await retryButton.click();

  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  expect(api.uploadCreates).toHaveLength(2);
  expect(api.previewCalls).toHaveLength(1);
});

test("refuses an archive exceeding server-configured maxStagedArchiveBytes without sending upload requests", async ({ page }) => {
  await mockSession(page, operator);
  const largeArchive = buildLargeSyntheticCisoAssistantArchive();
  const api = installStatefulMigrationApi(page, {
    maxChunkBytes: 4 * 1024 * 1024,
    maxStagedArchiveBytes: 6 * 1024 * 1024,
  });
  await api.install();

  await page.goto("/migrations?new=1");
  await expect(page.getByRole("main")).toContainText("6.0 MiB");
  await page.locator('input[type="file"]').setInputFiles({
    name: largeArchive.fileName,
    mimeType: "application/gzip",
    buffer: largeArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();

  await expect(page.getByRole("main")).toContainText("6.0 MiB");
  await expect(page.getByRole("heading", { name: "New migration", level: 1 })).toBeVisible();
  expect(api.uploadCreates).toHaveLength(0);
  expect(api.chunkAppends).toHaveLength(0);
  expect(api.previewCalls).toHaveLength(0);
});

test("handles 403 refusal during chunked upload without issuing DELETE cleanup or automatic retries", async ({ page }) => {
  await mockSession(page, operator);
  const largeArchive = buildLargeSyntheticCisoAssistantArchive();
  const api = installStatefulMigrationApi(page, {
    maxChunkBytes: MAX_BYTES,
    forbidChunkNumber: 1,
  });
  await api.install();

  await page.goto("/migrations?new=1");
  await page.locator('input[type="file"]').setInputFiles({
    name: largeArchive.fileName,
    mimeType: "application/gzip",
    buffer: largeArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();

  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(api.chunkAppends).toHaveLength(1);
  expect(api.deletedUploadIds).toHaveLength(0);
});

test("rehearses and imports a recorded Drata API v2 snapshot, renders platform labels and framework marks, and re-imports idempotently", async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page);
  await api.install();

  await page.goto("/migrations?new=1");
  await page.getByRole("radio", { name: /Drata/i }).check();

  const fileInput = page.locator('input[type="file"]');
  await expect(fileInput).toHaveAttribute("accept", /\.json/);
  await fileInput.setInputFiles({
    name: syntheticDrataArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticDrataArchive.bytes,
  });
  await page.getByRole("radio", { name: "Date range (UTC)", exact: true }).check();
  await page.getByLabel("Period start (UTC)").fill(DRATA_FIXTURE_PERIOD.periodFrom);
  await page.getByLabel("Period end (UTC)").fill(DRATA_FIXTURE_PERIOD.periodUntil);
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();

  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  expect(api.previewCalls).toHaveLength(1);
  expect(api.previewCalls[0]!.params.get("sourcePlatform")).toBe("drata");
  expect(api.previewCalls[0]!.contentType).toBe("application/gzip");
  expect(api.previewCalls[0]!.digest).toBe(syntheticDrataArchive.archiveDigest);
  expect(api.confirmCalls).toHaveLength(0);

  await expect(page.getByRole("main")).toContainText("Drata · Northwind Drata Program");

  const preservedTable = page.getByRole("table", { name: "Preserved records" });
  await expect(preservedTable).toContainText("DCF-1002");
  await expect(preservedTable).toContainText("DCF-1099");
  await expect(preservedTable).toContainText("Quarterly production access review");
  await expect(preservedTable).toContainText("Q3 production access review sign-off");
  await expect(preservedTable).toContainText("Access Control Policy");
  await expect(preservedTable).toContainText("CC6.1");
  await expect(preservedTable).toContainText("A.5.15");

  const missingTable = page.getByRole("table", { name: "Missing links" });
  await expect(missingTable).toContainText("HIPAA");
  await expect(missingTable.getByRole("row", { name: /HIPAA/ }).locator('[data-mark="fallback"]')).toHaveCount(1);
  await expect(missingTable).toContainText("CC6");
  await expect(missingTable).toContainText("missing-signoff.pdf");

  const unsupportedTable = page.getByRole("table", { name: "Unsupported fields and files" });
  await expect(unsupportedTable).toContainText("jira-access-ticket");
  await expect(unsupportedTable).toContainText("access-matrix.xlsx");
  await expect(unsupportedTable).toContainText("Uploaded Security Handbook");
  await expect(unsupportedTable).toContainText("Acme Cloud Infrastructure");
  await expect(unsupportedTable).toContainText("Vendor");

  const outsideTable = page.getByRole("table", { name: "Evidence outside the observation period" });
  await expect(outsideTable).toContainText("Q1 historical access review");
  await expect(outsideTable).toContainText("Q4 access review boundary check");

  const provenanceTable = page.getByRole("table", { name: "Provenance only items" });
  await expect(provenanceTable).toContainText("MFA enabled on production IdP accounts");
  await expect(provenanceTable).toContainText("Production database encryption at rest");
  await expect(provenanceTable).toContainText("SOC 2 Type 2 Audit");
  await expect(provenanceTable).toContainText("HIPAA Audit");
  const soc2ReadinessRow = provenanceTable.getByRole("row", { name: /Framework readiness/ });
  await expect(soc2ReadinessRow.locator("[data-mark]")).toHaveCount(1);
  const soc2AuditRow = provenanceTable.getByRole("row", { name: /SOC 2 Type 2 Audit/ });
  await expect(soc2AuditRow.locator("[data-mark]")).toHaveAttribute(
    "data-mark",
    manifestForm("framework", "aicpa-soc2-security"),
  );
  const hipaaAuditRow = provenanceTable.getByRole("row", { name: /HIPAA Audit/ });
  await expect(hipaaAuditRow.locator('[data-mark="fallback"]')).toHaveCount(1);

  // Confirm Drata import -> persisted report displays Drata labels and links source IDs.
  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  await expectOneToastOnly(page);
  expect(api.confirmCalls).toHaveLength(1);
  expect(api.confirmCalls[0]!.params.get("sourcePlatform")).toBe("drata");
  expect(api.confirmCalls[0]!.params.get("expectedArchiveDigest")).toBe(syntheticDrataArchive.archiveDigest);

  const migratedTable = page.getByRole("table", { name: "Migrated records" });
  await expect(migratedTable.getByRole("columnheader", { name: "Drata source ID", exact: true })).toBeVisible();
  await expect(migratedTable).not.toContainText("CISO Assistant");
  await expect(migratedTable).toContainText("DCF-1002");
  await expect(migratedTable).toContainText("File fingerprint");
  await expect(migratedTable.getByRole("button", { name: /Copy/i })).toHaveCount(0);

  const reportUnresolvedTable = page.getByRole("table", { name: "Unresolved items" });
  await expect(
    reportUnresolvedTable.getByRole("row", { name: /SOC 2 Type 2 Audit/ }).locator("[data-mark]"),
  ).toHaveAttribute("data-mark", manifestForm("framework", "aicpa-soc2-security"));
  await expect(
    reportUnresolvedTable.getByRole("row", { name: /HIPAA Audit/ }).locator('[data-mark="fallback"]'),
  ).toHaveCount(1);

  await page.getByRole("button", { name: "Report details", exact: true }).click();
  const detailsDrawer = page.getByRole("dialog", { name: "Report details" });
  await expect(detailsDrawer).toBeVisible();
  await expect(detailsDrawer).toContainText("Drata");
  await expect(detailsDrawer).toContainText("Northwind Drata Program");
  await expect(detailsDrawer.getByRole("button", { name: "Copy source ID" })).toHaveCount(
    drataSourceLinks.length + drataUnresolvedItems.length,
  );
  await page.keyboard.press("Escape");
  await expect(detailsDrawer).toHaveCount(0);

  // Idempotent re-run of the same Drata snapshot reuses existing records and leaves one history entry.
  await page.getByRole("button", { name: "New migration", exact: true }).click();
  await page.getByRole("radio", { name: /Drata/i }).check();
  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticDrataArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticDrataArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("link", { name: "Open existing report" })).toHaveAttribute("href", "/settings/import?import=1");
  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  expect(api.imports).toHaveLength(1);

  await page.goto("/migrations");
  const historyTable = page.getByRole("table", { name: "Past migrations" });
  await expect(historyTable.getByRole("row")).toHaveCount(2);
  await expect(historyTable).toContainText("Drata");
  await expect(historyTable).not.toContainText("CISO Assistant");
});

test("uploads a standalone Drata API v2 JSON snapshot with application/json content type", async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page);
  await api.install();

  await page.goto("/migrations?new=1");
  await page.getByRole("radio", { name: /Drata/i }).check();
  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticDrataJson.fileName,
    mimeType: "application/json",
    buffer: syntheticDrataJson.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();

  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  expect(api.previewCalls).toHaveLength(1);
  expect(api.previewCalls[0]!.params.get("sourcePlatform")).toBe("drata");
  expect(api.previewCalls[0]!.contentType).toBe("application/json");
  expect(api.previewCalls[0]!.digest).toBe(syntheticDrataJson.archiveDigest);

  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  expect(api.confirmCalls).toHaveLength(1);
  expect(api.confirmCalls[0]!.contentType).toBe("application/json");
});

test("Drata migration upload, preview, and report screens meet WCAG AA accessibility", async ({ page }) => {
  await mockSession(page, operator);
  const api = installStatefulMigrationApi(page);
  await api.install();

  const checkA11y = async () => {
    const scan = await scanAccessibility(page, (axe) =>
      axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]),
    );
    expect(scan.violations.map(({ id }) => id)).toEqual([]);
  };

  await page.goto("/migrations?new=1");
  await page.getByRole("radio", { name: /Drata/i }).check();
  await checkA11y();

  await page.locator('input[type="file"]').setInputFiles({
    name: syntheticDrataArchive.fileName,
    mimeType: "application/gzip",
    buffer: syntheticDrataArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  await checkA11y();

  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  await expect(page.getByRole("table", { name: "Migrated records" })).toBeVisible();
  await checkA11y();

  await page.getByRole("button", { name: "Report details", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Report details" })).toBeVisible();
  await checkA11y();
});

test("hides Cancel upload while confirming a staged import and clears prior errors when cancelling a Step 2 re-upload", async ({ page }) => {
  await mockSession(page, operator);
  const largeArchive = buildLargeSyntheticCisoAssistantArchive();

  let markChunk4Held = () => {};
  const chunk4Held = new Promise<void>((resolve) => { markChunk4Held = resolve; });
  let releaseChunk4 = () => {};
  const chunk4Released = new Promise<void>((resolve) => { releaseChunk4 = resolve; });

  let markConfirmHeld = () => {};
  const confirmHeld = new Promise<void>((resolve) => { markConfirmHeld = resolve; });
  let releaseConfirm = () => {};
  const confirmReleased = new Promise<void>((resolve) => { releaseConfirm = resolve; });

  const api = installStatefulMigrationApi(page, {
    maxChunkBytes: MAX_BYTES,
    expireStagedUploadOnFirstConfirm: true,
    holdChunkNumber: 4,
    onChunkHeld: markChunk4Held,
    releaseHeldChunk: chunk4Released,
    holdConfirm: true,
    onConfirmHeld: markConfirmHeld,
    releaseHeldConfirm: confirmReleased,
  });
  await api.install();

  await page.goto("/migrations?new=1");
  await page.locator('input[type="file"]').setInputFiles({
    name: largeArchive.fileName,
    mimeType: "application/gzip",
    buffer: largeArchive.bytes,
  });
  await page.getByRole("button", { name: "Preview migration", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Preview migration", level: 1 })).toBeVisible();
  expect(api.uploadCreates).toHaveLength(1);
  expect(api.chunkAppends).toHaveLength(2);

  // First confirm encounters an expired upload session -> Step 2 shows error banner with Retry.
  await page.getByRole("button", { name: "Confirm import", exact: true }).click();
  const main = page.getByRole("main");
  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(1);
  const retryButton = main.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();

  // Retry starts a Step 2 chunked re-upload; Cancel upload is visible while chunks upload and clears the prior error.
  try {
    await retryButton.click();
    await chunk4Held;
    await expect(page.getByRole("status").filter({ hasText: /1 of 2/i })).toBeVisible();
    const cancelUpload = page.getByRole("button", { name: "Cancel upload", exact: true });
    await expect(cancelUpload).toBeVisible();
    await cancelUpload.click();
    await expect(cancelUpload).toHaveCount(0);
    await expect.poll(() => api.deletedUploadIds).toContain(api.uploadCreates[1]!.uploadId);
  } finally {
    releaseChunk4();
  }

  await expect(main.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Confirm import", exact: true })).toBeEnabled();

  // Confirming again finishes uploading chunks and enters phase="importing": Cancel upload must be absent and the upload must stay intact while importing runs.
  try {
    await page.getByRole("button", { name: "Confirm import", exact: true }).click();
    await confirmHeld;
    await expect(page.getByRole("status").filter({ hasText: /Importing/i })).toBeVisible();
    await expect(page.getByRole("button", { name: "Cancel upload", exact: true })).toHaveCount(0);
    expect(api.deletedUploadIds).not.toContain(api.uploadCreates[2]!.uploadId);
  } finally {
    releaseConfirm();
  }

  await expect(page).toHaveURL(/\/settings\/import\?import=1$/);
  await expectOneToastOnly(page);
  await expect.poll(() => api.deletedUploadIds).toContain(api.uploadCreates[2]!.uploadId);
});

test("renders neutral fallback marks on unmapped Drata audit rows alongside mapped audit rows", async ({ page }) => {
  await mockSession(page, operator);
  const summary: MigrationImportSummary = {
    id: "8",
    sourcePlatform: "drata",
    sourceWorkspaceId: String(DRATA_FIXTURE_IDS.workspace),
    sourceWorkspaceName: "Northwind Drata Program",
    archiveFileName: syntheticDrataArchive.fileName,
    archiveDigest: syntheticDrataArchive.archiveDigest,
    observationPeriod: null,
    includeOutsidePeriodEvidence: false,
    defaultClassification: "confidential",
    defaultNextReviewOn: "2027-03-01",
    status: "completed",
    importedAt: "2026-12-06T12:00:00Z",
    importedByMemberId: operator.memberId,
    importedBy: priya,
    counts: drataCounts,
  };
  const report: MigrationReportResponse = {
    access: operator,
    alreadyImported: false,
    import: summary,
    sourceLinks: [],
    nextAfterLinkId: null,
    unresolvedItems: [
      {
        id: "601",
        sourceEntityType: "audit",
        sourceId: DRATA_FIXTURE_IDS.audit,
        sourceLabel: "SOC 2 Type 2 Audit",
        category: "no_inferred_pass",
        reasonCode: "source_audit_status_not_imported",
        detail: "Drata ACTIVE audit status kept as provenance only.",
        frameworkKey: "aicpa-soc2-security",
        governingDate: null,
      },
      {
        id: "602",
        sourceEntityType: "audit",
        sourceId: DRATA_FIXTURE_IDS.unmappedAudit,
        sourceLabel: "HIPAA Audit",
        category: "no_inferred_pass",
        reasonCode: "source_audit_status_not_imported",
        detail: "Drata ACTIVE audit status kept as provenance only.",
        frameworkKey: null,
        governingDate: null,
      },
    ],
    nextAfterUnresolvedId: null,
  };

  await page.route(/\/api\/migrations(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      json: {
        access: operator,
        documentStorageAvailable: true,
        maxArchiveBytes: MAX_BYTES,
        maxEvidenceFileBytes: MAX_BYTES,
        allowedEvidenceTypes: ALLOWED_TYPES,
        imports: [summary],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/migrations\/8(?:\?|$)/, (route) =>
    route.fulfill({ status: 200, json: report }),
  );

  await page.goto("/migrations?import=8");
  const table = page.getByRole("table", { name: "Unresolved items" });

  const mappedAuditRow = table.getByRole("row", { name: /SOC 2 Type 2 Audit/ });
  await expect(mappedAuditRow.locator("[data-mark]")).toHaveAttribute(
    "data-mark",
    manifestForm("framework", "aicpa-soc2-security"),
  );

  const unmappedAuditRow = table.getByRole("row", { name: /HIPAA Audit/ });
  await expect(unmappedAuditRow.locator('[data-mark="fallback"]')).toHaveCount(1);
  await expect(unmappedAuditRow.locator('[data-mark="file"]')).toHaveCount(0);
  await expect(unmappedAuditRow.locator('[data-mark="monogram"]')).toHaveCount(0);
  await expect(unmappedAuditRow.locator(".oc-mark-tile")).toHaveAttribute("aria-hidden", "true");
});

test("formats every shipped framework pack slug into a readable label", () => {
  const shippedDir = join(fileURLToPath(new URL("..", import.meta.url)), "../api/framework-packs");
  const files = readdirSync(shippedDir).filter((name) => name.endsWith(".json"));
  expect(files.length).toBeGreaterThan(0);
  for (const file of files) {
    const pack = JSON.parse(readFileSync(join(shippedDir, file), "utf8")) as { framework: string; edition: string };
    const withEdition = `${pack.framework}/${pack.edition}`;
    const formattedWithEdition = formatFrameworkText(`Pack ${withEdition} is active.`);
    expect(formattedWithEdition, withEdition).not.toContain(withEdition);
    expect(formattedWithEdition, withEdition).not.toContain(`/${pack.edition}`);

    const bareInput = `Framework ${pack.framework} requires review.`;
    const formattedBare = formatFrameworkText(bareInput);
    expect(formattedBare, pack.framework).not.toBe(bareInput);

    const detailFormatted = formatDetailText(`Mapped ${withEdition} on 2026-12-07.`);
    expect(detailFormatted, withEdition).not.toContain(withEdition);
    expect(detailFormatted, withEdition).not.toContain("2026-12-07");
  }
});
