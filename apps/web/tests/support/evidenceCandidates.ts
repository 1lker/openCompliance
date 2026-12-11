import type { Page, Route } from "@playwright/test";
import type { CheckStatus, SelfReportedSource, WorkspaceAccess } from "../../src/api";
import type {
  CandidateRiskLevel,
  CandidateTreatmentStrategy,
  EvidenceCandidate,
  EvidenceCandidateDetail,
  EvidenceCandidatePage,
  ProwlerEffectiveVerdict,
  ProwlerReportedVerdict,
} from "../../src/audit-engagements/candidatesTransport";
import type { ReportOutcome } from "../../src/audit-engagements/types";
import type {
  InternalAuditStatus,
  ManagementReviewStatus,
  NonconformityStatus,
  Severity,
} from "../../src/internal-audits/types";
import { MOCK_PAGE_SIZE } from "./checkRoutes";

type AccessShape = Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role"> & Record<string, unknown>;

type MockCheckLike = {
  id: string;
  title: string;
  repository: string;
  checkedAt: string;
  status: CheckStatus;
  source?: { provider?: string } | null;
  provider?: string;
  selfReported?: SelfReportedSource | null;
};

/** Converts a mock check object into an `EvidenceCandidate` for `GET /api/audit-engagements/evidence-candidates`. */
export function checkCandidate(check: MockCheckLike): EvidenceCandidate {
  const provider = check.provider ?? check.source?.provider;
  return {
    key: check.id,
    sortAt: check.checkedAt,
    title: check.title,
    detail: {
      kind: "check",
      checkId: check.id,
      repository: check.repository,
      checkedAt: check.checkedAt,
      status: check.status,
      ...(provider ? { provider: provider as Extract<EvidenceCandidateDetail, { kind: "check" }>["provider"] } : {}),
      ...(check.selfReported ? { selfReported: check.selfReported } : {}),
    },
  };
}

/** Builds an external report `EvidenceCandidate`. */
export function reportCandidate(input: {
  findingId: string;
  reportId: string;
  findingTitle: string;
  revisionNumber?: number;
  assessedOn: string;
  outcome?: ReportOutcome;
  documentReference?: string;
  fileName?: string;
  recordedAt?: string;
}): EvidenceCandidate {
  return {
    key: `${input.findingId}:${input.reportId}`,
    sortAt: input.recordedAt ?? `${input.assessedOn}T12:00:00Z`,
    title: input.findingTitle,
    detail: {
      kind: "report",
      findingId: input.findingId,
      reportId: input.reportId,
      findingTitle: input.findingTitle,
      revisionNumber: input.revisionNumber ?? 1,
      assessedOn: input.assessedOn,
      outcome: input.outcome ?? "resolved",
      ...(input.documentReference !== undefined ? { documentReference: input.documentReference } : {}),
      ...(input.fileName !== undefined ? { fileName: input.fileName } : {}),
    },
  };
}

/** Builds a manual control evidence `EvidenceCandidate`. */
export function manualEvidenceCandidate(input: {
  controlId: string;
  controlTitle: string;
  controlRevision?: number;
  manualEvidenceId: string;
  title: string;
  evidenceOn: string;
  documentReference: string;
  recordedAt?: string;
}): EvidenceCandidate {
  return {
    key: `${input.controlId}:${input.manualEvidenceId}`,
    sortAt: input.recordedAt ?? `${input.evidenceOn}T12:00:00Z`,
    title: input.title,
    detail: {
      kind: "manual_evidence",
      controlId: input.controlId,
      controlTitle: input.controlTitle,
      controlRevision: input.controlRevision ?? 1,
      manualEvidenceId: input.manualEvidenceId,
      evidenceOn: input.evidenceOn,
      documentReference: input.documentReference,
    },
  };
}

/** Builds a pinned document version `EvidenceCandidate`. */
export function documentVersionCandidate(input: {
  controlId: string;
  controlTitle: string;
  controlRevision?: number;
  pinId: string;
  documentId: string;
  documentTitle: string;
  version: number;
  fileName: string;
  evidenceOn: string;
  pinnedAt?: string;
  newerVersionExists?: boolean;
  uploadedThrough?: string;
}): EvidenceCandidate {
  return {
    key: `${input.controlId}:${input.pinId}`,
    sortAt: input.pinnedAt ?? `${input.evidenceOn}T12:00:00Z`,
    title: input.documentTitle,
    detail: {
      kind: "document_version",
      controlId: input.controlId,
      controlTitle: input.controlTitle,
      controlRevision: input.controlRevision ?? 1,
      pinId: input.pinId,
      documentId: input.documentId,
      version: input.version,
      fileName: input.fileName,
      evidenceOn: input.evidenceOn,
      newerVersionExists: input.newerVersionExists ?? false,
      ...(input.uploadedThrough !== undefined ? { uploadedThrough: input.uploadedThrough } : {}),
    },
  };
}

/** Builds a #330 Prowler scan finding `EvidenceCandidate`. */
export function prowlerFindingCandidate(input: {
  checkId: string;
  scanId: string;
  findingId: string;
  title: string;
  prowlerCheckId: string;
  region: string;
  service: string;
  resourceId: string;
  status: CheckStatus;
  reportedVerdict?: ProwlerReportedVerdict;
  exceptionActive?: boolean;
  effectiveVerdict?: ProwlerEffectiveVerdict;
  rawStatusCode?: string;
  scannerSuppressed?: boolean;
  observedAt: string;
  superseded?: boolean;
}): EvidenceCandidate {
  const effectiveVerdict: ProwlerEffectiveVerdict = input.effectiveVerdict
    ?? (input.exceptionActive ? "excepted" : input.status === "passed" ? "passed" : input.status === "failed" ? "failed" : "insufficient_evidence");
  return {
    key: input.checkId,
    sortAt: input.observedAt,
    title: input.title,
    detail: {
      kind: "prowler_finding",
      checkId: input.checkId,
      scanId: input.scanId,
      findingId: input.findingId,
      prowlerCheckId: input.prowlerCheckId,
      region: input.region,
      service: input.service,
      resourceId: input.resourceId,
      status: input.status,
      reportedVerdict: input.reportedVerdict
        ?? (input.status === "passed" ? "pass" : input.status === "failed" ? "fail" : "insufficient_evidence"),
      exceptionActive: input.exceptionActive ?? false,
      effectiveVerdict,
      rawStatusCode: input.rawStatusCode ?? (input.status === "passed" ? "PASS" : "FAIL"),
      scannerSuppressed: input.scannerSuppressed ?? false,
      observedAt: input.observedAt,
      superseded: input.superseded ?? false,
    },
  };
}

/** Builds a legacy control-level Prowler result `EvidenceCandidate`. */
export function prowlerEvidenceCandidate(input: {
  controlId: string;
  controlTitle: string;
  controlRevision?: number;
  prowlerEvidenceId: string;
  prowlerCheckId: string;
  resourceId: string;
  reportedVerdict: "pass" | "fail";
  reportedCoverage: "complete" | "partial" | "unknown";
  freshnessAtImport: "recent" | "stale";
  observedAt: string;
  title?: string;
}): EvidenceCandidate {
  const controlRevision = input.controlRevision ?? 1;
  return {
    key: `${input.controlId}:${controlRevision}:${input.prowlerEvidenceId}`,
    sortAt: input.observedAt,
    title: input.title ?? `Prowler result ${input.prowlerEvidenceId}`,
    detail: {
      kind: "prowler_evidence",
      controlId: input.controlId,
      controlTitle: input.controlTitle,
      controlRevision,
      prowlerEvidenceId: input.prowlerEvidenceId,
      prowlerCheckId: input.prowlerCheckId,
      resourceId: input.resourceId,
      reportedVerdict: input.reportedVerdict,
      reportedCoverage: input.reportedCoverage,
      freshnessAtImport: input.freshnessAtImport,
      observedAt: input.observedAt,
    },
  };
}

/** Builds a published policy `EvidenceCandidate`. */
export function policyCandidate(input: {
  id: string;
  title: string;
  latestPublishedRevision?: number;
  effectiveFrom?: string | null;
  lastPublishedAt?: string;
  retiredAt?: string | null;
}): EvidenceCandidate {
  const lastPublishedAt = input.lastPublishedAt ?? "2026-02-20T09:00:00Z";
  return {
    key: input.id,
    sortAt: lastPublishedAt,
    title: input.title,
    detail: {
      kind: "policy",
      policyId: input.id,
      latestPublishedRevision: input.latestPublishedRevision ?? 1,
      effectiveFrom: input.effectiveFrom ?? "2026-03-01",
      lastPublishedAt,
      retiredAt: input.retiredAt ?? null,
    },
  };
}

/** Builds a risk `EvidenceCandidate`. */
export function riskCandidate(input: {
  id: string;
  title: string;
  revision?: number;
  likelihood?: CandidateRiskLevel | null;
  impact?: CandidateRiskLevel | null;
  treatmentStrategy?: CandidateTreatmentStrategy | null;
  revisedAt?: string;
}): EvidenceCandidate {
  const revisedAt = input.revisedAt ?? "2026-11-18T10:00:00Z";
  return {
    key: input.id,
    sortAt: revisedAt,
    title: input.title,
    detail: {
      kind: "risk",
      riskId: input.id,
      revision: input.revision ?? 1,
      likelihood: input.likelihood ?? "medium",
      impact: input.impact ?? "high",
      treatmentStrategy: input.treatmentStrategy ?? "mitigate",
      revisedAt,
    },
  };
}

/** Builds an internal audit `EvidenceCandidate`. */
export function internalAuditCandidate(input: {
  id: string;
  title: string;
  revision?: number;
  status?: InternalAuditStatus;
  plannedDate?: string;
  auditDate?: string | null;
  revisedAt?: string;
}): EvidenceCandidate {
  const revisedAt = input.revisedAt ?? "2026-11-10T10:00:00Z";
  return {
    key: input.id,
    sortAt: revisedAt,
    title: input.title,
    detail: {
      kind: "internal_audit",
      auditId: input.id,
      revision: input.revision ?? 1,
      status: input.status ?? "completed",
      plannedDate: input.plannedDate ?? "2026-10-01",
      auditDate: input.auditDate ?? "2026-10-15",
      revisedAt,
    },
  };
}

/** Builds a management review `EvidenceCandidate`. */
export function managementReviewCandidate(input: {
  id: string;
  title: string;
  revision?: number;
  status?: ManagementReviewStatus;
  reviewDate?: string;
  revisedAt?: string;
}): EvidenceCandidate {
  const revisedAt = input.revisedAt ?? "2026-11-12T10:00:00Z";
  return {
    key: input.id,
    sortAt: revisedAt,
    title: input.title,
    detail: {
      kind: "management_review",
      reviewId: input.id,
      revision: input.revision ?? 1,
      status: input.status ?? "completed",
      reviewDate: input.reviewDate ?? "2026-11-05",
      revisedAt,
    },
  };
}

/** Builds a nonconformity / corrective action `EvidenceCandidate`. */
export function nonconformityCandidate(input: {
  id: string;
  title: string;
  revision?: number;
  status?: NonconformityStatus;
  severity?: Severity;
  discoveredOn?: string;
  dueOn?: string;
  revisedAt?: string;
}): EvidenceCandidate {
  const revisedAt = input.revisedAt ?? "2026-11-14T10:00:00Z";
  return {
    key: input.id,
    sortAt: revisedAt,
    title: input.title,
    detail: {
      kind: "nonconformity",
      nonconformityId: input.id,
      revision: input.revision ?? 1,
      status: input.status ?? "open",
      severity: input.severity ?? "high",
      discoveredOn: input.discoveredOn ?? "2026-10-20",
      dueOn: input.dueOn ?? "2026-12-15",
      revisedAt,
    },
  };
}

/** Builds an accepted evidence-request upload `EvidenceCandidate`. */
export function evidenceRequestUploadCandidate(input: {
  controlId: string;
  controlTitle: string;
  controlRevision?: number;
  evidenceRequestId: string;
  attempt?: number;
  documentId: string;
  documentTitle: string;
  version: number;
  fileName: string;
  evidenceOn: string;
  submittedAt?: string;
  reviewDecision?: string;
  uploadedThrough?: string;
}): EvidenceCandidate {
  const attempt = input.attempt ?? 1;
  return {
    key: `${input.controlId}:${input.evidenceRequestId}:${attempt}`,
    sortAt: input.submittedAt ?? `${input.evidenceOn}T12:00:00Z`,
    title: input.documentTitle,
    detail: {
      kind: "evidence_request_upload",
      controlId: input.controlId,
      controlTitle: input.controlTitle,
      controlRevision: input.controlRevision ?? 1,
      evidenceRequestId: input.evidenceRequestId,
      attempt,
      documentId: input.documentId,
      version: input.version,
      fileName: input.fileName,
      evidenceOn: input.evidenceOn,
      ...(input.reviewDecision !== undefined ? { reviewDecision: input.reviewDecision } : {}),
      ...(input.uploadedThrough !== undefined ? { uploadedThrough: input.uploadedThrough } : {}),
    },
  };
}

/** Builds a control register record `EvidenceCandidate`. */
export function controlCandidate(input: {
  id: string;
  title: string;
  revision?: number;
  applicability?: "applicable" | "excluded";
  nextReviewOn?: string;
  revisedAt?: string;
}): EvidenceCandidate {
  const revisedAt = input.revisedAt ?? "2026-11-05T10:00:00Z";
  return {
    key: input.id,
    sortAt: revisedAt,
    title: input.title,
    detail: {
      kind: "control",
      controlId: input.id,
      revision: input.revision ?? 1,
      applicability: input.applicability ?? "applicable",
      nextReviewOn: input.nextReviewOn ?? "2027-06-01",
      revisedAt,
    },
  };
}

/** Builds a saved applicability statement `EvidenceCandidate`. */
export function statementCandidate(input: {
  id: string;
  title: string;
  entryCount: number;
  createdAt?: string;
}): EvidenceCandidate {
  const createdAt = input.createdAt ?? "2026-11-08T10:00:00Z";
  return {
    key: input.id,
    sortAt: createdAt,
    title: input.title,
    detail: {
      kind: "applicability_statement",
      statementId: input.id,
      entryCount: input.entryCount,
      createdAt,
    },
  };
}

function candidateSearchText(item: EvidenceCandidate): string[] {
  const parts: string[] = [item.title, item.key];
  const { detail } = item;
  switch (detail.kind) {
    case "check":
      parts.push(detail.checkId, detail.repository);
      if (detail.selfReported) parts.push(detail.selfReported.tokenName, detail.selfReported.ruleTitle);
      break;
    case "report":
      parts.push(detail.findingId, detail.reportId, detail.findingTitle);
      if (detail.documentReference) parts.push(detail.documentReference);
      if (detail.fileName) parts.push(detail.fileName);
      break;
    case "manual_evidence":
      parts.push(detail.controlTitle, detail.documentReference);
      break;
    case "document_version":
      parts.push(detail.controlTitle, detail.fileName);
      break;
    case "evidence_request_upload":
      parts.push(detail.controlTitle, detail.fileName, detail.evidenceRequestId);
      break;
    case "control":
      parts.push(detail.controlId);
      break;
    case "prowler_finding":
      parts.push(detail.checkId, detail.prowlerCheckId, detail.region, detail.service, detail.resourceId);
      break;
    case "prowler_evidence":
      parts.push(detail.controlTitle, detail.prowlerCheckId, detail.resourceId, detail.prowlerEvidenceId);
      break;
    default:
      break;
  }
  return parts;
}

function matchesFilterKinds(detail: EvidenceCandidateDetail, kinds: readonly string[] | undefined): boolean {
  if (!kinds || kinds.length === 0) return true;
  if (detail.kind === "prowler_finding" || detail.kind === "prowler_evidence") {
    return kinds.includes("prowler");
  }
  return kinds.includes(detail.kind);
}

function matchesResults(detail: EvidenceCandidateDetail, results: readonly string[] | undefined): boolean {
  if (!results || results.length === 0) return true;
  if (detail.kind === "check" || detail.kind === "prowler_finding") {
    return results.includes(detail.status);
  }
  if (detail.kind === "prowler_evidence") {
    return results.includes(detail.reportedVerdict === "pass" ? "passed" : "failed");
  }
  return false;
}

function compareCandidateTuple(
  a: { sortAt: string; kind: string; key: string },
  b: { sortAt: string; kind: string; key: string },
): number {
  const timeDiff = Date.parse(b.sortAt) - Date.parse(a.sortAt);
  if (timeDiff !== 0) return timeDiff;
  if (b.sortAt !== a.sortAt) return b.sortAt.localeCompare(a.sortAt);
  if (a.kind !== b.kind) return a.kind.localeCompare(b.kind);
  return a.key.localeCompare(b.key);
}

/**
 * Slices, filters, sorts, and keyset-pages `allItems` matching `GET /api/audit-engagements/evidence-candidates`.
 */
export function evidenceCandidatesPage(
  access: AccessShape,
  allItems: readonly EvidenceCandidate[],
  requestUrl: string,
): EvidenceCandidatePage {
  const params = new URL(requestUrl).searchParams;
  const limit = Number(params.get("limit") ?? MOCK_PAGE_SIZE);
  const search = params.get("search")?.trim().toLowerCase() ?? "";
  const kinds = params.get("kind")?.split(",").filter(Boolean);
  const results = params.get("result")?.split(",").filter(Boolean);
  const afterSortAt = params.get("afterSortAt");
  const afterKind = params.get("afterKind");
  const afterKey = params.get("afterKey");

  const filtered = allItems
    .filter((item) => {
      if (access.workspaceId === "demo" && (item.detail.kind === "prowler_finding" || item.detail.kind === "prowler_evidence")) {
        return false;
      }
      if (!matchesFilterKinds(item.detail, kinds)) return false;
      if (!matchesResults(item.detail, results)) return false;
      if (search && !candidateSearchText(item).some((text) => text.toLowerCase().includes(search))) {
        return false;
      }
      return true;
    })
    .sort((left, right) => compareCandidateTuple(
      { sortAt: left.sortAt, kind: left.detail.kind, key: left.key },
      { sortAt: right.sortAt, kind: right.detail.kind, key: right.key },
    ));

  const afterCursor = afterSortAt && afterKind && afterKey
    ? { sortAt: afterSortAt, kind: afterKind, key: afterKey }
    : null;
  const eligible = afterCursor
    ? filtered.filter((item) => compareCandidateTuple(
      { sortAt: item.sortAt, kind: item.detail.kind, key: item.key },
      afterCursor,
    ) > 0)
    : filtered;

  const items = eligible.slice(0, limit);
  const last = items.at(-1);
  const hasMore = eligible.length > limit;
  return {
    access: access as WorkspaceAccess,
    items,
    nextCursor: hasMore && last ? { sortAt: last.sortAt, kind: last.detail.kind, key: last.key } : null,
  };
}

/**
 * Routes `GET /api/audit-engagements/evidence-candidates*` using the exact server search, filter,
 * and keyset pagination semantics.
 */
export async function routeEvidenceCandidates(
  page: Page,
  access: AccessShape,
  itemsOrFactory: readonly EvidenceCandidate[] | ((url: URL, route: Route) => readonly EvidenceCandidate[]),
  options: { onRequest?: (url: URL) => void } = {},
) {
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const url = new URL(route.request().url());
    options.onRequest?.(url);
    const items = typeof itemsOrFactory === "function" ? itemsOrFactory(url, route) : itemsOrFactory;
    return route.fulfill({ json: evidenceCandidatesPage(access, items, route.request().url()) });
  });
}

/**
 * Filters and pages scope entries like `GET /api/program/scope?before=...&search=...&kind=...` (`PAGE_SIZE = 30`).
 */
export function filterScopeEntries<T extends { id: string; kind: string; name: string; description: string }>(
  entries: readonly T[],
  requestUrl: string,
  pageSize = 30,
): { entries: T[]; nextBefore: string | null } {
  const params = new URL(requestUrl).searchParams;
  const before = params.get("before");
  const search = params.get("search")?.trim().toLowerCase() ?? "";
  const kinds = params.get("kind")?.split(",").filter(Boolean);

  const matching = entries.filter((entry) => {
    if (before !== null && BigInt(entry.id) >= BigInt(before)) return false;
    if (kinds && kinds.length > 0 && !kinds.includes(entry.kind)) return false;
    if (search && !entry.name.toLowerCase().includes(search) && !entry.description.toLowerCase().includes(search)) {
      return false;
    }
    return true;
  });
  const page = matching.slice(0, pageSize);
  const nextBefore = matching.length > pageSize ? (page.at(-1)?.id ?? null) : null;
  return { entries: page, nextBefore };
}
