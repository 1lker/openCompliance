import type { Page, Route } from "@playwright/test";
import type { CheckStatus, SelfReportedSource, WorkspaceAccess } from "../../src/api";
import type {
  EvidenceCandidate,
  EvidenceCandidateDetail,
  EvidenceCandidatePage,
} from "../../src/audit-engagements/candidatesTransport";
import type { ReportOutcome } from "../../src/audit-engagements/types";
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
