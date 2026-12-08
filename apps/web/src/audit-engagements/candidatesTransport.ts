import {
  decodeSelfReported,
  isCheckStatus,
  type CheckStatus,
  type SelfReportedSource,
  type WorkspaceAccess,
} from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import type {
  InternalAuditStatus,
  ManagementReviewStatus,
  NonconformityStatus,
  Severity,
} from "../internal-audits/types";
import { isProgramRecordId } from "../program-scope/transport";
import {
  isMember,
  isNonEmptyString,
  isRecord,
  isReportOutcome,
  isTimestamp,
  isValidIsoDate,
  sameAccess,
} from "./helpers";
import { fetchJson } from "./transport";
import type { ReportOutcome } from "./types";

export const EVIDENCE_CANDIDATE_FILTER_KINDS = [
  "check",
  "report",
  "manual_evidence",
  "document_version",
  "prowler",
  "policy",
  "risk",
  "internal_audit",
  "management_review",
  "nonconformity",
  "applicability_statement",
] as const;

export type EvidenceCandidateFilterKind = (typeof EVIDENCE_CANDIDATE_FILTER_KINDS)[number];

type SchemaCandidatePage =
  paths["/api/audit-engagements/evidence-candidates"]["get"]["responses"][200]["content"]["application/json"];
type SchemaCandidate = components["schemas"]["EvidenceCandidate"];
type SchemaCandidateDetail = components["schemas"]["EvidenceCandidateDetail"];
type SchemaCandidateQuery =
  NonNullable<paths["/api/audit-engagements/evidence-candidates"]["get"]["parameters"]["query"]>;

export type EvidenceCandidateItemKind = components["schemas"]["EvidenceCandidateItemKind"];

export const EVIDENCE_CANDIDATE_ITEM_KINDS = [
  "check",
  "report",
  "manual_evidence",
  "document_version",
  "prowler_finding",
  "prowler_evidence",
  "policy",
  "risk",
  "internal_audit",
  "management_review",
  "nonconformity",
  "applicability_statement",
] as const satisfies readonly EvidenceCandidateItemKind[];

export type ProwlerEffectiveVerdict = components["schemas"]["ProwlerEffectiveVerdict"];
export type CandidateRiskLevel = components["schemas"]["RiskLevel"];
export type CandidateTreatmentStrategy = components["schemas"]["RiskTreatmentStrategy"];
export type EvidenceCandidateCursor = components["schemas"]["EvidenceCandidateCursor"];

export type EvidenceCandidateDetail =
  | (Omit<Extract<SchemaCandidateDetail, { kind: "check" }>, "provider" | "selfReported"> & {
    provider?: components["schemas"]["ConnectorProvider"];
    selfReported?: SelfReportedSource;
  })
  | (Omit<Extract<SchemaCandidateDetail, { kind: "report" }>, "outcome"> & {
    outcome: ReportOutcome;
  })
  | Extract<
    SchemaCandidateDetail,
    { kind: "manual_evidence" | "document_version" | "prowler_finding" | "policy" | "risk" | "applicability_statement" }
  >
  | (Omit<
    Extract<SchemaCandidateDetail, { kind: "prowler_evidence" }>,
    "reportedVerdict" | "reportedCoverage" | "freshnessAtImport"
  > & {
    reportedVerdict: "pass" | "fail";
    reportedCoverage: "complete" | "partial" | "unknown";
    freshnessAtImport: "recent" | "stale";
  })
  | (Omit<Extract<SchemaCandidateDetail, { kind: "internal_audit" }>, "status"> & {
    status: InternalAuditStatus;
  })
  | (Omit<Extract<SchemaCandidateDetail, { kind: "management_review" }>, "status"> & {
    status: ManagementReviewStatus;
  })
  | (Omit<Extract<SchemaCandidateDetail, { kind: "nonconformity" }>, "status" | "severity"> & {
    status: NonconformityStatus;
    severity: Severity;
  });

export type EvidenceCandidate = Omit<SchemaCandidate, "detail"> & {
  detail: EvidenceCandidateDetail;
};

export type EvidenceCandidatePage = Omit<SchemaCandidatePage, "access" | "items"> & {
  access: WorkspaceAccess;
  items: EvidenceCandidate[];
};

export type EvidenceCandidateQueryParams = {
  limit?: SchemaCandidateQuery["limit"];
  search?: SchemaCandidateQuery["search"];
  kinds?: readonly EvidenceCandidateFilterKind[];
  results?: readonly CheckStatus[];
  cursor?: EvidenceCandidateCursor | null;
};

/** Globally unique table key across all 12 candidate kinds. */
export function candidateRowKey(candidate: Pick<EvidenceCandidate, "key" | "detail">): string {
  return `${candidate.detail.kind}:${candidate.key}`;
}

const ITEM_KIND_SET: ReadonlySet<string> = new Set<string>(EVIDENCE_CANDIDATE_ITEM_KINDS);
const EFFECTIVE_VERDICTS: ReadonlySet<string> = new Set<ProwlerEffectiveVerdict>([
  "passed",
  "failed",
  "insufficient_evidence",
  "excepted",
]);
const RISK_LEVELS: ReadonlySet<string> = new Set<CandidateRiskLevel>(["low", "medium", "high"]);
const TREATMENT_STRATEGIES: ReadonlySet<string> = new Set<CandidateTreatmentStrategy>([
  "mitigate",
  "accept",
  "avoid",
  "transfer",
]);
const AUDIT_STATUSES: ReadonlySet<string> = new Set<InternalAuditStatus>(["planned", "in_progress", "completed"]);
const REVIEW_STATUSES: ReadonlySet<string> = new Set<ManagementReviewStatus>(["draft", "completed"]);
const NONCONFORMITY_STATUSES: ReadonlySet<string> = new Set<NonconformityStatus>(["open", "action_completed", "closed"]);
const SEVERITIES: ReadonlySet<string> = new Set<Severity>(["critical", "high", "medium", "low"]);

function isItemKind(value: unknown): value is EvidenceCandidateItemKind {
  return typeof value === "string" && ITEM_KIND_SET.has(value);
}

function isPositiveInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function decodeDetail(value: unknown): EvidenceCandidateDetail {
  if (!isRecord(value) || !isItemKind(value.kind)) throw new ControlScopeError();

  switch (value.kind) {
    case "check": {
      if (
        !isNonEmptyString(value.checkId)
        || typeof value.repository !== "string"
        || !isTimestamp(value.checkedAt)
        || !isCheckStatus(value.status)
        || (value.provider !== undefined && value.provider !== null && !isNonEmptyString(value.provider))
      ) {
        throw new ControlScopeError();
      }
      let selfReported: SelfReportedSource | undefined;
      if (value.selfReported !== undefined && value.selfReported !== null) {
        try {
          selfReported = decodeSelfReported(value.selfReported);
        } catch {
          throw new ControlScopeError();
        }
      }
      return {
        kind: "check",
        checkId: value.checkId,
        repository: value.repository,
        checkedAt: value.checkedAt,
        status: value.status,
        ...(typeof value.provider === "string"
          ? { provider: value.provider as components["schemas"]["ConnectorProvider"] }
          : {}),
        ...(selfReported ? { selfReported } : {}),
      };
    }

    case "report": {
      if (
        !isNonEmptyString(value.findingId)
        || !isNonEmptyString(value.reportId)
        || typeof value.findingTitle !== "string"
        || !isPositiveInt(value.revisionNumber)
        || !isValidIsoDate(value.assessedOn)
        || !isReportOutcome(value.outcome)
        || (value.documentReference !== undefined && value.documentReference !== null && typeof value.documentReference !== "string")
        || (value.fileName !== undefined && value.fileName !== null && typeof value.fileName !== "string")
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "report",
        findingId: value.findingId,
        reportId: value.reportId,
        findingTitle: value.findingTitle,
        revisionNumber: value.revisionNumber,
        assessedOn: value.assessedOn,
        outcome: value.outcome,
        ...(typeof value.documentReference === "string" ? { documentReference: value.documentReference } : {}),
        ...(typeof value.fileName === "string" ? { fileName: value.fileName } : {}),
      };
    }

    case "manual_evidence": {
      if (
        !isProgramRecordId(value.controlId)
        || typeof value.controlTitle !== "string"
        || !isPositiveInt(value.controlRevision)
        || !isProgramRecordId(value.manualEvidenceId)
        || !isValidIsoDate(value.evidenceOn)
        || typeof value.documentReference !== "string"
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "manual_evidence",
        controlId: value.controlId,
        controlTitle: value.controlTitle,
        controlRevision: value.controlRevision,
        manualEvidenceId: value.manualEvidenceId,
        evidenceOn: value.evidenceOn,
        documentReference: value.documentReference,
      };
    }

    case "document_version": {
      if (
        !isProgramRecordId(value.controlId)
        || typeof value.controlTitle !== "string"
        || !isPositiveInt(value.controlRevision)
        || !isProgramRecordId(value.pinId)
        || !isProgramRecordId(value.documentId)
        || !isPositiveInt(value.version)
        || typeof value.fileName !== "string"
        || !isValidIsoDate(value.evidenceOn)
        || typeof value.newerVersionExists !== "boolean"
      ) {
        throw new ControlScopeError();
      }
      // API-token attribution must be absent or a non-blank string; reject null or whitespace-only values.
      if (
        value.uploadedThrough !== undefined
        && (typeof value.uploadedThrough !== "string" || value.uploadedThrough.trim() === "")
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "document_version",
        controlId: value.controlId,
        controlTitle: value.controlTitle,
        controlRevision: value.controlRevision,
        pinId: value.pinId,
        documentId: value.documentId,
        version: value.version,
        fileName: value.fileName,
        evidenceOn: value.evidenceOn,
        newerVersionExists: value.newerVersionExists,
        ...(value.uploadedThrough !== undefined ? { uploadedThrough: value.uploadedThrough } : {}),
      };
    }

    case "prowler_finding": {
      if (
        !isNonEmptyString(value.checkId)
        || !isNonEmptyString(value.scanId)
        || !isNonEmptyString(value.findingId)
        || typeof value.prowlerCheckId !== "string"
        || typeof value.region !== "string"
        || typeof value.service !== "string"
        || typeof value.resourceId !== "string"
        || !isCheckStatus(value.status)
        || typeof value.reportedVerdict !== "string"
        || typeof value.exceptionActive !== "boolean"
        || typeof value.effectiveVerdict !== "string"
        || !EFFECTIVE_VERDICTS.has(value.effectiveVerdict)
        || typeof value.rawStatusCode !== "string"
        || typeof value.scannerSuppressed !== "boolean"
        || !isTimestamp(value.observedAt)
        || typeof value.superseded !== "boolean"
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "prowler_finding",
        checkId: value.checkId,
        scanId: value.scanId,
        findingId: value.findingId,
        prowlerCheckId: value.prowlerCheckId,
        region: value.region,
        service: value.service,
        resourceId: value.resourceId,
        status: value.status,
        reportedVerdict: value.reportedVerdict,
        exceptionActive: value.exceptionActive,
        effectiveVerdict: value.effectiveVerdict as ProwlerEffectiveVerdict,
        rawStatusCode: value.rawStatusCode,
        scannerSuppressed: value.scannerSuppressed,
        observedAt: value.observedAt,
        superseded: value.superseded,
      };
    }

    case "prowler_evidence": {
      if (
        !isProgramRecordId(value.controlId)
        || typeof value.controlTitle !== "string"
        || !isPositiveInt(value.controlRevision)
        || !isProgramRecordId(value.prowlerEvidenceId)
        || typeof value.prowlerCheckId !== "string"
        || typeof value.resourceId !== "string"
        || (value.reportedVerdict !== "pass" && value.reportedVerdict !== "fail")
        || (value.reportedCoverage !== "complete" && value.reportedCoverage !== "partial" && value.reportedCoverage !== "unknown")
        || (value.freshnessAtImport !== "recent" && value.freshnessAtImport !== "stale")
        || !isTimestamp(value.observedAt)
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "prowler_evidence",
        controlId: value.controlId,
        controlTitle: value.controlTitle,
        controlRevision: value.controlRevision,
        prowlerEvidenceId: value.prowlerEvidenceId,
        prowlerCheckId: value.prowlerCheckId,
        resourceId: value.resourceId,
        reportedVerdict: value.reportedVerdict,
        reportedCoverage: value.reportedCoverage,
        freshnessAtImport: value.freshnessAtImport,
        observedAt: value.observedAt,
      };
    }

    case "policy": {
      const effectiveFrom = value.effectiveFrom ?? null;
      const retiredAt = value.retiredAt ?? null;
      if (
        !isProgramRecordId(value.policyId)
        || !isPositiveInt(value.latestPublishedRevision)
        || (effectiveFrom !== null && !isValidIsoDate(effectiveFrom))
        || !isTimestamp(value.lastPublishedAt)
        || (retiredAt !== null && !isTimestamp(retiredAt))
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "policy",
        policyId: value.policyId,
        latestPublishedRevision: value.latestPublishedRevision,
        effectiveFrom,
        lastPublishedAt: value.lastPublishedAt,
        retiredAt,
      };
    }

    case "risk": {
      const likelihood = value.likelihood ?? null;
      const impact = value.impact ?? null;
      const treatmentStrategy = value.treatmentStrategy ?? null;
      if (
        !isProgramRecordId(value.riskId)
        || !isPositiveInt(value.revision)
        || (likelihood !== null && (typeof likelihood !== "string" || !RISK_LEVELS.has(likelihood)))
        || (impact !== null && (typeof impact !== "string" || !RISK_LEVELS.has(impact)))
        || (treatmentStrategy !== null
          && (typeof treatmentStrategy !== "string" || !TREATMENT_STRATEGIES.has(treatmentStrategy)))
        || !isTimestamp(value.revisedAt)
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "risk",
        riskId: value.riskId,
        revision: value.revision,
        likelihood: likelihood as CandidateRiskLevel | null,
        impact: impact as CandidateRiskLevel | null,
        treatmentStrategy: treatmentStrategy as CandidateTreatmentStrategy | null,
        revisedAt: value.revisedAt,
      };
    }

    case "internal_audit": {
      const auditDate = value.auditDate ?? null;
      if (
        !isProgramRecordId(value.auditId)
        || !isPositiveInt(value.revision)
        || typeof value.status !== "string"
        || !AUDIT_STATUSES.has(value.status)
        || !isValidIsoDate(value.plannedDate)
        || (auditDate !== null && !isValidIsoDate(auditDate))
        || !isTimestamp(value.revisedAt)
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "internal_audit",
        auditId: value.auditId,
        revision: value.revision,
        status: value.status as InternalAuditStatus,
        plannedDate: value.plannedDate,
        auditDate,
        revisedAt: value.revisedAt,
      };
    }

    case "management_review": {
      if (
        !isProgramRecordId(value.reviewId)
        || !isPositiveInt(value.revision)
        || typeof value.status !== "string"
        || !REVIEW_STATUSES.has(value.status)
        || !isValidIsoDate(value.reviewDate)
        || !isTimestamp(value.revisedAt)
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "management_review",
        reviewId: value.reviewId,
        revision: value.revision,
        status: value.status as ManagementReviewStatus,
        reviewDate: value.reviewDate,
        revisedAt: value.revisedAt,
      };
    }

    case "nonconformity": {
      if (
        !isProgramRecordId(value.nonconformityId)
        || !isPositiveInt(value.revision)
        || typeof value.status !== "string"
        || !NONCONFORMITY_STATUSES.has(value.status)
        || typeof value.severity !== "string"
        || !SEVERITIES.has(value.severity)
        || !isValidIsoDate(value.discoveredOn)
        || !isValidIsoDate(value.dueOn)
        || !isTimestamp(value.revisedAt)
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "nonconformity",
        nonconformityId: value.nonconformityId,
        revision: value.revision,
        status: value.status as NonconformityStatus,
        severity: value.severity as Severity,
        discoveredOn: value.discoveredOn,
        dueOn: value.dueOn,
        revisedAt: value.revisedAt,
      };
    }

    case "applicability_statement": {
      if (
        !isProgramRecordId(value.statementId)
        || !isPositiveInt(value.entryCount)
        || !isTimestamp(value.createdAt)
      ) {
        throw new ControlScopeError();
      }
      return {
        kind: "applicability_statement",
        statementId: value.statementId,
        entryCount: value.entryCount,
        createdAt: value.createdAt,
      };
    }
  }
}

function decodeCandidate(value: unknown): EvidenceCandidate {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.key)
    || !isTimestamp(value.sortAt)
    || typeof value.title !== "string"
  ) {
    throw new ControlScopeError();
  }
  return {
    key: value.key,
    sortAt: value.sortAt,
    title: value.title,
    detail: decodeDetail(value.detail),
  };
}

function decodeCursor(value: unknown): EvidenceCandidateCursor | null {
  if (value === null || value === undefined) return null;
  if (
    !isRecord(value)
    || !isTimestamp(value.sortAt)
    || !isItemKind(value.kind)
    || !isNonEmptyString(value.key)
  ) {
    throw new ControlScopeError();
  }
  return {
    sortAt: value.sortAt,
    kind: value.kind,
    key: value.key,
  };
}

/**
 * Operator-only server-searched, filterable, keyset-paged catalog of engagement evidence candidates
 * across every evidence kind.
 */
export async function listEvidenceCandidates(
  access: WorkspaceAccess,
  params: EvidenceCandidateQueryParams,
  signal?: AbortSignal,
): Promise<EvidenceCandidatePage> {
  const search = params.search?.trim();
  const queryParams: SchemaCandidateQuery = {
    ...(params.limit !== undefined ? { limit: params.limit } : {}),
    ...(search ? { search } : {}),
    ...(params.kinds && params.kinds.length > 0 ? { kind: [...new Set(params.kinds)].sort().join(",") } : {}),
    ...(params.results && params.results.length > 0 ? { result: [...new Set(params.results)].sort().join(",") } : {}),
    ...(params.cursor
      ? {
        afterSortAt: params.cursor.sortAt,
        afterKind: params.cursor.kind,
        afterKey: params.cursor.key,
      }
      : {}),
  };
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(queryParams)) {
    if (value !== undefined) query.set(key, String(value));
  }
  const encoded = query.toString();
  const path = encoded
    ? `/api/audit-engagements/evidence-candidates?${encoded}`
    : "/api/audit-engagements/evidence-candidates";

  const payload = await fetchJson(path, { method: "GET", signal });
  if (
    !isRecord(payload)
    || !isMember(payload.access)
    || !sameAccess(payload.access, access)
    || !Array.isArray(payload.items)
  ) {
    throw new ControlScopeError();
  }
  return {
    access: payload.access,
    items: payload.items.map(decodeCandidate),
    nextCursor: decodeCursor(payload.nextCursor),
  };
}
