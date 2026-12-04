import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import { isCheckId } from "../exception-readiness/transport";
import type { components } from "../generated/schema";
import { evidenceHref } from "../overview-workflow/workflowState";
import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { scopedControlHref } from "../scoped-control-evidence/transport";
import { vendorHref } from "../vendors/route";
import { views } from "../workspace-nav";

type Schemas = components["schemas"];
export type NeedsAttention = Schemas["NeedsAttention"];
export type AttentionGroups = Schemas["AttentionGroups"];
export type AttentionGroup = Schemas["AttentionGroup"];
export type AttentionRow = Schemas["AttentionRow"];
export type AttentionGroupKey = keyof AttentionGroups;

const needsAttentionPath = "/api/workspace/readiness/needs-attention";
const pageSize = 30;
const digestPattern = /^sha256:[a-f0-9]{64}$/;
const recordKinds: readonly AttentionRow["recordKind"][] = [
  "control", "risk", "remediation", "exception", "policy", "follow_up", "vendor",
];

export const attentionGroupKeys: readonly AttentionGroupKey[] = [
  "overdueReviews",
  "expiredExceptions",
  "missingOwners",
  "scopeEvidenceGaps",
  "policyReviews",
  "auditorFollowUps",
  "vendorReviewsOverdue",
  "vendorReviewsDueSoon",
  "vendorCertificatesExpired",
  "vendorCertificatesExpiring",
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && !value.includes("\0");
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function decodeScopeEntries(value: unknown): AttentionRow["scopeEntries"] {
  if (!Array.isArray(value)) throw new ControlScopeError();
  return value.map((entry) => {
    if (!isRecord(entry) || !isProgramRecordId(entry.id) || !isText(entry.name)) throw new ControlScopeError();
    return { id: entry.id, name: entry.name };
  });
}

function decodeRow(value: unknown): AttentionRow {
  if (!isRecord(value)) throw new ControlScopeError();
  const { recordKind, id, label, ownerMemberId, ownerActive, since, checkId, evidenceRevisionDigest, revision } = value;
  if (!recordKinds.includes(recordKind as AttentionRow["recordKind"]) || !isProgramRecordId(id) || !isText(label)
    || (ownerMemberId !== null && !isValidMemberId(ownerMemberId)) || typeof ownerActive !== "boolean"
    || (since !== null && !isTime(since)) || (checkId !== null && !isCheckId(checkId))
    || (evidenceRevisionDigest !== null && (typeof evidenceRevisionDigest !== "string" || !digestPattern.test(evidenceRevisionDigest)))
    || (revision !== null && (typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 1))) {
    throw new ControlScopeError();
  }
  const owner = personOf(value.owner, ownerMemberId);
  if (owner === undefined) throw new ControlScopeError();
  return {
    recordKind: recordKind as AttentionRow["recordKind"],
    id,
    label,
    ownerMemberId,
    ownerActive,
    owner,
    since,
    checkId,
    evidenceRevisionDigest,
    revision,
    scopeEntries: decodeScopeEntries(value.scopeEntries),
  };
}

function decodeGroup(value: unknown): AttentionGroup {
  if (!isRecord(value) || !isCount(value.total) || typeof value.partial !== "boolean" || !Array.isArray(value.rows)
    || value.rows.length > pageSize) throw new ControlScopeError();
  const rows = value.rows.map(decodeRow);
  if (value.partial !== value.total > rows.length || (!value.partial && rows.length !== value.total)) {
    throw new ControlScopeError();
  }
  return { total: value.total, partial: value.partial, rows };
}

/** Fetches and validates the program-wide needs-attention read model. */
export async function loadNeedsAttention(access: WorkspaceAccess, signal: AbortSignal): Promise<NeedsAttention> {
  if (access.role !== "operator" || access.workspaceId === "demo") throw new ControlScopeError();
  const { payload, status } = await requestControlResponse(needsAttentionPath, access, { signal });
  if (status !== 200 || !isTime(payload.asOf) || !isRecord(payload.groups)) throw new ControlScopeError();
  const groups = payload.groups;
  const decoded = Object.fromEntries(attentionGroupKeys.map((key) => [key, decodeGroup(groups[key])]));
  return { access, asOf: payload.asOf, groups: decoded as AttentionGroups };
}

/** Total records across every needs-attention group. */
export function attentionTotal(groups: AttentionGroups): number {
  return attentionGroupKeys.reduce((sum, key) => sum + groups[key].total, 0);
}

/** URL of one exception on the evidence revision of its failing check. */
export function exceptionHref(checkId: string, evidenceRevisionDigest: string, exceptionId: string): string {
  return `/?${new URLSearchParams({ view: "evidence", check: checkId, revision: evidenceRevisionDigest, exception: exceptionId })}`;
}

/** URL of the exact record a row refers to, or of its register when no record route exists. */
export function attentionRowHref(row: AttentionRow): string {
  switch (row.recordKind) {
    case "control":
      return scopedControlHref(row.id, row.revision ?? 1);
    case "exception":
      return row.checkId && row.evidenceRevisionDigest
        ? exceptionHref(row.checkId, row.evidenceRevisionDigest, row.id)
        : views.evidence.href;
    case "remediation":
    case "follow_up":
      return row.checkId ? evidenceHref(row.checkId) : views.evidence.href;
    case "risk":
      return views["risk-register"].href;
    case "policy":
      return views.policies.href;
    case "vendor":
      return vendorHref(row.id);
  }
}
