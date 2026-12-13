import type { TemplateDraft } from "./TemplateDrawer";
import type { KnownPublication, PolicyRevision } from "./transport";

export type PolicyReceipt = { revision: PolicyRevision; message: string };

export type PolicyRecordHandoffData = {
  /** Known title from the register row or draft so the loading breadcrumb names the policy immediately. */
  title?: string;
  /** Minimum revision to confirm on the initial read. */
  minimum?: number;
  /** Known publication anchor so stale reads are refused. */
  publication?: KnownPublication;
  /** One-shot creation receipt and confirmation toast message. */
  receipt?: PolicyReceipt;
  /** Template draft metadata for the banner shown until a newer revision or state supersedes it. */
  templateDraft?: TemplateDraft;
};

type StoredHandoff = PolicyRecordHandoffData & {
  sessionKey: string;
  policyId: string;
};

type StoredOpenedPolicy = {
  sessionKey: string;
  policyId: string;
  /** The search the list showed when the policy was opened from it. */
  listQuery: string;
};

let pendingRecord: StoredHandoff | null = null;
let openedPolicy: StoredOpenedPolicy | null = null;

/** Stashes session-scoped handoff data when navigating from `/policies` to `/policies/$policyId`. */
export function setPolicyRecordHandoff(
  sessionKey: string,
  policyId: string,
  data: PolicyRecordHandoffData,
): void {
  pendingRecord = { sessionKey, policyId, ...data };
}

/** Reads stashed handoff data without mutating (safe under React StrictMode double-renders). */
export function peekPolicyRecordHandoff(
  sessionKey: string,
  policyId: string | null,
): PolicyRecordHandoffData | undefined {
  if (!policyId || !pendingRecord) return undefined;
  if (pendingRecord.sessionKey !== sessionKey || pendingRecord.policyId !== policyId) return undefined;
  const { title, minimum, publication, receipt, templateDraft } = pendingRecord;
  return { title, minimum, publication, receipt, templateDraft };
}

/** Clears stashed handoff data once consumed or superseded. */
export function clearPolicyRecordHandoff(sessionKey?: string, policyId?: string): void {
  if (!pendingRecord) return;
  if (sessionKey !== undefined && pendingRecord.sessionKey !== sessionKey) return;
  if (policyId !== undefined && pendingRecord.policyId !== policyId) return;
  pendingRecord = null;
}

/**
 * Remembers the opened policy row so returning to `/policies` restores keyboard focus to it, and the search the list
 * showed so the record page's way back shows the same list.
 */
export function rememberOpenedPolicy(sessionKey: string, policyId: string, listQuery = ""): void {
  openedPolicy = { sessionKey, policyId, listQuery };
}

/** The search the list showed when this policy was opened from it; empty when it was opened any other way. */
export function peekOpenedPolicyQuery(sessionKey: string, policyId: string | null): string {
  return openedPolicy?.sessionKey === sessionKey && openedPolicy.policyId === policyId ? openedPolicy.listQuery : "";
}

/** Reads the remembered policy row ID without mutating (safe under React StrictMode). */
export function peekOpenedPolicy(sessionKey: string): string | undefined {
  return openedPolicy?.sessionKey === sessionKey ? openedPolicy.policyId : undefined;
}

/** Clears the remembered policy row ID once focus has returned or when leaving Policies. */
export function clearOpenedPolicy(sessionKey?: string, policyId?: string): void {
  if (!openedPolicy) return;
  if (sessionKey !== undefined && openedPolicy.sessionKey !== sessionKey) return;
  if (policyId !== undefined && openedPolicy.policyId !== policyId) return;
  openedPolicy = null;
}
