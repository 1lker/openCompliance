import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import { SELECTION_LIST_MAX } from "../shared/limits";
import { isValidIsoDate, isValidSha256, selectionMatches } from "./helpers";
import type { AuditSelection } from "./types";

export type CollectionWindow = {
  collectionRunId: string;
  installationId: string;
  repositoryId: string;
  windowFrom: string;
  windowUntil: string;
  recordedAt: string;
  populationCount: number;
  sourceCoverage: "complete";
};
export type SampleCheck = Extract<AuditSelection, { kind: "check" }>;
export type WindowSample = { window: CollectionWindow; samples: Omit<SampleCheck, "kind">[] };
export type WindowSampleInput = { collectionRunId: string; samples: WindowSample["samples"] };
type WindowHeader = CollectionWindow & { id: string };
export type WindowCandidate = { checkId: string; pullRequest: string };
const windowsPath = "/api/audit-engagements/github-windows";

function preciseTime(value: string) {
  const milliseconds = BigInt(Date.parse(value));
  const fraction = value.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1] ?? "";
  return milliseconds * 1000n + BigInt(fraction.padEnd(6, "0").slice(3, 6));
}

/**
 * Whether a window fits an engagement's dates, the rule the server applies: inside the period, or
 * for a point-in-time engagement (no `periodFrom`) ending on or before its as-of date, whose first
 * excluded day is `periodUntil`.
 */
export function windowFits(window: CollectionWindow, periodFrom: string | undefined, periodUntil: string) {
  return (periodFrom === undefined
    || (isValidIsoDate(periodFrom) && preciseTime(window.windowFrom) >= preciseTime(`${periodFrom}T00:00:00Z`)))
    && isValidIsoDate(periodUntil)
    && preciseTime(window.windowUntil) <= preciseTime(`${periodUntil}T00:00:00Z`);
}

function isGitHubId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 18446744073709551615n;
}

function decodeWindow(value: unknown): WindowHeader {
  if (!isRecord(value)) throw new ControlScopeError();
  const {
    collectionRunId, installationId, repositoryId, windowFrom, windowUntil, recordedAt, populationCount, sourceCoverage,
  } = value;
  if (!isProgramRecordId(collectionRunId) || !isGitHubId(installationId) || !isGitHubId(repositoryId)
    || !isTimestamp(windowFrom) || !isTimestamp(windowUntil) || preciseTime(windowFrom) >= preciseTime(windowUntil)
    || !isTimestamp(recordedAt) || !isNonNegativeSafeInteger(populationCount)
    || populationCount > SELECTION_LIST_MAX || sourceCoverage !== "complete") throw new ControlScopeError();
  return { id: collectionRunId, collectionRunId, installationId, repositoryId, windowFrom, windowUntil, recordedAt, populationCount, sourceCoverage };
}

function sameWindow(left: CollectionWindow, right: CollectionWindow) {
  return left.collectionRunId === right.collectionRunId && left.installationId === right.installationId
    && left.repositoryId === right.repositoryId && left.windowFrom === right.windowFrom && left.windowUntil === right.windowUntil
    && left.recordedAt === right.recordedAt && left.populationCount === right.populationCount;
}

function checkId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 256 && !value.includes("\0");
}

function decodeExactSample(value: unknown): WindowSample["samples"][number] {
  if (!isRecord(value) || !checkId(value.checkId) || typeof value.evidenceRevisionDigest !== "string"
    || !isValidSha256(value.evidenceRevisionDigest)) throw new ControlScopeError();
  return { checkId: value.checkId, evidenceRevisionDigest: value.evidenceRevisionDigest };
}

export function decodeSavedWindowSample(
  value: unknown, selections: AuditSelection[], periodFrom: string | undefined, periodUntil: string,
): WindowSample {
  if (!isRecord(value) || !Array.isArray(value.samples)) throw new ControlScopeError();
  const window = decodeWindow(value.window);
  if (value.samples.length > window.populationCount) throw new ControlScopeError();
  const samples = value.samples.map(decodeExactSample);
  const ids = new Set(samples.map((sample) => sample.checkId));
  if (!windowFits(window, periodFrom, periodUntil) || (window.populationCount > 0 && samples.length === 0)
    || samples.length > window.populationCount || ids.size !== samples.length
    || !samples.every((sample) => selections.some((selection) => selectionMatches({ kind: "check", ...sample }, selection)))) {
    throw new ControlScopeError();
  }
  return { window, samples };
}

export function canonicalWindowSample(sample: WindowSample): WindowSampleInput {
  return {
    collectionRunId: sample.window.collectionRunId,
    samples: [...sample.samples].sort((left, right) => left.checkId < right.checkId ? -1 : left.checkId > right.checkId ? 1 : 0),
  };
}

export function listCollectionWindows(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(windowsPath, "windows", decodeWindow, access, before, signal);
}

export async function loadWindowCandidates(access: WorkspaceAccess, expected: CollectionWindow, signal: AbortSignal): Promise<WindowCandidate[]> {
  const path = `${windowsPath}/${encodeURIComponent(expected.collectionRunId)}`;
  const { payload, status } = await requestControlResponse(path, access, { signal });
  const actual = decodeWindow(payload.window);
  if (status !== 200 || !sameWindow(actual, expected) || !Array.isArray(payload.candidates)
    || payload.candidates.length !== actual.populationCount) throw new ControlScopeError();
  const candidates = payload.candidates.map((candidate) => {
    if (!isRecord(candidate) || !checkId(candidate.checkId) || !isGitHubId(candidate.pullRequest)) throw new ControlScopeError();
    return { checkId: candidate.checkId, pullRequest: candidate.pullRequest };
  });
  if (new Set(candidates.map((candidate) => candidate.checkId)).size !== candidates.length
    || new Set(candidates.map((candidate) => candidate.pullRequest)).size !== candidates.length) throw new ControlScopeError();
  return candidates;
}

export async function attachWindowSample(
  access: WorkspaceAccess, engagementId: string, proposal: WindowSample, selections: AuditSelection[],
  periodFrom: string | undefined, periodUntil: string, signal: AbortSignal,
) {
  const { payload, status } = await requestControlResponse(
    `/api/audit-engagements/${encodeURIComponent(engagementId)}/github-window-sample`, access,
    {
      method: "POST", headers: { "Content-Type": "application/json" }, signal,
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...canonicalWindowSample(proposal) }),
    },
  );
  const saved = decodeSavedWindowSample(payload.githubWindowSample, selections, periodFrom, periodUntil);
  if ((status !== 200 && status !== 201) || !sameWindow(saved.window, proposal.window)
    || JSON.stringify(canonicalWindowSample(saved)) !== JSON.stringify(canonicalWindowSample(proposal))) throw new ControlScopeError();
  return saved;
}
