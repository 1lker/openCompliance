import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { ALLOW_MISSING_CHARACTERS } from "../pdf-characters/missingCharacters";
import { parseContentDispositionFilename } from "../policies/transport";
import { readApiError } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isStringArray } from "../shared/decoders";

type Schemas = components["schemas"];
export type Trends = Schemas["Trends"];
export type TrendSpan = Schemas["TrendSpan"];
export type TrendTestCounts = Schemas["TrendTestCounts"];
export type TrendFramework = Schemas["TrendFramework"];
export type TrendConnector = Schemas["TrendConnector"];
export type TrendsPeriod = { from?: string; to?: string };

const STEPS = ["day", "week", "month"] as const satisfies readonly Trends["step"][];

function isSpan(value: unknown): value is TrendSpan {
  return isRecord(value) && isControlDate(value.from) && isControlDate(value.to) && value.from <= value.to;
}

function isCounts(value: unknown): value is TrendTestCounts {
  return isRecord(value) && typeof value.collected === "boolean" && isNonNegativeSafeInteger(value.failed)
    && isNonNegativeSafeInteger(value.insufficientEvidence) && isNonNegativeSafeInteger(value.passed)
    && isNonNegativeSafeInteger(value.noResult) && typeof value.resultsDeleted === "boolean";
}

function isRequirements(value: unknown): value is Schemas["TrendRequirementCount"] | null {
  return value === null || (isRecord(value) && isNonNegativeSafeInteger(value.met)
    && isNonNegativeSafeInteger(value.applicable) && isNonNegativeSafeInteger(value.notApplicable)
    && isNonNegativeSafeInteger(value.outsideLevel) && value.met <= value.applicable);
}

/** A list with one entry for each of the period's `count` steps. */
function perStep<T>(value: unknown, count: number, isEntry: (entry: unknown) => entry is T): value is T[] {
  return Array.isArray(value) && value.length === count && value.every(isEntry);
}

function decodeTrends(value: unknown): Trends {
  if (!isRecord(value) || !isControlDate(value.from) || !isControlDate(value.to) || !isOneOf(STEPS, value.step)
    || !Array.isArray(value.steps) || value.steps.length === 0 || !value.steps.every(isSpan)
    || !(value.firstResultOn === null || isControlDate(value.firstResultOn))) {
    throw new ControlScopeError();
  }
  const count = value.steps.length;
  const connectors: unknown = value.connectors;
  const frameworks: unknown = value.frameworks;
  if (!perStep(value.tests, count, isCounts)
    || !Array.isArray(connectors) || !connectors.every((entry: unknown) => isRecord(entry)
      && (entry.provider === null || isNonBlankString(entry.provider)) && perStep(entry.tests, count, isCounts))
    || !Array.isArray(frameworks) || !frameworks.every((entry: unknown) => isRecord(entry)
      && isNonBlankString(entry.framework) && isNonBlankString(entry.edition) && isNonBlankString(entry.name)
      && isNonBlankString(entry.origin) && isStringArray(entry.parts) && entry.parts.length > 0 && isControlDate(entry.activeSince)
      && perStep(entry.requirements, count, isRequirements)
      && Array.isArray(entry.tests) && (entry.tests.length === 0 || perStep(entry.tests, count, isCounts)))) {
    throw new ControlScopeError();
  }
  return value as Trends;
}

function trendsPath(path: string, { from, to }: TrendsPeriod): string {
  return from && to ? `${path}?${new URLSearchParams({ from, to })}` : path;
}

export async function readTrends(access: WorkspaceAccess, period: TrendsPeriod, signal: AbortSignal): Promise<Trends> {
  const { payload } = await requestControlResponse(trendsPath("/api/workspace/trends", period), access, { signal });
  return decodeTrends(payload);
}

/** The period's report as a PDF, read first so a failure is reported on the page instead of replacing it. */
export async function downloadTrendsPdf(period: TrendsPeriod, signal: AbortSignal, allowMissingCharacters = false): Promise<{ blob: Blob; filename: string }> {
  const path = trendsPath("/api/workspace/trends/pdf", period);
  const url = allowMissingCharacters ? `${path}${path.includes("?") ? "&" : "?"}${ALLOW_MISSING_CHARACTERS}` : path;
  const response = await fetch(url, { method: "GET", cache: "no-store", signal });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  return {
    blob: await response.blob(),
    filename: parseContentDispositionFilename(response.headers.get("content-disposition"), "trends.pdf"),
  };
}
