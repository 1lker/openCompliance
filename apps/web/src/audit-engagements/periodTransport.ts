import { isRecord } from "../shared/decoders";
import { isRecordPeriod } from "./helpers";
import { EngagementApiError, type PeriodPreviewRequest, type RecordPeriod } from "./types";

const PREVIEW_PATH = "/api/audit-engagements/period-preview";

/** Ask the server which records fall inside a UTC period, using the rule engagement creation applies. */
export async function previewPeriod(
  input: PeriodPreviewRequest,
  signal?: AbortSignal,
): Promise<RecordPeriod[]> {
  const response = await fetch(PREVIEW_PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw new EngagementApiError(response.status);
  const payload: unknown = await response.json();
  if (!isRecord(payload) || !Array.isArray(payload.records)
    || payload.records.length !== input.records.length || !payload.records.every(isRecordPeriod)) {
    throw new Error("Invalid period preview");
  }
  return payload.records;
}
