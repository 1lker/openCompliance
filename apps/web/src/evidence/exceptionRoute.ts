import { isProgramRecordId } from "../program-scope/transport";

/** A check ID as the API issues them: safe in a path segment and never a dot segment. */
export function isCheckId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_.-]{1,256}$/.test(value) && value !== "." && value !== "..";
}

export type ExceptionTarget = { checkId: string; digest: string; exceptionId: string };

export function isFocusedExceptionRoute(search: string) {
  const params = new URLSearchParams(search);
  return params.get("view") === "evidence" && (params.has("exception") || params.has("revision"));
}

export function parseExceptionTarget(search: string): ExceptionTarget | undefined {
  const params = new URLSearchParams(search);
  const checks = params.getAll("check");
  const revisions = params.getAll("revision");
  const exceptions = params.getAll("exception");
  if (params.getAll("view").length !== 1 || params.get("view") !== "evidence" || checks.length !== 1 || revisions.length !== 1
    || exceptions.length !== 1 || !isCheckId(checks[0]) || !isProgramRecordId(exceptions[0]) || !/^sha256:[a-f0-9]{64}$/.test(revisions[0]!)) {
    return undefined;
  }
  return { checkId: checks[0], digest: revisions[0]!, exceptionId: exceptions[0] };
}
