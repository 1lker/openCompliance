import { hrefForViewSearch } from "../routes/paths";

/** Which exceptions the list shows: those that still count (pending and approved) or those that ended. */
export type ExceptionListScope = "open" | "closed";

export const exceptionsSearch = "?view=evidence&section=exceptions";

export function isEvidenceExceptionsRoute(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get("view") === "evidence" && params.get("section") === "exceptions";
}

export function parseExceptionListScope(search: string): ExceptionListScope {
  return new URLSearchParams(search).get("scope") === "closed" ? "closed" : "open";
}

/** The Exceptions list on `scope`; open is the default and stays out of the address. */
export function exceptionListSearch(scope: ExceptionListScope): string {
  return scope === "closed" ? `${exceptionsSearch}&scope=closed` : exceptionsSearch;
}

/** The record of one exception on the evidence revision it was proposed for. */
export function exceptionRecordHref(row: { checkId: string; evidenceRevisionDigest: string; exceptionId: string }): string {
  return hrefForViewSearch(`?${new URLSearchParams({
    view: "evidence",
    check: row.checkId,
    revision: row.evidenceRevisionDigest,
    exception: row.exceptionId,
  })}`);
}
