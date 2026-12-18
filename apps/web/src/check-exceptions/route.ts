import { workspaceHref } from "../routes/paths";

/** Query parameter that opens the renewal of an exception on its check page (`?view=evidence&check=…&renew=…`). */
export const RENEW_PARAM = "renew";

/** The exception a link asks to renew, if any. */
export function renewalTarget(search: string): string | undefined {
  const value = new URLSearchParams(search).get(RENEW_PARAM);
  return value && /^[1-9][0-9]{0,18}$/.test(value) ? value : undefined;
}

/** The check page with the renewal of one exception open. */
export function renewalHref(checkId: string, exceptionId: string): string {
  return workspaceHref("evidence", { check: checkId, [RENEW_PARAM]: exceptionId });
}

/** Query parameter that opens a new exception proposal on its check page (`check=…&propose=exception`). */
export const PROPOSE_PARAM = "propose";

/** Whether a link asks to open a new exception proposal. */
export function asksForProposal(search: string): boolean {
  return new URLSearchParams(search).get(PROPOSE_PARAM) === "exception";
}

/** The check page with a new exception proposal open, when the member may propose one there. */
export function proposalHref(checkId: string): string {
  return workspaceHref("evidence", { check: checkId, [PROPOSE_PARAM]: "exception" });
}
