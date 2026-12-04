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
