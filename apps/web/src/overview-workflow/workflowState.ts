import { workspaceHref } from "../routes/paths";

export function evidenceHref(checkId: string) {
  return workspaceHref("evidence", { check: checkId });
}
