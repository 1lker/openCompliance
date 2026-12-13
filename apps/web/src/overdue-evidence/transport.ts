import { workspaceHref } from "../routes/paths";

export function evidenceRequestHref(controlId: string, requestId: string) {
  return workspaceHref("controls", { control: controlId, request: requestId });
}
