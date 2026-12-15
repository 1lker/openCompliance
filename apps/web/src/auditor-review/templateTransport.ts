import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonEmptyString, isRecord } from "../shared/decoders";

export interface MessageTemplate {
  title: string;
  message: string;
}

export const standardTemplates: MessageTemplate[] = [
  {
    title: "Request more evidence",
    message: "Please share the supporting evidence for this finding, including the dates covered and the systems in scope.",
  },
  {
    title: "Accept remediation",
    message: "I reviewed the updated evidence and confirmed that the fix addresses the finding.",
  },
  {
    title: "Reopen with reason",
    message: "Please reopen this finding. The latest evidence shows the same issue after the fix.",
  },
];

const path = "/api/external-findings/message-templates";
export const templateKey = (access: WorkspaceAccess) => ["finding-message-templates", ...sessionScopeKey(access)] as const;

function isTemplate(value: unknown): value is MessageTemplate {
  return isRecord(value) && isNonEmptyString(value.title) && isNonEmptyString(value.message);
}

export async function listTemplates(signal: AbortSignal): Promise<MessageTemplate[]> {
  const response = await fetch(path, { signal, cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  const rows: unknown = await response.json();
  if (!Array.isArray(rows) || !rows.every(isTemplate)) throw new Error("Invalid message templates");
  return rows;
}

export async function addTemplate(access: WorkspaceAccess, template: MessageTemplate, requestId: string) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...template, requestId, workspaceId: access.workspaceId, memberId: access.memberId }),
  });
  if (!response.ok) throw await readApiError(response);
  const saved: unknown = await response.json();
  if (!isTemplate(saved)) throw new Error("Invalid saved message template");
  return saved;
}
