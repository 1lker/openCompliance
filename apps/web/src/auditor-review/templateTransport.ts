import { auditText } from "../i18n/audit-review";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { withRequestTimeout } from "../shared/timeouts";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonEmptyString, isPositiveSafeInteger, isRecord } from "../shared/decoders";

export type MessageTemplate = components["schemas"]["MessageTemplate"];
type Draft = Pick<MessageTemplate, "title" | "message">;

export const standardTemplates: Draft[] = [
  {
    get title() { return auditText("requestMoreEvidence"); },
    get message() { return auditText("pleaseShareTheSupportingEvidenceForThisFinding"); },
  },
  {
    get title() { return auditText("acceptRemediation"); },
    get message() { return auditText("iReviewedTheUpdatedEvidenceAndConfirmedThat"); },
  },
  {
    get title() { return auditText("reopenWithReason"); },
    get message() { return auditText("pleaseReopenThisFindingTheLatestEvidenceShows"); },
  },
];

const path = "/api/external-findings/message-templates";
export const templateKey = (access: WorkspaceAccess) => ["finding-message-templates", ...sessionScopeKey(access)] as const;

function isTemplate(value: unknown): value is MessageTemplate {
  return isRecord(value) && isNonEmptyString(value.id) && isPositiveSafeInteger(value.revision)
    && isNonEmptyString(value.title) && isNonEmptyString(value.message);
}

export async function listTemplates(signal: AbortSignal): Promise<MessageTemplate[]> {
  const response = await fetch(path, { signal: withRequestTimeout(signal), cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  const rows: unknown = await response.json();
  if (!Array.isArray(rows) || !rows.every(isTemplate)) throw new Error("Invalid message templates");
  return rows;
}

export async function writeTemplate(
  access: WorkspaceAccess,
  requestId: string,
  current: MessageTemplate | null,
  draft: Draft | null,
) {
  if (!current && !draft) throw new Error("Missing template draft");
  const binding = { requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const body: components["schemas"]["CreateMessageTemplate"] | components["schemas"]["UpdateMessageTemplate"]
    | components["schemas"]["DeleteMessageTemplate"] = current
    ? { ...binding, revision: current.revision, ...draft }
    : { ...binding, ...draft! };
  const response = await fetch(current ? `${path}/${encodeURIComponent(current.id)}` : path, {
    method: !current ? "POST" : draft ? "PUT" : "DELETE",
    headers: { "Content-Type": "application/json" },
    signal: withRequestTimeout(),
    body: JSON.stringify(body),
  });
  if (!response.ok) throw await readApiError(response);
  if (!draft) return;
  const saved: unknown = await response.json();
  if (!isTemplate(saved)) throw new Error("Invalid saved message template");
  return saved;
}
