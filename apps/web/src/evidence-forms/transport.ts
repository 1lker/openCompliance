import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlPayload } from "../controls/transport";
import { withRequestTimeout } from "../shared/timeouts";

export const titles = {
  board_minutes: "Board meeting minutes",
  incident_tabletop: "Incident response tabletop exercise",
  access_request: "Access request",
  access_review: "RBAC / access review matrix",
};

export type Kind = keyof typeof titles;
export type ReviewRow = {
  account: string;
  system: string;
  role: string;
  permissions: string;
  decision: "keep" | "change" | "revoke";
};

export type Answers =
  | { kind: "not_applicable"; form: Kind; reason: string }
  | { kind: "board_minutes"; attendees: string; agenda: string; decisions: string; actions: string }
  | { kind: "incident_tabletop"; scenario: string; participants: string; response: string; findings: string; actions: string }
  | { kind: "access_request"; requester: string; system: string; role: string; justification: string; approver: string;
      decision: "pending" | "approved" | "denied" }
  | { kind: "access_review"; reviewer: string; rows: ReviewRow[] };

export type Evidence = {
  evidenceOn: string;
  controls: { id: string; revision: number }[];
  answers: Answers;
};

export async function submitForm(access: WorkspaceAccess, requestId: string, evidence: Evidence) {
  const { documentId, version } = await requestControlPayload("/api/evidence-forms", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, evidence }),
    signal: withRequestTimeout(),
  });
  if (typeof documentId !== "string" || !/^[1-9][0-9]*$/.test(documentId) || version !== 1) {
    throw new ControlScopeError();
  }
  return { documentId, version };
}
