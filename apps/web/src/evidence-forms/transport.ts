import { evidenceText } from "../evidence/messages";
import type { components } from "../generated/schema";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlPayload } from "../controls/transport";
import { withRequestTimeout } from "../shared/timeouts";

export const titles = {
  get board_minutes() { return evidenceText("evidence.boardMeetingMinutes"); },
  get incident_tabletop() { return evidenceText("evidence.incidentResponseTabletopExercise"); },
  get access_request() { return evidenceText("evidence.accessRequest"); },
  get access_review() { return evidenceText("evidence.rBACAccessReviewMatrix"); },
} satisfies Record<components["schemas"]["EvidenceFormKind"], string>;

export type Kind = keyof typeof titles;
export type ReviewRow = components["schemas"]["AccessReviewEntry"];
export type Answers = components["schemas"]["FormAnswers"];
export type Evidence = components["schemas"]["FormEvidence"];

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
