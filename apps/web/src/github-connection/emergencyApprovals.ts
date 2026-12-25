import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { collectionRefusals } from "../connectors/CollectionNotice";
import { connectorText } from "../connectors/connectorText";
import type { components } from "../generated/schema";
import { apiErrorCode } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { githubConnectionKeys } from "./queries";
import { connectorRequest } from "./request";

type Schemas = components["schemas"];
export type OpenEmergencyChange = Schemas["GitHubOpenEmergencyChange"];
export type RecordedApproval = Schemas["GitHubRetrospectiveApproval"];
type EmergencyChanges = Schemas["GitHubEmergencyChanges"];
type ApprovalRequest = Schemas["GitHubRetrospectiveApprovalRequest"];

const approvalsPath = "/api/connectors/github/retrospective-approvals";

function namesChange(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && typeof value.repositoryId === "string" && typeof value.pullRequest === "string"
    && (value.repository === null || typeof value.repository === "string");
}

function isOpenChange(value: unknown): value is OpenEmergencyChange {
  return namesChange(value) && typeof value.checkId === "string" && typeof value.mergedAt === "string"
    && (value.deadline === null || typeof value.deadline === "string");
}

function isApproval(value: unknown): value is RecordedApproval {
  return namesChange(value) && typeof value.approverLogin === "string" && typeof value.approvedAt === "string"
    && typeof value.reason === "string" && (value.approvalUrl === null || typeof value.approvalUrl === "string")
    && isRecord(value.recordedBy) && typeof value.recordedBy.displayName === "string";
}

/** The emergency changes that wait for an approval, and the approvals recorded after a merge. */
export function emergencyChangesQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: githubConnectionKeys.emergencyChanges(access),
    queryFn: async ({ signal }): Promise<EmergencyChanges> => {
      const payload = await connectorRequest(approvalsPath, { signal: withRequestTimeout(signal) });
      if (!isRecord(payload) || !Array.isArray(payload.open) || !payload.open.every(isOpenChange)
        || !Array.isArray(payload.approvals) || !payload.approvals.every(isApproval)) {
        throw new Error("Invalid GitHub emergency changes");
      }
      return { open: payload.open, approvals: payload.approvals };
    },
  });
}

export async function recordApproval(request: ApprovalRequest): Promise<void> {
  // The server reads the account and the pull request from GitHub, within its own time limit.
  await connectorRequest(approvalsPath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
}

/** Why an approval was refused, on the approver's field when it is about that person. */
export function approvalFailure(failure: unknown): { field?: "approver"; message: string } {
  const code = apiErrorCode(failure);
  switch (code) {
    case "invalid_retrospective_approver":
      return { field: "approver", message: connectorText("providers.github.approverHasNoAccess") };
    case "self_approval_not_allowed":
      return { field: "approver", message: connectorText("providers.github.approverOpenedThePullRequest") };
    case "invalid_retrospective_approval":
      return { message: connectorText("providers.github.noEmergencyChangeIsWaiting") };
    case "pull_request_not_found":
      return { message: connectorText("providers.github.pullRequestNotFound") };
    default:
      return {
        message: (code && collectionRefusals.get(code))
          || connectorText("providers.common.theRetrospectiveApprovalCouldNotBeRecordedTry"),
      };
  }
}
