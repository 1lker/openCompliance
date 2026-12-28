import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { deliveryFailures, deliveryStatuses } from "./transport";

export type SlackMessagesConnection = components["schemas"]["SlackMessagesConnection"];
export type SlackMessages = Omit<components["schemas"]["SlackMessages"], "access">;

const path = "/api/notifications/slack-messages";

export const slackMessagesKey = (access: WorkspaceAccess) => ["slack-messages", ...sessionScopeKey(access)] as const;

function isConnection(value: unknown): value is SlackMessagesConnection {
  return isRecord(value) && typeof value.teamName === "string" && isTimestamp(value.connectedAt)
    && Array.isArray(value.extraPermissions) && value.extraPermissions.every((scope) => typeof scope === "string")
    && typeof value.tokenOpens === "boolean"
    && (value.lastStatus === null || isOneOf(deliveryStatuses, value.lastStatus))
    && (value.lastFailure === null || isOneOf(deliveryFailures, value.lastFailure))
    && (value.lastAttemptAt === null || isTimestamp(value.lastAttemptAt));
}

function decode(payload: Record<string, unknown>): SlackMessages {
  const { connection, createAppUrl, canSaveSecrets, canChange } = payload;
  if ((connection !== null && !isConnection(connection)) || typeof createAppUrl !== "string"
    || !createAppUrl.startsWith("https://api.slack.com/") || typeof canSaveSecrets !== "boolean"
    || typeof canChange !== "boolean") {
    throw new Error("Invalid Slack messages settings");
  }
  return { connection, createAppUrl, canSaveSecrets, canChange };
}

export async function readSlackMessages(access: WorkspaceAccess, signal: AbortSignal) {
  return decode(await requestControlPayload(path, access, { signal: withRequestTimeout(signal) }));
}

/** Slack checks the token before it is kept; the server never sends it back. */
export async function saveSlackMessages(access: WorkspaceAccess, token: string) {
  return decode(await requestControlPayload(path, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
    signal: withRequestTimeout(),
  }));
}

export async function removeSlackMessages(access: WorkspaceAccess) {
  return decode(await requestControlPayload(path, access, { method: "DELETE", signal: withRequestTimeout() }));
}

/** Queues a test message to the signed-in administrator; the delivery log says how it ended. */
export async function testSlackMessages(access: WorkspaceAccess) {
  await requestControlPayload(`${path}/test`, access, { method: "POST", signal: withRequestTimeout() });
}
