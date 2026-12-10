/**
 * The connectors whose sign-in at the provider finishes on a page the browser submits. When the route guard
 * refuses that page, the server sends the browser back to the connector's own screen and names the reason in
 * the screen's search parameter.
 */
export const CONNECTOR_RETURNS = {
  slack: {
    name: "Slack",
    param: "slackError",
    sessionEnded: "slack_session_ended",
    roleNotAllowed: "slack_role_not_allowed",
  },
  "google-workspace": {
    name: "Google Workspace",
    param: "consentError",
    sessionEnded: "google_session_ended",
    roleNotAllowed: "google_role_not_allowed",
  },
} as const;

export type ConnectorReturnView = keyof typeof CONNECTOR_RETURNS;
export type ConnectorReturn = (typeof CONNECTOR_RETURNS)[ConnectorReturnView];

/** Whether `view` is a connector screen the server redirects refused completions back to. */
export function isConnectorReturnView(view: string): view is ConnectorReturnView {
  return Object.hasOwn(CONNECTOR_RETURNS, view);
}

/** The connector a view is the screen of, when the server sends refused completions back to it. */
export function connectorReturn(view: string): ConnectorReturn | undefined {
  return isConnectorReturnView(view) ? CONNECTOR_RETURNS[view] : undefined;
}

/** The connector whose completion was refused because the session ended, when `search` says so for `view`. */
export function returnedSessionEnded(view: string, search: string): ConnectorReturn | undefined {
  const returned = connectorReturn(view);
  return returned && new URLSearchParams(search).get(returned.param) === returned.sessionEnded ? returned : undefined;
}

/** `search` without the connector's reason, so the screen opens as it does after a sign-in with nothing to report. */
export function withoutReturnedReason(search: string, returned: ConnectorReturn): string {
  const next = new URLSearchParams(search);
  next.delete(returned.param);
  return `?${next.toString()}`;
}

/** What a signed-out person reads on the sign-in screen: what happened, and the next step. */
export function sessionEndedNotice({ name }: ConnectorReturn) {
  return {
    title: `${name} was not connected`,
    description: `Your session ended before it finished. Sign in, then connect ${name} again.`,
  };
}

/** The toast for a person who is signed in again by the time the refusal comes back. */
export function sessionEndedMessage({ name }: ConnectorReturn): string {
  return `Your session ended before ${name} was connected. Connect again`;
}

/** What a member without workspace administration reads when a connector refused their completion. */
export function roleNotAllowedMessage({ name }: ConnectorReturn): string {
  return `${name} was not connected. Only an administrator of this workspace can connect it`;
}

/** The same, as the sentence a denied screen carries. */
export function roleNotAllowedDescription(returned: ConnectorReturn): string {
  return `${roleNotAllowedMessage(returned)}.`;
}

/**
 * What `table` says for a reason that came in the address. Only the table's own entries count, so a reason
 * such as `__proto__` or `toString` is unknown, never a property every object has.
 */
export function ownReason(table: Record<string, string>, reason: string): string | undefined {
  return Object.hasOwn(table, reason) ? table[reason] : undefined;
}
