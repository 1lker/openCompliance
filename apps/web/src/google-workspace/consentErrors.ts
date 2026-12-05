import { CONNECTOR_RETURNS, ownReason, roleNotAllowedMessage, sessionEndedMessage } from "../connector-return/connectorReturn";

const returned = CONNECTOR_RETURNS["google-workspace"];

/** Why a consent that came back from Google was not completed, by the reason the server names. */
const CONSENT_ERRORS: Record<string, string> = {
  [returned.sessionEnded]: sessionEndedMessage(returned),
  [returned.roleNotAllowed]: roleNotAllowedMessage(returned),
  google_origin_refused: "Google Workspace could not be connected from that page. Connect again from this screen",
};

const CONSENT_FAILED = "Google Workspace not connected. Connect again";

/** What to tell a person whose consent was not completed. A reason this screen does not know gets the general answer. */
export function consentErrorMessage(reason: string): string {
  return ownReason(CONSENT_ERRORS, reason) ?? CONSENT_FAILED;
}
