import { connectorText } from "../connectors/connectorText";
import { CONNECTOR_RETURNS, ownReason, roleNotAllowedMessage, sessionEndedMessage } from "../connector-return/connectorReturn";

const returned = CONNECTOR_RETURNS["google-workspace"];

/** Why a consent that came back from Google was not completed, by the reason the server names. */
const CONSENT_ERRORS: Record<string, string> = {
  get google_consent_cancelled() { return connectorText("providers.googleWorkspace.googleWorkspaceApprovalCancelled"); },
  get invalid_google_consent() { return connectorText("providers.googleWorkspace.googleWorkspaceApprovalExpiredConnectAgain"); },
  get google_exchange_failed() { return connectorText("providers.googleWorkspace.googleDidNotFinishTheConnectionConnectAgain"); },
  get google_disconnected() { return connectorText("providers.googleWorkspace.googleWorkspaceWasDisconnectedBeforeApprovalFinished"); },
  get [returned.sessionEnded]() { return sessionEndedMessage(returned); },
  get [returned.roleNotAllowed]() { return roleNotAllowedMessage(returned); },
  get google_origin_refused() { return connectorText("providers.googleWorkspace.googleWorkspaceCouldNotBeConnectedFromThat"); },
};

const consentFailedText = () => connectorText("providers.googleWorkspace.googleWorkspaceNotConnectedConnectAgain");

/** What to tell a person whose consent was not completed. A reason this screen does not know gets the general answer. */
export function consentErrorMessage(reason: string): string {
  return ownReason(CONSENT_ERRORS, reason) ?? consentFailedText();
}
