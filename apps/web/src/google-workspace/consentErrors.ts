/** Why a consent that came back from Google was not completed, by the reason the server names. */
const CONSENT_ERRORS: Record<string, string> = {
  google_session_ended: "Your session ended before Google Workspace was connected. Sign in and connect again",
  google_role_not_allowed: "Only an operator can connect Google Workspace",
  google_origin_refused: "Google Workspace could not be connected from that page. Connect again from this screen",
};

const CONSENT_FAILED = "Google Workspace not connected. Connect again";

/** What to tell a person whose consent was not completed. */
export function consentErrorMessage(reason: string): string {
  return CONSENT_ERRORS[reason] ?? CONSENT_FAILED;
}
