import { evidenceText } from "./messages";
/** How a recorded review names its author when the capture holds no GitHub login for them. */
function unrecordedLogin() {
  return evidenceText("evidence.aGitHubAccountWhoseLoginWasNot");
}

/**
 * The review sentence of a capture made before reviewers' logins were stored, which names its
 * author by account number: "GitHub records review #3 by actor #2 as approved."
 */
const BEFORE_LOGINS = /^(GitHub|The example) records review #\d+ by actor #\d+ as /;

/**
 * An observation's text as a reader sees it. A recorded observation is never rewritten, so a
 * review captured before logins were stored keeps its stored sentence and is shown in words here.
 */
export function observationDetail(detail: string): string {
  return detail.replace(BEFORE_LOGINS, evidenceText("evidence.recordedReview", { value: unrecordedLogin() }));
}
