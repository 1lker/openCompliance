import { useCallback, useRef } from "react";
import { translate } from "../i18n/common";
import { isOutcomeStillUnknown } from "./queryClient";

/** What a dialog says while its change may have been saved, although it cannot tell. */
export function notConfirmedMessage(): string {
  return translate("change.notConfirmed");
}

/**
 * The changes sent from one dialog whose answer never arrived, by request ID. Any of them may have been saved, so the
 * dialog must not say that nothing was, until the same request succeeds or is refused.
 */
export function useLostAnswers() {
  const lost = useRef(new Set<string>());

  /** Notes how a request failed, and answers whether a change of this dialog may have been saved all the same. */
  const noteFailure = useCallback((failure: unknown, requestId: string) => {
    if (isOutcomeStillUnknown(failure, lost.current.has(requestId))) lost.current.add(requestId);
    else lost.current.delete(requestId);
    return lost.current.size > 0;
  }, []);
  const hasLost = useCallback(() => lost.current.size > 0, []);
  const forget = useCallback(() => lost.current.clear(), []);

  return { noteFailure, hasLost, forget };
}
