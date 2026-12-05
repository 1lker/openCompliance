import { useCallback, useEffect, useState } from "react";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";

/**
 * The reason the server names in a search parameter when it sends the browser back to a screen from a
 * page the browser submitted. The reason is held here and the URL cleaned first: the screen under this
 * one remounts while the cleaned URL is verified, and a toast shown before that would close with it.
 * `reason` is null until the cleaned URL is in place, and again once the person leaves `view` or the session
 * that received it ends: a reason never outlives its session. Without a `param` the hook does nothing.
 */
export function useReturnedReason(param: string | undefined, view: string) {
  const { search, sessionKey, onNavigateSearch } = useWorkspaceRoute();
  const returned = param ? new URLSearchParams(search).get(param) : null;
  const [held, setHeld] = useState<{ view: string; sessionKey: string | undefined; reason: string } | null>(null);
  useEffect(() => {
    if (!param || !returned) return;
    setHeld({ view, sessionKey, reason: returned });
    const next = new URLSearchParams(search);
    next.delete(param);
    next.set("view", view);
    onNavigateSearch(`?${next.toString()}`, { replace: true });
  }, [returned, search, param, view, sessionKey, onNavigateSearch]);
  // A held reason goes with the view and the session that received it.
  useEffect(() => {
    setHeld((current) => (current && param && current.view === view && current.sessionKey === sessionKey ? current : null));
  }, [param, view, sessionKey]);
  const heldHere = param && held?.view === view && held.sessionKey === sessionKey ? held : null;
  const shown = useCallback(() => setHeld(null), []);
  return { reason: returned || !heldHere ? null : heldHere.reason, shown };
}
