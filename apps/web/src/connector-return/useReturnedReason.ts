import { useCallback, useEffect, useState } from "react";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";

/**
 * The reason the server names in a search parameter when it sends the browser back to a screen from a
 * page the browser submitted. The reason is held here and the URL cleaned first: the screen under this
 * one remounts while the cleaned URL is verified, and a toast shown before that would close with it.
 * `reason` is null until the cleaned URL is in place, and again once the person leaves `view`.
 * Without a `param` the hook does nothing.
 */
export function useReturnedReason(param: string | undefined, view: string) {
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const returned = param ? new URLSearchParams(search).get(param) : null;
  const [held, setHeld] = useState<{ view: string; reason: string } | null>(null);
  useEffect(() => {
    if (!param || !returned) return;
    setHeld({ view, reason: returned });
    const next = new URLSearchParams(search);
    next.delete(param);
    next.set("view", view);
    onNavigateSearch(`?${next.toString()}`, { replace: true });
  }, [returned, search, param, view, onNavigateSearch]);
  useEffect(() => setHeld((current) => (current && current.view !== view ? null : current)), [view]);
  const shown = useCallback(() => setHeld(null), []);
  return { reason: returned || !held || held.view !== view ? null : held.reason, shown };
}
