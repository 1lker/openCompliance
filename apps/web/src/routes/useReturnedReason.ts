import { useCallback, useEffect, useState } from "react";
import { useWorkspaceRoute } from "./workspaceRouteContext";

/**
 * The reason the server names in a search parameter when it sends the browser back to a screen from a
 * page the browser submitted. The reason is held here and the URL cleaned first: the screen under this
 * one remounts while the cleaned URL is verified, and a toast shown before that would close with it.
 * `reason` is null until the cleaned URL is in place.
 */
export function useReturnedReason(param: string, view: string) {
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const returned = new URLSearchParams(search).get(param);
  const [held, setHeld] = useState<string | null>(null);
  useEffect(() => {
    if (!returned) return;
    setHeld(returned);
    const next = new URLSearchParams(search);
    next.delete(param);
    next.set("view", view);
    onNavigateSearch(`?${next.toString()}`, { replace: true });
  }, [returned, search, param, view, onNavigateSearch]);
  const shown = useCallback(() => setHeld(null), []);
  return { reason: returned ? null : held, shown };
}
