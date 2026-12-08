import { useEffect, useState } from "react";
import WorkspaceActivity from "../../activity/WorkspaceActivity";
import { useActivitySession, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

function stripSessionTransientParams(search: string): string {
  const params = new URLSearchParams(search);
  if (!params.has("before") && !params.has("peek")) return search;
  params.delete("before");
  params.delete("peek");
  const query = params.toString();
  return query ? `?${query}` : "";
}

export default function ActivityScreen() {
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { lastSessionKey, recordSessionKey } = useActivitySession();
  const [sessionReset, setSessionReset] = useState<{
    sessionKey: string | undefined;
    staleSearch: string | null;
  }>(() => {
    const switched = lastSessionKey !== null
      && sessionKey !== undefined
      && lastSessionKey !== sessionKey;
    const cleaned = switched ? stripSessionTransientParams(search) : search;
    return { sessionKey, staleSearch: cleaned !== search ? search : null };
  });

  // When the workspace, member, role, or capabilities change (either in place or across a
  // loading unmount/remount while staying on `/activity`), drop transient cursor/peek params
  // synchronously so the newly keyed screen starts on page 1 instead of re-sending an old
  // workspace's `before` cursor. Initial load and fresh deep links keep `search` intact.
  let staleSearch = sessionReset.staleSearch;
  if (sessionReset.sessionKey !== sessionKey) {
    const cleaned = stripSessionTransientParams(search);
    staleSearch = cleaned !== search ? search : null;
    setSessionReset({ sessionKey, staleSearch });
  }

  const effectiveSearch = staleSearch !== null && search === staleSearch
    ? stripSessionTransientParams(search)
    : search;

  useEffect(() => {
    if (access?.role !== "operator" || sessionKey === undefined) return;
    recordSessionKey(sessionKey);
  }, [access?.role, recordSessionKey, sessionKey]);

  useEffect(() => {
    if (access?.role !== "operator" || staleSearch === null) return;
    if (search === staleSearch) {
      onNavigateSearch(stripSessionTransientParams(search), { replace: true, settled: true });
    } else {
      setSessionReset((current) =>
        current.staleSearch === staleSearch ? { ...current, staleSearch: null } : current,
      );
    }
  }, [access?.role, onNavigateSearch, search, staleSearch]);

  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  // Keep the activity log mounted across in-view filter and peek URL updates (DESIGN.md 1.4 & Retry keeping rows);
  // `key={sessionKey}` still resets cleanly whenever workspace, member, role, or capabilities change.
  return (
    <WorkspaceActivity
      key={sessionKey}
      access={access}
      search={effectiveSearch}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
