import { useRouter } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import WorkspaceActivity from "../../activity/WorkspaceActivity";
import { parseView } from "../../workspace-session/selectors";
import { viewSearchForLocation } from "../paths";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

/**
 * Tracks the last committed Activity session scope while the user stays on `/activity` across
 * unmount/remount cycles (e.g. when a window-focus session switch transitions through
 * `<WorkspacePending>` and remounts `ActivityScreen`), so transient `before`/`peek` URL params
 * from an earlier workspace or actor are never re-sent. Cleared as soon as the router leaves
 * `/activity` so a fresh `?before=&peek=` deep link keeps both parameters.
 */
let lastActivitySessionKey: string | null = null;
let stopWatchingActivityRoute: (() => void) | null = null;

function isActivityLocation(location: { pathname: string; search: string }): boolean {
  return parseView(viewSearchForLocation(location.pathname, location.search)) === "activity";
}

function clearLastActivitySession(): void {
  lastActivitySessionKey = null;
  stopWatchingActivityRoute?.();
  stopWatchingActivityRoute = null;
}

function stripSessionTransientParams(search: string): string {
  const params = new URLSearchParams(search);
  if (!params.has("before") && !params.has("peek")) return search;
  params.delete("before");
  params.delete("peek");
  const query = params.toString();
  return query ? `?${query}` : "";
}

export default function ActivityScreen() {
  const router = useRouter();
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const [sessionReset, setSessionReset] = useState<{
    sessionKey: string | undefined;
    staleSearch: string | null;
  }>(() => {
    const switched = lastActivitySessionKey !== null
      && sessionKey !== undefined
      && lastActivitySessionKey !== sessionKey;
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
    if (access?.role !== "operator") return;
    if (sessionKey !== undefined) {
      lastActivitySessionKey = sessionKey;
      stopWatchingActivityRoute?.();
      stopWatchingActivityRoute = router.history.subscribe(() => {
        if (!isActivityLocation(router.history.location)) {
          clearLastActivitySession();
        }
      });
    }
    if (staleSearch === null) return;
    if (search === staleSearch) {
      onNavigateSearch(stripSessionTransientParams(search), { replace: true, settled: true });
    } else {
      setSessionReset((current) =>
        current.staleSearch === staleSearch ? { ...current, staleSearch: null } : current,
      );
    }
  }, [access?.role, onNavigateSearch, router, search, sessionKey, staleSearch]);

  useEffect(() => () => {
    if (!isActivityLocation(router.history.location)) {
      clearLastActivitySession();
    }
  }, [router]);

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
