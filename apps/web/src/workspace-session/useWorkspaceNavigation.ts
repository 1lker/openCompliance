import { useCallback, useEffect, useRef, useState, type MouseEvent } from "react";
import type { Check } from "../api";
import { evidenceHref } from "../WorkspaceOverview";
import {
  isCheckView,
  isProtectedView,
  isSessionView,
  parseView,
  resolveInternalNavigationTarget,
} from "./selectors";

export function useWorkspaceNavigation(
  hasProtectedScope: boolean,
  onCrossBoundaryProtectedNav: () => void,
  onUnauthenticatedViewChange: () => void,
) {
  const [search, setSearch] = useState(() => window.location.search);
  const [navRevision, setNavRevision] = useState(0);
  const [restoreSelectionFocus, setRestoreSelectionFocus] = useState(false);

  const searchRef = useRef(search);
  searchRef.current = search;
  const navRevisionRef = useRef(navRevision);
  navRevisionRef.current = navRevision;

  const view = parseView(search);
  const checkView = isCheckView(view);
  const sessionView = isSessionView(view);
  const protectedView = isProtectedView(view);
  const checkViewRef = useRef(checkView);
  checkViewRef.current = checkView;

  const hasProtectedScopeRef = useRef(hasProtectedScope);
  hasProtectedScopeRef.current = hasProtectedScope;
  const onCrossBoundaryRef = useRef(onCrossBoundaryProtectedNav);
  onCrossBoundaryRef.current = onCrossBoundaryProtectedNav;
  const onUnauthenticatedRef = useRef(onUnauthenticatedViewChange);
  onUnauthenticatedRef.current = onUnauthenticatedViewChange;

  const clearSelectionFocus = useCallback(() => setRestoreSelectionFocus(false), []);

  const bumpNavRevision = useCallback(() => {
    const next = navRevisionRef.current + 1;
    navRevisionRef.current = next;
    setNavRevision(next);
    return next;
  }, []);

  const commitSearch = useCallback((nextSearch: string) => {
    if (nextSearch === searchRef.current) return;
    const currentView = parseView(searchRef.current);
    const nextView = parseView(nextSearch);
    searchRef.current = nextSearch;
    setSearch(nextSearch);
    if (!hasProtectedScopeRef.current) {
      if (nextView !== currentView) {
        onUnauthenticatedRef.current();
      }
      return;
    }
    const nextCheckView = isCheckView(nextView);
    if (nextView !== currentView && (!nextCheckView || !checkViewRef.current)) {
      onCrossBoundaryRef.current();
    }
    bumpNavRevision();
  }, [bumpNavRevision]);

  const onNavigateSearch = useCallback((nextSearch: string, options?: { replace?: boolean }) => {
    const normalized = nextSearch === "" || nextSearch.startsWith("?") ? nextSearch : `?${nextSearch}`;
    const targetUrl = normalized ? `/${normalized}` : "/";
    if (normalized === searchRef.current) return;
    if (options?.replace) {
      window.history.replaceState(null, "", targetUrl);
    } else {
      window.history.pushState(null, "", targetUrl);
    }
    commitSearch(normalized);
  }, [commitSearch]);

  useEffect(() => {
    const onHistory = () => commitSearch(window.location.search);
    window.addEventListener("popstate", onHistory);
    return () => window.removeEventListener("popstate", onHistory);
  }, [commitSearch]);

  const navigate = useCallback((event: MouseEvent) => {
    const target = resolveInternalNavigationTarget(event, window.location.origin);
    if (!target) return;
    event.preventDefault();
    if (target.search === window.location.search) return;
    window.history.pushState(null, "", target.pathname + target.search);
    commitSearch(target.search);
  }, [commitSearch]);

  const selectCheck = useCallback((selectedCheck: Check) => {
    const href = evidenceHref(selectedCheck.id);
    const nextSearch = new URL(href, window.location.origin).search;
    if (nextSearch === searchRef.current) {
      if (hasProtectedScopeRef.current) {
        setRestoreSelectionFocus(true);
        bumpNavRevision();
      }
      return;
    }
    window.history.replaceState(null, "", href);
    setRestoreSelectionFocus(true);
    commitSearch(nextSearch);
  }, [bumpNavRevision, commitSearch]);

  return {
    search,
    view,
    checkView,
    sessionView,
    protectedView,
    navRevision,
    navRevisionRef,
    bumpNavRevision,
    restoreSelectionFocus,
    clearSelectionFocus,
    navigate,
    onNavigateSearch,
    selectCheck,
  };
}
