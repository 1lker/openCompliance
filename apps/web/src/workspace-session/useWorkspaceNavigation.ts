import { useRouter } from "@tanstack/react-router";
import { useCallback, useEffect, useRef, useState, type MouseEvent } from "react";
import type { Check } from "../api";
import { hrefForViewSearch, viewSearchForLocation } from "../routes/paths";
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
  const router = useRouter();
  const [search, setSearch] = useState(() => locationViewSearch(router.history.location));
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
    if (nextView !== currentView) {
      onCrossBoundaryRef.current();
    }
    bumpNavRevision();
  }, [bumpNavRevision]);

  const visit = useCallback((href: string, replace: boolean) => {
    void router.navigate({ href, replace });
    router.history.flush();
    commitSearch(locationViewSearch(router.history.location));
  }, [commitSearch, router]);

  const onNavigateSearch = useCallback((nextSearch: string, options?: { replace?: boolean }) => {
    const normalized = nextSearch === "" || nextSearch.startsWith("?") ? nextSearch : `?${nextSearch}`;
    if (canonicalViewSearch(normalized) === searchRef.current) return;
    visit(hrefForViewSearch(normalized), options?.replace === true);
  }, [visit]);

  useEffect(
    () => router.history.subscribe(() => commitSearch(locationViewSearch(router.history.location))),
    [commitSearch, router],
  );

  const navigate = useCallback((event: MouseEvent) => {
    const target = resolveInternalNavigationTarget(event, window.location.origin);
    if (!target) return;
    event.preventDefault();
    if (canonicalViewSearch(target.search) === searchRef.current) return;
    visit(target.href, false);
  }, [visit]);

  const selectCheck = useCallback((selectedCheck: Check) => {
    const href = evidenceHref(selectedCheck.id);
    const destination = new URL(href, window.location.origin);
    const nextSearch = viewSearchForLocation(destination.pathname, destination.search);
    if (nextSearch === searchRef.current) {
      if (hasProtectedScopeRef.current) {
        setRestoreSelectionFocus(true);
        bumpNavRevision();
      }
      return;
    }
    setRestoreSelectionFocus(true);
    visit(href, true);
  }, [bumpNavRevision, visit]);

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

function locationViewSearch(location: { pathname: string; search: string }) {
  return viewSearchForLocation(location.pathname, location.search);
}

function canonicalViewSearch(search: string) {
  const destination = new URL(hrefForViewSearch(search), window.location.origin);
  return viewSearchForLocation(destination.pathname, destination.search);
}
