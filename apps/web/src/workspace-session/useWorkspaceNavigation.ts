import { useRouter } from "@tanstack/react-router";
import { useCallback, useEffect, useRef, useState, type MouseEvent } from "react";
import type { CheckSummary } from "../api";
import { isFocusedExceptionRoute } from "../evidence/exceptionRoute";
import { openCheckSearch } from "../evidence/route";
import { isEvidenceDocumentsRoute } from "../evidence-documents/route";
import { isEvidenceRequestsRoute } from "../evidence-register/route";
import { hrefForViewSearch, viewSearchForLocation } from "../routes/paths";
import {
  isCheckView,
  isProtectedView,
  isSessionView,
  parseView,
  resolveInternalNavigationTarget,
} from "./selectors";

/**
 * What a role's access decides about a location: its view, and for Evidence whether it is the checks or the
 * documents and exceptions, which only operators open. Crossing either one needs the session read again.
 */
function accessScope(search: string): string {
  const view = parseView(search);
  return view === "evidence" && (isFocusedExceptionRoute(search) || isEvidenceDocumentsRoute(search) || isEvidenceRequestsRoute(search))
    ? "evidence-session"
    : view;
}

/** Staying inside the same open engagement (switching pinned items or follow-up threads) keeps its session verified. */
function sameOpenEngagement(currentSearch: string, nextSearch: string): boolean {
  if (parseView(currentSearch) !== "engagements" || parseView(nextSearch) !== "engagements") return false;
  const currentId = new URLSearchParams(currentSearch).get("engagement");
  const nextId = new URLSearchParams(nextSearch).get("engagement");
  return Boolean(currentId) && currentId === nextId;
}

export type NavigateSearchOptions = {
  replace?: boolean;
  /** The screen only drops a parameter it has consumed, such as an arrival link: its view stays as verified. */
  settled?: boolean;
  /** Unwind the top in-app history entry back to `nextSearch` instead of pushing or replacing. */
  back?: boolean;
};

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
  /** The address a screen settles by dropping a parameter it has consumed; reaching it is not a new navigation. */
  const settledSearchRef = useRef<string | undefined>(undefined);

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
    const settled = settledSearchRef.current === nextSearch;
    settledSearchRef.current = undefined;
    const currentSearch = searchRef.current;
    const currentView = parseView(currentSearch);
    const nextView = parseView(nextSearch);
    searchRef.current = nextSearch;
    setSearch(nextSearch);
    if (!hasProtectedScopeRef.current) {
      if (nextView !== currentView) {
        onUnauthenticatedRef.current();
      }
      return;
    }
    if (accessScope(nextSearch) !== accessScope(currentSearch)) {
      onCrossBoundaryRef.current();
    } else if (settled || sameOpenEngagement(currentSearch, nextSearch)) {
      // The same view at a settled or same-engagement address: the session it verified still holds.
      return;
    }
    bumpNavRevision();
  }, [bumpNavRevision]);

  const visit = useCallback((href: string, replace: boolean) => {
    void router.navigate({ href, replace });
    router.history.flush();
    commitSearch(locationViewSearch(router.history.location));
  }, [commitSearch, router]);

  const onNavigateSearch = useCallback((nextSearch: string, options?: NavigateSearchOptions) => {
    const normalized = nextSearch === "" || nextSearch.startsWith("?") ? nextSearch : `?${nextSearch}`;
    const canonical = canonicalViewSearch(normalized);
    if (canonical === searchRef.current) return;
    if (options?.settled) settledSearchRef.current = canonical;
    if (options?.back) {
      router.history.back();
      return;
    }
    visit(hrefForViewSearch(normalized), options?.replace === true);
  }, [router, visit]);

  useEffect(
    () => router.history.subscribe(() => commitSearch(locationViewSearch(router.history.location))),
    [commitSearch, router],
  );

  const navigate = useCallback((event: MouseEvent) => {
    const target = resolveInternalNavigationTarget(event, window.location.origin);
    if (!target) return;
    event.preventDefault();
    const currentHref = `${router.history.location.pathname}${router.history.location.search}`;
    if (target.href === currentHref && canonicalViewSearch(target.search) === searchRef.current) return;
    visit(target.href, false);
  }, [router, visit]);

  const selectCheck = useCallback((selectedCheck: Pick<CheckSummary, "id">) => {
    const nextSearch = openCheckSearch(searchRef.current, selectedCheck);
    if (nextSearch === searchRef.current) {
      if (hasProtectedScopeRef.current) {
        setRestoreSelectionFocus(true);
        bumpNavRevision();
      }
      return;
    }
    setRestoreSelectionFocus(true);
    visit(hrefForViewSearch(nextSearch), true);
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
