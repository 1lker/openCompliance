import { useRouter } from "@tanstack/react-router";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type MouseEvent } from "react";
import type { CheckSummary, WorkspaceAccess } from "../api";
import { isFocusedExceptionRoute } from "../evidence/exceptionRoute";
import { openCheckSearch } from "../evidence/route";
import { isEvidenceDocumentsRoute } from "../evidence-documents/route";
import { isEvidenceRequestsRoute } from "../evidence-register/route";
import { hrefForViewSearch, isUnknownWorkspaceLocation, viewSearchForLocation } from "../routes/paths";
import {
  canonicalViewSearch,
  listSearchWithoutPeek,
  locationViewSearch,
  normalizedSearchKey,
  readPeekOrigin,
  samePathname,
  writePeekOrigin,
} from "./peekHistory";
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
  /** The screen stays inside an already-verified view: do not unmount or re-read `/api/session`. */
  settled?: boolean;
  /** Unwind the top in-app history entry back to `nextSearch` instead of pushing or replacing. */
  back?: boolean;
  /**
   * Close a peek cleanly (IAN-468): if the current history entry was pushed from `nextSearch`
   * (recorded on `window.history.state` as `ocPeekOrigin`), unwind via `router.history.back()`
   * while keeping `settled` so the list stays mounted and focus returns to the opening row;
   * otherwise (direct deep-link, reload of deep-link, cross-view arrival, or changed filters)
   * fall back to `replace: true` so closing never bounces off the list.
   */
  unwindPeek?: boolean;
};

type RouteTarget = { pathname: string; key: string };

type WorkspaceLocationState = {
  pathname: string;
  rawSearch: string;
  search: string;
  notFound: boolean;
};

function readLocationState(location: { pathname: string; search: string }): WorkspaceLocationState {
  const { pathname, search: rawSearch } = location;
  return {
    pathname,
    rawSearch,
    search: locationViewSearch(location),
    notFound: isUnknownWorkspaceLocation(pathname, rawSearch),
  };
}

function routeTargetForSearch(search: string): RouteTarget {
  const url = new URL(hrefForViewSearch(search), window.location.origin);
  return { pathname: url.pathname, key: normalizedSearchKey(search) };
}

function matchesRouteTarget(target: RouteTarget | null | undefined, pathname: string, search: string): boolean {
  return target != null && samePathname(target.pathname, pathname) && target.key === normalizedSearchKey(search);
}

export function useWorkspaceNavigation(
  hasProtectedScope: boolean,
  onCrossBoundaryProtectedNav: () => void,
  onUnauthenticatedViewChange: () => void,
  role?: WorkspaceAccess["role"],
) {
  const router = useRouter();
  const [locationState, setLocationState] = useState<WorkspaceLocationState>(() => readLocationState(router.history.location));
  const { pathname, rawSearch, search, notFound } = locationState;
  const locationHref = `${pathname}${rawSearch}`;
  const [navRevision, setNavRevision] = useState(0);
  const [restoreSelectionFocus, setRestoreSelectionFocus] = useState(false);

  const searchRef = useRef(search);
  const pathnameRef = useRef(pathname);
  const rawSearchRef = useRef(rawSearch);
  const notFoundRef = useRef(notFound);
  const navRevisionRef = useRef(navRevision);
  navRevisionRef.current = navRevision;
  /** The address a screen settles by dropping a parameter it has consumed; reaching it is not a new navigation. */
  const settledSearchRef = useRef<RouteTarget | undefined>(undefined);
  /** Origin list search waiting to be stamped onto `window.history.state` once TanStack commits the target route. */
  const pendingPeekOriginRef = useRef<(RouteTarget & { origin: string }) | null>(null);
  /** Re-entrancy guard preventing rapid double Escape/Close from popping past the register in async history engines. */
  const pendingBackTargetRef = useRef<string | undefined>(undefined);

  const view = parseView(search);
  const checkView = !notFound && isCheckView(view);
  const sessionView = notFound || isSessionView(view);
  const protectedView = notFound || isProtectedView(view);

  const hasProtectedScopeRef = useRef(hasProtectedScope);
  hasProtectedScopeRef.current = hasProtectedScope;
  const roleRef = useRef(role);
  roleRef.current = role;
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

  const stampPendingPeekOrigin = useCallback((committedPathname: string, committedSearch: string) => {
    const pending = pendingPeekOriginRef.current;
    if (pending === null || !matchesRouteTarget(pending, committedPathname, committedSearch)) return;
    if (matchesRouteTarget(pending, window.location.pathname, locationViewSearch(window.location))) {
      writePeekOrigin(pending.origin);
    }
  }, []);

  const commitSearch = useCallback((nextPathname: string, nextRawSearch: string, nextSearch: string, fromPopState: boolean) => {
    const prevNotFound = notFoundRef.current;
    const nextNotFound = isUnknownWorkspaceLocation(nextPathname, nextRawSearch);
    if (nextSearch === searchRef.current && prevNotFound === nextNotFound) {
      if (!samePathname(pathnameRef.current, nextPathname) || rawSearchRef.current !== nextRawSearch) {
        pathnameRef.current = nextPathname;
        rawSearchRef.current = nextRawSearch;
        pendingBackTargetRef.current = undefined;
        pendingPeekOriginRef.current = null;
        if (nextNotFound) {
          setLocationState({ pathname: nextPathname, rawSearch: nextRawSearch, search: nextSearch, notFound: true });
        }
      } else {
        stampPendingPeekOrigin(nextPathname, nextSearch);
      }
      return;
    }
    pendingBackTargetRef.current = undefined;
    if (matchesRouteTarget(pendingPeekOriginRef.current, nextPathname, nextSearch)) {
      stampPendingPeekOrigin(nextPathname, nextSearch);
    } else {
      pendingPeekOriginRef.current = null;
    }
    const settled = !prevNotFound && !nextNotFound && matchesRouteTarget(settledSearchRef.current, nextPathname, nextSearch);
    settledSearchRef.current = undefined;
    const currentPathname = pathnameRef.current;
    const currentSearch = searchRef.current;
    const currentView = parseView(currentSearch);
    const nextView = parseView(nextSearch);
    const prevScope = prevNotFound ? "not-found" : accessScope(currentSearch);
    const nextScope = nextNotFound ? "not-found" : accessScope(nextSearch);
    const currentInfo = listSearchWithoutPeek(currentSearch);
    const nextInfo = listSearchWithoutPeek(nextSearch);
    const requiresFindingsVerification = nextView === "findings" && roleRef.current === "tester";
    const sameListPeekTransition =
      fromPopState
      && !prevNotFound
      && !nextNotFound
      && currentInfo.hasPeek
      && !nextInfo.hasPeek
      && !requiresFindingsVerification
      && samePathname(currentPathname, nextPathname)
      && normalizedSearchKey(currentInfo.listSearch) === normalizedSearchKey(nextInfo.listSearch)
      && nextScope === prevScope;
    pathnameRef.current = nextPathname;
    rawSearchRef.current = nextRawSearch;
    searchRef.current = nextSearch;
    notFoundRef.current = nextNotFound;
    setLocationState({ pathname: nextPathname, rawSearch: nextRawSearch, search: nextSearch, notFound: nextNotFound });
    if (!hasProtectedScopeRef.current) {
      if (nextNotFound !== prevNotFound || nextView !== currentView) {
        onUnauthenticatedRef.current();
      }
      return;
    }
    if (nextScope !== prevScope) {
      onCrossBoundaryRef.current();
    } else if (settled || sameListPeekTransition || sameOpenEngagement(currentSearch, nextSearch)) {
      // The same view at a settled, same-list peek unwind, or same-engagement address: the session it verified still holds.
      return;
    }
    bumpNavRevision();
  }, [bumpNavRevision, stampPendingPeekOrigin]);

  useLayoutEffect(() => {
    stampPendingPeekOrigin(pathnameRef.current, search);
  }, [search, stampPendingPeekOrigin]);

  const visit = useCallback((href: string, replace: boolean) => {
    const prevPath = pathnameRef.current;
    const prevSearch = searchRef.current;
    const pending = pendingPeekOriginRef.current;
    const prevOrigin =
      readPeekOrigin()
      ?? (pending !== null && matchesRouteTarget(pending, prevPath, prevSearch) ? pending.origin : null);
    const targetUrl = new URL(href, window.location.origin);
    const targetSearch = viewSearchForLocation(targetUrl.pathname, targetUrl.search);
    const targetKey = normalizedSearchKey(targetSearch);
    const prevInfo = listSearchWithoutPeek(prevSearch);
    const targetInfo = listSearchWithoutPeek(targetSearch);

    if (samePathname(prevPath, targetUrl.pathname) && targetInfo.hasPeek) {
      if (
        !replace
        && !prevInfo.hasPeek
        && normalizedSearchKey(prevSearch) === normalizedSearchKey(targetInfo.listSearch)
      ) {
        // Store the exact prior list search so unwind settles cleanly on popstate.
        pendingPeekOriginRef.current = { pathname: targetUrl.pathname, key: targetKey, origin: prevSearch };
      } else if (
        replace
        && prevInfo.hasPeek
        && prevOrigin !== null
        && normalizedSearchKey(prevInfo.listSearch) === normalizedSearchKey(targetInfo.listSearch)
        && normalizedSearchKey(prevOrigin) === normalizedSearchKey(targetInfo.listSearch)
      ) {
        // Preserve the original list search across Next/Previous/row-switch replacements.
        pendingPeekOriginRef.current = { pathname: targetUrl.pathname, key: targetKey, origin: prevOrigin };
      } else {
        pendingPeekOriginRef.current = null;
      }
    } else {
      pendingPeekOriginRef.current = null;
    }
    pendingBackTargetRef.current = undefined;

    void router.navigate({ href, replace });
    router.history.flush();
    commitSearch(
      router.history.location.pathname,
      router.history.location.search,
      locationViewSearch(router.history.location),
      false,
    );
  }, [commitSearch, router]);

  const onNavigateSearch = useCallback((nextSearch: string, options?: NavigateSearchOptions) => {
    const normalized = nextSearch === "" || nextSearch.startsWith("?") ? nextSearch : `?${nextSearch}`;
    const canonical = canonicalViewSearch(normalized);
    const target = routeTargetForSearch(canonical);
    if (!notFoundRef.current && canonical === searchRef.current && samePathname(pathnameRef.current, target.pathname)) return;
    if (options?.unwindPeek) {
      if (pendingBackTargetRef.current === target.key) return;
      const pending = pendingPeekOriginRef.current;
      const origin =
        readPeekOrigin()
        ?? (pending !== null && matchesRouteTarget(pending, pathnameRef.current, searchRef.current)
          ? pending.origin
          : null);
      const canUnwind =
        origin !== null
        && normalizedSearchKey(origin) === target.key
        && window.history.length > 1;
      if (canUnwind) {
        if (options.settled !== false) settledSearchRef.current = routeTargetForSearch(origin);
        pendingBackTargetRef.current = target.key;
        router.history.back();
        return;
      }
      if (options.settled !== false) settledSearchRef.current = target;
      visit(hrefForViewSearch(normalized), true);
      return;
    }
    if (options?.settled) settledSearchRef.current = target;
    if (options?.back) {
      router.history.back();
      return;
    }
    visit(hrefForViewSearch(normalized), options?.replace === true);
  }, [router, visit]);

  useEffect(
    () => router.history.subscribe(() =>
      commitSearch(
        router.history.location.pathname,
        router.history.location.search,
        locationViewSearch(router.history.location),
        true,
      ),
    ),
    [commitSearch, router],
  );

  const navigate = useCallback((event: MouseEvent) => {
    const target = resolveInternalNavigationTarget(event, window.location.origin);
    if (!target) return;
    event.preventDefault();
    const currentHref = `${router.history.location.pathname}${router.history.location.search}`;
    const targetCanonical = canonicalViewSearch(target.search);
    if (!notFoundRef.current && target.href === currentHref && targetCanonical === searchRef.current) return;
    const targetUrl = new URL(target.href, window.location.origin);
    const currentInfo = listSearchWithoutPeek(searchRef.current);
    const targetInfo = listSearchWithoutPeek(targetCanonical);
    const sameListPeek =
      targetInfo.hasPeek
      && samePathname(pathnameRef.current, targetUrl.pathname)
      && normalizedSearchKey(currentInfo.listSearch) === normalizedSearchKey(targetInfo.listSearch)
      && accessScope(targetCanonical) === accessScope(searchRef.current);
    visit(target.href, sameListPeek && currentInfo.hasPeek);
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
    notFound,
    notFoundRef,
    locationHref,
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
