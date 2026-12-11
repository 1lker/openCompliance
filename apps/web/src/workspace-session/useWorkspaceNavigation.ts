import { useRouter, useRouterState } from "@tanstack/react-router";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent } from "react";
import type { CheckSummary, WorkspaceAccess } from "../api";
import { firstAllowedAuditsHref } from "../audits/AuditsShell";
import { isFocusedExceptionRoute } from "../evidence/exceptionRoute";
import { openCheckSearch } from "../evidence/route";
import { isEvidenceDocumentsRoute } from "../evidence-documents/route";
import { isEvidenceRequestsRoute } from "../evidence-register/route";
import { firstAllowedPrivacyHref } from "../privacy/PrivacyShell";
import {
  hrefForViewSearch,
  isLegacyViewSearch,
  isUnknownWorkspaceLocation,
  viewForPath,
  viewSearchForLocation,
} from "../routes/paths";
import { isScreenRouteLoaded } from "../routes/router";
import {
  captureCurrentScroll,
  clearScheduledScrollRestore,
  readHistoryEntryKey,
  scheduleScrollRestore,
} from "../routes/scrollRestoration";
import { firstAllowedSettingsHref } from "../settings/sections";
import type { ArrivalBackLinkData } from "../ui/layout/PageHostContext";
import {
  areaOfView,
  deriveOriginLabel,
  hasArrivalOriginState,
  isCrossAreaTransition,
  readArrivalOrigin,
  sameArrivalOrigin,
  scrubHistoryArrivalOrigin,
  writeArrivalOriginToHistory,
  type ArrivalOrigin,
  type NavAreaKey,
} from "../wayfinding/arrival";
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
  type NavigationClickEvent,
} from "./selectors";
import type { WorkspaceView } from "./types";

/**
 * Resolves a container rail view (`/settings`, `/privacy`, `/audits`) to the canonical child href
 * its `beforeLoad` redirect lands on for the signed-in member, so clicking the already-active
 * container link in the outer rail takes the fast-path and clears `arrivalOrigin` immediately.
 */
function resolveCanonicalRailHref(
  targetHref: string,
  targetView: WorkspaceView,
  access: WorkspaceAccess | undefined,
): string {
  if (!access) return targetHref;
  if (targetView === "settings") return firstAllowedSettingsHref(access) ?? targetHref;
  if (targetView === "privacy") return firstAllowedPrivacyHref(access) ?? targetHref;
  if (targetView === "audits") return firstAllowedAuditsHref(access) ?? targetHref;
  return targetHref;
}

/**
 * What a role's access decides about a location: its view, and for Evidence whether it is the checks or the
 * documents and exceptions, which only operators open. Crossing either one needs the session read again.
 */
export function accessScope(search: string): string {
  const view = parseView(search);
  return view === "evidence" && (isFocusedExceptionRoute(search) || isEvidenceDocumentsRoute(search) || isEvidenceRequestsRoute(search))
    ? "evidence-session"
    : view;
}

/** Staying inside the same open engagement (switching pinned items, sections, or follow-up threads) keeps its session verified. */
function sameOpenEngagement(currentSearch: string, nextSearch: string): boolean {
  if (parseView(currentSearch) !== "engagements" || parseView(nextSearch) !== "engagements") return false;
  const currentId = new URLSearchParams(currentSearch).get("engagement");
  const nextId = new URLSearchParams(nextSearch).get("engagement");
  return Boolean(currentId) && currentId === nextId;
}

/** Staying inside the same framework pack (switching ISO inner-sidebar sections or Applicability tab) keeps its session verified. */
function sameFrameworkPack(currentSearch: string, nextSearch: string): boolean {
  if (parseView(currentSearch) !== "frameworks" || parseView(nextSearch) !== "frameworks") return false;
  const currentPack = new URLSearchParams(currentSearch).get("pack");
  const nextPack = new URLSearchParams(nextSearch).get("pack");
  return Boolean(currentPack) && currentPack === nextPack;
}

/** True when a same-scope protected transition requires blocking session verification before mounting the target. */
function isSameScopeGatedTransition({
  prevNotFound,
  nextNotFound,
  currentPathname,
  nextPathname,
  currentSearch,
  nextSearch,
  fromPopState,
  settled,
  hasProtectedScope,
  role,
}: {
  prevNotFound: boolean;
  nextNotFound: boolean;
  currentPathname: string;
  nextPathname: string;
  currentSearch: string;
  nextSearch: string;
  fromPopState: boolean;
  settled: boolean;
  hasProtectedScope: boolean;
  role: WorkspaceAccess["role"] | undefined;
}): boolean {
  if (!hasProtectedScope) return false;
  const prevScope = prevNotFound ? "not-found" : accessScope(currentSearch);
  const nextScope = nextNotFound ? "not-found" : accessScope(nextSearch);
  if (nextScope !== prevScope) return false;
  if (settled) return false;
  const nextView = parseView(nextSearch);
  const currentInfo = listSearchWithoutPeek(currentSearch);
  const nextInfo = listSearchWithoutPeek(nextSearch);
  const requiresFindingsVerification = nextView === "findings" && role === "tester";
  const sameListPeekTransition =
    fromPopState
    && !prevNotFound
    && !nextNotFound
    && currentInfo.hasPeek
    && !nextInfo.hasPeek
    && !requiresFindingsVerification
    && samePathname(currentPathname, nextPathname)
    && normalizedSearchKey(currentInfo.listSearch) === normalizedSearchKey(nextInfo.listSearch);
  return !(
    sameListPeekTransition
    || sameOpenEngagement(currentSearch, nextSearch)
    || sameFrameworkPack(currentSearch, nextSearch)
  );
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
  /** Optional URL fragment (`#...`) to preserve across a programmatic redirect. */
  hash?: string;
};

export type WorkspaceNavigationSession = {
  sessionScope?: string;
  sessionResolved?: boolean;
};

type RouteTarget = { pathname: string; key: string };

type PendingArrivalAction =
  | {
      kind: "stamp";
      origin: ArrivalOrigin;
      targetArea: NavAreaKey;
      replace: boolean;
      fromEntryKey: string;
      fromHref: string;
    }
  | {
      kind: "clear";
      replace: boolean;
      fromEntryKey: string;
      fromHref: string;
    };

type VisitArrivalIntent =
  | { kind: "clear" }
  | { kind: "stamp"; origin: ArrivalOrigin; targetArea: NavAreaKey };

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

/** Reads the record heading title (`<Page type="record">`'s labelled `.oc-page-region`) for cross-area arrival back links. */
function readRecordOriginTitle(linkEl: Element | null | undefined): string | undefined {
  if (!linkEl || typeof document === "undefined") return undefined;
  const pageRegion =
    linkEl.closest(".oc-page-region[aria-labelledby]")
    ?? document.querySelector(".oc-page-region[aria-labelledby]");
  const ids = pageRegion?.getAttribute("aria-labelledby")?.trim();
  if (!ids) return undefined;
  const parts: string[] = [];
  for (const id of ids.split(/\s+/)) {
    const text = document.getElementById(id)?.textContent?.trim();
    if (text) parts.push(text);
  }
  const combined = parts.join(" ").replace(/\s+/g, " ").trim();
  return combined.length > 0 ? combined : undefined;
}

export function useWorkspaceNavigation(
  hasProtectedScope: boolean,
  onCrossBoundaryProtectedNav: (nextPathname: string, nextSearch: string, nextNotFound: boolean) => void,
  onSameScopeProtectedNav: () => void,
  onUnauthenticatedViewChange: () => void,
  canSkipSessionGate: (nextPathname: string, nextSearch: string, nextNotFound: boolean) => boolean,
  access?: WorkspaceAccess,
  session?: WorkspaceNavigationSession,
) {
  const sessionScope = session?.sessionScope;
  const sessionResolved = session?.sessionResolved ?? false;
  const router = useRouter();
  const [locationState, setLocationState] = useState<WorkspaceLocationState>(() => readLocationState(router.history.location));
  const [navRevision, setNavRevision] = useState(0);
  const [restoreSelectionFocus, setRestoreSelectionFocus] = useState(false);
  const [arrivalOrigin, setArrivalOrigin] = useState<ArrivalOrigin | null>(() => {
    if (typeof window === "undefined" || !sessionScope) return null;
    const stored = readArrivalOrigin(window.history.state, sessionScope);
    if (!stored) return null;
    const initial = readLocationState(router.history.location);
    if (initial.notFound || areaOfView(parseView(initial.search)) === stored.area) return null;
    return stored;
  });

  const searchRef = useRef(locationState.search);
  const pathnameRef = useRef(locationState.pathname);
  const rawSearchRef = useRef(locationState.rawSearch);
  const notFoundRef = useRef(locationState.notFound);
  const navRevisionRef = useRef(navRevision);
  navRevisionRef.current = navRevision;
  const arrivalOriginRef = useRef<ArrivalOrigin | null>(arrivalOrigin);
  arrivalOriginRef.current = arrivalOrigin;
  /** The address a screen settles by dropping a parameter it has consumed; reaching it is not a new navigation. */
  const settledSearchRef = useRef<RouteTarget | undefined>(undefined);
  /** Origin list search waiting to be stamped onto `window.history.state` once TanStack commits the target route. */
  const pendingPeekOriginRef = useRef<(RouteTarget & { origin: string }) | null>(null);
  /** Cross-area arrival metadata waiting to be stamped/cleared on `window.history.state` once TanStack commits. */
  const pendingArrivalRef = useRef<PendingArrivalAction | null>(null);
  /** Re-entrancy guard preventing rapid double Escape/Close from popping past the register in async history engines. */
  const pendingBackTargetRef = useRef<string | undefined>(undefined);
  /** Deferred commit waiting for TanStack Router's match resolution on an already-loaded, already-verified screen. */
  const pendingCommitRef = useRef<{ fromPopState: boolean; targetRouteId: string; navToken: number } | null>(null);
  const navTokenSeqRef = useRef(0);
  const activeVisitTokenRef = useRef<number | null>(null);
  const routerMatchedRouteId = useRouterState({
    select: (state) => state.matches[state.matches.length - 1]?.routeId ?? "",
  });
  const pendingCommit = pendingCommitRef.current;
  const effectiveLocationState =
    pendingCommit !== null && routerMatchedRouteId === pendingCommit.targetRouteId
      ? readLocationState({ pathname: router.state.location.pathname, search: router.state.location.searchStr })
      : locationState;
  const { pathname, rawSearch, search, notFound } = effectiveLocationState;
  const locationHref = `${pathname}${rawSearch}`;

  const view = parseView(search);
  const checkView = !notFound && isCheckView(view);
  const sessionView = notFound || isSessionView(view);
  const protectedView = notFound || isProtectedView(view);

  const hasProtectedScopeRef = useRef(hasProtectedScope);
  hasProtectedScopeRef.current = hasProtectedScope;
  const accessRef = useRef(access);
  accessRef.current = access;
  const sessionScopeRef = useRef(sessionScope);
  sessionScopeRef.current = sessionScope;
  const sessionResolvedRef = useRef(sessionResolved);
  sessionResolvedRef.current = sessionResolved;
  const prevSessionScopeRef = useRef<string | undefined>(sessionScope);
  const onCrossBoundaryRef = useRef(onCrossBoundaryProtectedNav);
  onCrossBoundaryRef.current = onCrossBoundaryProtectedNav;
  const onSameScopeProtectedRef = useRef(onSameScopeProtectedNav);
  onSameScopeProtectedRef.current = onSameScopeProtectedNav;
  const onUnauthenticatedRef = useRef(onUnauthenticatedViewChange);
  onUnauthenticatedRef.current = onUnauthenticatedViewChange;
  const canSkipSessionGateRef = useRef(canSkipSessionGate);
  canSkipSessionGateRef.current = canSkipSessionGate;

  const clearSelectionFocus = useCallback(() => setRestoreSelectionFocus(false), []);

  const updateArrivalOrigin = useCallback((next: ArrivalOrigin | null) => {
    arrivalOriginRef.current = next;
    setArrivalOrigin((current) => (sameArrivalOrigin(current, next) ? current : next));
  }, []);

  const clearArrival = useCallback(() => {
    pendingArrivalRef.current = null;
    clearScheduledScrollRestore();
    scrubHistoryArrivalOrigin();
    updateArrivalOrigin(null);
  }, [updateArrivalOrigin]);

  useEffect(() => {
    const prevScope = prevSessionScopeRef.current;
    prevSessionScopeRef.current = sessionScope;
    if (prevScope !== undefined && prevScope !== sessionScope) {
      clearArrival();
      return;
    }
    if (!sessionResolved) return;
    if (!sessionScope) {
      clearArrival();
      return;
    }
    if (typeof window === "undefined") return;
    const stored = readArrivalOrigin(window.history.state, sessionScope);
    if (stored && !notFoundRef.current && areaOfView(parseView(searchRef.current)) !== stored.area) {
      updateArrivalOrigin(stored);
    } else {
      if (hasArrivalOriginState(window.history.state)) {
        scrubHistoryArrivalOrigin();
      }
      updateArrivalOrigin(null);
    }
  }, [clearArrival, sessionResolved, sessionScope, updateArrivalOrigin]);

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

  const applyPendingArrival = useCallback((
    committedPathname: string,
    committedRawSearch: string,
    committedSearch: string,
    committedNotFound: boolean,
    resolved = false,
  ) => {
    const pending = pendingArrivalRef.current;
    if (pending === null || typeof window === "undefined") return;
    if (!samePathname(window.location.pathname, committedPathname) || window.location.search !== committedRawSearch) {
      return;
    }
    const currentEntryKey = readHistoryEntryKey({
      pathname: window.location.pathname,
      search: window.location.search,
      state: window.history.state,
    });
    const currentWindowHref = `${window.location.pathname}${window.location.search}`;
    const stillAtOriginEntry =
      !pending.replace
      && currentEntryKey === pending.fromEntryKey
      && currentWindowHref === pending.fromHref;

    if (pending.kind === "clear") {
      if (stillAtOriginEntry && !resolved) return;
      if (resolved) pendingArrivalRef.current = null;
      writeArrivalOriginToHistory(null);
      updateArrivalOrigin(null);
      return;
    }

    if (!sessionScopeRef.current || pending.origin.sessionScope !== sessionScopeRef.current) {
      pendingArrivalRef.current = null;
      clearScheduledScrollRestore();
      scrubHistoryArrivalOrigin();
      updateArrivalOrigin(null);
      return;
    }
    if (stillAtOriginEntry) {
      if (resolved) pendingArrivalRef.current = null;
      return;
    }
    if (committedNotFound) {
      pendingArrivalRef.current = null;
      writeArrivalOriginToHistory(null);
      updateArrivalOrigin(null);
      return;
    }
    const committedArea = areaOfView(parseView(committedSearch));
    if (committedArea !== pending.targetArea) {
      if (resolved) pendingArrivalRef.current = null;
      return;
    }
    if (resolved) pendingArrivalRef.current = null;
    writeArrivalOriginToHistory(pending.origin);
    updateArrivalOrigin(pending.origin);
  }, [updateArrivalOrigin]);

  const commitSearch = useCallback((nextPathname: string, nextRawSearch: string, nextSearch: string, fromPopState: boolean) => {
    const prevNotFound = notFoundRef.current;
    const nextNotFound = isUnknownWorkspaceLocation(nextPathname, nextRawSearch);
    if (nextSearch === searchRef.current && prevNotFound === nextNotFound) {
      if (!samePathname(pathnameRef.current, nextPathname) || rawSearchRef.current !== nextRawSearch) {
        pathnameRef.current = nextPathname;
        rawSearchRef.current = nextRawSearch;
        pendingBackTargetRef.current = undefined;
        pendingPeekOriginRef.current = null;
        setLocationState({ pathname: nextPathname, rawSearch: nextRawSearch, search: nextSearch, notFound: nextNotFound });
        applyPendingArrival(nextPathname, nextRawSearch, nextSearch, nextNotFound);
      } else {
        stampPendingPeekOrigin(nextPathname, nextSearch);
        applyPendingArrival(nextPathname, nextRawSearch, nextSearch, nextNotFound);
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
    const nextArea = areaOfView(nextView);

    if (fromPopState) {
      pendingArrivalRef.current = null;
      const currentScope = sessionScopeRef.current;
      const stateOrigin = nextNotFound || typeof window === "undefined" || !currentScope
        ? null
        : readArrivalOrigin(window.history.state, currentScope);
      const validOrigin = stateOrigin && nextArea !== stateOrigin.area ? stateOrigin : null;
      if (
        sessionResolvedRef.current
        && stateOrigin === null
        && typeof window !== "undefined"
        && hasArrivalOriginState(window.history.state)
      ) {
        scrubHistoryArrivalOrigin();
      }
      updateArrivalOrigin(validOrigin);
    } else if (pendingArrivalRef.current !== null) {
      const pending = pendingArrivalRef.current;
      if (pending.kind === "stamp" && (nextNotFound || nextArea !== pending.targetArea)) {
        pendingArrivalRef.current = null;
        updateArrivalOrigin(null);
      } else {
        applyPendingArrival(nextPathname, nextRawSearch, nextSearch, nextNotFound);
      }
    } else {
      const currentScope = sessionScopeRef.current;
      const stateOrigin = nextNotFound || typeof window === "undefined" || !currentScope
        ? null
        : readArrivalOrigin(window.history.state, currentScope);
      const validOrigin = stateOrigin && nextArea !== stateOrigin.area ? stateOrigin : null;
      if (
        sessionResolvedRef.current
        && stateOrigin === null
        && typeof window !== "undefined"
        && hasArrivalOriginState(window.history.state)
      ) {
        scrubHistoryArrivalOrigin();
      }
      updateArrivalOrigin(validOrigin);
    }

    const prevScope = prevNotFound ? "not-found" : accessScope(currentSearch);
    const nextScope = nextNotFound ? "not-found" : accessScope(nextSearch);
    const sameScopeGated = isSameScopeGatedTransition({
      prevNotFound,
      nextNotFound,
      currentPathname,
      nextPathname,
      currentSearch,
      nextSearch,
      fromPopState,
      settled,
      hasProtectedScope: hasProtectedScopeRef.current,
      role: accessRef.current?.role,
    });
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
      onCrossBoundaryRef.current(nextPathname, nextSearch, nextNotFound);
    } else if (!sameScopeGated) {
      // The same view at a settled, same-list peek unwind, same-engagement, or same-framework-pack address: the session it verified still holds.
      return;
    } else {
      onSameScopeProtectedRef.current();
    }
    bumpNavRevision();
  }, [applyPendingArrival, bumpNavRevision, stampPendingPeekOrigin, updateArrivalOrigin]);

  const scheduleCommit = useCallback((
    nextPathname: string,
    nextRawSearch: string,
    nextSearch: string,
    fromPopState: boolean,
    navToken: number,
  ) => {
    const prevNotFound = notFoundRef.current;
    const targetNotFound = isUnknownWorkspaceLocation(nextPathname, nextRawSearch);
    const settled = !prevNotFound && !targetNotFound && matchesRouteTarget(settledSearchRef.current, nextPathname, nextSearch);
    const sameScopeGated = isSameScopeGatedTransition({
      prevNotFound,
      nextNotFound: targetNotFound,
      currentPathname: pathnameRef.current,
      nextPathname,
      currentSearch: searchRef.current,
      nextSearch,
      fromPopState,
      settled,
      hasProtectedScope: hasProtectedScopeRef.current,
      role: accessRef.current?.role,
    });
    const targetView = targetNotFound || isLegacyViewSearch(nextRawSearch) ? undefined : viewForPath(nextPathname);
    const [, , foundRoute] = router.getMatchedRoutes(nextPathname);
    const targetRouteId = foundRoute?.id;
    const currentRouteId = router.state.matches[router.state.matches.length - 1]?.routeId ?? "";
    const canAwaitRouteMatch =
      !sameScopeGated
      && targetView !== undefined
      && targetView !== "settings"
      && targetView !== "privacy"
      && targetView !== "audits"
      && targetRouteId !== undefined
      && isScreenRouteLoaded(targetRouteId)
      && canSkipSessionGateRef.current(nextPathname, nextSearch, targetNotFound)
      && currentRouteId !== targetRouteId;
    if (canAwaitRouteMatch) {
      pendingCommitRef.current = { fromPopState, targetRouteId, navToken };
      return;
    }
    pendingCommitRef.current = null;
    commitSearch(nextPathname, nextRawSearch, nextSearch, fromPopState);
  }, [commitSearch, router]);

  useLayoutEffect(() => {
    const pending = pendingCommitRef.current;
    if (pending !== null && routerMatchedRouteId === pending.targetRouteId) {
      pendingCommitRef.current = null;
      const loc = router.state.location;
      commitSearch(loc.pathname, loc.searchStr, locationViewSearch({ pathname: loc.pathname, search: loc.searchStr }), pending.fromPopState);
    }
    stampPendingPeekOrigin(pathnameRef.current, search);
    applyPendingArrival(pathnameRef.current, rawSearchRef.current, search, notFoundRef.current);
  }, [applyPendingArrival, commitSearch, pathname, rawSearch, router, routerMatchedRouteId, search, stampPendingPeekOrigin]);

  const visit = useCallback((href: string, replace: boolean, arrivalIntent?: VisitArrivalIntent) => {
    const prevPath = pathnameRef.current;
    const prevRawSearch = rawSearchRef.current;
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

    const fromEntryKey = readHistoryEntryKey(router.history.location);
    const fromHref = `${prevPath}${prevRawSearch}`;
    const currentView = parseView(prevSearch);
    const targetView = parseView(targetSearch);
    const currentArea = areaOfView(currentView);
    const targetArea = areaOfView(targetView);
    const currentScope = sessionScopeRef.current;
    const existingArrival =
      (arrivalOriginRef.current && currentScope && arrivalOriginRef.current.sessionScope === currentScope
        ? arrivalOriginRef.current
        : null)
      ?? (typeof window !== "undefined" && currentScope
        ? readArrivalOrigin(window.history.state, currentScope)
        : null);

    if (arrivalIntent?.kind === "clear") {
      pendingArrivalRef.current = { kind: "clear", replace, fromEntryKey, fromHref };
    } else if (arrivalIntent?.kind === "stamp") {
      pendingArrivalRef.current = {
        kind: "stamp",
        origin: arrivalIntent.origin,
        targetArea: arrivalIntent.targetArea,
        replace,
        fromEntryKey,
        fromHref,
      };
    } else if (existingArrival !== null) {
      if (targetArea === existingArrival.area) {
        pendingArrivalRef.current = { kind: "clear", replace, fromEntryKey, fromHref };
      } else if (targetArea === currentArea) {
        const nextArrival: ArrivalOrigin = replace
          ? existingArrival
          : { ...existingArrival, depth: existingArrival.depth + 1 };
        pendingArrivalRef.current = {
          kind: "stamp",
          origin: nextArrival,
          targetArea,
          replace,
          fromEntryKey,
          fromHref,
        };
      } else {
        pendingArrivalRef.current = { kind: "clear", replace, fromEntryKey, fromHref };
      }
    } else {
      pendingArrivalRef.current = null;
    }

    pendingBackTargetRef.current = undefined;

    const navToken = ++navTokenSeqRef.current;
    activeVisitTokenRef.current = navToken;
    void router.navigate({ href, replace }).finally(() => {
      const pendingCommit = pendingCommitRef.current;
      if (pendingCommit === null || pendingCommit.navToken !== navToken) return;
      pendingCommitRef.current = null;
      const loc = router.history.location;
      commitSearch(loc.pathname, loc.search, locationViewSearch(loc), pendingCommit.fromPopState);
    });
    router.history.flush();
    activeVisitTokenRef.current = null;
    scheduleCommit(
      router.history.location.pathname,
      router.history.location.search,
      locationViewSearch(router.history.location),
      false,
      navToken,
    );
  }, [commitSearch, router, scheduleCommit]);

  const onNavigateSearch = useCallback((nextSearch: string, options?: NavigateSearchOptions) => {
    const normalized = nextSearch === "" || nextSearch.startsWith("?") ? nextSearch : `?${nextSearch}`;
    const canonical = canonicalViewSearch(normalized);
    const target = routeTargetForSearch(canonical);
    const normalizedHash = options?.hash
      ? (options.hash.startsWith("#") ? options.hash : `#${options.hash}`)
      : "";
    const hashUnchanged = normalizedHash === ""
      || (typeof window !== "undefined" && window.location.hash === normalizedHash);
    if (
      !notFoundRef.current
      && canonical === searchRef.current
      && samePathname(pathnameRef.current, target.pathname)
      && hashUnchanged
    ) {
      return;
    }
    const targetHref = `${hrefForViewSearch(normalized)}${normalizedHash}`;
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
      visit(targetHref, true);
      return;
    }
    if (options?.settled) settledSearchRef.current = target;
    if (options?.back) {
      router.history.back();
      return;
    }
    visit(targetHref, options?.replace === true);
  }, [router, visit]);

  useEffect(
    () => router.history.subscribe(({ location, action }) => {
      const isTraversal = action.type !== "PUSH" && action.type !== "REPLACE";
      const navToken = !isTraversal && activeVisitTokenRef.current !== null
        ? activeVisitTokenRef.current
        : ++navTokenSeqRef.current;
      scheduleCommit(
        location.pathname,
        location.search,
        locationViewSearch(location),
        isTraversal,
        navToken,
      );
    }),
    [router, scheduleCommit],
  );

  useEffect(
    () => router.subscribe("onResolved", () => {
      const loc = router.history.location;
      const resolvedSearch = locationViewSearch(loc);
      const resolvedNotFound = isUnknownWorkspaceLocation(loc.pathname, loc.search);
      const pendingCommit = pendingCommitRef.current;
      if (pendingCommit !== null) {
        const matchedRouteId = router.state.matches[router.state.matches.length - 1]?.routeId ?? "";
        if (matchedRouteId === pendingCommit.targetRouteId) {
          pendingCommitRef.current = null;
          commitSearch(loc.pathname, loc.search, resolvedSearch, pendingCommit.fromPopState);
        }
      }
      stampPendingPeekOrigin(loc.pathname, resolvedSearch);
      applyPendingArrival(loc.pathname, loc.search, resolvedSearch, resolvedNotFound, true);
    }),
    [applyPendingArrival, commitSearch, router, stampPendingPeekOrigin],
  );

  const navigate = useCallback((event: NavigationClickEvent) => {
    const target = resolveInternalNavigationTarget(event, window.location.origin);
    if (!target) return;
    event.preventDefault();
    const isRailClick = target.link.closest('[data-oc-nav="rail"]') !== null;
    const currentHref = `${router.history.location.pathname}${router.history.location.search}`;
    const targetCanonical = canonicalViewSearch(target.search);
    const targetView = parseView(targetCanonical);
    const resolvedTargetHref = isRailClick
      ? resolveCanonicalRailHref(target.href, targetView, accessRef.current)
      : target.href;
    const resolvedTargetUrl = new URL(resolvedTargetHref, window.location.origin);
    const resolvedTargetCanonical =
      resolvedTargetHref === target.href
        ? targetCanonical
        : canonicalViewSearch(viewSearchForLocation(resolvedTargetUrl.pathname, resolvedTargetUrl.search));
    const matchesCurrentLocation =
      samePathname(resolvedTargetUrl.pathname, router.history.location.pathname)
      && resolvedTargetUrl.search === router.history.location.search
      && resolvedTargetCanonical === searchRef.current;
    if (!notFoundRef.current && matchesCurrentLocation) {
      if (isRailClick && (arrivalOriginRef.current !== null || hasArrivalOriginState(window.history.state))) {
        clearArrival();
      }
      return;
    }
    const targetUrl = new URL(target.href, window.location.origin);
    const currentInfo = listSearchWithoutPeek(searchRef.current);
    const targetInfo = listSearchWithoutPeek(targetCanonical);
    const sameListPeek =
      targetInfo.hasPeek
      && samePathname(pathnameRef.current, targetUrl.pathname)
      && normalizedSearchKey(currentInfo.listSearch) === normalizedSearchKey(targetInfo.listSearch)
      && accessScope(targetCanonical) === accessScope(searchRef.current);
    const replace = sameListPeek && currentInfo.hasPeek;

    const currentView = parseView(searchRef.current);
    const currentScope = sessionScopeRef.current;
    const existingArrival =
      (arrivalOriginRef.current && currentScope && arrivalOriginRef.current.sessionScope === currentScope
        ? arrivalOriginRef.current
        : null)
      ?? (typeof window !== "undefined" && currentScope
        ? readArrivalOrigin(window.history.state, currentScope)
        : null);

    let arrivalIntent: VisitArrivalIntent | undefined;
    if (isRailClick) {
      arrivalIntent = { kind: "clear" };
    } else if (existingArrival !== null && areaOfView(targetView) === existingArrival.area) {
      arrivalIntent = { kind: "clear" };
    } else if (!notFoundRef.current && currentScope && isCrossAreaTransition(currentView, targetView)) {
      const explicitOrigin = target.link.closest("[data-oc-origin]")?.getAttribute("data-oc-origin")?.trim();
      const baseLabel = deriveOriginLabel(target.link, currentView, accessRef.current);
      const recordTitle = !explicitOrigin && currentView !== "overview"
        ? readRecordOriginTitle(target.link)
        : undefined;
      const lastSegment = baseLabel.split(" · ").at(-1) ?? baseLabel;
      const label = recordTitle
        && recordTitle.toLowerCase() !== baseLabel.toLowerCase()
        && recordTitle.toLowerCase() !== lastSegment.toLowerCase()
        ? `${baseLabel} · ${recordTitle}`
        : baseLabel;
      const origin: ArrivalOrigin = {
        label,
        href: currentHref,
        area: areaOfView(currentView),
        sessionScope: currentScope,
        scroll: captureCurrentScroll(),
        depth: 1,
      };
      arrivalIntent = {
        kind: "stamp",
        origin,
        targetArea: areaOfView(targetView),
      };
    }

    visit(target.href, replace, arrivalIntent);
  }, [clearArrival, router, visit]);

  const arrivalBack = useMemo<ArrivalBackLinkData | undefined>(() => {
    if (!arrivalOrigin || notFound || !sessionScope || arrivalOrigin.sessionScope !== sessionScope) {
      return undefined;
    }
    if (areaOfView(view) === arrivalOrigin.area) return undefined;
    return {
      label: arrivalOrigin.label,
      href: arrivalOrigin.href,
      onNavigateBack: (event: ReactMouseEvent) => {
        if (
          event.defaultPrevented
          || event.button !== 0
          || event.metaKey
          || event.ctrlKey
          || event.shiftKey
          || event.altKey
        ) {
          return;
        }
        event.preventDefault();
        event.stopPropagation();
        if (!sessionScopeRef.current || arrivalOrigin.sessionScope !== sessionScopeRef.current) {
          clearArrival();
          return;
        }
        scheduleScrollRestore(arrivalOrigin.href, arrivalOrigin.scroll);
        if (arrivalOrigin.depth === 1 && window.history.length > 1) {
          router.history.back();
          return;
        }
        visit(arrivalOrigin.href, false, { kind: "clear" });
      },
    };
  }, [arrivalOrigin, clearArrival, notFound, router, sessionScope, view, visit]);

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
    pathname,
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
    arrivalOrigin,
    arrivalBack,
    clearArrival,
    navigate,
    onNavigateSearch,
    selectCheck,
  };
}
