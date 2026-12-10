import { isRecord } from "../shared/decoders";
import type { WorkspaceView } from "../workspace-session/types";
import { viewForPath } from "./paths";

export type HistoryLocationLike = {
  pathname: string;
  search: string;
  hash: string;
  state?: unknown;
};

export type ScrollRestorationRouter = {
  history: {
    location: HistoryLocationLike;
    subscribe: (
      cb: (event: {
        location: HistoryLocationLike;
        action: { type: string };
      }) => void,
    ) => () => void;
  };
  subscribe: (
    eventType: "onBeforeNavigate" | "onResolved",
    fn: () => void,
  ) => () => void;
};

export type SavedScrollPosition = {
  shellTop: number;
  shellLeft: number;
  pageTop: number;
  pageLeft: number;
  windowX: number;
  windowY: number;
};

export type WorkspaceScrollContainers = {
  /** AppShell's `<LayoutContent role="main">` — owns vertical scroll below 640 px and on non-fill screens. */
  shell: HTMLElement | null;
  /** Active `Page` / `SplitView` vertical scroll container inside `main` — owns vertical scroll at >= 640 px. */
  page: HTMLElement | null;
};

const ZERO_SCROLL: SavedScrollPosition = {
  shellTop: 0,
  shellLeft: 0,
  pageTop: 0,
  pageLeft: 0,
  windowX: 0,
  windowY: 0,
};

const MAX_SAVED_ENTRIES = 200;
const SESSION_TRANSFER_KEY = "open-compliance.scroll-restoration.v1";
const RESTORE_TIMEOUT_MS = 4000;
const SCHEDULED_RESTORE_TTL_MS = 5000;
const SCHEDULED_BASE_ORIGIN = "https://open-compliance.invalid";
const ROUTE_RESOLVE_FALLBACK_MS = 150;
const SHRUNK_SETTLE_MS = 250;
const IDLE_EMPTY_SETTLE_MS = 1200;
const SCROLL_EPSILON_PX = 1;

const USER_SCROLL_KEYS = new Set([
  "ArrowUp",
  "ArrowDown",
  "PageUp",
  "PageDown",
  "Home",
  "End",
  " ",
]);

/**
 * Query parameters that switch the full-page surface under the same pathname (list <-> record page
 * or distinct top-level section), so forward navigation resets scroll and Back restores it.
 * Same-list peeks (`peek`, `entry`, `document`, `finding`, `connector`), tabs, filters, sorts,
 * pagination and split-pane item selections keep the same surface key and leave scroll untouched.
 */
const SURFACE_KEYS_BY_VIEW: Partial<Record<WorkspaceView, readonly string[]>> = {
  tests: ["rule", "custom"],
  controls: ["control", "request"],
  frameworks: ["pack", "section", "tab", "statement"],
  evidence: ["section", "exception"],
  engagements: ["engagement", "section"],
  findings: ["finding"],
  "risk-register": ["risk"],
  "applicability-statements": ["statement"],
  policies: ["policy"],
  vendors: ["vendor"],
  "data-subject-requests": ["request"],
  "internal-audits": ["audit", "review", "nonconformity"],
  "assigned-policies": ["assignment"],
  migrations: ["import", "new"],
};

function trimTrailingSlash(pathname: string): string {
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
}

/**
 * Derives a stable per-history-entry key solely from TanStack Router's own history state fields
 * (`__TSR_key`, `key`, `__TSR_index`) without writing anything to `history.state` or storage.
 */
export function readHistoryEntryKey(location: Pick<HistoryLocationLike, "pathname" | "search" | "state">): string {
  const { state } = location;
  if (isRecord(state)) {
    if (typeof state.__TSR_key === "string" && state.__TSR_key.length > 0) {
      return `tsr:${state.__TSR_key}`;
    }
    if (typeof state.key === "string" && state.key.length > 0) {
      return `key:${state.key}`;
    }
    if (typeof state.__TSR_index === "number" && Number.isFinite(state.__TSR_index)) {
      return `idx:${state.__TSR_index}:${trimTrailingSlash(location.pathname)}${location.search}`;
    }
  }
  return `loc:${trimTrailingSlash(location.pathname)}${location.search}`;
}

/**
 * Identifies the full-page surface for a location. Two locations with different surface keys
 * represent distinct screens (or list vs full record page); two locations with the same surface
 * key stay on the same mounted page (e.g. opening/closing a peek, changing filters, or tabs).
 */
export function surfaceKey(pathname: string, search: string): string {
  const normalizedPath = trimTrailingSlash(pathname);
  const view = viewForPath(normalizedPath);
  const surfaceParams = view ? SURFACE_KEYS_BY_VIEW[view] : undefined;
  if (!surfaceParams || !search) return normalizedPath;
  const params = new URLSearchParams(search);
  const parts: string[] = [];
  for (const key of surfaceParams) {
    const value = params.get(key);
    if (value) parts.push(`${key}=${value}`);
  }
  return parts.length > 0 ? `${normalizedPath}|${parts.join("&")}` : normalizedPath;
}

/** Finds the active shell (`role="main"`) and page (`Page`/`SplitView`) scroll containers. */
export function findWorkspaceScrollContainers(root: ParentNode = document): WorkspaceScrollContainers {
  const shell = root.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
  if (!shell) return { shell: null, page: null };
  let page: HTMLElement | null = null;
  for (const candidate of shell.querySelectorAll<HTMLElement>('[data-oc-page-scroller="true"], .astryx-layout-content')) {
    if (candidate.closest('dialog, [role="dialog"], [role="alertdialog"]')) continue;
    page = candidate;
    break;
  }
  return { shell, page };
}

function captureScrollSnapshot(): SavedScrollPosition {
  const { shell, page } = findWorkspaceScrollContainers();
  return {
    shellTop: shell?.scrollTop ?? 0,
    shellLeft: shell?.scrollLeft ?? 0,
    pageTop: page?.scrollTop ?? 0,
    pageLeft: page?.scrollLeft ?? 0,
    windowX: window.scrollX,
    windowY: window.scrollY,
  };
}

/** Captures the active shell, page, and window scroll offsets for restoration on arrival back. */
export function captureCurrentScroll(): SavedScrollPosition {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return { ...ZERO_SCROLL };
  }
  return captureScrollSnapshot();
}

type ScheduledScrollRestore = {
  pathname: string;
  queryKey: string;
  scroll: SavedScrollPosition;
  scheduledAt: number;
};

let pendingScheduledRestore: ScheduledScrollRestore | null = null;

function canonicalQueryKey(search: string): string {
  if (!search) return "";
  const params = new URLSearchParams(search);
  const entries = [...params.entries()].sort((a, b) => {
    if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
    if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
    return 0;
  });
  return new URLSearchParams(entries).toString();
}

function parseScheduledTarget(targetHref: string): { pathname: string; queryKey: string } | null {
  try {
    const origin = typeof window !== "undefined" ? window.location.origin : SCHEDULED_BASE_ORIGIN;
    const url = new URL(targetHref, origin);
    return {
      pathname: trimTrailingSlash(url.pathname),
      queryKey: canonicalQueryKey(url.search),
    };
  } catch {
    return null;
  }
}

/**
 * Schedules a one-shot scroll restore for the next arriving navigation matching `targetHref`,
 * covering both post-reload `history.back()` (when in-memory `savedPositions` is empty) and
 * direct navigation back to `origin.href` when `depth > 1`.
 */
export function scheduleScrollRestore(targetHref: string, scroll: SavedScrollPosition): void {
  const parsed = parseScheduledTarget(targetHref);
  if (!parsed) {
    pendingScheduledRestore = null;
    return;
  }
  pendingScheduledRestore = {
    pathname: parsed.pathname,
    queryKey: parsed.queryKey,
    scroll: { ...scroll },
    scheduledAt: Date.now(),
  };
}

/** Cancels any scheduled scroll restore (e.g. when clearing session-scoped arrival state). */
export function clearScheduledScrollRestore(): void {
  pendingScheduledRestore = null;
}

function consumeScheduledScrollRestore(
  location: Pick<HistoryLocationLike, "pathname" | "search">,
): SavedScrollPosition | null {
  const scheduled = pendingScheduledRestore;
  if (!scheduled) return null;
  pendingScheduledRestore = null;
  if (Date.now() - scheduled.scheduledAt > SCHEDULED_RESTORE_TTL_MS) return null;
  if (
    trimTrailingSlash(location.pathname) === scheduled.pathname
    && canonicalQueryKey(location.search) === scheduled.queryKey
  ) {
    return scheduled.scroll;
  }
  return null;
}

function scrollElementTo(element: HTMLElement, top: number, left: number): void {
  if (Math.abs(element.scrollTop - top) <= 0.5 && Math.abs(element.scrollLeft - left) <= 0.5) return;
  if (typeof element.scrollTo === "function") {
    element.scrollTo({ top, left, behavior: "instant" });
  } else {
    element.scrollTop = top;
    element.scrollLeft = left;
  }
}

function scrollWindowTo(left: number, top: number): void {
  if (Math.abs(window.scrollY - top) <= 0.5 && Math.abs(window.scrollX - left) <= 0.5) return;
  window.scrollTo({ top, left, behavior: "instant" });
}

function applyScrollSnapshot(snapshot: SavedScrollPosition): WorkspaceScrollContainers {
  const containers = findWorkspaceScrollContainers();
  if (containers.shell) scrollElementTo(containers.shell, snapshot.shellTop, snapshot.shellLeft);
  if (containers.page) scrollElementTo(containers.page, snapshot.pageTop, snapshot.pageLeft);
  scrollWindowTo(snapshot.windowX, snapshot.windowY);
  return containers;
}

function hasNonZeroScroll(snapshot: SavedScrollPosition): boolean {
  return (
    snapshot.shellTop > SCROLL_EPSILON_PX
    || snapshot.shellLeft > SCROLL_EPSILON_PX
    || snapshot.pageTop > SCROLL_EPSILON_PX
    || snapshot.pageLeft > SCROLL_EPSILON_PX
    || snapshot.windowX > SCROLL_EPSILON_PX
    || snapshot.windowY > SCROLL_EPSILON_PX
  );
}

function maxScrollTop(element: HTMLElement | null): number {
  if (!element) return 0;
  return Math.max(0, element.scrollHeight - element.clientHeight);
}

function isTargetReached(snapshot: SavedScrollPosition, containers: WorkspaceScrollContainers): boolean {
  const shellOk = snapshot.shellTop <= SCROLL_EPSILON_PX
    || (containers.shell !== null && Math.abs(containers.shell.scrollTop - snapshot.shellTop) <= SCROLL_EPSILON_PX);
  const pageOk = snapshot.pageTop <= SCROLL_EPSILON_PX
    || (containers.page !== null && Math.abs(containers.page.scrollTop - snapshot.pageTop) <= SCROLL_EPSILON_PX);
  const windowOk = snapshot.windowY <= SCROLL_EPSILON_PX
    || Math.abs(window.scrollY - snapshot.windowY) <= SCROLL_EPSILON_PX;
  return shellOk && pageOk && windowOk;
}

function scrollToHashTarget(hash: string): boolean {
  if (!hash || hash.length <= 1) return false;
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  let id = raw;
  try {
    id = decodeURIComponent(raw);
  } catch {
    // Keep raw fragment if percent-decoding fails.
  }
  if (!id) return false;
  const target = document.getElementById(id);
  if (!target) return false;
  target.scrollIntoView({ behavior: "instant", block: "start" });
  return true;
}

function indexFallbackKey(location: Pick<HistoryLocationLike, "pathname" | "search" | "state">): string | null {
  const { state } = location;
  if (isRecord(state) && typeof state.__TSR_index === "number" && Number.isFinite(state.__TSR_index)) {
    return `idx:${state.__TSR_index}:${trimTrailingSlash(location.pathname)}${location.search}`;
  }
  return null;
}

function browserLocationLike(): HistoryLocationLike {
  return {
    pathname: window.location.pathname,
    search: window.location.search,
    hash: window.location.hash,
    state: window.history.state,
  };
}

function isSavedScrollPosition(value: unknown): value is SavedScrollPosition {
  return (
    isRecord(value)
    && typeof value.shellTop === "number" && Number.isFinite(value.shellTop)
    && typeof value.shellLeft === "number" && Number.isFinite(value.shellLeft)
    && typeof value.pageTop === "number" && Number.isFinite(value.pageTop)
    && typeof value.pageLeft === "number" && Number.isFinite(value.pageLeft)
    && typeof value.windowX === "number" && Number.isFinite(value.windowX)
    && typeof value.windowY === "number" && Number.isFinite(value.windowY)
  );
}

function clearSessionTransfer(): void {
  try {
    window.sessionStorage.removeItem(SESSION_TRANSFER_KEY);
  } catch {
    // Storage unavailable (e.g. restricted browsing context).
  }
}

function consumeSessionTransfer(): [string, SavedScrollPosition][] {
  try {
    const raw = window.sessionStorage.getItem(SESSION_TRANSFER_KEY);
    if (raw === null) return [];
    window.sessionStorage.removeItem(SESSION_TRANSFER_KEY);
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const entries: [string, SavedScrollPosition][] = [];
    for (const item of parsed) {
      if (Array.isArray(item) && item.length === 2) {
        const key: unknown = item[0];
        const value: unknown = item[1];
        if (typeof key === "string" && isSavedScrollPosition(value)) {
          entries.push([key, value]);
        }
      }
    }
    return entries;
  } catch {
    clearSessionTransfer();
    return [];
  }
}

function writeSessionTransfer(entries: Map<string, SavedScrollPosition>): void {
  const nonZero: [string, SavedScrollPosition][] = [];
  for (const [key, position] of entries) {
    if (hasNonZeroScroll(position)) nonZero.push([key, position]);
  }
  if (nonZero.length === 0) return;
  try {
    window.sessionStorage.setItem(SESSION_TRANSFER_KEY, JSON.stringify(nonZero));
  } catch {
    // Ignore quota or storage-access errors; SPA restoration remains unaffected.
  }
}

function isBackForwardDocumentLoad(): boolean {
  try {
    const navEntries = window.performance?.getEntriesByType?.("navigation");
    const first = navEntries?.[0] as PerformanceNavigationTiming | undefined;
    return first?.type === "back_forward";
  } catch {
    return false;
  }
}

type PendingTask = {
  kind: "reset" | "restore";
  cancel: () => void;
  onResolved: () => void;
};

/**
 * Installs per-history-entry scroll reset (on forward screen navigation) and scroll restoration
 * (on Browser Back/Forward) for the workspace shell's inner scroll containers (`AppShell` main and
 * `Page` / `SplitView` `LayoutContent`), surviving async session/data loading and skeleton swaps.
 *
 * Uses an in-memory map keyed by TanStack Router's history entry key, leaving `sessionStorage`,
 * `localStorage`, and `window.history.state` untouched.
 */
export function installWorkspaceScrollRestoration(router: ScrollRestorationRouter): () => void {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return () => undefined;
  }

  let previousScrollRestoration: ScrollRestoration | undefined;
  if ("scrollRestoration" in window.history) {
    previousScrollRestoration = window.history.scrollRestoration;
    window.history.scrollRestoration = "manual";
  }

  const savedPositions = new Map<string, SavedScrollPosition>();
  let activeEntryKey = readHistoryEntryKey(router.history.location);
  let activeSurface = surfaceKey(router.history.location.pathname, router.history.location.search);
  let pendingTask: PendingTask | null = null;

  const setSaved = (key: string, position: SavedScrollPosition) => {
    if (savedPositions.has(key)) savedPositions.delete(key);
    savedPositions.set(key, position);
    if (savedPositions.size > MAX_SAVED_ENTRIES) {
      const oldest = savedPositions.keys().next().value;
      if (oldest !== undefined) savedPositions.delete(oldest);
    }
  };

  // Hydrate any entries handed off across a full-document navigation and clear storage immediately
  // so `sessionStorage` stays empty throughout normal page execution.
  for (const [key, position] of consumeSessionTransfer()) {
    setSaved(key, position);
  }

  const cancelPending = () => {
    if (!pendingTask) return;
    const task = pendingTask;
    pendingTask = null;
    task.cancel();
  };

  const saveActiveScroll = () => {
    if (pendingTask?.kind === "restore") return;
    setSaved(activeEntryKey, captureScrollSnapshot());
  };

  const startResetToTop = (hash: string) => {
    cancelPending();
    if (!scrollToHashTarget(hash)) {
      applyScrollSnapshot(ZERO_SCROLL);
    }
    let cancelled = false;
    let rafId: number | null = window.requestAnimationFrame(() => {
      rafId = null;
      if (cancelled) return;
      if (!scrollToHashTarget(hash)) {
        applyScrollSnapshot(ZERO_SCROLL);
      }
      if (pendingTask === task) {
        pendingTask = null;
      }
    });
    const task: PendingTask = {
      kind: "reset",
      cancel: () => {
        cancelled = true;
        if (rafId !== null) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
        }
      },
      onResolved: () => {
        if (cancelled) return;
        if (!scrollToHashTarget(hash)) {
          applyScrollSnapshot(ZERO_SCROLL);
        }
        if (rafId === null && pendingTask === task) {
          pendingTask = null;
        }
      },
    };
    pendingTask = task;
  };

  const startRestore = (target: SavedScrollPosition) => {
    cancelPending();
    if (!hasNonZeroScroll(target)) {
      startResetToTop("");
      return;
    }

    let cancelled = false;
    let routeResolved = false;
    let rafId: number | null = null;
    let confirmRafId: number | null = null;
    let settleTimer: ReturnType<typeof setTimeout> | null = null;
    const observedResizeElements = new Set<Element>();
    const outgoingPage = findWorkspaceScrollContainers().page;
    const startedAt = Date.now();

    const clearSettleTimer = () => {
      if (settleTimer !== null) {
        clearTimeout(settleTimer);
        settleTimer = null;
      }
    };

    const clearFrames = () => {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      if (confirmRafId !== null) {
        window.cancelAnimationFrame(confirmRafId);
        confirmRafId = null;
      }
    };

    const mutationObserver = typeof MutationObserver !== "undefined"
      ? new MutationObserver(() => scheduleAttempt())
      : null;

    const resizeObserver = typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(() => scheduleAttempt())
      : null;

    let observedMutationRoot: Node | null = null;

    const syncObservers = (containers: WorkspaceScrollContainers) => {
      const nextMutationRoot: Node | null = containers.shell ?? document.body ?? document.documentElement;
      if (mutationObserver && nextMutationRoot && nextMutationRoot !== observedMutationRoot) {
        mutationObserver.disconnect();
        mutationObserver.observe(nextMutationRoot, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["aria-busy"],
        });
        observedMutationRoot = nextMutationRoot;
      }

      if (resizeObserver) {
        const wanted = new Set<Element>();
        if (containers.shell) {
          wanted.add(containers.shell);
          if (containers.shell.firstElementChild) wanted.add(containers.shell.firstElementChild);
        }
        if (containers.page) {
          wanted.add(containers.page);
          for (const child of containers.page.children) {
            wanted.add(child);
          }
        }
        for (const existing of observedResizeElements) {
          if (!wanted.has(existing)) {
            resizeObserver.unobserve(existing);
            observedResizeElements.delete(existing);
          }
        }
        for (const element of wanted) {
          if (!observedResizeElements.has(element)) {
            resizeObserver.observe(element);
            observedResizeElements.add(element);
          }
        }
      }
    };

    const finish = () => {
      if (cancelled) return;
      cancelled = true;
      clearFrames();
      clearSettleTimer();
      clearTimeout(timeoutTimer);
      clearTimeout(resolveFallbackTimer);
      mutationObserver?.disconnect();
      resizeObserver?.disconnect();
      observedResizeElements.clear();
      if (pendingTask === task) {
        pendingTask = null;
      }
    };

    const attemptRestore = () => {
      rafId = null;
      if (cancelled) return;
      const containers = findWorkspaceScrollContainers();
      syncObservers(containers);
      const isBusy = containers.shell === null || containers.shell.querySelector('[aria-busy="true"]') !== null;
      const elapsed = Date.now() - startedAt;
      const routeCommitted = (routeResolved && (outgoingPage === null || containers.page !== outgoingPage))
        || elapsed >= ROUTE_RESOLVE_FALLBACK_MS;

      // Apply target only once the destination route has started committing so we do not jump the outgoing DOM.
      if (routeCommitted || isBusy) {
        applyScrollSnapshot(target);
      }

      const reached = isTargetReached(target, containers);
      if (routeCommitted && !isBusy && reached) {
        clearSettleTimer();
        if (confirmRafId === null) {
          confirmRafId = window.requestAnimationFrame(() => {
            confirmRafId = null;
            if (cancelled) return;
            const confirmedContainers = findWorkspaceScrollContainers();
            const stillBusy = confirmedContainers.shell === null
              || confirmedContainers.shell.querySelector('[aria-busy="true"]') !== null;
            if (!stillBusy && isTargetReached(target, confirmedContainers)) {
              finish();
            } else {
              scheduleAttempt();
            }
          });
        }
        return;
      }

      if (confirmRafId !== null) {
        window.cancelAnimationFrame(confirmRafId);
        confirmRafId = null;
      }

      if (routeCommitted && !isBusy && !reached) {
        const hasSomeScrollRoom =
          (target.pageTop > SCROLL_EPSILON_PX && maxScrollTop(containers.page) > SCROLL_EPSILON_PX)
          || (target.shellTop > SCROLL_EPSILON_PX && maxScrollTop(containers.shell) > SCROLL_EPSILON_PX)
          || (target.windowY > SCROLL_EPSILON_PX
            && document.documentElement.scrollHeight - window.innerHeight > SCROLL_EPSILON_PX);
        clearSettleTimer();
        settleTimer = setTimeout(() => {
          settleTimer = null;
          if (cancelled) return;
          applyScrollSnapshot(target);
          finish();
        }, hasSomeScrollRoom ? SHRUNK_SETTLE_MS : IDLE_EMPTY_SETTLE_MS);
      } else {
        clearSettleTimer();
      }
    };

    const scheduleAttempt = () => {
      if (cancelled || rafId !== null) return;
      rafId = window.requestAnimationFrame(attemptRestore);
    };

    const timeoutTimer = setTimeout(() => {
      if (cancelled) return;
      applyScrollSnapshot(target);
      finish();
    }, RESTORE_TIMEOUT_MS);

    const resolveFallbackTimer = setTimeout(() => {
      if (cancelled || routeResolved) return;
      routeResolved = true;
      scheduleAttempt();
    }, ROUTE_RESOLVE_FALLBACK_MS);

    const task: PendingTask = {
      kind: "restore",
      cancel: finish,
      onResolved: () => {
        routeResolved = true;
        scheduleAttempt();
      },
    };
    pendingTask = task;
    syncObservers(findWorkspaceScrollContainers());
    scheduleAttempt();
  };

  const onUserScrollIntent = (event: Event) => {
    if (!pendingTask) return;
    if (event.type === "keydown") {
      const key = (event as KeyboardEvent).key;
      if (!USER_SCROLL_KEYS.has(key)) return;
    } else if (event.type === "pointerdown") {
      const { shell, page } = findWorkspaceScrollContainers();
      if (event.target !== shell && event.target !== page) return;
    }
    cancelPending();
  };

  const onScroll = (event: Event) => {
    const { shell, page } = findWorkspaceScrollContainers();
    const target = event.target;
    const isTrackedScroller =
      target === window
      || target === document
      || target === document.documentElement
      || target === document.body
      || target === shell
      || target === page;
    if (!isTrackedScroller) return;

    if (pendingTask?.kind === "restore") return;
    const snapshot = captureScrollSnapshot();
    if (pendingTask?.kind === "reset") {
      if (hasNonZeroScroll(snapshot)) {
        cancelPending();
      } else {
        return;
      }
    }
    const currentKey = readHistoryEntryKey(router.history.location);
    if (currentKey !== activeEntryKey && !savedPositions.has(currentKey)) {
      activeEntryKey = currentKey;
    }
    setSaved(activeEntryKey, snapshot);
  };

  const unsubscribeBeforeNavigate = router.subscribe("onBeforeNavigate", () => {
    if (pendingTask?.kind === "restore") return;
    const currentKey = readHistoryEntryKey(router.history.location);
    if (currentKey === activeEntryKey) {
      saveActiveScroll();
    }
  });

  const unsubscribeResolved = router.subscribe("onResolved", () => {
    const resolvedKey = readHistoryEntryKey(router.history.location);
    if (resolvedKey !== activeEntryKey) {
      const previousSaved = savedPositions.get(activeEntryKey);
      if (previousSaved && !savedPositions.has(resolvedKey)) {
        setSaved(resolvedKey, previousSaved);
      }
      activeEntryKey = resolvedKey;
    }
    pendingTask?.onResolved();
  });

  const unsubscribeHistory = router.history.subscribe(({ location, action }) => {
    const nextEntryKey = readHistoryEntryKey(location);
    const nextSurface = surfaceKey(location.pathname, location.search);
    const actionType = action.type;
    const isTraversal = actionType !== "PUSH" && actionType !== "REPLACE";

    if (nextEntryKey === activeEntryKey && nextSurface === activeSurface) return;

    // Capture outgoing scroll synchronously before React unmounts the outgoing screen.
    saveActiveScroll();

    const prevSurface = activeSurface;
    activeEntryKey = nextEntryKey;
    activeSurface = nextSurface;

    if (prevSurface === nextSurface) {
      // Same-screen surface (peek open/switch/close, filter/sort/tab update, split selection): keep scroll untouched.
      return;
    }

    const scheduled = consumeScheduledScrollRestore(location);
    if (scheduled) {
      startRestore(scheduled);
      return;
    }

    if (isTraversal) {
      const saved = savedPositions.get(nextEntryKey);
      if (saved) {
        startRestore(saved);
      } else {
        startResetToTop(location.hash);
      }
      return;
    }

    startResetToTop(location.hash);
  });

  const onPageHide = () => {
    if (pendingTask?.kind !== "restore") {
      const snapshot = captureScrollSnapshot();
      setSaved(activeEntryKey, snapshot);
      const browserLoc = browserLocationLike();
      const browserKey = readHistoryEntryKey(browserLoc);
      if (browserKey !== activeEntryKey) setSaved(browserKey, snapshot);
      const fallback = indexFallbackKey(browserLoc);
      if (fallback && fallback !== activeEntryKey && fallback !== browserKey) {
        setSaved(fallback, snapshot);
      }
    }
    writeSessionTransfer(savedPositions);
  };

  const onPageShow = () => {
    clearSessionTransfer();
  };

  document.addEventListener("scroll", onScroll, { capture: true, passive: true });
  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("wheel", onUserScrollIntent, { capture: true, passive: true });
  window.addEventListener("touchstart", onUserScrollIntent, { capture: true, passive: true });
  window.addEventListener("pointerdown", onUserScrollIntent, { capture: true, passive: true });
  window.addEventListener("keydown", onUserScrollIntent, { capture: true, passive: true });
  window.addEventListener("pagehide", onPageHide);
  window.addEventListener("pageshow", onPageShow);

  if (isBackForwardDocumentLoad()) {
    const browserLoc = browserLocationLike();
    const browserKey = readHistoryEntryKey(browserLoc);
    const fallback = indexFallbackKey(browserLoc);
    const initialSaved =
      savedPositions.get(activeEntryKey)
      ?? savedPositions.get(browserKey)
      ?? (fallback ? savedPositions.get(fallback) : undefined);
    if (initialSaved && hasNonZeroScroll(initialSaved)) {
      startRestore(initialSaved);
    }
  }

  return () => {
    pendingScheduledRestore = null;
    cancelPending();
    unsubscribeHistory();
    unsubscribeBeforeNavigate();
    unsubscribeResolved();
    document.removeEventListener("scroll", onScroll, true);
    window.removeEventListener("scroll", onScroll);
    window.removeEventListener("wheel", onUserScrollIntent, true);
    window.removeEventListener("touchstart", onUserScrollIntent, true);
    window.removeEventListener("pointerdown", onUserScrollIntent, true);
    window.removeEventListener("keydown", onUserScrollIntent, true);
    window.removeEventListener("pagehide", onPageHide);
    window.removeEventListener("pageshow", onPageShow);
    if (previousScrollRestoration !== undefined && "scrollRestoration" in window.history) {
      window.history.scrollRestoration = previousScrollRestoration;
    }
  };
}
