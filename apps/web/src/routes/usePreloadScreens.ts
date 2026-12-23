import { useRouter } from "@tanstack/react-router";
import { useEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { resolveCanonicalRailHref } from "../workspace-session/useWorkspaceNavigation";
import { parseView } from "../workspace-session/selectors";
import { viewSearchForLocation } from "./paths";
import type { WorkspaceRouter } from "./router";

/** How long the first page gets for its own reads before the sidebar's screens load behind it. */
const START_AFTER_MS = 2_000;
/** Longest one screen's load waits for the browser to be idle. */
const IDLE_WAIT_MS = 2_000;
const RAIL_LINKS = '[data-oc-nav="rail"] a[href], a[data-oc-nav="rail"][href]';

type Connection = { saveData?: boolean; effectiveType?: string };

/** A person who saves data, or is on a slow line, downloads a screen only when they point at it or open it. */
function savesData(): boolean {
  const connection = (navigator as Navigator & { connection?: Connection }).connection;
  return Boolean(connection?.saveData || (connection?.effectiveType && connection.effectiveType !== "4g"));
}

function whenIdle(run: () => void): () => void {
  if (typeof window.requestIdleCallback !== "function") {
    const timer = window.setTimeout(run, 0);
    return () => window.clearTimeout(timer);
  }
  const handle = window.requestIdleCallback(run, { timeout: IDLE_WAIT_MS });
  return () => window.cancelIdleCallback(handle);
}

/**
 * Loads the code of a screen before it is opened: as soon as the person points at, focuses or presses its link, and the
 * sidebar's screens one after another while the browser is idle. Only code is loaded, never a record, and the access
 * checks of the route run when the screen is opened, as before.
 */
export function usePreloadScreens(active: boolean, access: WorkspaceAccess | undefined) {
  const router: WorkspaceRouter = useRouter();

  useEffect(() => {
    if (!active) return;
    const asked = new Set<string>();

    const preload = (link: HTMLAnchorElement): Promise<void> | undefined => {
      const address = new URL(link.href, window.location.origin);
      if (address.origin !== window.location.origin) return;
      const view = parseView(viewSearchForLocation(address.pathname, address.search));
      // An area's link redirects to the area's first page, so that page's code is the one it needs.
      const { pathname } = new URL(resolveCanonicalRailHref(link.href, view, access), window.location.origin);
      const route = router.getMatchedRoutes(pathname)[0].at(-1);
      if (!route || asked.has(route.id)) return;
      asked.add(route.id);
      // A failure is forgotten here: opening the screen loads its code again and shows its own failure.
      return Promise.resolve(router.loadRouteChunk(route)).then(() => undefined, () => undefined);
    };

    const onIntent = (event: Event) => {
      const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
      if (link && !link.hasAttribute("download")) void preload(link);
    };
    const intents = ["pointerover", "focusin", "touchstart"] as const;
    for (const intent of intents) document.addEventListener(intent, onIntent, { passive: true });

    let stopped = false;
    let cancelIdle: (() => void) | undefined;
    const next = (links: HTMLAnchorElement[]) => {
      const link = links.shift();
      if (!link || stopped) return;
      cancelIdle = whenIdle(() => void Promise.resolve(preload(link)).then(() => next(links)));
    };
    const timer = savesData() ? undefined : window.setTimeout(
      () => next([...document.querySelectorAll<HTMLAnchorElement>(RAIL_LINKS)]),
      START_AFTER_MS,
    );

    return () => {
      stopped = true;
      cancelIdle?.();
      window.clearTimeout(timer);
      for (const intent of intents) document.removeEventListener(intent, onIntent);
    };
  }, [active, access, router]);
}
