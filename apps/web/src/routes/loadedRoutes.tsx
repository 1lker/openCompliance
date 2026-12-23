import { useMatch } from "@tanstack/react-router";
import type { ReactNode } from "react";

/** Routes whose lazy screen module has resolved in this browser session. */
export const loadedScreenRouteIds = new Set<string>();

/** True once a route's lazy screen module has resolved in this browser session. */
export function isScreenRouteLoaded(routeId: string): boolean {
  return loadedScreenRouteIds.has(routeId);
}

/** A route's pending state, left out once its code is here: only the first load waits for it. */
export function LazyRoutePending({ children }: { children: ReactNode }) {
  const routeId = useMatch({ strict: false, shouldThrow: false, select: (match) => match.routeId });
  return routeId !== undefined && loadedScreenRouteIds.has(routeId) ? null : children;
}
