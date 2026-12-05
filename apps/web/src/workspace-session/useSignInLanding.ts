import { useCallback, useEffect, useRef, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { viewPaths, viewSearchForLocation } from "../routes/paths";
import { lacksViewCapability } from "./capabilities";
import { parseView } from "./selectors";

/**
 * Where a person lands after signing in with a one-time code on the start page. A reviewer opens their
 * engagements instead of an Overview they have no use for, a member whose capabilities do not reach
 * Overview opens their work list, and a link to a specific view keeps that view.
 *
 * The landing is decided from the first session read after the sign-in, before any Overview is read, and the
 * engagements view takes that read as its own instead of asking for the session again.
 */
export function useSignInLanding({
  access,
  searchRef,
  onNavigateSearch,
  refresh,
}: {
  access: WorkspaceAccess | undefined;
  searchRef: RefObject<string>;
  onNavigateSearch: (search: string, options?: { replace?: boolean }) => void;
  refresh: () => void;
}) {
  const pendingRef = useRef(false);
  const landedAttemptRef = useRef<number | undefined>(undefined);

  const signedIn = useCallback(() => {
    pendingRef.current = true;
    refresh();
  }, [refresh]);

  // A sign-in the data view did not meet first (a link to another view) has no landing left to decide.
  useEffect(() => {
    if (access) pendingRef.current = false;
  }, [access]);

  /**
   * Opens the reviewer's engagements, or the work list of a member whose capabilities do not reach
   * Overview, for the session just read; false leaves the view as requested.
   */
  const land = useCallback((admitted: WorkspaceAccess, attempt: number) => {
    if (!pendingRef.current) return false;
    pendingRef.current = false;
    if (parseView(searchRef.current) !== "overview") return false;
    const landing = admitted.role === "reviewer" ? viewPaths.engagements
      : lacksViewCapability(admitted, "overview") ? viewPaths["my-work"] : undefined;
    if (landing === undefined) return false;
    landedAttemptRef.current = attempt;
    onNavigateSearch(viewSearchForLocation(landing, ""), { replace: true });
    return true;
  }, [onNavigateSearch, searchRef]);

  /** True once for the load that landed: the view it opened already has its session read. */
  const consumeLanding = useCallback((attempt: number) => {
    const landed = landedAttemptRef.current === attempt;
    landedAttemptRef.current = undefined;
    return landed;
  }, []);

  return { signedIn, land, consumeLanding };
}
