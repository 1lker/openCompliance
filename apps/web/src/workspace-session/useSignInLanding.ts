import { useCallback, useEffect, useRef, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { viewPaths, viewSearchForLocation } from "../routes/paths";
import { isRoleRestricted, parseView, roleStartView } from "./selectors";

/**
 * Where a person lands when the first session read shows who they are: their role's start screen
 * (`roleStartView`) instead of an Overview that is not about their work. It applies right after a sign-in
 * on the Overview, and on the bare home path to a role that cannot see the Overview; a link to a specific
 * view keeps that view.
 *
 * The landing is decided from that first session read, before any Overview is read, and the start view
 * takes that read as its own instead of asking for the session again.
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

  /** Opens the role's start view for the session just read; false leaves the view as requested. */
  const land = useCallback((admitted: WorkspaceAccess, attempt: number) => {
    const afterSignIn = pendingRef.current;
    pendingRef.current = false;
    const requested = searchRef.current;
    const landing = afterSignIn
      ? parseView(requested) === "overview"
      : requested === "" && isRoleRestricted(admitted, "overview");
    const start = roleStartView(admitted);
    if (!landing || start === "overview") return false;
    landedAttemptRef.current = attempt;
    onNavigateSearch(viewSearchForLocation(viewPaths[start], ""), { replace: true });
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
