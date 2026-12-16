import { useCallback, useEffect, useRef, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { isEvidenceDocumentsRoute } from "../evidence-documents/route";
import { isEvidenceExceptionsRoute } from "../check-exceptions/readinessRoute";
import { isEvidenceRequestsRoute } from "../evidence-register/route";
import { isFocusedExceptionRoute } from "../evidence/exceptionRoute";
import { hrefForViewSearch, viewPaths, viewSearchForLocation } from "../routes/paths";
import { startHref } from "../workspace-nav";
import { isRoleRestricted, isRouteRestricted, isSessionView, parseView, roleStartView } from "./selectors";

function safeReturnPath(path: string): string | undefined {
  if (
    !path.startsWith("/")
    || path.startsWith("//")
    || path === "/api"
    || path.startsWith("/api/")
    || path.includes("\\")
    || path.includes("#")
  ) {
    return undefined;
  }
  return path;
}

/** A sign-in on the Overview opens the role's start screen; a sign-in on any other view keeps the address asked for. */
function signInOpensStart(requested: string): boolean {
  return parseView(requested) === "overview";
}

function isRouteRestrictedForSearch(admitted: WorkspaceAccess, search: string): boolean {
  const view = parseView(search);
  const focusedException = view === "evidence" && isFocusedExceptionRoute(search);
  const evidenceDocuments = view === "evidence" && isEvidenceDocumentsRoute(search);
  const evidenceRequests = view === "evidence" && isEvidenceRequestsRoute(search);
  const evidenceExceptions = view === "evidence" && isEvidenceExceptionsRoute(search);
  return isRouteRestricted(
    admitted,
    view,
    focusedException || evidenceDocuments || evidenceRequests || evidenceExceptions,
    evidenceRequests,
    evidenceDocuments,
    evidenceExceptions,
  );
}

/** Where a sign-in that loads the page again (the example role chooser) goes: the same rule as a sign-in in place. */
export function signInHref(admitted: WorkspaceAccess, requested: string, unknownHref?: string): string {
  if (unknownHref !== undefined) return safeReturnPath(unknownHref) ?? "/";
  return signInOpensStart(requested) || isRouteRestrictedForSearch(admitted, requested)
    ? startHref(admitted)
    : hrefForViewSearch(requested);
}

/**
 * The same-origin workspace path to carry across an OIDC round trip, or undefined when sign-in
 * should land on the member's start screen (the same rule as `signInHref`).
 */
export function oidcReturnTo(requested: string, unknownHref?: string): string | undefined {
  if (unknownHref !== undefined) return safeReturnPath(unknownHref);
  if (signInOpensStart(requested)) return undefined;
  return safeReturnPath(hrefForViewSearch(requested));
}

type SignedOutFrom = {
  memberKey: string;
  restricted: boolean;
  search: string;
};

/**
 * Where a person lands when the first session read shows who they are: their role's start screen
 * (`roleStartView`) instead of an Overview that is not about their work, or instead of a restricted
 * view left behind in the address bar from an earlier member's session. A direct link to a view the
 * member can use keeps that view; signing out and right back in as the same member on a view they
 * were already restricted from keeps that address so the refusal state stays verifiable.
 *
 * The landing is decided from that first session read, before any Overview is read, and the start view
 * takes that read as its own instead of asking for the session again.
 */
export function useSignInLanding({
  access,
  searchRef,
  notFoundRef,
  onNavigateSearch,
  refresh,
}: {
  access: WorkspaceAccess | undefined;
  searchRef: RefObject<string>;
  notFoundRef: RefObject<boolean>;
  onNavigateSearch: (search: string, options?: { replace?: boolean }) => void;
  refresh: () => void;
}) {
  const pendingRef = useRef(false);
  const landedAttemptRef = useRef<number | undefined>(undefined);
  const signedOutFromRef = useRef<SignedOutFrom | null>(null);

  const recordSignOut = useCallback((previousAccess: WorkspaceAccess | undefined, restricted: boolean) => {
    signedOutFromRef.current = previousAccess
      ? {
          memberKey: `${previousAccess.workspaceId}\0${previousAccess.memberId}`,
          restricted,
          search: searchRef.current,
        }
      : null;
  }, [searchRef]);

  const signedIn = useCallback(() => {
    pendingRef.current = true;
    refresh();
  }, [refresh]);

  // A sign-in the data view did not meet first (a link to another view) has no landing left to decide.
  useEffect(() => {
    if (access) {
      pendingRef.current = false;
      signedOutFromRef.current = null;
    }
  }, [access]);

  /** Opens the role's start view for the session just read; false leaves the view as requested. */
  const land = useCallback((admitted: WorkspaceAccess, attempt: number) => {
    const afterSignIn = pendingRef.current;
    pendingRef.current = false;
    const signedOutFrom = signedOutFromRef.current;
    signedOutFromRef.current = null;
    if (notFoundRef.current) return false;
    const requested = searchRef.current;
    const requestedView = parseView(requested);
    const sameMemberReenteringRestricted =
      signedOutFrom !== null
      && signedOutFrom.restricted
      && signedOutFrom.search === requested
      && signedOutFrom.memberKey === `${admitted.workspaceId}\0${admitted.memberId}`;
    const restrictedOnRequested = isRouteRestrictedForSearch(admitted, requested);
    const landing = afterSignIn
      ? signInOpensStart(requested) || (restrictedOnRequested && !sameMemberReenteringRestricted)
      : signInOpensStart(requested) && isRoleRestricted(admitted, "overview");
    const start = roleStartView(admitted);
    if (!landing || requestedView === start) return false;
    if (isSessionView(start)) {
      landedAttemptRef.current = attempt;
    }
    onNavigateSearch(viewSearchForLocation(viewPaths[start], ""), { replace: true });
    return true;
  }, [notFoundRef, onNavigateSearch, searchRef]);

  /** True once for the load that landed: the view it opened already has its session read. */
  const consumeLanding = useCallback((attempt: number) => {
    const landed = landedAttemptRef.current === attempt;
    landedAttemptRef.current = undefined;
    return landed;
  }, []);

  return { recordSignOut, signedIn, land, consumeLanding };
}
