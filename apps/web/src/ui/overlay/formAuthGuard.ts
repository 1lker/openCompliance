import type { ApiError } from "../../shared/apiError";
import { signedOutOnPurpose } from "../../workspace-session/sessionHint";

export type FormAuthErrorKind = 401 | 403;

export type FormAuthDeferred = {
  /** Runs if the member closes or dismisses the drawer without a successful retry. */
  onDismiss: () => void;
  /** Runs if a subsequent retry saves cleanly and closes the drawer. */
  onCancel?: () => void;
  /**
   * For a deferred sign-in: the session clock when the session was found ended. A session check started after it
   * that confirms the same member again ends the deferral.
   */
  signInSince?: number;
};

type GuardEntry = {
  /** True while this form is saving or holds a refused save. */
  isGuardingSave: () => boolean;
  /** True while this form is saving or holds typed input, and no password, token or key was typed into it. */
  isGuardingSessionEnd: () => boolean;
  /** True while this form holds typed input, is saving, or holds a refused save. */
  isGuardingDraft: () => boolean;
  /** Shows the recovery banner and defers teardown until the form closes. */
  defer: (kind: FormAuthErrorKind, deferred: FormAuthDeferred, options?: { updateOnly?: boolean }) => void;
  /** Applies the same member's new session when the form closes, ahead of any teardown it defers. */
  holdSessionChange: (apply: () => void) => void;
  /** Ends a deferred sign-in once a session check started after `sessionSeq`'s failure confirms the same member. */
  releaseSignIn: (sessionSeq: number) => void;
  /** Clears any deferred teardown (for example, on explicit Sign out). */
  clearDeferred: () => void;
};

const entries: GuardEntry[] = [];

export function registerFormAuthGuard(entry: GuardEntry): () => void {
  entries.push(entry);
  return () => {
    const index = entries.indexOf(entry);
    if (index >= 0) entries.splice(index, 1);
  };
}

function activeEntry(guards: (entry: GuardEntry) => boolean): GuardEntry | undefined {
  for (let index = entries.length - 1; index >= 0; index -= 1) {
    const entry = entries[index]!;
    if (guards(entry)) return entry;
  }
  return undefined;
}

const guardsSave = (entry: GuardEntry) => entry.isGuardingSave();

/**
 * Keeps an open form drawer or dialog mounted with its typed input when a 401 or 403 reaches the session, deferring the
 * sign-in or view refusal until the member dismisses the form without a successful retry. A 403 is held while the form
 * saves or holds a refused save. A 401 is held while it saves or holds typed input, with the whole page hidden
 * (`SessionLock`) until the same member signs in again; a sign-out made on purpose in this browser holds nothing.
 */
export function deferFormAuthFailure(kind: FormAuthErrorKind, deferred: FormAuthDeferred): boolean {
  if (kind === 401 && signedOutOnPurpose()) return false;
  const entry = activeEntry(kind === 401 ? (candidate) => candidate.isGuardingSessionEnd() : guardsSave);
  if (!entry) return false;
  entry.defer(kind, deferred);
  return true;
}

/**
 * Updates an already-deferred `FormDrawer`'s recovery banner and dismissal callback (for example,
 * when a background session recheck after a 403 save discovers the session ended with 401).
 */
export function updateDeferredFormAuthFailure(
  kind: FormAuthErrorKind,
  deferred: FormAuthDeferred,
): boolean {
  const entry = activeEntry(guardsSave);
  if (!entry) return false;
  entry.defer(kind, deferred, { updateOnly: true });
  return true;
}

/**
 * Holds a changed role or scope of the same member until the drawer that holds typed input, saves or holds a refused
 * save closes: applying it now would unmount the drawer with what was typed.
 */
export function deferFormSessionChange(apply: () => void): boolean {
  const entry = activeEntry((candidate) => candidate.isGuardingDraft());
  if (!entry) return false;
  entry.holdSessionChange(apply);
  return true;
}

/** Whether an open drawer holds a refused save, so the screen behind it stays mounted. */
function isFormAuthFailureDeferred(): boolean {
  return activeEntry(guardsSave) !== undefined;
}

/**
 * For a screen that stops its own work on a refusal: hands the refusal to the session, then runs `stop` unless an open
 * drawer holds the refusal, so the member can still retry the save that was refused.
 */
export function refuseUnlessDeferred(onAccessChange: (error: ApiError) => void, refused: ApiError, stop: () => void): void {
  onAccessChange(refused);
  stopUnlessDeferred(stop);
}

/**
 * For a 401 or 403 that already reached the session, as every TanStack Query mutation's does: runs `stop` unless an
 * open drawer holds the refusal. Only for those two: a drawer that is still saving counts as holding one.
 */
export function stopUnlessDeferred(stop: () => void): void {
  if (!isFormAuthFailureDeferred()) stop();
}

/** Ends deferred sign-ins once a session check started after `sessionSeq` confirms the same member again. */
export function releaseDeferredFormSignIns(sessionSeq: number): void {
  for (const entry of entries) entry.releaseSignIn(sessionSeq);
}

/** Drops deferred auth teardowns when the member explicitly signs out or replaces the session. */
export function clearDeferredFormAuthFailures(): void {
  for (const entry of entries) entry.clearDeferred();
}
