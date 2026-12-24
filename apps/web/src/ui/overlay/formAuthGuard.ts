import { isAuthError, type ApiError } from "../../shared/apiError";
import { signedOutOnPurpose } from "../../workspace-session/sessionHint";

export type FormAuthErrorKind = 401 | 403;

/** On the document while `SessionLock` is up: `panel.css` hides everything but the lock. */
export const SESSION_LOCKED_ATTR = "data-oc-session-locked";

/** Whether the page is hidden because the session ended while a form held typed input. */
export function isSessionLocked(): boolean {
  return document.documentElement.hasAttribute(SESSION_LOCKED_ATTR);
}

export type FormAuthDeferred = {
  /** Runs if the member closes or dismisses the form without a successful retry. */
  onDismiss: () => void;
  /** Runs if a subsequent retry saves cleanly and closes the form. */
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
  /** True while this form is saving, holds typed input or waits for the sign-in, and holds no password, token or key. */
  isGuardingSessionEnd: () => boolean;
  /** True while this form holds typed input, is saving, or holds a refused save. */
  isGuardingDraft: () => boolean;
  /** Shows the refusal (403) or hides the page (401), and defers teardown until the form closes. */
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

/** The form that a refusal of this kind waits for. A sign-out made on purpose in this browser waits for none. */
function guardFor(kind: FormAuthErrorKind): GuardEntry | undefined {
  if (kind === 403) return activeEntry(guardsSave);
  return signedOutOnPurpose() ? undefined : activeEntry((entry) => entry.isGuardingSessionEnd());
}

/**
 * Whether an ended session waits for an open form. A read behind that form waits too instead of failing, because a
 * screen that shows its refusal takes the form away with what was typed.
 */
export function isSessionEndHeld(): boolean {
  return guardFor(401) !== undefined;
}

/**
 * Keeps an open form drawer or dialog mounted with its typed input when a 401 or 403 reaches the session, deferring the
 * sign-in or view refusal until the member dismisses the form without a successful retry. A 403 is held while the form
 * saves or holds a refused save. A 401 is held while it saves or holds typed input, with the whole page hidden
 * (`SessionLock`) until the same member signs in again; a sign-out made on purpose in this browser holds nothing.
 */
export function deferFormAuthFailure(kind: FormAuthErrorKind, deferred: FormAuthDeferred): boolean {
  const entry = guardFor(kind);
  if (!entry) return false;
  entry.defer(kind, deferred);
  return true;
}

/**
 * Changes the refusal a form already holds (for example, when the session check after a refused save finds the session
 * ended). False when no form may hold it: the caller then applies the refusal itself.
 */
export function updateDeferredFormAuthFailure(
  kind: FormAuthErrorKind,
  deferred: FormAuthDeferred,
): boolean {
  if (kind === 401 && signedOutOnPurpose()) return false;
  const entry = activeEntry((candidate) =>
    candidate.isGuardingSave() && (kind === 403 || candidate.isGuardingSessionEnd()));
  // The form that held the refusal may not be kept past its session, while another one that is open may.
  if (!entry) return deferFormAuthFailure(kind, deferred);
  entry.defer(kind, deferred, { updateOnly: true });
  return true;
}

/**
 * Holds a changed role or scope of the same member until the form that holds typed input, saves or holds a refused
 * save closes: applying it now would unmount the form with what was typed.
 */
export function deferFormSessionChange(apply: () => void): boolean {
  const entry = activeEntry((candidate) => candidate.isGuardingDraft());
  if (!entry) return false;
  entry.holdSessionChange(apply);
  return true;
}

/** Whether an open form holds a refused save, so the screen behind it stays mounted. */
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

/**
 * For a form or a screen that closes on any failure of scope, once the session knows of it: a 401 or 403 that an open
 * form holds leaves it, any other failure closes it. False when it stays.
 */
export function closeAfterRefusal(failure: unknown, close: () => void): boolean {
  if (isAuthError(failure) && isFormAuthFailureDeferred()) return false;
  close();
  return true;
}

const releaseListeners = new Set<() => void>();

/** Calls back once a session that ended is settled: the same member is back, or what was kept is dropped. */
export function onSessionEndReleased(listener: () => void): () => void {
  releaseListeners.add(listener);
  return () => { releaseListeners.delete(listener); };
}

function notifyReleased(): void {
  for (const listener of [...releaseListeners]) listener();
}

/** Ends deferred sign-ins once a session check started after `sessionSeq` confirms the same member again. */
export function releaseDeferredFormSignIns(sessionSeq: number): void {
  for (const entry of entries) entry.releaseSignIn(sessionSeq);
  notifyReleased();
}

/** Drops deferred auth teardowns when the member explicitly signs out or replaces the session. */
export function clearDeferredFormAuthFailures(): void {
  for (const entry of entries) entry.clearDeferred();
  notifyReleased();
}
