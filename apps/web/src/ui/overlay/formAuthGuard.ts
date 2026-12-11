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
  /** True while this drawer is saving or holds a refused save. */
  isGuardingSave: () => boolean;
  /** True while this drawer is saving or holds a save refused because the session ended. */
  isGuardingSessionEnd: () => boolean;
  /**
   * Defers teardown until the drawer closes. A kind shows the recovery banner; `null` keeps the 403 banner already
   * shown and drops a 401 one, because the member is signed in again.
   */
  defer: (kind: FormAuthErrorKind | null, deferred: FormAuthDeferred, options?: { updateOnly?: boolean }) => void;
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

function activeEntry(kind: FormAuthErrorKind): GuardEntry | undefined {
  for (let index = entries.length - 1; index >= 0; index -= 1) {
    const entry = entries[index]!;
    if (kind === 401 ? entry.isGuardingSessionEnd() : entry.isGuardingSave()) return entry;
  }
  return undefined;
}

/**
 * Keeps an open `FormDrawer` mounted with its typed input when a 401 or 403 reaches the session, deferring the
 * sign-in or view refusal until the member dismisses the drawer without a successful retry. A 403 is held while the
 * drawer saves or holds a refused save; a 401 only while it saves or holds a save refused because the session
 * ended, so a sign-out found any other way still reaches the sign-in at once.
 */
export function deferFormAuthFailure(kind: FormAuthErrorKind, deferred: FormAuthDeferred): boolean {
  const entry = activeEntry(kind);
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
  const entry = activeEntry(403);
  if (!entry) return false;
  entry.defer(kind, deferred, { updateOnly: true });
  return true;
}

/**
 * Holds a changed role or scope of the same member until the drawer that saves or holds a refused save closes:
 * applying it now would unmount the drawer with what was typed.
 */
export function deferFormSessionChange(apply: () => void): boolean {
  const entry = activeEntry(403);
  if (!entry) return false;
  entry.defer(null, { onDismiss: apply, onCancel: apply });
  return true;
}

/** Whether an open drawer holds a refused save, so the screen behind it stays mounted. */
export function isFormAuthFailureDeferred(): boolean {
  return activeEntry(403) !== undefined;
}

/** Ends deferred sign-ins once a session check started after `sessionSeq` confirms the same member again. */
export function releaseDeferredFormSignIns(sessionSeq: number): void {
  for (const entry of entries) entry.releaseSignIn(sessionSeq);
}

/** Drops deferred auth teardowns when the member explicitly signs out or replaces the session. */
export function clearDeferredFormAuthFailures(): void {
  for (const entry of entries) entry.clearDeferred();
}
