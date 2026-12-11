export type FormAuthErrorKind = 401 | 403;

export type FormAuthDeferred = {
  /** Runs if the member closes or dismisses the drawer without a successful retry. */
  onDismiss: () => void;
  /** Runs if a subsequent retry saves cleanly and closes the drawer. */
  onCancel?: () => void;
};

type GuardEntry = {
  /** True while this drawer is actively saving or already holding a save auth recovery banner. */
  isGuardingSave: () => boolean;
  /** True while this drawer has unsaved input, is actively saving, or is holding a save auth recovery banner. */
  isGuardingDraft: () => boolean;
  /** Shows the recovery banner inside the drawer and defers teardown until dismissal. */
  defer: (kind: FormAuthErrorKind, deferred: FormAuthDeferred, options?: { updateOnly?: boolean }) => void;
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

function activeEntry(scope: "save" | "draft"): GuardEntry | undefined {
  for (let index = entries.length - 1; index >= 0; index -= 1) {
    const entry = entries[index]!;
    if (scope === "save" ? entry.isGuardingSave() : entry.isGuardingDraft()) return entry;
  }
  return undefined;
}

/**
 * Keeps an open `FormDrawer` mounted with its typed input when a save (or background session check
 * while a draft is open) answers 401 or 403, deferring view refusal or sign-in teardown until the
 * member dismisses the drawer without a successful retry.
 */
export function deferFormAuthFailure(
  kind: FormAuthErrorKind,
  deferred: FormAuthDeferred,
  scope: "save" | "draft" = "save",
): boolean {
  const entry = activeEntry(scope);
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
  const entry = activeEntry("save");
  if (!entry) return false;
  entry.defer(kind, deferred, { updateOnly: true });
  return true;
}

/** Drops deferred auth teardowns when the member explicitly signs out or replaces the session. */
export function clearDeferredFormAuthFailures(): void {
  for (const entry of entries) entry.clearDeferred();
}
