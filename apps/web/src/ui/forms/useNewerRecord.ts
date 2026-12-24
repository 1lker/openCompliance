import { useCallback, useEffect, useRef, useState } from "react";
import { isAuthError, type ApiError } from "../../shared/apiError";
import { mergeSavedChanges, type SavedChange, type SavedField } from "../../shared/savedChanges";

/**
 * For the `catch` of the read that follows a save refused for a newer revision. A 401 or 403 goes to the session through
 * `onRefused` and answers `null`, for the form to stop there; any other failure answers `undefined`, for the form to say
 * that nothing was saved.
 */
export function rereadFailure(onRefused: (failure: ApiError) => void) {
  return (failure: unknown): null | undefined => {
    if (!isAuthError(failure)) return undefined;
    onRefused(failure);
    return null;
  };
}

/**
 * Keeps what the person typed when the record behind an open form is replaced by a newer revision: the parent hands
 * one over after it refused a save, or after a background read. Fields the person did not touch take the saved value,
 * and `changes` names every changed field for `SavedChangesNotice`. When a save was refused and nothing this form
 * shows changed, `resend` sends it again on the newer revision.
 */
export function useNewerRecord<T extends object>({ record, valuesOf, draft, fields, settle, apply, isBusy, hasError, resend }: {
  /** The record the form edits; without one the form creates a record and nothing is merged. */
  record: { revision: number | string } | undefined;
  /** The form's values as `record` has them. */
  valuesOf: () => T;
  draft: T;
  fields: readonly SavedField<T>[];
  /** Brings fields that only make sense together back into step after each was merged on its own. */
  settle?: (merged: T, saved: T, draft: T, opened: T) => T;
  apply: (merged: T) => void;
  isBusy: boolean;
  /** The last save failed for another reason than a newer revision. */
  hasError: boolean;
  resend: () => void;
}): {
  changes: readonly SavedChange[];
  /** Call as a save starts. */
  onSave: () => void;
} {
  const [changes, setChanges] = useState<readonly SavedChange[]>([]);
  const opened = useRef({ revision: record?.revision, values: valuesOf() });
  const isSent = useRef(false);
  const latest = useRef({ valuesOf, draft, fields, settle, apply, hasError, resend });
  latest.current = { valuesOf, draft, fields, settle, apply, hasError, resend };
  const revision = record?.revision;

  useEffect(() => {
    if (isBusy || revision === undefined || revision === opened.current.revision) return;
    const form = latest.current;
    const saved = form.valuesOf();
    const merged = mergeSavedChanges(opened.current.values, saved, form.draft, form.fields, form.settle);
    const wasRefused = isSent.current && !form.hasError;
    opened.current = { revision, values: saved };
    isSent.current = false;
    form.apply(merged.draft);
    setChanges(merged.changes);
    if (wasRefused && merged.changes.length === 0) form.resend();
  }, [isBusy, revision]);

  const onSave = useCallback(() => {
    isSent.current = true;
    setChanges([]);
  }, []);
  return { changes, onSave };
}
