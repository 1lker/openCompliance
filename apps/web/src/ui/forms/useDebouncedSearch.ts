import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { SEARCH_DEBOUNCE_MS } from "../../shared/limits";

export type UseDebouncedSearchOptions = {
  /** Optional character limit applied to the sanitized draft and committed value. */
  maxLength?: number;
};

export type DebouncedSearch = {
  /** Controlled value for the search `TextInput`; updates synchronously on every keystroke. */
  draft: string;
  /** Pass to `TextInput` `onChange`: commits immediately when cleared, otherwise after `SEARCH_DEBOUNCE_MS`. */
  onChange: (value: string) => void;
  /** Pass to `TextInput` `onKeyDown`: pressing Enter cancels the timer and commits immediately. */
  onKeyDown: (event: KeyboardEvent<HTMLInputElement>) => void;
  /** Cancels any pending debounce timer without changing `draft` or calling `onCommit`. */
  cancel: () => void;
  /** If a debounce timer is pending, cancels it and restores `draft` to the committed URL value. */
  discardPending: () => void;
  /** Cancels any pending debounce timer and immediately commits the current draft if it changed. */
  flush: () => void;
  /**
   * Cancels any pending debounce timer, updates committed tracking, and returns the trimmed draft
   * so a sibling filter or tab change can write both updates in one route transition.
   */
  takeCommittedDraft: () => string;
  /** Cancels any pending debounce timer and resets both `draft` and committed tracking (e.g. Clear filters). */
  reset: (nextValue?: string) => void;
};

function sanitizeDraft(value: string, maxLength?: number): string {
  const cleaned = value.replace(/\0/g, "");
  return maxLength !== undefined ? cleaned.slice(0, maxLength) : cleaned;
}

function normalizeCommitted(value: string, maxLength?: number): string {
  const trimmed = value.replace(/\0/g, "").trim();
  return maxLength !== undefined ? trimmed.slice(0, maxLength) : trimmed;
}

/**
 * Shared debounced search hook built from `WorkspaceActivity`'s `SEARCH_DEBOUNCE_MS` (150 ms) pattern.
 * Keeps `draft` synchronous while typing, commits once typing settles (or immediately when cleared or on Enter),
 * preserves spaces while typing, and re-syncs when the committed URL value changes externally.
 */
export function useDebouncedSearch(
  committedValue: string,
  onCommit: (value: string) => void,
  options?: UseDebouncedSearchOptions,
): DebouncedSearch {
  const maxLength = options?.maxLength;
  const [draft, setDraft] = useState(committedValue);
  const draftRef = useRef(draft);
  draftRef.current = draft;
  const committedValueRef = useRef(committedValue);
  committedValueRef.current = committedValue;
  const maxLengthRef = useRef(maxLength);
  maxLengthRef.current = maxLength;
  const lastCommittedRef = useRef(normalizeCommitted(committedValue, maxLength));
  const timerRef = useRef<number | null>(null);
  const onCommitRef = useRef(onCommit);
  onCommitRef.current = onCommit;

  const cancel = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const discardPending = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
      const current = committedValueRef.current;
      draftRef.current = current;
      setDraft(current);
    }
  }, []);

  useEffect(() => () => {
    cancel();
  }, [cancel]);

  useEffect(() => {
    const normalized = normalizeCommitted(committedValue, maxLengthRef.current);
    if (normalized !== lastCommittedRef.current) {
      cancel();
      lastCommittedRef.current = normalized;
      draftRef.current = committedValue;
      setDraft(committedValue);
    }
  }, [cancel, committedValue]);

  const commit = useCallback((rawDraft: string) => {
    const trimmed = normalizeCommitted(rawDraft, maxLengthRef.current);
    const current = normalizeCommitted(committedValueRef.current, maxLengthRef.current);
    lastCommittedRef.current = trimmed;
    if (trimmed === current && (trimmed !== "" || committedValueRef.current === "")) return;
    onCommitRef.current(trimmed);
  }, []);

  const onChange = useCallback((value: string) => {
    const next = sanitizeDraft(value, maxLengthRef.current);
    draftRef.current = next;
    setDraft(next);
    cancel();
    const trimmed = normalizeCommitted(next, maxLengthRef.current);
    if (trimmed === "") {
      commit(next);
      return;
    }
    const current = normalizeCommitted(committedValueRef.current, maxLengthRef.current);
    if (trimmed === current && trimmed === lastCommittedRef.current) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      commit(next);
    }, SEARCH_DEBOUNCE_MS);
  }, [cancel, commit]);

  const flush = useCallback(() => {
    cancel();
    commit(draftRef.current);
  }, [cancel, commit]);

  const onKeyDown = useCallback((event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Enter" && !event.nativeEvent.isComposing) {
      event.preventDefault();
      flush();
    }
  }, [flush]);

  const takeCommittedDraft = useCallback(() => {
    cancel();
    const trimmed = normalizeCommitted(draftRef.current, maxLengthRef.current);
    lastCommittedRef.current = trimmed;
    return trimmed;
  }, [cancel]);

  const reset = useCallback((nextValue = "") => {
    cancel();
    const sanitized = sanitizeDraft(nextValue, maxLengthRef.current);
    lastCommittedRef.current = normalizeCommitted(sanitized, maxLengthRef.current);
    draftRef.current = sanitized;
    setDraft(sanitized);
  }, [cancel]);

  return {
    draft,
    onChange,
    onKeyDown,
    cancel,
    discardPending,
    flush,
    takeCommittedDraft,
    reset,
  };
}
