import { useCallback, useEffect, useRef, useState, type RefObject } from "react";
import { registerFormAuthGuard, type FormAuthDeferred, type FormAuthErrorKind } from "./formAuthGuard";

/**
 * Fields that take a password, a token, a key or a sign-in code: a form that held one is never kept past its session.
 * A field the browser cannot tell apart, such as a pasted key file, says so with `data-oc-secret`.
 */
const SECRET_FIELD = 'input[type="password"], input[autocomplete$="-password"], input[autocomplete="one-time-code"], [data-oc-secret]';

type RefusedSaveOptions = {
  isOpen: boolean;
  /** Whether the form holds typed input right now. */
  isDirty: () => boolean;
  isSubmitting: boolean;
  /** True while an action other than the primary saves. */
  isSecondarySubmitting?: boolean;
  isSubmitDisabled?: boolean;
  /** The element that holds the form's fields and banners. */
  rootRef: RefObject<HTMLElement | null>;
};

/**
 * Keeps an open form drawer or dialog and its typed input when a save is refused (403) or the session ends (401),
 * instead of letting the sign-in or the view's refusal take its place. After a 403 the form stays with a banner
 * (`isDenied`). After a 401 the page is hidden behind `SessionLock` (`isSessionEnded`) until the same member signs in
 * again. What was deferred runs once the form closes without a retry that saved.
 */
export function useRefusedSave({
  isOpen, isDirty, isSubmitting, isSecondarySubmitting = false, isSubmitDisabled = false, rootRef,
}: RefusedSaveOptions) {
  const [authError, setAuthError] = useState<FormAuthErrorKind | null>(null);
  const [authErrorTick, setAuthErrorTick] = useState(0);
  const [saveTick, setSaveTick] = useState(0);
  /** A retry after a refusal ended without saving and without a new refusal: the refusal it retried still stands. */
  const [retryFailed, setRetryFailed] = useState(false);
  const isOpenRef = useRef(isOpen);
  isOpenRef.current = isOpen;
  const isDirtyRef = useRef(isDirty);
  isDirtyRef.current = isDirty;
  const isSubmittingRef = useRef(isSubmitting);
  isSubmittingRef.current = isSubmitting;
  const isSecondarySubmittingRef = useRef(isSecondarySubmitting);
  isSecondarySubmittingRef.current = isSecondarySubmitting;
  const isSubmitDisabledRef = useRef(isSubmitDisabled);
  isSubmitDisabledRef.current = isSubmitDisabled;
  const authErrorRef = useRef<FormAuthErrorKind | null>(authError);
  authErrorRef.current = authError;
  const heldSecretRef = useRef(false);
  const saveActionActiveRef = useRef(false);
  const explicitDismissRef = useRef(false);
  const retryStateRef = useRef<"none" | "failed" | "retrying">("none");
  /** A refusal reached the session while a retry was saving: it counts once that retry ends with the form still open. */
  const refusedInRetryRef = useRef(false);
  const deferredAuthRef = useRef<FormAuthDeferred | null>(null);
  /** The same member's new session, applied when the form closes. */
  const heldSessionChangeRef = useRef<(() => void) | null>(null);

  const settleDeferredAuth = useCallback(() => {
    const deferred = deferredAuthRef.current;
    deferredAuthRef.current = null;
    const explicit = explicitDismissRef.current;
    explicitDismissRef.current = false;
    const retryState = retryStateRef.current;
    retryStateRef.current = "none";
    saveActionActiveRef.current = false;
    refusedInRetryRef.current = false;
    setRetryFailed(false);
    const sessionChange = heldSessionChangeRef.current;
    heldSessionChangeRef.current = null;
    sessionChange?.();
    if (!deferred) return;
    if (!explicit && retryState === "retrying") {
      deferred.onCancel?.();
    } else {
      deferred.onDismiss();
    }
  }, []);

  /** A save starts after a refusal: it is a retry, and the refusal's banner goes while it saves. */
  const startRetry = useCallback(() => {
    if (deferredAuthRef.current !== null) retryStateRef.current = "retrying";
    authErrorRef.current = null;
    setAuthError(null);
    setRetryFailed(false);
  }, []);

  useEffect(() => {
    if (isSecondarySubmitting) startRetry();
  }, [isSecondarySubmitting, startRetry]);

  useEffect(() => {
    if (isSubmitting || isSecondarySubmitting) return;
    if (refusedInRetryRef.current) {
      refusedInRetryRef.current = false;
      if (isOpen && retryStateRef.current === "retrying") retryStateRef.current = "failed";
      return;
    }
    if (!isOpen || retryStateRef.current !== "retrying") return;
    // A retry that ends for another reason (a 400, 404, 409 or 503) leaves the form open: the refusal still stands,
    // so a later close dismisses it. A retry that saves closes the form in the same update or the next frame.
    const frame = window.requestAnimationFrame(() => {
      if (
        isOpenRef.current && retryStateRef.current === "retrying"
        && !isSubmittingRef.current && !isSecondarySubmittingRef.current
      ) {
        retryStateRef.current = "failed";
        setRetryFailed(true);
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isSubmitting, isSecondarySubmitting, isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    heldSecretRef.current = false;
    const noteSecret = (event: Event) => {
      if (event.target instanceof Element && event.target.matches(SECRET_FIELD) && rootRef.current?.contains(event.target)) {
        heldSecretRef.current = true;
      }
    };
    document.addEventListener("input", noteSecret, true);
    return () => document.removeEventListener("input", noteSecret, true);
  }, [isOpen, rootRef]);

  useEffect(() => {
    /** A secret typed earlier, or one a file or the browser filled in without typing. */
    const holdsSecret = () => heldSecretRef.current
      || [...rootRef.current?.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(SECRET_FIELD) ?? []]
        .some((field) => field.value !== "");
    const inFlight = () => isSubmittingRef.current || isSecondarySubmittingRef.current;
    const saving = () => inFlight() || saveActionActiveRef.current;
    const showAuthError = (kind: FormAuthErrorKind | null) => {
      authErrorRef.current = kind;
      setAuthError(kind);
    };
    return registerFormAuthGuard({
      isGuardingSave: () =>
        isOpenRef.current
        && (saving() || authErrorRef.current !== null || deferredAuthRef.current !== null),
      isGuardingSessionEnd: () =>
        isOpenRef.current && (saving() || isDirtyRef.current() || authErrorRef.current === 401) && !holdsSecret(),
      isGuardingDraft: () =>
        isOpenRef.current
        && (isDirtyRef.current() || saving() || authErrorRef.current !== null || deferredAuthRef.current !== null),
      defer: (kind, deferred, options) => {
        if (options?.updateOnly && deferredAuthRef.current === null) return;
        deferredAuthRef.current = deferred;
        // A refusal that arrives while a retry saves waits for that retry: if it saves and closes the form, the retry stands.
        if (retryStateRef.current === "retrying" && inFlight()) refusedInRetryRef.current = true;
        else retryStateRef.current = "failed";
        // A refusal repeated while its banner shows leaves the form where the member is.
        const changed = authErrorRef.current !== kind;
        showAuthError(kind);
        if (changed) setAuthErrorTick((count) => count + 1);
      },
      holdSessionChange: (apply) => {
        heldSessionChangeRef.current = apply;
      },
      releaseSignIn: (sessionSeq) => {
        const since = deferredAuthRef.current?.signInSince;
        if (since === undefined || sessionSeq <= since) return;
        deferredAuthRef.current = null;
        retryStateRef.current = "none";
        refusedInRetryRef.current = false;
        setRetryFailed(false);
        if (authErrorRef.current === 401) showAuthError(null);
      },
      clearDeferred: () => {
        deferredAuthRef.current = null;
        retryStateRef.current = "none";
        explicitDismissRef.current = false;
        saveActionActiveRef.current = false;
        refusedInRetryRef.current = false;
        heldSessionChangeRef.current = null;
        setRetryFailed(false);
        showAuthError(null);
      },
    });
  }, [rootRef]);

  useEffect(() => () => {
    settleDeferredAuth();
  }, [settleDeferredAuth]);

  useEffect(() => {
    if (isOpen) return;
    setAuthError(null);
    settleDeferredAuth();
  }, [isOpen, settleDeferredAuth]);

  useEffect(() => {
    if (isSubmitting || isSubmitDisabled || !saveActionActiveRef.current) return;
    const frame = window.requestAnimationFrame(() => {
      if (!isSubmittingRef.current && !isSubmitDisabledRef.current) {
        saveActionActiveRef.current = false;
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isSubmitting, isSubmitDisabled, saveTick]);

  useEffect(() => {
    if (authErrorTick === 0 || !isOpen || authError !== 403) return;
    const frame = window.requestAnimationFrame(() => {
      rootRef.current
        ?.querySelector<HTMLElement>('[role="alert"]:not([data-astryx-modal-live-region])')
        ?.scrollIntoView({ block: "nearest" });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [authErrorTick, isOpen, authError, rootRef]);

  /** Call as the primary starts a save. */
  const beginSave = useCallback(() => {
    saveActionActiveRef.current = true;
    startRetry();
    setSaveTick((count) => count + 1);
  }, [startRetry]);

  const isSaveStarted = useCallback(() => saveActionActiveRef.current, []);

  /** Call before the member closes the form or discards what they typed. */
  const dismiss = useCallback(() => {
    explicitDismissRef.current = true;
  }, []);

  /** Leaves an ended session's form for the sign-in, also from a nested step, whose own close only goes back. */
  const abandon = useCallback(() => {
    explicitDismissRef.current = true;
    settleDeferredAuth();
  }, [settleDeferredAuth]);

  /** Settles a refusal when a stepped drawer moves to another step. */
  const leaveStep = useCallback(() => {
    // Pressing Continue is not a save: left set, a step whose primary starts disabled would hold the drawer as saving.
    saveActionActiveRef.current = false;
    if (deferredAuthRef.current === null && authErrorRef.current === null) return;
    authErrorRef.current = null;
    setAuthError(null);
    if (explicitDismissRef.current || retryStateRef.current !== "retrying") {
      settleDeferredAuth();
      return;
    }
    const deferred = deferredAuthRef.current;
    deferredAuthRef.current = null;
    retryStateRef.current = "none";
    refusedInRetryRef.current = false;
    setRetryFailed(false);
    deferred?.onCancel?.();
  }, [settleDeferredAuth]);

  return {
    /** The save was refused because the member may not make it. */
    isDenied: isOpen && authError === 403,
    /** The session ended while the form held typed input or was saving. */
    isSessionEnded: isOpen && authError === 401,
    /** A refusal holds the form: closing it settles the refusal. */
    isHeld: isOpen && (authError !== null || (retryFailed && !isSubmitting && !isSecondarySubmitting)),
    /** True from the press that starts a save: the second click of a double click comes before `isSubmitting` shows. */
    isSaveStarted,
    beginSave,
    dismiss,
    abandon,
    leaveStep,
  };
}
