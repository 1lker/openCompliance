import { BackLink } from "../layout/BackLink";
import { useTranslation } from "react-i18next";
import { i18n } from "../../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { SizeProvider, type ElementSize } from "@astryxdesign/core/SizeContext";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import {
  createContext, useCallback, useContext, useEffect, useRef, useState, type MouseEvent, type ReactNode, type RefObject, type SyntheticEvent,
} from "react";
import { useRouter } from "@tanstack/react-router";
import { createPortal } from "react-dom";
import { UNSAVED_MANAGED_ATTR, useTrackUnsavedChanges } from "../../shared/unsavedChanges";
import { clearToasts } from "../feedback";
import { FormErrorSummary, harvestFormErrors, sameErrorSummary, type FormErrorSummaryItem } from "../forms/FormErrorSummary";
import { useIsNarrow } from "../breakpoints";
import "../ui.css";
import "./panel.css";
import { DiscardChangesDialog } from "./Dialogs";
import {
  registerFormAuthGuard,
  type FormAuthDeferred,
  type FormAuthErrorKind,
} from "./formAuthGuard";
import { OverlayFooterActions } from "./OverlayFooterActions";
import {
  ACTIVE_MODAL_SELECTOR,
  getOverlayPortalContainer,
  hasOpenMenuOrListbox,
  OverlayPresenceReset,
  useDrawerClosingState,
  useDrawerPresenceSync,
  useOverlayPresence,
  useRetainedWhileOpen,
} from "./OverlayPresence";
import { useDiscardOnClose } from "./useDiscardOnClose";
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";
import { useScrollEdges } from "./useScrollEdges";
import { PAGE_DRAWER_WIDTH, WIDE_DRAWER_WIDTH } from "./widths";
import { translate as commonText } from "../../i18n/common";


/** Our own checks and messages run on submit, so the browser's native bubbles stay out of the way. VStack types no form attributes. */
const noValidate: Record<string, unknown> = { noValidate: true, [UNSAVED_MANAGED_ATTR]: "true" };

const BACK_HELD_NOTE_ID = "form-drawer-back-held";

/** The close request of each open form drawer, the topmost last. */
const openDrawerCloseRequests: (() => void)[] = [];

/**
 * Asks the topmost open form drawer to close, as its `Cancel` does: with typed input it asks before discarding it.
 * For a drawer whose address a screen keeps (the policy editor), when Back leaves that address. False when no form
 * drawer is open.
 */
export function requestOpenFormDrawerClose(): boolean {
  const request = openDrawerCloseRequests[openDrawerCloseRequests.length - 1];
  request?.();
  return request !== undefined;
}

/** The footer's slot above the reason and the buttons, which a screen inside the drawer fills with `FormDrawerFooterContent`. */
const FooterSlot = createContext<HTMLElement | null>(null);

/** The header bar's slot under the title, which a screen inside the drawer fills with `FormDrawerHeaderContent`. */
const HeaderSlot = createContext<HTMLElement | null>(null);

/** True while a refused save (a 401 or 403) holds the drawer open. */
const RefusalHeld = createContext(false);

/**
 * Whether a refused save holds this drawer. A step change settles the refusal and closes the drawer with what was
 * entered, so a stepped drawer's own Back (`onBack`) waits meanwhile and says why. Read it from the drawer's children
 * or its `secondaryActions` for any other action that leaves the step.
 */
export function useFormDrawerRefusalHeld(): boolean {
  return useContext(RefusalHeld);
}

/**
 * Puts content in the drawer's footer, above the reason the primary is disabled and the buttons: the record picker's
 * selection tray (DESIGN.md pattern 9). It renders where the screen places it and shows in the footer, so the screen
 * that owns the content keeps its state.
 */
export function FormDrawerFooterContent({ children }: { children: ReactNode }) {
  const slot = useContext(FooterSlot);
  return slot ? createPortal(children, slot) : null;
}

/**
 * Puts content in the drawer's header bar, under the title: a stepped drawer's `Stepper`, so the steps stay in view
 * while the step's content scrolls. It renders where the screen places it, so the screen keeps its state.
 */
export function FormDrawerHeaderContent({ children }: { children: ReactNode }) {
  const slot = useContext(HeaderSlot);
  return slot ? createPortal(<div className="oc-panel-stepper">{children}</div>, slot) : null;
}

/**
 * The drawer every create and edit uses (DESIGN.md 1.6). `default` keeps the Astryx width, `wide` is
 * half the viewport, never narrower than `default` and never wider than the theme's wide-panel cap. The footer is the same everywhere: one row
 * with the reason the primary is disabled at its start (secondary ink, wrapping in its own column) and the end-aligned
 * buttons: a ghost Cancel, any secondary actions, the one primary. Below 640 px the reason sits above the buttons.
 * The header and footer draw no rules; the body shows a hairline only where it scrolls under them (`useScrollEdges`).
 *
 * `page` fills the window for a form that is one long document (the policy editor): the content sits in a centred
 * reading column, and from 640 px the reason and the buttons move to the end of the header bar, so they stay in view
 * while the document scrolls. Below 640 px it keeps the footer every drawer has there.
 */
export function FormDrawer({
  title, subtitle, size = "default", isFrameless, isOpen = true, onClose, onSubmit, submitLabel, cancelLabel = i18n.t("shell-home:dialog.cancel"), cancelIsBack, isSubmitting,
  isSecondarySubmitting = false, isDirty, error, disabledReason, onMissing, isSubmitDisabled = false, inlineFooterActions, secondaryActions, controlSize, onFormChange, formRef,
  returnFocusFallbackRef, stepKey, onBack, backLabel = commonText("dialog.back"), isBackDisabled = false, children,
}: {
  title: string;
  /** The line under the title: a short phrase, or one line of facts (`InlineFacts`), such as a reference and its kind. */
  subtitle?: ReactNode;
  size?: "default" | "wide" | "page";
  isFrameless?: boolean;
  isOpen?: boolean;
  onClose: () => void;
  /** Absent when the drawer only shows a record and offers no single save. */
  onSubmit?: () => void;
  submitLabel?: string;
  /** The ghost button that closes the drawer: `Close` where nothing is left to cancel. */
  cancelLabel?: string;
  /** Closing this nested step returns to the form it came from. */
  cancelIsBack?: boolean;
  isSubmitting: boolean;
  /** True while a footer action other than the primary saves, such as "Save & submit". It is held like `isSubmitting` when a save is refused. */
  isSecondarySubmitting?: boolean;
  /** True once the input differs from what the drawer opened with: closing then asks to discard it. */
  isDirty: boolean;
  /** A failure that belongs to no field. */
  error?: string;
  /**
   * Why nothing can be saved now, when no field can fix it (no permission, still loading, nothing changed). It shows
   * above the buttons and keeps the primary from submitting.
   */
  disabledReason?: string;
  /** Set while a field still needs input: the primary stays on, and pressing it calls this instead of `onSubmit`. */
  onMissing?: () => void;
  /** Keeps the primary from submitting while something loads and nothing is missing. */
  isSubmitDisabled?: boolean;
  /** Keep a natural-width pair with true, or share the available phone row with "share". */
  inlineFooterActions?: boolean | "share";
  /** Actions between Cancel and the primary, such as `Back` in a stepped drawer. */
  secondaryActions?: ReactNode;
  /** Sizes the fields; the footer buttons keep the default size. */
  controlSize?: ElementSize;
  onFormChange?: () => void;
  /** The form element, for a caller that moves focus to a field inside it. */
  formRef?: RefObject<HTMLFormElement | null>;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  /**
   * Identifies the active step inside a stepped drawer so validation summaries and deferred auth refusals settle on
   * step change, and a double-click on Continue never presses the next step's primary. Every stepped drawer passes it.
   */
  stepKey?: string;
  /**
   * A stepped drawer's Back, the first action after Cancel; absent on the first step. It waits while the drawer saves
   * or a refused save holds it, because leaving the step would settle the refusal and close the drawer with what was
   * entered, and a note says why.
   */
  onBack?: () => void;
  backLabel?: string;
  isBackDisabled?: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation("shell-home");
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const isNarrow = useIsNarrow();
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const formNodeRef = useRef<HTMLFormElement | null>(null);
  const summaryRef = useRef<HTMLDivElement | null>(null);
  const [summaryErrors, setSummaryErrors] = useState<FormErrorSummaryItem[]>([]);
  const [summaryActive, setSummaryActive] = useState(false);
  const [submitTick, setSubmitTick] = useState(0);
  const [focusSummaryTick, setFocusSummaryTick] = useState(0);
  const [authError, setAuthError] = useState<FormAuthErrorKind | null>(null);
  const [authErrorTick, setAuthErrorTick] = useState(0);
  /** A retry after a refusal ended without saving and without a new refusal: the refusal it retried still stands. */
  const [retryFailed, setRetryFailed] = useState(false);
  const awaitingErrorsRef = useRef(0);
  const effectiveOpenRef = useRef(effectiveOpen);
  effectiveOpenRef.current = effectiveOpen;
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
  const saveActionActiveRef = useRef(false);
  /** The click count of the last click in the form, and the step it began on: see `submit`. */
  const clickCountRef = useRef(1);
  const gestureStepRef = useRef(stepKey);
  const explicitDismissRef = useRef(false);
  const retryStateRef = useRef<"none" | "failed" | "retrying">("none");
  /** A refusal reached the session while a retry was saving: it counts once that retry ends with the drawer still open. */
  const refusedInRetryRef = useRef(false);
  const deferredAuthRef = useRef<FormAuthDeferred | null>(null);
  /** The same member's new session, applied when the drawer closes. */
  const heldSessionChangeRef = useRef<(() => void) | null>(null);
  const [footerSlot, setFooterSlot] = useState<HTMLElement | null>(null);
  const [headerSlot, setHeaderSlot] = useState<HTMLElement | null>(null);
  const syncDrawerDialog = useDrawerPresenceSync(effectiveOpen, presence, dialogElRef);
  const isClosing = useDrawerClosingState(effectiveOpen, dialogElRef);
  const setScrollEdgesEl = useScrollEdges(effectiveOpen || isClosing);
  useRestoreOverlayFocus(effectiveOpen, returnFocusFallbackRef, dialogElRef);
  useTrackUnsavedChanges(effectiveOpen && isDirty, title);
  const setFormNode = useCallback((node: HTMLElement | null) => {
    const form = node instanceof HTMLFormElement ? node : null;
    formNodeRef.current = form;
    if (formRef) formRef.current = form;
    const dialog = node?.closest<HTMLDialogElement>("dialog") ?? null;
    dialogElRef.current = dialog;
    syncDrawerDialog(dialog);
  }, [formRef, syncDrawerDialog]);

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
      if (effectiveOpen && retryStateRef.current === "retrying") retryStateRef.current = "failed";
      return;
    }
    if (!effectiveOpen || retryStateRef.current !== "retrying") return;
    // A retry that ends for another reason (a 400, 404, 409 or 503) leaves the drawer open: the refusal still stands,
    // so a later close dismisses it. A retry that saves closes the drawer in the same update or the next frame.
    const frame = window.requestAnimationFrame(() => {
      if (
        effectiveOpenRef.current && retryStateRef.current === "retrying"
        && !isSubmittingRef.current && !isSecondarySubmittingRef.current
      ) {
        retryStateRef.current = "failed";
        setRetryFailed(true);
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isSubmitting, isSecondarySubmitting, effectiveOpen]);

  useEffect(() => {
    const inFlight = () => isSubmittingRef.current || isSecondarySubmittingRef.current;
    const saving = () => inFlight() || saveActionActiveRef.current;
    const showAuthError = (kind: FormAuthErrorKind | null) => {
      authErrorRef.current = kind;
      setAuthError(kind);
    };
    return registerFormAuthGuard({
      isGuardingSave: () =>
        effectiveOpenRef.current
        && (saving() || authErrorRef.current !== null || deferredAuthRef.current !== null),
      isGuardingSessionEnd: () =>
        effectiveOpenRef.current && (saving() || (authErrorRef.current === 401 && isDirtyRef.current)),
      isGuardingDraft: () =>
        effectiveOpenRef.current
        && (isDirtyRef.current || saving() || authErrorRef.current !== null || deferredAuthRef.current !== null),
      defer: (kind, deferred, options) => {
        if (options?.updateOnly && deferredAuthRef.current === null) return;
        deferredAuthRef.current = deferred;
        // A refusal that arrives while a retry saves waits for that retry: if it saves and closes the drawer, the retry stands.
        if (retryStateRef.current === "retrying" && inFlight()) refusedInRetryRef.current = true;
        else retryStateRef.current = "failed";
        // A refusal repeated while its banner shows leaves the drawer where the member is.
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
  }, []);

  useEffect(() => () => {
    settleDeferredAuth();
  }, [settleDeferredAuth]);

  const stepKeyRef = useRef(stepKey);
  useEffect(() => {
    if (stepKeyRef.current === stepKey) return;
    stepKeyRef.current = stepKey;
    // Pressing Continue is not a save: left set, a step whose primary starts disabled would hold the drawer as saving.
    saveActionActiveRef.current = false;
    awaitingErrorsRef.current = 0;
    setSummaryErrors([]);
    setSummaryActive(false);
    setSubmitTick(0);
    setFocusSummaryTick(0);
    if (deferredAuthRef.current !== null || authErrorRef.current !== null) {
      if (!explicitDismissRef.current && retryStateRef.current === "retrying") {
        const deferred = deferredAuthRef.current;
        deferredAuthRef.current = null;
        retryStateRef.current = "none";
        saveActionActiveRef.current = false;
        refusedInRetryRef.current = false;
        authErrorRef.current = null;
        setAuthError(null);
        setRetryFailed(false);
        deferred?.onCancel?.();
      } else {
        authErrorRef.current = null;
        setAuthError(null);
        settleDeferredAuth();
      }
    }
  }, [stepKey, settleDeferredAuth]);

  useEffect(() => {
    if (effectiveOpen) {
      clearToasts();
    } else {
      setSummaryErrors([]);
      setSummaryActive(false);
      setSubmitTick(0);
      setFocusSummaryTick(0);
      setAuthError(null);
      awaitingErrorsRef.current = 0;
      settleDeferredAuth();
    }
  }, [effectiveOpen, settleDeferredAuth]);

  useEffect(() => {
    if (isSubmitting || isSubmitDisabled || !saveActionActiveRef.current) return;
    const frame = window.requestAnimationFrame(() => {
      if (!isSubmittingRef.current && !isSubmitDisabledRef.current) {
        saveActionActiveRef.current = false;
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isSubmitting, isSubmitDisabled, submitTick]);

  useEffect(() => {
    if (authErrorTick === 0 || !effectiveOpen || authError === null) return;
    const frame = window.requestAnimationFrame(() => {
      formNodeRef.current
        ?.querySelector<HTMLElement>('[role="alert"]:not([data-astryx-modal-live-region])')
        ?.scrollIntoView({ block: "nearest" });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [authErrorTick, effectiveOpen, authError]);

  /**
   * The buttons stay in view anywhere in a long form, so a save that fails while the reader is far down brings its
   * banner into view, as a refused save does.
   */
  useEffect(() => {
    if (!effectiveOpen || !error || isSubmitting) return;
    const frame = window.requestAnimationFrame(() => {
      formNodeRef.current
        ?.querySelector<HTMLElement>('[role="alert"]:not([data-astryx-modal-live-region])')
        ?.scrollIntoView({ block: "center" });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [effectiveOpen, error, isSubmitting]);

  useEffect(() => {
    if (!isSubmitting) return;
    awaitingErrorsRef.current = 0;
    setSummaryErrors([]);
    setSummaryActive(false);
  }, [isSubmitting]);

  const applySubmitHarvest = useCallback((harvested: FormErrorSummaryItem[]) => {
    if (harvested.length >= 2) {
      awaitingErrorsRef.current = 0;
      setSummaryErrors(harvested);
      setSummaryActive(true);
      setFocusSummaryTick((count) => count + 1);
      return true;
    }
    if (harvested.length === 1) {
      awaitingErrorsRef.current = 0;
      setSummaryErrors([]);
      setSummaryActive(false);
      harvested[0]!.focus();
      return true;
    }
    setSummaryErrors([]);
    setSummaryActive(false);
    return false;
  }, []);

  useEffect(() => {
    if (submitTick === 0 || !effectiveOpen || isSubmitting) return;
    const form = formNodeRef.current;
    if (!form) return;
    const harvested = harvestFormErrors(form, summaryRef.current);
    if (applySubmitHarvest(harvested)) return;

    // A form whose submit handler flips validation state asynchronously gets one frame to render its errors.
    awaitingErrorsRef.current = submitTick;
    const observer = new MutationObserver((records) => {
      if (awaitingErrorsRef.current !== submitTick) return;
      const summaryNode = summaryRef.current;
      if (summaryNode && records.every((record) => summaryNode.contains(record.target))) return;
      const next = harvestFormErrors(form, summaryNode);
      if (next.length > 0) {
        observer.disconnect();
        applySubmitHarvest(next);
      }
    });
    observer.observe(form, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["aria-invalid", "data-type", "aria-describedby"],
    });
    const frame = window.requestAnimationFrame(() => {
      if (awaitingErrorsRef.current === submitTick) awaitingErrorsRef.current = 0;
      observer.disconnect();
    });
    return () => {
      window.cancelAnimationFrame(frame);
      observer.disconnect();
    };
  }, [submitTick, effectiveOpen, isSubmitting, applySubmitHarvest]);

  useEffect(() => {
    if (focusSummaryTick === 0 || !effectiveOpen) return;
    // Schedule after callers' own requestAnimationFrame invalid-field focusers so the error summary keeps focus.
    const frame = window.requestAnimationFrame(() => {
      const node = summaryRef.current;
      if (!node || !node.isConnected) return;
      node.scrollIntoView({ block: "nearest" });
      node.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [focusSummaryTick, effectiveOpen]);

  // Keep an open error summary aligned as the member fixes fields, without stealing focus.
  useEffect(() => {
    if (!summaryActive || !effectiveOpen || isSubmitting) return;
    const form = formNodeRef.current;
    if (!form) return;
    const sync = () => {
      const next = harvestFormErrors(form, summaryRef.current);
      if (next.length === 0) {
        setSummaryErrors([]);
        setSummaryActive(false);
      } else {
        setSummaryErrors((current) => (sameErrorSummary(current, next) ? current : next));
      }
    };
    const observer = new MutationObserver((records) => {
      const summaryNode = summaryRef.current;
      if (summaryNode && records.every((record) => summaryNode.contains(record.target))) return;
      sync();
    });
    observer.observe(form, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["aria-invalid", "data-type", "aria-describedby"],
    });
    return () => observer.disconnect();
  }, [summaryActive, effectiveOpen, isSubmitting]);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    {
      title,
      subtitle,
      size,
      isFrameless,
      submitLabel,
      cancelLabel,
      cancelIsBack,
      error,
      disabledReason,
      secondaryActions,
      controlSize,
      hasSubmit: Boolean(onSubmit),
      children,
    },
    isClosing,
  );

  const blocked = Boolean(retained.disabledReason) || isSubmitDisabled;
  const refusalHeld = effectiveOpen && (authError !== null || (retryFailed && !isSubmitting && !isSecondarySubmitting));
  const backAction = onBack ? (
    <BackLink
      label={backLabel}
      variant="secondary"
      isDisabled={isSubmitting || isSecondarySubmitting || isBackDisabled || refusalHeld}
      aria-describedby={refusalHeld ? BACK_HELD_NOTE_ID : undefined}
      onClick={onBack}
    />
  ) : null;

  const { confirming, requestClose, guardLink, keepEditing, discard } = useDiscardOnClose({
    isOpen: effectiveOpen,
    isSubmitting,
    isClosing,
    checkDirty: () => isDirtyRef.current,
    onClose: () => {
      explicitDismissRef.current = true;
      onClose();
    },
  });

  const requestCloseRef = useRef(requestClose);
  requestCloseRef.current = requestClose;

  useEffect(() => {
    if (!effectiveOpen) return;
    const request = () => requestCloseRef.current();
    openDrawerCloseRequests.push(request);
    return () => {
      const index = openDrawerCloseRequests.indexOf(request);
      if (index >= 0) openDrawerCloseRequests.splice(index, 1);
    };
  }, [effectiveOpen]);

  // A browser traversal can unmount the screen without calling the drawer's close handler.
  // Keep the current entry and let the top drawer handle Back like Escape. Saves and
  // link clicks use push/replace and already have their own close paths.
  const router = useRouter({ warn: false });
  useEffect(() => {
    if (!router || !effectiveOpen || !isDirty || isClosing) return;
    return router.history.block({
      enableBeforeUnload: true,
      blockerFn: ({ action }) => {
        if (action === "PUSH" || action === "REPLACE") return false;
        return requestOpenFormDrawerClose();
      },
    });
  }, [router, effectiveOpen, isDirty, isClosing]);

  // Safety net if focus falls outside this modal FormDrawer (e.g. to document.body after a child
  // field swaps on open): Escape still requests close unless another active modal or popup is open.
  useEffect(() => {
    if (!effectiveOpen || confirming) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      const dialog = dialogElRef.current;
      if (!dialog || !dialog.isConnected || !dialog.open) return;
      if (dialog.contains(document.activeElement)) return;
      for (const modal of document.querySelectorAll<HTMLDialogElement>(ACTIVE_MODAL_SELECTOR)) {
        if (modal !== dialog) return;
      }
      if (hasOpenMenuOrListbox()) return;
      event.preventDefault();
      requestCloseRef.current();
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [effectiveOpen, confirming]);

  /** Notes the click for `submit`, then asks to discard changed input before a link inside the drawer leaves it. */
  function handleClickCapture(event: MouseEvent) {
    clickCountRef.current = event.detail;
    if (event.detail <= 1) gestureStepRef.current = stepKey;
    guardLink(event);
  }

  /** Discarding is an explicit dismissal, also when the link it follows leaves the drawer for the route to close. */
  function discardChanges() {
    explicitDismissRef.current = true;
    discard();
  }

  function beginSaveAttempt() {
    saveActionActiveRef.current = true;
    startRetry();
  }

  function submit(event: SyntheticEvent) {
    event.preventDefault();
    // The second click of a double-click on a step's primary lands on the next step's primary: it is not a press of that one.
    if (clickCountRef.current > 1 && gestureStepRef.current !== stepKey) return;
    if (effectiveOpen && !isSubmitting && !blocked) {
      if (onMissing) {
        setSubmitTick((count) => count + 1);
        onMissing();
        return;
      }
      beginSaveAttempt();
      setSubmitTick((count) => count + 1);
      onSubmit?.();
    }
  }

  function handleFormChange() {
    awaitingErrorsRef.current = 0;
    onFormChange?.();
  }

  const isPage = retained.size === "page";
  /** A page keeps its actions in the header bar while there is room beside the title. */
  const actionsInHeader = isPage && !isNarrow;
  const CancelAction = retained.cancelIsBack ? BackLink : Button;
  const actions = (
    <VStack gap={2}>
      <div ref={setFooterSlot} className="oc-drawer-footer-slot" />
      {backAction && refusalHeld && (
        <Text id={BACK_HELD_NOTE_ID} type="supporting" role="status">
          {t("refusedSave.back", {
            submit: retained.submitLabel ?? t("refusedSave.saving"),
            cancel: retained.cancelLabel,
          })}
        </Text>
      )}
      <div className="oc-overlay-footer-row">
        {retained.disabledReason && (
          <Text type="supporting" color="secondary" role="status" className="oc-overlay-footer-reason">{retained.disabledReason}</Text>
        )}
        <OverlayFooterActions
          inlinePair={inlineFooterActions}
          cancelAction={
            <CancelAction label={retained.cancelLabel} variant="secondary" isDisabled={isSubmitting} onClick={requestClose} />
          }
          secondaryActions={backAction ? <>{backAction}{retained.secondaryActions}</> : retained.secondaryActions}
          primaryAction={retained.hasSubmit && retained.submitLabel ? (
            <Button type="submit" label={retained.submitLabel} variant="primary" isLoading={isSubmitting} isDisabled={blocked} />
          ) : undefined}
        />
      </div>
    </VStack>
  );
  const drawerWidth = isPage ? PAGE_DRAWER_WIDTH : retained.size === "wide" ? WIDE_DRAWER_WIDTH : undefined;

  const drawerNode = (
    <Drawer isOpen={effectiveOpen} label={retained.title} purpose="info" side="end" className={isPage ? "oc-panel oc-panel-form oc-panel-page" : retained.isFrameless ? "oc-panel oc-panel-form oc-panel-plain" : "oc-panel oc-panel-form"} width={drawerWidth}
      experimental={{ isFullWidthOnMobile: true }} onOpenChange={(open) => { if (!open) requestClose(); }}>
      <OverlayPresenceReset>
        <VStack as="form" ref={setFormNode} height="100%" onSubmit={submit} onChange={handleFormChange} onClickCapture={handleClickCapture} {...noValidate}>
          <SizeProvider value={retained.controlSize ?? null}>
            <Layout
              header={(
                <>
                  {actionsInHeader ? (
                    <div className="oc-panel-page-bar">
                      <DrawerHeader title={retained.title} subtitle={retained.subtitle} hasDivider={false} />
                      {actions}
                    </div>
                  ) : (
                    <DrawerHeader title={retained.title} subtitle={retained.subtitle} hasDivider={false} onOpenChange={isSubmitting ? undefined : requestClose} />
                  )}
                  <div ref={setHeaderSlot} className="oc-drawer-header-slot" />
                </>
              )}
              content={(
                <LayoutContent ref={setScrollEdgesEl} className="oc-form-drawer-content oc-overlay-body">
                  <FormLayout defaultOptionality="required">
                    {effectiveOpen && summaryErrors.length > 0 && (
                      <FormErrorSummary items={summaryErrors} summaryRef={summaryRef} />
                    )}
                    {effectiveOpen && authError ? (
                      <Banner
                        status="error"
                        role="alert"
                        collapsible={false}
                        title={authError === 401 ? t("refusedSave.expired") : t("refusedSave.denied")}
                        description={authError === 401
                          ? t("refusedSave.signIn")
                          : t("refusedSave.checkRole")}
                      />
                    ) : retained.error ? (
                      <Banner status="error" role="alert" title={retained.error} />
                    ) : null}
                    <HeaderSlot.Provider value={headerSlot}>
                      <FooterSlot.Provider value={footerSlot}>{retained.children}</FooterSlot.Provider>
                    </HeaderSlot.Provider>
                  </FormLayout>
                </LayoutContent>
              )}
              footer={actionsInHeader ? undefined : <LayoutFooter hasDivider={false}>{actions}</LayoutFooter>}
            />
          </SizeProvider>
        </VStack>
        <DiscardChangesDialog isOpen={confirming} subject={retained.title} onKeepEditing={keepEditing} onDiscard={discardChanges} />
      </OverlayPresenceReset>
    </Drawer>
  );

  const portalTarget = getOverlayPortalContainer();
  return (
    <RefusalHeld.Provider value={refusalHeld}>
      {portalTarget ? createPortal(drawerNode, portalTarget) : drawerNode}
    </RefusalHeld.Provider>
  );
}
