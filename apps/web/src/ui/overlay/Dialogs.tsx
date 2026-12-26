import { BackLink } from "../layout/BackLink";
import { Facts, type FactItem } from "../layout/Facts";
import { i18n } from "../../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
  type SyntheticEvent,
} from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { hasLeftSubmit } from "../../shared/formFocus";
import { UNSAVED_MANAGED_ATTR, useTrackUnsavedChanges } from "../../shared/unsavedChanges";
import { clearToasts } from "../feedback";
import "../ui.css";
import { harvestFormErrors } from "../forms/FormErrorSummary";
import { useFocusableScrollRegion } from "../useFocusableScrollRegion";
import { useDialogDirtyDetection } from "./dialogDirty";
import {
  getOverlayPortalContainer,
  OverlayPresenceReset,
  useOverlayPresence,
  useRetainedWhileOpen,
  type OverlayPresenceRegistry,
} from "./OverlayPresence";
import { OverlayFooterActions } from "./OverlayFooterActions";
import { useDialogExitTransition } from "./useDialogExitTransition";
import { SessionLock } from "./SessionLock";
import { useDiscardOnClose } from "./useDiscardOnClose";
import { useHoldBack } from "./useHoldBack";
import { useRefusedSave } from "./useRefusedSave";
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";
import { useShowFailedSave } from "./useShowFailedSave";
import { useScrollEdges } from "./useScrollEdges";

/** Every dialog is as wide as claude.ai's: the theme's `--oc-dialog-width` (520 px). */
const DIALOG_WIDTH = "var(--oc-dialog-width)";

function useManagedDialog(
  effectiveOpen: boolean,
  presence: OverlayPresenceRegistry | null,
  returnFocusFallbackRef?: RefObject<HTMLElement | null>,
): {
  renderedOpen: boolean;
  isClosing: boolean;
  setDialogNode: (dialog: HTMLDialogElement | null) => void;
} {
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const registeredDialogRef = useRef<HTMLDialogElement | null>(null);
  const lastRegisteredDialogRef = useRef<HTMLDialogElement | null>(null);
  const renderedOpenRef = useRef(effectiveOpen);

  const handleExited = useCallback(() => {
    const dialog = lastRegisteredDialogRef.current ?? dialogElRef.current;
    lastRegisteredDialogRef.current = null;
    presence?.notifyClosed(dialog);
  }, [presence]);

  const { renderedOpen, isClosing } = useDialogExitTransition(effectiveOpen, dialogElRef, handleExited);
  renderedOpenRef.current = renderedOpen;
  useRestoreOverlayFocus(effectiveOpen, returnFocusFallbackRef, dialogElRef);

  const setDialogNode = useCallback((dialog: HTMLDialogElement | null) => {
    const previous = dialogElRef.current;
    if (previous && previous !== dialog && registeredDialogRef.current === previous) {
      presence?.unregisterDialog(previous);
      registeredDialogRef.current = null;
    }
    dialogElRef.current = dialog;
    if (dialog && renderedOpenRef.current && registeredDialogRef.current !== dialog) {
      if (registeredDialogRef.current) {
        presence?.unregisterDialog(registeredDialogRef.current);
      }
      if (presence) {
        presence.registerDialog(dialog, { managedExit: true });
        registeredDialogRef.current = dialog;
        lastRegisteredDialogRef.current = dialog;
      }
    }
  }, [presence]);

  useLayoutEffect(() => {
    const registered = registeredDialogRef.current;
    if (!renderedOpen) {
      if (registered) {
        presence?.unregisterDialog(registered);
        registeredDialogRef.current = null;
      }
      return;
    }
    const dialog = dialogElRef.current;
    if (dialog && dialog !== registered) {
      if (registered) {
        presence?.unregisterDialog(registered);
      }
      if (presence) {
        presence.registerDialog(dialog, { managedExit: true });
        registeredDialogRef.current = dialog;
        lastRegisteredDialogRef.current = dialog;
      }
    }
  }, [renderedOpen, presence]);

  useEffect(() => {
    return () => {
      const dialog = registeredDialogRef.current ?? lastRegisteredDialogRef.current;
      if (dialog) {
        presence?.unregisterDialog(dialog);
      }
      registeredDialogRef.current = null;
      lastRegisteredDialogRef.current = null;
    };
  }, [presence]);

  return { renderedOpen, isClosing, setDialogNode };
}

export type FormDialogProps = {
  title: string;
  subtitle?: string;
  isOpen?: boolean;
  onClose: () => void;
  onSubmit?: () => void;
  submitLabel?: string;
  submitVariant?: "primary" | "destructive";
  cancelLabel?: string;
  isSubmitting?: boolean;
  /** Set while the submission can still be stopped: Cancel then stays on, and closing the dialog calls this at once. */
  onStop?: () => void;
  isSubmitDisabled?: boolean;
  /** Why nothing can be saved now, when no field can fix it. */
  disabledReason?: string;
  /** Set while a field still needs input: the submit button stays on, and pressing it calls this instead of `onSubmit`. */
  onMissing?: () => void;
  error?: string;
  /**
   * Optional explicit dirty state (same name and meaning as `FormDrawer`'s `isDirty`).
   * When passed, it wins over automatic DOM dirty detection; when omitted, text, reason,
   * and multi-field or multi-choice dialogs detect changes automatically.
   */
  isDirty?: boolean;
  /** Places initial focus on Cancel in destructive dialogs where Cancel is the safe default. */
  autoFocusCancel?: boolean;
  /** Optional custom footer; overrides the default Cancel / Submit footer. */
  footer?: ReactNode;
  secondaryActions?: ReactNode;
  formRef?: RefObject<HTMLFormElement | null>;
  /** Optional accessible name applied to the inner `<form>` element. */
  formAriaLabel?: string;
  /** When false, renders children in `VStack gap={4}` without wrapping in `FormLayout`. */
  useFormLayout?: boolean;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  children: ReactNode;
};

/**
 * Standard form dialog (LAYOUT-SPEC §2 and §3, [B:DialogFormDialog:38, 56, 68, 77]):
 * `Dialog purpose="info"` (a press on the dim cancels it, asking first when input changed) at the theme dialog width, `Layout` with `DialogHeader`, `LayoutContent` (`gap={4}` + `FormLayout`),
 * and `LayoutFooter` holding end-aligned `Actions`. Keeps content visible through its exit transition.
 */
export function FormDialog({
  title,
  subtitle,
  isOpen = true,
  onClose,
  onSubmit,
  submitLabel,
  submitVariant = "primary",
  cancelLabel = i18n.t("shell-home:dialog.cancel"),
  isSubmitting = false,
  onStop,
  isSubmitDisabled = false,
  disabledReason,
  onMissing,
  error,
  isDirty,
  autoFocusCancel = false,
  footer,
  secondaryActions,
  formRef,
  formAriaLabel,
  useFormLayout = true,
  returnFocusFallbackRef,
  children,
}: FormDialogProps) {
  const { t } = useTranslation("shell-home");
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const { renderedOpen, isClosing, setDialogNode } = useManagedDialog(
    effectiveOpen,
    presence,
    returnFocusFallbackRef,
  );
  const [bodyEl, setBodyEl] = useState<HTMLElement | null>(null);
  const setScrollEdgesEl = useScrollEdges(renderedOpen);

  const { isDirty: effectiveDirty, checkDirtyNow } = useDialogDirtyDetection({
    isOpen: effectiveOpen,
    isSubmitting,
    error,
    explicitIsDirty: isDirty,
    bodyEl,
    children,
  });

  const bodyRef = useRef<HTMLElement | null>(null);
  bodyRef.current = bodyEl;
  const refused = useRefusedSave({ isOpen: effectiveOpen, isDirty: checkDirtyNow, isSubmitting, isSubmitDisabled, rootRef: bodyRef });
  useShowFailedSave({ isOpen: effectiveOpen, error, isSubmitting, rootRef: bodyRef });

  const { confirming, requestClose, guardLink, keepEditing, discard } = useDiscardOnClose({
    isOpen: effectiveOpen,
    isSubmitting,
    isClosing,
    checkDirty: checkDirtyNow,
    onClose: () => {
      refused.dismiss();
      onClose();
    },
  });
  useHoldBack({ isOpen: effectiveOpen, isDirty: effectiveDirty && !isClosing, requestClose });

  /** Discarding is an explicit dismissal, also when the link it follows leaves the dialog for the route to close. */
  function discardChanges() {
    refused.dismiss();
    discard();
  }

  useTrackUnsavedChanges(effectiveOpen && effectiveDirty, title);

  useEffect(() => {
    if (effectiveOpen) clearToasts();
  }, [effectiveOpen]);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    {
      title,
      subtitle,
      submitLabel,
      submitVariant,
      cancelLabel,
      autoFocusCancel,
      disabledReason,
      error,
      footer,
      secondaryActions,
      formAriaLabel,
      useFormLayout,
      children,
      hasSubmit: Boolean(onSubmit),
    },
    renderedOpen,
  );

  const blocked = Boolean(retained.disabledReason) || isSubmitDisabled;

  /** The last press that has not found a field to move to yet, and what had the focus then. */
  const pressRef = useRef<{ form: HTMLFormElement; submittedFrom: Element | null } | null>(null);
  const isSubmittingRef = useRef(isSubmitting);
  isSubmittingRef.current = isSubmitting;

  /** Moves to the first field that needs input, unless the person has gone to another control since the press. */
  const focusFirstError = useCallback(() => {
    const press = pressRef.current;
    if (!press?.form.isConnected || isSubmittingRef.current) return;
    const first = harvestFormErrors(press.form)[0];
    if (!first) return;
    pressRef.current = null;
    if (!hasLeftSubmit(press.form, press.submittedFrom)) first.focus();
  }, []);

  // A save the server refused because of a field moves there once the answer is in, as in a drawer.
  useEffect(() => {
    if (!effectiveOpen) pressRef.current = null;
    if (isSubmitting || !pressRef.current) return;
    const frame = requestAnimationFrame(focusFirstError);
    return () => cancelAnimationFrame(frame);
  }, [effectiveOpen, isSubmitting, focusFirstError]);

  const stop = isSubmitting && !isClosing ? onStop : undefined;
  const isHeld = (isSubmitting && !stop) || isClosing;
  const close = (open: boolean) => { if (!open) (stop ?? requestClose)(); };

  function handleSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isSubmitting || isClosing || blocked || refused.isSaveStarted()) return;
    pressRef.current = { form: event.currentTarget, submittedFrom: document.activeElement };
    if (onMissing) {
      onMissing();
    } else {
      refused.beginSave();
      onSubmit?.();
    }
    // A press that saved nothing because a field needs input moves there, as in a drawer.
    requestAnimationFrame(focusFirstError);
  }

  const body = (
    <VStack ref={setBodyEl} gap={4}>
      {refused.isDenied
        ? <Banner status="error" role="alert" collapsible={false} title={t("refusedSave.denied")} description={t("refusedSave.checkRole")} />
        : retained.error && <Banner status="error" role="alert" title={retained.error} />}
      {retained.useFormLayout
        ? <FormLayout defaultOptionality="required">{retained.children}</FormLayout>
        : retained.children}
    </VStack>
  );

  const hasCustomFooter = retained.footer !== undefined;
  const footerSlot = hasCustomFooter && !retained.footer ? undefined : (
    <LayoutFooter hasDivider={false}>
      <div className="oc-overlay-footer-row">
        {retained.disabledReason && (
          <Text type="supporting" color="secondary" role="status" className="oc-overlay-footer-reason">{retained.disabledReason}</Text>
        )}
        {hasCustomFooter ? (
          <OverlayFooterActions>{retained.footer}</OverlayFooterActions>
        ) : (
          <OverlayFooterActions
            cancelAction={(
              <Button
                label={retained.cancelLabel}
                variant="ghost"
                isDisabled={isHeld}
                data-autofocus={retained.autoFocusCancel ? "" : undefined}
                onClick={() => close(false)}
              />
            )}
            secondaryActions={retained.secondaryActions}
            primaryAction={retained.hasSubmit && retained.submitLabel ? (
              <Button
                type="submit"
                label={retained.submitLabel}
                variant={retained.submitVariant}
                isLoading={isSubmitting}
                isDisabled={blocked || isClosing}
              />
            ) : undefined}
          />
        )}
      </div>
    </LayoutFooter>
  );

  const layout = (
    <OverlayPresenceReset>
      <Layout
        header={<DialogHeader title={retained.title} subtitle={retained.subtitle} hasDivider={false} onOpenChange={isHeld ? undefined : close} />}
        content={<LayoutContent ref={setScrollEdgesEl} className="oc-overlay-body">{body}</LayoutContent>}
        footer={footerSlot}
      />
    </OverlayPresenceReset>
  );

  const formProps = { [UNSAVED_MANAGED_ATTR]: "true" };

  return (
    <>
      <Dialog ref={setDialogNode} isOpen={effectiveOpen} onOpenChange={close} purpose="info" width={DIALOG_WIDTH}>
        {renderedOpen ? (
          retained.hasSubmit ? (
            <form
              className="oc-dialog-form"
              ref={formRef}
              aria-label={retained.formAriaLabel}
              onSubmit={handleSubmit}
              onClickCapture={guardLink}
              noValidate
              {...formProps}
            >
              {layout}
            </form>
          ) : (
            <div className="oc-dialog-form" onClickCapture={guardLink}>{layout}</div>
          )
        ) : null}
      </Dialog>
      {(renderedOpen || confirming) ? (
        <OverlayPresenceReset>
          <DiscardChangesDialog
            isOpen={confirming}
            subject={retained.title}
            onKeepEditing={keepEditing}
            onDiscard={discardChanges}
          />
        </OverlayPresenceReset>
      ) : null}
      {refused.isSessionEnded && <SessionLock onDiscard={() => { discardChanges(); refused.abandon(); }} />}
    </>
  );
}

export type ConfirmDialogProps = {
  isOpen?: boolean;
  onClose: () => void;
  title: string;
  /** Consequence sentence(s) describing what changes and what stays. */
  description: ReactNode;
  /** The records the action touches, one per line, where the title only counts them. */
  items?: readonly string[];
  /** What the action confirms, as labelled rows, where the reader has to check each value. */
  facts?: readonly FactItem[];
  actionLabel: string;
  actionVariant?: "primary" | "destructive";
  cancelLabel?: string;
  cancelIsBack?: boolean;
  isBusy?: boolean;
  /** What the description depends on is still being read: the action waits, and closing stays possible. */
  isChecking?: boolean;
  /** Optional error message displayed in an error Banner above the actions when a confirm action fails. */
  error?: string;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onConfirm: () => void;
};

/**
 * Confirmation dialog built on Astryx `Dialog` (`role="alertdialog"`, `purpose="form"`, the theme dialog width;
 * LAYOUT-SPEC §2 and §3, DESIGN 1.8 & Pattern 11). Destructive and hard-to-undo actions confirm
 * through this wrapper only, keeping the dialog open with an error `Banner` above the actions on failure.
 */
export function ConfirmDialog({
  isOpen = true,
  onClose,
  title,
  description,
  items,
  facts,
  actionLabel,
  actionVariant,
  cancelIsBack,
  cancelLabel = i18n.t("shell-home:dialog.cancel"),
  isBusy = false,
  isChecking = false,
  error,
  returnFocusFallbackRef,
  onConfirm,
}: ConfirmDialogProps) {
  const titleId = useId();
  const descriptionId = useId();
  const itemsId = useId();
  const factsId = useId();
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const { renderedOpen, isClosing, setDialogNode } = useManagedDialog(
    effectiveOpen,
    presence,
    returnFocusFallbackRef,
  );

  useEffect(() => {
    if (effectiveOpen) clearToasts();
  }, [effectiveOpen]);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    { title, description, items, facts, actionLabel, actionVariant, cancelLabel, cancelIsBack, error },
    renderedOpen,
  );

  const CancelAction = retained.cancelIsBack ? BackLink : Button;
  const cancelButton = (
    <CancelAction
      label={retained.cancelLabel}
      variant="secondary"
      isDisabled={isBusy || isClosing}
      data-autofocus=""
      onClick={() => { if (!isBusy && !isClosing) onClose(); }}
    />
  );
  const actionButton = (
    <Button
      label={retained.actionLabel}
      variant={retained.actionVariant ?? "destructive"}
      isLoading={isBusy || isChecking}
      isDisabled={isClosing}
      onClick={(event) => {
        // The second click of a double click can come before the first one has set `isBusy`: it would send twice.
        if (event.detail < 2 && !isBusy && !isChecking && !isClosing) onConfirm();
      }}
    />
  );

  const alertNode = (
    <Dialog
      ref={setDialogNode}
      isOpen={effectiveOpen}
      onOpenChange={(open) => { if (!open && !isBusy && !isClosing) onClose(); }}
      width={DIALOG_WIDTH}
      purpose="form"
      role="alertdialog"
      aria-labelledby={renderedOpen ? titleId : undefined}
      aria-describedby={renderedOpen ? `${descriptionId}${retained.items?.length ? ` ${itemsId}` : ""}${retained.facts?.length ? ` ${factsId}` : ""}` : undefined}
    >
      {renderedOpen ? (
        <OverlayPresenceReset>
          <Layout
            content={(
              <LayoutContent>
                <VStack gap={3}>
                  <Heading level={2} id={titleId}>{retained.title}</Heading>
                  <Text id={descriptionId} color="secondary">{retained.description}</Text>
                  {retained.items && retained.items.length > 0 && (
                    <VStack gap={1} id={itemsId} role="list">
                      {retained.items.map((item, index) => (
                        <div key={`${index}-${item}`} role="listitem"><Text wordBreak="break-word"><bdi>{item}</bdi></Text></div>
                      ))}
                    </VStack>
                  )}
                  {retained.facts && retained.facts.length > 0 && (
                    <div id={factsId}><Facts placement="peek" items={retained.facts} /></div>
                  )}
                  {retained.error && <Banner status="error" role="alert" title={retained.error} />}
                </VStack>
              </LayoutContent>
            )}
            footer={(
              <LayoutFooter hasDivider={false}>
                <OverlayFooterActions cancelAction={cancelButton} primaryAction={actionButton} />
              </LayoutFooter>
            )}
          />
        </OverlayPresenceReset>
      ) : null}
    </Dialog>
  );

  const portalTarget = getOverlayPortalContainer();
  return portalTarget ? createPortal(alertNode, portalTarget) : alertNode;
}

/** Dirty-close confirmation used by `FormDialog` (and `ReasonDialog`) and `FormDrawer` (DESIGN.md 1.6). */
export function DiscardChangesDialog({
  isOpen,
  subject,
  onKeepEditing,
  onDiscard,
}: {
  isOpen: boolean;
  subject: string;
  onKeepEditing: () => void;
  onDiscard: () => void;
}) {
  const t = i18n.getFixedT(null, "shell-home");
  const cleanSubject = subject.trim().replace(/\?+$/, "").trim();
  return (
    <ConfirmDialog
      isOpen={isOpen}
      onClose={onKeepEditing}
      title={t("dialog.discardTitle")}
      description={t("dialog.discardBody", { subject: cleanSubject })}
      actionLabel={t("dialog.discard")}
      cancelLabel={t("dialog.keep")}
      onConfirm={onDiscard}
    />
  );
}

export type ReasonDialogProps = {
  isOpen?: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  consequence?: ReactNode;
  reasonLabel: string;
  reasonPlaceholder?: string;
  reasonValue: string;
  onReasonChange: (value: string) => void;
  reasonError?: string;
  isReasonOptional?: boolean;
  actionLabel: string;
  actionVariant?: "destructive" | "primary";
  cancelLabel?: string;
  isSubmitting?: boolean;
  isSubmitDisabled?: boolean;
  /** Set while the reason is missing: see `FormDialog`. Say what is missing through `reasonError`. */
  onMissing?: () => void;
  error?: string;
  /** Optional dirty-state override; when omitted, `FormDialog` detects typed changes automatically. */
  isDirty?: boolean;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSubmit: () => void;
  children?: ReactNode;
};

/**
 * Destructive or recorded-decision dialog that captures a reason (LAYOUT-SPEC §2 and §3, DESIGN 1.8).
 * Composes `FormDialog` with a `TextArea` and destructive action button.
 */
export function ReasonDialog({
  isOpen = true,
  onClose,
  title,
  subtitle,
  consequence,
  reasonLabel,
  reasonPlaceholder,
  reasonValue,
  onReasonChange,
  reasonError,
  isReasonOptional = false,
  actionLabel,
  actionVariant = "destructive",
  cancelLabel = i18n.t("shell-home:dialog.cancel"),
  isSubmitting = false,
  isSubmitDisabled = false,
  onMissing,
  error,
  isDirty,
  returnFocusFallbackRef,
  onSubmit,
  children,
}: ReasonDialogProps) {
  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      subtitle={subtitle}
      onSubmit={onSubmit}
      submitLabel={actionLabel}
      submitVariant={actionVariant}
      cancelLabel={cancelLabel}
      isSubmitting={isSubmitting}
      isSubmitDisabled={isSubmitDisabled}
      onMissing={onMissing}
      error={error}
      isDirty={isDirty}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {consequence && (
        typeof consequence === "string"
          ? <Text color="secondary">{consequence}</Text>
          : consequence
      )}
      {children}
      <TextArea
        label={reasonLabel}
        placeholder={reasonPlaceholder}
        value={reasonValue}
        onChange={onReasonChange}
        isOptional={isReasonOptional}
        isDisabled={isSubmitting}
        status={reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}

export type InfoDialogProps = {
  isOpen?: boolean;
  onClose: () => void;
  title: string;
  subtitle?: ReactNode;
  purpose?: "info" | "required";
  closeLabel?: string;
  /** Shows a close icon button in the header; set false when Close button in footer is the sole dismiss control. */
  hasHeaderClose?: boolean;
  footer?: ReactNode;
  /** A single task that leaves the dialog open to read its result. Shares the footer with Close. */
  primaryAction?: ReactNode;
  /** The checkbox that turns on the footer's button. It stands beside the button, so it stays in view while the body scrolls. */
  confirmation?: ReactNode;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  /** `fullscreen` fills the window: the file preview, where a 520 px dialog would shrink a page past reading. */
  size?: "default" | "fullscreen";
  children: ReactNode;
};

/**
 * Read-only or one-time-secret dialog (LAYOUT-SPEC §2 and §3):
 * used by About, New API token value, and One-time sign-in code dialogs.
 */
export function InfoDialog({
  isOpen = true,
  onClose,
  title,
  subtitle,
  purpose = "info",
  closeLabel = i18n.t("shell-home:dialog.close"),
  hasHeaderClose = true,
  footer,
  primaryAction,
  confirmation,
  returnFocusFallbackRef,
  size = "default",
  children,
}: InfoDialogProps) {
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const { renderedOpen, isClosing, setDialogNode } = useManagedDialog(
    effectiveOpen,
    presence,
    returnFocusFallbackRef,
  );
  const { setScrollEl, setBodyEl } = useFocusableScrollRegion(effectiveOpen);
  const setBodyScrollEl = useScrollEdges(renderedOpen, setScrollEl);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    { title, subtitle, purpose, closeLabel, hasHeaderClose, footer, primaryAction, confirmation, children },
    renderedOpen,
  );

  const close = (open: boolean) => { if (!open && !isClosing) onClose(); };

  const closeAction = <Button label={retained.closeLabel} variant="secondary" isDisabled={isClosing} onClick={() => close(false)} />;
  const footerActions = retained.primaryAction
    ? <OverlayFooterActions inlinePair="always" cancelAction={closeAction} primaryAction={retained.primaryAction} />
    : <OverlayFooterActions>{retained.footer ?? closeAction}</OverlayFooterActions>;
  const infoNode = (
    <Dialog
      ref={setDialogNode}
      isOpen={effectiveOpen}
      onOpenChange={close}
      purpose={retained.purpose}
      variant={size === "fullscreen" ? "fullscreen" : "standard"}
      width={size === "fullscreen" ? undefined : DIALOG_WIDTH}
    >
      {renderedOpen ? (
        <OverlayPresenceReset>
          <Layout
            header={(
              <DialogHeader
                title={retained.title}
                subtitle={retained.subtitle}
                hasDivider={false}
                onOpenChange={retained.hasHeaderClose && !isClosing ? close : undefined}
              />
            )}
            content={(
              <LayoutContent ref={setBodyScrollEl} className="oc-scroll-region oc-overlay-body">
                <VStack ref={setBodyEl} gap={4}>{retained.children}</VStack>
              </LayoutContent>
            )}
            footer={(
              <LayoutFooter hasDivider={false}>
                {retained.confirmation ? (
                  <div className="oc-overlay-footer-row">
                    <div className="oc-overlay-footer-confirmation">{retained.confirmation}</div>
                    {footerActions}
                  </div>
                ) : footerActions}
              </LayoutFooter>
            )}
          />
        </OverlayPresenceReset>
      ) : null}
    </Dialog>
  );

  const portalTarget = getOverlayPortalContainer();
  return portalTarget ? createPortal(infoNode, portalTarget) : infoNode;
}
