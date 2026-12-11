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
  type MouseEvent,
  type ReactNode,
  type RefObject,
  type SyntheticEvent,
} from "react";
import { createPortal } from "react-dom";
import { UNSAVED_MANAGED_ATTR, useTrackUnsavedChanges } from "../../shared/unsavedChanges";
import "../ui.css";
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
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";

const DIALOG_WIDTH = 480;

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
  isSubmitDisabled?: boolean;
  disabledReason?: string;
  error?: string;
  /** Optional dirty-state override; when omitted, text and multi-field dialogs detect changes automatically. */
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
 * `Dialog purpose="form" width={480}`, `Layout` with `DialogHeader`, `LayoutContent` (`gap={4}` + `FormLayout`),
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
  cancelLabel = "Cancel",
  isSubmitting = false,
  isSubmitDisabled = false,
  disabledReason,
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
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const { renderedOpen, isClosing, setDialogNode } = useManagedDialog(
    effectiveOpen,
    presence,
    returnFocusFallbackRef,
  );
  const [confirming, setConfirming] = useState(false);
  const [bodyEl, setBodyEl] = useState<HTMLElement | null>(null);
  const leaving = useRef<{ link: HTMLAnchorElement; discarded: boolean } | null>(null);

  const { isDirty: effectiveDirty, checkDirtyNow } = useDialogDirtyDetection({
    isOpen: effectiveOpen,
    isSubmitting,
    error,
    explicitIsDirty: isDirty,
    bodyEl,
    children,
  });

  useTrackUnsavedChanges(effectiveOpen && effectiveDirty, title);

  useEffect(() => {
    if (!effectiveOpen) {
      setConfirming(false);
      leaving.current = null;
    }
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

  function requestClose() {
    if (isSubmitting || isClosing || !effectiveOpen || confirming) return;
    if (checkDirtyNow()) {
      setConfirming(true);
    } else {
      onClose();
    }
  }

  const close = (open: boolean) => { if (!open) requestClose(); };

  function guardLink(event: MouseEvent) {
    if (
      !effectiveOpen
      || isSubmitting
      || isClosing
      || confirming
      || leaving.current?.discarded
      || event.button !== 0
      || event.metaKey
      || event.ctrlKey
      || event.shiftKey
      || event.altKey
    ) {
      return;
    }
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
    if (!link || link.hasAttribute("download") || (link.target && link.target !== "_self")) return;
    if (!checkDirtyNow()) return;
    event.preventDefault();
    event.stopPropagation();
    leaving.current = { link, discarded: false };
    setConfirming(true);
  }

  function discard() {
    setConfirming(false);
    const pending = leaving.current;
    if (pending) {
      pending.discarded = true;
      pending.link.click();
      leaving.current = null;
    }
    onClose();
  }

  function handleSubmit(event: SyntheticEvent) {
    event.preventDefault();
    if (!isSubmitting && !isClosing && !blocked) onSubmit?.();
  }

  const body = (
    <VStack ref={setBodyEl} gap={4}>
      {retained.error && <Banner status="error" role="alert" title={retained.error} />}
      {retained.useFormLayout
        ? <FormLayout defaultOptionality="required">{retained.children}</FormLayout>
        : retained.children}
    </VStack>
  );

  const hasCustomFooter = retained.footer !== undefined;
  const footerSlot = hasCustomFooter && !retained.footer ? undefined : (
    <LayoutFooter hasDivider>
      <VStack gap={2}>
        {retained.disabledReason && <Text type="supporting" role="status">{retained.disabledReason}</Text>}
        {hasCustomFooter ? (
          <OverlayFooterActions>{retained.footer}</OverlayFooterActions>
        ) : (
          <OverlayFooterActions
            cancelAction={(
              <Button
                label={retained.cancelLabel}
                variant="ghost"
                isDisabled={isSubmitting || isClosing}
                data-autofocus={retained.autoFocusCancel ? "" : undefined}
                onClick={requestClose}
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
      </VStack>
    </LayoutFooter>
  );

  const layout = (
    <OverlayPresenceReset>
      <Layout
        header={<DialogHeader title={retained.title} subtitle={retained.subtitle} hasDivider onOpenChange={isSubmitting || isClosing ? undefined : close} />}
        content={<LayoutContent>{body}</LayoutContent>}
        footer={footerSlot}
      />
    </OverlayPresenceReset>
  );

  const formProps = { [UNSAVED_MANAGED_ATTR]: "true" };

  return (
    <>
      <Dialog ref={setDialogNode} isOpen={effectiveOpen} onOpenChange={close} purpose="form" width={DIALOG_WIDTH}>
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
          <ConfirmDialog
            isOpen={confirming}
            onClose={() => { setConfirming(false); leaving.current = null; }}
            title="Discard changes?"
            description={`What you entered in ${retained.title} will be lost.`}
            actionLabel="Discard changes"
            cancelLabel="Keep editing"
            onConfirm={discard}
          />
        </OverlayPresenceReset>
      ) : null}
    </>
  );
}

const ALERT_DIALOG_WIDTH = 400;

export type ConfirmDialogProps = {
  isOpen?: boolean;
  onClose: () => void;
  title: string;
  /** Consequence sentence(s) describing what changes and what stays. */
  description: string;
  actionLabel: string;
  actionVariant?: "primary" | "destructive";
  cancelLabel?: string;
  isBusy?: boolean;
  /** Optional error message displayed in an error Banner above the actions when a confirm action fails. */
  error?: string;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onConfirm: () => void;
};

/**
 * Confirmation dialog built on Astryx `Dialog` (`role="alertdialog"`, `purpose="form"`, width 400;
 * LAYOUT-SPEC §2 and §3, DESIGN 1.8 & Pattern 11). Destructive and hard-to-undo actions confirm
 * through this wrapper only, keeping the dialog open with an error `Banner` above the actions on failure.
 */
export function ConfirmDialog({
  isOpen = true,
  onClose,
  title,
  description,
  actionLabel,
  actionVariant,
  cancelLabel = "Cancel",
  isBusy = false,
  error,
  returnFocusFallbackRef,
  onConfirm,
}: ConfirmDialogProps) {
  const titleId = useId();
  const descriptionId = useId();
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const { renderedOpen, isClosing, setDialogNode } = useManagedDialog(
    effectiveOpen,
    presence,
    returnFocusFallbackRef,
  );

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    { title, description, actionLabel, actionVariant, cancelLabel, error },
    renderedOpen,
  );

  const cancelButton = (
    <Button
      label={retained.cancelLabel}
      variant="ghost"
      isDisabled={isBusy || isClosing}
      data-autofocus=""
      onClick={() => { if (!isBusy && !isClosing) onClose(); }}
    />
  );
  const actionButton = (
    <Button
      label={retained.actionLabel}
      variant={retained.actionVariant ?? "destructive"}
      isLoading={isBusy}
      isDisabled={isClosing}
      onClick={() => { if (!isBusy && !isClosing) onConfirm(); }}
    />
  );

  const alertNode = (
    <Dialog
      ref={setDialogNode}
      isOpen={effectiveOpen}
      onOpenChange={(open) => { if (!open && !isBusy && !isClosing) onClose(); }}
      width={ALERT_DIALOG_WIDTH}
      purpose="form"
      role="alertdialog"
      aria-labelledby={renderedOpen ? titleId : undefined}
      aria-describedby={renderedOpen ? descriptionId : undefined}
    >
      {renderedOpen ? (
        <OverlayPresenceReset>
          <Layout
            content={(
              <LayoutContent>
                <VStack gap={3}>
                  <Heading level={2} id={titleId}>{retained.title}</Heading>
                  <Text id={descriptionId} color="secondary">{retained.description}</Text>
                  {retained.error && <Banner status="error" role="alert" title={retained.error} />}
                </VStack>
              </LayoutContent>
            )}
            footer={(
              <LayoutFooter>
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
 * Composes `FormDialog` (`purpose="form" width={480}`) with a `TextArea` and destructive action button.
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
  cancelLabel = "Cancel",
  isSubmitting = false,
  isSubmitDisabled = false,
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
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  children: ReactNode;
};

/**
 * Read-only or one-time-secret dialog (LAYOUT-SPEC §2 and §3, width 480):
 * used by About, New API token value, and One-time sign-in code dialogs.
 */
export function InfoDialog({
  isOpen = true,
  onClose,
  title,
  subtitle,
  purpose = "info",
  closeLabel = "Close",
  hasHeaderClose = true,
  footer,
  returnFocusFallbackRef,
  children,
}: InfoDialogProps) {
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const { renderedOpen, isClosing, setDialogNode } = useManagedDialog(
    effectiveOpen,
    presence,
    returnFocusFallbackRef,
  );
  const { setScrollEl, setBodyEl } = useFocusableScrollRegion(effectiveOpen);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    { title, subtitle, purpose, closeLabel, hasHeaderClose, footer, children },
    renderedOpen,
  );

  const close = (open: boolean) => { if (!open && !isClosing) onClose(); };

  const infoNode = (
    <Dialog ref={setDialogNode} isOpen={effectiveOpen} onOpenChange={close} purpose={retained.purpose} width={DIALOG_WIDTH}>
      {renderedOpen ? (
        <OverlayPresenceReset>
          <Layout
            header={(
              <DialogHeader
                title={retained.title}
                subtitle={retained.subtitle}
                hasDivider
                onOpenChange={retained.hasHeaderClose && !isClosing ? close : undefined}
              />
            )}
            content={(
              <LayoutContent ref={setScrollEl} className="oc-scroll-region">
                <VStack ref={setBodyEl} gap={4}>{retained.children}</VStack>
              </LayoutContent>
            )}
            footer={(
              <LayoutFooter hasDivider>
                <OverlayFooterActions>
                  {retained.footer ?? <Button label={retained.closeLabel} variant="secondary" isDisabled={isClosing} onClick={() => close(false)} />}
                </OverlayFooterActions>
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
