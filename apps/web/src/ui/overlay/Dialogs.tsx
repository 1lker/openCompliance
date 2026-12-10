import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  type ReactNode,
  type RefObject,
  type SyntheticEvent,
} from "react";
import { createPortal } from "react-dom";
import { Actions } from "../layout/Actions";
import "../ui.css";
import {
  getOverlayPortalContainer,
  OverlayPresenceReset,
  useOverlayPresence,
  useRetainedWhileOpen,
} from "./OverlayPresence";
import { useDialogExitTransition } from "./useDialogExitTransition";
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";

const DIALOG_WIDTH = 480;

/** Tracks `<dialog>` elements already claimed by mounted `ConfirmDialog` instances. */
const claimedAlertDialogs = new Set<HTMLDialogElement>();

function findAlertDialogElement(
  anchor: HTMLElement | null,
  expectedTitle: string,
): HTMLDialogElement | null {
  const sibling = anchor?.nextElementSibling;
  if (sibling instanceof HTMLDialogElement) return sibling;
  const nested = sibling?.querySelector<HTMLDialogElement>("dialog") ?? null;
  if (nested) return nested;

  if (typeof document === "undefined") return null;
  const openAlerts = Array.from(
    document.querySelectorAll<HTMLDialogElement>('dialog[role="alertdialog"][open], dialog.astryx-alert-dialog[open]'),
  );
  for (let i = openAlerts.length - 1; i >= 0; i -= 1) {
    const candidate = openAlerts[i];
    if (!candidate || claimedAlertDialogs.has(candidate)) continue;
    const heading = candidate.querySelector("h1, h2, h3");
    if (heading?.textContent?.trim() === expectedTitle.trim()) return candidate;
  }
  for (let i = openAlerts.length - 1; i >= 0; i -= 1) {
    const candidate = openAlerts[i];
    if (candidate && !claimedAlertDialogs.has(candidate)) return candidate;
  }
  return null;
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
  footer,
  secondaryActions,
  formRef,
  formAriaLabel,
  useFormLayout = true,
  returnFocusFallbackRef,
  children,
}: FormDialogProps) {
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const lastRegisteredDialogRef = useRef<HTMLDialogElement | null>(null);
  const handleExited = useCallback(() => {
    const dialog = dialogElRef.current ?? lastRegisteredDialogRef.current;
    lastRegisteredDialogRef.current = null;
    presence?.notifyClosed(dialog);
  }, [presence]);
  const { renderedOpen, isClosing } = useDialogExitTransition(effectiveOpen, dialogElRef, handleExited);
  useRestoreOverlayFocus(effectiveOpen, returnFocusFallbackRef, dialogElRef);

  const syncDialogFromNode = useCallback((node: HTMLElement | null) => {
    const previous = dialogElRef.current;
    const dialog = node?.closest<HTMLDialogElement>("dialog") ?? null;
    if (previous && previous !== dialog) {
      presence?.unregisterDialog(previous);
    }
    dialogElRef.current = dialog;
    if (dialog) {
      lastRegisteredDialogRef.current = dialog;
      presence?.registerDialog(dialog, { managedExit: true });
    }
  }, [presence]);

  const setFormNode = useCallback((node: HTMLFormElement | null) => {
    if (formRef) formRef.current = node;
    syncDialogFromNode(node);
  }, [formRef, syncDialogFromNode]);

  useEffect(() => {
    return () => {
      const dialog = dialogElRef.current ?? lastRegisteredDialogRef.current;
      if (dialog) {
        presence?.unregisterDialog(dialog);
      }
      lastRegisteredDialogRef.current = null;
    };
  }, [presence]);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    {
      title,
      subtitle,
      submitLabel,
      submitVariant,
      cancelLabel,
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
  const close = (open: boolean) => { if (!open && !isSubmitting && !isClosing) onClose(); };

  function handleSubmit(event: SyntheticEvent) {
    event.preventDefault();
    if (!isSubmitting && !isClosing && !blocked) onSubmit?.();
  }

  const body = (
    <VStack gap={4}>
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
        <Actions align="end">
          {hasCustomFooter ? retained.footer : (
            <>
              <Button label={retained.cancelLabel} variant="ghost" isDisabled={isSubmitting || isClosing} onClick={() => close(false)} />
              {retained.secondaryActions}
              {retained.hasSubmit && retained.submitLabel && (
                <Button
                  type="submit"
                  label={retained.submitLabel}
                  variant={retained.submitVariant}
                  isLoading={isSubmitting}
                  isDisabled={blocked || isClosing}
                />
              )}
            </>
          )}
        </Actions>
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

  return (
    <Dialog isOpen={renderedOpen} onOpenChange={close} purpose="form" width={DIALOG_WIDTH}>
      {renderedOpen ? (
        retained.hasSubmit ? (
          <form
            className="oc-dialog-form"
            ref={setFormNode}
            aria-label={retained.formAriaLabel}
            onSubmit={handleSubmit}
            noValidate
          >
            {layout}
          </form>
        ) : (
          <div className="oc-dialog-form" ref={syncDialogFromNode}>{layout}</div>
        )
      ) : null}
    </Dialog>
  );
}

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
  /** Optional error message prepended to the description when a confirm action fails. */
  error?: string;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onConfirm: () => void;
};

/**
 * Confirmation dialog wrapping Astryx `AlertDialog` (LAYOUT-SPEC §2 and §3, DESIGN 1.8).
 * Destructive and hard-to-undo actions confirm through this wrapper only.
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
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const anchorRef = useRef<HTMLSpanElement | null>(null);
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const lastRegisteredDialogRef = useRef<HTMLDialogElement | null>(null);

  const handleExited = useCallback(() => {
    const dialog = dialogElRef.current ?? lastRegisteredDialogRef.current;
    lastRegisteredDialogRef.current = null;
    presence?.notifyClosed(dialog);
  }, [presence]);
  const { renderedOpen, isClosing } = useDialogExitTransition(effectiveOpen, dialogElRef, handleExited);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    { title, description, actionLabel, actionVariant, cancelLabel, error },
    renderedOpen,
  );

  useLayoutEffect(() => {
    if (!renderedOpen) {
      if (dialogElRef.current) {
        claimedAlertDialogs.delete(dialogElRef.current);
        presence?.unregisterDialog(dialogElRef.current);
        dialogElRef.current = null;
      }
      return;
    }
    const existing = dialogElRef.current;
    const dialog = existing && existing.isConnected
      ? existing
      : findAlertDialogElement(anchorRef.current, retained.title);
    if (dialog && dialog !== existing) {
      if (existing) {
        claimedAlertDialogs.delete(existing);
        presence?.unregisterDialog(existing);
      }
      claimedAlertDialogs.add(dialog);
      dialogElRef.current = dialog;
      lastRegisteredDialogRef.current = dialog;
      presence?.registerDialog(dialog, { managedExit: true });
    }
  }, [renderedOpen, retained.title, presence]);

  useEffect(() => {
    return () => {
      const dialog = dialogElRef.current ?? lastRegisteredDialogRef.current;
      if (dialog) {
        claimedAlertDialogs.delete(dialog);
        presence?.unregisterDialog(dialog);
      }
      dialogElRef.current = null;
      lastRegisteredDialogRef.current = null;
    };
  }, [presence]);

  useRestoreOverlayFocus(effectiveOpen, returnFocusFallbackRef, dialogElRef);

  const alertNode = (
    <>
      <span ref={anchorRef} hidden />
      <AlertDialog
        isOpen={renderedOpen}
        onOpenChange={(open) => { if (!open && !isBusy && !isClosing) onClose(); }}
        title={retained.title}
        description={retained.error ? `${retained.error} ${retained.description}` : retained.description}
        actionLabel={retained.actionLabel}
        actionVariant={retained.actionVariant}
        cancelLabel={retained.cancelLabel}
        isActionLoading={isBusy}
        onAction={() => { if (!isClosing) onConfirm(); }}
      />
    </>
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
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const lastRegisteredDialogRef = useRef<HTMLDialogElement | null>(null);
  const handleExited = useCallback(() => {
    const dialog = dialogElRef.current ?? lastRegisteredDialogRef.current;
    lastRegisteredDialogRef.current = null;
    presence?.notifyClosed(dialog);
  }, [presence]);
  const { renderedOpen, isClosing } = useDialogExitTransition(effectiveOpen, dialogElRef, handleExited);
  useRestoreOverlayFocus(effectiveOpen, returnFocusFallbackRef, dialogElRef);

  const setContentNode = useCallback((node: HTMLElement | null) => {
    const previous = dialogElRef.current;
    const dialog = node?.closest<HTMLDialogElement>("dialog") ?? null;
    if (previous && previous !== dialog) {
      presence?.unregisterDialog(previous);
    }
    dialogElRef.current = dialog;
    if (dialog) {
      lastRegisteredDialogRef.current = dialog;
      presence?.registerDialog(dialog, { managedExit: true });
    }
  }, [presence]);

  useEffect(() => {
    return () => {
      const dialog = dialogElRef.current ?? lastRegisteredDialogRef.current;
      if (dialog) {
        presence?.unregisterDialog(dialog);
      }
      lastRegisteredDialogRef.current = null;
    };
  }, [presence]);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    { title, subtitle, purpose, closeLabel, hasHeaderClose, footer, children },
    renderedOpen,
  );

  const close = (open: boolean) => { if (!open && !isClosing) onClose(); };

  const infoNode = (
    <Dialog isOpen={renderedOpen} onOpenChange={close} purpose={retained.purpose} width={DIALOG_WIDTH}>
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
              <LayoutContent>
                <VStack ref={setContentNode} gap={4}>{retained.children}</VStack>
              </LayoutContent>
            )}
            footer={(
              <LayoutFooter hasDivider>
                <Actions align="end">
                  {retained.footer ?? <Button label={retained.closeLabel} variant="secondary" isDisabled={isClosing} onClick={() => close(false)} />}
                </Actions>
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
