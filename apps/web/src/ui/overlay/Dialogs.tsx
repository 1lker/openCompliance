import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useRef, type ReactNode, type RefObject, type SyntheticEvent } from "react";
import { Actions } from "../layout/Actions";
import "../ui.css";
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";

const DIALOG_WIDTH = 480;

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
 * and `LayoutFooter` holding end-aligned `Actions`.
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
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  useRestoreOverlayFocus(isOpen, returnFocusFallbackRef, dialogElRef);
  const setFormNode = useCallback((node: HTMLFormElement | null) => {
    if (formRef) formRef.current = node;
    dialogElRef.current = node?.closest<HTMLDialogElement>("dialog") ?? null;
  }, [formRef]);
  const blocked = Boolean(disabledReason) || isSubmitDisabled;
  const close = (open: boolean) => { if (!open && !isSubmitting) onClose(); };

  function handleSubmit(event: SyntheticEvent) {
    event.preventDefault();
    if (!isSubmitting && !blocked) onSubmit?.();
  }

  const body = (
    <VStack gap={4}>
      {error && <Banner status="error" role="alert" title={error} />}
      {useFormLayout ? <FormLayout defaultOptionality="required">{children}</FormLayout> : children}
    </VStack>
  );

  const hasCustomFooter = footer !== undefined;
  const footerSlot = hasCustomFooter && !footer ? undefined : (
    <LayoutFooter hasDivider>
      <VStack gap={2}>
        {disabledReason && <Text type="supporting" role="status">{disabledReason}</Text>}
        <Actions align="end">
          {hasCustomFooter ? footer : (
            <>
              <Button label={cancelLabel} variant="ghost" isDisabled={isSubmitting} onClick={() => close(false)} />
              {secondaryActions}
              {onSubmit && submitLabel && (
                <Button
                  type="submit"
                  label={submitLabel}
                  variant={submitVariant}
                  isLoading={isSubmitting}
                  isDisabled={blocked}
                />
              )}
            </>
          )}
        </Actions>
      </VStack>
    </LayoutFooter>
  );

  const layout = (
    <Layout
      header={<DialogHeader title={title} subtitle={subtitle} hasDivider onOpenChange={isSubmitting ? undefined : close} />}
      content={<LayoutContent>{body}</LayoutContent>}
      footer={footerSlot}
    />
  );

  return (
    <Dialog isOpen={isOpen} onOpenChange={close} purpose="form" width={DIALOG_WIDTH}>
      {onSubmit ? (
        <form
          className="oc-dialog-form"
          ref={setFormNode}
          aria-label={formAriaLabel}
          onSubmit={handleSubmit}
          noValidate
        >
          {layout}
        </form>
      ) : (
        <div className="oc-dialog-form">{layout}</div>
      )}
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
  useRestoreOverlayFocus(isOpen, returnFocusFallbackRef);
  return (
    <AlertDialog
      isOpen={isOpen}
      onOpenChange={(open) => { if (!open && !isBusy) onClose(); }}
      title={title}
      description={error ? `${error} ${description}` : description}
      actionLabel={actionLabel}
      actionVariant={actionVariant}
      cancelLabel={cancelLabel}
      isActionLoading={isBusy}
      onAction={onConfirm}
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
  useRestoreOverlayFocus(isOpen, returnFocusFallbackRef);
  const close = (open: boolean) => { if (!open) onClose(); };
  return (
    <Dialog isOpen={isOpen} onOpenChange={close} purpose={purpose} width={DIALOG_WIDTH}>
      <Layout
        header={(
          <DialogHeader
            title={title}
            subtitle={subtitle}
            hasDivider
            onOpenChange={hasHeaderClose ? close : undefined}
          />
        )}
        content={(
          <LayoutContent>
            <VStack gap={4}>{children}</VStack>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <Actions align="end">
              {footer ?? <Button label={closeLabel} variant="secondary" onClick={onClose} />}
            </Actions>
          </LayoutFooter>
        )}
      />
    </Dialog>
  );
}
