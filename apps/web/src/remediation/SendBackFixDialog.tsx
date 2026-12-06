import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useRef, useState, type FormEvent } from "react";
import { SEND_BACK_REASON_MAX } from "./remediationTransport";

function validateReason(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("\0")) return "Enter a reason for sending the fix back.";
  if ([...trimmed].length > SEND_BACK_REASON_MAX) return "Use 2,000 characters or fewer.";
  return "";
}

export interface SendBackFixDialogProps {
  isOpen?: boolean;
  taskTitle?: string;
  busy: boolean;
  error: string;
  onSubmit: (reason: string) => void;
  onClose: () => void;
}

/**
 * Prompts program management for a required reason to send a recorded fix back to its assignee.
 * Validates on blur and submit (DESIGN.md 1.1 / 1.6 / 1.8): default-width form Dialog, required
 * Reason field, ghost Cancel, primary Send back.
 */
export function SendBackFixDialog({
  isOpen = true,
  taskTitle,
  busy,
  error,
  onSubmit,
  onClose,
}: SendBackFixDialogProps) {
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);
  const formRef = useRef<HTMLFormElement>(null);

  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setReason("");
      setTouched(false);
    }
  }

  const reasonError = validateReason(reason);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setTouched(true);
    if (reasonError) {
      formRef.current?.querySelector<HTMLTextAreaElement>("textarea")?.focus();
      return;
    }
    onSubmit(reason.trim());
  }

  return (
    <Dialog isOpen={isOpen} onOpenChange={(open) => { if (!open && !busy) onClose(); }} purpose="form">
      <form ref={formRef} noValidate onSubmit={submit}>
        <Layout
          header={(
            <DialogHeader
              title="Send fix back"
              subtitle={taskTitle}
              onOpenChange={busy ? undefined : (open) => { if (!open) onClose(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                <TextArea
                  label="Reason"
                  description="Explain what needs to change. The returned fix and reason stay in the task history."
                  value={reason}
                  onChange={setReason}
                  onBlur={() => setTouched(true)}
                  maxLength={SEND_BACK_REASON_MAX}
                  rows={4}
                  hasAutoFocus
                  isDisabled={busy}
                  status={touched && reasonError ? { type: "error", message: reasonError } : undefined}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
                <Button type="submit" label="Send back" variant="primary" isLoading={busy} isDisabled={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

export default SendBackFixDialog;
