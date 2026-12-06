import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { codePointLength } from "./helpers";

const REASON_MAX = 2000;

export interface SendBackFixDialogProps {
  isOpen: boolean;
  busy: boolean;
  error: string;
  onConfirm: (reason: string) => void;
  onClose: () => void;
}

/**
 * Dialog asking program management for a required reason when sending a recorded fix back
 * to its assignee as open (DESIGN.md 1.1 & IAN-421).
 */
export function SendBackFixDialog({
  isOpen,
  busy,
  error,
  onConfirm,
  onClose,
}: SendBackFixDialogProps) {
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);

  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setReason("");
      setSubmitted(false);
    }
  }

  const trimmed = reason.trim();
  const reasonError = trimmed.length === 0 || trimmed.includes("\0")
    ? "Enter a reason for sending the fix back."
    : codePointLength(trimmed) > REASON_MAX
      ? "Use 2,000 characters or fewer."
      : undefined;

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (!busy && !reasonError) {
      onConfirm(trimmed);
    }
  }

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
      purpose="form"
    >
      <form noValidate onSubmit={handleSubmit}>
        <Layout
          header={<DialogHeader title="Send fix back" />}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" title={error} />}
                <Text as="p">
                  The task returns to its assignee as open. The returned fix and your reason stay in the task history.
                </Text>
                <FormLayout defaultOptionality="required">
                  <TextArea
                    label="Reason"
                    value={reason}
                    onChange={setReason}
                    rows={4}
                    maxLength={REASON_MAX}
                    isDisabled={busy}
                    description="Explain what needs to change before the fix can be verified."
                    status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
                  />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter>
              <HStack gap={2} wrap="wrap" justify="end">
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
