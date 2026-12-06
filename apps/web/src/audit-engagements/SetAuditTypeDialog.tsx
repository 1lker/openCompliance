import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { trimProgramText } from "../program-scope/transport";
import { ASSURANCE_TYPES, isPointInTime } from "./assurance";
import { REASON_DESCRIPTION } from "./EngagementCommandDialogs";
import { isAuthError } from "./helpers";
import { setAuditType } from "./teamTransport";
import type { AuditEngagement } from "./types";

/**
 * States the audit type of an engagement created without one. Only the types that fit its dates are offered: a
 * point-in-time type for an engagement with an as-of date, a period type for one with a period. After release the
 * change is logged with a reason, as every change during fieldwork is.
 */
export default function SetAuditTypeDialog({ access, engagement, onSaved, onCancel, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  onSaved: () => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const pointInTime = Boolean(engagement.asOfOn);
  const options = ASSURANCE_TYPES
    .filter(({ value }) => isPointInTime(value) === pointInTime)
    .map(({ value, label, description }) => ({ value, label, description }));
  const needsReason = Boolean(engagement.releasedAt);
  const [type, setType] = useState<string>();
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);
  const trimmed = trimProgramText(reason);
  const typeError = type ? "" : "Choose the audit type.";
  const reasonError = !needsReason ? "" : !trimmed ? "Enter why the audit type is set now."
    : [...trimmed].length > 2000 ? "Use up to 2,000 characters." : "";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (busy || !type || typeError || reasonError) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    try {
      await setAuditType(access, engagement, { assuranceType: type, ...(needsReason ? { reason: trimmed } : {}) },
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]));
      if (!controller.signal.aborted) onSaved();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      setError("The audit type could not be saved. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open && !busy) onCancel(); }} purpose="form">
      <form noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={<DialogHeader title="Set audit type" subtitle={engagement.title} />}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                <Selector label="Audit type" placeholder="Choose the audit type" options={options} value={type}
                  onChange={(value) => setType(value ?? undefined)} isDisabled={busy} width="100%"
                  status={submitted && typeError ? { type: "error", message: typeError } : undefined} />
                {needsReason && (
                  <TextArea label="Reason" value={reason} onChange={setReason} isDisabled={busy}
                    description={REASON_DESCRIPTION}
                    status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
                )}
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" wrap="wrap">
                <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
                <Button type="submit" label="Set audit type" variant="primary" isLoading={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
