import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { FormDialog } from "../ui/overlay/Dialogs";
import { ASSURANCE_TYPES, isPointInTime } from "./assurance";
import { REASON_DESCRIPTION } from "./EngagementCommandDialogs";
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
    : codePointLength(trimmed) > TEXT_MAX ? "Use up to 2,000 characters." : "";

  async function submit() {
    setSubmitted(true);
    if (busy || !type || typeError || reasonError) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    try {
      await setAuditType(access, engagement, { assuranceType: type, ...(needsReason ? { reason: trimmed } : {}) },
        withRequestTimeout(controller.signal));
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
    <FormDialog
      title="Set audit type"
      subtitle={engagement.title}
      onClose={onCancel}
      onSubmit={() => void submit()}
      submitLabel="Set audit type"
      isSubmitting={busy}
      error={error || undefined}
    >
      <Selector label="Audit type" placeholder="Choose the audit type" options={options} value={type}
        onChange={(value) => setType(value ?? undefined)} isDisabled={busy}
        status={submitted && typeError ? { type: "error", message: typeError } : undefined} />
      {needsReason && (
        <TextArea label="Reason" value={reason} onChange={setReason} isDisabled={busy}
          description={REASON_DESCRIPTION}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
      )}
    </FormDialog>
  );
}
