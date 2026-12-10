import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { clearToasts } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { ASSURANCE_TYPES, isPointInTime } from "./assurance";
import { REASON_DESCRIPTION } from "./EngagementCommandDialogs";
import { setAuditType } from "./teamTransport";
import { EngagementApiError, type AuditEngagement } from "./types";

function failureMessage(failure: unknown): string {
  if (!(failure instanceof EngagementApiError)) return "The audit type could not be saved. Try again.";
  switch (failure.code) {
    case "engagement_completed":
    case "engagement_revoked":
      return "This engagement is closed, so its audit type cannot be changed.";
    case "reason_required":
      return "Enter the reason.";
    case "assurance_type_dates_mismatch":
      return "This audit type does not match the engagement's dates.";
    case "scope_entry_not_in_scope":
      return "A selected scope entry is not in scope for the engagement's dates.";
    case "audit_selection_limit":
      return "This engagement has reached its record limit.";
    default:
      return failure.status === 409
        ? "The engagement changed since you opened it. Close this dialog and try again."
        : "The audit type could not be saved. Try again.";
  }
}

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
  const [typeTouched, setTypeTouched] = useState(false);
  const [reason, setReason] = useState("");
  const [reasonTouched, setReasonTouched] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const running = useRef<AbortController | null>(null);
  useEffect(() => {
    clearToasts();
  }, []);
  useEffect(() => () => running.current?.abort(), []);
  const trimmed = trimProgramText(reason);
  const typeError = !type
    ? "Choose the audit type."
    : type === engagement.assuranceType
      ? "Choose a different audit type."
      : "";
  const reasonError = !needsReason
    ? ""
    : !trimmed
      ? "Enter the reason."
      : codePointLength(trimmed) > TEXT_MAX
        ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.`
        : "";
  const disabledReason = typeError || reasonError || undefined;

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
      setError(failureMessage(failure));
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
      disabledReason={disabledReason}
      error={error || undefined}
    >
      <Selector
        label="Audit type"
        placeholder="Choose the audit type"
        options={options}
        value={type}
        onChange={(value) => {
          setType(value ?? undefined);
          setTypeTouched(true);
          if (error) setError("");
        }}
        onBlur={() => setTypeTouched(true)}
        isDisabled={busy}
        status={(submitted || typeTouched) && typeError ? { type: "error", message: typeError } : undefined}
      />
      {needsReason && (
        <TextArea
          label="Reason"
          value={reason}
          onChange={(value) => {
            setReason(value);
            setReasonTouched(true);
            if (error) setError("");
          }}
          onBlur={() => setReasonTouched(true)}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          description={REASON_DESCRIPTION}
          status={(submitted || reasonTouched) && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
    </FormDialog>
  );
}
