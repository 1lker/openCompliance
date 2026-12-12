import { Field } from "@astryxdesign/core/Field";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useId, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { formatDateTime } from "../ui/format";
import { NativeDateTimeInput } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import CompensatingControlPicker from "./CompensatingControlPicker";
import RiskPicker, { type RiskChoice } from "./RiskPicker";
import {
  exceptionReasonCodes, exceptionReasons, isExceptionReasonCode, normalizeReason, parseUtcExpiry,
  type ExceptionDraft, type ExceptionReasonCode,
} from "./transport";

type ProposalField = "owner" | "reasonCode" | "rationale" | "expiry";
const RATIONALE_ERROR = "Enter a rationale of up to 2,000 characters.";

/** Moves focus to the first invalid control inside the form (stepping into a radiogroup when needed). */
function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("input:checked, input, textarea, select, button") ?? target).focus();
  }
}

/** What to choose when an expiry is past the server's limit of `months`. */
export function beyondMaximumText(months: number | null) {
  return months
    ? `Choose an expiry within ${months} ${months === 1 ? "month" : "months"}. Renew with a new decision after that.`
    : "Choose an earlier expiry. Renew with a new decision after that.";
}

/** Proposes an exception on the check, or a renewal of an earlier one. */
export default function ExceptionForm({
  access, checkTitle, renewsExceptionId, latestExpiresAt, maximumMonths, busy, error, onOwnerAccessError, save, cancel,
}: {
  access: WorkspaceAccess;
  checkTitle?: string;
  /** Set when the form proposes a renewal of this decided or expired exception. */
  renewsExceptionId?: string;
  /** Latest expiry the server accepts for a proposal made now. */
  latestExpiresAt?: string | null;
  /** The maximum exception length in months that `latestExpiresAt` comes from. */
  maximumMonths?: number | null;
  busy: boolean;
  error: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  save: (draft: ExceptionDraft) => void;
  cancel: () => void;
}) {
  const [ownerMemberId, setOwner] = useState("");
  const [members, setMembers] = useState<ReadonlySet<string>>(() => new Set());
  const [expiry, setExpiry] = useState("");
  const [control, setControl] = useState<Control>();
  const [risk, setRisk] = useState<RiskChoice>();
  const [reasonCode, setReasonCode] = useState<ExceptionReasonCode>();
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<FieldProblem<ProposalField> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const serverError = useServerError(error, problem);
  const expiryId = useId();
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  // The picker works in UTC minutes; the server's limit is rounded down to the minute.
  const latest = latestExpiresAt ? new Date(latestExpiresAt).toISOString().slice(0, 16) : undefined;
  const isDirty = ownerMemberId !== "" || reasonCode !== undefined || reason !== "" || expiry !== ""
    || control !== undefined || risk !== undefined;

  function clear(field: ProposalField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function submit() {
    if (busy) return;
    const rationale = normalizeReason(reason);
    const expiresAt = parseUtcExpiry(expiry);
    const next: FieldProblem<ProposalField> | null = !members.has(ownerMemberId)
      ? { field: "owner", message: "Choose an active operator as the exception owner." }
      : !reasonCode
        ? { field: "reasonCode", message: "Choose why the exception is proposed." }
        : !rationale
          ? { field: "rationale", message: RATIONALE_ERROR }
          : !expiresAt
            ? { field: "expiry", message: "Enter a valid UTC date and time." }
            : latest && expiry.slice(0, 16) > latest
              ? { field: "expiry", message: beyondMaximumText(maximumMonths ?? null) }
              : null;
    setProblem(next);
    if (next || !reasonCode || !rationale || !expiresAt) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    save({ kind: "proposal", proposal: {
      ownerMemberId, reasonCode, reason: rationale, expiresAt,
      ...(control && { compensatingControl: { controlId: control.id, controlRevision: control.revision, controlTitle: control.title } }),
      ...(risk && { riskId: risk.id }),
      ...(renewsExceptionId && { renewsExceptionId }),
    } });
  }

  return (
    <FormDrawer
      title={renewsExceptionId ? "Renew exception" : "Propose exception"}
      subtitle={renewsExceptionId
        ? (checkTitle ? `Renews the earlier exception for ${checkTitle}.` : "Renews the earlier exception on this check.")
        : (checkTitle ? `Accepts the failed check ${checkTitle} until expiry.` : "Accepts this failed check until expiry.")}
      size="wide"
      submitLabel={renewsExceptionId ? "Renew exception" : "Propose exception"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown}
      onFormChange={serverError.edited}
      formRef={form}
      onSubmit={submit}
      onClose={cancel}
    >
      <PersonPicker access={access} role="operator" label="Exception owner" value={ownerMemberId}
        onChange={(value) => { setOwner(value); clear("owner"); }}
        onReturnedIdsChange={setMembers} onAuthFailure={onOwnerAccessError} isDisabled={busy}
        status={fieldStatus(problem, "owner")} />
      <RadioList label="Reason" value={reasonCode ?? ""} isDisabled={busy}
        status={fieldStatus(problem, "reasonCode")}
        onChange={(value) => {
          if (isExceptionReasonCode(value)) {
            setReasonCode(value);
            clear("reasonCode");
          }
        }}>
        {exceptionReasonCodes.map((code) => (
          <RadioListItem key={code} value={code} label={exceptionReasons[code].shortLabel}
            description={exceptionReasons[code].summary} align="first-line" />
        ))}
      </RadioList>
      <TextArea label="Proposal rationale" value={reason}
        onChange={(value) => { setReason(value); clear("rationale"); }}
        onBlur={() => {
          if (reason !== "" && !normalizeReason(reason)) {
            setProblem((current) => current ?? { field: "rationale", message: RATIONALE_ERROR });
          }
        }}
        rows={3} isDisabled={busy} status={fieldStatus(problem, "rationale")} />
      <Field label="Expires at (UTC)" inputID={expiryId} isDisabled={busy} status={fieldStatus(problem, "expiry")}
        description={latestExpiresAt
          ? `${maximumMonths ? `At most ${maximumMonths} ${maximumMonths === 1 ? "month" : "months"}, until` : "Until"} ${
            formatDateTime(latestExpiresAt)}. Renew with a new decision after that.`
          : undefined}>
        <NativeDateTimeInput id={expiryId} value={expiry}
          onChange={(event) => { setExpiry(event.target.value); clear("expiry"); }}
          max={latest} required disabled={busy} aria-invalid={problem?.field === "expiry" || undefined} />
      </Field>
      <CompensatingControlPicker access={access} pinned={control} disabled={busy}
        onPin={setControl} onRemove={() => setControl(undefined)} onAccessError={onOwnerAccessError} />
      <RiskPicker access={access} value={risk} disabled={busy} onChange={setRisk} onAccessError={onOwnerAccessError} />
    </FormDrawer>
  );
}
