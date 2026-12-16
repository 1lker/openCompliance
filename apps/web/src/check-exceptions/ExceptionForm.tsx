import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { clearFieldProblem, fieldStatus, hasFieldProblems, useServerError, type FieldProblems } from "../ui/feedback";
import { toDateValue } from "../ui/DateField";
import { DateTimeField, emptyDateTimeDraft, parseUtcDateTime, type UtcDateTimeDraft } from "../ui/DateTimeField";
import { formatDateTime } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import CompensatingControlPicker from "./CompensatingControlPicker";
import RiskPicker, { type RiskChoice } from "./RiskPicker";
import {
  exceptionReasonCodes, exceptionReasons, isExceptionReasonCode, normalizeReason, parseUtcExpiry,
  type ExceptionDraft, type ExceptionReasonCode,
} from "./transport";
import { TEXT_MAX } from "../shared/limits";

type ProposalField = "owner" | "reasonCode" | "rationale" | "expiryDate" | "expiryTime";
const RATIONALE_ERROR = `Enter a rationale of up to ${TEXT_MAX.toLocaleString("en")} characters.`;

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
  access, checkTitle, renewsExceptionId, latestExpiresAt, maximumMonths, busy, error, expiryError = "", onOwnerAccessError, save, cancel,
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
  /** The server's refusal of the expiry: it shows under the expiry field, which takes focus. */
  expiryError?: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  save: (draft: ExceptionDraft) => void;
  cancel: () => void;
}) {
  const [ownerMemberId, setOwner] = useState("");
  const [members, setMembers] = useState<ReadonlySet<string>>(() => new Set());
  const [expiry, setExpiry] = useState<UtcDateTimeDraft>(emptyDateTimeDraft);
  const [control, setControl] = useState<Control>();
  const [risk, setRisk] = useState<RiskChoice>();
  const [reasonCode, setReasonCode] = useState<ExceptionReasonCode>();
  const [reason, setReason] = useState("");
  const [problems, setProblems] = useState<FieldProblems<ProposalField>>({});
  const [focusInvalid, setFocusInvalid] = useState(0);
  const serverError = useServerError(error, problems);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  useEffect(() => {
    if (!expiryError) return;
    setProblems((current) => ({ ...current, expiryDate: expiryError }));
    setFocusInvalid((count) => count + 1);
  }, [expiryError]);
  // The picker works in UTC minutes; the server's limit is rounded down to the minute.
  const latest = latestExpiresAt ? new Date(latestExpiresAt).toISOString().slice(0, 16) : undefined;
  const isDirty = ownerMemberId !== "" || reasonCode !== undefined || reason !== "" || expiry.date !== "" || expiry.time !== ""
    || control !== undefined || risk !== undefined;

  function clear(field: ProposalField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  /** Checks every field at once, so one submit shows each missing answer under its field. */
  function submit() {
    if (busy) return;
    const rationale = normalizeReason(reason);
    const entered = parseUtcDateTime(expiry, "Expiry", true);
    const typed = `${expiry.date.trim()}T${expiry.time.trim()}`;
    const expiresAt = entered.kind === "valid" ? parseUtcExpiry(typed) : undefined;
    const next: FieldProblems<ProposalField> = {};
    if (!members.has(ownerMemberId)) next.owner = "Choose an active operator as the exception owner.";
    if (!reasonCode) next.reasonCode = "Choose why the exception is proposed.";
    if (!rationale) next.rationale = RATIONALE_ERROR;
    if (entered.kind === "invalid") next[entered.part === "date" ? "expiryDate" : "expiryTime"] = entered.message;
    else if (!expiresAt) next.expiryDate = "Enter a valid UTC date for expiry.";
    else if (latest && typed > latest) next.expiryDate = beyondMaximumText(maximumMonths ?? null);
    setProblems(next);
    if (hasFieldProblems(next) || !reasonCode || !rationale || !expiresAt) {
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
      subtitle={checkTitle}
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
      <FormSection title="Basics" description={renewsExceptionId
        ? "Renews the earlier exception on this check."
        : "Accepts this failed check until expiry."}>
      <PersonPicker access={access} role="operator" label="Exception owner" value={ownerMemberId}
        onChange={(value) => { setOwner(value); clear("owner"); }}
        onReturnedIdsChange={setMembers} onAuthFailure={onOwnerAccessError} isDisabled={busy}
        status={fieldStatus(problems, "owner")} />
      <DateTimeField label="Expiry" value={expiry} isDisabled={busy}
        max={latest ? toDateValue(latest.slice(0, 10)) : undefined}
        onChange={(next) => {
          // One refusal covers the whole expiry, so a change to the date or the time takes it back.
          if (next.date !== expiry.date || next.time !== expiry.time) {
            setProblems((current) => clearFieldProblem(current, "expiryDate", "expiryTime"));
          }
          setExpiry(next);
        }}
        error={problems.expiryDate ? { part: "date", message: problems.expiryDate }
          : problems.expiryTime ? { part: "time", message: problems.expiryTime } : null}
        description={latestExpiresAt
          ? `${maximumMonths ? `At most ${maximumMonths} ${maximumMonths === 1 ? "month" : "months"}, until` : "Until"} ${
            formatDateTime(latestExpiresAt)}. Renew with a new decision after that.`
          : undefined} />
      </FormSection>
      <FormSection title="Justification">
      <RadioList label="Reason" value={reasonCode ?? ""} isDisabled={busy}
        status={fieldStatus(problems, "reasonCode")}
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
            setProblems((current) => (current.rationale ? current : { ...current, rationale: RATIONALE_ERROR }));
          }
        }}
        rows={3} isDisabled={busy} status={fieldStatus(problems, "rationale")} />
      </FormSection>
      <FormSection title="Links">
      <CompensatingControlPicker access={access} pinned={control} disabled={busy}
        onPin={setControl} onRemove={() => setControl(undefined)} onAccessError={onOwnerAccessError} />
      <RiskPicker access={access} value={risk} disabled={busy} onChange={setRisk} onAccessError={onOwnerAccessError} />
      </FormSection>
    </FormDrawer>
  );
}
