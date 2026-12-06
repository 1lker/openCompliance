import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Field } from "@astryxdesign/core/Field";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { formatDateTime } from "../ui/format";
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
  access, renewsExceptionId, latestExpiresAt, maximumMonths, busy, error, onOwnerAccessError, save, cancel,
}: {
  access: WorkspaceAccess;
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
  const narrow = useIsNarrow();
  const heading = useRef<HTMLHeadingElement>(null);
  const form = useRef<HTMLFormElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  // The picker works in UTC minutes; the server's limit is rounded down to the minute.
  const latest = latestExpiresAt ? new Date(latestExpiresAt).toISOString().slice(0, 16) : undefined;

  function clear(field: ProposalField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    <VStack as="section" aria-labelledby="check-exception-form-heading" gap={3}>
      <Divider />
      <Heading id="check-exception-form-heading" level={3} accessibilityLevel={4} ref={heading} tabIndex={-1}>
        {renewsExceptionId ? "Renew exception" : "Propose exception"}
      </Heading>
      <form ref={form} noValidate onSubmit={submit} onChange={serverError.edited}>
        <VStack gap={3}>
          {serverError.shown && <Banner status="error" role="alert" title={serverError.shown} />}
          <FormLayout defaultOptionality="required">
            <PersonPicker access={access} role="operator" label="Exception owner" value={ownerMemberId}
              onChange={(value) => { setOwner(value); clear("owner"); }}
              onReturnedIdsChange={setMembers} onAuthFailure={onOwnerAccessError} isDisabled={busy}
              status={fieldStatus(problem, "owner")} />
            <RadioList label="Reason" value={reasonCode ?? ""} isDisabled={busy} width="100%"
              status={fieldStatus(problem, "reasonCode")}
              onChange={(value) => {
                if (isExceptionReasonCode(value)) {
                  setReasonCode(value);
                  clear("reasonCode");
                }
              }}>
              {exceptionReasonCodes.map((code) => (
                <RadioListItem key={code} value={code} label={exceptionReasons[code].label}
                  description={exceptionReasons[code].whenValid} align="first-line" />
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
            <Field label="Expires at (UTC)" inputID={expiryId} width="100%" isDisabled={busy} status={fieldStatus(problem, "expiry")}
              description={latestExpiresAt
                ? `${maximumMonths ? `At most ${maximumMonths} ${maximumMonths === 1 ? "month" : "months"}, until` : "Until"} ${
                  formatDateTime(latestExpiresAt)}. Renew with a new decision after that.`
                : undefined}>
              <input id={expiryId} type="datetime-local" value={expiry}
                onChange={(event) => { setExpiry(event.target.value); clear("expiry"); }}
                max={latest} required disabled={busy} aria-invalid={problem?.field === "expiry" || undefined}
                className="exception-expiry-input" />
            </Field>
            <CompensatingControlPicker access={access} pinned={control} disabled={busy}
              onPin={setControl} onRemove={() => setControl(undefined)} onAccessError={onOwnerAccessError} />
            <RiskPicker access={access} value={risk} disabled={busy} onChange={setRisk} onAccessError={onOwnerAccessError} />
          </FormLayout>
          {narrow ? (
            <VStack gap={2}>
              <Button type="submit" variant="primary"
                label={renewsExceptionId ? "Submit renewal proposal" : "Submit exception proposal"}
                width="100%" className="exception-action" isDisabled={busy} isLoading={busy} />
              <Button type="button" label="Cancel" variant="ghost" width="100%"
                className="exception-action" isDisabled={busy} onClick={cancel} />
            </VStack>
          ) : (
            <HStack gap={2} wrap="wrap">
              <Button type="submit" variant="primary"
                label={renewsExceptionId ? "Submit renewal proposal" : "Submit exception proposal"}
                className="exception-action" isDisabled={busy} isLoading={busy} />
              <Button type="button" label="Cancel" variant="ghost"
                className="exception-action" isDisabled={busy} onClick={cancel} />
            </HStack>
          )}
        </VStack>
      </form>
    </VStack>
  );
}
