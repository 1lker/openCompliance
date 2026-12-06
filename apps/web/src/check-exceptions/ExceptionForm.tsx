import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Field } from "@astryxdesign/core/Field";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { Control } from "../controls/transport";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { formatDateTime } from "../ui/format";
import CompensatingControlPicker from "./CompensatingControlPicker";
import RiskPicker, { type RiskChoice } from "./RiskPicker";
import { normalizeReason, parseUtcExpiry, type CheckException, type Decision, type ExceptionDraft } from "./transport";
import { notIndependentText, type NotIndependent } from "./useCheckException";

/** What to choose when an expiry is past the server's limit of `months`. */
export function beyondMaximumText(months: number | null) {
  return months
    ? `Choose an expiry within ${months} ${months === 1 ? "month" : "months"}. Renew with a new decision after that.`
    : "Choose an earlier expiry. Renew with a new decision after that.";
}

export default function ExceptionForm({
  access, proposal, renewsExceptionId, latestExpiresAt, maximumMonths, notIndependent, busy, error, onOwnerAccessError, save, cancel,
}: {
  access: WorkspaceAccess;
  proposal?: CheckException | null;
  /** Set when the form proposes a renewal of this decided or expired exception. */
  renewsExceptionId?: string;
  /** Latest expiry the server accepts for a proposal made now. */
  latestExpiresAt?: string | null;
  /** The maximum exception length in months that `latestExpiresAt` comes from. */
  maximumMonths?: number | null;
  /** Why the member deciding is not an independent approver, when they are not. */
  notIndependent?: NotIndependent;
  busy: boolean;
  error: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  save: (draft: ExceptionDraft) => void;
  cancel: () => void;
}) {
  const [ownerMemberId, setOwner] = useState("");
  const [members, setMembers] = useState<ReadonlySet<string>>(() => new Set());
  const [expiry, setExpiry] = useState("");
  const [decision, setDecision] = useState<Decision>();
  const [control, setControl] = useState<Control>();
  const [risk, setRisk] = useState<RiskChoice>();
  const [reason, setReason] = useState("");
  const [singleOperator, setSingleOperator] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<"rationale" | "decision" | "owner" | "expiry" | "approver"> | null>(null);
  const serverError = useServerError(error, problem);
  const expiryId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  const deciding = !!proposal && !renewsExceptionId;
  // The picker works in UTC minutes; the server's limit is rounded down to the minute.
  const latest = latestExpiresAt ? new Date(latestExpiresAt).toISOString().slice(0, 16) : undefined;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const rationale = normalizeReason(reason);
    if (!rationale) { setProblem({ field: "rationale", message: "Enter a rationale of up to 2,000 characters." }); return; }
    if (proposal && !renewsExceptionId) {
      if (!decision) { setProblem({ field: "decision", message: "Choose Approve or Reject." }); return; }
      const alone = notIndependent !== undefined && decision === "approved" && singleOperator;
      if (notIndependent && !alone) {
        setProblem({ field: decision === "approved" ? "approver" : "decision", message: notIndependentText(notIndependent, decision) });
        return;
      }
      setProblem(null);
      serverError.submitted();
      save({
        kind: "decision", exceptionId: proposal.id, decision, reason: rationale, compensatingControl: proposal.compensatingControl,
        ...(alone && { singleOperator: true }),
      });
      return;
    }
    if (!members.has(ownerMemberId)) { setProblem({ field: "owner", message: "Choose an active operator as the exception owner." }); return; }
    const expiresAt = parseUtcExpiry(expiry);
    if (!expiresAt) { setProblem({ field: "expiry", message: "Enter a valid UTC date and time." }); return; }
    if (latest && expiry.slice(0, 16) > latest) {
      setProblem({ field: "expiry", message: beyondMaximumText(maximumMonths ?? null) });
      return;
    }
    setProblem(null);
    serverError.submitted();
    save({ kind: "proposal", proposal: {
      ownerMemberId, reason: rationale, expiresAt,
      ...(control && { compensatingControl: { controlId: control.id, controlRevision: control.revision, controlTitle: control.title } }),
      ...(risk && { riskId: risk.id }),
      ...(renewsExceptionId && { renewsExceptionId }),
    } });
  }

  return (
    <VStack as="section" aria-labelledby="check-exception-form-heading" gap={3} className="auditor-form-surface">
      <Heading id="check-exception-form-heading" level={5} ref={heading} tabIndex={-1}>
        {deciding ? "Record exception decision" : renewsExceptionId ? "Renew exception" : "Propose exception"}
      </Heading>
      <form noValidate onSubmit={submit} onChange={serverError.edited}>
        <VStack gap={3} maxWidth="42rem">
          {deciding ? (
            <RadioList label="Decision" value={decision ?? ""} isRequired isDisabled={busy} status={fieldStatus(problem, "decision")}
              onChange={(value) => { if (value === "approved" || value === "rejected") setDecision(value); }}>
              <RadioListItem value="approved" label="Approve" />
              <RadioListItem value="rejected" label="Reject" />
            </RadioList>
          ) : (
            <PersonPicker access={access} role="operator" label="Exception owner" value={ownerMemberId}
              onChange={setOwner} onReturnedIdsChange={setMembers} onAuthFailure={onOwnerAccessError} isRequired isDisabled={busy}
              status={fieldStatus(problem, "owner")} />
          )}
          <TextArea label={deciding ? "Decision rationale" : "Proposal rationale"} value={reason} onChange={setReason}
            rows={3} isRequired isDisabled={busy} status={fieldStatus(problem, "rationale")} />
          {deciding && notIndependent && decision === "approved" && (
            <CheckboxInput label="Approve without an independent approver"
              description="The exception is marked as approved without an independent approver in every view and export."
              value={singleOperator} onChange={setSingleOperator} isDisabled={busy} status={fieldStatus(problem, "approver")} />
          )}
          {!deciding && (
            <Field label="Expires at (UTC)" inputID={expiryId} width="100%" isRequired isDisabled={busy} status={fieldStatus(problem, "expiry")}
              description={latestExpiresAt
                ? `${maximumMonths ? `At most ${maximumMonths} ${maximumMonths === 1 ? "month" : "months"}, until` : "Until"} ${
                  formatDateTime(latestExpiresAt)}. Renew with a new decision after that.`
                : undefined}>
              <input id={expiryId} type="datetime-local" value={expiry} onChange={(event) => setExpiry(event.target.value)}
                max={latest} required disabled={busy} className="exception-expiry-input" />
            </Field>
          )}
          {!deciding && (
            <CompensatingControlPicker access={access} pinned={control} disabled={busy}
              onPin={setControl} onRemove={() => setControl(undefined)} onAccessError={onOwnerAccessError} />
          )}
          {!deciding && (
            <RiskPicker access={access} value={risk} disabled={busy} onChange={setRisk} onAccessError={onOwnerAccessError} />
          )}
          {serverError.shown && <Banner status="error" role="alert" title={serverError.shown} />}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label={deciding ? "Save exception decision" : renewsExceptionId ? "Submit renewal proposal" : "Submit exception proposal"}
              className="exception-action" isDisabled={busy} isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" className="exception-action" isDisabled={busy} onClick={cancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
