import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { Facts } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { systemLabel } from "./systems";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import {
  recordAccessDecision,
  recordAccessRemoval,
  recordAccessChange,
  type AccessDecision,
  type AccessReviewAccount,
  type AccessReviewDetail,
} from "./transport";

type DialogProps = {
  access: WorkspaceAccess;
  reviewId: string;
  account: AccessReviewAccount;
  /** How the review names the account: the person for a workspace member, the login otherwise. */
  label: string;
  onClose: () => void;
  onSaved: (detail: AccessReviewDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
  /** The review changed under the dialog (signed off, or the account was decided elsewhere): read it again. */
  onStale: () => void;
};

/** Runs one write, keeping at most one in flight and dropping its answer once the dialog closed. */
function useWrite() {
  const current = useRef<AbortController | null>(null);
  useEffect(() => () => current.current?.abort(), []);
  return {
    busy: () => current.current !== null,
    start: () => {
      const controller = new AbortController();
      current.current = controller;
      return controller;
    },
    end: (controller: AbortController) => { if (current.current === controller) current.current = null; },
  };
}

/** DESIGN.md pattern 11 sibling: a decision dialog with the account’s frozen access details. */
export function DecideAccountDialog({ access, reviewId, account, label, onClose, onSaved, onAuthFailure, onStale }: DialogProps) {
  const [decision, setDecision] = useState<AccessDecision | "">(account.decision ?? "");
  const [reason, setReason] = useState(account.reason ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problem, setProblem] = useState<{ decision?: string; reason?: string }>({});
  const write = useWrite();
  const toast = useActionToast();

  function submit() {
    if (write.busy()) return;
    const text = trimProgramText(reason);
    const next: typeof problem = {};
    if (decision === "") next.decision = "Choose what to do with this access.";
    if (decision === "change" && !isValidText(text, TEXT_MAX)) next.reason = "Describe the access change.";
    if (decision === "revoke" && !isValidText(text, TEXT_MAX)) next.reason = "Say why the access is revoked.";
    setProblem(next);
    if (next.decision || next.reason || decision === "") return;
    const controller = write.start();
    setBusy(true);
    setError("");
    const input = decision === "revoke"
      ? { accountId: account.id, decision, reason: text }
      : { accountId: account.id, decision, ...(text ? { reason: text } : {}) };
    void recordAccessDecision(access, reviewId, input, withRequestTimeout(controller.signal)).then(
      (detail) => {
        if (controller.signal.aborted) return;
        toast.done(decision === "keep" ? "Access kept." : decision === "change" ? "Change requested. Record completion once applied." : "Access revoked. Record the removal once it is done.");
        onSaved(detail);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (code === "access_review_own_account") setError("Another member decides on your own account.");
        else if (code === "access_review_completed" || code === "access_review_removal_recorded") onStale();
        else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAuthFailure(failure);
        else if (failure instanceof ControlScopeError) onAuthFailure();
        else if (failure instanceof ApiError && failure.status === 404) onStale();
        else setError("Could not save the decision. Try again.");
      },
    ).finally(() => {
      write.end(controller);
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  return (
    <FormDialog
      title="Decide access"
      subtitle={label}
      onClose={() => { if (!write.busy()) onClose(); }}
      onSubmit={submit}
      submitLabel="Save decision"
      isSubmitting={busy}
      error={error}
    >
      {account.provider && (
        <Facts placement="peek">
          <MetadataListItem label="System">
            <Mark kind="connector" id={account.provider} inline>{systemLabel(account.provider)}</Mark>
          </MetadataListItem>
          {account.email && account.email !== account.account && (
            <MetadataListItem label="Email"><bdi>{account.email}</bdi></MetadataListItem>
          )}
          <MetadataListItem label="Roles or groups">
            <bdi>{account.groups?.join(", ") || "None reported"}</bdi>
          </MetadataListItem>
          <MetadataListItem label="MFA">{account.mfa == null ? "Unknown" : account.mfa ? "Enabled" : "Disabled"}</MetadataListItem>
          {account.lastActivity && <MetadataListItem label="Last active"><DateText value={account.lastActivity} withTime /></MetadataListItem>}
          {account.fetchedAt && <MetadataListItem label="Fetched"><DateText value={account.fetchedAt} withTime /></MetadataListItem>}
        </Facts>
      )}
      <RadioList
        label="Decision"
        value={decision}
        isDisabled={busy}
        status={problem.decision ? { type: "error", message: problem.decision } : undefined}
        onChange={(value) => setDecision(value === "keep" || value === "change" || value === "revoke" ? value : "")}
      >
        <RadioListItem value="keep" label="Keep access" />
        <RadioListItem value="change" label="Change access" />
        <RadioListItem value="revoke" label="Remove access" />
      </RadioList>
      <TextArea
        label={decision === "change" ? "What should change?" : "Reason"}
        isOptional={decision !== "revoke" && decision !== "change"}
        value={reason}
        onChange={setReason}
        isDisabled={busy}
        status={problem.reason ? { type: "error", message: problem.reason } : undefined}
      />
    </FormDialog>
  );
}

/** Record the date and ticket for an applied change or removal. */
export function RecordCompletionDialog({ access, reviewId, account, label, onClose, onSaved, onAuthFailure, onStale }: DialogProps) {
  const change = account.decision === "change";
  const action = change ? "Record change" : "Record removal";
  const [completedOn, setCompletedOn] = useState<ISODateString>();
  const [reference, setReference] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problem, setProblem] = useState<{ completedOn?: string; reference?: string }>({});
  const write = useWrite();
  const toast = useActionToast();

  function submit() {
    if (write.busy()) return;
    const text = trimProgramText(reference);
    const next: typeof problem = {};
    if (!isControlDate(completedOn)) next.completedOn = "Enter the completion date.";
    if (!isValidText(text, TITLE_MAX) || text.includes("\n")) next.reference = "Enter the ticket or reference.";
    setProblem(next);
    if (next.completedOn || next.reference || !completedOn) return;
    const controller = write.start();
    setBusy(true);
    setError("");
    const signal = withRequestTimeout(controller.signal);
    const result = change
      ? recordAccessChange(access, reviewId, { accountId: account.id, changedOn: completedOn, reference: text }, signal)
      : recordAccessRemoval(access, reviewId, { accountId: account.id, removedOn: completedOn, reference: text }, signal);
    void result.then(
      (detail) => {
        if (controller.signal.aborted) return;
        toast.done(change ? "Change completed." : "Removal recorded.");
        onSaved(detail);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (code === "access_review_own_account") setError("Another member must confirm completion for your account.");
        else if (code === "access_review_completed" || code === "access_review_account_not_revoked"
          || code === "access_review_removal_recorded") onStale();
        else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAuthFailure(failure);
        else if (failure instanceof ControlScopeError) onAuthFailure();
        else if (failure instanceof ApiError && failure.status === 404) onStale();
        else if (failure instanceof ApiError && failure.status === 400) {
          setProblem({ completedOn: "Choose a date between the day the review started and today (UTC)." });
        } else setError("Could not record completion. Try again.");
      },
    ).finally(() => {
      write.end(controller);
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  return (
    <FormDialog
      title={action}
      subtitle={label}
      onClose={() => { if (!write.busy()) onClose(); }}
      onSubmit={submit}
      submitLabel={action}
      isSubmitting={busy}
      error={error}
    >
      {change && <TextArea label="Requested change" value={account.reason ?? ""} isDisabled />}
      <DateField
        label={change ? "Changed on (UTC)" : "Removed on (UTC)"}
        value={completedOn}
        onChange={setCompletedOn}
        isDisabled={busy}
        status={problem.completedOn ? { type: "error", message: problem.completedOn } : undefined}
      />
      <TextInput
        label="Ticket or change"
        value={reference}
        onChange={setReference}
        isDisabled={busy}
        status={problem.reference ? { type: "error", message: problem.reference } : undefined}
      />
    </FormDialog>
  );
}
