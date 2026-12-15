import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { TEXT_MAX } from "../shared/limits";
import { clearFieldProblem, fieldStatus, hasFieldProblems, useServerError, type FieldProblem, type FieldProblems, type FormFieldProblems } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { riskApproverRefusals } from "./acceptance";
import { focusFirstInvalid, normalizeAcceptanceReason } from "./AcceptanceProposalForm";
import type { AcceptanceDecision } from "./transport";
import type { AcceptanceField, NotIndependent } from "./useRiskAcceptance";

const RATIONALE_ERROR = `Enter a rationale of up to ${TEXT_MAX.toLocaleString("en")} characters.`;

type DecisionField = "rationale" | "decision" | "approver";

/** An approver's decision on a pending risk acceptance, in the form drawer an exception decision uses. */
export default function AcceptanceDecisionForm({
  notIndependent, busy, error, approverError, serverProblem, conflict, onReload, save, cancel,
}: {
  /** Why the member deciding is not an independent approver, when they are not. */
  notIndependent?: NotIndependent;
  busy: boolean;
  error: string;
  /** The server's refusal of this member as approver, shown at the choice it refuses. */
  approverError: string;
  serverProblem: FieldProblem<AcceptanceField> | null;
  /** What changed on the server since the drawer opened; the input is kept while the risk reloads. */
  conflict: string;
  onReload: () => void;
  save: (decision: AcceptanceDecision) => void;
  cancel: () => void;
}) {
  const [decision, setDecision] = useState<AcceptanceDecision["decision"]>();
  const [reason, setReason] = useState("");
  const [singleOperator, setSingleOperator] = useState(false);
  const [problems, setProblems] = useState<FieldProblems<DecisionField>>({});
  const [refusalChanged, setRefusalChanged] = useState(false);
  const [serverField, setServerField] = useState<FieldProblem<AcceptanceField> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    setServerField(serverProblem);
    if (serverProblem) setFocusInvalid((count) => count + 1);
  }, [serverProblem]);
  useEffect(() => {
    if (approverError) {
      setRefusalChanged(false);
      setFocusInvalid((count) => count + 1);
    }
  }, [approverError]);
  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  const serverError = useServerError(error, problems);
  const refusal = !refusalChanged && approverError ? approverError : "";
  const refusalStatus = refusal ? { type: "error" as const, message: refusal } : undefined;
  const rationaleProblem: FormFieldProblems<string> = hasFieldProblems(problems) ? problems : serverField;
  const showsApprover = notIndependent !== undefined && decision === "approved";
  const rejectUnavailableReason = notIndependent === "approver_is_proposer"
    ? "Ask another approver to reject it, or withdraw your proposal instead."
    : notIndependent === "approver_is_risk_owner"
      ? "Ask another approver to reject it."
      : undefined;

  useEffect(() => {
    if (notIndependent && decision === "rejected") {
      setDecision(undefined);
    }
  }, [notIndependent, decision]);

  /** A new choice answers an error about the old one. */
  function choiceChanged() {
    setProblems((current) => clearFieldProblem(current, "decision", "approver"));
    setRefusalChanged(true);
  }

  /** Checks every field at once, so one submit shows each missing answer under its field. */
  function submit() {
    if (busy || conflict) return;
    const rationale = normalizeAcceptanceReason(reason);
    const alone = notIndependent !== undefined && decision === "approved" && singleOperator;
    const next: FieldProblems<DecisionField> = {};
    if (!decision) next.decision = notIndependent ? "Choose Approve." : "Choose Approve or Reject.";
    else if (notIndependent && decision === "rejected") next.decision = "Ask another approver to reject it.";
    if (!rationale) next.rationale = RATIONALE_ERROR;
    if (notIndependent && decision === "approved" && !alone) {
      next.approver = "Ask another approver to decide it, or confirm an approval without an independent approver.";
    }
    setProblems(next);
    if (hasFieldProblems(next) || !decision || !rationale) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    setRefusalChanged(false);
    setServerField(null);
    serverError.submitted();
    save({ decision, reason: rationale, ...(alone && { singleOperator: true as const }) });
  }

  return (
    <FormDrawer title="Decide acceptance" size="wide"
      submitLabel="Save acceptance decision" isSubmitting={busy}
      disabledReason={conflict ? "Reload the risk to decide acceptance." : undefined}
      error={conflict ? "" : serverError.shown} onFormChange={serverError.edited} formRef={form}
      isDirty={decision !== undefined || reason !== "" || singleOperator} onSubmit={submit} onClose={cancel}>
      {conflict && (
        <Banner status="warning" role="alert" title={conflict} description={error || undefined}
          endContent={<Button type="button" label="Reload risk" variant="secondary" isLoading={busy} onClick={onReload} />} />
      )}
      <RadioList label="Decision" value={decision ?? ""} isDisabled={busy}
        description={notIndependent ? riskApproverRefusals[notIndependent] : undefined}
        status={fieldStatus(problems, "decision") ?? (decision !== "approved" ? refusalStatus : undefined)}
        onChange={(value) => {
          if (value !== "approved" && value !== "rejected") return;
          if (notIndependent && value === "rejected") return;
          setDecision(value);
          choiceChanged();
        }}>
        <RadioListItem value="approved" label="Approve" />
        <RadioListItem value="rejected" label="Reject" isDisabled={Boolean(notIndependent)}
          description={rejectUnavailableReason} />
      </RadioList>
      <TextArea label="Decision rationale" value={reason} rows={3} isDisabled={busy}
        onChange={(value) => {
          setReason(value);
          setProblems((current) => clearFieldProblem(current, "rationale"));
          setServerField((current) => (current?.field === "rationale" ? null : current));
        }}
        onBlur={() => {
          if (reason !== "" && !normalizeAcceptanceReason(reason)) {
            setProblems((current) => (current.rationale ? current : { ...current, rationale: RATIONALE_ERROR }));
          }
        }}
        status={fieldStatus(rationaleProblem, "rationale")} />
      {showsApprover && (
        <CheckboxInput label="Approve without an independent approver"
          description="The acceptance is marked as approved without an independent approver in every view and export."
          value={singleOperator} isDisabled={busy} status={fieldStatus(problems, "approver") ?? refusalStatus}
          onChange={(value) => { setSingleOperator(value); choiceChanged(); }} />
      )}
    </FormDrawer>
  );
}
