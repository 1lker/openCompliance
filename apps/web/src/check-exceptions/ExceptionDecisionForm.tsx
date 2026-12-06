import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { normalizeReason, type CheckException, type Decision, type ExceptionDraft } from "./transport";
import { notIndependentText, type NotIndependent } from "./useCheckException";

/** An approver's decision on a pending exception proposal, in the form drawer a policy review uses. */
export default function ExceptionDecisionForm({ proposal, notIndependent, busy, error, approverError, save, cancel }: {
  proposal: CheckException;
  /** Why the member deciding is not an independent approver, when they are not. */
  notIndependent?: NotIndependent;
  busy: boolean;
  error: string;
  /** The server's refusal of this member as approver, shown at the choice it refuses. */
  approverError: string;
  save: (draft: ExceptionDraft) => void;
  cancel: () => void;
}) {
  const [decision, setDecision] = useState<Decision>();
  const [reason, setReason] = useState("");
  const [singleOperator, setSingleOperator] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<"rationale" | "decision" | "approver"> | null>(null);
  const [refusalChanged, setRefusalChanged] = useState(false);
  const serverError = useServerError(error, problem);
  const refusal = !refusalChanged && approverError ? approverError : "";
  const refusalStatus = refusal ? { type: "error" as const, message: refusal } : undefined;
  const showsApprover = notIndependent !== undefined && decision === "approved";

  /** A new choice answers an error about the old one. */
  function choiceChanged() {
    setProblem((current) => (current?.field === "decision" || current?.field === "approver" ? null : current));
    setRefusalChanged(true);
  }

  function submit() {
    if (busy) return;
    const rationale = normalizeReason(reason);
    if (!rationale) { setProblem({ field: "rationale", message: "Enter a rationale of up to 2,000 characters." }); return; }
    if (!decision) { setProblem({ field: "decision", message: "Choose Approve or Reject." }); return; }
    const alone = notIndependent !== undefined && decision === "approved" && singleOperator;
    if (notIndependent && !alone) {
      setProblem({ field: decision === "approved" ? "approver" : "decision", message: notIndependentText(notIndependent, decision, proposal.compensatingControl) });
      return;
    }
    setProblem(null);
    setRefusalChanged(false);
    serverError.submitted();
    save({
      kind: "decision", exceptionId: proposal.id, decision, reason: rationale, compensatingControl: proposal.compensatingControl,
      ...(alone && { singleOperator: true }),
    });
  }

  return (
    <FormDrawer title="Record exception decision" subtitle="Records a decision on this exception proposal"
      submitLabel="Save exception decision" isSubmitting={busy} error={serverError.shown} onFormChange={serverError.edited}
      isDirty={decision !== undefined || reason !== "" || singleOperator} onSubmit={submit} onClose={cancel}>
      <RadioList label="Decision" value={decision ?? ""} isRequired isDisabled={busy} width="100%"
        status={fieldStatus(problem, "decision") ?? (decision === "rejected" ? refusalStatus : undefined)}
        onChange={(value) => {
          if (value !== "approved" && value !== "rejected") return;
          setDecision(value);
          choiceChanged();
        }}>
        <RadioListItem value="approved" label="Approve" />
        <RadioListItem value="rejected" label="Reject" />
      </RadioList>
      <TextArea label="Decision rationale" value={reason} onChange={setReason} rows={3} isDisabled={busy}
        status={fieldStatus(problem, "rationale")} />
      {showsApprover && (
        <CheckboxInput label="Approve without an independent approver"
          description="The exception is marked as approved without an independent approver in every view and export."
          value={singleOperator} isDisabled={busy} status={fieldStatus(problem, "approver") ?? refusalStatus}
          onChange={(value) => { setSingleOperator(value); choiceChanged(); }} />
      )}
    </FormDrawer>
  );
}
