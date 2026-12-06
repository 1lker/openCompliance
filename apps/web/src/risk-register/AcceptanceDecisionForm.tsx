import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { riskApproverRefusals } from "./acceptance";
import { normalizeAcceptanceReason } from "./AcceptanceProposalForm";
import type { AcceptanceDecision } from "./transport";
import type { AcceptanceField, NotIndependent } from "./useRiskAcceptance";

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
  const [problem, setProblem] = useState<FieldProblem<"rationale" | "decision" | "approver"> | null>(null);
  const [refusalChanged, setRefusalChanged] = useState(false);
  const [edited, setEdited] = useState(false);
  const serverError = useServerError(error, problem);
  const refusal = !refusalChanged && approverError ? approverError : "";
  const refusalStatus = refusal ? { type: "error" as const, message: refusal } : undefined;
  const rationaleProblem: FieldProblem<string> | null = problem ?? (edited ? null : serverProblem);
  const showsApprover = notIndependent !== undefined && decision === "approved";

  /** A new choice answers an error about the old one. */
  function choiceChanged() {
    setProblem((current) => (current?.field === "decision" || current?.field === "approver" ? null : current));
    setRefusalChanged(true);
  }

  function submit() {
    if (busy || conflict) return;
    const rationale = normalizeAcceptanceReason(reason);
    if (!rationale) { setProblem({ field: "rationale", message: "Enter a rationale of up to 2,000 characters." }); return; }
    if (!decision) { setProblem({ field: "decision", message: "Choose Approve or Reject." }); return; }
    const alone = notIndependent !== undefined && decision === "approved" && singleOperator;
    if (notIndependent && !alone) {
      setProblem(decision === "approved"
        ? { field: "approver", message: "Ask another approver to decide it, or confirm an approval without an independent approver." }
        : { field: "decision", message: "Ask another approver to reject it." });
      return;
    }
    setProblem(null);
    setRefusalChanged(false);
    setEdited(false);
    serverError.submitted();
    save({ decision, reason: rationale, ...(alone && { singleOperator: true as const }) });
  }

  return (
    <FormDrawer title="Decide acceptance" subtitle="Records a decision on this risk acceptance"
      submitLabel="Save acceptance decision" isSubmitting={busy} isSubmitDisabled={Boolean(conflict)}
      error={conflict ? "" : serverError.shown} onFormChange={() => { serverError.edited(); setEdited(true); }}
      isDirty={decision !== undefined || reason !== "" || singleOperator} onSubmit={submit} onClose={cancel}>
      {conflict && (
        <Banner status="warning" role="alert" title={conflict}
          endContent={<Button type="button" label="Reload risk" variant="secondary" isLoading={busy} onClick={onReload} />} />
      )}
      <RadioList label="Decision" value={decision ?? ""} isDisabled={busy} width="100%"
        description={notIndependent ? riskApproverRefusals[notIndependent] : undefined}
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
        status={fieldStatus(rationaleProblem, "rationale")} />
      {showsApprover && (
        <CheckboxInput label="Approve without an independent approver"
          description="The acceptance is marked as approved without an independent approver in every view and export."
          value={singleOperator} isDisabled={busy} status={fieldStatus(problem, "approver") ?? refusalStatus}
          onChange={(value) => { setSingleOperator(value); choiceChanged(); }} />
      )}
    </FormDrawer>
  );
}
