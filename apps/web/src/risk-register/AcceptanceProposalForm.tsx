import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type ComponentProps } from "react";
import { isControlDate } from "../controls/transport";
import { trimProgramText } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { riskAcceptanceReasonCodes, riskAcceptanceReasons, type RiskAcceptanceReason } from "./acceptance";
import type { AcceptanceProposal, Risk } from "./transport";
import type { AcceptanceField } from "./useRiskAcceptance";

type DateValue = ComponentProps<typeof DateField>["value"];
type ProposalField = AcceptanceField | "reasonCode";

/** A rationale as the server keeps it: trimmed, 1 to 2,000 characters. */
export function normalizeAcceptanceReason(value: string): string | null {
  const text = trimProgramText(value);
  return text && !text.includes("\0") && [...text].length <= 2000 ? text : null;
}

/** Proposes accepting the risk's current revision until a review date, for an approver to decide. */
export default function AcceptanceProposalForm({ risk, busy, error, serverProblem, conflict, onReload, save, cancel }: {
  risk: Risk;
  busy: boolean;
  error: string;
  /** A server refusal that names a field: shown under it until the person edits the form. */
  serverProblem: FieldProblem<AcceptanceField> | null;
  /** What changed on the server since the drawer opened; the input is kept while the risk reloads. */
  conflict: string;
  onReload: () => void;
  save: (proposal: AcceptanceProposal) => void;
  cancel: () => void;
}) {
  const [reasonCode, setReasonCode] = useState<RiskAcceptanceReason>();
  const [reason, setReason] = useState("");
  const [reviewOn, setReviewOn] = useState<DateValue>();
  const [problem, setProblem] = useState<FieldProblem<ProposalField> | null>(null);
  const [edited, setEdited] = useState(false);
  const serverError = useServerError(error, problem);
  const shownProblem: FieldProblem<ProposalField> | null = problem ?? (edited ? null : serverProblem);

  function submit() {
    if (busy || conflict) return;
    if (!reasonCode) { setProblem({ field: "reasonCode", message: "Choose why the risk is accepted." }); return; }
    const rationale = normalizeAcceptanceReason(reason);
    if (!rationale) { setProblem({ field: "rationale", message: "Enter a rationale of up to 2,000 characters." }); return; }
    const today = new Date().toISOString().slice(0, 10);
    if (!isControlDate(reviewOn) || reviewOn <= today) {
      setProblem({ field: "reviewOn", message: "Choose a review date after today (UTC)." });
      return;
    }
    setProblem(null);
    setEdited(false);
    serverError.submitted();
    save({ reasonCode, reason: rationale, reviewOn });
  }

  return (
    <FormDrawer title="Propose acceptance" subtitle={`Proposes accepting risk revision ${risk.revision} for an approver to decide`}
      submitLabel="Propose acceptance" isSubmitting={busy} isSubmitDisabled={Boolean(conflict)} error={conflict ? "" : serverError.shown}
      onFormChange={() => { serverError.edited(); setEdited(true); }}
      isDirty={reasonCode !== undefined || reason !== "" || reviewOn !== undefined} onSubmit={submit} onClose={cancel}>
      {conflict && (
        <Banner status="warning" role="alert" title={conflict}
          endContent={<Button type="button" label="Reload risk" variant="secondary" isLoading={busy} onClick={onReload} />} />
      )}
      <RadioList label="Reason" value={reasonCode ?? ""} isDisabled={busy} width="100%" status={fieldStatus(shownProblem, "reasonCode")}
        onChange={(value) => {
          if (Object.hasOwn(riskAcceptanceReasons, value)) setReasonCode(value as RiskAcceptanceReason);
        }}>
        {riskAcceptanceReasonCodes.map((code) => (
          <RadioListItem key={code} value={code} label={riskAcceptanceReasons[code].label}
            description={riskAcceptanceReasons[code].whenValid} align="first-line" />
        ))}
      </RadioList>
      <TextArea label="Proposal rationale" value={reason} onChange={setReason} rows={4} isDisabled={busy}
        status={fieldStatus(shownProblem, "rationale")} />
      <DateField label="Review on (UTC)" description="After today. The risk returns to the queue on this date."
        value={reviewOn} onChange={setReviewOn} isDisabled={busy} status={fieldStatus(shownProblem, "reviewOn")} />
    </FormDrawer>
  );
}
