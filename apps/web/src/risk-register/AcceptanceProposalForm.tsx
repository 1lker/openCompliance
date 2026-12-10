import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type ComponentProps } from "react";
import { isControlDate } from "../controls/transport";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { riskAcceptanceReasonCodes, riskAcceptanceReasons, type RiskAcceptanceReason } from "./acceptance";
import type { AcceptanceProposal, Risk } from "./transport";
import type { AcceptanceField } from "./useRiskAcceptance";

type DateValue = ComponentProps<typeof DateField>["value"];
type ProposalField = AcceptanceField | "reasonCode";

const RATIONALE_ERROR = `Enter a rationale of up to ${TEXT_MAX.toLocaleString("en")} characters.`;
const REVIEW_ON_ERROR = "Choose a review date after today (UTC).";

/** A rationale as the server keeps it: trimmed, 1 to `TEXT_MAX` characters. */
export function normalizeAcceptanceReason(value: string): string | null {
  const text = trimProgramText(value);
  return isValidText(text, TEXT_MAX) ? text : null;
}

/** Moves focus to the first invalid control inside a form drawer (stepping into a radiogroup when needed). */
export function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("input:checked, input, textarea, select, button") ?? target).focus();
  }
}

function reviewOnProblem(value: DateValue, rejected: boolean): FieldProblem<ProposalField> | null {
  const today = new Date().toISOString().slice(0, 10);
  if (rejected || !isControlDate(value) || value <= today) {
    return { field: "reviewOn", message: REVIEW_ON_ERROR };
  }
  return null;
}

/** Proposes accepting the risk's current revision until a review date, for an approver to decide. */
export default function AcceptanceProposalForm({ risk, busy, error, serverProblem, conflict, onReload, save, cancel }: {
  risk: Risk;
  busy: boolean;
  error: string;
  /** A server refusal that names a field: shown under it until the person edits that field. */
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
  // Text the date field holds and rejects never reaches onChange: the date above is then not what the field shows.
  const [dateRejected, setDateRejected] = useState(false);
  const committedDate = useRef<{ value: DateValue; rejected: boolean }>({ value: undefined, rejected: false });
  const [problem, setProblem] = useState<FieldProblem<ProposalField> | null>(null);
  const [serverField, setServerField] = useState<FieldProblem<AcceptanceField> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    setServerField(serverProblem);
    if (serverProblem) setFocusInvalid((count) => count + 1);
  }, [serverProblem]);
  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  const serverError = useServerError(error, problem);
  const shownProblem: FieldProblem<ProposalField> | null = problem ?? serverField;

  function clear(field: ProposalField) {
    setProblem((current) => (current?.field === field ? null : current));
    setServerField((current) => (current?.field === field ? null : current));
  }

  function submit() {
    if (busy || conflict) return;
    const rationale = normalizeAcceptanceReason(reason);
    const next: FieldProblem<ProposalField> | null = !reasonCode
      ? { field: "reasonCode", message: "Choose why the risk is accepted." }
      : !rationale
        ? { field: "rationale", message: RATIONALE_ERROR }
        : reviewOnProblem(reviewOn, dateRejected);
    setProblem(next);
    if (next || !reasonCode || !rationale || !reviewOn) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    setServerField(null);
    serverError.submitted();
    save({ reasonCode, reason: rationale, reviewOn });
  }

  return (
    <FormDrawer title="Propose acceptance" subtitle={`Proposes accepting risk revision ${risk.revision} for an approver to decide`} size="wide"
      submitLabel="Propose acceptance" isSubmitting={busy} isSubmitDisabled={Boolean(conflict)} error={conflict ? "" : serverError.shown}
      onFormChange={serverError.edited} formRef={form}
      isDirty={reasonCode !== undefined || reason !== "" || reviewOn !== undefined || dateRejected} onSubmit={submit} onClose={cancel}>
      {conflict && (
        <Banner status="warning" role="alert" title={conflict} description={error || undefined}
          endContent={<Button type="button" label="Reload risk" variant="secondary" isLoading={busy} onClick={onReload} />} />
      )}
      <RadioList label="Reason" value={reasonCode ?? ""} isDisabled={busy} status={fieldStatus(shownProblem, "reasonCode")}
        onChange={(value) => {
          if (Object.hasOwn(riskAcceptanceReasons, value)) {
            setReasonCode(value as RiskAcceptanceReason);
            clear("reasonCode");
          }
        }}>
        {riskAcceptanceReasonCodes.map((code) => (
          <RadioListItem key={code} value={code} label={riskAcceptanceReasons[code].label}
            description={riskAcceptanceReasons[code].whenValid} align="first-line" />
        ))}
      </RadioList>
      <TextArea label="Proposal rationale" value={reason} rows={4} isDisabled={busy}
        onChange={(value) => { setReason(value); clear("rationale"); }}
        onBlur={() => {
          if (reason !== "" && !normalizeAcceptanceReason(reason)) {
            setProblem((current) => current ?? { field: "rationale", message: RATIONALE_ERROR });
          }
        }}
        status={fieldStatus(shownProblem, "rationale")} />
      <DateField label="Review on (UTC)"
        description="After today. The acceptance stays in force through this date (UTC) and returns to the queue the day after."
        value={reviewOn} isDisabled={busy}
        onChange={(value) => {
          committedDate.current.value = value;
          setReviewOn(value);
          clear("reviewOn");
        }}
        onEntryErrorChange={(entry) => {
          committedDate.current.rejected = entry !== null;
          setDateRejected(entry !== null);
          if (entry === null) clear("reviewOn");
        }}
        onBlur={() => {
          const { value, rejected } = committedDate.current;
          if (rejected || value !== undefined) {
            const next = reviewOnProblem(value, rejected);
            if (next) setProblem((current) => current ?? next);
          }
        }}
        status={fieldStatus(shownProblem, "reviewOn") ?? (dateRejected ? { type: "error", message: REVIEW_ON_ERROR } : undefined)} />
    </FormDrawer>
  );
}
