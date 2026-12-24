import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { Facts, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { WrittenText } from "../ui/WrittenText";
import { exceptionReasons, normalizeReason, type CheckException, type Decision, type ExceptionDraft } from "./transport";
import { notIndependentText, type NotIndependent } from "./useCheckException";
import { TEXT_MAX } from "../shared/limits";

/** An approver's decision on a pending exception proposal, showing proposal context in a standard form drawer. */
export default function ExceptionDecisionForm({ proposal, checkTitle, notIndependent, busy, error, approverError, save, cancel }: {
  proposal: CheckException;
  checkTitle?: string;
  /** Why the member deciding is not an independent approver, when they are not. */
  notIndependent?: NotIndependent;
  busy: boolean;
  error: string;
  /** The server's refusal of this member as approver, shown at the choice it refuses. */
  approverError: string;
  save: (draft: ExceptionDraft) => void;
  cancel: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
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
    if (!rationale) { setProblem({ field: "rationale", message: t("exceptions.invalidRationale", { limit: formatNumber(TEXT_MAX) }) }); return; }
    if (!decision) { setProblem({ field: "decision", message: t("exceptions.chooseDecision") }); return; }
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
    <FormDrawer title={t("exceptions.recordDecision")} subtitle={checkTitle}
      submitLabel={t("exceptions.saveDecision")} isSubmitting={busy} error={serverError.shown} onFormChange={serverError.edited}
      isDirty={decision !== undefined || reason !== "" || singleOperator} onSubmit={submit} onClose={cancel}>
      <FormSection title={t("exceptions.proposal")}>
      <Facts placement="peek">
        <MetadataListItem label={t("exceptions.proposedBy")}>
          <MemberPerson person={proposal.proposedBy} inline />
        </MetadataListItem>
        <MetadataListItem label={t("exceptions.requestedUntil")}>
          <DateText value={proposal.expiresAt} withTime />
        </MetadataListItem>
        {proposal.reasonCode && (
          <MetadataListItem label={t("exceptions.reason")}>
            <Text>{exceptionReasons[proposal.reasonCode].shortLabel}</Text>
          </MetadataListItem>
        )}
      </Facts>
      <TightStack>
        <Text type="label">{t("exceptions.proposalRationale")}</Text>
        <WrittenText as="p" color="secondary">{proposal.reason}</WrittenText>
      </TightStack>
      </FormSection>
      <FormSection title={t("exceptions.decision")}>
      <RadioList label={t("exceptions.decision")} isLabelHidden value={decision ?? ""} isRequired isDisabled={busy}
        status={fieldStatus(problem, "decision") ?? (decision === "rejected" ? refusalStatus : undefined)}
        onChange={(value) => {
          if (value !== "approved" && value !== "rejected") return;
          setDecision(value);
          choiceChanged();
        }}>
        <RadioListItem value="approved" label={t("exceptions.approve")} />
        <RadioListItem value="rejected" label={t("exceptions.reject")} />
      </RadioList>
      <TextArea label={t("exceptions.decisionRationale")} value={reason} onChange={setReason} rows={3} isDisabled={busy}
        status={fieldStatus(problem, "rationale")} />
      {showsApprover && (
        <CheckboxInput label={t("exceptions.singleOperator")}
          description={t("exceptions.singleOperatorHint")}
          value={singleOperator} isDisabled={busy} status={fieldStatus(problem, "approver") ?? refusalStatus}
          onChange={(value) => { setSingleOperator(value); choiceChanged(); }} />
      )}
      </FormSection>
    </FormDrawer>
  );
}
