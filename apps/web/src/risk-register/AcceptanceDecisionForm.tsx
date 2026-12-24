import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { clearFieldProblem, fieldStatus, hasFieldProblems, useServerError, type FieldProblem, type FieldProblems, type FormFieldProblems } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { Facts, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { WrittenText } from "../ui/WrittenText";
import { riskAcceptanceReasons, riskApproverRefusals, type RiskAcceptance } from "./acceptance";
import { focusFirstInvalid } from "../shared/formFocus";
import { normalizeAcceptanceReason } from "./AcceptanceProposalForm";
import type { AcceptanceDecision } from "./transport";
import type { AcceptanceField, NotIndependent } from "./useRiskAcceptance";

type DecisionField = "rationale" | "decision" | "approver";

/** An approver's decision on a pending risk acceptance, in the form drawer an exception decision uses. */
export default function AcceptanceDecisionForm({
  proposal, notIndependent, busy, error, approverError, serverProblem, conflict, onReload, save, cancel,
}: {
  /** The pending proposal being decided. */
  proposal: RiskAcceptance;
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
  const { t } = useTranslation("policies-risks-checks");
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
    ? t("risks.requestRejectionOrWithdraw")
    : notIndependent === "approver_is_risk_owner"
      ? t("risks.requestRejection")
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
    if (!decision) next.decision = notIndependent ? t("risks.chooseApprove") : t("risks.chooseDecision");
    else if (notIndependent && decision === "rejected") next.decision = t("risks.requestRejection");
    if (!rationale) next.rationale = t("risks.invalidRationale", { limit: formatNumber(TEXT_MAX) });
    if (notIndependent && decision === "approved" && !alone) {
      next.approver = t("risks.confirmWithoutApprover");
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
    <FormDrawer title={t("risks.decideAcceptance")} size="wide"
      submitLabel={t("risks.saveDecision")} isSubmitting={busy}
      disabledReason={conflict ? t("risks.reloadBeforeDecision") : undefined}
      error={conflict ? "" : serverError.shown} onFormChange={serverError.edited} formRef={form}
      isDirty={decision !== undefined || reason !== "" || singleOperator} onSubmit={submit} onClose={cancel}>
      {conflict && (
        <Banner status="warning" role="alert" title={conflict} description={error || undefined}
          endContent={<Button type="button" label={t("risks.reload")} variant="secondary" isLoading={busy} onClick={onReload} />} />
      )}
      <FormSection title={t("exceptions.proposal")}>
        <Facts placement="peek">
          <MetadataListItem label={t("risks.proposedBy")}>
            <MemberPerson person={proposal.proposedBy} inline />
          </MetadataListItem>
          <MetadataListItem label={t("risks.requestedReview")}><DateText value={proposal.reviewOn} /></MetadataListItem>
          <MetadataListItem label={t("risks.reason")}>{riskAcceptanceReasons[proposal.reasonCode].label}</MetadataListItem>
        </Facts>
        <TightStack>
          <Text type="label">{t("risks.proposalRationale")}</Text>
          <WrittenText as="p" color="secondary">{proposal.reason}</WrittenText>
        </TightStack>
      </FormSection>
      <RadioList label={t("risks.decision")} value={decision ?? ""} isDisabled={busy}
        description={notIndependent ? riskApproverRefusals[notIndependent] : undefined}
        status={fieldStatus(problems, "decision") ?? (decision !== "approved" ? refusalStatus : undefined)}
        onChange={(value) => {
          if (value !== "approved" && value !== "rejected") return;
          if (notIndependent && value === "rejected") return;
          setDecision(value);
          choiceChanged();
        }}>
        <RadioListItem value="approved" label={t("risks.approve")} />
        <RadioListItem value="rejected" label={t("risks.reject")} isDisabled={Boolean(notIndependent)}
          description={rejectUnavailableReason} />
      </RadioList>
      <TextArea label={t("risks.decisionRationale")} value={reason} rows={3} isDisabled={busy}
        onChange={(value) => {
          setReason(value);
          setProblems((current) => clearFieldProblem(current, "rationale"));
          setServerField((current) => (current?.field === "rationale" ? null : current));
        }}
        onBlur={() => {
          if (reason !== "" && !normalizeAcceptanceReason(reason)) {
            setProblems((current) => (current.rationale ? current : { ...current, rationale: t("risks.invalidRationale", { limit: formatNumber(TEXT_MAX) }) }));
          }
        }}
        status={fieldStatus(rationaleProblem, "rationale")} />
      {showsApprover && (
        <CheckboxInput label={t("risks.approveWithoutApprover")}
          description={t("risks.approvalDisclosure")}
          value={singleOperator} isDisabled={busy} status={fieldStatus(problems, "approver") ?? refusalStatus}
          onChange={(value) => { setSingleOperator(value); choiceChanged(); }} />
      )}
    </FormDrawer>
  );
}
