import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { MemberPerson } from "../people/useMemberPeople";
import { focusFirstInvalid } from "../shared/formFocus";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { Facts, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { WrittenText } from "../ui/WrittenText";
import type { PolicyException, PolicyExceptionDecisionInput } from "./exceptionsTransport";
import { normalizePolicyReason } from "./transport";

/** An approver's decision on a proposed exception to the policy. */
export default function PolicyExceptionDecisionForm({ exception, policyTitle, busy, error, onSave, onClose }: {
  exception: PolicyException;
  policyTitle: string;
  busy: boolean;
  error: string;
  onSave: (input: PolicyExceptionDecisionInput) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [decision, setDecision] = useState<"approved" | "rejected">();
  const [reason, setReason] = useState("");
  const [singleOperator, setSingleOperator] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<"decision" | "reason" | "alone"> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const serverError = useServerError(error, problem);
  const alone = exception.decidableAs === "single_operator";

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);

  function refuse(next: NonNullable<typeof problem>) {
    setProblem(next);
    setFocusInvalid((count) => count + 1);
  }

  function submit() {
    if (busy) return;
    const why = normalizePolicyReason(reason);
    if (!decision) { refuse({ field: "decision", message: t("exceptions.chooseDecision") }); return; }
    if (!why) { refuse({ field: "reason", message: t("exceptions.invalidRationale", { limit: formatNumber(TEXT_MAX) }) }); return; }
    if (alone && decision === "rejected") { refuse({ field: "decision", message: t("policyExceptions.withdrawInstead") }); return; }
    if (alone && !singleOperator) { refuse({ field: "alone", message: t("policyExceptions.confirmAlone") }); return; }
    setProblem(null);
    serverError.submitted();
    onSave({ decision, reason: why, singleOperator: alone });
  }

  return (
    <FormDrawer title={t("exceptions.recordDecision")} subtitle={policyTitle} submitLabel={t("exceptions.saveDecision")}
      isSubmitting={busy} error={serverError.shown} onFormChange={serverError.edited} formRef={form}
      isDirty={decision !== undefined || reason !== "" || singleOperator} onSubmit={submit} onClose={onClose}>
      <FormSection title={t("exceptions.proposal")}>
        <Facts placement="peek">
          <MetadataListItem label={t("policyExceptions.exempt")}><Text><bdi>{exception.subject.name}</bdi></Text></MetadataListItem>
          <MetadataListItem label={t("exceptions.requestedUntil")}><DateText value={exception.expiresOn} /></MetadataListItem>
          <MetadataListItem label={t("exceptions.proposedBy")}><MemberPerson person={exception.proposedBy} inline /></MetadataListItem>
        </Facts>
        <TightStack>
          <Text type="label">{t("exceptions.reason")}</Text>
          <WrittenText as="p" color="secondary">{exception.reason}</WrittenText>
        </TightStack>
      </FormSection>
      <FormSection title={t("exceptions.decision")}>
        <RadioList label={t("exceptions.decision")} isLabelHidden value={decision ?? ""} isRequired isDisabled={busy}
          status={fieldStatus(problem, "decision")}
          onChange={(value) => {
            if (value !== "approved" && value !== "rejected") return;
            setDecision(value);
            setProblem(null);
          }}>
          <RadioListItem value="approved" label={t("exceptions.approve")} />
          <RadioListItem value="rejected" label={t("exceptions.reject")} />
        </RadioList>
        <TextArea label={t("exceptions.decisionRationale")} value={reason} rows={3} isDisabled={busy}
          status={fieldStatus(problem, "reason")} onChange={(value) => { setReason(value); setProblem(null); }} />
        {alone && decision === "approved" && (
          <CheckboxInput label={t("exceptions.singleOperator")} description={t("exceptions.singleOperatorHint")}
            value={singleOperator} isDisabled={busy} status={fieldStatus(problem, "alone")}
            onChange={(value) => { setSingleOperator(value); setProblem(null); }} />
        )}
      </FormSection>
    </FormDrawer>
  );
}
