import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type ComponentProps } from "react";
import { isControlDate } from "../controls/transport";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { clearFieldProblem, fieldStatus, hasFieldProblems, useServerError, type FieldProblem, type FieldProblems } from "../ui/feedback";
import { ContentStack, FoldedRows, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { riskAcceptanceReasonCodes, riskAcceptanceReasons, type RiskAcceptanceReason } from "./acceptance";
import type { AcceptanceProposal, Risk } from "./transport";
import type { AcceptanceField } from "./useRiskAcceptance";

type DateValue = ComponentProps<typeof DateField>["value"];
type ProposalField = AcceptanceField | "reasonCode";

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

function reviewOnProblem(value: DateValue, rejected: boolean): string | undefined {
  const today = new Date().toISOString().slice(0, 10);
  return rejected || !isControlDate(value) || value <= today ? translate("risks.invalidReviewDate") : undefined;
}

/**
 * Proposes accepting the risk's current revision until a review date, for an approver to decide.
 * When the signed-in member is also the risk owner and has not yet signed off on this revision,
 * owner sign-off and proposal submit together in this one drawer.
 */
export default function AcceptanceProposalForm({
  risk, canAcceptResidual = false, busy, error, serverProblem, conflict, onReload, save, cancel,
}: {
  risk: Risk;
  /** True when the signed-in member owns this risk and has not yet recorded owner sign-off on this revision. */
  canAcceptResidual?: boolean;
  busy: boolean;
  error: string;
  /** A server refusal that names a field: shown under it until the person edits that field. */
  serverProblem: FieldProblem<AcceptanceField> | null;
  /** What changed on the server since the drawer opened; the input is kept while the risk reloads. */
  conflict: string;
  onReload: () => void;
  save: (proposal: AcceptanceProposal, includeOwnerSignOff: boolean) => void;
  cancel: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [includeOwnerSignOff, setIncludeOwnerSignOff] = useState(canAcceptResidual);
  const [reasonCode, setReasonCode] = useState<RiskAcceptanceReason>();
  const [reason, setReason] = useState("");
  const [reviewOn, setReviewOn] = useState<DateValue>();
  // Text the date field holds and rejects never reaches onChange: the date above is then not what the field shows.
  const [dateRejected, setDateRejected] = useState(false);
  const committedDate = useRef<{ value: DateValue; rejected: boolean }>({ value: undefined, rejected: false });
  const [problems, setProblems] = useState<FieldProblems<ProposalField>>({});
  const [serverField, setServerField] = useState<FieldProblem<AcceptanceField> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (!canAcceptResidual) setIncludeOwnerSignOff(false);
  }, [canAcceptResidual]);
  useEffect(() => {
    setServerField(serverProblem);
    if (serverProblem) setFocusInvalid((count) => count + 1);
  }, [serverProblem]);
  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  const serverError = useServerError(error, problems);
  const shownProblem: FieldProblems<ProposalField> | FieldProblem<AcceptanceField> | null = hasFieldProblems(problems) ? problems : serverField;
  const recordingOwnerSignOff = canAcceptResidual && includeOwnerSignOff;

  function clear(field: ProposalField) {
    setProblems((current) => clearFieldProblem(current, field));
    setServerField((current) => (current?.field === field ? null : current));
  }

  /** Checks every field at once, so one submit shows each missing answer under its field. */
  function submit() {
    if (busy || conflict) return;
    const rationale = normalizeAcceptanceReason(reason);
    const next: FieldProblems<ProposalField> = {};
    if (!reasonCode) next.reasonCode = t("risks.chooseReason");
    if (!rationale) next.rationale = t("risks.invalidRationale", { limit: formatNumber(TEXT_MAX) });
    const reviewOnMessage = reviewOnProblem(reviewOn, dateRejected);
    if (reviewOnMessage) next.reviewOn = reviewOnMessage;
    setProblems(next);
    if (hasFieldProblems(next) || !reasonCode || !rationale || !reviewOn) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    setServerField(null);
    serverError.submitted();
    save({ reasonCode, reason: rationale, reviewOn }, recordingOwnerSignOff);
  }

  return (
    <FormDrawer
      title={t("risks.proposeAcceptance")}
      subtitle={recordingOwnerSignOff
        ? t("risks.signAndProposeHint", { revision: formatInlineCount(risk.revision) })
        : t("risks.proposeHint", { revision: formatInlineCount(risk.revision) })}
      size="wide"
      submitLabel={recordingOwnerSignOff ? t("risks.signAndPropose") : t("risks.proposeAcceptance")}
      isSubmitting={busy}
      disabledReason={conflict ? t("risks.reloadBeforeProposal") : undefined}
      error={conflict ? "" : serverError.shown}
      onFormChange={serverError.edited}
      formRef={form}
      isDirty={includeOwnerSignOff !== canAcceptResidual || reasonCode !== undefined || reason !== "" || reviewOn !== undefined || dateRejected}
      onSubmit={submit}
      onClose={cancel}
    >
      {conflict && (
        <Banner status="warning" role="alert" title={conflict} description={error || undefined}
          endContent={<Button type="button" label={t("risks.reload")} variant="secondary" isLoading={busy} onClick={onReload} />} />
      )}
      {canAcceptResidual && (
        <CheckboxInput
          label={t("risks.recordSignOff")}
          value={includeOwnerSignOff}
          isDisabled={busy}
          onChange={setIncludeOwnerSignOff}
        />
      )}
      <RadioList label={t("risks.reason")} value={reasonCode ?? ""} isDisabled={busy} status={fieldStatus(shownProblem, "reasonCode")}
        onChange={(value) => {
          if (Object.hasOwn(riskAcceptanceReasons, value)) {
            setReasonCode(value as RiskAcceptanceReason);
            clear("reasonCode");
          }
        }}>
        {riskAcceptanceReasonCodes.map((code) => (
          <RadioListItem key={code} value={code} label={riskAcceptanceReasons[code].shortLabel}
            description={riskAcceptanceReasons[code].summary} align="first-line" />
        ))}
      </RadioList>
      <FoldedRows label={t("risks.reasonDefinitions")}>
        <ContentStack>
          {riskAcceptanceReasonCodes.map((code) => (
            <TightStack key={code}>
              <Text type="label">{riskAcceptanceReasons[code].label}</Text>
              <Text color="secondary">{riskAcceptanceReasons[code].whenValid}</Text>
            </TightStack>
          ))}
        </ContentStack>
      </FoldedRows>
      <TextArea label={t("risks.proposalRationale")} value={reason} rows={4} isDisabled={busy}
        onChange={(value) => { setReason(value); clear("rationale"); }}
        onBlur={() => {
          if (reason !== "" && !normalizeAcceptanceReason(reason)) {
            setProblems((current) => (current.rationale ? current : { ...current, rationale: t("risks.invalidRationale", { limit: formatNumber(TEXT_MAX) }) }));
          }
        }}
        status={fieldStatus(shownProblem, "rationale")} />
      <DateField label={t("risks.reviewDateUtc")}
        labelTooltip={t("risks.reviewDateHint")}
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
            if (next) setProblems((current) => (current.reviewOn ? current : { ...current, reviewOn: next }));
          }
        }}
        status={fieldStatus(shownProblem, "reviewOn") ?? (dateRejected ? { type: "error", message: t("risks.invalidReviewDate") } : undefined)} />
    </FormDrawer>
  );
}
