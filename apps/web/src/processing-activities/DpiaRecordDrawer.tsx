import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ActivityPersonPicker, DpiaRisksPicker, type LinkedRecordOption } from "./ProcessingActivityLinksPicker";
import { useCreateDpiaRecordMutation } from "./queries";
import {
  DPIA_DECISIONS,
  ProcessingActivityApiError,
  dpiaDecisionLabels,
  processingActivityErrorMessage,
  type CreateDpiaRecordInput,
  type DpiaDecision,
  type DpiaRecord,
  type ProcessingActivity,
} from "./types";

const DPIA_TEXT_MAX = 4000;
const RISK_IDS_MAX = 50;

type DpiaRecordField =
  | "description"
  | "necessityAndProportionality"
  | "riskIds"
  | "measures"
  | "dpoAdvice"
  | "decision"
  | "approverMemberId";

type DpiaRecordErrors = Partial<Record<DpiaRecordField, string>>;

interface DpiaRecordDraft {
  description: string;
  necessityAndProportionality: string;
  riskIds: string[];
  measures: string;
  dpoAdvice: string;
  decision: DpiaDecision | "";
  approverMemberId: string;
}

const DECISION_DESCRIPTIONS: Record<DpiaDecision, string> = {
  approved: "Processing may proceed as described.",
  approved_with_measures: "Processing may proceed once the identified measures are in place.",
  consult_authority: "Residual high risk remains; consult the supervisory authority under GDPR Art. 36.",
  rejected: "Do not proceed with this processing activity in its current form.",
};

function charLen(value: string): number {
  return [...value].length;
}

function initialDraft(latestDpia: DpiaRecord | null | undefined): DpiaRecordDraft {
  return {
    description: latestDpia?.description ?? "",
    necessityAndProportionality: latestDpia?.necessityAndProportionality ?? "",
    riskIds: latestDpia?.risks.map((risk) => risk.id) ?? [],
    measures: latestDpia?.measures ?? "",
    dpoAdvice: latestDpia?.dpoAdvice ?? "",
    decision: latestDpia?.decision ?? "",
    approverMemberId: latestDpia?.approverMemberId ?? "",
  };
}

function sameIdList(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((id, index) => id === right[index]);
}

function isDraftDirty(draft: DpiaRecordDraft, opened: DpiaRecordDraft): boolean {
  return (
    draft.description !== opened.description
    || draft.necessityAndProportionality !== opened.necessityAndProportionality
    || !sameIdList(draft.riskIds, opened.riskIds)
    || draft.measures !== opened.measures
    || draft.dpoAdvice !== opened.dpoAdvice
    || draft.decision !== opened.decision
    || draft.approverMemberId !== opened.approverMemberId
  );
}

function errorStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

function validateRecord(draft: DpiaRecordDraft): DpiaRecordErrors {
  const errors: DpiaRecordErrors = {};
  const description = draft.description.trim();
  if (!description || description.includes("\0") || charLen(description) > DPIA_TEXT_MAX) {
    errors.description = `Enter a processing description of up to ${DPIA_TEXT_MAX.toLocaleString("en")} characters.`;
  }
  const necessity = draft.necessityAndProportionality.trim();
  if (!necessity || necessity.includes("\0") || charLen(necessity) > DPIA_TEXT_MAX) {
    errors.necessityAndProportionality = `Assess necessity and proportionality in up to ${DPIA_TEXT_MAX.toLocaleString("en")} characters.`;
  }
  if (draft.riskIds.length > RISK_IDS_MAX) {
    errors.riskIds = `Choose up to ${RISK_IDS_MAX} linked risks.`;
  }
  const measures = draft.measures.trim();
  if (!measures || measures.includes("\0") || charLen(measures) > DPIA_TEXT_MAX) {
    errors.measures = `Describe risk-mitigation measures in up to ${DPIA_TEXT_MAX.toLocaleString("en")} characters.`;
  }
  const dpoAdvice = draft.dpoAdvice.trim();
  if (dpoAdvice && (dpoAdvice.includes("\0") || charLen(dpoAdvice) > DPIA_TEXT_MAX)) {
    errors.dpoAdvice = `Keep DPO advice to ${DPIA_TEXT_MAX.toLocaleString("en")} characters or fewer.`;
  }
  if (!draft.decision) {
    errors.decision = "Choose a DPIA decision.";
  }
  if (!draft.approverMemberId.trim()) {
    errors.approverMemberId = "Choose an active operator as the DPIA approver.";
  }
  return errors;
}

/**
 * Form drawer for recording a GDPR Art. 35 Data Protection Impact Assessment record
 * once screening marks a DPIA as required.
 */
export function DpiaRecordDrawer({
  access,
  isOpen = true,
  activity,
  latestDpia,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  activity: ProcessingActivity;
  latestDpia?: DpiaRecord | null;
  onClose: () => void;
  onSaved?: (saved: ProcessingActivity) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const recordMutation = useCreateDpiaRecordMutation(access, onAccessChange);

  const [opened, setOpened] = useState<DpiaRecordDraft>(() => initialDraft(latestDpia));
  const [draft, setDraft] = useState<DpiaRecordDraft>(opened);
  const [errors, setErrors] = useState<DpiaRecordErrors>({});
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  const resetKey = `${activity.id}:${latestDpia?.id ?? "new"}:${latestDpia?.version ?? 0}`;
  useEffect(() => {
    if (!isOpen) return;
    const next = initialDraft(latestDpia);
    setOpened(next);
    setDraft(next);
    setErrors({});
    setServerError("");
    requestTracker.current = null;
    return () => {
      submitController.current?.abort();
    };
  }, [isOpen, resetKey]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    const form = formRef.current;
    if (!form) return;
    const target = form.querySelector<HTMLElement>('[aria-invalid="true"]')
      ?? form.querySelector<HTMLElement>('[role="radiogroup"] input');
    target?.focus();
  }, [focusInvalidCount]);

  const knownRisks = useMemo<LinkedRecordOption[] | undefined>(
    () => latestDpia?.risks.map((risk) => ({ id: risk.id, label: risk.title })),
    [latestDpia],
  );

  const busy = recordMutation.isPending;
  const dirty = isDraftDirty(draft, opened);

  function clearError(field: DpiaRecordField) {
    setErrors((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  function validateFieldOnBlur(field: DpiaRecordField, valuePresent: boolean) {
    if (!valuePresent) return;
    const found = validateRecord(draft);
    if (found[field]) {
      setErrors((current) => ({ ...current, [field]: found[field] }));
    }
  }

  async function submit() {
    if (busy) return;
    const found = validateRecord(draft);
    if (Object.keys(found).length > 0 || !draft.decision) {
      setErrors(found);
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    setErrors({});
    setServerError("");

    const input: CreateDpiaRecordInput = {
      description: draft.description.trim(),
      necessityAndProportionality: draft.necessityAndProportionality.trim(),
      riskIds: draft.riskIds,
      measures: draft.measures.trim(),
      dpoAdvice: draft.dpoAdvice.trim() || null,
      decision: draft.decision,
      approverMemberId: draft.approverMemberId.trim(),
    };

    const payloadKey = JSON.stringify({ activityId: activity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("dpia-record") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    try {
      const result = await recordMutation.mutateAsync({
        activityId: activity.id,
        input,
        requestId: requestTracker.current.id,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done("DPIA record saved.");
      onSaved?.(result.activity);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ProcessingActivityApiError && failure.code === "request_id_reused") {
        requestTracker.current = null;
      }
      setServerError(
        processingActivityErrorMessage(failure, "Could not save the DPIA record. Try again."),
      );
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={latestDpia ? "Update DPIA record" : "Record DPIA"}
      subtitle={latestDpia ? `${activity.name} · Saves DPIA version ${latestDpia.version + 1}` : activity.name}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save DPIA record"
      isSubmitting={busy}
      isDirty={dirty}
      error={serverError || undefined}
      onFormChange={() => {
        if (serverError) setServerError("");
      }}
      formRef={formRef}
    >
      <Text as="p" type="supporting" color="secondary">
        Record the GDPR Article 35(7) assessment of processing operations, necessity and proportionality, risks, safeguards, DPO advice and approval.
      </Text>

      <TextArea
        label="Description of processing"
        value={draft.description}
        rows={4}
        isDisabled={busy}
        description="Systematic description of the envisaged processing operations, data flows and purposes."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, description: value }));
          clearError("description");
        }}
        onBlur={() => validateFieldOnBlur("description", draft.description.trim().length > 0)}
        status={errorStatus(errors.description)}
      />

      <TextArea
        label="Necessity and proportionality"
        value={draft.necessityAndProportionality}
        rows={4}
        isDisabled={busy}
        description="Why this processing is necessary and proportionate to the stated purposes, including data minimisation."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, necessityAndProportionality: value }));
          clearError("necessityAndProportionality");
        }}
        onBlur={() => validateFieldOnBlur("necessityAndProportionality", draft.necessityAndProportionality.trim().length > 0)}
        status={errorStatus(errors.necessityAndProportionality)}
      />

      <DpiaRisksPicker
        access={access}
        value={draft.riskIds}
        onChange={(ids) => {
          setDraft((prev) => ({ ...prev, riskIds: ids }));
          clearError("riskIds");
        }}
        knownRecords={knownRisks}
        onAuthFailure={onAccessChange}
        enabled={isOpen}
        isOptional
        isDisabled={busy}
        status={errorStatus(errors.riskIds)}
      />

      <TextArea
        label="Measures to address risks"
        value={draft.measures}
        rows={4}
        isDisabled={busy}
        description="Safeguards, security measures and mechanisms to protect personal data and demonstrate compliance."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, measures: value }));
          clearError("measures");
        }}
        onBlur={() => validateFieldOnBlur("measures", draft.measures.trim().length > 0)}
        status={errorStatus(errors.measures)}
      />

      <TextArea
        label="DPO advice"
        isOptional
        value={draft.dpoAdvice}
        rows={3}
        isDisabled={busy}
        description="Advice provided by the Data Protection Officer under GDPR Art. 35(2), where appointed."
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, dpoAdvice: value }));
          clearError("dpoAdvice");
        }}
        onBlur={() => validateFieldOnBlur("dpoAdvice", draft.dpoAdvice.trim().length > 0)}
        status={errorStatus(errors.dpoAdvice)}
      />

      <RadioList
        label="Decision"
        value={draft.decision}
        isDisabled={busy}
        width="100%"
        status={errorStatus(errors.decision)}
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, decision: value as DpiaDecision }));
          clearError("decision");
        }}
      >
        {DPIA_DECISIONS.map((decision) => (
          <RadioListItem
            key={decision}
            value={decision}
            label={dpiaDecisionLabels[decision]}
            description={DECISION_DESCRIPTIONS[decision]}
            align="first-line"
          />
        ))}
      </RadioList>

      <ActivityPersonPicker
        access={access}
        label="Approver"
        description="Active operator signing off on this DPIA decision."
        value={draft.approverMemberId}
        onChange={(memberId) => {
          setDraft((prev) => ({ ...prev, approverMemberId: memberId }));
          clearError("approverMemberId");
        }}
        onAuthFailure={onAccessChange}
        knownPeople={latestDpia ? [latestDpia.approver] : undefined}
        isRequired
        isDisabled={busy}
        status={errorStatus(errors.approverMemberId)}
      />
    </FormDrawer>
  );
}

export default DpiaRecordDrawer;
