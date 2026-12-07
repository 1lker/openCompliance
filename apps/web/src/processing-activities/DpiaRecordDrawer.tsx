import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  DpiaApproverPicker,
  DpiaRisksPicker,
  type DpiaApproverEligibility,
  type LinkedRecordOption,
} from "./ProcessingActivityLinksPicker";
import { useCreateDpiaRecordMutation, useProcessingActivityDetailQuery } from "./queries";
import {
  DPIA_DECISIONS,
  DpiaApproverRefusal,
  MAX_ENGAGEMENT_SELECTIONS,
  POLICY_CONTENT_MAX,
  ProcessingActivityApiError,
  dpiaDecisionLabels,
  matchingCurrentDpia,
  processingActivityErrorMessage,
  processingActivityErrorMessages,
  type CreateDpiaRecordInput,
  type DpiaDecision,
  type DpiaRecord,
  type ProcessingActivity,
} from "./types";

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

function initialDraft(latestDpia: DpiaRecord | null | undefined, selfMemberId: string): DpiaRecordDraft {
  const existingApprover = latestDpia?.approverMemberId ?? "";
  return {
    description: latestDpia?.description ?? "",
    necessityAndProportionality: latestDpia?.necessityAndProportionality ?? "",
    riskIds: latestDpia?.risks.map((risk) => risk.id) ?? [],
    measures: latestDpia?.measures ?? "",
    dpoAdvice: latestDpia?.dpoAdvice ?? "",
    decision: latestDpia?.decision ?? "",
    approverMemberId: existingApprover && existingApprover !== selfMemberId ? existingApprover : "",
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

function validateRecord(draft: DpiaRecordDraft, selfMemberId: string): DpiaRecordErrors {
  const errors: DpiaRecordErrors = {};
  const description = draft.description.trim();
  if (!description || description.includes("\0") || charLen(description) > POLICY_CONTENT_MAX) {
    errors.description = `Enter a processing description of up to ${POLICY_CONTENT_MAX.toLocaleString("en")} characters.`;
  }
  const necessity = draft.necessityAndProportionality.trim();
  if (!necessity || necessity.includes("\0") || charLen(necessity) > POLICY_CONTENT_MAX) {
    errors.necessityAndProportionality = `Assess necessity and proportionality in up to ${POLICY_CONTENT_MAX.toLocaleString("en")} characters.`;
  }
  if (draft.riskIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.riskIds = `Choose up to ${MAX_ENGAGEMENT_SELECTIONS} linked risks.`;
  }
  const measures = draft.measures.trim();
  if (!measures || measures.includes("\0") || charLen(measures) > POLICY_CONTENT_MAX) {
    errors.measures = `Describe risk-mitigation measures in up to ${POLICY_CONTENT_MAX.toLocaleString("en")} characters.`;
  }
  const dpoAdvice = draft.dpoAdvice.trim();
  if (dpoAdvice && (dpoAdvice.includes("\0") || charLen(dpoAdvice) > POLICY_CONTENT_MAX)) {
    errors.dpoAdvice = `Keep DPO advice to ${POLICY_CONTENT_MAX.toLocaleString("en")} characters or fewer.`;
  }
  if (!draft.decision) {
    errors.decision = "Choose a DPIA decision.";
  }
  const approverId = draft.approverMemberId.trim();
  if (!approverId) {
    errors.approverMemberId = "Choose an active operator as the DPIA approver.";
  } else if (approverId === selfMemberId) {
    errors.approverMemberId = processingActivityErrorMessages.independent_approver_required;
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
  const needsDetail = latestDpia === undefined;
  const detailQuery = useProcessingActivityDetailQuery(
    access,
    isOpen && needsDetail ? activity.id : null,
    onAccessChange,
  );

  const detailReady = !needsDetail || detailQuery.detail !== undefined;
  const resolvedActivity = detailQuery.detail?.activity ?? activity;
  const resolvedDpia = useMemo<DpiaRecord | null>(
    () => (
      latestDpia !== undefined
        ? latestDpia
        : detailQuery.detail
          ? matchingCurrentDpia(detailQuery.detail.latestScreening, detailQuery.detail.latestDpia)
          : null
    ),
    [detailQuery.detail, latestDpia],
  );

  const formResetKey = isOpen && detailReady
    ? `${resolvedActivity.id}:${resolvedDpia?.id ?? "new"}:${resolvedDpia?.version ?? 0}:${access.memberId}`
    : null;

  const [draftState, setDraftState] = useState<{
    key: string | null;
    opened: DpiaRecordDraft;
    draft: DpiaRecordDraft;
  }>(() => {
    const init = initialDraft(resolvedDpia, access.memberId);
    return { key: formResetKey, opened: init, draft: init };
  });
  const [errors, setErrors] = useState<DpiaRecordErrors>({});
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);
  const [eligibility, setEligibility] = useState<DpiaApproverEligibility>({
    ready: false,
    hasOtherOperators: true,
  });

  const formRef = useRef<HTMLFormElement>(null);
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  const shouldSyncDraft =
    formResetKey !== null
    && draftState.key !== formResetKey
    && (draftState.key === null || !isDraftDirty(draftState.draft, draftState.opened));

  const opened = shouldSyncDraft ? initialDraft(resolvedDpia, access.memberId) : draftState.opened;
  const draft = shouldSyncDraft ? opened : draftState.draft;

  function setDraft(updater: (current: DpiaRecordDraft) => DpiaRecordDraft) {
    setDraftState((current) => {
      const syncing =
        formResetKey !== null
        && current.key !== formResetKey
        && (current.key === null || !isDraftDirty(current.draft, current.opened));
      const baseOpened = syncing ? initialDraft(resolvedDpia, access.memberId) : current.opened;
      const baseDraft = syncing ? baseOpened : current.draft;
      return {
        key: formResetKey ?? current.key,
        opened: baseOpened,
        draft: updater(baseDraft),
      };
    });
  }

  useEffect(() => {
    if (!isOpen) {
      submitController.current?.abort();
      setDraftState((current) => (current.key === null ? current : { ...current, key: null }));
      setErrors({});
      setServerError("");
      requestTracker.current = null;
      return;
    }
    if (shouldSyncDraft) {
      const next = initialDraft(resolvedDpia, access.memberId);
      setDraftState({ key: formResetKey, opened: next, draft: next });
      setErrors({});
      setServerError("");
      requestTracker.current = null;
    }
  }, [access.memberId, formResetKey, isOpen, resolvedDpia, shouldSyncDraft]);

  useEffect(() => () => {
    submitController.current?.abort();
  }, []);

  useEffect(() => {
    if (!focusInvalidCount) return;
    const form = formRef.current;
    if (!form) return;
    const target = form.querySelector<HTMLElement>('[aria-invalid="true"]')
      ?? form.querySelector<HTMLElement>('[role="radiogroup"] input');
    target?.focus();
  }, [focusInvalidCount]);

  const knownRisks = useMemo<LinkedRecordOption[] | undefined>(
    () => resolvedDpia?.risks.map((risk) => ({ id: risk.id, label: risk.title })),
    [resolvedDpia],
  );

  const isUpdatingExisting = resolvedDpia !== null || (!detailReady && activity.dpiaStatus === "completed");
  const singleOperatorBlocked = detailReady && eligibility.ready && !eligibility.hasOtherOperators;
  const busy = recordMutation.isPending;
  const dirty = detailReady && isDraftDirty(draft, opened);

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
    const found = validateRecord(draft, access.memberId);
    if (found[field]) {
      setErrors((current) => ({ ...current, [field]: found[field] }));
    }
  }

  async function submit() {
    if (busy || !detailReady || singleOperatorBlocked) return;
    const found = validateRecord(draft, access.memberId);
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

    const payloadKey = JSON.stringify({ activityId: resolvedActivity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("dpia-record") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    try {
      const result = await recordMutation.mutateAsync({
        activityId: resolvedActivity.id,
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
      if (
        failure instanceof DpiaApproverRefusal
        || (failure instanceof ProcessingActivityApiError && failure.code === "independent_approver_required")
      ) {
        setErrors({ approverMemberId: processingActivityErrorMessages.independent_approver_required });
        setFocusInvalidCount((count) => count + 1);
        return;
      }
      setServerError(
        processingActivityErrorMessage(failure, "Could not save the DPIA record. Try again."),
      );
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={isUpdatingExisting ? "Update DPIA record" : "Record DPIA"}
      subtitle={
        resolvedDpia
          ? `${resolvedActivity.name} · Saves DPIA version ${resolvedDpia.version + 1}`
          : resolvedActivity.name
      }
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save DPIA record"
      isSubmitting={busy}
      isSubmitDisabled={!detailReady || singleOperatorBlocked}
      disabledReason={
        singleOperatorBlocked
          ? "Another active operator is required to approve a DPIA record. Add one in Members before saving."
          : undefined
      }
      isDirty={dirty}
      error={detailReady ? (serverError || undefined) : undefined}
      onFormChange={() => {
        if (serverError) setServerError("");
      }}
      formRef={formRef}
    >
      {!detailReady ? (
        detailQuery.notFound ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title="Processing activity not found"
            description="It may not exist in this workspace or may have been removed from view."
          />
        ) : detailQuery.isError ? (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title="Could not load the current DPIA record."
            description="Try again before recording or updating the DPIA."
            endContent={(
              <Button
                label="Retry"
                variant="secondary"
                isLoading={detailQuery.isFetching}
                onClick={detailQuery.refetch}
              />
            )}
          />
        ) : (
          <VStack gap={4} role="status" aria-busy="true" aria-label="Loading DPIA record">
            <Skeleton width="85%" height="var(--spacing-5)" />
            <Skeleton width="100%" height="var(--spacing-12)" />
            <Skeleton width="100%" height="var(--spacing-12)" />
            <Skeleton width="100%" height="var(--spacing-10)" />
          </VStack>
        )
      ) : (
        <>
          {needsDetail && detailQuery.isError && (
            <Banner
              status="error"
              role="alert"
              collapsible={false}
              title="Could not refresh the current DPIA record."
              description="Showing the last loaded DPIA."
              endContent={(
                <Button
                  label="Retry"
                  variant="secondary"
                  isLoading={detailQuery.isFetching}
                  onClick={detailQuery.refetch}
                />
              )}
            />
          )}

          <Text as="p" color="secondary">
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
            enabled={isOpen && detailReady}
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

          {singleOperatorBlocked && (
            <Banner
              status="warning"
              collapsible={false}
              title="Another active operator is required to approve this DPIA"
              description="You cannot approve your own submission. Add another active operator in Members before saving."
            />
          )}

          <DpiaApproverPicker
            access={access}
            label="Approver"
            description="Another active operator signing off on this DPIA decision."
            value={draft.approverMemberId}
            onChange={(memberId) => {
              setDraft((prev) => ({ ...prev, approverMemberId: memberId }));
              clearError("approverMemberId");
            }}
            onAuthFailure={onAccessChange}
            onEligibilityChange={setEligibility}
            knownPeople={resolvedDpia && resolvedDpia.approver.id !== access.memberId ? [resolvedDpia.approver] : undefined}
            enabled={isOpen && detailReady}
            isRequired
            isDisabled={busy}
            status={errorStatus(errors.approverMemberId)}
          />
        </>
      )}
    </FormDrawer>
  );
}

export default DpiaRecordDrawer;
