import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { PageFailure } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  DpiaApproverPicker,
  DpiaRisksPicker,
  useDpiaApprovers,
  type LinkedRecordOption,
} from "./ProcessingActivityLinksPicker";
import { useCreateDpiaRecordMutation, useProcessingActivityDetailQuery } from "./queries";
import {
  DPIA_DECISIONS,
  DpiaApproverRefusal,
  MAX_ENGAGEMENT_SELECTIONS,
  POLICY_CONTENT_MAX,
  dpiaDecisionLabels,
  matchingCurrentDpia,
  processingActivityErrorMessage,
  processingActivityErrorMessages,
  type CreateDpiaRecordInput,
  type DpiaDecision,
  type DpiaRecord,
  type ProcessingActivity,
} from "./types";
import { TextLink } from "../ui/layout/TextLink";

type DpiaRecordField =
  | "description"
  | "necessityAndProportionality"
  | "riskIds"
  | "residualRisk"
  | "measures"
  | "dpoAdvice"
  | "decision"
  | "approverMemberId";

type DpiaRecordErrors = Partial<Record<DpiaRecordField, string>>;

interface DpiaRecordDraft {
  description: string;
  necessityAndProportionality: string;
  riskIds: string[];
  residualRisk: string;
  measures: string;
  dpoAdvice: string;
  decision: DpiaDecision | "";
  approverMemberId: string;
  singleOperator: boolean;
}

const DECISION_DESCRIPTIONS: Record<DpiaDecision, string> = {
  approved: "Processing may proceed as described.",
  approved_with_measures: "Processing may proceed once the identified measures are in place.",
  consult_authority: "High risk remains; consult the supervisory authority (GDPR Art. 36).",
  rejected: "Do not proceed with this processing activity in its current form.",
};

function charLen(value: string): number {
  return [...value].length;
}

function initialDraft(
  latestDpia: DpiaRecord | null | undefined,
  selfMemberId: string,
  soloOperator: boolean,
): DpiaRecordDraft {
  const existingApprover = soloOperator ? "" : (latestDpia?.approverMemberId ?? "");
  return {
    description: latestDpia?.description ?? "",
    necessityAndProportionality: latestDpia?.necessityAndProportionality ?? "",
    riskIds: latestDpia?.risks.map((risk) => risk.id) ?? [],
    residualRisk: latestDpia?.residualRisk ?? "",
    measures: latestDpia?.measures ?? "",
    dpoAdvice: latestDpia?.dpoAdvice ?? "",
    decision: latestDpia?.decision ?? "",
    approverMemberId: existingApprover && existingApprover !== selfMemberId ? existingApprover : "",
    singleOperator: false,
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
    || draft.residualRisk !== opened.residualRisk
    || draft.measures !== opened.measures
    || draft.dpoAdvice !== opened.dpoAdvice
    || draft.decision !== opened.decision
    || draft.approverMemberId !== opened.approverMemberId
    || draft.singleOperator !== opened.singleOperator
  );
}

function errorStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

function validateRecord(
  draft: DpiaRecordDraft,
  selfMemberId: string,
  soloOperator: boolean,
): DpiaRecordErrors {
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
  const remaining = draft.residualRisk.trim();
  if (!remaining || remaining.includes("\0") || charLen(remaining) > POLICY_CONTENT_MAX) {
    errors.residualRisk = i18n.t("impact.invalidRisk");
  }
  const dpoAdvice = draft.dpoAdvice.trim();
  if (dpoAdvice && (dpoAdvice.includes("\0") || charLen(dpoAdvice) > POLICY_CONTENT_MAX)) {
    errors.dpoAdvice = `Keep DPO advice to ${POLICY_CONTENT_MAX.toLocaleString("en")} characters or fewer.`;
  }
  if (!draft.decision) {
    errors.decision = "Choose a DPIA decision.";
  }
  if (soloOperator) {
    if (!draft.singleOperator) {
      errors.approverMemberId = "Ask another active operator to approve it, or confirm approval without an independent approver.";
    }
  } else {
    const approverId = draft.approverMemberId.trim();
    if (!approverId) {
      errors.approverMemberId = "Choose an active operator as the DPIA approver.";
    } else if (approverId === selfMemberId) {
      errors.approverMemberId = processingActivityErrorMessages.independent_approver_required;
    }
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
  const { t } = useTranslation();
  const toast = useActionToast();
  const recordMutation = useCreateDpiaRecordMutation(access);
  const needsDetail = latestDpia === undefined;
  const detailQuery = useProcessingActivityDetailQuery(
    access,
    isOpen && needsDetail ? activity.id : null,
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

  const approvers = useDpiaApprovers(access, isOpen && detailReady, onAccessChange);
  const soloOperator = detailReady && approvers.ready && !approvers.hasOtherOperators;

  const [draftState, setDraftState] = useState<{
    key: string | null;
    opened: DpiaRecordDraft;
    draft: DpiaRecordDraft;
  }>(() => {
    const init = initialDraft(resolvedDpia, access.memberId, soloOperator);
    return { key: formResetKey, opened: init, draft: init };
  });
  const [errors, setErrors] = useState<DpiaRecordErrors>({});
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  const shouldSyncDraft =
    formResetKey !== null
    && draftState.key !== formResetKey
    && (draftState.key === null || !isDraftDirty(draftState.draft, draftState.opened));

  const opened = shouldSyncDraft
    ? initialDraft(resolvedDpia, access.memberId, soloOperator)
    : draftState.opened;
  const draft = shouldSyncDraft ? opened : draftState.draft;

  function setDraft(updater: (current: DpiaRecordDraft) => DpiaRecordDraft) {
    setDraftState((current) => {
      const syncing =
        formResetKey !== null
        && current.key !== formResetKey
        && (current.key === null || !isDraftDirty(current.draft, current.opened));
      const baseOpened = syncing
        ? initialDraft(resolvedDpia, access.memberId, soloOperator)
        : current.opened;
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
      const next = initialDraft(resolvedDpia, access.memberId, soloOperator);
      setDraftState({ key: formResetKey, opened: next, draft: next });
      setErrors({});
      setServerError("");
      requestTracker.current = null;
    }
  }, [access.memberId, formResetKey, isOpen, resolvedDpia, shouldSyncDraft, soloOperator]);

  useEffect(() => {
    if (!soloOperator) return;
    setDraftState((current) => {
      if (!current.draft.approverMemberId && !current.opened.approverMemberId) return current;
      return {
        ...current,
        opened: { ...current.opened, approverMemberId: "" },
        draft: { ...current.draft, approverMemberId: "" },
      };
    });
  }, [soloOperator]);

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
  const canOpenMembers = !lacksViewCapability(access, "members");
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
    const found = validateRecord(draft, access.memberId, soloOperator);
    if (found[field]) {
      setErrors((current) => ({ ...current, [field]: found[field] }));
    }
  }

  async function submit() {
    if (busy || !detailReady) return;
    const found = validateRecord(draft, access.memberId, soloOperator);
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
      residualRisk: draft.residualRisk.trim(),
      measures: draft.measures.trim(),
      dpoAdvice: draft.dpoAdvice.trim() || null,
      decision: draft.decision,
      approverMemberId: soloOperator ? access.memberId : draft.approverMemberId.trim(),
      ...(soloOperator ? { singleOperator: true } : {}),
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
      if (failure instanceof ApiError && failure.code === "request_id_reused") {
        requestTracker.current = null;
      }
      if (
        failure instanceof DpiaApproverRefusal
        || (failure instanceof ApiError && failure.code === "independent_approver_required")
      ) {
        if (soloOperator) {
          approvers.refetch();
          setDraft((prev) => ({ ...prev, singleOperator: false }));
        }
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
      isSubmitDisabled={!detailReady}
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
            headingLevel={3}
            title="Processing activity not found"
            description="It may not exist in this workspace or may have been removed from view."
          />
        ) : detailQuery.isError ? (
          <PageFailure
            kind="load"
            title="Could not load the current DPIA record."
            description="Try again before recording or updating the DPIA."
            isRetrying={detailQuery.isFetching}
            onRetry={detailQuery.refetch}
          />
        ) : (
          <RegionSkeleton label="Loading DPIA record" rows={4} />
        )
      ) : (
        <>
          {needsDetail && detailQuery.isError && (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title="Could not refresh the current DPIA record."
              description="Showing the last loaded DPIA."
              isRetrying={detailQuery.isFetching}
              onRetry={detailQuery.refetch}
            />
          )}

          {soloOperator && (
            <Banner
              status="warning"
              collapsible={false}
              title="No other active operator in this workspace"
              description={canOpenMembers ? (
                <Text as="span" type="supporting" color="inherit">
                  Add one in{" "}
                  <TextLink href={workspaceHref("members")} type="supporting" color="inherit">Members</TextLink>{" "}
                  for independent approval, or confirm approval without an independent approver below.
                </Text>
              ) : (
                "Ask an administrator to add another active operator for independent approval, or confirm approval without an independent approver below."
              )}
            />
          )}

          <FormSection title={t("panelSections.assessment")}>
          <TextArea
            label="Description of processing"
            value={draft.description}
            rows={4}
            isDisabled={busy}
            description="Describe the planned processing, data flows, and purposes."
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
            description="Why this processing is necessary and proportionate, including data minimization."
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, necessityAndProportionality: value }));
              clearError("necessityAndProportionality");
            }}
            onBlur={() => validateFieldOnBlur("necessityAndProportionality", draft.necessityAndProportionality.trim().length > 0)}
            status={errorStatus(errors.necessityAndProportionality)}
          />

          </FormSection>

          <FormSection title={t("panelSections.risksAndMeasures")}>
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
            description="Safeguards and security measures that protect personal data."
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, measures: value }));
              clearError("measures");
            }}
            onBlur={() => validateFieldOnBlur("measures", draft.measures.trim().length > 0)}
            status={errorStatus(errors.measures)}
          />

          <TextArea
            label={t("impact.residualRisk")}
            description={t("impact.residualRiskHint")}
            value={draft.residualRisk}
            rows={3}
            isDisabled={busy}
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, residualRisk: value }));
              clearError("residualRisk");
            }}
            onBlur={() => validateFieldOnBlur("residualRisk", draft.residualRisk.trim().length > 0)}
            status={errorStatus(errors.residualRisk)}
          />

          </FormSection>

          <FormSection title={t("panelSections.decision")}>
          <TextArea
            label="DPO advice"
            isOptional
            value={draft.dpoAdvice}
            rows={3}
            isDisabled={busy}
            description="Advice from the Data Protection Officer, if appointed (GDPR Art. 35(2))."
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

          {soloOperator ? (
            <CheckboxInput
              label="Approve without an independent approver"
              description="Marked as no independent approver on the DPIA record."
              value={draft.singleOperator}
              isDisabled={busy}
              status={errorStatus(errors.approverMemberId)}
              onChange={(checked) => {
                setDraft((prev) => ({ ...prev, singleOperator: checked }));
                clearError("approverMemberId");
              }}
            />
          ) : (
            <DpiaApproverPicker
              approvers={approvers}
              label="Approver"
              description="Another active operator signing off on this DPIA decision."
              value={draft.approverMemberId}
              onChange={(memberId) => {
                setDraft((prev) => ({ ...prev, approverMemberId: memberId }));
                clearError("approverMemberId");
              }}
              knownPeople={resolvedDpia && resolvedDpia.approver.id !== access.memberId ? [resolvedDpia.approver] : undefined}
              isRequired
              isDisabled={busy}
              status={errorStatus(errors.approverMemberId)}
            />
          )}
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}

export default DpiaRecordDrawer;
