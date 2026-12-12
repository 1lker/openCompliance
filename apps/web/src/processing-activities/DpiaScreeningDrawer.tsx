import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { ContentStack, PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { DpiaApproverPicker, useDpiaApprovers } from "./ProcessingActivityLinksPicker";
import { useCreateDpiaScreeningMutation, useProcessingActivityDetailQuery } from "./queries";
import {
  DPIA_SCREENING_OUTCOMES,
  DPIA_SCREENING_QUESTION_KEYS,
  DpiaApproverRefusal,
  TEXT_MAX,
  dpiaScreeningOutcomeLabels,
  dpiaScreeningQuestionLabels,
  processingActivityErrorMessage,
  processingActivityErrorMessages,
  type CreateDpiaScreeningInput,
  type DpiaScreening,
  type DpiaScreeningAnswers,
  type DpiaScreeningOutcome,
  type ProcessingActivity,
} from "./types";

type ScreeningField = "outcome" | "reason" | "approverMemberId";
type ScreeningErrors = Partial<Record<ScreeningField, string>>;

interface ScreeningDraft {
  answers: DpiaScreeningAnswers;
  outcome: DpiaScreeningOutcome | "";
  reason: string;
  approverMemberId: string;
  singleOperator: boolean;
}

const OUTCOME_DESCRIPTIONS: Record<DpiaScreeningOutcome, string> = {
  required: "Complete a full Data Protection Impact Assessment (GDPR Art. 35).",
  not_required: "Record why this processing is unlikely to create high risk.",
};

function initialAnswers(activity: ProcessingActivity, latestScreening: DpiaScreening | null | undefined): DpiaScreeningAnswers {
  if (latestScreening) {
    return { ...latestScreening.answers };
  }
  return {
    systematicEvaluationOrProfiling: false,
    automatedDecisionMaking: false,
    systematicMonitoring: false,
    sensitiveOrSpecialCategoryData: activity.specialCategories,
    largeScaleProcessing: activity.largeScale,
    matchingOrCombiningDatasets: false,
    vulnerableDataSubjects: false,
    innovativeTechnology: false,
    preventsExercisingRightOrService: false,
  };
}

function initialDraft(
  activity: ProcessingActivity,
  latestScreening: DpiaScreening | null | undefined,
  selfMemberId: string,
  singleOperatorWorkspace: boolean,
): ScreeningDraft {
  const existingApprover = singleOperatorWorkspace ? "" : (latestScreening?.approverMemberId ?? "");
  return {
    answers: initialAnswers(activity, latestScreening),
    outcome: latestScreening?.outcome ?? "",
    reason: latestScreening?.reason ?? "",
    approverMemberId: existingApprover && existingApprover !== selfMemberId ? existingApprover : "",
    singleOperator: false,
  };
}

function isDraftDirty(draft: ScreeningDraft, opened: ScreeningDraft): boolean {
  if (
    draft.outcome !== opened.outcome
    || draft.reason !== opened.reason
    || draft.approverMemberId !== opened.approverMemberId
    || draft.singleOperator !== opened.singleOperator
  ) {
    return true;
  }
  return DPIA_SCREENING_QUESTION_KEYS.some((key) => draft.answers[key] !== opened.answers[key]);
}

function errorStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

function validateScreening(
  draft: ScreeningDraft,
  requiresOverride: boolean,
  selfMemberId: string,
  singleOperatorWorkspace: boolean,
): ScreeningErrors {
  const errors: ScreeningErrors = {};
  if (!draft.outcome) {
    errors.outcome = "Choose whether a DPIA is required or not needed.";
  }
  const trimmedReason = draft.reason.trim();
  if (trimmedReason && (trimmedReason.includes("\0") || [...trimmedReason].length > TEXT_MAX)) {
    errors.reason = `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.`;
  }
  const overrideNeeded = requiresOverride && draft.outcome === "not_required";
  if (overrideNeeded && singleOperatorWorkspace) {
    if (!trimmedReason) {
      errors.reason = "Record the reason no DPIA is needed for large-scale sensitive data processing.";
    }
    if (!draft.singleOperator) {
      errors.approverMemberId = "Ask another active operator to approve it, or confirm approval without an independent approver.";
    }
  } else if (!singleOperatorWorkspace) {
    const approverId = draft.approverMemberId.trim();
    if (approverId && approverId === selfMemberId) {
      errors.approverMemberId = processingActivityErrorMessages.independent_approver_required;
    }
    if (overrideNeeded) {
      if (!trimmedReason) {
        errors.reason = "Record the reason no DPIA is needed for large-scale sensitive data processing.";
      }
      if (!approverId) {
        errors.approverMemberId = "Choose an approver for marking no DPIA needed on large-scale sensitive data processing.";
      }
    }
  }
  return errors;
}

/**
 * Form drawer for recording a GDPR Art. 35 DPIA screening decision on a processing activity.
 * Enforces Acceptance #3: activities flagged special categories and large scale cannot be marked
 * "No DPIA needed" without both a recorded reason and an approver.
 */
export function DpiaScreeningDrawer({
  access,
  isOpen = true,
  activity,
  latestScreening,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  activity: ProcessingActivity;
  latestScreening?: DpiaScreening | null;
  onClose: () => void;
  onSaved?: (saved: ProcessingActivity) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const screeningMutation = useCreateDpiaScreeningMutation(access);
  const needsDetail = latestScreening === undefined;
  const detailQuery = useProcessingActivityDetailQuery(
    access,
    isOpen && needsDetail ? activity.id : null,
  );

  const detailReady = !needsDetail || detailQuery.detail !== undefined;
  const resolvedActivity = detailQuery.detail?.activity ?? activity;
  const resolvedScreening =
    latestScreening !== undefined ? latestScreening : (detailQuery.detail?.latestScreening ?? null);

  const formResetKey = isOpen && detailReady
    ? `${resolvedActivity.id}:${resolvedActivity.revision}:${resolvedScreening?.id ?? "none"}:${access.memberId}`
    : null;

  const approvers = useDpiaApprovers(access, isOpen && detailReady, onAccessChange);
  const singleOperatorWorkspace = detailReady && approvers.ready && !approvers.hasOtherOperators;

  const [draftState, setDraftState] = useState<{
    key: string | null;
    opened: ScreeningDraft;
    draft: ScreeningDraft;
  }>(() => {
    const init = initialDraft(resolvedActivity, resolvedScreening, access.memberId, singleOperatorWorkspace);
    return { key: formResetKey, opened: init, draft: init };
  });
  const [errors, setErrors] = useState<ScreeningErrors>({});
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
    ? initialDraft(resolvedActivity, resolvedScreening, access.memberId, singleOperatorWorkspace)
    : draftState.opened;
  const draft = shouldSyncDraft ? opened : draftState.draft;

  function setDraft(updater: (current: ScreeningDraft) => ScreeningDraft) {
    setDraftState((current) => {
      const syncing =
        formResetKey !== null
        && current.key !== formResetKey
        && (current.key === null || !isDraftDirty(current.draft, current.opened));
      const baseOpened = syncing
        ? initialDraft(resolvedActivity, resolvedScreening, access.memberId, singleOperatorWorkspace)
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
      const next = initialDraft(resolvedActivity, resolvedScreening, access.memberId, singleOperatorWorkspace);
      setDraftState({ key: formResetKey, opened: next, draft: next });
      setErrors({});
      setServerError("");
      requestTracker.current = null;
    }
  }, [access.memberId, formResetKey, isOpen, resolvedActivity, resolvedScreening, shouldSyncDraft, singleOperatorWorkspace]);

  useEffect(() => {
    if (!singleOperatorWorkspace) return;
    setDraftState((current) => {
      if (!current.draft.approverMemberId && !current.opened.approverMemberId) return current;
      return {
        ...current,
        opened: { ...current.opened, approverMemberId: "" },
        draft: { ...current.draft, approverMemberId: "" },
      };
    });
  }, [singleOperatorWorkspace]);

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

  const requiresOverride = resolvedActivity.specialCategories && resolvedActivity.largeScale;
  const overrideNeededNow = requiresOverride && draft.outcome === "not_required";
  const soloOverride = overrideNeededNow && singleOperatorWorkspace;
  const selectedCriteriaCount = DPIA_SCREENING_QUESTION_KEYS.filter((key) => draft.answers[key]).length;
  const canOpenMembers = !lacksViewCapability(access, "members");
  const busy = screeningMutation.isPending;
  const dirty = detailReady && isDraftDirty(draft, opened);

  function clearError(field: ScreeningField) {
    setErrors((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  async function submit() {
    if (busy || !detailReady) return;
    const found = validateScreening(draft, requiresOverride, access.memberId, singleOperatorWorkspace);
    if (Object.keys(found).length > 0 || !draft.outcome) {
      setErrors(found);
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    setErrors({});
    setServerError("");

    const input: CreateDpiaScreeningInput = {
      answers: { ...draft.answers },
      outcome: draft.outcome,
      reason: draft.reason.trim() || null,
      approverMemberId: soloOverride
        ? access.memberId
        : singleOperatorWorkspace
          ? null
          : (draft.approverMemberId.trim() || null),
      ...(soloOverride ? { singleOperator: true } : {}),
    };

    const payloadKey = JSON.stringify({ activityId: resolvedActivity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("dpia-screen") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    try {
      const result = await screeningMutation.mutateAsync({
        activityId: resolvedActivity.id,
        input,
        requestId: requestTracker.current.id,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done("DPIA screening saved.");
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
        if (singleOperatorWorkspace) {
          approvers.refetch();
          setDraft((prev) => ({ ...prev, singleOperator: false }));
        }
        setErrors({ approverMemberId: processingActivityErrorMessages.independent_approver_required });
        setFocusInvalidCount((count) => count + 1);
        return;
      }
      setServerError(
        processingActivityErrorMessage(failure, "Could not save the DPIA screening. Try again."),
      );
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Screen for DPIA"
      subtitle={`${resolvedActivity.name} · Revision ${resolvedActivity.revision}`}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save DPIA screening"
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
            title="Could not load the current DPIA screening."
            description="Try again before updating the DPIA screening."
            isRetrying={detailQuery.isFetching}
            onRetry={detailQuery.refetch}
          />
        ) : (
          <RegionSkeleton label="Loading DPIA screening" rows={4} />
        )
      ) : (
        <>
          {needsDetail && detailQuery.isError && (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title="Could not refresh the current DPIA screening."
              description="Showing the last loaded screening."
              isRetrying={detailQuery.isFetching}
              onRetry={detailQuery.refetch}
            />
          )}

          <Text as="p" color="secondary">
            Check whether this activity is likely to create high risk to people (GDPR Art. 35).
            {requiresOverride && !singleOperatorWorkspace
              ? " Flagged as sensitive and large-scale: marking No DPIA needed requires a reason and an approver."
              : ""}
          </Text>

          <ContentStack as="section" aria-labelledby="dpia-screening-criteria-heading">
            <Heading id="dpia-screening-criteria-heading" level={3} accessibilityLevel={2}>
              Screening criteria
            </Heading>
            <Text type="supporting" color="secondary" role="status">
              {selectedCriteriaCount} of {DPIA_SCREENING_QUESTION_KEYS.length} selected — meeting two or more generally requires a DPIA.
            </Text>
            {DPIA_SCREENING_QUESTION_KEYS.map((key) => (
              <CheckboxInput
                key={key}
                label={dpiaScreeningQuestionLabels[key]}
                value={draft.answers[key]}
                isDisabled={busy}
                onChange={(checked) => {
                  setDraft((prev) => ({
                    ...prev,
                    answers: { ...prev.answers, [key]: checked },
                  }));
                }}
              />
            ))}
          </ContentStack>

          <RadioList
            label="Screening outcome"
            value={draft.outcome}
            isDisabled={busy}
            status={errorStatus(errors.outcome)}
            onChange={(value) => {
              const nextOutcome = value as DpiaScreeningOutcome;
              setDraft((prev) => ({
                ...prev,
                outcome: nextOutcome,
                ...(nextOutcome === "required" ? { singleOperator: false } : {}),
              }));
              clearError("outcome");
              if (nextOutcome === "required") {
                clearError("reason");
                clearError("approverMemberId");
              }
            }}
          >
            {DPIA_SCREENING_OUTCOMES.map((outcome) => (
              <RadioListItem
                key={outcome}
                value={outcome}
                label={dpiaScreeningOutcomeLabels[outcome]}
                description={OUTCOME_DESCRIPTIONS[outcome]}
                align="first-line"
              />
            ))}
          </RadioList>

          <TextArea
            label="Reason"
            isOptional={!overrideNeededNow}
            value={draft.reason}
            rows={3}
            isDisabled={busy}
            description={
              overrideNeededNow
                ? "Required because this activity processes sensitive data on a large scale."
                : "Basis for the screening decision."
            }
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, reason: value }));
              clearError("reason");
            }}
            onBlur={() => {
              if (draft.reason.trim() || overrideNeededNow) {
                const found = validateScreening(draft, requiresOverride, access.memberId, singleOperatorWorkspace);
                if (found.reason) setErrors((current) => ({ ...current, reason: found.reason }));
              }
            }}
            status={errorStatus(errors.reason)}
          />

          {soloOverride ? (
            <ContentStack>
              <Banner
                status="warning"
                collapsible={false}
                title="No other active operator in this workspace"
                description={canOpenMembers ? (
                  <Text as="span" type="supporting" color="inherit">
                    Marking No DPIA needed on sensitive, large-scale processing requires approval. Add another operator in{" "}
                    <Link href={workspaceHref("members")} type="supporting" color="inherit" hasUnderline>Members</Link>{" "}
                    for independent approval, or confirm below.
                  </Text>
                ) : (
                  "Marking No DPIA needed on sensitive, large-scale processing requires approval. Ask an administrator to add another operator for independent approval, or confirm below."
                )}
              />
              <CheckboxInput
                label="Approve without an independent approver"
                description="Marked as no independent approver on the screening record."
                value={draft.singleOperator}
                isDisabled={busy}
                status={errorStatus(errors.approverMemberId)}
                onChange={(checked) => {
                  setDraft((prev) => ({ ...prev, singleOperator: checked }));
                  clearError("approverMemberId");
                }}
              />
            </ContentStack>
          ) : !singleOperatorWorkspace ? (
            <DpiaApproverPicker
              approvers={approvers}
              label="Approver"
              description={
                overrideNeededNow
                  ? "Another active operator who approves marking no DPIA needed."
                  : "Another active operator who reviewed or approved this screening decision."
              }
              value={draft.approverMemberId}
              onChange={(memberId) => {
                setDraft((prev) => ({ ...prev, approverMemberId: memberId }));
                clearError("approverMemberId");
              }}
              knownPeople={
                resolvedScreening?.approver && resolvedScreening.approver.id !== access.memberId
                  ? [resolvedScreening.approver]
                  : undefined
              }
              isRequired={overrideNeededNow}
              isOptional={!overrideNeededNow}
              isDisabled={busy}
              status={errorStatus(errors.approverMemberId)}
            />
          ) : null}
        </>
      )}
    </FormDrawer>
  );
}

export default DpiaScreeningDrawer;
