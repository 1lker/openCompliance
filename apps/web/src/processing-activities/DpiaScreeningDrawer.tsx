import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { ContentStack, PageFailure } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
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
  dpiaScreeningOutcomeKeys,
  dpiaScreeningQuestionKeys,
  errorStatus,
  processingActivityErrorKey,
  processingActivityErrorKeys,
  type CreateDpiaScreeningInput,
  type DpiaScreening,
  type DpiaScreeningAnswers,
  type DpiaScreeningOutcome,
  type ProcessingActivity,
} from "./types";
import { TextLink } from "../ui/layout/TextLink";
import { PeekNotFound } from "../ui/states";

type ScreeningField = "outcome" | "reason" | "approverMemberId";
type ScreeningErrors = Partial<Record<ScreeningField, string>>;

interface ScreeningDraft {
  answers: DpiaScreeningAnswers;
  outcome: DpiaScreeningOutcome | "";
  reason: string;
  approverMemberId: string;
  singleOperator: boolean;
}

const OUTCOME_DESCRIPTION_KEYS: Record<DpiaScreeningOutcome, string> = {
  required: "processing.outcomeHint.required",
  not_required: "processing.outcomeHint.not_required",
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

function validateScreening(
  draft: ScreeningDraft,
  requiresOverride: boolean,
  selfMemberId: string,
  singleOperatorWorkspace: boolean,
): ScreeningErrors {
  const errors: ScreeningErrors = {};
  if (!draft.outcome) {
    errors.outcome = "processing.chooseOutcome";
  }
  const trimmedReason = draft.reason.trim();
  if (trimmedReason && (trimmedReason.includes("\0") || [...trimmedReason].length > TEXT_MAX)) {
    errors.reason = "processing.limits.note";
  }
  const overrideNeeded = requiresOverride && draft.outcome === "not_required";
  if (overrideNeeded && singleOperatorWorkspace) {
    if (!trimmedReason) {
      errors.reason = "processing.requireReason";
    }
    if (!draft.singleOperator) {
      errors.approverMemberId = "processing.seekApproval";
    }
  } else if (!singleOperatorWorkspace && draft.outcome === "not_required") {
    const approverId = draft.approverMemberId.trim();
    if (approverId && approverId === selfMemberId) {
      errors.approverMemberId = processingActivityErrorKeys.independent_approver_required;
    }
    if (overrideNeeded) {
      if (!trimmedReason) {
        errors.reason = "processing.requireReason";
      }
      if (!approverId) {
        errors.approverMemberId = "processing.requireApprover";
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
function DpiaScreeningDrawer({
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
  const { t } = useTranslation("privacy");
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
    latestScreening !== undefined ? latestScreening : (detailQuery.detail?.waitingScreening ?? detailQuery.detail?.latestScreening ?? null);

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
  // Nothing is skipped when a DPIA is required, so only the other outcome goes to an approver.
  const sending = !singleOperatorWorkspace && draft.outcome === "not_required" && Boolean(draft.approverMemberId.trim());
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
        : sending
          ? draft.approverMemberId.trim()
          : null,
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
      toast.done(t(result.screening.awaitingApproval ? "approval.sent" : "processing.screeningSaved"));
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
        setErrors({ approverMemberId: processingActivityErrorKeys.independent_approver_required });
        setFocusInvalidCount((count) => count + 1);
        return;
      }
      setServerError(
        processingActivityErrorKey(failure, "processing.screeningFailed"),
      );
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("processing.screen")}
      subtitle={t("processing.revisionTitle", { name: resolvedActivity.name, number: formatInlineCount(resolvedActivity.revision) })}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={t(sending ? "approval.send" : "processing.saveScreening")}
      isSubmitting={busy}
      isSubmitDisabled={!detailReady}
      isDirty={dirty}
      error={detailReady && serverError ? t(serverError) : undefined}
      onFormChange={() => {
        if (serverError) setServerError("");
      }}
      formRef={formRef}
    >
      {!detailReady ? (
        detailQuery.notFound ? (
          <PeekNotFound title={t("processing.notFound")} description={t("processing.notFoundHint")} />
        ) : detailQuery.isError ? (
          <PageFailure
            kind="load"
            title={t("processing.loadScreeningFailed")}
            description={t("processing.loadScreeningFailedHint")}
            action={<RetryButton isLoading={detailQuery.isFetching} onClick={detailQuery.refetch} />}
          />
        ) : (
          <RegionSkeleton label={t("processing.loadingScreening")} rows={4} />
        )
      ) : (
        <>
          {needsDetail && detailQuery.isError && (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title={t("processing.refreshScreeningFailed")}
              description={t("processing.lastScreening")}
              action={<RetryButton isLoading={detailQuery.isFetching} onClick={detailQuery.refetch} />}
            />
          )}

          <FormSection
            title={t("processing.criteria")}
            description={(
              <>
                {t("processing.screeningHint")}
                {requiresOverride && !singleOperatorWorkspace
                  ? <>{" "}{t("processing.flaggedHint")}</>
                  : ""}
              </>
            )}
          >
            <Text type="supporting" color="secondary" role="status">
              {t("processing.screeningCount", {
                selected: formatInlineCount(selectedCriteriaCount),
                total: formatInlineCount(DPIA_SCREENING_QUESTION_KEYS.length),
              })}
            </Text>
            {DPIA_SCREENING_QUESTION_KEYS.map((key) => (
              <CheckboxInput
                key={key}
                label={t(dpiaScreeningQuestionKeys[key])}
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
          </FormSection>

          <FormSection title={t("processing.outcome")}>
          <RadioList
            label={t("processing.screeningOutcome")}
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
                label={t(dpiaScreeningOutcomeKeys[outcome])}
                description={t(OUTCOME_DESCRIPTION_KEYS[outcome])}
                align="first-line"
              />
            ))}
          </RadioList>

          <TextArea
            label={t("processing.reason")}
            isOptional={!overrideNeededNow}
            value={draft.reason}
            rows={3}
            isDisabled={busy}
            labelTooltip={
              overrideNeededNow
                ? t("processing.reasonRequired")
                : t("processing.reasonHint")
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
                title={t("processing.noOtherOperator")}
                description={canOpenMembers ? (
                  <Text as="span" type="supporting" color="inherit">
                    <Trans
                      ns="privacy"
                      i18nKey="processing.addScreeningApprover"
                      components={{ members: <TextLink href={workspaceHref("members")} type="supporting" color="inherit">{null}</TextLink> }}
                    />
                  </Text>
                ) : (
                  t("processing.askAdminScreening")
                )}
              />
              <CheckboxInput
                label={t("processing.approveAlone")}
                description={t("processing.approveScreeningAloneHint")}
                value={draft.singleOperator}
                isDisabled={busy}
                status={errorStatus(errors.approverMemberId)}
                onChange={(checked) => {
                  setDraft((prev) => ({ ...prev, singleOperator: checked }));
                  clearError("approverMemberId");
                }}
              />
            </ContentStack>
          ) : !singleOperatorWorkspace && draft.outcome === "not_required" ? (
            <DpiaApproverPicker
              approvers={approvers}
              label={t("processing.approver")}
              description={
                t("approval.approverHint")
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
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}

export default DpiaScreeningDrawer;
