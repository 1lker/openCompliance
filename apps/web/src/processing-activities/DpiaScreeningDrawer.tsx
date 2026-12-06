import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { DpiaApproverPicker, type DpiaApproverEligibility } from "./ProcessingActivityLinksPicker";
import { useCreateDpiaScreeningMutation } from "./queries";
import {
  DPIA_SCREENING_OUTCOMES,
  DPIA_SCREENING_QUESTION_KEYS,
  DpiaApproverRefusal,
  ProcessingActivityApiError,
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
}

const OUTCOME_DESCRIPTIONS: Record<DpiaScreeningOutcome, string> = {
  required: "Complete a full Data Protection Impact Assessment under GDPR Art. 35.",
  not_required: "Record why this processing is not likely to result in a high risk.",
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
): ScreeningDraft {
  const existingApprover = latestScreening?.approverMemberId ?? "";
  return {
    answers: initialAnswers(activity, latestScreening),
    outcome: latestScreening?.outcome ?? "",
    reason: latestScreening?.reason ?? "",
    approverMemberId: existingApprover && existingApprover !== selfMemberId ? existingApprover : "",
  };
}

function isDraftDirty(draft: ScreeningDraft, opened: ScreeningDraft): boolean {
  if (
    draft.outcome !== opened.outcome
    || draft.reason !== opened.reason
    || draft.approverMemberId !== opened.approverMemberId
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
): ScreeningErrors {
  const errors: ScreeningErrors = {};
  if (!draft.outcome) {
    errors.outcome = "Choose whether a DPIA is required or not needed.";
  }
  const trimmedReason = draft.reason.trim();
  if (trimmedReason && (trimmedReason.includes("\0") || [...trimmedReason].length > TEXT_MAX)) {
    errors.reason = `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.`;
  }
  const approverId = draft.approverMemberId.trim();
  if (approverId && approverId === selfMemberId) {
    errors.approverMemberId = processingActivityErrorMessages.independent_approver_required;
  }
  if (requiresOverride && draft.outcome === "not_required") {
    if (!trimmedReason) {
      errors.reason = "Record the reason no DPIA is needed for large-scale special-category processing.";
    }
    if (!approverId) {
      errors.approverMemberId = "Choose an approver for marking no DPIA needed on large-scale special-category processing.";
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
  const screeningMutation = useCreateDpiaScreeningMutation(access, onAccessChange);

  const [opened, setOpened] = useState<ScreeningDraft>(() =>
    initialDraft(activity, latestScreening, access.memberId),
  );
  const [draft, setDraft] = useState<ScreeningDraft>(opened);
  const [errors, setErrors] = useState<ScreeningErrors>({});
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);
  const [eligibility, setEligibility] = useState<DpiaApproverEligibility>({
    ready: false,
    hasOtherOperators: true,
  });

  const formRef = useRef<HTMLFormElement>(null);
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  const resetKey = `${activity.id}:${activity.revision}:${latestScreening?.id ?? "none"}:${access.memberId}`;
  useEffect(() => {
    if (!isOpen) return;
    const next = initialDraft(activity, latestScreening, access.memberId);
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

  const requiresOverride = activity.specialCategories && activity.largeScale;
  const overrideNeededNow = requiresOverride && draft.outcome === "not_required";
  const singleOperatorWorkspace = eligibility.ready && !eligibility.hasOtherOperators;
  const singleOperatorOverrideBlocked = overrideNeededNow && singleOperatorWorkspace;
  const busy = screeningMutation.isPending;
  const dirty = isDraftDirty(draft, opened);

  function clearError(field: ScreeningField) {
    setErrors((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  async function submit() {
    if (busy || singleOperatorOverrideBlocked) return;
    const found = validateScreening(draft, requiresOverride, access.memberId);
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
      approverMemberId: draft.approverMemberId.trim() || null,
    };

    const payloadKey = JSON.stringify({ activityId: activity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("dpia-screen") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    try {
      const result = await screeningMutation.mutateAsync({
        activityId: activity.id,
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
        processingActivityErrorMessage(failure, "Could not save the DPIA screening. Try again."),
      );
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Screen for DPIA"
      subtitle={`${activity.name} · Revision ${activity.revision}`}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save DPIA screening"
      isSubmitting={busy}
      isSubmitDisabled={singleOperatorOverrideBlocked}
      disabledReason={
        singleOperatorOverrideBlocked
          ? "Another active operator is required to approve marking no DPIA needed on large-scale special-category processing. Add an operator in Members or choose DPIA required."
          : undefined
      }
      isDirty={dirty}
      error={serverError || undefined}
      onFormChange={() => {
        if (serverError) setServerError("");
      }}
      formRef={formRef}
    >
      <Text as="p" color="secondary">
        Assess whether this processing activity meets GDPR Article 35 criteria for likely high risk to individuals.
        {requiresOverride
          ? " This activity is flagged for both special categories of personal data and large-scale processing: marking No DPIA needed requires both a recorded reason and an approver."
          : ""}
      </Text>

      <VStack as="section" gap={3} aria-labelledby="dpia-screening-criteria-heading">
        <Heading id="dpia-screening-criteria-heading" level={3} accessibilityLevel={2}>
          Screening criteria
        </Heading>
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
      </VStack>

      <RadioList
        label="Screening outcome"
        value={draft.outcome}
        isDisabled={busy}
        width="100%"
        status={errorStatus(errors.outcome)}
        onChange={(value) => {
          const nextOutcome = value as DpiaScreeningOutcome;
          setDraft((prev) => ({ ...prev, outcome: nextOutcome }));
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
            ? "Required because this activity processes special-category data on a large scale."
            : "Basis for the screening decision."
        }
        onChange={(value) => {
          setDraft((prev) => ({ ...prev, reason: value }));
          clearError("reason");
        }}
        onBlur={() => {
          if (draft.reason.trim() || overrideNeededNow) {
            const found = validateScreening(draft, requiresOverride, access.memberId);
            if (found.reason) setErrors((current) => ({ ...current, reason: found.reason }));
          }
        }}
        status={errorStatus(errors.reason)}
      />

      {singleOperatorOverrideBlocked && (
        <Banner
          status="warning"
          collapsible={false}
          title="Another active operator is required for approval"
          description="You cannot approve your own submission. Add another active operator in Members to mark no DPIA needed, or choose DPIA required."
        />
      )}

      <DpiaApproverPicker
        access={access}
        label="Approver"
        description={
          overrideNeededNow
            ? "Required approval from another active operator to record that no DPIA is needed."
            : singleOperatorWorkspace
              ? "Optional. No other active operator is in this workspace yet; you cannot approve your own submission."
              : "Optional active operator who reviewed or approved this screening decision."
        }
        value={draft.approverMemberId}
        onChange={(memberId) => {
          setDraft((prev) => ({ ...prev, approverMemberId: memberId }));
          clearError("approverMemberId");
        }}
        onAuthFailure={onAccessChange}
        onEligibilityChange={setEligibility}
        knownPeople={
          latestScreening?.approver && latestScreening.approver.id !== access.memberId
            ? [latestScreening.approver]
            : undefined
        }
        enabled={isOpen}
        isRequired={overrideNeededNow}
        isOptional={!overrideNeededNow}
        isDisabled={busy}
        status={errorStatus(errors.approverMemberId)}
      />
    </FormDrawer>
  );
}

export default DpiaScreeningDrawer;
