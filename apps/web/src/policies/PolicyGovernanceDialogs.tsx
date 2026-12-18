import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, formatInlineDate } from "../i18n/policiesRisksChecks";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { myWorkKeys } from "../my-work/queries";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { effectiveDateForServer, localTodayIso, utcTodayIso } from "./dates";
import {
  MAX_POLICY_REVIEW_INTERVAL_MONTHS,
  recordPolicyPeriodicReview,
  retirePolicy,
  updatePolicyReviewInterval,
} from "./governanceTransport";
import { invalidatePolicyData, policyLinkKeys } from "./queries";
import {
  normalizePolicyReason,
  writePolicy,
  type Policy,
  type PolicyRevision,
} from "./transport";
import { TEXT_MAX } from "../shared/limits";

function errorStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

/**
 * Single-field dialog (DESIGN-GATE check 3) opened from the policy header menu to set, change or
 * clear the policy's review interval without touching its owner.
 */
export function ChangeReviewIntervalDialog({
  access,
  isOpen = true,
  policy,
  onClose,
  onSaved,
  onScopeError,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  policy: Policy;
  onClose: () => void;
  onSaved: (policy: Policy) => void;
  onScopeError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [months, setMonths] = useState<number | undefined>(policy.reviewIntervalMonths ?? undefined);
  const [rejected, setRejected] = useState(false);
  const [fieldError, setFieldError] = useState<string>();
  const [serverError, setServerError] = useState("");
  const [busy, setBusy] = useState(false);
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const committed = useRef<{ months: number | undefined; rejected: boolean }>({
    months: policy.reviewIntervalMonths ?? undefined,
    rejected: false,
  });
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const initial = policy.reviewIntervalMonths ?? undefined;
    setMonths(initial);
    setRejected(false);
    setFieldError(undefined);
    setServerError("");
    committed.current = { months: initial, rejected: false };
    return () => {
      controllerRef.current?.abort();
    };
  }, [isOpen, policy.id, policy.reviewIntervalMonths]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  function validate(value: number | undefined, isRejected: boolean): string | undefined {
    if (isRejected) return t("policies.intervalOrClear");
    if (value === undefined) return undefined;
    if (!Number.isSafeInteger(value) || value < 1) {
      return t("policies.intervalRequired");
    }
    if (value > MAX_POLICY_REVIEW_INTERVAL_MONTHS) {
      return t("policies.intervalLimit", { limit: formatNumber(MAX_POLICY_REVIEW_INTERVAL_MONTHS) });
    }
    return undefined;
  }

  async function submit() {
    if (busy) return;
    const currentMonths = committed.current.months;
    const currentRejected = committed.current.rejected || rejected;
    const validationError = validate(currentMonths, currentRejected);
    setFieldError(validationError);
    if (validationError) {
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setServerError("");
    try {
      const nextValue = currentMonths ?? null;
      const saved = await updatePolicyReviewInterval(
        access,
        policy.id,
        nextValue,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      invalidatePolicyData(queryClient, access);
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      toast.done(nextValue === null ? t("policies.reviewIntervalCleared") : t("policies.reviewIntervalUpdated"));
      onSaved(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure) && onScopeError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "policy_retired") {
        setServerError(t("policies.retiredInterval"));
      } else {
        setServerError(t("policies.couldNotUpdateTheReviewIntervalTryAgain"));
      }
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("policies.changeReviewInterval")}
      subtitle={policy.title}
      onSubmit={() => void submit()}
      submitLabel={t("policies.saveInterval")}
      isSubmitting={busy}
      error={serverError || undefined}
      formRef={formRef}
    >
      <NumberInput
        label={t("policies.reviewInterval")}
        units="months"
        isOptional
        isIntegerOnly
        value={months}
        isDisabled={busy}
        labelTooltip={t("policies.intervalHint")}
        onChange={(value) => {
          committed.current.months = value ?? undefined;
          setMonths(value ?? undefined);
          setFieldError(undefined);
          if (serverError) setServerError("");
        }}
        onEntryErrorChange={(entry) => {
          committed.current.rejected = entry !== null;
          setRejected(entry !== null);
          if (entry === null) setFieldError(undefined);
        }}
        onBlur={() => {
          const { months: currentMonths, rejected: isRejected } = committed.current;
          if (currentMonths !== undefined || isRejected) {
            setFieldError(validate(currentMonths, isRejected));
          }
        }}
        status={errorStatus(fieldError)}
      />
    </FormDialog>
  );
}

/**
 * Dialog opened from the policy header menu to record a periodic review of the in-force revision
 * without creating a new revision. When the policy has a review interval, this is a one-field
 * dialog and the server computes the next review date from today (UTC) plus that interval.
 */
export function MarkPolicyReviewedDialog({
  access,
  isOpen = true,
  policy,
  inForceRevision,
  onClose,
  onSaved,
  onScopeError,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  policy: Policy;
  inForceRevision: PolicyRevision;
  onClose: () => void;
  onSaved: (policy: Policy) => void;
  onScopeError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const hasInterval = policy.reviewIntervalMonths !== null;

  const [note, setNote] = useState("");
  const [nextReviewOn, setNextReviewOn] = useState<ISODateString>();
  const [dateRejected, setDateRejected] = useState(false);
  const [noteError, setNoteError] = useState<string>();
  const [dateError, setDateError] = useState<string>();
  const [serverError, setServerError] = useState("");
  const [busy, setBusy] = useState(false);
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const committedDate = useRef<{ value: ISODateString | undefined; rejected: boolean }>({
    value: undefined,
    rejected: false,
  });
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setNote("");
    setNextReviewOn(undefined);
    setDateRejected(false);
    setNoteError(undefined);
    setDateError(undefined);
    setServerError("");
    committedDate.current = { value: undefined, rejected: false };
    requestTracker.current = null;
    return () => {
      controllerRef.current?.abort();
    };
  }, [isOpen, policy.id, inForceRevision.revision]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  function validateDate(value: ISODateString | undefined, isRejected: boolean): string | undefined {
    if (hasInterval) return undefined;
    if (isRejected || !value || !isControlDate(value)) {
      return t("policies.chooseAFutureNextReviewDate");
    }
    if (value <= utcTodayIso()) {
      return t("policies.chooseADateAfterTodayUTC");
    }
    return undefined;
  }

  async function submit() {
    if (busy) return;
    const normalizedNote = normalizePolicyReason(note);
    const nextNoteError = normalizedNote
      ? undefined
      : note.trim()
        ? t("policies.noteLimit", { limit: formatNumber(TEXT_MAX) })
        : t("policies.enterAReviewNote");
    const currentDate = committedDate.current.value;
    const currentDateRejected = committedDate.current.rejected || dateRejected;
    const nextDateError = validateDate(currentDate, currentDateRejected);

    setNoteError(nextNoteError);
    setDateError(nextDateError);
    if (nextNoteError || nextDateError || !normalizedNote) {
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    const input = {
      expectedRevision: inForceRevision.revision,
      note: normalizedNote,
      nextReviewOn: hasInterval ? null : (currentDate ?? null),
    };
    const payloadKey = JSON.stringify({ policyId: policy.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("policy-review") };
    }

    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setServerError("");

    try {
      const saved = await recordPolicyPeriodicReview(
        access,
        policy.id,
        input,
        requestTracker.current.id,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      invalidatePolicyData(queryClient, access);
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      toast.done(t("policies.policyMarkedReviewed"));
      onSaved(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure) && onScopeError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") requestTracker.current = null;
      if (code === "revision_changed") {
        setServerError(t("policies.newRevisionInForce"));
      } else if (code === "policy_retired") {
        setServerError(t("policies.cannotReviewRetired"));
      } else {
        setServerError(t("policies.couldNotRecordTheReviewTryAgain"));
      }
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("policies.markPolicyReviewed")}
      subtitle={t("policies.titleAndRevision", { title: policy.title, revision: formatInlineCount(inForceRevision.revision) })}
      onSubmit={() => void submit()}
      submitLabel={t("policies.markReviewed")}
      isSubmitting={busy}
      error={serverError || undefined}
      formRef={formRef}
    >
      <TextArea
        label={t("policies.reviewNote")}
        value={note}
        isDisabled={busy}
        labelTooltip={
          policy.reviewIntervalMonths !== null
            ? t("policies.reviewSchedule", { months: formatInlineCount(policy.reviewIntervalMonths) })
            : t("policies.reviewNoteHint")
        }
        onChange={(value) => {
          setNote(value);
          setNoteError(undefined);
          if (serverError) setServerError("");
        }}
        status={errorStatus(noteError)}
      />
      {!hasInterval && (
        <DateField
          label={t("policies.nextReview")}
          labelTooltip={t("policies.nextReviewHint")}
          value={nextReviewOn}
          isDisabled={busy}
          onChange={(value) => {
            committedDate.current.value = value;
            setNextReviewOn(value);
            setDateError(undefined);
            if (serverError) setServerError("");
          }}
          onEntryErrorChange={(entry) => {
            committedDate.current.rejected = entry !== null;
            setDateRejected(entry !== null);
            if (entry === null) setDateError(undefined);
          }}
          status={errorStatus(dateError)}
        />
      )}
    </FormDialog>
  );
}

/**
 * Single-field dialog to move the scheduled effective date of an approved future revision that has
 * not yet taken effect.
 */
export function ChangeEffectiveDateDialog({
  access,
  isOpen = true,
  policy,
  revision,
  onClose,
  onSaved,
  onScopeError,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  policy: Policy;
  revision: PolicyRevision;
  onClose: () => void;
  onSaved: () => void;
  onScopeError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const currentEffective = revision.publication?.effectiveFrom as ISODateString | undefined;

  const [effectiveFrom, setEffectiveFrom] = useState<ISODateString | undefined>(currentEffective);
  const [dateRejected, setDateRejected] = useState(false);
  const [dateError, setDateError] = useState<string>();
  const [serverError, setServerError] = useState("");
  const [busy, setBusy] = useState(false);
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const committedDate = useRef<{ value: ISODateString | undefined; rejected: boolean }>({
    value: currentEffective,
    rejected: false,
  });
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setEffectiveFrom(currentEffective);
    setDateRejected(false);
    setDateError(undefined);
    setServerError("");
    committedDate.current = { value: currentEffective, rejected: false };
    requestTracker.current = null;
    return () => {
      controllerRef.current?.abort();
    };
  }, [isOpen, currentEffective, policy.id, revision.revision]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  function validateDate(value: ISODateString | undefined, isRejected: boolean): string | undefined {
    if (isRejected || !value || !isControlDate(value)) {
      return t("policies.enterAValidEffectiveDate");
    }
    if (value < localTodayIso()) {
      return t("policies.chooseTodayOrALaterDate");
    }
    return undefined;
  }

  async function submit() {
    if (busy) return;
    const currentDate = committedDate.current.value;
    const currentRejected = committedDate.current.rejected || dateRejected;
    const validationError = validateDate(currentDate, currentRejected);
    setDateError(validationError);
    if (validationError || !currentDate) {
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    const serverEffective = effectiveDateForServer(currentDate);
    const payloadKey = JSON.stringify({
      policyId: policy.id,
      revision: revision.revision,
      effectiveFrom: serverEffective,
    });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("policy-schedule") };
    }

    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setServerError("");

    try {
      await writePolicy(
        access,
        { kind: "publish", base: revision, effectiveFrom: serverEffective },
        requestTracker.current.id,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      invalidatePolicyData(queryClient, access);
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      toast.done(t("policies.effectiveDateUpdated"));
      onSaved();
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure) && onScopeError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") requestTracker.current = null;
      if (code === "effective_date_before_scheduled_revision") {
        setServerError(t("policies.scheduledRevisionDate"));
      } else if (code === "revision_already_published") {
        setServerError(t("policies.effectiveDateLocked"));
      } else if (code === "revision_changed") {
        setServerError(t("policies.newerRevision"));
      } else {
        setServerError(t("policies.couldNotUpdateTheEffectiveDateTryAgain"));
      }
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("policies.changeEffectiveDate")}
      subtitle={t("policies.titleAndRevision", { title: policy.title, revision: formatInlineCount(revision.revision) })}
      onSubmit={() => void submit()}
      submitLabel={t("policies.saveEffectiveDate")}
      isSubmitting={busy}
      error={serverError || undefined}
      formRef={formRef}
    >
      <DateField
        label={t("policies.effectiveFrom")} utcSuffix={false}
        labelTooltip={t("policies.effectiveDateHint")}
        value={effectiveFrom}
        isDisabled={busy}
        onChange={(value) => {
          committedDate.current.value = value;
          setEffectiveFrom(value);
          setDateError(undefined);
          if (serverError) setServerError("");
        }}
        onEntryErrorChange={(entry) => {
          committedDate.current.rejected = entry !== null;
          setDateRejected(entry !== null);
          if (entry === null) setDateError(undefined);
        }}
        status={errorStatus(dateError)}
      />
      {revision.publication?.effectiveFrom && (
        <Text type="supporting" color="secondary">
          {t("policies.scheduledDate", { date: formatInlineDate(revision.publication.effectiveFrom) })}
        </Text>
      )}
    </FormDialog>
  );
}

/**
 * Confirms retiring a policy from its record's header menu (DESIGN.md 1.8, Pattern 11). Retirement has no way
 * back, so the dialog says what ends and what stays, and holds a failure above its actions.
 */
export function RetirePolicyDialog({
  access,
  isOpen = true,
  policy,
  onClose,
  onRetired,
  onScopeError,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  policy: Policy;
  onClose: () => void;
  /** The policy was retired here, or was found retired already: the record reads it again. */
  onRetired: () => void;
  onScopeError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const requestId = useRef<string | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setError("");
    requestId.current = null;
    return () => {
      controllerRef.current?.abort();
    };
  }, [isOpen, policy.id]);

  function refreshReads() {
    invalidatePolicyData(queryClient, access);
    void queryClient.invalidateQueries({ queryKey: [...policyLinkKeys.all(access), "distribution", policy.id] });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
  }

  async function confirm() {
    if (busy) return;
    requestId.current ??= createRequestId("policy-retire");
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      await retirePolicy(access, policy.id, requestId.current, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      requestId.current = null;
      refreshReads();
      toast.done(t("policies.policyRetired"));
      onClose();
      onRetired();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure) && onScopeError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") requestId.current = null;
      if (code === "policy_retired") {
        // Someone else retired it first: the record shows that instead of a failure to act on.
        refreshReads();
        onClose();
        onRetired();
        return;
      }
      setError(t("policies.couldNotRetireThePolicyTryAgain"));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <ConfirmDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("policies.retireTitle", { title: policy.title })}
      description={t(policy.inForceRevision === null ? "policies.retireHintNothingInForce" : "policies.retireHint")}
      actionLabel={t("policies.retirePolicy")}
      cancelLabel={t("policies.cancel")}
      isBusy={busy}
      error={error || undefined}
      onConfirm={() => void confirm()}
    />
  );
}
