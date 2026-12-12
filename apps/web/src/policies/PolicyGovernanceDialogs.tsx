import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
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
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { dateInputFormat, effectiveDateForServer, localTodayIso, utcTodayIso } from "./dates";
import {
  MAX_POLICY_REVIEW_INTERVAL_MONTHS,
  recordPolicyPeriodicReview,
  updatePolicyReviewInterval,
} from "./governanceTransport";
import { invalidatePolicyData } from "./queries";
import {
  normalizePolicyReason,
  writePolicy,
  type Policy,
  type PolicyRevision,
} from "./transport";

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
    if (isRejected) return "Enter a whole number of months of at least 1, or leave empty to clear.";
    if (value === undefined) return undefined;
    if (!Number.isSafeInteger(value) || value < 1) {
      return "Enter a whole number of months of at least 1.";
    }
    if (value > MAX_POLICY_REVIEW_INTERVAL_MONTHS) {
      return `Enter ${MAX_POLICY_REVIEW_INTERVAL_MONTHS.toLocaleString("en")} months or fewer.`;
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
      toast.done(nextValue === null ? "Review interval cleared." : "Review interval updated.");
      onSaved(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure) && onScopeError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "policy_retired") {
        setServerError("This policy is retired and its review interval can no longer be changed.");
      } else {
        setServerError("Could not update the review interval. Try again.");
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
      title="Change review interval"
      subtitle={policy.title}
      onSubmit={() => void submit()}
      submitLabel="Save interval"
      isSubmitting={busy}
      error={serverError || undefined}
      formRef={formRef}
    >
      <NumberInput
        label="Review interval"
        units="months"
        isOptional
        isIntegerOnly
        value={months}
        isDisabled={busy}
        description="Months between reviews. Leave empty to clear the review interval."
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
      return "Choose a future next review date.";
    }
    if (value <= utcTodayIso()) {
      return "Choose a date after today (UTC).";
    }
    return undefined;
  }

  async function submit() {
    if (busy) return;
    const normalizedNote = normalizePolicyReason(note);
    const nextNoteError = normalizedNote
      ? undefined
      : note.trim()
        ? "Enter a review note of up to 2,000 characters."
        : "Enter a review note.";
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
      toast.done("Policy marked reviewed.");
      onSaved(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure) && onScopeError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") requestTracker.current = null;
      if (code === "revision_changed") {
        setServerError("A newer revision took effect since you opened this page. Reload the policy and try again.");
      } else if (code === "policy_retired") {
        setServerError("This policy is retired and can no longer be reviewed.");
      } else {
        setServerError("Could not record the review. Try again.");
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
      title="Mark policy reviewed"
      subtitle={`${policy.title} · Revision ${inForceRevision.revision}`}
      onSubmit={() => void submit()}
      submitLabel="Mark reviewed"
      isSubmitting={busy}
      error={serverError || undefined}
      formRef={formRef}
    >
      <TextArea
        label="Review note"
        value={note}
        isDisabled={busy}
        description={
          hasInterval
            ? `Next review date is calculated from today using the ${policy.reviewIntervalMonths}-month review interval.`
            : "Confirms the revision in force without creating a new revision."
        }
        onChange={(value) => {
          setNote(value);
          setNoteError(undefined);
          if (serverError) setServerError("");
        }}
        status={errorStatus(noteError)}
      />
      {!hasInterval && (
        <DateInput
          label="Next review"
          description="UTC date after today. Set a review interval to compute this date automatically."
          presentation="popover"
          format={dateInputFormat}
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
      return "Enter a valid effective date.";
    }
    if (value < localTodayIso()) {
      return "Choose today or a later date.";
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
      toast.done("Effective date updated.");
      onSaved();
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure) && onScopeError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") requestTracker.current = null;
      if (code === "effective_date_before_scheduled_revision") {
        setServerError("Choose an effective date on or after the date of the revision already scheduled.");
      } else if (code === "revision_already_published") {
        setServerError("This revision is already in force and its effective date can no longer be changed.");
      } else if (code === "revision_changed") {
        setServerError("A newer revision was created. Reload the policy and try again.");
      } else {
        setServerError("Could not update the effective date. Try again.");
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
      title="Change effective date"
      subtitle={`${policy.title} · Revision ${revision.revision}`}
      onSubmit={() => void submit()}
      submitLabel="Save effective date"
      isSubmitting={busy}
      error={serverError || undefined}
      formRef={formRef}
    >
      <DateInput
        label="Effective from"
        description="Today or later. The earlier revision stays in force until this date."
        presentation="popover"
        format={dateInputFormat}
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
          Currently scheduled for {dateInputFormat(revision.publication.effectiveFrom as ISODateString)}.
        </Text>
      )}
    </FormDialog>
  );
}
