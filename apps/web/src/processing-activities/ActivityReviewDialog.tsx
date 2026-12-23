import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { RecordChangedError, saveOverRead, type SavedChange } from "../shared/savedChanges";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDialog } from "../ui/overlay/Dialogs";
import { ActivityPersonPicker } from "./ProcessingActivityLinksPicker";
import {
  useChangeActivityOwnerMutation,
  useChangeActivityReviewIntervalMutation,
  useRecordActivityReviewMutation,
} from "./queries";
import { getProcessingActivity } from "./transport";
import {
  MAX_WHOLE_NUMBER,
  TEXT_MAX,
  errorStatus,
  processingActivityErrorKey,
  processingActivityErrorKeys,
  type ProcessingActivity,
} from "./types";

function todayUtc(): DateInputProps["value"] {
  return new Date().toISOString().slice(0, 10) as DateInputProps["value"];
}

export interface ActivitySingleFactDialogProps {
  access: WorkspaceAccess;
  isOpen?: boolean;
  activity: ProcessingActivity;
  onClose: () => void;
  onSaved?: (saved: ProcessingActivity) => void;
  onAccessChange: (error?: ApiError) => void;
}

/**
 * Single-fact dialog (DESIGN-GATE check 3) triggered from MoreMenu to record a review
 * on a processing activity and reset its review cadence clock.
 */
export function MarkReviewedDialog({
  access,
  isOpen = true,
  activity: current,
  onClose,
  onSaved,
}: ActivitySingleFactDialogProps) {
  const { t } = useTranslation("privacy");
  const toast = useActionToast();
  // The page reads the record again while the dialog is open; the review stays on the version it was opened with.
  const [activity] = useState(current);
  const [stale, setStale] = useState(false);
  const reviewMutation = useRecordActivityReviewMutation(access);

  const [reviewedOn, setReviewedOn] = useState<DateInputProps["value"]>(() => todayUtc());
  const [dateRejected, setDateRejected] = useState(false);
  const [note, setNote] = useState("");
  const [dateError, setDateError] = useState<string>();
  const [noteError, setNoteError] = useState<string>();
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const committedDate = useRef<{ value: DateInputProps["value"]; rejected: boolean }>({
    value: reviewedOn,
    rejected: false,
  });
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  const resetKey = `${activity.id}:${activity.revision}`;
  useEffect(() => {
    if (!isOpen) return;
    const today = todayUtc();
    setReviewedOn(today);
    setDateRejected(false);
    setNote("");
    setDateError(undefined);
    setNoteError(undefined);
    setServerError("");
    committedDate.current = { value: today, rejected: false };
    requestTracker.current = null;
    return () => {
      submitController.current?.abort();
    };
  }, [isOpen, resetKey]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  const busy = reviewMutation.isPending;

  function validateDate(value: DateInputProps["value"], rejected: boolean): string | undefined {
    if (rejected || !value || !isControlDate(value)) {
      return "processing.validReviewDate";
    }
    if (value > (todayUtc() as string)) {
      return processingActivityErrorKeys.reviewed_on_in_future;
    }
    return undefined;
  }

  function validateNote(value: string): string | undefined {
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    if (trimmed.includes("\0") || [...trimmed].length > TEXT_MAX) {
      return "processing.limits.note";
    }
    return undefined;
  }

  async function submit() {
    if (busy || stale) return;
    const currentDate = committedDate.current.value;
    const currentDateRejected = committedDate.current.rejected || dateRejected;
    const nextDateError = validateDate(currentDate, currentDateRejected);
    const nextNoteError = validateNote(note);
    setDateError(nextDateError);
    setNoteError(nextNoteError);
    if (nextDateError || nextNoteError || !currentDate) {
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    setServerError("");
    const input = {
      expectedRevision: activity.revision,
      reviewedOn: currentDate,
      note: note.trim() || null,
    };
    const payloadKey = JSON.stringify({ activityId: activity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("ropa-review") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    try {
      const saved = await reviewMutation.mutateAsync({
        activityId: activity.id,
        input,
        requestId: requestTracker.current.id,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done(t("processing.reviewSaved"));
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError) {
        if (failure.code === "request_id_reused") requestTracker.current = null;
        if (failure.code === "revision_changed") {
          setStale(true);
          return;
        }
        if (failure.code === "reviewed_on_in_future") {
          setDateError(processingActivityErrorKeys.reviewed_on_in_future);
          setFocusInvalidCount((count) => count + 1);
          return;
        }
      }
      setServerError(
        processingActivityErrorKey(failure, "processing.reviewFailed"),
      );
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("processing.markActivityReviewed")}
      subtitle={t("processing.saveRevisionHint", { name: activity.name, number: formatInlineCount(activity.revision + 1) })}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("processing.markReviewed")}
      isSubmitting={busy}
      isSubmitDisabled={stale}
      error={stale ? t("shell-home:savedChanges.decideAgain") : serverError ? t(serverError) : undefined}
      formRef={formRef}
    >
      <DateField
        label={t("processing.reviewedOn")}
        labelTooltip={t("processing.reviewedOnHint")}
        value={reviewedOn}
        isDisabled={busy}
        onChange={(value) => {
          committedDate.current.value = value;
          setReviewedOn(value);
          setDateError(undefined);
          if (serverError) setServerError("");
        }}
        onEntryErrorChange={(entry) => {
          committedDate.current.rejected = entry !== null;
          setDateRejected(entry !== null);
          if (entry === null) setDateError(undefined);
        }}
        onBlur={() => {
          const { value, rejected } = committedDate.current;
          if (value !== undefined || rejected) {
            setDateError(validateDate(value, rejected));
          }
        }}
        status={errorStatus(dateError)}
      />
      <TextArea
        label={t("processing.reviewNote")}
        isOptional
        rows={3}
        value={note}
        isDisabled={busy}
        onChange={(value) => {
          setNote(value);
          setNoteError(undefined);
          if (serverError) setServerError("");
        }}
        onBlur={() => {
          if (note.trim()) setNoteError(validateNote(note));
        }}
        status={errorStatus(noteError)}
      />
    </FormDialog>
  );
}

/**
 * Single-fact dialog (DESIGN-GATE check 3) triggered from MoreMenu to change the owner
 * of a processing activity.
 */
export function ChangeOwnerDialog({
  access,
  isOpen = true,
  activity,
  onClose,
  onSaved,
  onAccessChange,
}: ActivitySingleFactDialogProps) {
  const { t } = useTranslation("privacy");
  const toast = useActionToast();
  const ownerMutation = useChangeActivityOwnerMutation(access);

  const [ownerMemberId, setOwnerMemberId] = useState(activity.ownerMemberId);
  const [ownerError, setOwnerError] = useState<string>();
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  const resetKey = `${activity.id}:${activity.revision}`;
  useEffect(() => {
    if (!isOpen) return;
    setOwnerMemberId(activity.ownerMemberId);
    setOwnerError(undefined);
    setServerError("");
    requestTracker.current = null;
    return () => {
      submitController.current?.abort();
    };
  }, [activity.ownerMemberId, isOpen, resetKey]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  const busy = ownerMutation.isPending;

  async function submit() {
    if (busy) return;
    const trimmedOwner = ownerMemberId.trim();
    if (!trimmedOwner) {
      setOwnerError("processing.selectOwner");
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    setOwnerError(undefined);
    setServerError("");

    const input = {
      expectedRevision: activity.revision,
      ownerMemberId: trimmedOwner,
    };
    const payloadKey = JSON.stringify({ activityId: activity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("ropa-owner") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    try {
      const saved = await ownerMutation.mutateAsync({
        activityId: activity.id,
        input,
        requestId: requestTracker.current.id,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done(t("processing.ownerSaved"));
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.code === "request_id_reused") {
        requestTracker.current = null;
      }
      setServerError(
        processingActivityErrorKey(failure, "processing.ownerFailed"),
      );
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("processing.changeOwner")}
      subtitle={t("processing.saveRevisionHint", { name: activity.name, number: formatInlineCount(activity.revision + 1) })}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("processing.saveOwner")}
      isSubmitting={busy}
      error={serverError ? t(serverError) : undefined}
      formRef={formRef}
    >
      <ActivityPersonPicker
        access={access}
        label={t("processing.owner")}
        description={t("processing.ownerHint")}
        value={ownerMemberId}
        onChange={(memberId) => {
          setOwnerMemberId(memberId);
          setOwnerError(undefined);
          if (serverError) setServerError("");
        }}
        onAuthFailure={onAccessChange}
        knownPeople={[activity.owner]}
        isRequired
        isDisabled={busy}
        status={errorStatus(ownerError)}
      />
    </FormDialog>
  );
}

/**
 * Single-fact dialog (DESIGN-GATE check 3) triggered from MoreMenu to change the review
 * interval of a processing activity.
 */
export function ChangeReviewIntervalDialog({
  access,
  isOpen = true,
  activity: current,
  onClose,
  onSaved,
}: ActivitySingleFactDialogProps) {
  const { t } = useTranslation("privacy");
  const toast = useActionToast();
  const intervalMutation = useChangeActivityReviewIntervalMutation(access);

  // The activity as the dialog opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [activity, setActivity] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [days, setDays] = useState<number | undefined>(activity.reviewIntervalDays);
  const [rejected, setRejected] = useState(false);
  const [intervalError, setIntervalError] = useState<string>();
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const committed = useRef<{ days: number | undefined; rejected: boolean }>({
    days: activity.reviewIntervalDays,
    rejected: false,
  });
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  useEffect(() => () => submitController.current?.abort(), []);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  // A refused save reads the record again: the form stays busy, so nothing typed meanwhile is lost.
  const [saving, setSaving] = useState(false);
  const busy = intervalMutation.isPending || saving;

  function validateDays(value: number | undefined, isRejected: boolean): string | undefined {
    if (
      isRejected
      || value === undefined
      || !Number.isSafeInteger(value)
      || value < 1
    ) {
      return "processing.wholeDays";
    }
    if (value > MAX_WHOLE_NUMBER) {
      return "processing.shorterInterval";
    }
    return undefined;
  }

  async function submit() {
    if (busy) return;
    const currentDays = committed.current.days;
    const currentRejected = committed.current.rejected || rejected;
    const foundError = validateDays(currentDays, currentRejected);
    setIntervalError(foundError);
    if (foundError || currentDays === undefined) {
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    setServerError("");
    setSavedChanges([]);
    const payloadKey = JSON.stringify({ activityId: activity.id, revision: activity.revision, currentDays });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("ropa-interval") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    setSaving(true);
    try {
      const requestId = requestTracker.current.id;
      const saved = await saveOverRead({
        opened: activity,
        save: (read) => intervalMutation.mutateAsync({
          activityId: read.id,
          input: { expectedRevision: read.revision, reviewIntervalDays: currentDays },
          requestId,
          signal: controller.signal,
        }),
        reload: async () => (await getProcessingActivity(access, activity.id, controller.signal)).activity,
        changesForm: (read) => read.reviewIntervalDays !== activity.reviewIntervalDays,
      });
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done(t("processing.intervalSaved"));
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof RecordChangedError) {
        const latest = failure.saved as ProcessingActivity;
        const inDays = (value: number) => `${formatInlineCount(value)} ${t("processing.days")}`;
        setActivity(latest);
        setSavedChanges([{
          label: t("processing.reviewInterval"),
          saved: inDays(latest.reviewIntervalDays),
          ...(currentDays === latest.reviewIntervalDays ? {} : { yours: inDays(currentDays) }),
        }]);
        return;
      }
      if (failure instanceof ApiError && failure.code === "request_id_reused") {
        requestTracker.current = null;
      }
      setServerError(
        processingActivityErrorKey(failure, "processing.intervalFailed"),
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("processing.changeInterval")}
      subtitle={t("processing.saveRevisionHint", { name: activity.name, number: formatInlineCount(activity.revision + 1) })}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("processing.saveInterval")}
      isSubmitting={busy}
      error={serverError ? t(serverError) : undefined}
      formRef={formRef}
    >
      {savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges} lastChange={{ by: activity.revisedBy, at: activity.revisedAt }} />
      )}
      <NumberInput
        label={t("processing.reviewInterval")}
        units={t("processing.days")}
        value={days}
        isIntegerOnly
        isDisabled={busy}
        labelTooltip={t("processing.reviewIntervalHint")}
        onChange={(value) => {
          committed.current.days = value ?? undefined;
          setDays(value ?? undefined);
          setIntervalError(undefined);
          if (serverError) setServerError("");
        }}
        onEntryErrorChange={(entry) => {
          committed.current.rejected = entry !== null;
          setRejected(entry !== null);
          if (entry === null) setIntervalError(undefined);
        }}
        onBlur={() => {
          const { days: currentDays, rejected: isRejected } = committed.current;
          if (currentDays !== undefined || isRejected) {
            setIntervalError(validateDays(currentDays, isRejected));
          }
        }}
        status={errorStatus(intervalError)}
      />
    </FormDialog>
  );
}
