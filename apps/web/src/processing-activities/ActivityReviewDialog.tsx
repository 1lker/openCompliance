import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { isControlDate } from "../controls/transport";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { ActivityPersonPicker } from "./ProcessingActivityLinksPicker";
import {
  useChangeActivityOwnerMutation,
  useChangeActivityReviewIntervalMutation,
  useRecordActivityReviewMutation,
} from "./queries";
import {
  MAX_WHOLE_NUMBER,
  ProcessingActivityApiError,
  TEXT_MAX,
  processingActivityErrorMessage,
  processingActivityErrorMessages,
  type ProcessingActivity,
} from "./types";

function todayUtc(): DateInputProps["value"] {
  return new Date().toISOString().slice(0, 10) as DateInputProps["value"];
}

function errorStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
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
  activity,
  onClose,
  onSaved,
  onAccessChange,
}: ActivitySingleFactDialogProps) {
  const toast = useActionToast();
  const reviewMutation = useRecordActivityReviewMutation(access, onAccessChange);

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
      return "Choose a valid review date.";
    }
    if (value > (todayUtc() as string)) {
      return processingActivityErrorMessages.reviewed_on_in_future;
    }
    return undefined;
  }

  function validateNote(value: string): string | undefined {
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    if (trimmed.includes("\0") || [...trimmed].length > TEXT_MAX) {
      return `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.`;
    }
    return undefined;
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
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
      toast.done("Processing activity marked reviewed.");
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ProcessingActivityApiError) {
        if (failure.code === "request_id_reused") requestTracker.current = null;
        if (failure.code === "reviewed_on_in_future") {
          setDateError(processingActivityErrorMessages.reviewed_on_in_future);
          setFocusInvalidCount((count) => count + 1);
          return;
        }
      }
      setServerError(
        processingActivityErrorMessage(failure, "Could not record the review. Try again."),
      );
    }
  }

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
      purpose="form"
    >
      <form ref={formRef} noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Mark activity reviewed"
              subtitle={`${activity.name} · Saves revision ${activity.revision + 1}`}
              onOpenChange={(open) => {
                if (!open && !busy) onClose();
              }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {serverError && <Banner status="error" role="alert" collapsible={false} title={serverError} />}
                <DateField
                  label="Reviewed on (UTC)"
                  description="Date the processing activity was reviewed (on or before today)."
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
                  label="Review note"
                  isOptional
                  rows={3}
                  value={note}
                  isDisabled={busy}
                  description="Optional summary of what was verified during this review."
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
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
                <Button type="submit" label="Mark reviewed" variant="primary" isLoading={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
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
  const toast = useActionToast();
  const ownerMutation = useChangeActivityOwnerMutation(access, onAccessChange);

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

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const trimmedOwner = ownerMemberId.trim();
    if (!trimmedOwner) {
      setOwnerError("Choose an active operator as the owner.");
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
      toast.done("Processing activity owner updated.");
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ProcessingActivityApiError && failure.code === "request_id_reused") {
        requestTracker.current = null;
      }
      setServerError(
        processingActivityErrorMessage(failure, "Could not update the owner. Try again."),
      );
    }
  }

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
      purpose="form"
    >
      <form ref={formRef} noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Change owner"
              subtitle={`${activity.name} · Saves revision ${activity.revision + 1}`}
              onOpenChange={(open) => {
                if (!open && !busy) onClose();
              }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {serverError && <Banner status="error" role="alert" collapsible={false} title={serverError} />}
                <ActivityPersonPicker
                  access={access}
                  label="Owner"
                  description="Active operator responsible for maintaining and reviewing this activity."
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
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
                <Button type="submit" label="Save owner" variant="primary" isLoading={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

/**
 * Single-fact dialog (DESIGN-GATE check 3) triggered from MoreMenu to change the review
 * interval of a processing activity.
 */
export function ChangeReviewIntervalDialog({
  access,
  isOpen = true,
  activity,
  onClose,
  onSaved,
  onAccessChange,
}: ActivitySingleFactDialogProps) {
  const toast = useActionToast();
  const intervalMutation = useChangeActivityReviewIntervalMutation(access, onAccessChange);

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

  const resetKey = `${activity.id}:${activity.revision}`;
  useEffect(() => {
    if (!isOpen) return;
    setDays(activity.reviewIntervalDays);
    setRejected(false);
    setIntervalError(undefined);
    setServerError("");
    committed.current = { days: activity.reviewIntervalDays, rejected: false };
    requestTracker.current = null;
    return () => {
      submitController.current?.abort();
    };
  }, [activity.reviewIntervalDays, isOpen, resetKey]);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  const busy = intervalMutation.isPending;

  function validateDays(value: number | undefined, isRejected: boolean): string | undefined {
    if (
      isRejected
      || value === undefined
      || !Number.isSafeInteger(value)
      || value < 1
      || value > MAX_WHOLE_NUMBER
    ) {
      return `Enter a whole number of days from 1 to ${MAX_WHOLE_NUMBER.toLocaleString("en")}.`;
    }
    return undefined;
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    const input = {
      expectedRevision: activity.revision,
      reviewIntervalDays: currentDays,
    };
    const payloadKey = JSON.stringify({ activityId: activity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("ropa-interval") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    try {
      const saved = await intervalMutation.mutateAsync({
        activityId: activity.id,
        input,
        requestId: requestTracker.current.id,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done("Review interval updated.");
      onSaved?.(saved);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ProcessingActivityApiError && failure.code === "request_id_reused") {
        requestTracker.current = null;
      }
      setServerError(
        processingActivityErrorMessage(failure, "Could not update the review interval. Try again."),
      );
    }
  }

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
      purpose="form"
    >
      <form ref={formRef} noValidate onSubmit={(event) => void submit(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Change review interval"
              subtitle={`${activity.name} · Saves revision ${activity.revision + 1}`}
              onOpenChange={(open) => {
                if (!open && !busy) onClose();
              }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {serverError && <Banner status="error" role="alert" collapsible={false} title={serverError} />}
                <NumberInput
                  label="Review interval"
                  units="days"
                  value={days}
                  isIntegerOnly
                  isDisabled={busy}
                  description={`How often this processing activity must be reviewed (1 to ${MAX_WHOLE_NUMBER.toLocaleString("en")} days).`}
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
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
                <Button type="submit" label="Save interval" variant="primary" isLoading={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
