import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { DsrErasureTargetField } from "../data-subject-requests/DsrErasureTargetField";
import { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { RETENTION_RECORD_ID_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { focusFirstInvalid } from "./formFocus";
import { usePlaceLegalHoldMutation } from "./queries";
import {
  isRetentionScopeFailure,
  retentionErrorMessage,
  RetentionScopeError,
} from "./transport";
import {
  EVIDENCE_CLASS_LABELS,
  EVIDENCE_RETENTION_CLASSES,
  RETENTION_REASON_MAX,
  RETENTION_TITLE_MAX,
  type EvidenceRetentionClass,
} from "./types";

export { PeopleRecordField } from "./PeopleRecordField";

type HoldScope = "class" | "record";

const CLASS_OPTIONS = EVIDENCE_RETENTION_CLASSES.map((value) => ({
  value,
  label: EVIDENCE_CLASS_LABELS[value],
}));

export function PlaceLegalHoldDrawer({
  open,
  onClose,
  access,
  defaultEvidenceClass,
  defaultRecordId,
  recordOptions,
  onPlaced,
  onAccessChange,
}: {
  open: boolean;
  onClose: () => void;
  access: WorkspaceAccess;
  defaultEvidenceClass?: EvidenceRetentionClass;
  defaultRecordId?: string;
  recordOptions?: ReadonlyArray<{ value: string; label: string }>;
  onPlaced?: (holdId?: string) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const mutation = usePlaceLegalHoldMutation(access);
  const formRef = useRef<HTMLFormElement | null>(null);

  const initialClass: EvidenceRetentionClass = defaultEvidenceClass ?? "uploaded_documents";
  const initialScope: HoldScope = defaultRecordId ? "record" : "class";
  const initialRecordId = defaultRecordId ?? "";

  const [evidenceClass, setEvidenceClass] = useState<EvidenceRetentionClass>(initialClass);
  const [scope, setScope] = useState<HoldScope>(initialScope);
  const [recordId, setRecordId] = useState(initialRecordId);
  const [browsingPreset, setBrowsingPreset] = useState(false);
  const [targetWaiting, setTargetWaiting] = useState(false);
  const [title, setTitle] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [touched, setTouched] = useState({ recordId: false, title: false, reason: false });
  const [error, setError] = useState("");

  const trimmedRecordId = recordId.trim();
  const trimmedTitle = title.trim();
  const trimmedReason = reason.trim();

  const { getRequestId, rotateRequestId } = useStableRequestId(
    JSON.stringify([
      evidenceClass,
      scope,
      scope === "record" ? trimmedRecordId : "",
      trimmedTitle,
      trimmedReason,
    ]),
  );

  useEffect(() => {
    if (!open) return;
    setEvidenceClass(defaultEvidenceClass ?? "uploaded_documents");
    setScope(defaultRecordId ? "record" : "class");
    setRecordId(defaultRecordId ?? "");
    setBrowsingPreset(false);
    setTargetWaiting(false);
    setTitle("");
    setReason("");
    setSubmitted(false);
    setTouched({ recordId: false, title: false, reason: false });
    setError("");
    rotateRequestId();
  }, [open, defaultEvidenceClass, defaultRecordId, rotateRequestId]);

  const handleTargetAccessChange = useCallback(
    (failure?: ApiError) => {
      onAccessChange?.(failure);
    },
    [onAccessChange],
  );

  const hasPresetOptions = Boolean(recordOptions && recordOptions.length > 1 && evidenceClass === initialClass);
  const hasPresetRecord = Boolean(defaultRecordId && evidenceClass === initialClass && !browsingPreset);
  const usesTargetPicker = scope === "record" && !hasPresetOptions && !hasPresetRecord;

  const recordIdError = scope === "record"
    ? (!trimmedRecordId
      ? (evidenceClass === "people_records"
        ? "Choose a workspace member or external account to hold."
        : "Choose a record to hold.")
      : codePointLength(trimmedRecordId) > RETENTION_RECORD_ID_MAX
        ? `Enter at most ${RETENTION_RECORD_ID_MAX} characters.`
        : null)
    : null;
  const titleError = !trimmedTitle
    ? "Enter a title or matter reference for this legal hold."
    : codePointLength(trimmedTitle) > RETENTION_TITLE_MAX
      ? `Enter at most ${RETENTION_TITLE_MAX} characters.`
      : null;
  const reasonError = !trimmedReason
    ? "Enter the reason for placing this legal hold."
    : codePointLength(trimmedReason) > RETENTION_REASON_MAX
      ? `Enter at most ${RETENTION_REASON_MAX.toLocaleString()} characters.`
      : null;

  const isDirty = (
    evidenceClass !== initialClass
    || scope !== initialScope
    || trimmedRecordId !== initialRecordId
    || trimmedTitle.length > 0
    || trimmedReason.length > 0
  );

  function handleSubmit() {
    if (targetWaiting) return;
    setSubmitted(true);
    setError("");
    if (recordIdError || titleError || reasonError) {
      focusFirstInvalid(formRef.current);
      return;
    }
    mutation.mutate(
      {
        requestId: getRequestId("hold"),
        evidenceClass,
        recordId: scope === "record" ? trimmedRecordId : null,
        title: trimmedTitle,
        reason: trimmedReason,
      },
      {
        onSuccess: (response) => {
          rotateRequestId();
          toast.done(`Legal hold "${response.hold.title}" placed.`);
          onPlaced?.(response.hold.id);
          onClose();
        },
        onError: (failure) => {
          if (isRetentionScopeFailure(failure)) {
            if (failure instanceof RetentionScopeError) {
              onAccessChange?.();
            } else if (failure instanceof ApiError) {
              onAccessChange?.(failure);
            }
            setError(retentionErrorMessage(failure, "Legal hold could not be placed. Try again."));
            return;
          }
          if (
            failure instanceof ApiError
            && (failure.code === "request_id_reused" || failure.code === "conflict")
          ) {
            rotateRequestId();
          }
          setError(retentionErrorMessage(failure, "Legal hold could not be placed. Try again."));
        },
      },
    );
  }

  return (
    <FormDrawer
      title="Place legal hold"
      subtitle="Prevents scheduled deletion and erasure until released."
      size="wide"
      isOpen={open}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel="Place legal hold"
      isSubmitting={mutation.isPending}
      isSubmitDisabled={targetWaiting}
      disabledReason={targetWaiting
        ? "Loading document versions."
        : submitted && usesTargetPicker && recordIdError
          ? recordIdError
          : undefined}
      isDirty={isDirty}
      error={error || undefined}
      onFormChange={() => { if (error) setError(""); }}
      formRef={formRef}
    >
      <Selector
        label="Evidence class"
        value={evidenceClass}
        options={CLASS_OPTIONS}
        onChange={(value) => {
          if (value) {
            const nextClass = value as EvidenceRetentionClass;
            if (nextClass !== evidenceClass) {
              setEvidenceClass(nextClass);
              setRecordId(nextClass === initialClass && !browsingPreset ? initialRecordId : "");
              setTargetWaiting(false);
              setTouched((current) => ({ ...current, recordId: false }));
            }
            if (error) setError("");
          }
        }}
        isDisabled={mutation.isPending}
      />

      <RadioList
        label="Hold scope"
        value={scope}
        onChange={(value) => {
          const nextScope = value as HoldScope;
          setScope(nextScope);
          if (nextScope !== "record") {
            setTargetWaiting(false);
            if (!hasPresetOptions && !hasPresetRecord) {
              setRecordId("");
              setTouched((current) => ({ ...current, recordId: false }));
            }
          }
          if (error) setError("");
        }}
        isDisabled={mutation.isPending}
      >
        <RadioListItem value="class" label="Entire evidence class" />
        <RadioListItem value="record" label="Specific record" />
      </RadioList>

      {scope === "record" && (
        hasPresetOptions && recordOptions ? (
          <Selector
            label="Record ID"
            value={recordId}
            options={[...recordOptions]}
            onChange={(value) => {
              if (value) {
                setRecordId(value);
                if (error) setError("");
              }
            }}
            isDisabled={mutation.isPending}
          />
        ) : hasPresetRecord ? (
          <ContentStack>
            <TextInput
              label="Record ID"
              value={recordId}
              onChange={(value) => {
                setRecordId(value);
                if (error) setError("");
              }}
              onBlur={() => setTouched((current) => ({ ...current, recordId: true }))}
              status={(submitted || touched.recordId) && recordIdError ? { type: "error", message: recordIdError } : undefined}
              isDisabled={mutation.isPending}
            />
            <Actions>
              <Button
                label="Choose another record"
                variant="secondary"
                isDisabled={mutation.isPending}
                onClick={() => {
                  setBrowsingPreset(true);
                  setRecordId("");
                  setTouched((current) => ({ ...current, recordId: false }));
                  if (error) setError("");
                }}
              />
            </Actions>
          </ContentStack>
        ) : (
          <DsrErasureTargetField
            key={evidenceClass}
            access={access}
            open={open}
            evidenceClass={evidenceClass}
            value={recordId}
            onChange={(value) => {
              setRecordId(value);
              if (error) setError("");
            }}
            onWaitingChange={setTargetWaiting}
            status={(submitted || touched.recordId) && recordIdError ? { type: "error", message: recordIdError } : undefined}
            isDisabled={mutation.isPending}
            onAccessChange={handleTargetAccessChange}
          />
        )
      )}

      <TextInput
        label="Title"
        description="Matter name or hold reference."
        value={title}
        onChange={(value) => {
          setTitle(value);
          if (error) setError("");
        }}
        onBlur={() => setTouched((current) => ({ ...current, title: true }))}
        status={(submitted || touched.title) && titleError ? { type: "error", message: titleError } : undefined}
        isDisabled={mutation.isPending}
      />

      <TextArea
        label="Reason"
        description="Recorded in Activity log and shown wherever this hold blocks deletion."
        value={reason}
        onChange={(value) => {
          setReason(value);
          if (error) setError("");
        }}
        onBlur={() => setTouched((current) => ({ ...current, reason: true }))}
        rows={4}
        maxLength={RETENTION_REASON_MAX}
        status={(submitted || touched.reason) && reasonError ? { type: "error", message: reasonError } : undefined}
        isDisabled={mutation.isPending}
      />
    </FormDrawer>
  );
}
