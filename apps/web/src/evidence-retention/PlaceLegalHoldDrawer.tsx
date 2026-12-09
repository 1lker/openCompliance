import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { RETENTION_RECORD_ID_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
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

type HoldScope = "class" | "record";

const CLASS_OPTIONS = EVIDENCE_RETENTION_CLASSES.map((value) => ({
  value,
  label: EVIDENCE_CLASS_LABELS[value],
}));

function recordIdDescription(evidenceClass: EvidenceRetentionClass): string {
  switch (evidenceClass) {
    case "uploaded_documents":
      return "Format: <documentId>:v<version>, for example 12:v1.";
    case "connector_receipts":
      return "Check identifier, for example github-branch-protection.";
    case "people_records":
      return "Format: member:<memberId>, google_admin:<userId>, or hr_roster:<provider>.";
    case "activity_log":
      return "Numeric activity event identifier.";
  }
}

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
  onPlaced?: () => void;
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
    setTitle("");
    setReason("");
    setSubmitted(false);
    setTouched({ recordId: false, title: false, reason: false });
    setError("");
    rotateRequestId();
  }, [open, defaultEvidenceClass, defaultRecordId, rotateRequestId]);

  const recordIdError = scope === "record"
    ? (!trimmedRecordId
      ? "Enter the record identifier to hold."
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
          onPlaced?.();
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
      subtitle="Overrides retention deletion and DSR erasure until explicitly released."
      isOpen={open}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel="Place legal hold"
      isSubmitting={mutation.isPending}
      isDirty={isDirty}
      error={error || undefined}
      onFormChange={() => { if (error) setError(""); }}
      formRef={formRef}
    >
      <Text color="secondary">
        Records covered by an active legal hold are skipped during scheduled and manual retention runs and show this
        hold as an active blocker until released with a recorded reason.
      </Text>

      <Selector
        label="Evidence class"
        value={evidenceClass}
        options={CLASS_OPTIONS}
        onChange={(value) => {
          if (value) {
            setEvidenceClass(value as EvidenceRetentionClass);
            if (error) setError("");
          }
        }}
        isDisabled={mutation.isPending}
      />

      <RadioList
        label="Hold scope"
        value={scope}
        onChange={(value) => {
          setScope(value as HoldScope);
          if (error) setError("");
        }}
        isDisabled={mutation.isPending}
      >
        <RadioListItem value="class" label="Entire evidence class" />
        <RadioListItem value="record" label="Specific record" />
      </RadioList>

      {scope === "record" && (
        recordOptions && recordOptions.length > 1 && evidenceClass === initialClass ? (
          <Selector
            label="Record ID"
            description={recordIdDescription(evidenceClass)}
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
        ) : (
          <TextInput
            label="Record ID"
            description={recordIdDescription(evidenceClass)}
            value={recordId}
            onChange={(value) => {
              setRecordId(value);
              if (error) setError("");
            }}
            onBlur={() => setTouched((current) => ({ ...current, recordId: true }))}
            status={(submitted || touched.recordId) && recordIdError ? { type: "error", message: recordIdError } : undefined}
            isDisabled={mutation.isPending}
          />
        )
      )}

      <TextInput
        label="Title"
        description="Matter name or hold reference shown in previews and record status."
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
        description="Recorded in Activity and displayed wherever this hold blocks deletion."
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
