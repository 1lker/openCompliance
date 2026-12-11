import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { activityKeys } from "../activity/useWorkspaceActivity";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import type { RedactionRecord } from "../evidence-retention/redactionCodec";
import { RetentionScopeError } from "../evidence-retention/transport";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  checkRedactionKeys,
  createCheckRevisionRedaction,
} from "./redactionTransport";

const MAX_REASON_CHARS = TEXT_MAX;

const PRESET_FIELDS = [
  { value: "observations.detail", label: "Observation details (observations.detail)" },
  { value: "observations.source", label: "Observation sources (observations.source)" },
  { value: "observations.label", label: "Observation labels (observations.label)" },
  { value: "repository", label: "Repository / subject (repository)" },
  { value: "description", label: "Description (description)" },
  { value: "title", label: "Title (title)" },
] as const;

const FAILURE_MESSAGES: Record<string, string> = {
  redaction_unchanged: "None of the selected fields changed the receipt payload. Choose at least one field present on this receipt.",
  evidence_tombstoned: "This check receipt was deleted under retention and cannot be redacted.",
  role_not_allowed: "Your role cannot create redacted check derivatives.",
  request_id_reused: "This request conflicts with an earlier redaction submission. Submit again to retry.",
  conflict: "This request conflicts with an earlier redaction submission. Try again.",
};

function mergeFields(presets: readonly string[], customRaw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const field of presets) {
    const trimmed = field.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  for (const part of customRaw.split(/[\n,]/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function CreateCheckRedactionDrawer({
  isOpen,
  access,
  checkId,
  checkTitle,
  revisionDigest,
  onClose,
  onCreated,
  onAccessChange,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  checkId: string;
  checkTitle: string;
  revisionDigest: string;
  onClose: () => void;
  onCreated: (redaction: RedactionRecord) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [selectedPresets, setSelectedPresets] = useState<string[]>(["observations.detail"]);
  const [customFields, setCustomFields] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setSelectedPresets(["observations.detail"]);
    setCustomFields("");
    setReason("");
    setSubmitted(false);
    setError(null);
  }, [isOpen, checkId, revisionDigest]);

  useEffect(() => () => controller.current?.abort(), []);

  const redactedFields = mergeFields(selectedPresets, customFields);
  const trimmedReason = reason.trim();

  const fieldsProblem = redactedFields.length === 0
    ? "Select or enter at least one field to redact."
    : null;

  const reasonProblem = !trimmedReason
    ? "Enter a reason for creating this redacted derivative."
    : codePointLength(trimmedReason) > MAX_REASON_CHARS
      ? `Use up to ${MAX_REASON_CHARS.toLocaleString("en")} characters.`
      : null;

  const missing = fieldsProblem ?? reasonProblem;
  const isDirty = customFields.trim() !== "" || trimmedReason !== ""
    || selectedPresets.length !== 1 || selectedPresets[0] !== "observations.detail";

  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    checkId,
    revisionDigest,
    redactedFields,
    trimmedReason,
  ]));

  async function submit() {
    setSubmitted(true);
    if (missing || busy) return;
    setBusy(true);
    setError(null);
    controller.current?.abort();
    const currentController = new AbortController();
    controller.current = currentController;
    const requestId = getRequestId("chk-redact");
    try {
      const response = await createCheckRevisionRedaction(
        access,
        checkId,
        revisionDigest,
        { redactedFields, reason: trimmedReason },
        requestId,
        currentController.signal,
      );
      if (currentController.signal.aborted) return;
      rotateRequestId();
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: checkRedactionKeys.revision(access, checkId, revisionDigest),
        }),
        queryClient.invalidateQueries({
          queryKey: auditEngagementKeys.all(access),
        }),
        queryClient.invalidateQueries({
          queryKey: activityKeys.all(access),
        }),
      ]);
      toast.done("Redacted derivative created");
      onCreated(response.redaction);
    } catch (failure) {
      if (currentController.signal.aborted) return;
      if (failure instanceof RetentionScopeError) {
        onAccessChange?.();
        return;
      }
      if (isAuthError(failure)) {
        onAccessChange?.(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "request_id_reused" || code === "conflict") rotateRequestId();
      setError((code && FAILURE_MESSAGES[code]) ?? "The redacted derivative could not be created. Try again.");
    } finally {
      if (!currentController.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Create redacted derivative"
      subtitle={`${checkTitle}. Masks named fields with [REDACTED] without altering the original receipt.`}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Create redacted derivative"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? undefined}
    >
      <CheckboxList
        label="Fields to redact"
        description="Matched values in the receipt JSON are replaced with [REDACTED]."
        value={selectedPresets}
        onChange={setSelectedPresets}
        status={submitted && fieldsProblem ? { type: "error", message: fieldsProblem } : undefined}
        isDisabled={busy}
      >
        {PRESET_FIELDS.map((field) => (
          <CheckboxListItem key={field.value} value={field.value} label={field.label} />
        ))}
      </CheckboxList>

      <TextInput
        label="Additional field paths"
        isOptional
        description="Optional comma-separated JSON keys or dotted paths to mask."
        placeholder="observations.actor, accountEmail"
        value={customFields}
        onChange={setCustomFields}
        isDisabled={busy}
      />

      <TextArea
        label="Reason"
        description="Recorded in Activity log and alongside the derivative digest."
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={MAX_REASON_CHARS}
        status={submitted && reasonProblem ? { type: "error", message: reasonProblem } : undefined}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
