import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { activityKeys } from "../activity/useWorkspaceActivity";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { ApiError, isAuthError } from "../shared/apiError";
import { SELECTION_LIST_MAX, TEXT_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { allowedTypesText, uploadFailureMessages } from "./DocumentUploadDrawer";
import {
  acceptedFiles,
  createDocumentFileRedaction,
  createDocumentTextRedaction,
  declaredContentType,
  documentRedactionKeys,
  formatBytes,
  type DocumentLimits,
  type DocumentVersion,
  type RedactionRecord,
} from "./transport";

type RedactionMode = "file" | "text";

const MAX_ITEMS = SELECTION_LIST_MAX;
const MAX_REASON_CHARS = TEXT_MAX;

const TEXT_MEDIA_TYPE_MESSAGE = "Server-side text redaction is only supported for plain text and CSV documents.";

const redactionFailureMessages: Record<string, string> = {
  ...uploadFailureMessages,
  redaction_unchanged: "The redacted copy matches the original version. Remove or mask at least one field before saving.",
  evidence_tombstoned: "This document version was deleted under retention and cannot be redacted.",
  unsupported_media_type: TEXT_MEDIA_TYPE_MESSAGE,
  role_not_allowed: "Your role cannot create redacted document copies.",
  request_id_reused: "This request conflicts with an earlier redaction submission. Submit again to retry.",
  conflict: "This request conflicts with an earlier redaction submission. Try again.",
};

function parseListInput(raw: string): string[] {
  const seen = new Set<string>();
  const items: string[] = [];
  for (const part of raw.split(/[\n,]/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    items.push(trimmed);
  }
  return items;
}

function isTextDocument(version: DocumentVersion | null): boolean {
  return version?.contentType === "text/plain" || version?.contentType === "text/csv";
}

export function CreateDocumentRedactionDrawer({
  isOpen,
  access,
  documentId,
  documentTitle,
  version,
  limits,
  onClose,
  onCreated,
  onAccessChange,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  documentId: string;
  documentTitle: string;
  version: DocumentVersion | null;
  limits: DocumentLimits | null;
  onClose: () => void;
  onCreated: (redaction: RedactionRecord) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const supportsTextRedaction = isTextDocument(version);
  const [mode, setMode] = useState<RedactionMode>("file");
  const [file, setFile] = useState<File | null>(null);
  const [fieldsRaw, setFieldsRaw] = useState("");
  const [termsRaw, setTermsRaw] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setMode(supportsTextRedaction ? "text" : "file");
    setFile(null);
    setFieldsRaw("");
    setTermsRaw("");
    setReason("");
    setSubmitted(false);
    setError(null);
  }, [isOpen, version?.version, supportsTextRedaction]);

  useEffect(() => () => controller.current?.abort(), []);

  const redactedFields = parseListInput(fieldsRaw);
  const redactTerms = parseListInput(termsRaw);
  const trimmedReason = reason.trim();

  const fileProblem = mode !== "file"
    ? null
    : file === null
      ? "Choose a redacted file copy to upload."
      : file.size === 0
        ? "This file is empty."
        : limits !== null && file.size > limits.maxBytes
          ? `This file is ${formatBytes(file.size)}; the limit is ${formatBytes(limits.maxBytes)}.`
          : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
            ? `Upload ${allowedTypesText(limits)}.`
            : null;

  const termsProblem = mode !== "text"
    ? null
    : redactTerms.length === 0
      ? "Enter at least one literal value to mask."
      : redactTerms.length > MAX_ITEMS
        ? `Enter at most ${MAX_ITEMS} values.`
        : null;

  const fieldsProblem = redactedFields.length === 0
    ? "Name at least one redacted field."
    : redactedFields.length > MAX_ITEMS
      ? `Name at most ${MAX_ITEMS} fields.`
      : null;

  const reasonProblem = !trimmedReason
    ? "Enter a reason for creating this redacted copy."
    : [...trimmedReason].length > MAX_REASON_CHARS
      ? `Use up to ${MAX_REASON_CHARS.toLocaleString("en")} characters.`
      : null;

  const missing = fileProblem ?? termsProblem ?? fieldsProblem ?? reasonProblem;

  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    documentId,
    version?.version ?? null,
    mode,
    file ? [file.name, file.size, file.type, file.lastModified] : null,
    redactedFields,
    mode === "text" ? redactTerms : null,
    trimmedReason,
  ]));

  const isDirty = file !== null || fieldsRaw.trim() !== "" || termsRaw.trim() !== "" || trimmedReason !== "";

  async function submit() {
    setSubmitted(true);
    if (!version || missing || busy) return;
    if (mode === "file" && !file) return;
    setBusy(true);
    setError(null);
    controller.current?.abort();
    controller.current = new AbortController();
    const requestId = getRequestId("doc-redact");
    try {
      const response = mode === "text"
        ? await createDocumentTextRedaction(
            access,
            documentId,
            version.version,
            { redactedFields, redactTerms, reason: trimmedReason },
            requestId,
            controller.current.signal,
          )
        : await createDocumentFileRedaction(
            access,
            documentId,
            version.version,
            file as File,
            redactedFields,
            trimmedReason,
            requestId,
            controller.current.signal,
          );
      if (controller.current.signal.aborted) return;
      rotateRequestId();
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: documentRedactionKeys.version(access, documentId, version.version),
        }),
        queryClient.invalidateQueries({
          queryKey: auditEngagementKeys.all(access),
        }),
        queryClient.invalidateQueries({
          queryKey: activityKeys.all(access),
        }),
      ]);
      toast.done("Redacted copy created");
      onCreated(response.redaction);
    } catch (failure) {
      if (controller.current?.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange?.(failure);
        return;
      }
      const code = failure instanceof ApiError ? failure.reason : undefined;
      if (code === "request_id_reused" || code === "conflict") rotateRequestId();
      if (mode === "text" && code === "document_type_not_allowed") {
        setError(TEXT_MEDIA_TYPE_MESSAGE);
      } else {
        setError((code && redactionFailureMessages[code]) ?? "The redacted copy could not be created. Try again.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen && version !== null}
      title="Create redacted copy"
      subtitle={version ? `${documentTitle} · Version ${version.version}. Original bytes stay unchanged.` : undefined}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Create redacted copy"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? undefined}
    >
      {supportsTextRedaction && (
        <RadioList
          label="Redaction method"
          value={mode}
          isDisabled={busy}
          onChange={(next) => setMode(next === "file" ? "file" : "text")}
        >
          <RadioListItem value="text" label="Redact text values on the server" />
          <RadioListItem value="file" label="Upload a prepared redacted file" />
        </RadioList>
      )}

      {mode === "file" ? (
        <FileInput
          label="Redacted file"
          value={file}
          onChange={(next) => setFile(Array.isArray(next) ? next[0] ?? null : next)}
          accept={limits ? acceptedFiles(limits) : undefined}
          description={limits ? `${allowedTypesText(limits)}, up to ${formatBytes(limits.maxBytes)}.` : undefined}
          status={submitted && fileProblem ? { type: "error", message: fileProblem } : undefined}
          isDisabled={busy}
        />
      ) : (
        <TextArea
          label="Values to redact"
          description="Enter one literal string per line (or comma-separated). Every case-insensitive match is replaced with [REDACTED]."
          placeholder="alice@example.com"
          value={termsRaw}
          onChange={setTermsRaw}
          rows={3}
          status={submitted && termsProblem ? { type: "error", message: termsProblem } : undefined}
          isDisabled={busy}
        />
      )}

      <TextInput
        label="Redacted fields"
        description="Comma-separated field labels removed in this derivative (1 to 50)."
        placeholder="email, phone_number"
        value={fieldsRaw}
        onChange={setFieldsRaw}
        status={submitted && fieldsProblem ? { type: "error", message: fieldsProblem } : undefined}
        isDisabled={busy}
      />

      <TextArea
        label="Reason"
        description="Recorded in Activity and alongside the derivative digest."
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
